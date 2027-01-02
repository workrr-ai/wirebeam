use crate::ai_proxy::{resolve_ai_bind_addr, run_ai_proxy_on_listener};
use crate::dns::{apply_ai_split_dns, apply_split_dns, cleanup_ai_split_dns, cleanup_split_dns};
use crate::routes::{
    apply_bypass_host_routes, apply_exit_node_ipv6_killswitch, apply_exit_node_routes,
    apply_mesh_routes, apply_scoped_egress_route, cidr_contains, cidrs_overlap,
    cleanup_bypass_host_routes, cleanup_exit_node_ipv6_killswitch, cleanup_exit_node_routes,
    cleanup_mesh_routes, cleanup_scoped_egress_route, detect_default_gateway,
    disable_exit_node_nat, enable_exit_node_nat, is_external_routable_ipv4, parse_ipv4_cidr,
    should_enable_exit_ipv6_killswitch,
};
use crate::tun_device::TunConfig;
use boringtun::noise::TunnResult;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, RwLock, Semaphore};
use wirebeam_core::config::DeviceConfig;
use wirebeam_core::control::{run_control_loop_full, AttestResponsePayload, ControlCommand, NodeMovedPayload, TunnelInboundEvent, TurnCredsResponsePayload};
use wirebeam_core::crypto::WirebeamKeypair;
use wirebeam_core::filter::{evaluate_sorted_rules, sort_enabled_rules, ConntrackTable, PacketMeta};
#[cfg(test)]
use wirebeam_core::filter::evaluate_rules_with_default;
use wirebeam_core::ice::{
    birthday_spray_targets, build_endpoint_list_with_mapped, build_stun_binding_request,
    classify_nat_type, discover_local_endpoints_dual, hard_nat_spray_targets, parse_endpoints,
    parse_stun_binding_response, probe_nat_and_endpoints, random_stun_tx_id, FallbackTracker,
    BIRTHDAY_SPRAY_COUNT, SEQUENTIAL_SPRAY_RADIUS,
};
use wirebeam_core::packet::parse_ipv4_meta;
use wirebeam_core::portmap::{discover_port_mapping, PortMapping};
use wirebeam_core::state::{AccessRule, EgressRoute, MeshState, NatType, PathMode, PeerInfo, PeerStats, RuleAction};
use wirebeam_core::turn::TurnSession;
use wirebeam_core::wg::{is_handshake_initiation, new_rate_limiter, PeerTunnel};
use wirebeam_core::{CLOUDFLARE_STUN_SERVER, SECONDARY_STUN_SERVER};

const IFACE_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const STUN_REPROBE_INTERVAL: Duration = Duration::from_secs(20);
const PORTMAP_REFRESH_INTERVAL: Duration = Duration::from_secs(30 * 60);
const RELAY_TO_DIRECT_PROBE_INTERVAL: Duration = Duration::from_secs(10);
const HARD_NAT_SPRAY_RADIUS: u16 = 4;
const BIRTHDAY_SPRAY_INTERVAL: Duration = Duration::from_secs(15);
const BIRTHDAY_SPRAY_MAX_ROUNDS: u8 = 3;
const BIRTHDAY_SPRAY_BATCH_SIZE: usize = 32;
const BIRTHDAY_SPRAY_BATCH_DELAY: Duration = Duration::from_millis(15);
const BIRTHDAY_SRC_SOCKETS: usize = 32;
const MAX_GLOBAL_BIRTHDAY_SRC_SOCKETS: usize = 64;
const GLOBAL_BIRTHDAY_SPRAY_WINDOW: Duration = Duration::from_secs(15);
const GLOBAL_BIRTHDAY_MAX_SPRAYS: usize = 4;
const BIRTHDAY_RESET_COOLDOWN: Duration = Duration::from_secs(60);
const TURN_RETRY_COOLDOWN: Duration = Duration::from_secs(30);
const TURN_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const IO_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const IO_ERROR_LOG_INTERVAL: Duration = Duration::from_secs(5);
const WG_RATE_LIMIT_PER_SEC: u64 = 50;

struct GlobalSprayBudget {
    timestamps: VecDeque<Instant>,
}

impl GlobalSprayBudget {
    fn new() -> Self {
        Self {
            timestamps: VecDeque::new(),
        }
    }

    fn try_acquire(&mut self, now: Instant) -> bool {
        while let Some(&front) = self.timestamps.front() {
            if now.duration_since(front) >= GLOBAL_BIRTHDAY_SPRAY_WINDOW {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps.len() >= GLOBAL_BIRTHDAY_MAX_SPRAYS {
            return false;
        }
        self.timestamps.push_back(now);
        true
    }
}

fn turn_inflight_active(since: Option<Instant>, now: Instant) -> bool {
    since
        .map(|t| now.duration_since(t) < TURN_REQUEST_TIMEOUT)
        .unwrap_or(false)
}

fn is_fatal_io_error(err: &std::io::Error) -> bool {
    // POSIX EBADF=9, ENXIO=6, ENODEV=19; Windows WSAENOTSOCK=10038, WSAEBADF=10009.
    matches!(err.raw_os_error(), Some(6 | 9 | 19 | 10009 | 10038))
}

fn is_globally_routable_spray_target(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => is_external_routable_ipv4(v4),
        IpAddr::V6(_) => false,
    }
}

struct ActivePeer {
    info: PeerInfo,
    tunnel: PeerTunnel,
    local_index: u32,
    endpoint: Option<SocketAddr>,
    relay_peer_addr: Option<SocketAddr>,
    candidates: Vec<SocketAddr>,
    birthday_socket: Option<Arc<UdpSocket>>,
    birthday_reader: Option<tokio::task::JoinHandle<()>>,
    spray_cancel: Option<watch::Sender<bool>>,
    tracker: FallbackTracker,
    handshake_ok: bool,
    use_relay: bool,
    last_handshake_attempt: Option<Instant>,
    last_direct_probe: Option<Instant>,
    last_birthday_spray: Option<Instant>,
    last_spray_reset: Option<Instant>,
    birthday_spray_rounds: u8,
    relay_tx_bytes: u64,
    relay_rx_bytes: u64,
}

impl ActivePeer {
    fn clear_birthday_socket(&mut self) {
        self.birthday_socket = None;
        if let Some(handle) = self.birthday_reader.take() {
            handle.abort();
        }
        if let Some(tx) = self.spray_cancel.take() {
            let _ = tx.send(true);
        }
    }

    fn fresh_spray_cancel(&mut self) -> watch::Receiver<bool> {
        if let Some(prev) = self.spray_cancel.take() {
            let _ = prev.send(true);
        }
        let (tx, rx) = watch::channel(false);
        self.spray_cancel = Some(tx);
        rx
    }

    fn maybe_reset_birthday_rounds(&mut self, now: Instant) {
        if self
            .last_spray_reset
            .map(|t| now.duration_since(t) >= BIRTHDAY_RESET_COOLDOWN)
            .unwrap_or(true)
        {
            self.birthday_spray_rounds = 0;
            self.last_spray_reset = Some(now);
        }
    }
}

impl Drop for ActivePeer {
    fn drop(&mut self) {
        self.clear_birthday_socket();
    }
}

struct BirthdayWin {
    peer_id: Arc<str>,
    socket: Arc<UdpSocket>,
    src: SocketAddr,
    pkt: Vec<u8>,
}

struct BirthdayPacket {
    peer_id: Arc<str>,
    src: SocketAddr,
    pkt: Vec<u8>,
}

/// Extracts the WireGuard `receiver_index` from Handshake Response (type 2) or Transport Data (type 4).
fn wg_receiver_index(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 8 {
        return None;
    }
    match pkt[0] {
        2 if pkt.len() >= 92 => Some(u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]])),
        4 if pkt.len() >= 32 => Some(u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]])),
        _ => None,
    }
}

/// O(1) lookup for an incoming UDP datagram using sender `SocketAddr` first, then WireGuard receiver index.
fn lookup_candidate_peer_id(
    src: SocketAddr,
    pkt: &[u8],
    addr_to_peer: &HashMap<SocketAddr, Arc<str>>,
    wg_index_to_peer: &HashMap<u32, Arc<str>>,
) -> Option<Arc<str>> {
    if let Some(id) = addr_to_peer.get(&src) {
        return Some(Arc::clone(id));
    }
    if let Some(idx) = wg_receiver_index(pkt) {
        if let Some(id) = wg_index_to_peer.get(&idx) {
            return Some(Arc::clone(id));
        }
    }
    None
}

fn lookup_relay_candidate_peer_id(
    peer_addr_opt: Option<SocketAddr>,
    wire: &[u8],
    relay_addr_to_peer: &HashMap<SocketAddr, Arc<str>>,
    wg_index_to_peer: &HashMap<u32, Arc<str>>,
) -> Option<Arc<str>> {
    if let Some(idx) = wg_receiver_index(wire) {
        if let Some(id) = wg_index_to_peer.get(&idx) {
            return Some(Arc::clone(id));
        }
    }
    if let Some(pa) = peer_addr_opt {
        if let Some(id) = relay_addr_to_peer.get(&pa) {
            return Some(Arc::clone(id));
        }
    }
    None
}

async fn send_udp(
    udp4: &UdpSocket,
    udp6: Option<&UdpSocket>,
    data: &[u8],
    addr: SocketAddr,
) -> std::io::Result<usize> {
    if addr.is_ipv6() {
        if let Some(s6) = udp6 {
            return s6.send_to(data, addr).await;
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "IPv6 UDP socket unavailable",
        ));
    }
    udp4.send_to(data, addr).await
}

async fn send_direct_with_spray(
    udp4: &UdpSocket,
    udp6: Option<&UdpSocket>,
    data: &[u8],
    candidates: &[SocketAddr],
    spray_hard_nat: bool,
) -> u64 {
    let mut sent_bytes = 0u64;
    let pkt_len = data.len() as u64;
    for addr in candidates {
        if send_udp(udp4, udp6, data, *addr).await.is_ok() {
            sent_bytes += pkt_len;
        }
    }
    if spray_hard_nat {
        if let Some(first_wan) = candidates
            .iter()
            .copied()
            .find(is_globally_routable_spray_target)
        {
            for target in hard_nat_spray_targets(first_wan, HARD_NAT_SPRAY_RADIUS) {
                if udp4.send_to(data, target).await.is_ok() {
                    sent_bytes += pkt_len;
                }
            }
        }
    }
    sent_bytes
}

fn spawn_birthday_spray(
    udp4: Arc<UdpSocket>,
    target_wan: SocketAddr,
    payload: Vec<u8>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    if !is_globally_routable_spray_target(&target_wan) {
        return;
    }
    let targets = birthday_spray_targets(target_wan, BIRTHDAY_SPRAY_COUNT, SEQUENTIAL_SPRAY_RADIUS);
    if targets.is_empty() {
        return;
    }
    tokio::spawn(async move {
        for chunk in targets.chunks(BIRTHDAY_SPRAY_BATCH_SIZE) {
            if *cancel_rx.borrow() {
                return;
            }
            for addr in chunk {
                let _ = udp4.send_to(&payload, *addr).await;
            }
            tokio::select! {
                _ = tokio::time::sleep(BIRTHDAY_SPRAY_BATCH_DELAY) => {}
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        return;
                    }
                }
            }
        }
    });
}

fn spawn_birthday_source_sockets(
    peer_id: Arc<str>,
    target_wan: SocketAddr,
    payload: Vec<u8>,
    win_tx: mpsc::Sender<BirthdayWin>,
    socket_sem: Arc<Semaphore>,
    cancel_rx: watch::Receiver<bool>,
) {
    if !is_globally_routable_spray_target(&target_wan) {
        return;
    }
    tokio::spawn(async move {
        let mut socks = Vec::with_capacity(BIRTHDAY_SRC_SOCKETS);
        for _ in 0..BIRTHDAY_SRC_SOCKETS {
            if *cancel_rx.borrow() {
                return;
            }
            let Ok(permit) = Arc::clone(&socket_sem).try_acquire_owned() else {
                break;
            };
            match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => {
                    let s = Arc::new(s);
                    let _ = s.send_to(&payload, target_wan).await;
                    socks.push((s, permit));
                }
                // Gracefully stop if OS fd limit (EMFILE) is reached.
                Err(_) => break,
            }
        }
        for (sock, permit) in socks {
            let pid = Arc::clone(&peer_id);
            let tx = win_tx.clone();
            let mut rx_cancel = cancel_rx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let mut buf = vec![0u8; 2048];
                tokio::select! {
                    res = tokio::time::timeout(Duration::from_millis(1500), sock.recv_from(&mut buf)) => {
                        if let Ok(Ok((n, src))) = res {
                            if n >= 32 {
                                let _ = tx
                                    .send(BirthdayWin {
                                        peer_id: pid,
                                        socket: sock,
                                        src,
                                        pkt: buf[..n].to_vec(),
                                    })
                                    .await;
                            }
                        }
                    }
                    _ = rx_cancel.changed() => {}
                }
            });
        }
    });
}

fn spawn_portmap_probe(
    local_port: u16,
    self_ip: Ipv4Addr,
    tx: mpsc::Sender<Option<PortMapping>>,
    inflight: Arc<AtomicBool>,
) {
    if inflight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    tokio::spawn(async move {
        let res = discover_port_mapping(local_port, self_ip).await;
        inflight.store(false, Ordering::SeqCst);
        let _ = tx.send(res).await;
    });
}

fn pick_relay_target(ap: &ActivePeer) -> Option<SocketAddr> {
    if let Some(addr) = ap.relay_peer_addr {
        return Some(addr);
    }
    // Fallback only for older peers that do not yet publish tagged `relay:` endpoints.
    ap.candidates
        .iter()
        .copied()
        .find(is_globally_routable_spray_target)
        .or_else(|| ap.candidates.iter().copied().find(|a| !a.ip().is_loopback()))
}

async fn send_relayed(
    ap: &mut ActivePeer,
    data: &[u8],
    turn_session: &mut Option<TurnSession>,
) -> bool {
    if let Some(ts) = turn_session.as_mut() {
        if let Some(target) = pick_relay_target(ap) {
            if ts.send_to_peer(target, data).await.is_ok() {
                // QR-04: tx_bytes is already tracked by PeerTunnel::encapsulate; do not double-count.
                ap.relay_tx_bytes += data.len() as u64;
                return true;
            }
        }
    }
    false
}

/// Collects `/32` bypass host routes for exit-node client routing.
/// Uses `turn_server_addr` (NOT `relayed_addr`) and strictly the active selected peer endpoint IP
/// so peers cannot inject arbitrary public IPs into the host routing table.
pub(crate) fn collect_exit_node_bypass_ips(
    control_bypass_ips: &[Ipv4Addr],
    selected_endpoint: Option<SocketAddr>,
    turn_server_addr: Option<SocketAddr>,
) -> Vec<Ipv4Addr> {
    let mut bypass = control_bypass_ips.to_vec();
    if let Some(addr) = selected_endpoint {
        if let IpAddr::V4(v4) = addr.ip() {
            bypass.push(v4);
        }
    }
    if let Some(ts_addr) = turn_server_addr {
        if let IpAddr::V4(v4) = ts_addr.ip() {
            bypass.push(v4);
        }
    }
    bypass
}

/// Evicts peers that were removed from `snapshot` (or are no longer approved) across all engine maps.
fn evict_stale_peers(
    snapshot: &[PeerInfo],
    peers: &mut HashMap<Arc<str>, ActivePeer>,
    wg_index_to_peer: &mut HashMap<u32, Arc<str>>,
    addr_to_peer: &mut HashMap<SocketAddr, Arc<str>>,
    relay_addr_to_peer: &mut HashMap<SocketAddr, Arc<str>>,
    stats: &mut HashMap<String, PeerStats>,
) {
    let approved_ids: std::collections::HashSet<&str> = snapshot
        .iter()
        .filter(|p| p.approved)
        .map(|p| p.id.as_str())
        .collect();
    let stale_ids: Vec<Arc<str>> = peers
        .keys()
        .filter(|id| !approved_ids.contains(id.as_ref()))
        .cloned()
        .collect();
    for id in stale_ids {
        if let Some(mut removed) = peers.remove(&id) {
            removed.clear_birthday_socket();
            wg_index_to_peer.remove(&removed.local_index);
            addr_to_peer.retain(|_, v| v.as_ref() != id.as_ref());
            relay_addr_to_peer.retain(|_, v| v.as_ref() != id.as_ref());
        }
        stats.remove(id.as_ref());
    }
    stats.retain(|id, _| approved_ids.contains(id.as_str()));
}

/// RFC 1071 16-bit one's-complement Internet checksum.
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, rem) = data.as_chunks::<2>();
    for &[a, b] in pairs {
        sum += u16::from_be_bytes([a, b]) as u32;
    }
    if let Some(&last) = rem.first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a local ICMP Echo Reply when an OS (e.g. macOS `utun`) routes a self-ping to `self_ip`
/// onto the tunnel interface instead of loopback.
fn build_local_icmp_echo_reply(pkt: &[u8], self_ip: Ipv4Addr) -> Option<Vec<u8>> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt[9] != 1 {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl + 8 || total_len > pkt.len() {
        return None;
    }
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if dst != self_ip {
        return None;
    }
    // ICMP Echo Request: type=8, code=0
    if pkt[ihl] != 8 || pkt[ihl + 1] != 0 {
        return None;
    }

    let mut reply = pkt[..total_len].to_vec();
    let src_bytes = [reply[12], reply[13], reply[14], reply[15]];
    let dst_bytes = [reply[16], reply[17], reply[18], reply[19]];
    reply[12..16].copy_from_slice(&dst_bytes);
    reply[16..20].copy_from_slice(&src_bytes);
    reply[10] = 0;
    reply[11] = 0;
    let ip_cksum = internet_checksum(&reply[..ihl]);
    reply[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // ICMP Echo Reply: type=0, code=0
    reply[ihl] = 0;
    reply[ihl + 2] = 0;
    reply[ihl + 3] = 0;
    let icmp_cksum = internet_checksum(&reply[ihl..total_len]);
    reply[ihl + 2..ihl + 4].copy_from_slice(&icmp_cksum.to_be_bytes());

    Some(reply)
}

/// Selects the exit node peer ID for `dst_ip` using longest-prefix match across enabled scoped egress routes
/// that apply to this node's `self_tags` (`src_tag == "*"` or `self_tags.contains(&r.src_tag)`).
pub(crate) fn select_scoped_egress_peer_id(
    routes: &[EgressRoute],
    dst_ip: Ipv4Addr,
    self_tags: &[String],
) -> Option<String> {
    routes
        .iter()
        .filter(|r| r.enabled && (r.src_tag == "*" || self_tags.iter().any(|t| t == &r.src_tag)))
        .filter_map(|r| {
            let (net, prefix) = parse_ipv4_cidr(&r.cidr)?;
            if cidr_contains(net, prefix, dst_ip) {
                Some((prefix, &r.exit_node_id))
            } else {
                None
            }
        })
        .max_by_key(|(prefix, _)| *prefix)
        .map(|(_, id)| id.clone())
}

fn is_allowed_exit_sender(
    peer_id: &str,
    active_exit: Option<&str>,
    egress_routes: &[EgressRoute],
) -> bool {
    active_exit == Some(peer_id)
        || egress_routes
            .iter()
            .any(|r| r.enabled && r.exit_node_id == peer_id)
}

fn parse_ipv4_prefix_addr(cidr: &str) -> Option<Ipv4Addr> {
    cidr.split('/').next()?.parse::<Ipv4Addr>().ok()
}

/// Pre-sorted, zero-clone hot-path policy snapshot refreshed on the engine tick.
struct PolicySnapshot {
    sorted_rules: Vec<AccessRule>,
    default_action: RuleAction,
    self_tags: Vec<String>,
    self_ip: Option<Ipv4Addr>,
    self_is_exit_node: bool,
    active_exit_node: Option<String>,
    egress_routes: Vec<EgressRoute>,
    ip_to_peer: HashMap<Ipv4Addr, Arc<str>>,
    mesh_net: Ipv4Addr,
    mesh_prefix: u8,
}

/// Validates inbound decrypted IPv4 packets before writing them to the OS TUN device using
/// pre-sorted ACL rules and real `(mesh_net, mesh_prefix)` CIDR bounds.
#[allow(clippy::too_many_arguments)]
pub(crate) fn should_accept_inbound_ipv4_sorted(
    plain: &[u8],
    peer_ipv4: Ipv4Addr,
    is_active_exit_node: bool,
    self_is_exit_node: bool,
    self_ip: Ipv4Addr,
    mesh_net: Ipv4Addr,
    mesh_prefix: u8,
    peer_tags: &[String],
    self_tags: &[String],
    sorted_rules: &[AccessRule],
    default_action: &RuleAction,
    conntrack: Option<&mut ConntrackTable>,
    now: Instant,
) -> bool {
    let Some(meta) = parse_ipv4_meta(plain) else {
        return false;
    };
    if meta.is_fragment {
        return false;
    }
    let src_same_mesh = cidr_contains(mesh_net, mesh_prefix, meta.src_ip);
    let dst_same_mesh = cidr_contains(mesh_net, mesh_prefix, meta.dst_ip);
    if meta.src_ip != peer_ipv4 && (!is_active_exit_node || src_same_mesh) {
        return false;
    }
    if meta.dst_ip != self_ip {
        // Only an enabled exit node may forward internet-bound traffic from a peer,
        // and never bounce packets toward another mesh IP or any non-public IPv4 range
        // (loopback, link-local/IMDS, RFC1918, CGNAT 100.64/10, benchmark, reserved, multicast).
        let blocked_dst = dst_same_mesh || !is_external_routable_ipv4(meta.dst_ip);
        if !self_is_exit_node || meta.src_ip != peer_ipv4 || blocked_dst {
            return false;
        }
        let allowed = evaluate_sorted_rules(
            sorted_rules,
            &PacketMeta {
                src_tags: peer_tags,
                dst_tags: self_tags,
                protocol: meta.protocol.clone(),
                dst_port: meta.dst_port,
            },
            default_action,
        ) == RuleAction::Allow;
        if allowed {
            if let Some(ct) = conntrack {
                // Record internet-bound flow forwarded by exit node so return traffic passes default-deny.
                ct.record_inbound_meta(&meta, peer_ipv4, now);
            }
        }
        return allowed;
    }
    if let Some(ct) = conntrack {
        if ct.is_return_traffic_meta(&meta, now) {
            return true;
        }
        let allowed = evaluate_sorted_rules(
            sorted_rules,
            &PacketMeta {
                src_tags: peer_tags,
                dst_tags: self_tags,
                protocol: meta.protocol.clone(),
                dst_port: meta.dst_port,
            },
            default_action,
        ) == RuleAction::Allow;
        if allowed {
            ct.record_inbound_meta(&meta, peer_ipv4, now);
        }
        return allowed;
    }
    evaluate_sorted_rules(
        sorted_rules,
        &PacketMeta {
            src_tags: peer_tags,
            dst_tags: self_tags,
            protocol: meta.protocol,
            dst_port: meta.dst_port,
        },
        default_action,
    ) == RuleAction::Allow
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn should_accept_inbound_ipv4(
    plain: &[u8],
    peer_ipv4: Ipv4Addr,
    is_active_exit_node: bool,
    self_is_exit_node: bool,
    self_ip: Ipv4Addr,
    peer_tags: &[String],
    self_tags: &[String],
    rules: &[AccessRule],
    default_action: &RuleAction,
    conntrack: Option<&mut ConntrackTable>,
    now: Instant,
) -> bool {
    let mesh_net = Ipv4Addr::new(self_ip.octets()[0], self_ip.octets()[1], 0, 0);
    let sorted = sort_enabled_rules(rules);
    should_accept_inbound_ipv4_sorted(
        plain,
        peer_ipv4,
        is_active_exit_node,
        self_is_exit_node,
        self_ip,
        mesh_net,
        16,
        peer_tags,
        self_tags,
        &sorted,
        default_action,
        conntrack,
        now,
    )
}

/// Validates outbound IPv4 packets read from the local OS TUN device using pre-sorted ACL rules.
pub(crate) fn should_accept_outbound_ipv4_sorted(
    pkt: &[u8],
    self_tags: &[String],
    peer_tags: &[String],
    sorted_rules: &[AccessRule],
    default_action: &RuleAction,
    conntrack: Option<&mut ConntrackTable>,
    now: Instant,
) -> bool {
    let Some(meta) = parse_ipv4_meta(pkt) else {
        return false;
    };
    if meta.is_fragment {
        return false;
    }
    if let Some(ct) = conntrack {
        if ct.is_return_traffic_meta(&meta, now) {
            return true;
        }
        let allowed = evaluate_sorted_rules(
            sorted_rules,
            &PacketMeta {
                src_tags: self_tags,
                dst_tags: peer_tags,
                protocol: meta.protocol.clone(),
                dst_port: meta.dst_port,
            },
            default_action,
        ) == RuleAction::Allow;
        if allowed {
            ct.record_outbound_meta(&meta, now);
        }
        return allowed;
    }
    evaluate_sorted_rules(
        sorted_rules,
        &PacketMeta {
            src_tags: self_tags,
            dst_tags: peer_tags,
            protocol: meta.protocol,
            dst_port: meta.dst_port,
        },
        default_action,
    ) == RuleAction::Allow
}

#[cfg(test)]
pub(crate) fn should_accept_outbound_ipv4(
    pkt: &[u8],
    self_tags: &[String],
    peer_tags: &[String],
    rules: &[AccessRule],
    default_action: &RuleAction,
    conntrack: Option<&mut ConntrackTable>,
    now: Instant,
) -> bool {
    let _ = evaluate_rules_with_default;
    let sorted = sort_enabled_rules(rules);
    should_accept_outbound_ipv4_sorted(
        pkt,
        self_tags,
        peer_tags,
        &sorted,
        default_action,
        conntrack,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
async fn apply_direct_rx(
    ap: &mut ActivePeer,
    pid: &Arc<str>,
    src: SocketAddr,
    pkt: &[u8],
    is_transport_data: bool,
    now: Instant,
    udp4: &UdpSocket,
    udp6: Option<&UdpSocket>,
    addr_to_peer: &mut HashMap<SocketAddr, Arc<str>>,
    wg_buf: &mut [u8],
    conntrack: &mut ConntrackTable,
    #[cfg(any(unix, windows))] async_tun: &mut Option<tun::AsyncDevice>,
    policy: &PolicySnapshot,
) -> bool {
    let wire_len = pkt.len() as u64;
    let send_sock = ap.birthday_socket.as_deref().unwrap_or(udp4);
    match ap.tunnel.decapsulate_from(Some(src.ip()), pkt, wg_buf) {
        TunnResult::WriteToNetwork(resp) => {
            let _ = send_udp(send_sock, udp6, resp, src).await;
            ap.tunnel.tx_bytes += resp.len() as u64;
            ap.tunnel.rx_bytes += wire_len;
            if ap.endpoint != Some(src) {
                ap.endpoint = Some(src);
                addr_to_peer.insert(src, Arc::clone(pid));
            }
            if !ap.handshake_ok || ap.use_relay {
                println!("Direct WireGuard tunnel established with {} ({src})", ap.info.name);
            }
            ap.handshake_ok = true;
            ap.use_relay = false;
            ap.birthday_spray_rounds = 0;
            if let Some(cancel) = ap.spray_cancel.take() {
                let _ = cancel.send(true);
            }
            ap.tracker.record_direct_rx(now);
            true
        }
        TunnResult::WriteToTunnelV4(plain, _) => {
            // QR-04: rx_bytes is already tracked by PeerTunnel::decapsulate; do not double-count.
            if ap.endpoint != Some(src) {
                ap.endpoint = Some(src);
                addr_to_peer.insert(src, Arc::clone(pid));
            }
            if !ap.handshake_ok || ap.use_relay {
                println!("Direct WireGuard tunnel established with {} ({src})", ap.info.name);
            }
            ap.handshake_ok = true;
            ap.use_relay = false;
            ap.birthday_spray_rounds = 0;
            if let Some(cancel) = ap.spray_cancel.take() {
                let _ = cancel.send(true);
            }
            ap.tracker.record_direct_rx(now);
            #[cfg(any(unix, windows))]
            if let Some(dev) = async_tun.as_mut() {
                if let (Some(peer_ip), Some(self_ip)) =
                    (parse_ipv4_prefix_addr(&ap.info.ipv4_cidr), policy.self_ip)
                {
                    let is_active_exit = is_allowed_exit_sender(
                        pid.as_ref(),
                        policy.active_exit_node.as_deref(),
                        &policy.egress_routes,
                    );
                    if should_accept_inbound_ipv4_sorted(
                        plain,
                        peer_ip,
                        is_active_exit,
                        policy.self_is_exit_node,
                        self_ip,
                        policy.mesh_net,
                        policy.mesh_prefix,
                        &ap.info.tags,
                        &policy.self_tags,
                        &policy.sorted_rules,
                        &policy.default_action,
                        Some(conntrack),
                        now,
                    ) {
                        use tokio::io::AsyncWriteExt;
                        let _ = dev.write_all(plain).await;
                    }
                }
            }
            #[cfg(not(any(unix, windows)))]
            let _ = (plain, policy, conntrack);
            true
        }
        TunnResult::WriteToTunnelV6(_, _) => {
            // IPv6 data-plane ACL/TUN forwarding is not yet enabled; drop without altering path state.
            false
        }
        TunnResult::Done => {
            if is_transport_data {
                ap.tracker.record_direct_rx(now);
                if ap.use_relay {
                    if ap.endpoint != Some(src) {
                        ap.endpoint = Some(src);
                        addr_to_peer.insert(src, Arc::clone(pid));
                    }
                    println!("Upgraded relayed tunnel back to direct P2P with {} ({src})", ap.info.name);
                    ap.use_relay = false;
                    ap.birthday_spray_rounds = 0;
                    if let Some(cancel) = ap.spray_cancel.take() {
                        let _ = cancel.send(true);
                    }
                    if let TunnResult::WriteToNetwork(ka) = ap.tunnel.encapsulate(&[], wg_buf) {
                        let _ = send_udp(send_sock, udp6, ka, src).await;
                    }
                    return true;
                }
            }
            false
        }
        TunnResult::Err(_) => false,
    }
}

fn prefix_len_to_netmask(prefix_len: u8) -> Ipv4Addr {
    let bits: u32 = if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    };
    Ipv4Addr::from(bits)
}

/// Live mesh engine orchestrating dual-stack STUN discovery, UPnP/NAT-PMP/PCP port mapping,
/// control-plane WebSocket sync, per-peer `boringtun` WireGuard sessions, birthday-paradox
/// symmetric NAT traversal, optional OS TUN packet pump, multi-transport TURN (UDP/TLS 443/TCP),
/// and bidirectional roaming (`Relay <-> Direct`).
#[allow(clippy::too_many_arguments)]
pub async fn run_mesh_engine(
    cfg: DeviceConfig,
    state: Arc<RwLock<MeshState>>,
    device_token: Arc<RwLock<String>>,
    dns_addr: String,
    dry_run: bool,
    attest_hub: crate::attest::AttestHub,
    iface_hint: Option<String>,
    moved_tx: Option<mpsc::Sender<NodeMovedPayload>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Strictly confine DeviceConfig.private_key_path inside canonical DeviceConfig::default_dir().
    let validated_key_path = cfg.validate_private_key_path()?;
    let kp = WirebeamKeypair::load_or_generate(&validated_key_path)?;
    let rate_limiter = new_rate_limiter(&kp, WG_RATE_LIMIT_PER_SEC);
    let udp = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let local_port = udp.local_addr()?.port();
    let mut udp6: Option<Arc<UdpSocket>> = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
    let local_port_v6 = udp6.as_ref().and_then(|s| s.local_addr().ok().map(|a| a.port()));

    let self_ip: Ipv4Addr = cfg
        .ipv4_cidr
        .split('/')
        .next()
        .unwrap_or("10.13.0.2")
        .parse()
        .unwrap_or(Ipv4Addr::new(10, 13, 0, 2));

    let primary_stun: Option<SocketAddr> = tokio::time::timeout(
        DNS_LOOKUP_TIMEOUT,
        tokio::net::lookup_host(CLOUDFLARE_STUN_SERVER),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .and_then(|mut it| it.next());
    let secondary_stun: Option<SocketAddr> = tokio::time::timeout(
        DNS_LOOKUP_TIMEOUT,
        tokio::net::lookup_host(SECONDARY_STUN_SERVER),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .and_then(|mut it| it.next());

    let (_, mut local_nat_type, mut reflexive_addr) =
        probe_nat_and_endpoints(&udp, local_port, self_ip, primary_stun, secondary_stun).await;
    let mut last_local_eps = tokio::task::spawn_blocking(move || {
        discover_local_endpoints_dual(local_port, local_port_v6, self_ip)
    })
    .await
    .unwrap_or_default();
    let mut mapped_addr: Option<SocketAddr> = None;
    let endpoints = build_endpoint_list_with_mapped(reflexive_addr, mapped_addr, &last_local_eps, None);
    println!(
        "Initial endpoints ({:?} NAT, IPv6={}): {}",
        local_nat_type,
        local_port_v6.is_some(),
        endpoints.join(", ")
    );

    let mut tun_cfg = TunConfig {
        ipv4_cidr: cfg.ipv4_cidr.clone(),
        ..TunConfig::default()
    };
    if let Some(hint) = iface_hint {
        if !hint.is_empty() {
            tun_cfg.name = hint;
        }
    }

    #[allow(unused_mut)]
    let mut actual_iface = tun_cfg.name.clone();
    let (mesh_net, mesh_cidr, mesh_mask_bits) = cfg
        .cidr_prefix
        .as_deref()
        .and_then(|c| parse_ipv4_cidr(c).map(|(net, mask)| (net, format!("{net}/{mask}"), mask)))
        .unwrap_or_else(|| {
            let net = Ipv4Addr::new(self_ip.octets()[0], self_ip.octets()[1], 0, 0);
            (net, format!("{net}/16"), 16u8)
        });
    #[cfg(any(unix, windows))]
    let mut async_tun = if !dry_run {
        let mut tcfg = tun::Configuration::default();
        let netmask = if cfg!(target_os = "windows") {
            prefix_len_to_netmask(mesh_mask_bits)
        } else {
            Ipv4Addr::new(255, 255, 255, 255)
        };
        tcfg.address(self_ip)
            .netmask(netmask)
            .mtu(tun_cfg.mtu)
            .up();
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        tcfg.tun_name(&tun_cfg.name);
        #[cfg(target_os = "windows")]
        if let Some(exe_dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        {
            let dll_path = exe_dir.join("wintun.dll");
            tcfg.platform_config(move |c| {
                c.wintun_file(dll_path);
            });
        }
        match tun::create_as_async(&tcfg) {
            Ok(dev) => {
                use tun::AbstractDevice;
                actual_iface = dev.tun_name().unwrap_or_else(|_| tun_cfg.name.clone());
                println!("Opened OS TUN interface {actual_iface} for {self_ip}");
                let i = actual_iface.clone();
                let mc = mesh_cidr.clone();
                let sfx = cfg.dns_suffix.clone();
                let da = dns_addr.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    apply_mesh_routes(&i, &mc, false);
                    apply_split_dns(&i, &sfx, &da, false);
                })
                .await;
                Some(dev)
            }
            Err(e) => {
                eprintln!("Could not open OS TUN interface ({e}) — run wirebeam-daemon with Administrator / sudo / CAP_NET_ADMIN for real routing (or set WIREBEAM_NO_TUN=1 for dry-run). Continuing in control-only mode.");
                None
            }
        }
    } else {
        let i = actual_iface.clone();
        let mc = mesh_cidr.clone();
        let sfx = cfg.dns_suffix.clone();
        let da = dns_addr.clone();
        let _ = tokio::task::spawn_blocking(move || {
            apply_mesh_routes(&i, &mc, true);
            apply_split_dns(&i, &sfx, &da, true);
        })
        .await;
        None
    };

    #[cfg(not(any(unix, windows)))]
    {
        let i = actual_iface.clone();
        let mc = mesh_cidr.clone();
        let sfx = cfg.dns_suffix.clone();
        let da = dns_addr.clone();
        let _ = tokio::task::spawn_blocking(move || {
            apply_mesh_routes(&i, &mc, dry_run);
            apply_split_dns(&i, &sfx, &da, dry_run);
        })
        .await;
    }

    let (cmd_tx, cmd_rx) = mpsc::channel::<ControlCommand>(512);
    let (turn_creds_tx, mut turn_creds_rx) = mpsc::channel::<TurnCredsResponsePayload>(16);
    let (turn_alloc_tx, mut turn_alloc_rx) =
        mpsc::channel::<Result<(TurnSession, u64), String>>(2);
    let (tunnel_tx, tunnel_rx) = mpsc::channel::<TunnelInboundEvent>(64);
    let (attest_tx, attest_rx) = mpsc::channel::<AttestResponsePayload>(32);
    let (portmap_tx, mut portmap_rx) = mpsc::channel::<Option<PortMapping>>(8);
    let (birthday_win_tx, mut birthday_win_rx) = mpsc::channel::<BirthdayWin>(32);
    let (birthday_rx_tx, mut birthday_rx_rx) = mpsc::channel::<BirthdayPacket>(256);
    let portmap_inflight = Arc::new(AtomicBool::new(false));
    let birthday_sock_sem = Arc::new(Semaphore::new(MAX_GLOBAL_BIRTHDAY_SRC_SOCKETS));
    let mut global_spray_budget = GlobalSprayBudget::new();

    // Kick off non-blocking PCP / NAT-PMP / UPnP port mapping probe on startup.
    spawn_portmap_probe(local_port, self_ip, portmap_tx.clone(), Arc::clone(&portmap_inflight));

    let mut local_endpoints = endpoints.clone();
    let ctrl_state = Arc::clone(&state);
    let ctrl_cfg = cfg.clone();
    let ctrl_cfg_path = DeviceConfig::default_path();
    let initial_eps = endpoints.clone();
    let ctrl_task = tokio::spawn(async move {
        run_control_loop_full(
            ctrl_cfg,
            Some(ctrl_cfg_path),
            ctrl_state,
            initial_eps,
            cmd_rx,
            turn_creds_tx,
            Some(tunnel_tx),
            Some(attest_tx),
            moved_tx,
        )
        .await;
    });
    let tunnel_worker_task = tokio::spawn(crate::tunnel::run_tunnel_worker(
        tunnel_rx,
        cmd_tx.clone(),
        Arc::clone(&state),
        mesh_cidr.clone(),
    ));
    let (pending_attest, attest_task) = crate::attest::spawn_attest_dispatcher(attest_rx);
    {
        let mut hub = attest_hub.write().await;
        hub.insert(
            cfg.network_id.clone(),
            crate::attest::ActiveAttest {
                control_plane_url: cfg.control_url.clone(),
                cmd_tx: cmd_tx.clone(),
                pending: pending_attest,
                last_force_reconnect: Arc::new(tokio::sync::Mutex::new(None)),
            },
        );
    }
    let _ = cmd_tx.try_send(ControlCommand::UpdateEndpoints {
        endpoints: local_endpoints.clone(),
        nat_type: local_nat_type.clone(),
    });

    type ExitRoutesState = Option<(String, Vec<Ipv4Addr>, bool)>;

    let active_dns_state = Arc::new(std::sync::Mutex::new((cfg.dns_suffix.clone(), true)));
    let active_ai_enabled = Arc::new(std::sync::Mutex::new(false));
    let active_ai_task = Arc::new(std::sync::Mutex::new(None::<tokio::task::JoinHandle<()>>));
    let turn_alloc_task = Arc::new(std::sync::Mutex::new(None::<tokio::task::JoinHandle<()>>));
    let routes_op_lock = Arc::new(std::sync::Mutex::new(()));
    let active_exit_nat = Arc::new(std::sync::Mutex::new(None::<String>));
    let active_exit_routes = Arc::new(std::sync::Mutex::new(None::<(String, Vec<Ipv4Addr>, bool)>));
    let active_scoped_routes = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    fn run_sync_teardown(
        iface: String,
        mesh_cidr: String,
        dns_addr: String,
        suffix: String,
        dns_enabled: bool,
        ai_enabled: bool,
        exit_routes: Option<(String, Vec<Ipv4Addr>, bool)>,
        scoped_routes: Vec<String>,
        exit_nat: Option<String>,
        dry_run: bool,
    ) {
        if ai_enabled {
            cleanup_ai_split_dns(&iface, &suffix, dns_enabled, &dns_addr, dry_run);
        }
        if let Some((_exit_id, bypass_ips, ipv6_ks)) = exit_routes {
            if ipv6_ks {
                cleanup_exit_node_ipv6_killswitch(dry_run);
            }
            cleanup_exit_node_routes(&iface, &bypass_ips, dry_run);
        }
        for cidr in scoped_routes {
            cleanup_scoped_egress_route(&iface, &cidr, dry_run);
        }
        if let Some(wan_iface) = exit_nat {
            disable_exit_node_nat(&iface, &mesh_cidr, &wan_iface, dry_run);
        }
        if dns_enabled {
            cleanup_split_dns(&iface, &suffix, dry_run);
        }
        cleanup_mesh_routes(&iface, &mesh_cidr, dry_run);
    }

    struct EngineGuard {
        ctrl_task: tokio::task::JoinHandle<()>,
        tunnel_worker_task: tokio::task::JoinHandle<()>,
        attest_task: tokio::task::JoinHandle<()>,
        attest_hub: crate::attest::AttestHub,
        network_id: String,
        iface: String,
        mesh_cidr: String,
        dns_addr: String,
        active_dns_state: Arc<std::sync::Mutex<(String, bool)>>,
        active_ai_enabled: Arc<std::sync::Mutex<bool>>,
        active_ai_task: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
        turn_alloc_task: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
        routes_op_lock: Arc<std::sync::Mutex<()>>,
        active_exit_nat: Arc<std::sync::Mutex<Option<String>>>,
        active_exit_routes: Arc<std::sync::Mutex<ExitRoutesState>>,
        active_scoped_routes: Arc<std::sync::Mutex<Vec<String>>>,
        dry_run: bool,
        cleaned_up: bool,
    }

    impl Drop for EngineGuard {
        fn drop(&mut self) {
            self.ctrl_task.abort();
            self.tunnel_worker_task.abort();
            self.attest_task.abort();
            if let Ok(mut g) = self.active_ai_task.lock() {
                if let Some(h) = g.take() {
                    h.abort();
                }
            }
            if let Ok(mut g) = self.turn_alloc_task.lock() {
                if let Some(h) = g.take() {
                    h.abort();
                }
            }
            if let Ok(mut hub) = self.attest_hub.try_write() {
                hub.remove(&self.network_id);
            } else {
                let hub_clone = Arc::clone(&self.attest_hub);
                let net_id_clone = self.network_id.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        hub_clone.write().await.remove(&net_id_clone);
                    });
                }
            }
            if self.cleaned_up {
                return;
            }
            // Offload emergency cleanup off Tokio worker thread on unexpected abort/panic.
            // Wait for any in-flight blocking route/NAT setup to record & finish before tearing down.
            let op_lock = Arc::clone(&self.routes_op_lock);
            let active_dns = Arc::clone(&self.active_dns_state);
            let active_ai = Arc::clone(&self.active_ai_enabled);
            let active_er = Arc::clone(&self.active_exit_routes);
            let active_sr = Arc::clone(&self.active_scoped_routes);
            let active_en = Arc::clone(&self.active_exit_nat);
            let iface = self.iface.clone();
            let mesh_cidr = self.mesh_cidr.clone();
            let dns_addr = self.dns_addr.clone();
            let dry_run = self.dry_run;
            let _ = std::thread::spawn(move || {
                let _op = op_lock.lock().unwrap_or_else(|e| e.into_inner());
                let (suffix, dns_enabled) = active_dns
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let ai_enabled = active_ai.lock().map(|g| *g).unwrap_or(false);
                let exit_routes = active_er.lock().ok().and_then(|mut g| g.take());
                let scoped_routes = active_sr
                    .lock()
                    .map(|mut g| g.drain(..).collect())
                    .unwrap_or_default();
                let exit_nat = active_en.lock().ok().and_then(|mut g| g.take());
                run_sync_teardown(
                    iface,
                    mesh_cidr,
                    dns_addr,
                    suffix,
                    dns_enabled,
                    ai_enabled,
                    exit_routes,
                    scoped_routes,
                    exit_nat,
                    dry_run,
                );
            })
            .join();
        }
    }

    let mut guard = EngineGuard {
        ctrl_task,
        tunnel_worker_task,
        attest_task,
        attest_hub,
        network_id: cfg.network_id.clone(),
        iface: actual_iface.clone(),
        mesh_cidr: mesh_cidr.clone(),
        dns_addr: dns_addr.clone(),
        active_dns_state: Arc::clone(&active_dns_state),
        active_ai_enabled: Arc::clone(&active_ai_enabled),
        active_ai_task: Arc::clone(&active_ai_task),
        turn_alloc_task: Arc::clone(&turn_alloc_task),
        routes_op_lock: Arc::clone(&routes_op_lock),
        active_exit_nat: Arc::clone(&active_exit_nat),
        active_exit_routes: Arc::clone(&active_exit_routes),
        active_scoped_routes: Arc::clone(&active_scoped_routes),
        dry_run,
        cleaned_up: false,
    };

    // Resolve control-plane IP once (with 5s timeout) so exit-node bypass routes keep WS signaling alive.
    let mut control_bypass_ips: Vec<Ipv4Addr> = Vec::new();
    if let Ok(parsed) = reqwest::Url::parse(&cfg.control_url) {
        if let Some(host) = parsed.host_str() {
            let port = parsed.port_or_known_default().unwrap_or(443);
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                control_bypass_ips.push(ip);
            } else if let Ok(Ok(addrs)) = tokio::time::timeout(
                DNS_LOOKUP_TIMEOUT,
                tokio::net::lookup_host((host, port)),
            )
            .await
            {
                for a in addrs {
                    if let IpAddr::V4(v4) = a.ip() {
                        if !control_bypass_ips.contains(&v4) {
                            control_bypass_ips.push(v4);
                        }
                    }
                }
            }
        }
    }

    let mut peers: HashMap<Arc<str>, ActivePeer> = HashMap::new();
    let mut addr_to_peer: HashMap<SocketAddr, Arc<str>> = HashMap::new();
    let mut relay_addr_to_peer: HashMap<SocketAddr, Arc<str>> = HashMap::new();
    let mut wg_index_to_peer: HashMap<u32, Arc<str>> = HashMap::new();
    let mut turn_session: Option<TurnSession> = None;
    let mut turn_request_inflight_since: Option<Instant> = None;
    let mut last_turn_retry: Option<Instant> = None;
    let mut last_iface_check = Instant::now();
    let mut last_wall_check = std::time::SystemTime::now();
    let mut last_stun_probe = Instant::now();
    let mut last_portmap_refresh = Instant::now();
    let mut last_rl_reset = Instant::now();
    let mut last_tun_err_log: Option<Instant> = None;
    let mut last_udp6_err_log: Option<Instant> = None;
    let mut last_udp4_err_log: Option<Instant> = None;
    let mut last_published_stats: HashMap<String, PeerStats> = HashMap::new();
    let mut policy = PolicySnapshot {
        sorted_rules: vec![],
        default_action: RuleAction::Allow,
        self_tags: vec![],
        self_ip: Some(self_ip),
        self_is_exit_node: false,
        active_exit_node: None,
        egress_routes: vec![],
        ip_to_peer: HashMap::new(),
        mesh_net,
        mesh_prefix: mesh_mask_bits,
    };
    let mut pending_stun_primary: Option<[u8; 12]> = None;
    let mut pending_stun_secondary: Option<[u8; 12]> = None;
    let mut stun_primary_res: Option<SocketAddr> = None;
    let mut stun_secondary_res: Option<SocketAddr> = None;
    let mut wg_buf = vec![0u8; 2048];
    let mut recv_buf = vec![0u8; 2048];
    let mut recv6_buf = vec![0u8; 2048];
    let mut tun_buf = vec![0u8; 2048];
    let mut conntrack = ConntrackTable::new();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut peer_idx: u32 = 1;

    loop {
        if *shutdown_rx.borrow() {
            println!("Shutting down wirebeam-daemon engine ({})...", cfg.network_id);
            break;
        }

        #[cfg(any(unix, windows))]
        let tun_read = async {
            match async_tun.as_mut() {
                Some(dev) => {
                    use tokio::io::AsyncReadExt;
                    dev.read(&mut tun_buf).await
                }
                None => std::future::pending().await,
            }
        };
        #[cfg(not(any(unix, windows)))]
        let tun_read = std::future::pending::<std::io::Result<usize>>();

        let has_turn = turn_session.is_some();
        let turn_read = async {
            match turn_session.as_mut() {
                Some(ts) => ts.recv_raw().await,
                None => std::future::pending().await,
            }
        };

        let udp6_ref = udp6.as_deref();
        let udp6_read = async {
            match udp6_ref {
                Some(s6) => s6.recv_from(&mut recv6_buf).await,
                None => std::future::pending().await,
            }
        };

        let mut disable_udp6 = false;
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    println!("Shutting down wirebeam-daemon engine ({})...", cfg.network_id);
                    break;
                }
            }
            Some(mapping_opt) = portmap_rx.recv() => {
                if let Some(mapping) = mapping_opt {
                    println!(
                        "Router port mapping active via {}: {} -> local UDP {}",
                        mapping.protocol, mapping.external_addr, local_port
                    );
                    mapped_addr = Some(mapping.external_addr);
                    let relayed = turn_session.as_ref().map(|t| t.relayed_addr);
                    let next_eps = build_endpoint_list_with_mapped(
                        reflexive_addr,
                        mapped_addr,
                        &last_local_eps,
                        relayed,
                    );
                    if next_eps != local_endpoints {
                        local_endpoints = next_eps;
                        let _ = cmd_tx.try_send(ControlCommand::UpdateEndpoints {
                            endpoints: local_endpoints.clone(),
                            nat_type: local_nat_type.clone(),
                        });
                    }
                }
            }
            Some(win) = birthday_win_rx.recv() => {
                let now = Instant::now();
                let is_transport_data = win.pkt.len() >= 32 && win.pkt[0] == 4;
                if let Some(ap) = peers.get_mut(&win.peer_id) {
                    if ap.birthday_socket.is_none() || ap.use_relay || !ap.handshake_ok {
                        ap.clear_birthday_socket();
                        let reader_sock = Arc::clone(&win.socket);
                        let reader_pid = Arc::clone(&win.peer_id);
                        let reader_tx = birthday_rx_tx.clone();
                        ap.birthday_reader = Some(tokio::spawn(async move {
                            let mut buf = vec![0u8; 2048];
                            while let Ok((n, src)) = reader_sock.recv_from(&mut buf).await {
                                if reader_tx
                                    .send(BirthdayPacket {
                                        peer_id: Arc::clone(&reader_pid),
                                        src,
                                        pkt: buf[..n].to_vec(),
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }));
                        ap.birthday_socket = Some(Arc::clone(&win.socket));
                        let _ = apply_direct_rx(
                            ap,
                            &win.peer_id,
                            win.src,
                            &win.pkt,
                            is_transport_data,
                            now,
                            &udp,
                            udp6.as_deref(),
                            &mut addr_to_peer,
                            &mut wg_buf,
                            &mut conntrack,
                            #[cfg(any(unix, windows))]
                            &mut async_tun,
                            &policy,
                        ).await;
                    }
                }
            }
            Some(bpkt) = birthday_rx_rx.recv() => {
                let now = Instant::now();
                let is_transport_data = bpkt.pkt.len() >= 32 && bpkt.pkt[0] == 4;
                if let Some(ap) = peers.get_mut(&bpkt.peer_id) {
                    let _ = apply_direct_rx(
                        ap,
                        &bpkt.peer_id,
                        bpkt.src,
                        &bpkt.pkt,
                        is_transport_data,
                        now,
                        &udp,
                        udp6.as_deref(),
                        &mut addr_to_peer,
                        &mut wg_buf,
                        &mut conntrack,
                        #[cfg(any(unix, windows))]
                        &mut async_tun,
                        &policy,
                    ).await;
                }
            }
            Some(creds) = turn_creds_rx.recv() => {
                turn_request_inflight_since = None;
                if creds.ok {
                    // Allocate TURN off the main packet pump so slow/blocked relays never stall P2P WG.
                    let tx = turn_alloc_tx.clone();
                    let urls = creds.urls;
                    let username = creds.username;
                    let credential = creds.credential;
                    let ttl_seconds = creds.ttl_seconds;
                    let h = tokio::spawn(async move {
                        let res = TurnSession::allocate(&urls, username, credential)
                            .await
                            .map(|ts| (ts, ttl_seconds));
                        let _ = tx.send(res).await;
                    });
                    if let Ok(mut g) = turn_alloc_task.lock() {
                        if let Some(prev) = g.replace(h) {
                            prev.abort();
                        }
                    }
                } else if creds.code.as_deref() == Some("turn_not_configured") {
                    last_turn_retry = Some(Instant::now());
                    println!("TURN not configured on control plane; direct P2P WireGuard only.");
                } else if creds.code.as_deref() == Some("turn_upstream_error") {
                    last_turn_retry = Some(Instant::now());
                    eprintln!("TURN upstream error; direct P2P WireGuard still active.");
                } else {
                    last_turn_retry = Some(Instant::now());
                    eprintln!(
                        "TURN credentials denied (code={:?}); direct P2P WireGuard still active.",
                        creds.code
                    );
                }
            }
            Some(alloc_res) = turn_alloc_rx.recv() => {
                if let Ok(mut g) = turn_alloc_task.lock() {
                    *g = None;
                }
                match alloc_res {
                    Ok((mut ts, ttl_seconds)) => {
                        ts.set_credential_ttl(ttl_seconds);
                        println!(
                            "Cloudflare Realtime TURN allocated ({}): {} via {}",
                            ts.transport_kind, ts.relayed_addr, ts.server_addr
                        );
                        let next_eps = build_endpoint_list_with_mapped(
                            reflexive_addr,
                            mapped_addr,
                            &last_local_eps,
                            Some(ts.relayed_addr),
                        );
                        if next_eps != local_endpoints {
                            local_endpoints = next_eps;
                            let _ = cmd_tx.try_send(ControlCommand::UpdateEndpoints {
                                endpoints: local_endpoints.clone(),
                                nat_type: local_nat_type.clone(),
                            });
                        }
                        turn_session = Some(ts);
                    }
                    Err(err) => {
                        last_turn_retry = Some(Instant::now());
                        eprintln!("TURN allocation failed ({err}); direct P2P WireGuard still active.");
                    }
                }
            }
            _ = tick.tick() => {
                let tick_now = Instant::now();
                let turn_alloc_inflight = turn_alloc_task
                    .lock()
                    .map(|g| g.is_some())
                    .unwrap_or(false);
                // Auto-expire stuck TURN requests after 15s so TURN can never deadlock permanently.
                if turn_request_inflight_since.is_some() && !turn_inflight_active(turn_request_inflight_since, tick_now) {
                    turn_request_inflight_since = None;
                }
                // Reset shared boringtun cookie/handshake rate limiter once per second.
                if tick_now.duration_since(last_rl_reset) >= Duration::from_secs(1) {
                    rate_limiter.reset_count();
                    last_rl_reset = tick_now;
                }
                if let Some(ts) = turn_session.as_mut() {
                    ts.maybe_refresh().await;
                    if ts.needs_reauth()
                        && !turn_alloc_inflight
                        && !turn_inflight_active(turn_request_inflight_since, tick_now)
                        && last_turn_retry
                            .map(|t| tick_now.duration_since(t) >= TURN_RETRY_COOLDOWN)
                            .unwrap_or(true)
                        && cmd_tx
                            .try_send(ControlCommand::RequestTurn {
                                reason: "turn_ttl_refresh".to_string(),
                                peer_id: None,
                            })
                            .is_ok()
                    {
                        turn_request_inflight_since = Some(tick_now);
                        last_turn_retry = Some(tick_now);
                    }
                } else if !turn_alloc_inflight
                    && !turn_inflight_active(turn_request_inflight_since, tick_now)
                    && peers.values().any(|ap| ap.use_relay)
                    && last_turn_retry
                        .map(|t| tick_now.duration_since(t) >= TURN_RETRY_COOLDOWN)
                        .unwrap_or(true)
                    && cmd_tx
                        .try_send(ControlCommand::RequestTurn {
                            reason: "turn_retry".to_string(),
                            peer_id: None,
                        })
                        .is_ok()
                {
                    turn_request_inflight_since = Some(tick_now);
                    last_turn_retry = Some(tick_now);
                }

                // Single read lock per tick, folding egress_routes and pre-sorting ACL rules into PolicySnapshot.
                let (snapshot, cur_dns_suffix, cur_magic_dns_enabled, cur_mesh_ai_enabled, cur_approved, cur_key_expired, self_tags, self_is_exit, cur_active_exit, cur_egress_routes) = {
                    let s = state.read().await;
                    let sorted_rules = sort_enabled_rules(&s.rules);
                    policy.sorted_rules = sorted_rules;
                    policy.default_action = s.default_action.clone();
                    policy.self_tags = s.self_tags.clone();
                    policy.self_ip = parse_ipv4_prefix_addr(&s.self_ipv4);
                    policy.self_is_exit_node = s.self_is_exit_node;
                    policy.active_exit_node = s.active_exit_node.clone();
                    policy.egress_routes = s.egress_routes.clone();
                    (
                        s.peers.clone(),
                        s.dns_suffix.clone(),
                        s.magic_dns_enabled,
                        s.mesh_ai_enabled,
                        s.approved,
                        s.key_expired,
                        policy.self_tags.clone(),
                        s.self_is_exit_node,
                        s.active_exit_node.clone(),
                        policy.egress_routes.clone(),
                    )
                };
                let want_ai_binding = cur_mesh_ai_enabled && cur_approved && !cur_key_expired;

                // Reconcile exit-node server NAT/IP forwarding transitions via spawn_blocking.
                let need_nat_action = active_exit_nat.lock().ok().and_then(|g| {
                    if self_is_exit && g.is_none() {
                        Some(None)
                    } else if !self_is_exit {
                        g.clone().map(Some)
                    } else {
                        None
                    }
                });
                if let Some(action) = need_nat_action {
                    let i = actual_iface.clone();
                    let mc = mesh_cidr.clone();
                    let op_lock = Arc::clone(&routes_op_lock);
                    let nat_state = Arc::clone(&active_exit_nat);
                    match action {
                        None => {
                            let _ = tokio::task::spawn_blocking(move || {
                                let _op = op_lock.lock().unwrap_or_else(|e| e.into_inner());
                                // Record pending NAT teardown state BEFORE applying rules so
                                // EngineGuard::drop cleans up even if the engine task is aborted.
                                if cfg!(target_os = "linux") {
                                    let wan_opt = if dry_run {
                                        Some("eth0".to_string())
                                    } else {
                                        detect_default_gateway().map(|(_, d)| d)
                                    };
                                    if let Some(ref wan) = wan_opt {
                                        if let Ok(mut g) = nat_state.lock() {
                                            *g = Some(wan.clone());
                                        }
                                    }
                                }
                                let res = enable_exit_node_nat(&i, &mc, dry_run);
                                if let Ok(mut g) = nat_state.lock() {
                                    *g = res;
                                }
                            })
                            .await;
                        }
                        Some(wan_iface) => {
                            let _ = tokio::task::spawn_blocking(move || {
                                let _op = op_lock.lock().unwrap_or_else(|e| e.into_inner());
                                disable_exit_node_nat(&i, &mc, &wan_iface, dry_run);
                                if let Ok(mut g) = nat_state.lock() {
                                    *g = None;
                                }
                            })
                            .await;
                        }
                    }
                }

                // Reconcile exit-node client split-default routes + IPv6 kill-switch + /32 bypass host routes
                // whenever active exit ID OR endpoint/TURN server IP changes.
                let prev_exit_state = active_exit_routes.lock().ok().and_then(|g| g.clone());
                let prev_exit_id = prev_exit_state.as_ref().map(|(id, _, _)| id.clone());
                if prev_exit_id != cur_active_exit {
                    if let Some((_prev_id, prev_bypass, prev_ipv6_ks)) = prev_exit_state {
                        let i = actual_iface.clone();
                        let op_lock = Arc::clone(&routes_op_lock);
                        let exit_state = Arc::clone(&active_exit_routes);
                        let _ = tokio::task::spawn_blocking(move || {
                            let _op = op_lock.lock().unwrap_or_else(|e| e.into_inner());
                            if prev_ipv6_ks {
                                cleanup_exit_node_ipv6_killswitch(dry_run);
                            }
                            cleanup_exit_node_routes(&i, &prev_bypass, dry_run);
                            if let Ok(mut g) = exit_state.lock() {
                                *g = None;
                            }
                        })
                        .await;
                    }
                    if let Some(ref exit_id) = cur_active_exit {
                        if let Some(exit_peer) = snapshot
                            .iter()
                            .find(|p| &p.id == exit_id && p.approved && p.is_exit_node)
                        {
                            let parsed_eps = parse_endpoints(&exit_peer.endpoints);
                            let selected_ep = peers
                                .get(exit_id.as_str())
                                .and_then(|ap| ap.endpoint)
                                .or_else(|| parsed_eps.direct.first().copied());
                            let turn_server = turn_session.as_ref().map(|ts| ts.server_addr);
                            let bypass = collect_exit_node_bypass_ips(
                                &control_bypass_ips,
                                selected_ep,
                                turn_server,
                            );
                            let i = actual_iface.clone();
                            let eid = exit_id.clone();
                            let op_lock = Arc::clone(&routes_op_lock);
                            let exit_state = Arc::clone(&active_exit_routes);
                            let _ = tokio::task::spawn_blocking(move || {
                                let _op = op_lock.lock().unwrap_or_else(|e| e.into_inner());
                                // Record pending routes + kill-switch BEFORE mutating OS routing table.
                                let pending_ks = should_enable_exit_ipv6_killswitch();
                                if let Ok(mut g) = exit_state.lock() {
                                    *g = Some((eid.clone(), bypass.clone(), pending_ks));
                                }
                                let inst = apply_exit_node_routes(&i, &bypass, dry_run);
                                let ks = apply_exit_node_ipv6_killswitch(dry_run);
                                if let Ok(mut g) = exit_state.lock() {
                                    *g = Some((eid, inst, ks));
                                }
                            })
                            .await;
                        }
                    }
                } else if let (Some(exit_id), Some((_, prev_bypass, prev_ipv6_ks))) =
                    (cur_active_exit.as_ref(), prev_exit_state)
                {
                    // Reconcile /32 bypass routes if exit peer endpoint or TURN server IP roamed.
                    if let Some(exit_peer) = snapshot
                        .iter()
                        .find(|p| &p.id == exit_id && p.approved && p.is_exit_node)
                    {
                        let parsed_eps = parse_endpoints(&exit_peer.endpoints);
                        let selected_ep = peers
                            .get(exit_id.as_str())
                            .and_then(|ap| ap.endpoint)
                            .or_else(|| parsed_eps.direct.first().copied());
                        let turn_server = turn_session.as_ref().map(|ts| ts.server_addr);
                        let mut desired_bypass = Vec::new();
                        for ip in collect_exit_node_bypass_ips(
                            &control_bypass_ips,
                            selected_ep,
                            turn_server,
                        ) {
                            if is_external_routable_ipv4(ip) && !desired_bypass.contains(&ip) {
                                desired_bypass.push(ip);
                            }
                        }
                        if desired_bypass != prev_bypass {
                            let to_add: Vec<Ipv4Addr> = desired_bypass
                                .iter()
                                .copied()
                                .filter(|ip| !prev_bypass.contains(ip))
                                .collect();
                            let to_del: Vec<Ipv4Addr> = prev_bypass
                                .iter()
                                .copied()
                                .filter(|ip| !desired_bypass.contains(ip))
                                .collect();
                            let mut union_bypass = prev_bypass.clone();
                            for &ip in &to_add {
                                if !union_bypass.contains(&ip) {
                                    union_bypass.push(ip);
                                }
                            }
                            let eid = exit_id.clone();
                            let op_lock = Arc::clone(&routes_op_lock);
                            let exit_state = Arc::clone(&active_exit_routes);
                            let _ = tokio::task::spawn_blocking(move || {
                                let _op = op_lock.lock().unwrap_or_else(|e| e.into_inner());
                                if !to_add.is_empty() {
                                    if let Ok(mut g) = exit_state.lock() {
                                        *g = Some((eid.clone(), union_bypass, prev_ipv6_ks));
                                    }
                                    let _ = apply_bypass_host_routes(&to_add, dry_run);
                                }
                                if !to_del.is_empty() {
                                    cleanup_bypass_host_routes(&to_del, dry_run);
                                }
                                if let Ok(mut g) = exit_state.lock() {
                                    *g = Some((eid, desired_bypass, prev_ipv6_ks));
                                }
                            })
                            .await;
                        }
                    }
                }

                // Reconcile scoped CIDR egress routes pushed from the control plane.
                {
                    let mut desired: Vec<String> = Vec::new();
                    for r in &cur_egress_routes {
                        if !r.enabled
                            || (r.src_tag != "*" && !self_tags.iter().any(|t| t == &r.src_tag))
                        {
                            continue;
                        }
                        let Some((net, prefix)) = parse_ipv4_cidr(&r.cidr) else {
                            continue;
                        };
                        if cidrs_overlap((net, prefix), (mesh_net, mesh_mask_bits)) {
                            continue;
                        }
                        let valid_peer = snapshot
                            .iter()
                            .any(|p| p.id == r.exit_node_id && p.approved && p.is_exit_node);
                        if !valid_peer {
                            continue;
                        }
                        let normalized = format!("{net}/{prefix}");
                        if !desired.contains(&normalized) {
                            desired.push(normalized);
                        }
                    }
                    let scoped_diff = active_scoped_routes.lock().ok().and_then(|g| {
                        if *g != desired {
                            Some((g.clone(), desired.clone()))
                        } else {
                            None
                        }
                    });
                    if let Some((old_list, new_list)) = scoped_diff {
                        let i = actual_iface.clone();
                        let op_lock = Arc::clone(&routes_op_lock);
                        let scoped_state = Arc::clone(&active_scoped_routes);
                        let mut union_list = old_list.clone();
                        for cidr in &new_list {
                            if !union_list.contains(cidr) {
                                union_list.push(cidr.clone());
                            }
                        }
                        let _ = tokio::task::spawn_blocking(move || {
                            let _op = op_lock.lock().unwrap_or_else(|e| e.into_inner());
                            // Record union before applying so EngineGuard::drop cleans up on abort.
                            if let Ok(mut g) = scoped_state.lock() {
                                *g = union_list;
                            }
                            for old_cidr in &old_list {
                                if !new_list.contains(old_cidr) {
                                    cleanup_scoped_egress_route(&i, old_cidr, dry_run);
                                }
                            }
                            for new_cidr in &new_list {
                                if !old_list.contains(new_cidr) {
                                    apply_scoped_egress_route(&i, new_cidr, dry_run);
                                }
                            }
                            if let Ok(mut g) = scoped_state.lock() {
                                *g = new_list;
                            }
                        })
                        .await;
                    }
                }
                // Live-sync OS split-DNS whenever control plane pushes a new suffix or BeamDNS toggle.
                {
                    let prev = active_dns_state
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_else(|_| (cur_dns_suffix.clone(), cur_magic_dns_enabled));
                    if prev.0 != cur_dns_suffix || prev.1 != cur_magic_dns_enabled {
                        let prev_ai_active = active_ai_enabled.lock().map(|g| *g).unwrap_or(false);
                        if want_ai_binding && prev_ai_active && prev.0 != cur_dns_suffix && !prev.0.is_empty() {
                            // Force proxy restart below so Host validation uses the new suffix.
                            if let Ok(mut g) = active_ai_enabled.lock() {
                                *g = false;
                            }
                        }
                        let i = actual_iface.clone();
                        let da = dns_addr.clone();
                        let new_sfx = cur_dns_suffix.clone();
                        let prev_sfx = prev.0.clone();
                        let prev_en = prev.1;
                        let _ = tokio::task::spawn_blocking(move || {
                            if prev_en {
                                cleanup_split_dns(&i, &prev_sfx, dry_run);
                            }
                            if cur_magic_dns_enabled && !new_sfx.is_empty() {
                                apply_split_dns(&i, &new_sfx, &da, dry_run);
                            }
                            if want_ai_binding {
                                if prev_ai_active && prev_sfx != new_sfx && !prev_sfx.is_empty() {
                                    cleanup_ai_split_dns(&i, &prev_sfx, cur_magic_dns_enabled, &da, dry_run);
                                }
                                apply_ai_split_dns(&i, &new_sfx, cur_magic_dns_enabled, &da, dry_run);
                            }
                        })
                        .await;
                        if let Ok(mut g) = active_dns_state.lock() {
                            *g = (cur_dns_suffix.clone(), cur_magic_dns_enabled);
                        }
                        println!(
                            "BeamDNS live update: suffix={} enabled={}",
                            cur_dns_suffix, cur_magic_dns_enabled
                        );
                    }
                }
                // Live-sync ambient Mesh AI Binding proxy + ai.<dns_suffix> split-DNS.
                {
                    let prev_ai = active_ai_enabled.lock().map(|g| *g).unwrap_or(false);
                    if prev_ai != want_ai_binding {
                        if want_ai_binding {
                            let bind_addr = resolve_ai_bind_addr(Some(self_ip), dry_run);
                            // QR-08: bind TCP listener BEFORE applying split-DNS so DNS is never hijacked if bind fails.
                            match tokio::net::TcpListener::bind(bind_addr).await {
                                Ok(listener) => {
                                    println!("Wirebeam AI Binding proxy listening on http://{bind_addr}/v1 (local-only)");
                                    let proxy_ctrl_url = cfg.control_url.clone();
                                    let proxy_tok = Arc::clone(&device_token);
                                    let proxy_sfx = (!cur_dns_suffix.is_empty()).then(|| cur_dns_suffix.clone());
                                    let handle = tokio::spawn(async move {
                                        if let Err(e) = run_ai_proxy_on_listener(
                                            listener,
                                            Some(self_ip),
                                            proxy_sfx,
                                            proxy_ctrl_url,
                                            proxy_tok,
                                        )
                                        .await
                                        {
                                            eprintln!("Wirebeam AI Binding proxy stopped: {e}");
                                        }
                                    });
                                    if let Ok(mut g) = active_ai_task.lock() {
                                        if let Some(old) = g.replace(handle) {
                                            old.abort();
                                        }
                                    }
                                    let i = actual_iface.clone();
                                    let sfx = cur_dns_suffix.clone();
                                    let da = dns_addr.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        apply_ai_split_dns(&i, &sfx, cur_magic_dns_enabled, &da, dry_run);
                                    })
                                    .await;
                                    if let Ok(mut g) = active_ai_enabled.lock() {
                                        *g = true;
                                    }
                                }
                                Err(e) => {
                                    eprintln!("Wirebeam AI Binding proxy failed to bind {bind_addr} ({e}); skipping split-DNS.");
                                }
                            }
                        } else {
                            if let Ok(mut g) = active_ai_task.lock() {
                                if let Some(old) = g.take() {
                                    old.abort();
                                }
                            }
                            let i = actual_iface.clone();
                            let sfx = cur_dns_suffix.clone();
                            let da = dns_addr.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                cleanup_ai_split_dns(&i, &sfx, cur_magic_dns_enabled, &da, dry_run);
                            })
                            .await;
                            if let Ok(mut g) = active_ai_enabled.lock() {
                                *g = false;
                            }
                        }
                    }
                }
                let now = Instant::now();

                // 1. Watch for local network interface changes (Wi-Fi <-> cellular, roaming).
                let mut need_stun_reprobe = now.duration_since(last_stun_probe) >= STUN_REPROBE_INTERVAL;
                let mut roamed = false;
                if now.duration_since(last_iface_check) >= IFACE_CHECK_INTERVAL {
                    let now_wall = std::time::SystemTime::now();
                    let woke_from_sleep = wirebeam_core::control::detect_sleep_wake(
                        last_wall_check,
                        last_iface_check,
                        now_wall,
                        now,
                        IFACE_CHECK_INTERVAL,
                        Duration::from_secs(15),
                    );
                    last_iface_check = now;
                    last_wall_check = now_wall;
                    if woke_from_sleep {
                        println!("System sleep/wake detected; refreshing endpoints, STUN, peers & control plane...");
                        need_stun_reprobe = true;
                        roamed = true;
                        mapped_addr = None;
                        last_portmap_refresh = now;
                        spawn_portmap_probe(local_port, self_ip, portmap_tx.clone(), Arc::clone(&portmap_inflight));
                        let _ = cmd_tx.try_send(ControlCommand::ForceReconnect);
                    }
                    let cur_local = tokio::task::spawn_blocking(move || {
                        discover_local_endpoints_dual(local_port, local_port_v6, self_ip)
                    })
                    .await
                    .unwrap_or_default();
                    if cur_local != last_local_eps {
                        println!("Network interface change detected; refreshing endpoints, port map & STUN...");
                        last_local_eps = cur_local;
                        need_stun_reprobe = true;
                        roamed = true;
                        mapped_addr = None;
                        last_portmap_refresh = now;
                        spawn_portmap_probe(local_port, self_ip, portmap_tx.clone(), Arc::clone(&portmap_inflight));
                        let relayed = turn_session.as_ref().map(|t| t.relayed_addr);
                        let next_eps = build_endpoint_list_with_mapped(
                            reflexive_addr,
                            mapped_addr,
                            &last_local_eps,
                            relayed,
                        );
                        if next_eps != local_endpoints {
                            local_endpoints = next_eps;
                            let _ = cmd_tx.try_send(ControlCommand::UpdateEndpoints {
                                endpoints: local_endpoints.clone(),
                                nat_type: local_nat_type.clone(),
                            });
                        }
                    }
                }

                if now.duration_since(last_portmap_refresh) >= PORTMAP_REFRESH_INTERVAL {
                    last_portmap_refresh = now;
                    spawn_portmap_probe(local_port, self_ip, portmap_tx.clone(), Arc::clone(&portmap_inflight));
                }

                if roamed {
                    for ap in peers.values_mut() {
                        ap.tracker.mark_roam(now);
                        ap.maybe_reset_birthday_rounds(now);
                        ap.clear_birthday_socket();
                        if ap.handshake_ok && !ap.use_relay {
                            if let TunnResult::WriteToNetwork(ka) = ap.tunnel.encapsulate(&[], &mut wg_buf) {
                                let _ = send_direct_with_spray(
                                    &udp,
                                    udp6.as_deref(),
                                    ka,
                                    &ap.candidates,
                                    false,
                                )
                                .await;
                                ap.tracker.record_tx(now);
                            }
                        }
                    }
                }

                // 2. Periodically re-probe dual STUN asynchronously (non-blocking).
                if need_stun_reprobe {
                    last_stun_probe = now;
                    stun_primary_res = None;
                    stun_secondary_res = None;
                    pending_stun_primary = if let Some(addr) = primary_stun {
                        let tx = random_stun_tx_id();
                        let req = build_stun_binding_request(tx);
                        if udp.send_to(&req, addr).await.is_ok() { Some(tx) } else { None }
                    } else {
                        None
                    };
                    pending_stun_secondary = if let Some(addr) = secondary_stun {
                        let tx = random_stun_tx_id();
                        let req = build_stun_binding_request(tx);
                        if udp.send_to(&req, addr).await.is_ok() { Some(tx) } else { None }
                    } else {
                        None
                    };
                }

                // QR-02: Evict stale peers only when membership changed (avoiding idle write lock every 250ms).
                let has_stale = {
                    let approved_ids: std::collections::HashSet<&str> = snapshot
                        .iter()
                        .filter(|p| p.approved)
                        .map(|p| p.id.as_str())
                        .collect();
                    peers.keys().any(|id| !approved_ids.contains(id.as_ref()))
                        || last_published_stats.keys().any(|id| !approved_ids.contains(id.as_str()))
                };
                if has_stale {
                    let mut s = state.write().await;
                    evict_stale_peers(
                        &snapshot,
                        &mut peers,
                        &mut wg_index_to_peer,
                        &mut addr_to_peer,
                        &mut relay_addr_to_peer,
                        &mut s.stats,
                    );
                    last_published_stats.retain(|id, _| peers.contains_key(id.as_str()));
                }

                policy.ip_to_peer.clear();
                for p in &snapshot {
                    if !p.approved {
                        continue;
                    }
                    let parsed_eps = parse_endpoints(&p.endpoints);
                    if !peers.contains_key(p.id.as_str()) {
                        let idx = peer_idx;
                        peer_idx = peer_idx.wrapping_add(1).max(1);
                        let tunnel = match PeerTunnel::new_with_rate_limiter(
                            &kp,
                            &p.wg_public_key,
                            idx,
                            Arc::clone(&rate_limiter),
                        ) {
                            Ok(t) => t,
                            Err(e) => {
                                eprintln!("Skipping peer {} due to invalid WireGuard public key: {e}", p.name);
                                continue;
                            }
                        };
                        let pid: Arc<str> = Arc::from(p.id.as_str());
                        wg_index_to_peer.insert(idx, Arc::clone(&pid));
                        if let Some(ra) = parsed_eps.relay {
                            relay_addr_to_peer.insert(ra, Arc::clone(&pid));
                        }
                        peers.insert(
                            pid,
                            ActivePeer {
                                info: p.clone(),
                                tunnel,
                                local_index: idx,
                                endpoint: parsed_eps.direct.first().copied(),
                                relay_peer_addr: parsed_eps.relay,
                                candidates: parsed_eps.direct.clone(),
                                birthday_socket: None,
                                birthday_reader: None,
                                spray_cancel: None,
                                tracker: FallbackTracker::new(now),
                                handshake_ok: false,
                                use_relay: false,
                                last_handshake_attempt: None,
                                last_direct_probe: None,
                                last_birthday_spray: None,
                                last_spray_reset: None,
                                birthday_spray_rounds: 0,
                                relay_tx_bytes: 0,
                                relay_rx_bytes: 0,
                            },
                        );
                    }
                    let (pid_arc, entry) = peers.get_key_value(p.id.as_str()).map(|(k, _)| Arc::clone(k)).zip(peers.get_mut(p.id.as_str())).unwrap();
                    if let Some(pip) = parse_ipv4_prefix_addr(&p.ipv4_cidr) {
                        policy.ip_to_peer.insert(pip, Arc::clone(&pid_arc));
                    }
                    entry.info = p.clone();
                    if !parsed_eps.direct.is_empty() {
                        entry.candidates = parsed_eps.direct;
                        if !entry.handshake_ok || entry.endpoint.is_none() {
                            entry.endpoint = entry.candidates.first().copied();
                        }
                    }
                    if let Some(ra) = parsed_eps.relay {
                        if entry.relay_peer_addr != Some(ra) {
                            entry.relay_peer_addr = Some(ra);
                            relay_addr_to_peer.insert(ra, Arc::clone(&pid_arc));
                        }
                    }

                    // 3. Direct -> Relay liveness downgrade when a direct path goes stale.
                    if entry.handshake_ok
                        && !entry.use_relay
                        && entry.tracker.should_downgrade_to_relay(now, entry.info.online)
                    {
                        if turn_session.is_some() {
                            println!(
                                "Direct path stale for {} — downgrading Direct -> Relay",
                                entry.info.name
                            );
                            entry.use_relay = true;
                            entry.clear_birthday_socket();
                            entry.tracker.mark_turn_requested();
                            if let TunnResult::WriteToNetwork(ka) = entry.tunnel.encapsulate(&[], &mut wg_buf) {
                                let _ = send_relayed(entry, ka, &mut turn_session).await;
                            }
                        } else if !turn_inflight_active(turn_request_inflight_since, now)
                            && last_turn_retry
                                .map(|t| now.duration_since(t) >= TURN_RETRY_COOLDOWN)
                                .unwrap_or(true)
                            && cmd_tx
                                .try_send(ControlCommand::RequestTurn {
                                    reason: "direct_stale".to_string(),
                                    peer_id: Some(entry.info.id.clone()),
                                })
                                .is_ok()
                        {
                            // Keep peer on Direct path while no TURN session exists; just request one on cooldown.
                            turn_request_inflight_since = Some(now);
                            last_turn_retry = Some(now);
                        }
                    }

                    let should_initiate = !entry.handshake_ok
                        && entry
                            .last_handshake_attempt
                            .map(|t| now.duration_since(t) >= Duration::from_secs(3))
                            .unwrap_or(true);
                    let spray_hard_nat = local_nat_type == NatType::Symmetric
                        || entry.info.nat_type == NatType::Symmetric;

                    if entry.tracker.should_request_turn(now, entry.handshake_ok) {
                        entry.tracker.mark_turn_requested();
                        if turn_session.is_none()
                            && !turn_inflight_active(turn_request_inflight_since, now)
                            && last_turn_retry
                                .map(|t| now.duration_since(t) >= TURN_RETRY_COOLDOWN)
                                .unwrap_or(true)
                            && cmd_tx
                                .try_send(ControlCommand::RequestTurn {
                                    reason: "handshake_timeout".to_string(),
                                    peer_id: Some(entry.info.id.clone()),
                                })
                                .is_ok()
                        {
                            turn_request_inflight_since = Some(now);
                            last_turn_retry = Some(now);
                        }
                    }

                    let birthday_due = spray_hard_nat
                        && entry.birthday_spray_rounds < BIRTHDAY_SPRAY_MAX_ROUNDS
                        && entry
                            .last_birthday_spray
                            .map(|t| now.duration_since(t) >= BIRTHDAY_SPRAY_INTERVAL)
                            .unwrap_or(true);

                    if should_initiate {
                        if let TunnResult::WriteToNetwork(init) = entry.tunnel.format_handshake_initiation(&mut wg_buf) {
                            let sent = send_direct_with_spray(
                                &udp,
                                udp6.as_deref(),
                                init,
                                &entry.candidates,
                                spray_hard_nat && !birthday_due,
                            )
                            .await;
                            entry.tunnel.tx_bytes += sent;
                            entry.tracker.record_tx(now);

                            if birthday_due {
                                if let Some(first_wan) = entry
                                    .candidates
                                    .iter()
                                    .copied()
                                    .find(is_globally_routable_spray_target)
                                {
                                    if global_spray_budget.try_acquire(now) {
                                        entry.last_birthday_spray = Some(now);
                                        entry.birthday_spray_rounds += 1;
                                        let cancel_rx = entry.fresh_spray_cancel();
                                        spawn_birthday_spray(
                                            Arc::clone(&udp),
                                            first_wan,
                                            init.to_vec(),
                                            cancel_rx.clone(),
                                        );
                                        if entry.info.nat_type == NatType::Symmetric {
                                            spawn_birthday_source_sockets(
                                                Arc::clone(&pid_arc),
                                                first_wan,
                                                init.to_vec(),
                                                birthday_win_tx.clone(),
                                                Arc::clone(&birthday_sock_sem),
                                                cancel_rx,
                                            );
                                        }
                                    }
                                }
                            }

                            if entry.tracker.path == PathMode::Relay {
                                let _ = send_relayed(entry, init, &mut turn_session).await;
                            }
                            entry.last_handshake_attempt = Some(now);
                        }
                    } else if entry.handshake_ok && entry.use_relay {
                        let probe_due = entry
                            .last_direct_probe
                            .map(|t| now.duration_since(t) >= RELAY_TO_DIRECT_PROBE_INTERVAL)
                            .unwrap_or(true);
                        if probe_due {
                            entry.last_direct_probe = Some(now);
                            if let TunnResult::WriteToNetwork(ka) = entry.tunnel.encapsulate(&[], &mut wg_buf) {
                                let _ = send_direct_with_spray(
                                    &udp,
                                    udp6.as_deref(),
                                    ka,
                                    &entry.candidates,
                                    spray_hard_nat && !birthday_due,
                                )
                                .await;
                                if birthday_due {
                                    if let Some(first_wan) = entry
                                        .candidates
                                        .iter()
                                        .copied()
                                        .find(is_globally_routable_spray_target)
                                    {
                                        if global_spray_budget.try_acquire(now) {
                                            entry.last_birthday_spray = Some(now);
                                            entry.birthday_spray_rounds += 1;
                                            let cancel_rx = entry.fresh_spray_cancel();
                                            spawn_birthday_spray(
                                                Arc::clone(&udp),
                                                first_wan,
                                                ka.to_vec(),
                                                cancel_rx,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        if let TunnResult::WriteToNetwork(data) = entry.tunnel.update_timers(&mut wg_buf) {
                            let _ = send_relayed(entry, data, &mut turn_session).await;
                        }
                    } else if let TunnResult::WriteToNetwork(data) = entry.tunnel.update_timers(&mut wg_buf) {
                        if let Some(addr) = entry.endpoint {
                            let sock = entry.birthday_socket.as_deref().unwrap_or(&udp);
                            if send_udp(sock, udp6.as_deref(), data, addr).await.is_ok() {
                                entry.tunnel.tx_bytes += data.len() as u64;
                                entry.tracker.record_tx(now);
                            }
                        }
                    }
                }

                // Publish stats ONLY when changed (eliminating idle state.write().await every 250ms).
                let stats_changed = peers.len() != last_published_stats.len()
                    || peers.iter().any(|(id, ap)| {
                        last_published_stats
                            .get(id.as_ref())
                            .map(|prev| {
                                prev.path != ap.tracker.path
                                    || prev.tx_bytes != ap.tunnel.tx_bytes
                                    || prev.rx_bytes != ap.tunnel.rx_bytes
                                    || prev.relay_tx_bytes != ap.relay_tx_bytes
                                    || prev.relay_rx_bytes != ap.relay_rx_bytes
                            })
                            .unwrap_or(true)
                    });
                if stats_changed {
                    let mut next_stats = HashMap::with_capacity(peers.len());
                    for (id, ap) in &peers {
                        next_stats.insert(
                            id.to_string(),
                            PeerStats {
                                path: ap.tracker.path.clone(),
                                tx_bytes: ap.tunnel.tx_bytes,
                                rx_bytes: ap.tunnel.rx_bytes,
                                relay_tx_bytes: ap.relay_tx_bytes,
                                relay_rx_bytes: ap.relay_rx_bytes,
                            },
                        );
                    }
                    let mut s = state.write().await;
                    s.stats = next_stats.clone();
                    last_published_stats = next_stats;
                }
            }
            tun_res = tun_read => {
                match tun_res {
                    Ok(n) => {
                        let pkt = &tun_buf[..n];
                        let now = Instant::now();
                        if let Some(meta) = parse_ipv4_meta(pkt) {
                            if meta.is_fragment {
                                continue;
                            }
                            if meta.dst_ip == self_ip {
                                if let Some(reply) = build_local_icmp_echo_reply(pkt, self_ip) {
                                    #[cfg(any(unix, windows))]
                                    if let Some(dev) = async_tun.as_mut() {
                                        use tokio::io::AsyncWriteExt;
                                        let _ = dev.write_all(&reply).await;
                                    }
                                    #[cfg(not(any(unix, windows)))]
                                    let _ = reply;
                                }
                                continue;
                            }
                            let dst_same_mesh = cidr_contains(policy.mesh_net, policy.mesh_prefix, meta.dst_ip);
                            let target_peer_id: Option<Arc<str>> = policy
                                .ip_to_peer
                                .get(&meta.dst_ip)
                                .cloned()
                                .or_else(|| {
                                    if dst_same_mesh {
                                        return None;
                                    }
                                    select_scoped_egress_peer_id(
                                        &policy.egress_routes,
                                        meta.dst_ip,
                                        &policy.self_tags,
                                    )
                                    .or_else(|| policy.active_exit_node.clone())
                                    .and_then(|eid| peers.get_key_value(eid.as_str()).map(|(k, _)| Arc::clone(k)))
                                });
                            if let Some(ref pid) = target_peer_id {
                                let is_mesh_direct = policy.ip_to_peer.contains_key(&meta.dst_ip);
                                if let Some(ap) = peers.get_mut(pid).filter(|ap| {
                                    is_mesh_direct || (ap.info.approved && ap.info.is_exit_node)
                                }) {
                                    if should_accept_outbound_ipv4_sorted(
                                        pkt,
                                        &policy.self_tags,
                                        &ap.info.tags,
                                        &policy.sorted_rules,
                                        &policy.default_action,
                                        Some(&mut conntrack),
                                        now,
                                    ) {
                                        if let TunnResult::WriteToNetwork(wire) = ap.tunnel.encapsulate(pkt, &mut wg_buf) {
                                            if ap.use_relay {
                                                let _ = send_relayed(ap, wire, &mut turn_session).await;
                                            } else if let Some(addr) = ap.endpoint {
                                                let sock = ap.birthday_socket.as_deref().unwrap_or(&udp);
                                                let _ = send_udp(sock, udp6.as_deref(), wire, addr).await;
                                                ap.tracker.record_tx(now);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let now = Instant::now();
                        if last_tun_err_log.map(|t| now.duration_since(t) >= IO_ERROR_LOG_INTERVAL).unwrap_or(true) {
                            eprintln!("TUN read error: {e}");
                            last_tun_err_log = Some(now);
                        }
                        if is_fatal_io_error(&e) {
                            eprintln!("Disabling TUN device after fatal read error: {e}");
                            #[cfg(any(unix, windows))]
                            {
                                async_tun = None;
                            }
                        } else {
                            tokio::time::sleep(IO_ERROR_BACKOFF).await;
                        }
                    }
                }
            }
            turn_frame = turn_read, if has_turn => {
                match turn_frame {
                    Some(raw) => {
                        let now = Instant::now();
                        let decoded = turn_session.as_ref().and_then(|ts| ts.decode_inbound_ref(&raw));
                        if let Some((peer_addr_opt, wire)) = decoded {
                            let wire_len = wire.len() as u64;
                            let cached_id = lookup_relay_candidate_peer_id(
                                peer_addr_opt,
                                wire,
                                &relay_addr_to_peer,
                                &wg_index_to_peer,
                            );
                            let mut handled = false;
                            let try_apply = |ap: &mut ActivePeer,
                                             pid: &Arc<str>,
                                             wg_buf: &mut [u8],
                                             relay_addr_to_peer: &mut HashMap<SocketAddr, Arc<str>>| {
                                let res = ap.tunnel.decapsulate_from(peer_addr_opt.map(|a| a.ip()), wire, wg_buf);
                                match res {
                                    TunnResult::WriteToNetwork(resp) => {
                                        if let Some(pa) = peer_addr_opt {
                                            if ap.relay_peer_addr != Some(pa) {
                                                ap.relay_peer_addr = Some(pa);
                                                relay_addr_to_peer.insert(pa, Arc::clone(pid));
                                            }
                                        }
                                        (true, Some(resp.to_vec()), None)
                                    }
                                    TunnResult::WriteToTunnelV4(plain, _) => {
                                        if let Some(pa) = peer_addr_opt {
                                            if ap.relay_peer_addr != Some(pa) {
                                                ap.relay_peer_addr = Some(pa);
                                                relay_addr_to_peer.insert(pa, Arc::clone(pid));
                                            }
                                        }
                                        (true, None, Some(plain.to_vec()))
                                    }
                                    TunnResult::WriteToTunnelV6(_, _) => (true, None, None),
                                    TunnResult::Done => {
                                        if wire.len() >= 32 && wire[0] == 4 {
                                            ap.tracker.record_relay_rx(now);
                                        }
                                        (false, None, None)
                                    }
                                    TunnResult::Err(_) => (false, None, None),
                                }
                            };

                            type TurnRxOutcome = Option<(Arc<str>, Option<Vec<u8>>, Option<Vec<u8>>)>;
                            let mut matched_outcome: TurnRxOutcome = None;
                            if let Some(ref pid) = cached_id {
                                if let Some(ap) = peers.get_mut(pid) {
                                    let (ok, resp_opt, plain_opt) = try_apply(ap, pid, &mut wg_buf, &mut relay_addr_to_peer);
                                    if ok {
                                        matched_outcome = Some((Arc::clone(pid), resp_opt, plain_opt));
                                        handled = true;
                                    }
                                }
                            }
                            if !handled && is_handshake_initiation(wire) {
                                for (pid, ap) in peers.iter_mut() {
                                    if cached_id.as_deref() == Some(pid.as_ref()) {
                                        continue;
                                    }
                                    let (ok, resp_opt, plain_opt) = try_apply(ap, pid, &mut wg_buf, &mut relay_addr_to_peer);
                                    if ok {
                                        matched_outcome = Some((Arc::clone(pid), resp_opt, plain_opt));
                                        break;
                                    }
                                }
                            }
                            if let Some((pid, resp_opt, plain_opt)) = matched_outcome {
                                if let Some(ap) = peers.get_mut(&pid) {
                                    if let Some(resp) = resp_opt {
                                        if let (Some(ts), Some(target)) = (turn_session.as_mut(), pick_relay_target(ap)) {
                                            if ts.send_to_peer(target, &resp).await.is_ok() {
                                                ap.tunnel.tx_bytes += resp.len() as u64;
                                                ap.relay_tx_bytes += resp.len() as u64;
                                            }
                                        }
                                        ap.tunnel.rx_bytes += wire_len;
                                        ap.relay_rx_bytes += wire_len;
                                        if !ap.handshake_ok {
                                            println!("TURN relayed WireGuard tunnel established with {}", ap.info.name);
                                        }
                                        ap.handshake_ok = true;
                                        ap.use_relay = true;
                                        ap.tracker.mark_turn_requested();
                                        ap.tracker.record_relay_rx(now);
                                    } else if let Some(plain) = plain_opt {
                                        ap.relay_rx_bytes += wire_len;
                                        if !ap.handshake_ok {
                                            println!("TURN relayed WireGuard tunnel established with {}", ap.info.name);
                                        }
                                        ap.handshake_ok = true;
                                        ap.use_relay = true;
                                        ap.tracker.mark_turn_requested();
                                        ap.tracker.record_relay_rx(now);
                                        #[cfg(any(unix, windows))]
                                        if let Some(dev) = async_tun.as_mut() {
                                            if let (Some(peer_ip), Some(self_ip)) =
                                                (parse_ipv4_prefix_addr(&ap.info.ipv4_cidr), policy.self_ip)
                                            {
                                                let is_active_exit = is_allowed_exit_sender(
                                                    &ap.info.id,
                                                    policy.active_exit_node.as_deref(),
                                                    &policy.egress_routes,
                                                );
                                                if should_accept_inbound_ipv4_sorted(
                                                    &plain,
                                                    peer_ip,
                                                    is_active_exit,
                                                    policy.self_is_exit_node,
                                                    self_ip,
                                                    policy.mesh_net,
                                                    policy.mesh_prefix,
                                                    &ap.info.tags,
                                                    &policy.self_tags,
                                                    &policy.sorted_rules,
                                                    &policy.default_action,
                                                    Some(&mut conntrack),
                                                    now,
                                                ) {
                                                    use tokio::io::AsyncWriteExt;
                                                    let _ = dev.write_all(&plain).await;
                                                }
                                            }
                                        }
                                        #[cfg(not(any(unix, windows)))]
                                        let _ = plain;
                                    }
                                }
                            }
                        } else if let Some(ts) = turn_session.as_mut() {
                            let _ = ts.handle_control_frame(&raw).await;
                        }
                    }
                    None => {
                        let now = Instant::now();
                        eprintln!("TURN session disconnected; re-allocating TURN (direct P2P still active).");
                        turn_session = None;
                        let relayed_eps = build_endpoint_list_with_mapped(
                            reflexive_addr,
                            mapped_addr,
                            &last_local_eps,
                            None,
                        );
                        if relayed_eps != local_endpoints {
                            local_endpoints = relayed_eps;
                            let _ = cmd_tx.try_send(ControlCommand::UpdateEndpoints {
                                endpoints: local_endpoints.clone(),
                                nat_type: local_nat_type.clone(),
                            });
                        }
                        let turn_alloc_inflight = turn_alloc_task
                            .lock()
                            .map(|g| g.is_some())
                            .unwrap_or(false);
                        if !turn_alloc_inflight
                            && !turn_inflight_active(turn_request_inflight_since, now)
                            && last_turn_retry
                                .map(|t| now.duration_since(t) >= TURN_RETRY_COOLDOWN)
                                .unwrap_or(true)
                            && cmd_tx
                                .try_send(ControlCommand::RequestTurn {
                                    reason: "turn_disconnected".to_string(),
                                    peer_id: None,
                                })
                                .is_ok()
                        {
                            turn_request_inflight_since = Some(now);
                            last_turn_retry = Some(now);
                        }
                    }
                }
            }
            recv6 = udp6_read => {
                match recv6 {
                    Ok((n, src)) => {
                        let pkt = &recv6_buf[..n];
                        let now = Instant::now();
                        let is_transport_data = n >= 32 && pkt[0] == 4;
                        let cached_id = lookup_candidate_peer_id(src, pkt, &addr_to_peer, &wg_index_to_peer);
                        let mut handled = false;
                        if let Some(ref pid) = cached_id {
                            if let Some(ap) = peers.get_mut(pid) {
                                handled = apply_direct_rx(
                                    ap,
                                    pid,
                                    src,
                                    pkt,
                                    is_transport_data,
                                    now,
                                    &udp,
                                    udp6.as_deref(),
                                    &mut addr_to_peer,
                                    &mut wg_buf,
                                    &mut conntrack,
                                    #[cfg(any(unix, windows))]
                                    &mut async_tun,
                                    &policy,
                                ).await;
                            }
                        }
                        if !handled && is_handshake_initiation(pkt) {
                            let peer_ids: Vec<Arc<str>> = peers.keys().cloned().collect();
                            for pid in peer_ids {
                                if cached_id.as_deref() == Some(pid.as_ref()) {
                                    continue;
                                }
                                if let Some(ap) = peers.get_mut(&pid) {
                                    if apply_direct_rx(
                                        ap,
                                        &pid,
                                        src,
                                        pkt,
                                        is_transport_data,
                                        now,
                                        &udp,
                                        udp6.as_deref(),
                                        &mut addr_to_peer,
                                        &mut wg_buf,
                                        &mut conntrack,
                                        #[cfg(any(unix, windows))]
                                        &mut async_tun,
                                        &policy,
                                    ).await {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let now = Instant::now();
                        if last_udp6_err_log.map(|t| now.duration_since(t) >= IO_ERROR_LOG_INTERVAL).unwrap_or(true) {
                            eprintln!("UDP6 recv error: {e}");
                            last_udp6_err_log = Some(now);
                        }
                        if is_fatal_io_error(&e) {
                            eprintln!("Disabling IPv6 UDP socket after fatal error: {e}");
                            disable_udp6 = true;
                        } else {
                            tokio::time::sleep(IO_ERROR_BACKOFF).await;
                        }
                    }
                }
            }
            recv = udp.recv_from(&mut recv_buf) => {
                match recv {
                    Ok((n, src)) => {
                        let pkt = &recv_buf[..n];
                        let now = Instant::now();

                        // 1. Intercept asynchronous dual-STUN probe responses before WireGuard dispatch,
                        // verifying the response came from the queried STUN server address.
                        let mut handled_stun = false;
                        let mut new_reflexive = false;
                        if Some(src) == primary_stun {
                            if let Some(tx) = pending_stun_primary {
                                if let Some(addr) = parse_stun_binding_response(pkt, &tx) {
                                    pending_stun_primary = None;
                                    stun_primary_res = Some(addr);
                                    if reflexive_addr != Some(addr) {
                                        new_reflexive = true;
                                    }
                                    reflexive_addr = Some(addr);
                                    handled_stun = true;
                                }
                            }
                        }
                        if !handled_stun && Some(src) == secondary_stun {
                            if let Some(tx) = pending_stun_secondary {
                                if let Some(addr) = parse_stun_binding_response(pkt, &tx) {
                                    pending_stun_secondary = None;
                                    stun_secondary_res = Some(addr);
                                    if reflexive_addr.is_none() {
                                        reflexive_addr = Some(addr);
                                        new_reflexive = true;
                                    }
                                    handled_stun = true;
                                }
                            }
                        }
                        if handled_stun {
                            let local_ips: Vec<IpAddr> = last_local_eps
                                .iter()
                                .filter_map(|s| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
                                .filter(|ip| !ip.is_loopback())
                                .collect();
                            let new_nat = classify_nat_type(stun_primary_res, stun_secondary_res, &local_ips);
                            let relayed = turn_session.as_ref().map(|t| t.relayed_addr);
                            let next_eps = build_endpoint_list_with_mapped(
                                reflexive_addr,
                                mapped_addr,
                                &last_local_eps,
                                relayed,
                            );
                            if next_eps != local_endpoints || new_nat != local_nat_type {
                                local_endpoints = next_eps;
                                local_nat_type = new_nat;
                                let _ = cmd_tx.try_send(ControlCommand::UpdateEndpoints {
                                    endpoints: local_endpoints.clone(),
                                    nat_type: local_nat_type.clone(),
                                });
                            }
                            if new_reflexive {
                                for ap in peers.values_mut() {
                                    ap.tracker.mark_roam(now);
                                    ap.maybe_reset_birthday_rounds(now);
                                    if ap.handshake_ok && !ap.use_relay {
                                        if let TunnResult::WriteToNetwork(ka) = ap.tunnel.encapsulate(&[], &mut wg_buf) {
                                            let _ = send_direct_with_spray(
                                                &udp,
                                                udp6.as_deref(),
                                                ka,
                                                &ap.candidates,
                                                false,
                                            )
                                            .await;
                                            ap.tracker.record_tx(now);
                                        }
                                    }
                                }
                            }
                            continue;
                        }

                        // 2. O(1) peer lookup via SocketAddr / WireGuard receiver_index, fallback scan only for handshake initiations.
                        let is_transport_data = n >= 32 && pkt[0] == 4;
                        let cached_id = lookup_candidate_peer_id(src, pkt, &addr_to_peer, &wg_index_to_peer);
                        let mut handled = false;
                        if let Some(ref pid) = cached_id {
                            if let Some(ap) = peers.get_mut(pid) {
                                handled = apply_direct_rx(
                                    ap,
                                    pid,
                                    src,
                                    pkt,
                                    is_transport_data,
                                    now,
                                    &udp,
                                    udp6.as_deref(),
                                    &mut addr_to_peer,
                                    &mut wg_buf,
                                    &mut conntrack,
                                    #[cfg(any(unix, windows))]
                                    &mut async_tun,
                                    &policy,
                                ).await;
                            }
                        }
                        if !handled && is_handshake_initiation(pkt) {
                            let peer_ids: Vec<Arc<str>> = peers.keys().cloned().collect();
                            for pid in peer_ids {
                                if cached_id.as_deref() == Some(pid.as_ref()) {
                                    continue;
                                }
                                if let Some(ap) = peers.get_mut(&pid) {
                                    if apply_direct_rx(
                                        ap,
                                        &pid,
                                        src,
                                        pkt,
                                        is_transport_data,
                                        now,
                                        &udp,
                                        udp6.as_deref(),
                                        &mut addr_to_peer,
                                        &mut wg_buf,
                                        &mut conntrack,
                                        #[cfg(any(unix, windows))]
                                        &mut async_tun,
                                        &policy,
                                    ).await {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let now = Instant::now();
                        if last_udp4_err_log.map(|t| now.duration_since(t) >= IO_ERROR_LOG_INTERVAL).unwrap_or(true) {
                            eprintln!("UDP4 recv error: {e}");
                            last_udp4_err_log = Some(now);
                        }
                        if is_fatal_io_error(&e) {
                            eprintln!("Stopping mesh engine after fatal UDP4 error: {e}");
                            break;
                        }
                        tokio::time::sleep(IO_ERROR_BACKOFF).await;
                    }
                }
            }
        }
        if disable_udp6 {
            udp6 = None;
        }
    }

    // Explicit async cleanup off the Tokio worker pool before returning.
    guard.ctrl_task.abort();
    guard.tunnel_worker_task.abort();
    guard.attest_task.abort();
    if let Ok(mut g) = guard.active_ai_task.lock() {
        if let Some(h) = g.take() {
            h.abort();
        }
    }
    if let Ok(mut g) = guard.turn_alloc_task.lock() {
        if let Some(h) = g.take() {
            h.abort();
        }
    }
    guard.attest_hub.write().await.remove(&guard.network_id);
    drop(peers);
    let op_lock = Arc::clone(&guard.routes_op_lock);
    let active_dns = Arc::clone(&guard.active_dns_state);
    let active_ai = Arc::clone(&guard.active_ai_enabled);
    let active_er = Arc::clone(&guard.active_exit_routes);
    let active_sr = Arc::clone(&guard.active_scoped_routes);
    let active_en = Arc::clone(&guard.active_exit_nat);
    let iface = guard.iface.clone();
    let mc = guard.mesh_cidr.clone();
    let da = guard.dns_addr.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _op = op_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (suffix, dns_enabled) = active_dns
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let ai_enabled = active_ai.lock().map(|g| *g).unwrap_or(false);
        let exit_routes = active_er.lock().ok().and_then(|mut g| g.take());
        let scoped_routes = active_sr
            .lock()
            .map(|mut g| g.drain(..).collect())
            .unwrap_or_default();
        let exit_nat = active_en.lock().ok().and_then(|mut g| g.take());
        run_sync_teardown(
            iface,
            mc,
            da,
            suffix,
            dns_enabled,
            ai_enabled,
            exit_routes,
            scoped_routes,
            exit_nat,
            dry_run,
        );
    })
    .await;
    guard.cleaned_up = true;

    let _ = PathMode::Direct;
    Ok(())
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use wirebeam_core::state::{AccessRule, Protocol};

    fn make_ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, dst_port: u16, flags_frag: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&50000u16.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    #[test]
    fn cryptokey_routing_blocks_spoofed_src_and_wrong_dst() {
        let peer_ip = Ipv4Addr::new(10, 13, 0, 2);
        let self_ip = Ipv4Addr::new(10, 13, 0, 3);
        let ok_pkt = make_ipv4([10, 13, 0, 2], [10, 13, 0, 3], 6, 443, 0);
        let spoof_src = make_ipv4([10, 13, 0, 99], [10, 13, 0, 3], 6, 443, 0);
        let wrong_dst = make_ipv4([10, 13, 0, 2], [10, 13, 0, 50], 6, 443, 0);

        let now = Instant::now();
        assert!(should_accept_inbound_ipv4(&ok_pkt, peer_ip, false, false, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&spoof_src, peer_ip, false, false, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&wrong_dst, peer_ip, false, false, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        // Even an active exit node may forward external IPs, NEVER spoof another mesh peer IP.
        let ext_src = make_ipv4([93, 184, 216, 34], [10, 13, 0, 3], 6, 443, 0);
        assert!(should_accept_inbound_ipv4(&ext_src, peer_ip, true, false, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&spoof_src, peer_ip, true, false, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));

        // Exit-node server accepts internet-bound egress from peer_ip -> 1.1.1.1 only when self_is_exit_node == true,
        // never bounces peer_ip -> another mesh IP, blocks IMDS/loopback/RFC1918, and enforces ACL rules.
        let internet_dst = make_ipv4([10, 13, 0, 2], [1, 1, 1, 1], 6, 443, 0);
        let imds_dst = make_ipv4([10, 13, 0, 2], [169, 254, 169, 254], 6, 80, 0);
        let loopback_dst = make_ipv4([10, 13, 0, 2], [127, 0, 0, 1], 6, 8080, 0);
        let rfc1918_dst = make_ipv4([10, 13, 0, 2], [192, 168, 1, 1], 6, 443, 0);
        let cgnat_dst = make_ipv4([10, 13, 0, 2], [100, 64, 0, 10], 6, 443, 0);
        let bench_dst = make_ipv4([10, 13, 0, 2], [198, 18, 0, 1], 6, 443, 0);
        let reserved_dst = make_ipv4([10, 13, 0, 2], [240, 0, 0, 1], 6, 443, 0);
        assert!(!should_accept_inbound_ipv4(&internet_dst, peer_ip, false, false, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(should_accept_inbound_ipv4(&internet_dst, peer_ip, false, true, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&wrong_dst, peer_ip, false, true, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&imds_dst, peer_ip, false, true, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&loopback_dst, peer_ip, false, true, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&rfc1918_dst, peer_ip, false, true, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&cgnat_dst, peer_ip, false, true, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&bench_dst, peer_ip, false, true, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&reserved_dst, peer_ip, false, true, self_ip, &[], &[], &[], &RuleAction::Allow, None, now));
        let deny_443 = vec![AccessRule {
            id: "deny_443".into(),
            src_tag: "*".into(),
            dst_tag: "*".into(),
            protocol: Protocol::Tcp,
            port_range: "443".into(),
            action: RuleAction::Deny,
            priority: 1,
            enabled: true,
        }];
        assert!(!should_accept_inbound_ipv4(&internet_dst, peer_ip, false, true, self_ip, &[], &[], &deny_443, &RuleAction::Allow, None, now));
    }

    #[test]
    fn exit_node_bypass_uses_turn_server_and_selected_endpoint_only() {
        let ctrl = vec![Ipv4Addr::new(104, 18, 0, 1)];
        let active_ep: SocketAddr = "203.0.113.10:41820".parse().unwrap();
        let turn_srv: SocketAddr = "162.159.192.1:3478".parse().unwrap();
        let bypass = collect_exit_node_bypass_ips(&ctrl, Some(active_ep), Some(turn_srv));
        assert_eq!(
            bypass,
            vec![
                Ipv4Addr::new(104, 18, 0, 1),
                Ipv4Addr::new(203, 0, 113, 10),
                Ipv4Addr::new(162, 159, 192, 1),
            ]
        );
    }

    #[test]
    fn evicts_deleted_and_unapproved_peers_from_all_maps_and_stats() {
        use wirebeam_core::crypto::WirebeamKeypair;
        let local_kp = WirebeamKeypair::generate();
        let p1_kp = WirebeamKeypair::generate();
        let p2_kp = WirebeamKeypair::generate();
        let mk_peer = |id: &str, pubkey: &str, approved: bool| PeerInfo {
            id: id.into(),
            name: id.into(),
            wg_public_key: pubkey.into(),
            ipv4_cidr: "10.13.0.5/32".into(),
            tags: vec![],
            endpoints: vec![],
            nat_type: NatType::Cone,
            online: true,
            approved,
            is_exit_node: false,
            egress_ip: None,
        };
        let now = Instant::now();
        let mut peers = HashMap::new();
        let mut wg_idx = HashMap::new();
        let mut addr_map = HashMap::new();
        let mut relay_map = HashMap::new();
        let mut stats = HashMap::new();
        for (idx, (id, pk)) in [("p_keep", p1_kp.public_base64()), ("p_del", p2_kp.public_base64())]
            .into_iter()
            .enumerate()
        {
            let i = (idx + 1) as u32;
            let pid: Arc<str> = Arc::from(id);
            let info = mk_peer(id, &pk, true);
            peers.insert(
                Arc::clone(&pid),
                ActivePeer {
                    info,
                    tunnel: PeerTunnel::new(&local_kp, &pk, i).unwrap(),
                    local_index: i,
                    endpoint: None,
                    relay_peer_addr: None,
                    candidates: vec![],
                    birthday_socket: None,
                    birthday_reader: None,
                    spray_cancel: None,
                    tracker: FallbackTracker::new(now),
                    handshake_ok: false,
                    use_relay: false,
                    last_handshake_attempt: None,
                    last_direct_probe: None,
                    last_birthday_spray: None,
                    last_spray_reset: None,
                    birthday_spray_rounds: 0,
                    relay_tx_bytes: 0,
                    relay_rx_bytes: 0,
                },
            );
            wg_idx.insert(i, Arc::clone(&pid));
            addr_map.insert(format!("203.0.113.{i}:51820").parse().unwrap(), Arc::clone(&pid));
            relay_map.insert(format!("198.51.100.{i}:3478").parse().unwrap(), pid);
            stats.insert(id.into(), PeerStats::default());
        }
        // Snapshot keeps only p_keep; p_del is completely deleted from snapshot.
        let snapshot = vec![mk_peer("p_keep", &p1_kp.public_base64(), true)];
        evict_stale_peers(&snapshot, &mut peers, &mut wg_idx, &mut addr_map, &mut relay_map, &mut stats);
        assert!(peers.contains_key("p_keep"));
        assert!(!peers.contains_key("p_del"));
        assert_eq!(wg_idx.len(), 1);
        assert_eq!(addr_map.len(), 1);
        assert_eq!(relay_map.len(), 1);
        assert!(stats.contains_key("p_keep"));
        assert!(!stats.contains_key("p_del"));
    }

    #[test]
    fn exit_node_records_conntrack_and_respects_real_mesh_prefix() {
        let now = Instant::now();
        let peer_ip = Ipv4Addr::new(10, 13, 0, 2);
        let self_ip = Ipv4Addr::new(10, 13, 0, 1);
        let deny_all = sort_enabled_rules(&[AccessRule {
            id: "allow_https_out".into(),
            src_tag: "*".into(),
            dst_tag: "*".into(),
            protocol: Protocol::Tcp,
            port_range: "443".into(),
            action: RuleAction::Allow,
            priority: 1,
            enabled: true,
        }]);
        let mut ct = ConntrackTable::new();
        // Peer initiates internet SYN -> 1.1.1.1:443 through exit node under default-deny.
        let mut syn = make_ipv4([10, 13, 0, 2], [1, 1, 1, 1], 6, 443, 0);
        syn.resize(40, 0);
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[20..22].copy_from_slice(&51000u16.to_be_bytes());
        syn[33] = 0x02; // SYN
        assert!(should_accept_inbound_ipv4_sorted(
            &syn,
            peer_ip,
            false,
            true,
            self_ip,
            Ipv4Addr::new(10, 13, 0, 0),
            24,
            &[],
            &[],
            &deny_all,
            &RuleAction::Deny,
            Some(&mut ct),
            now,
        ));
        // Return SYN-ACK from 1.1.1.1:443 -> peer:51000 passes via conntrack despite default-deny.
        let mut syn_ack = make_ipv4([1, 1, 1, 1], [10, 13, 0, 2], 6, 51000, 0);
        syn_ack.resize(40, 0);
        syn_ack[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn_ack[20..22].copy_from_slice(&443u16.to_be_bytes());
        syn_ack[33] = 0x12; // SYN-ACK
        assert!(should_accept_outbound_ipv4_sorted(
            &syn_ack,
            &[],
            &[],
            &deny_all,
            &RuleAction::Deny,
            Some(&mut ct),
            now,
        ));

        // On a /24 mesh (10.13.0.0/24), an active exit node may forward 10.13.1.50? No (still RFC1918),
        // test with a public /24 mesh vs adjacent public /24!
        let adj_src = make_ipv4([198, 51, 101, 5], [198, 51, 100, 2], 6, 443, 0);
        assert!(should_accept_inbound_ipv4_sorted(
            &adj_src,
            Ipv4Addr::new(198, 51, 100, 1),
            true,
            false,
            Ipv4Addr::new(198, 51, 100, 2),
            Ipv4Addr::new(198, 51, 100, 0),
            24,
            &[],
            &[],
            &[],
            &RuleAction::Allow,
            None,
            now,
        ));
        // Inside the same /24, spoofing is still blocked.
        let same_24_spoof = make_ipv4([198, 51, 100, 99], [198, 51, 100, 2], 6, 443, 0);
        assert!(!should_accept_inbound_ipv4_sorted(
            &same_24_spoof,
            Ipv4Addr::new(198, 51, 100, 1),
            true,
            false,
            Ipv4Addr::new(198, 51, 100, 2),
            Ipv4Addr::new(198, 51, 100, 0),
            24,
            &[],
            &[],
            &[],
            &RuleAction::Allow,
            None,
            now,
        ));
    }

    #[test]
    fn turn_inflight_expires_and_spray_budget_enforced() {
        let now = Instant::now();
        assert!(!turn_inflight_active(None, now));
        assert!(turn_inflight_active(Some(now - Duration::from_secs(5)), now));
        assert!(!turn_inflight_active(Some(now - TURN_REQUEST_TIMEOUT), now));

        let mut budget = GlobalSprayBudget::new();
        for _ in 0..GLOBAL_BIRTHDAY_MAX_SPRAYS {
            assert!(budget.try_acquire(now));
        }
        assert!(!budget.try_acquire(now));
        assert!(budget.try_acquire(now + GLOBAL_BIRTHDAY_SPRAY_WINDOW));

        assert!(!is_globally_routable_spray_target(&"10.0.0.1:41820".parse().unwrap()));
        assert!(!is_globally_routable_spray_target(&"100.64.0.1:41820".parse().unwrap()));
        assert!(!is_globally_routable_spray_target(&"169.254.1.1:41820".parse().unwrap()));
        assert!(!is_globally_routable_spray_target(&"224.0.0.1:41820".parse().unwrap()));
        assert!(is_globally_routable_spray_target(&"1.1.1.1:41820".parse().unwrap()));
    }

    #[test]
    fn scoped_egress_longest_prefix_and_return_sender() {
        let routes = vec![
            EgressRoute {
                id: "r1".into(),
                cidr: "54.0.0.0/8".into(),
                exit_node_id: "exit_broad".into(),
                label: "broad".into(),
                src_tag: "*".into(),
                enabled: true,
            },
            EgressRoute {
                id: "r2".into(),
                cidr: "54.12.34.0/24".into(),
                exit_node_id: "exit_narrow".into(),
                label: "narrow".into(),
                src_tag: "prod".into(),
                enabled: true,
            },
            EgressRoute {
                id: "r3".into(),
                cidr: "54.12.34.5/32".into(),
                exit_node_id: "exit_disabled".into(),
                label: "disabled".into(),
                src_tag: "*".into(),
                enabled: false,
            },
        ];

        let prod_tags = vec!["prod".to_string()];
        let dev_tags = vec!["dev".to_string()];
        assert_eq!(
            select_scoped_egress_peer_id(&routes, Ipv4Addr::new(54, 12, 34, 5), &prod_tags).as_deref(),
            Some("exit_narrow")
        );
        // dev node does NOT match r2 (src_tag="prod"), so falls back to r1 (src_tag="*")
        assert_eq!(
            select_scoped_egress_peer_id(&routes, Ipv4Addr::new(54, 12, 34, 5), &dev_tags).as_deref(),
            Some("exit_broad")
        );
        assert_eq!(
            select_scoped_egress_peer_id(&routes, Ipv4Addr::new(54, 99, 1, 1), &[]).as_deref(),
            Some("exit_broad")
        );
        assert_eq!(
            select_scoped_egress_peer_id(&routes, Ipv4Addr::new(8, 8, 8, 8), &prod_tags),
            None
        );

        assert!(is_allowed_exit_sender("exit_narrow", None, &routes));
        assert!(!is_allowed_exit_sender("exit_disabled", None, &routes));
        assert!(!is_allowed_exit_sender("regular_peer", None, &routes));
        assert!(is_allowed_exit_sender("full_exit", Some("full_exit"), &routes));
    }

    #[test]
    fn bidirectional_conntrack_allows_syn_ack_under_default_deny() {
        let now = Instant::now();
        let dev_ip = Ipv4Addr::new(10, 13, 0, 2);
        let prod_ip = Ipv4Addr::new(10, 13, 0, 3);
        let dev_tags = vec!["dev".to_string()];
        let prod_tags = vec!["prod".to_string()];
        let rules = vec![
            AccessRule {
                id: "allow_pg".into(),
                src_tag: "dev".into(),
                dst_tag: "prod".into(),
                protocol: Protocol::Tcp,
                port_range: "5432".into(),
                action: RuleAction::Allow,
                priority: 10,
                enabled: true,
            },
            AccessRule {
                id: "deny_all".into(),
                src_tag: "*".into(),
                dst_tag: "*".into(),
                protocol: Protocol::Any,
                port_range: "*".into(),
                action: RuleAction::Deny,
                priority: 999,
                enabled: true,
            },
        ];

        let mut ct = ConntrackTable::new();
        // dev:51234 -> prod:5432 (inbound SYN allowed on prod)
        let mut syn = make_ipv4([10, 13, 0, 2], [10, 13, 0, 3], 6, 5432, 0);
        syn.resize(40, 0);
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[20..22].copy_from_slice(&51234u16.to_be_bytes());
        syn[33] = 0x02; // SYN
        assert!(should_accept_inbound_ipv4(&syn, dev_ip, false, false, prod_ip, &dev_tags, &prod_tags, &rules, &RuleAction::Allow, Some(&mut ct), now));

        // prod:5432 -> dev:51234 (outbound SYN-ACK reply allowed via bidirectional conntrack despite deny_all)
        let mut syn_ack = make_ipv4([10, 13, 0, 3], [10, 13, 0, 2], 6, 51234, 0);
        syn_ack.resize(40, 0);
        syn_ack[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn_ack[20..22].copy_from_slice(&5432u16.to_be_bytes());
        syn_ack[33] = 0x12; // SYN-ACK
        assert!(should_accept_outbound_ipv4(&syn_ack, &prod_tags, &dev_tags, &rules, &RuleAction::Allow, Some(&mut ct), now));

        // Unsolicited outbound prod:55555 -> dev:80 is still denied
        let mut unsol = make_ipv4([10, 13, 0, 3], [10, 13, 0, 2], 6, 80, 0);
        unsol[20..22].copy_from_slice(&55555u16.to_be_bytes());
        assert!(!should_accept_outbound_ipv4(&unsol, &prod_tags, &dev_tags, &rules, &RuleAction::Allow, Some(&mut ct), now));
    }

    #[test]
    fn drops_fragmented_ipv4_and_enforces_self_tags_acl() {
        let peer_ip = Ipv4Addr::new(10, 13, 0, 2);
        let self_ip = Ipv4Addr::new(10, 13, 0, 3);
        let rules = vec![AccessRule {
            id: "r_deny_db".into(),
            src_tag: "contractor".into(),
            dst_tag: "prod".into(),
            protocol: Protocol::Tcp,
            port_range: "5432".into(),
            action: RuleAction::Deny,
            priority: 10,
            enabled: true,
        }];

        let pkt_pg = make_ipv4([10, 13, 0, 2], [10, 13, 0, 3], 6, 5432, 0);
        let pkt_https = make_ipv4([10, 13, 0, 2], [10, 13, 0, 3], 6, 443, 0);
        let pkt_frag = make_ipv4([10, 13, 0, 2], [10, 13, 0, 3], 6, 5432, 0x2000);

        let src_tags = vec!["contractor".to_string()];
        let dst_tags = vec!["prod".to_string()];
        let now = Instant::now();

        assert!(!should_accept_inbound_ipv4(&pkt_pg, peer_ip, false, false, self_ip, &src_tags, &dst_tags, &rules, &RuleAction::Allow, None, now));
        assert!(should_accept_inbound_ipv4(&pkt_https, peer_ip, false, false, self_ip, &src_tags, &dst_tags, &rules, &RuleAction::Allow, None, now));
        assert!(!should_accept_inbound_ipv4(&pkt_frag, peer_ip, false, false, self_ip, &src_tags, &dst_tags, &rules, &RuleAction::Allow, None, now));

        // Stateful conntrack allows return traffic from peer:5432 -> self:50000 when we initiated it.
        let mut ct = ConntrackTable::new();
        ct.record_outbound(self_ip, peer_ip, Protocol::Tcp, Some(50000), Some(5432), now);
        // Reply swaps src/dst ports: peer:5432 -> self:50000 with valid TCP header & ACK flag (CL-12 fail-closed check).
        let mut reply = make_ipv4([10, 13, 0, 2], [10, 13, 0, 3], 6, 50000, 0);
        reply.resize(40, 0);
        reply[2..4].copy_from_slice(&40u16.to_be_bytes());
        reply[20..22].copy_from_slice(&5432u16.to_be_bytes());
        reply[33] = 0x10; // ACK
        let deny_all = vec![AccessRule {
            id: "r_deny_all".into(),
            src_tag: "*".into(),
            dst_tag: "*".into(),
            protocol: Protocol::Any,
            port_range: "*".into(),
            action: RuleAction::Deny,
            priority: 100,
            enabled: true,
        }];
        assert!(should_accept_inbound_ipv4(&reply, peer_ip, false, false, self_ip, &src_tags, &dst_tags, &deny_all, &RuleAction::Allow, Some(&mut ct), now));
        assert!(!should_accept_inbound_ipv4(&pkt_pg, peer_ip, false, false, self_ip, &src_tags, &dst_tags, &deny_all, &RuleAction::Allow, Some(&mut ct), now));
    }

    #[test]
    fn local_icmp_echo_reply_swaps_ips_and_checksums() {
        let self_ip = Ipv4Addr::new(10, 13, 0, 3);
        let mut req = vec![0u8; 36]; // 20-byte IPv4 + 8-byte ICMP header + 8-byte payload
        req[0] = 0x45; // v4, IHL=5 (20 bytes)
        req[2..4].copy_from_slice(&36u16.to_be_bytes());
        req[8] = 64; // TTL
        req[9] = 1; // ICMP
        req[12..16].copy_from_slice(&[10, 13, 0, 3]);
        req[16..20].copy_from_slice(&[10, 13, 0, 3]);
        let ip_sum = internet_checksum(&req[..20]);
        req[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        req[20] = 8; // Echo Request
        req[21] = 0; // code 0
        req[24..26].copy_from_slice(&0x1234u16.to_be_bytes()); // id
        req[26..28].copy_from_slice(&1u16.to_be_bytes()); // seq
        req[28..36].copy_from_slice(b"wirebeam");
        let icmp_sum = internet_checksum(&req[20..]);
        req[22..24].copy_from_slice(&icmp_sum.to_be_bytes());

        let reply = build_local_icmp_echo_reply(&req, self_ip).expect("should build echo reply");
        assert_eq!(reply.len(), 36);
        assert_eq!(reply[12..16], [10, 13, 0, 3]);
        assert_eq!(reply[16..20], [10, 13, 0, 3]);
        assert_eq!(reply[20], 0); // Echo Reply
        assert_eq!(reply[21], 0);
        assert_eq!(&reply[28..36], b"wirebeam");
        assert_eq!(internet_checksum(&reply[..20]), 0);
        assert_eq!(internet_checksum(&reply[20..]), 0);

        // Non-self destination ignored.
        assert!(build_local_icmp_echo_reply(&req, Ipv4Addr::new(10, 13, 0, 4)).is_none());

        // Non-ICMP ignored.
        let mut tcp = req.clone();
        tcp[9] = 6;
        assert!(build_local_icmp_echo_reply(&tcp, self_ip).is_none());

        // Non-echo-request ICMP ignored.
        let mut already_reply = req.clone();
        already_reply[20] = 0;
        assert!(build_local_icmp_echo_reply(&already_reply, self_ip).is_none());
    }
}
