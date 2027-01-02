use crate::state::{NatType, PathMode};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use rand::Rng;
use tokio::net::UdpSocket;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_SUCCESS: u16 = 0x0101;
pub const TURN_ALLOCATE_REQUEST: u16 = 0x0003;
pub const TURN_CREATE_PERMISSION_REQUEST: u16 = 0x0008;
pub const TURN_CHANNEL_BIND_REQUEST: u16 = 0x0009;
pub const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
pub const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
pub const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Automatic TURN fallback threshold when direct WireGuard handshake does not complete.
pub const HANDSHAKE_TIMEOUT_FOR_TURN: Duration = Duration::from_secs(3);

/// Prefix tagging TURN-relayed addresses inside the endpoint list so peers never confuse
/// them with direct UDP candidates.
pub const RELAY_ENDPOINT_PREFIX: &str = "relay:";

/// Number of random target ports sprayed for birthday-paradox symmetric NAT traversal.
pub const BIRTHDAY_SPRAY_COUNT: usize = 256;

/// Sequential port radius tried around a peer's observed WAN port before random ports.
pub const SEQUENTIAL_SPRAY_RADIUS: u16 = 8;

/// Direct -> Relay downgrade threshold when outbound traffic is unacknowledged.
pub const DIRECT_ACTIVE_LIVENESS_TIMEOUT: Duration = Duration::from_secs(6);

/// Direct -> Relay downgrade threshold when a direct tunnel receives no packets/keepalives.
pub const DIRECT_IDLE_LIVENESS_TIMEOUT: Duration = Duration::from_secs(35);

/// Grace period after a network roam before downgrading a silent direct peer to relay.
pub const ROAM_DIRECT_GRACE: Duration = Duration::from_secs(3);

/// Parsed endpoint list separating direct UDP candidates from an optional tagged relay address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedEndpoints {
    pub direct: Vec<SocketAddr>,
    pub relay: Option<SocketAddr>,
}

/// Parses endpoint strings, separating `relay:<addr>` entries from direct UDP candidates.
pub fn parse_endpoints(raw: &[String]) -> ParsedEndpoints {
    let mut out = ParsedEndpoints::default();
    for entry in raw {
        let s = entry.trim();
        if let Some(rel_str) = s.strip_prefix(RELAY_ENDPOINT_PREFIX) {
            if let Ok(addr) = rel_str.trim().parse::<SocketAddr>() {
                if addr.port() > 0 && !addr.ip().is_unspecified() && out.relay.is_none() {
                    out.relay = Some(addr);
                }
            }
        } else if let Ok(addr) = s.parse::<SocketAddr>() {
            if addr.port() > 0 && !addr.ip().is_unspecified() && !out.direct.contains(&addr) {
                out.direct.push(addr);
            }
        }
    }
    out
}

/// Generates a random 12-byte RFC 5389 STUN transaction ID.
pub fn random_stun_tx_id() -> [u8; 12] {
    rand::random()
}

/// Builds a 20-byte RFC 5389 STUN Binding Request.
pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut buf = [0u8; 20];
    buf[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    buf[2..4].copy_from_slice(&0u16.to_be_bytes());
    buf[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    buf[8..20].copy_from_slice(&tx_id);
    buf
}

fn push_attr(out: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    out.extend(std::iter::repeat_n(0u8, pad));
}

fn encode_xor_addr(addr: SocketAddr, tx_id: &[u8; 12]) -> Vec<u8> {
    let mut v = Vec::new();
    let cookie_b = STUN_MAGIC_COOKIE.to_be_bytes();
    let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(ip) => {
            v.push(0);
            v.push(0x01);
            v.extend_from_slice(&xport.to_be_bytes());
            let octets = ip.octets();
            for (o, cb) in octets.iter().zip(cookie_b.iter()) {
                v.push(o ^ cb);
            }
        }
        IpAddr::V6(ip) => {
            v.push(0);
            v.push(0x02);
            v.extend_from_slice(&xport.to_be_bytes());
            let octets = ip.octets();
            for (o, cb) in octets[..4].iter().zip(cookie_b.iter()) {
                v.push(o ^ cb);
            }
            for (o, tb) in octets[4..16].iter().zip(tx_id.iter()) {
                v.push(o ^ tb);
            }
        }
    }
    v
}

/// Builds an RFC 5766 TURN Allocate Request (UDP transport = 17).
pub fn build_turn_allocate_request(tx_id: [u8; 12]) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attr(&mut attrs, ATTR_REQUESTED_TRANSPORT, &[17, 0, 0, 0]);
    let mut msg = Vec::with_capacity(20 + attrs.len());
    msg.extend_from_slice(&TURN_ALLOCATE_REQUEST.to_be_bytes());
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(&tx_id);
    msg.extend_from_slice(&attrs);
    msg
}

/// Builds an RFC 5766 TURN CreatePermission Request for a peer address.
pub fn build_turn_create_permission(tx_id: [u8; 12], peer: SocketAddr) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attr(&mut attrs, ATTR_XOR_PEER_ADDRESS, &encode_xor_addr(peer, &tx_id));
    let mut msg = Vec::with_capacity(20 + attrs.len());
    msg.extend_from_slice(&TURN_CREATE_PERMISSION_REQUEST.to_be_bytes());
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(&tx_id);
    msg.extend_from_slice(&attrs);
    msg
}

/// Builds an RFC 5766 TURN ChannelBind Request (`channel` must be in 0x4000..=0x7FFF).
pub fn build_turn_channel_bind(tx_id: [u8; 12], channel: u16, peer: SocketAddr) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attr(&mut attrs, ATTR_CHANNEL_NUMBER, &[
        (channel >> 8) as u8,
        (channel & 0xff) as u8,
        0,
        0,
    ]);
    push_attr(&mut attrs, ATTR_XOR_PEER_ADDRESS, &encode_xor_addr(peer, &tx_id));
    let mut msg = Vec::with_capacity(20 + attrs.len());
    msg.extend_from_slice(&TURN_CHANNEL_BIND_REQUEST.to_be_bytes());
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(&tx_id);
    msg.extend_from_slice(&attrs);
    msg
}

/// Frames opaque WireGuard ciphertext inside a TURN ChannelData message (4-byte header).
/// Returns `None` if `payload.len() > u16::MAX`.
pub fn try_encode_channel_data(channel: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(payload.len()).ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// Frames opaque WireGuard ciphertext inside a TURN ChannelData message (4-byte header).
/// Panics if `payload.len() > u16::MAX` (use `try_encode_channel_data` for fallible framing).
pub fn encode_channel_data(channel: u16, payload: &[u8]) -> Vec<u8> {
    try_encode_channel_data(channel, payload)
        .expect("TURN ChannelData payload exceeds u16::MAX (65535 bytes)")
}

/// Decodes a TURN ChannelData message into `(channel_number, payload)`.
pub fn decode_channel_data(buf: &[u8]) -> Option<(u16, &[u8])> {
    if buf.len() < 4 {
        return None;
    }
    let ch = u16::from_be_bytes([buf[0], buf[1]]);
    if !(0x4000..=0x7fff).contains(&ch) {
        return None;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return None;
    }
    Some((ch, &buf[4..4 + len]))
}

/// Sends a STUN Binding Request over `sock` to discover our public reflexive UDP endpoint.
/// Ignores replies whose source `SocketAddr` does not match `stun_addr`.
pub async fn discover_reflexive_endpoint(sock: &UdpSocket, stun_addr: SocketAddr) -> Option<SocketAddr> {
    let tx_id: [u8; 12] = rand::random();
    let req = build_stun_binding_request(tx_id);
    sock.send_to(&req, stun_addr).await.ok()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buf = [0u8; 1500];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let (n, src) = tokio::time::timeout(remaining, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        if src != stun_addr {
            continue;
        }
        if let Some(addr) = parse_stun_binding_response(&buf[..n], &tx_id) {
            return Some(addr);
        }
    }
}

fn is_mesh_ip(ip: Ipv4Addr, self_mesh_ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip == self_mesh_ip {
        return true;
    }
    // Exclude Wirebeam default mesh CIDR (10.13.0.0/16) and CGNAT TUN range (100.64.0.0/10)
    (o[0] == 10 && o[1] == 13) || (o[0] == 100 && (o[1] & 0xC0) == 64)
}

fn is_private_lan_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 192 && o[1] == 168)
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
}

/// Returns true for virtual, container, or VPN tunnel interfaces that must not be advertised
/// as physical LAN/direct endpoints (prevents hairpinning Wirebeam inside Tailscale, Docker, etc.).
pub fn is_virtual_or_vpn_iface(name: &str) -> bool {
    let lc = name.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "utun",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "wirebeam",
        "docker",
        "br-",
        "veth",
        "cni",
        "flannel",
        "kube",
        "virbr",
        "vmnet",
        "awdl",
        "llw",
        "anpi",
        "bridge",
    ];
    PREFIXES.iter().any(|p| lc.starts_with(p))
}

/// Returns true for IPv6 addresses unsuitable as direct underlay endpoints
/// (loopback, unspecified, multicast, link-local, and Tailscale ULA `fd7a:115c:a1e0::/48`).
pub fn is_excluded_v6(ip: std::net::Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xFFC0) == 0xFE80
        || (s[0] == 0xFD7A && s[1] == 0x115C && s[2] == 0xA1E0)
}

/// Enumerates non-TUN local LAN IPv4 and global/ULA IPv6 interface endpoints using separate
/// bound ports for IPv4 and IPv6 sockets. IPv6 addresses are omitted when `local_port_v6` is `None`.
pub fn discover_local_endpoints_dual(
    local_port_v4: u16,
    local_port_v6: Option<u16>,
    self_mesh_ip: Ipv4Addr,
) -> Vec<String> {
    let mut lan_v4 = Vec::new();
    let mut pub_v4 = Vec::new();
    let mut v6 = Vec::new();

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() || is_virtual_or_vpn_iface(&iface.name) {
                continue;
            }
            match iface.ip() {
                IpAddr::V4(ip) => {
                    if ip.is_loopback()
                        || ip.is_unspecified()
                        || ip.is_link_local()
                        || ip.is_multicast()
                        || ip.is_broadcast()
                        || is_mesh_ip(ip, self_mesh_ip)
                    {
                        continue;
                    }
                    if is_private_lan_v4(ip) {
                        lan_v4.push(ip);
                    } else {
                        pub_v4.push(ip);
                    }
                }
                IpAddr::V6(ip) => {
                    if local_port_v6.is_none() || is_excluded_v6(ip) {
                        continue;
                    }
                    v6.push(ip);
                }
            }
        }
    }

    lan_v4.sort();
    lan_v4.dedup();
    pub_v4.sort();
    pub_v4.dedup();
    v6.sort();
    v6.dedup();

    let mut out = Vec::new();
    for ip in lan_v4 {
        out.push(SocketAddr::new(IpAddr::V4(ip), local_port_v4).to_string());
    }
    for ip in pub_v4 {
        out.push(SocketAddr::new(IpAddr::V4(ip), local_port_v4).to_string());
    }
    if let Some(p6) = local_port_v6 {
        for ip in v6 {
            out.push(SocketAddr::new(IpAddr::V6(ip), p6).to_string());
        }
    }
    out.push(format!("127.0.0.1:{local_port_v4}"));
    out
}

/// Enumerates non-TUN local LAN IPv4 and global/ULA IPv6 interface endpoints so peers
/// on the same Wi-Fi/office LAN connect directly instead of hairpinning through a router or relay.
/// Orders private LAN IPv4s first, then public IPv4s, then IPv6s, then loopback last.
pub fn discover_local_endpoints(local_port: u16, self_mesh_ip: Ipv4Addr) -> Vec<String> {
    discover_local_endpoints_dual(local_port, Some(local_port), self_mesh_ip)
}

/// Builds a deduplicated endpoint list ordering reflexive public IP first,
/// optional UPnP/NAT-PMP/PCP mapped address, local LAN/IPv6 interfaces,
/// loopback, and optional tagged `relay:` TURN address last.
pub fn build_endpoint_list_with_mapped(
    reflexive: Option<SocketAddr>,
    mapped: Option<SocketAddr>,
    local_eps: &[String],
    relayed: Option<SocketAddr>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    if let Some(r) = reflexive {
        push_unique(r.to_string());
    }
    if let Some(m) = mapped {
        push_unique(m.to_string());
    }
    for ep in local_eps {
        push_unique(ep.clone());
    }
    if let Some(rel) = relayed {
        push_unique(format!("{RELAY_ENDPOINT_PREFIX}{rel}"));
    }
    out
}

/// Builds a deduplicated endpoint list ordering reflexive public IP first,
/// followed by local LAN/IPv6 interfaces, and optional tagged `relay:` TURN address last.
pub fn build_endpoint_list(
    reflexive: Option<SocketAddr>,
    local_eps: &[String],
    relayed: Option<SocketAddr>,
) -> Vec<String> {
    build_endpoint_list_with_mapped(reflexive, None, local_eps, relayed)
}

/// Classifies NAT behavior using responses from two independent STUN servers.
pub fn classify_nat_type(
    primary: Option<SocketAddr>,
    secondary: Option<SocketAddr>,
    local_ips: &[IpAddr],
) -> NatType {
    if let Some(p) = primary {
        if local_ips.contains(&p.ip()) {
            return NatType::Open;
        }
    }
    match (primary, secondary) {
        (Some(a), Some(b)) => {
            if a == b {
                NatType::Cone
            } else {
                NatType::Symmetric
            }
        }
        (Some(_), None) | (None, Some(_)) => NatType::Cone,
        (None, None) => NatType::Unknown,
    }
}

/// Runs dual-STUN NAT discovery plus local LAN/IPv6 interface enumeration.
pub async fn probe_nat_and_endpoints(
    sock: &UdpSocket,
    local_port: u16,
    self_mesh_ip: Ipv4Addr,
    primary_stun: Option<SocketAddr>,
    secondary_stun: Option<SocketAddr>,
) -> (Vec<String>, NatType, Option<SocketAddr>) {
    let local_eps = discover_local_endpoints(local_port, self_mesh_ip);
    let local_ips: Vec<IpAddr> = local_eps
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .filter(|ip| !ip.is_loopback())
        .collect();

    let tx_primary: Option<[u8; 12]> = match primary_stun {
        Some(addr) => {
            let tx: [u8; 12] = rand::random();
            let req = build_stun_binding_request(tx);
            if sock.send_to(&req, addr).await.is_ok() {
                Some(tx)
            } else {
                None
            }
        }
        None => None,
    };
    let tx_secondary: Option<[u8; 12]> = match secondary_stun {
        Some(addr) => {
            let tx: [u8; 12] = rand::random();
            let req = build_stun_binding_request(tx);
            if sock.send_to(&req, addr).await.is_ok() {
                Some(tx)
            } else {
                None
            }
        }
        None => None,
    };

    let mut primary_res = None;
    let mut secondary_res = None;
    if tx_primary.is_some() || tx_secondary.is_some() {
        let deadline = Instant::now() + Duration::from_millis(1800);
        let mut buf = [0u8; 1500];
        loop {
            let got_all = (tx_primary.is_none() || primary_res.is_some())
                && (tx_secondary.is_none() || secondary_res.is_some());
            if got_all {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, src))) => {
                    if let (Some(tx), Some(expected)) = (tx_primary, primary_stun) {
                        if primary_res.is_none() && src == expected {
                            if let Some(addr) = parse_stun_binding_response(&buf[..n], &tx) {
                                primary_res = Some(addr);
                                continue;
                            }
                        }
                    }
                    if let (Some(tx), Some(expected)) = (tx_secondary, secondary_stun) {
                        if secondary_res.is_none() && src == expected {
                            if let Some(addr) = parse_stun_binding_response(&buf[..n], &tx) {
                                secondary_res = Some(addr);
                            }
                        }
                    }
                }
                _ => break,
            }
        }
    }

    let nat = classify_nat_type(primary_res, secondary_res, &local_ips);
    let reflexive = primary_res.or(secondary_res);
    let endpoints = build_endpoint_list(reflexive, &local_eps, None);
    (endpoints, nat, reflexive)
}

/// Generates nearby UDP ports around `base` for sequential symmetric/hard-NAT port spraying.
pub fn hard_nat_spray_targets(base: SocketAddr, radius: u16) -> Vec<SocketAddr> {
    if base.ip().is_loopback() || base.ip().is_unspecified() || base.port() == 0 || radius == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity((radius as usize) * 2);
    for delta in 1..=radius {
        if let Some(up) = base.port().checked_add(delta) {
            out.push(SocketAddr::new(base.ip(), up));
        }
        if let Some(down) = base.port().checked_sub(delta) {
            if down > 0 {
                out.push(SocketAddr::new(base.ip(), down));
            }
        }
    }
    out
}

/// Generates sequential nearby ports followed by `random_count` unique random ports in
/// `1024..=65535` for birthday-paradox symmetric NAT traversal.
pub fn birthday_spray_targets(
    base: SocketAddr,
    random_count: usize,
    sequential_radius: u16,
) -> Vec<SocketAddr> {
    if base.ip().is_loopback() || base.ip().is_unspecified() || base.port() == 0 {
        return Vec::new();
    }
    let mut out = hard_nat_spray_targets(base, sequential_radius);
    let mut used: HashSet<u16> = out.iter().map(|a| a.port()).collect();
    used.insert(base.port());

    let max_possible = (65535u16 - 1024 + 1) as usize;
    let target_random = random_count.min(max_possible.saturating_sub(used.len()));
    let mut rng = rand::thread_rng();
    let mut added = 0usize;
    while added < target_random {
        let port: u16 = rng.gen_range(1024..=65535);
        if used.insert(port) {
            out.push(SocketAddr::new(base.ip(), port));
            added += 1;
        }
    }
    out
}

/// Parses an RFC 5389 STUN Binding Success response and extracts XOR-MAPPED-ADDRESS.
pub fn parse_stun_binding_response(buf: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != STUN_BINDING_SUCCESS || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    if &buf[8..20] != expected_tx_id || buf.len() < 20 + msg_len {
        return None;
    }

    let mut offset = 20;
    let end = 20 + msg_len;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            return None;
        }
        if attr_type == ATTR_XOR_MAPPED_ADDRESS && attr_len >= 8 {
            let family = buf[offset + 1];
            let port_xor = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
            let port = port_xor ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == 0x01 {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                let ip = Ipv4Addr::new(
                    buf[offset + 4] ^ cookie_bytes[0],
                    buf[offset + 5] ^ cookie_bytes[1],
                    buf[offset + 6] ^ cookie_bytes[2],
                    buf[offset + 7] ^ cookie_bytes[3],
                );
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && attr_len >= 20 {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(expected_tx_id);
                let mut ip_bytes = [0u8; 16];
                for i in 0..16 {
                    ip_bytes[i] = buf[offset + 4 + i] ^ mask[i];
                }
                return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), port));
            }
        }
        offset += (attr_len + 3) & !3;
    }
    None
}

/// Tracks direct vs. TURN relay fallback and bidirectional liveness per peer.
#[derive(Debug, Clone)]
pub struct FallbackTracker {
    pub started_at: Instant,
    pub path: PathMode,
    pub turn_requested: bool,
    pub last_rx_at: Option<Instant>,
    pub last_direct_rx_at: Option<Instant>,
    pub last_tx_at: Option<Instant>,
    pub roam_started_at: Option<Instant>,
}

impl FallbackTracker {
    pub fn new(now: Instant) -> Self {
        Self {
            started_at: now,
            path: PathMode::Connecting,
            turn_requested: false,
            last_rx_at: None,
            last_direct_rx_at: None,
            last_tx_at: None,
            roam_started_at: None,
        }
    }

    pub fn should_request_turn(&self, now: Instant, handshake_succeeded: bool) -> bool {
        !handshake_succeeded
            && !self.turn_requested
            && now.duration_since(self.started_at) >= HANDSHAKE_TIMEOUT_FOR_TURN
    }

    pub fn mark_turn_requested(&mut self) {
        self.turn_requested = true;
        self.path = PathMode::Relay;
    }

    pub fn mark_direct(&mut self) {
        self.path = PathMode::Direct;
        self.turn_requested = false;
    }

    pub fn record_direct_rx(&mut self, now: Instant) {
        self.last_rx_at = Some(now);
        self.last_direct_rx_at = Some(now);
        self.roam_started_at = None;
        self.path = PathMode::Direct;
        self.turn_requested = false;
    }

    pub fn record_relay_rx(&mut self, now: Instant) {
        self.last_rx_at = Some(now);
    }

    pub fn record_tx(&mut self, now: Instant) {
        self.last_tx_at = Some(now);
    }

    pub fn mark_roam(&mut self, now: Instant) {
        if self.path == PathMode::Direct {
            self.roam_started_at = Some(now);
        }
    }

    /// Returns `true` when an established direct path appears dead and should downgrade to relay.
    pub fn should_downgrade_to_relay(&self, now: Instant, peer_online: bool) -> bool {
        if self.path != PathMode::Direct || !peer_online {
            return false;
        }
        if let Some(roam_at) = self.roam_started_at {
            let direct_after_roam = self.last_direct_rx_at.map(|rx| rx >= roam_at).unwrap_or(false);
            if !direct_after_roam && now.duration_since(roam_at) >= ROAM_DIRECT_GRACE {
                return true;
            }
        }
        if let Some(tx_at) = self.last_tx_at {
            let acked = self.last_direct_rx_at.map(|rx| rx >= tx_at).unwrap_or(false);
            if !acked && now.duration_since(tx_at) >= DIRECT_ACTIVE_LIVENESS_TIMEOUT {
                return true;
            }
        }
        if let Some(rx_at) = self.last_direct_rx_at {
            if now.duration_since(rx_at) >= DIRECT_IDLE_LIVENESS_TIMEOUT {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_xor_mapped_ipv4_roundtrip() {
        let tx_id = [1u8; 12];
        let req = build_stun_binding_request(tx_id);
        assert_eq!(req.len(), 20);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());

        let ip = Ipv4Addr::new(203, 0, 113, 5).octets();
        let port: u16 = 41820;
        let cookie_b = STUN_MAGIC_COOKIE.to_be_bytes();
        let mut resp = vec![0u8; 32];
        resp[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        resp[2..4].copy_from_slice(&12u16.to_be_bytes());
        resp[4..8].copy_from_slice(&cookie_b);
        resp[8..20].copy_from_slice(&tx_id);
        resp[20..22].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp[22..24].copy_from_slice(&8u16.to_be_bytes());
        resp[24] = 0;
        resp[25] = 0x01;
        resp[26..28].copy_from_slice(&(port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)).to_be_bytes());
        for i in 0..4 {
            resp[28 + i] = ip[i] ^ cookie_b[i];
        }

        let addr = parse_stun_binding_response(&resp, &tx_id).unwrap();
        assert_eq!(addr, "203.0.113.5:41820".parse().unwrap());
    }

    #[test]
    fn turn_framing_roundtrip() {
        let tx_id = [7u8; 12];
        let peer: SocketAddr = "198.51.100.12:41820".parse().unwrap();
        let alloc = build_turn_allocate_request(tx_id);
        assert_eq!(u16::from_be_bytes([alloc[0], alloc[1]]), TURN_ALLOCATE_REQUEST);

        let perm = build_turn_create_permission(tx_id, peer);
        assert_eq!(u16::from_be_bytes([perm[0], perm[1]]), TURN_CREATE_PERMISSION_REQUEST);

        let bind = build_turn_channel_bind(tx_id, 0x4001, peer);
        assert_eq!(u16::from_be_bytes([bind[0], bind[1]]), TURN_CHANNEL_BIND_REQUEST);

        let wire = encode_channel_data(0x4001, b"wg-ciphertext");
        let (ch, data) = decode_channel_data(&wire).unwrap();
        assert_eq!(ch, 0x4001);
        assert_eq!(data, b"wg-ciphertext");
    }

    #[test]
    fn fallback_triggers_after_three_seconds() {
        let start = Instant::now();
        let mut tracker = FallbackTracker::new(start);
        assert!(!tracker.should_request_turn(start + Duration::from_secs(2), false));
        assert!(tracker.should_request_turn(start + Duration::from_secs(3), false));
        assert!(!tracker.should_request_turn(start + Duration::from_secs(5), true));
        tracker.mark_turn_requested();
        assert_eq!(tracker.path, PathMode::Relay);
        tracker.mark_direct();
        assert_eq!(tracker.path, PathMode::Direct);
    }

    #[test]
    fn classifies_nat_types_from_dual_stun() {
        let local: Vec<IpAddr> = vec!["192.168.1.10".parse().unwrap()];
        let pub_a: SocketAddr = "203.0.113.1:41820".parse().unwrap();
        let pub_b: SocketAddr = "203.0.113.1:49999".parse().unwrap();
        let open_addr: SocketAddr = "192.168.1.10:41820".parse().unwrap();

        assert_eq!(classify_nat_type(Some(open_addr), Some(open_addr), &local), NatType::Open);
        assert_eq!(classify_nat_type(Some(pub_a), Some(pub_a), &local), NatType::Cone);
        assert_eq!(classify_nat_type(Some(pub_a), Some(pub_b), &local), NatType::Symmetric);
        assert_eq!(classify_nat_type(Some(pub_a), None, &local), NatType::Cone);
        assert_eq!(classify_nat_type(None, None, &local), NatType::Unknown);
    }

    #[test]
    fn discovers_valid_local_endpoints_excluding_mesh_ip() {
        let mesh_ip = Ipv4Addr::new(10, 13, 0, 2);
        let eps = discover_local_endpoints(41820, mesh_ip);
        assert!(!eps.is_empty());
        assert!(eps.contains(&"127.0.0.1:41820".to_string()));
        for ep in &eps {
            let addr: SocketAddr = ep.parse().expect("valid SocketAddr");
            assert_eq!(addr.port(), 41820);
            assert_ne!(addr.ip(), IpAddr::V4(mesh_ip));
        }
    }

    #[test]
    fn generates_hard_nat_spray_targets() {
        let base: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let targets = hard_nat_spray_targets(base, 4);
        assert_eq!(targets.len(), 8);
        assert!(!targets.contains(&base));
        assert!(targets.contains(&"198.51.100.7:40004".parse().unwrap()));
        assert!(targets.contains(&"198.51.100.7:39996".parse().unwrap()));

        let edge: SocketAddr = "198.51.100.7:2".parse().unwrap();
        let edge_targets = hard_nat_spray_targets(edge, 3);
        assert!(!edge_targets.iter().any(|a| a.port() == 0));

        let loopback: SocketAddr = "127.0.0.1:41820".parse().unwrap();
        assert!(hard_nat_spray_targets(loopback, 4).is_empty());
    }

    #[test]
    fn parses_tagged_relay_and_direct_endpoints() {
        let raw = vec![
            "203.0.113.5:41820".to_string(),
            "192.168.1.10:41820".to_string(),
            "relay:198.51.100.9:51001".to_string(),
            "0.0.0.0:41820".to_string(),
            "relay:0.0.0.0:51002".to_string(),
        ];
        let parsed = parse_endpoints(&raw);
        assert_eq!(parsed.direct.len(), 2);
        assert_eq!(parsed.direct[0], "203.0.113.5:41820".parse().unwrap());
        assert_eq!(parsed.direct[1], "192.168.1.10:41820".parse().unwrap());
        assert_eq!(parsed.relay, Some("198.51.100.9:51001".parse().unwrap()));

        let built = build_endpoint_list_with_mapped(
            Some("203.0.113.5:41820".parse().unwrap()),
            Some("203.0.113.5:41821".parse().unwrap()),
            &["192.168.1.10:41820".to_string()],
            Some("198.51.100.9:51001".parse().unwrap()),
        );
        assert!(built.contains(&"relay:198.51.100.9:51001".to_string()));
        assert!(built.contains(&"203.0.113.5:41821".to_string()));
    }

    #[test]
    fn generates_unique_birthday_spray_targets() {
        let base: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let targets = birthday_spray_targets(base, BIRTHDAY_SPRAY_COUNT, SEQUENTIAL_SPRAY_RADIUS);
        assert_eq!(targets.len(), BIRTHDAY_SPRAY_COUNT + (SEQUENTIAL_SPRAY_RADIUS as usize) * 2);
        assert!(!targets.contains(&base));
        let unique: HashSet<SocketAddr> = targets.iter().copied().collect();
        assert_eq!(unique.len(), targets.len());
        assert!(targets.contains(&"198.51.100.7:40008".parse().unwrap()));
        assert!(targets.contains(&"198.51.100.7:39992".parse().unwrap()));
        assert!(birthday_spray_targets("127.0.0.1:41820".parse().unwrap(), 256, 8).is_empty());
    }

    #[test]
    fn fallback_tracker_downgrades_direct_to_relay_on_staleness() {
        let start = Instant::now();
        let mut t = FallbackTracker::new(start);
        t.record_direct_rx(start);
        assert!(!t.should_downgrade_to_relay(start + Duration::from_secs(10), true));

        // Active outbound traffic without reply triggers downgrade after 6s
        t.record_tx(start + Duration::from_secs(1));
        assert!(!t.should_downgrade_to_relay(start + Duration::from_secs(6), true));
        assert!(t.should_downgrade_to_relay(start + Duration::from_secs(7), true));
        // Offline peer suppresses downgrade
        assert!(!t.should_downgrade_to_relay(start + Duration::from_secs(7), false));

        // Recovery via direct RX clears downgrade condition
        t.record_direct_rx(start + Duration::from_secs(8));
        assert!(!t.should_downgrade_to_relay(start + Duration::from_secs(10), true));

        // Idle timeout triggers after 35s with no direct RX
        assert!(!t.should_downgrade_to_relay(start + Duration::from_secs(42), true));
        assert!(t.should_downgrade_to_relay(start + Duration::from_secs(43), true));

        // Roam grace period triggers after 3s with no post-roam direct RX
        t.record_direct_rx(start + Duration::from_secs(50));
        t.mark_roam(start + Duration::from_secs(51));
        assert!(!t.should_downgrade_to_relay(start + Duration::from_secs(53), true));
        assert!(t.should_downgrade_to_relay(start + Duration::from_secs(54), true));
    }

    #[test]
    fn excludes_virtual_vpn_ifaces_and_tailscale_ipv6() {
        for bad in ["utun4", "tun0", "tap0", "wg0", "tailscale0", "wirebeam0", "docker0", "br-abc123", "veth1234", "awdl0"] {
            assert!(is_virtual_or_vpn_iface(bad), "expected excluded iface: {bad}");
        }
        for good in ["en0", "eth0", "ens3", "wlan0", "Ethernet"] {
            assert!(!is_virtual_or_vpn_iface(good), "expected allowed iface: {good}");
        }
        assert!(is_excluded_v6("fd7a:115c:a1e0::5001:d506".parse().unwrap()));
        assert!(is_excluded_v6("fd7a:115c:a1e0::8a37:400e".parse().unwrap()));
        assert!(is_excluded_v6("fe80::1".parse().unwrap()));
        assert!(!is_excluded_v6("2604:a880:4:1d0::d7cc:5000".parse().unwrap()));
    }

    #[test]
    fn encodes_xor_addr_ipv6_with_transaction_id_and_guards_channel_data_len() {
        let tx_id: [u8; 12] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc];
        let ip: Ipv6Addr = "2001:db8:1234:5678:9abc:def0:1357:2468".parse().unwrap();
        let peer = SocketAddr::new(IpAddr::V6(ip), 41820);
        let encoded = encode_xor_addr(peer, &tx_id);
        assert_eq!(encoded.len(), 20);
        assert_eq!(encoded[1], 0x02);
        // Bytes 4..8 XORed with magic cookie, bytes 8..20 XORed with tx_id.
        let orig = ip.octets();
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        for i in 0..4 {
            assert_eq!(encoded[4 + i], orig[i] ^ cookie[i]);
        }
        for i in 0..12 {
            assert_eq!(encoded[8 + i], orig[4 + i] ^ tx_id[i]);
        }

        // Oversized payload (> u16::MAX) returns None instead of truncating.
        let big = vec![0u8; (u16::MAX as usize) + 1];
        assert!(try_encode_channel_data(0x4001, &big).is_none());
        assert!(try_encode_channel_data(0x4001, b"ok").is_some());
    }

    #[tokio::test]
    async fn discover_reflexive_endpoint_ignores_spoofed_source() {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let real_stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let spoofer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let real_addr = real_stun.local_addr().unwrap();
        let client_addr = client.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, src) = real_stun.recv_from(&mut buf).await.unwrap();
            let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
            // Send spoofed reply from wrong source first.
            let make_resp = |ip: Ipv4Addr, port: u16| {
                let mut r = vec![0u8; 32];
                r[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
                r[2..4].copy_from_slice(&12u16.to_be_bytes());
                r[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                r[8..20].copy_from_slice(&tx_id);
                r[20..22].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
                r[22..24].copy_from_slice(&8u16.to_be_bytes());
                r[24..32].copy_from_slice(&encode_xor_addr(SocketAddr::new(IpAddr::V4(ip), port), &tx_id));
                r
            };
            assert!(n >= 20);
            spoofer.send_to(&make_resp(Ipv4Addr::new(198, 51, 100, 99), 1111), client_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            real_stun.send_to(&make_resp(Ipv4Addr::new(203, 0, 113, 7), 41820), src).await.unwrap();
        });

        let got = discover_reflexive_endpoint(&client, real_addr).await.unwrap();
        assert_eq!(got, "203.0.113.7:41820".parse().unwrap());
        srv.await.unwrap();
    }
}
