use crate::ice::{
    build_turn_allocate_request, build_turn_channel_bind, build_turn_create_permission,
    decode_channel_data, try_encode_channel_data, ATTR_XOR_PEER_ADDRESS, STUN_MAGIC_COOKIE,
};
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use sha1::Sha1;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use zeroize::Zeroize;

pub const TURN_ALLOCATE_SUCCESS: u16 = 0x0103;
pub const TURN_ALLOCATE_ERROR: u16 = 0x0113;
pub const TURN_REFRESH_REQUEST: u16 = 0x0004;
pub const TURN_REFRESH_SUCCESS: u16 = 0x0104;
pub const TURN_CREATE_PERMISSION_SUCCESS: u16 = 0x0108;
pub const TURN_CHANNEL_BIND_SUCCESS: u16 = 0x0109;
pub const TURN_DATA_INDICATION: u16 = 0x0017;

pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_LIFETIME: u16 = 0x000D;
pub const ATTR_DATA: u16 = 0x0013;
pub const ATTR_REALM: u16 = 0x0014;
pub const ATTR_NONCE: u16 = 0x0015;
pub const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
pub const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;

const CHANNEL_BIND_REFRESH_INTERVAL: Duration = Duration::from_secs(8 * 60);
const CHANNEL_BIND_EXPIRY_INTERVAL: Duration = Duration::from_secs(12 * 60);
const PENDING_TX_TIMEOUT: Duration = Duration::from_secs(60);
const REFRESH_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_LIFETIME_SECS: u32 = 600;
const DEFAULT_CREDENTIAL_TTL_SECS: u64 = 3600;
const UDP_ALLOC_TIMEOUT: Duration = Duration::from_millis(2500);
const STREAM_ALLOC_TIMEOUT: Duration = Duration::from_secs(3);

fn cached_tls_connector() -> Result<TlsConnector, String> {
    static CONNECTOR: OnceLock<Result<TlsConnector, String>> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
            Ok(TlsConnector::from(Arc::new(tls_cfg)))
        })
        .clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnTransportKind {
    Udp,
    Tls,
    Tcp,
}

impl std::fmt::Display for TurnTransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TurnTransportKind::Udp => write!(f, "UDP"),
            TurnTransportKind::Tls => write!(f, "TLS"),
            TurnTransportKind::Tcp => write!(f, "TCP"),
        }
    }
}

/// Extracts all `host:port` candidates suitable for UDP TURN allocation from ICE server URLs.
/// Orders explicit `transport=udp` entries before unspecified-transport `turn:` entries.
pub fn parse_turn_udp_urls(urls: &[String]) -> Vec<String> {
    let mut explicit_udp: Vec<String> = Vec::new();
    let mut unspecified: Vec<String> = Vec::new();
    for raw in urls {
        let lower = raw.trim().to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("turn:") else {
            continue;
        };
        if rest.contains("transport=tcp") {
            continue;
        }
        let hp = extract_host_port(rest, 3478);
        if rest.contains("transport=udp") {
            if !explicit_udp.contains(&hp) {
                explicit_udp.push(hp);
            }
        } else if !unspecified.contains(&hp) {
            unspecified.push(hp);
        }
    }
    for hp in unspecified {
        if !explicit_udp.contains(&hp) {
            explicit_udp.push(hp);
        }
    }
    explicit_udp
}

/// Extracts the first `host:port` string suitable for UDP TURN allocation from ICE server URLs.
/// Prefers `turn:` URLs with `transport=udp` (or no transport param).
pub fn parse_turn_udp_url(urls: &[String]) -> Option<String> {
    parse_turn_udp_urls(urls).into_iter().next()
}

fn split_host_and_port(after_scheme: &str, default_port: u16) -> (String, u16) {
    let host_part = after_scheme.split('?').next().unwrap_or(after_scheme).trim();
    if host_part.starts_with('[') {
        if let Some(idx) = host_part.find("]:") {
            let host = host_part[1..idx].to_string();
            let port = host_part[idx + 2..].parse::<u16>().unwrap_or(default_port);
            return (host, port);
        }
        let host = host_part.trim_start_matches('[').trim_end_matches(']').to_string();
        (host, default_port)
    } else if let Some((h, p_str)) = host_part.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            (h.to_string(), port)
        } else {
            (host_part.to_string(), default_port)
        }
    } else {
        (host_part.to_string(), default_port)
    }
}

/// Extracts `(host, port)` candidates for TURN-over-TLS (`turns:`).
/// Orders port `443` first so firewalls blocking 3478/5349 succeed immediately.
/// If a `turns:<host>:5349` entry is present without `<host>:443`, also synthesizes `(host, 443)`.
pub fn parse_turn_tls_urls(urls: &[String]) -> Vec<(String, u16)> {
    let mut raw_candidates: Vec<(String, u16)> = Vec::new();
    for raw in urls {
        let lower = raw.trim().to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("turns:") else {
            continue;
        };
        let (host, port) = split_host_and_port(rest, 5349);
        if host.is_empty() {
            continue;
        }
        let pair = (host, port);
        if !raw_candidates.contains(&pair) {
            raw_candidates.push(pair);
        }
    }

    // If a host appears on 5349 without an explicit 443 entry, try 443 first.
    let mut extra_443: Vec<(String, u16)> = Vec::new();
    for (host, port) in &raw_candidates {
        if *port == 5349 && !raw_candidates.iter().any(|(h, p)| h == host && *p == 443) {
            let synth = (host.clone(), 443);
            if !extra_443.contains(&synth) {
                extra_443.push(synth);
            }
        }
    }

    let mut out = Vec::with_capacity(raw_candidates.len() + extra_443.len());
    for pair in extra_443 {
        out.push(pair);
    }
    for pair in &raw_candidates {
        if pair.1 == 443 && !out.contains(pair) {
            out.push(pair.clone());
        }
    }
    for pair in raw_candidates {
        if pair.1 != 443 && !out.contains(&pair) {
            out.push(pair);
        }
    }
    out
}

/// Extracts `(host, port)` candidates for plain TURN-over-TCP (`turn:*?transport=tcp`).
pub fn parse_turn_tcp_urls(urls: &[String]) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    for raw in urls {
        let lower = raw.trim().to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("turn:") else {
            continue;
        };
        if !rest.contains("transport=tcp") {
            continue;
        }
        let (host, port) = split_host_and_port(rest, 3478);
        if !host.is_empty() {
            let pair = (host, port);
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
    }
    out
}

fn extract_host_port(after_scheme: &str, default_port: u16) -> String {
    let host_part = after_scheme.split('?').next().unwrap_or(after_scheme).trim();
    if host_part.starts_with('[') {
        if host_part.contains("]:") {
            host_part.to_string()
        } else {
            format!("{host_part}:{default_port}")
        }
    } else if host_part.contains(':') {
        host_part.to_string()
    } else {
        format!("{host_part}:{default_port}")
    }
}

/// Encodes a TURN ChannelData frame padded to a 4-byte boundary as required by RFC 5766 §11.5
/// for stream transports (TCP / TLS). Returns `None` if `payload.len() > u16::MAX`.
pub fn try_encode_channel_data_padded(channel: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(payload.len()).ok()?;
    let pad = (4 - (payload.len() % 4)) % 4;
    let mut out = Vec::with_capacity(4 + payload.len() + pad);
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out.extend(std::iter::repeat_n(0u8, pad));
    Some(out)
}

/// Encodes a TURN ChannelData frame padded to a 4-byte boundary as required by RFC 5766 §11.5
/// for stream transports (TCP / TLS). Panics if `payload.len() > u16::MAX`.
pub fn encode_channel_data_padded(channel: u16, payload: &[u8]) -> Vec<u8> {
    try_encode_channel_data_padded(channel, payload)
        .expect("TURN ChannelData payload exceeds u16::MAX (65535 bytes)")
}

/// Reads a single RFC 5766 §11.5 framed STUN or ChannelData message from a TCP/TLS stream.
pub async fn read_turn_stream_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut hdr = [0u8; 4];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("TURN stream header read failed: {e}"))?;
    let first_two_bits = hdr[0] & 0xC0;
    if first_two_bits == 0x00 {
        // STUN message: 20-byte header + msg_len body
        let msg_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        if msg_len > 65_500 {
            return Err(format!("TURN stream STUN frame too large: {msg_len}"));
        }
        let mut buf = vec![0u8; 20 + msg_len];
        buf[..4].copy_from_slice(&hdr);
        reader
            .read_exact(&mut buf[4..])
            .await
            .map_err(|e| format!("TURN stream STUN body read failed: {e}"))?;
        Ok(buf)
    } else if first_two_bits == 0x40 {
        // ChannelData: 4-byte header + len bytes + pad to 4-byte boundary
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let pad = (4 - (len % 4)) % 4;
        let mut buf = vec![0u8; 4 + len + pad];
        buf[..4].copy_from_slice(&hdr);
        if len + pad > 0 {
            reader
                .read_exact(&mut buf[4..])
                .await
                .map_err(|e| format!("TURN stream ChannelData body read failed: {e}"))?;
        }
        Ok(buf)
    } else {
        Err(format!("Invalid TURN stream frame prefix: 0x{:02x}", hdr[0]))
    }
}

/// Computes the RFC 5389 long-term credential key: `MD5(username ":" realm ":" password)`.
pub fn compute_long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(format!("{username}:{realm}:{password}").as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn push_attr(out: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    out.extend(std::iter::repeat_n(0u8, pad));
}

/// Updates the STUN header length to include the 24-byte MESSAGE-INTEGRITY attribute,
/// computes `HMAC-SHA1(key, msg)`, and appends `ATTR_MESSAGE_INTEGRITY`.
pub fn append_message_integrity(msg: &mut Vec<u8>, key: &[u8; 16]) {
    let body_len = (msg.len() - 20 + 24) as u16;
    msg[2..4].copy_from_slice(&body_len.to_be_bytes());
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    let sig = mac.finalize().into_bytes();
    msg.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
    msg.extend_from_slice(&20u16.to_be_bytes());
    msg.extend_from_slice(&sig);
}

/// Verifies an RFC 5389 `MESSAGE-INTEGRITY` HMAC-SHA1 attribute using constant-time comparison.
/// Adjusts the header length per RFC 5389 §15.4 so trailing `FINGERPRINT` attributes are allowed.
pub fn verify_message_integrity(buf: &[u8], key: &[u8; 16]) -> bool {
    if buf.len() < 20 {
        return false;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if (msg_type & 0xC000) != 0 {
        return false;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE || buf.len() < 20 + msg_len {
        return false;
    }
    let mut offset = 20usize;
    let end = 20 + msg_len;
    while offset + 4 <= end {
        let mi_start = offset;
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            return false;
        }
        if attr_type == ATTR_MESSAGE_INTEGRITY {
            if attr_len != 20 {
                return false;
            }
            let adjusted_len = (mi_start - 20 + 24) as u16;
            let mut mac = match Hmac::<Sha1>::new_from_slice(key) {
                Ok(m) => m,
                Err(_) => return false,
            };
            mac.update(&buf[0..2]);
            mac.update(&adjusted_len.to_be_bytes());
            mac.update(&buf[4..mi_start]);
            return mac.verify_slice(&buf[offset..offset + 20]).is_ok();
        }
        offset += (attr_len + 3) & !3;
    }
    false
}

/// Zero-copy parser for `TURN_DATA_INDICATION` returning `(xor_peer_addr, data_slice)`.
fn parse_data_indication_ref(buf: &[u8]) -> Option<(Option<SocketAddr>, &[u8])> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != TURN_DATA_INDICATION {
        return None;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE || buf.len() < 20 + msg_len {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);
    let mut xor_peer = None;
    let mut data_slice = None;
    let mut offset = 20usize;
    let end = 20 + msg_len;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            return None;
        }
        let val = &buf[offset..offset + attr_len];
        match attr_type {
            ATTR_XOR_PEER_ADDRESS => xor_peer = decode_xor_addr(val, &tx_id),
            ATTR_DATA => data_slice = Some(val),
            _ => {}
        }
        offset += (attr_len + 3) & !3;
    }
    data_slice.map(|d| (xor_peer, d))
}

#[derive(Debug, Default)]
pub struct ParsedStunMessage {
    pub msg_type: u16,
    pub tx_id: [u8; 12],
    pub realm: Option<String>,
    pub nonce: Option<String>,
    pub lifetime: Option<u32>,
    pub xor_relayed_addr: Option<SocketAddr>,
    pub xor_peer_addr: Option<SocketAddr>,
    pub error_code: Option<u16>,
    pub data: Option<Vec<u8>>,
}

fn decode_xor_addr(value: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if value.len() < 8 {
        return None;
    }
    let family = value[1];
    let port_xor = u16::from_be_bytes([value[2], value[3]]);
    let port = port_xor ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    if family == 0x01 {
        let cookie_b = STUN_MAGIC_COOKIE.to_be_bytes();
        let ip = Ipv4Addr::new(
            value[4] ^ cookie_b[0],
            value[5] ^ cookie_b[1],
            value[6] ^ cookie_b[2],
            value[7] ^ cookie_b[3],
        );
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    } else if family == 0x02 && value.len() >= 20 {
        let mut mask = [0u8; 16];
        mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        mask[4..16].copy_from_slice(tx_id);
        let mut ip_bytes = [0u8; 16];
        for i in 0..16 {
            ip_bytes[i] = value[4 + i] ^ mask[i];
        }
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), port))
    } else {
        None
    }
}

/// Parses a STUN/TURN response or indication frame into structured attributes.
pub fn parse_stun_response(buf: &[u8]) -> Option<ParsedStunMessage> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if (msg_type & 0xC000) != 0 {
        return None;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE || buf.len() < 20 + msg_len {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);

    let mut out = ParsedStunMessage {
        msg_type,
        tx_id,
        ..Default::default()
    };

    let mut offset = 20;
    let end = 20 + msg_len;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            return None;
        }
        let val = &buf[offset..offset + attr_len];
        match attr_type {
            ATTR_REALM => out.realm = String::from_utf8(val.to_vec()).ok(),
            ATTR_NONCE => out.nonce = String::from_utf8(val.to_vec()).ok(),
            ATTR_LIFETIME if attr_len >= 4 => {
                out.lifetime = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            ATTR_XOR_RELAYED_ADDRESS => out.xor_relayed_addr = decode_xor_addr(val, &tx_id),
            ATTR_XOR_PEER_ADDRESS => out.xor_peer_addr = decode_xor_addr(val, &tx_id),
            ATTR_ERROR_CODE if attr_len >= 4 => {
                let class = (val[2] & 0x07) as u16;
                let number = val[3] as u16;
                out.error_code = Some(class * 100 + number);
            }
            ATTR_DATA => out.data = Some(val.to_vec()),
            _ => {}
        }
        offset += (attr_len + 3) & !3;
    }
    Some(out)
}

fn append_auth_attrs(msg: &mut Vec<u8>, username: &str, realm: &str, nonce: &str, key: &[u8; 16]) {
    let mut attrs = Vec::new();
    push_attr(&mut attrs, ATTR_USERNAME, username.as_bytes());
    push_attr(&mut attrs, ATTR_REALM, realm.as_bytes());
    push_attr(&mut attrs, ATTR_NONCE, nonce.as_bytes());
    msg.extend_from_slice(&attrs);
    append_message_integrity(msg, key);
}

fn build_refresh_request(
    tx_id: [u8; 12],
    lifetime: u32,
    username: &str,
    realm: &str,
    nonce: &str,
    key: &[u8; 16],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(&TURN_REFRESH_REQUEST.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(&tx_id);
    push_attr(&mut msg, ATTR_LIFETIME, &lifetime.to_be_bytes());
    append_auth_attrs(&mut msg, username, realm, nonce, key);
    msg
}

enum TurnWriter {
    Udp(Arc<UdpSocket>, SocketAddr),
    Stream(mpsc::Sender<Vec<u8>>),
}

enum PendingTurnOp {
    Refresh { retries: u8 },
    CreatePermission { peer_addr: SocketAddr, retries: u8 },
    ChannelBind { channel: u16, peer_addr: SocketAddr, retries: u8 },
}

/// Active RFC 5766 TURN allocation using 4-byte `ChannelData` framing over UDP, TLS (443/5349),
/// or TCP. Routes encrypted WireGuard ciphertext directly through the nearest edge PoP.
pub struct TurnSession {
    pub transport_kind: TurnTransportKind,
    pub server_addr: SocketAddr,
    pub relayed_addr: SocketAddr,
    pub username: String,
    pub realm: String,
    pub nonce: String,
    pub key: [u8; 16],
    pub lifetime_secs: u32,
    pub last_refresh: Instant,
    last_refresh_sent: Option<Instant>,
    pub allocated_at: Instant,
    pub credential_ttl_secs: u64,
    writer: TurnWriter,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    tasks: Vec<JoinHandle<()>>,
    next_channel: u16,
    peer_channels: HashMap<SocketAddr, (u16, Instant)>,
    channel_peers: HashMap<u16, SocketAddr>,
    pending_txs: HashMap<[u8; 12], (PendingTurnOp, Instant)>,
}

impl Drop for TurnSession {
    fn drop(&mut self) {
        self.key.zeroize();
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl TurnSession {
    /// Allocates a TURN relay trying transports in order:
    /// 1. UDP TURN (fastest, lowest overhead; tries all UDP URLs)
    /// 2. TLS TURN (`turns:`, preferring port `443` before `5349`)
    /// 3. Plain TCP TURN (`turn:*?transport=tcp`)
    pub async fn allocate(
        urls: &[String],
        username: String,
        credential: String,
    ) -> Result<Self, String> {
        let mut errors = Vec::new();

        // 1. UDP TURN (try all candidates)
        for host_port in parse_turn_udp_urls(urls) {
            match Self::allocate_udp(&host_port, username.clone(), credential.clone()).await {
                Ok(s) => return Ok(s),
                Err(e) => errors.push(format!("UDP({host_port}): {e}")),
            }
        }

        // 2. TLS TURN (port 443 prioritized before 5349)
        for (host, port) in parse_turn_tls_urls(urls) {
            match Self::allocate_tls(&host, port, username.clone(), credential.clone()).await {
                Ok(s) => return Ok(s),
                Err(e) => errors.push(format!("TLS({host}:{port}): {e}")),
            }
        }

        // 3. Plain TCP TURN
        for (host, port) in parse_turn_tcp_urls(urls) {
            match Self::allocate_tcp(&host, port, username.clone(), credential.clone()).await {
                Ok(s) => return Ok(s),
                Err(e) => errors.push(format!("TCP({host}:{port}): {e}")),
            }
        }

        if errors.is_empty() {
            Err("No usable TURN URLs provided in credentials.".to_string())
        } else {
            Err(format!("All TURN transports failed: {}", errors.join("; ")))
        }
    }

    async fn allocate_udp(
        host_port: &str,
        username: String,
        credential: String,
    ) -> Result<Self, String> {
        let mut addrs = tokio::time::timeout(DNS_LOOKUP_TIMEOUT, tokio::net::lookup_host(host_port))
            .await
            .map_err(|_| format!("DNS lookup timed out for TURN host '{host_port}'"))?
            .map_err(|e| format!("Failed to resolve TURN host '{host_port}': {e}"))?;
        let server_addr = addrs
            .next()
            .ok_or_else(|| format!("TURN host '{host_port}' resolved to no addresses."))?;

        let bind_addr = if server_addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let socket = Arc::new(
            UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| format!("Failed to bind TURN UDP socket: {e}"))?,
        );

        let tx1: [u8; 12] = rand::random();
        let req1 = build_turn_allocate_request(tx1);
        socket
            .send_to(&req1, server_addr)
            .await
            .map_err(|e| format!("TURN Allocate step 1 send failed: {e}"))?;

        let mut buf = [0u8; 2048];
        let (challenge, _) =
            wait_for_tx_udp(&socket, &mut buf, server_addr, tx1, UDP_ALLOC_TIMEOUT).await?;
        let (realm, nonce) = match (challenge.realm, challenge.nonce) {
            (Some(r), Some(n)) => (r, n),
            _ => {
                return Err(format!(
                    "TURN Allocate challenge missing realm/nonce (msg_type=0x{:04x}, err={:?})",
                    challenge.msg_type, challenge.error_code
                ));
            }
        };

        let key = compute_long_term_key(&username, &realm, &credential);
        let tx2: [u8; 12] = rand::random();
        let mut req2 = build_turn_allocate_request(tx2);
        append_auth_attrs(&mut req2, &username, &realm, &nonce, &key);
        socket
            .send_to(&req2, server_addr)
            .await
            .map_err(|e| format!("TURN Allocate step 2 send failed: {e}"))?;

        let (resp, raw_len) =
            wait_for_tx_udp(&socket, &mut buf, server_addr, tx2, UDP_ALLOC_TIMEOUT).await?;
        if resp.msg_type != TURN_ALLOCATE_SUCCESS {
            return Err(format!(
                "TURN Allocate failed (msg_type=0x{:04x}, error_code={:?})",
                resp.msg_type, resp.error_code
            ));
        }
        if !verify_message_integrity(&buf[..raw_len], &key) {
            return Err("TURN Allocate Success failed MESSAGE-INTEGRITY verification.".to_string());
        }
        let relayed_addr = resp
            .xor_relayed_addr
            .ok_or_else(|| "TURN Allocate Success missing XOR-RELAYED-ADDRESS.".to_string())?;
        let lifetime_secs = resp.lifetime.unwrap_or(DEFAULT_LIFETIME_SECS).max(60);

        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(512);
        let reader_sock = Arc::clone(&socket);
        let reader_task = tokio::spawn(async move {
            let mut rbuf = vec![0u8; 2048];
            while let Ok((n, src)) = reader_sock.recv_from(&mut rbuf).await {
                if src != server_addr {
                    continue;
                }
                if inbound_tx.send(rbuf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            transport_kind: TurnTransportKind::Udp,
            server_addr,
            relayed_addr,
            username,
            realm,
            nonce,
            key,
            lifetime_secs,
            last_refresh: Instant::now(),
            last_refresh_sent: None,
            allocated_at: Instant::now(),
            credential_ttl_secs: DEFAULT_CREDENTIAL_TTL_SECS,
            writer: TurnWriter::Udp(socket, server_addr),
            inbound_rx,
            tasks: vec![reader_task],
            next_channel: 0x4000,
            peer_channels: HashMap::new(),
            channel_peers: HashMap::new(),
            pending_txs: HashMap::new(),
        })
    }

    async fn allocate_tls(
        host: &str,
        port: u16,
        username: String,
        credential: String,
    ) -> Result<Self, String> {
        let host_port = format!("{host}:{port}");
        let tcp = tokio::time::timeout(STREAM_ALLOC_TIMEOUT, TcpStream::connect(&host_port))
            .await
            .map_err(|_| "TLS TCP connect timed out".to_string())?
            .map_err(|e| format!("TLS TCP connect failed: {e}"))?;
        let server_addr = tcp
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));

        let connector = cached_tls_connector()?;
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("Invalid TLS server name '{host}'"))?;

        let tls_stream = tokio::time::timeout(STREAM_ALLOC_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| "TLS handshake timed out".to_string())?
            .map_err(|e| format!("TLS handshake failed: {e}"))?;

        Self::allocate_stream(
            tls_stream,
            TurnTransportKind::Tls,
            server_addr,
            username,
            credential,
        )
        .await
    }

    async fn allocate_tcp(
        host: &str,
        port: u16,
        username: String,
        credential: String,
    ) -> Result<Self, String> {
        let host_port = format!("{host}:{port}");
        let tcp = tokio::time::timeout(STREAM_ALLOC_TIMEOUT, TcpStream::connect(&host_port))
            .await
            .map_err(|_| "TCP connect timed out".to_string())?
            .map_err(|e| format!("TCP connect failed: {e}"))?;
        let server_addr = tcp
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));

        Self::allocate_stream(
            tcp,
            TurnTransportKind::Tcp,
            server_addr,
            username,
            credential,
        )
        .await
    }

    async fn allocate_stream<S>(
        mut stream: S,
        transport_kind: TurnTransportKind,
        server_addr: SocketAddr,
        username: String,
        credential: String,
    ) -> Result<Self, String>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Step 1: unauthenticated Allocate
        let tx1: [u8; 12] = rand::random();
        let req1 = build_turn_allocate_request(tx1);
        tokio::time::timeout(STREAM_ALLOC_TIMEOUT, stream.write_all(&req1))
            .await
            .map_err(|_| "TURN stream Allocate step 1 write timed out".to_string())?
            .map_err(|e| format!("TURN stream Allocate step 1 write failed: {e}"))?;

        let (challenge, _) = wait_for_tx_stream(&mut stream, tx1, STREAM_ALLOC_TIMEOUT).await?;
        let (realm, nonce) = match (challenge.realm, challenge.nonce) {
            (Some(r), Some(n)) => (r, n),
            _ => {
                return Err(format!(
                    "TURN stream Allocate challenge missing realm/nonce (msg_type=0x{:04x}, err={:?})",
                    challenge.msg_type, challenge.error_code
                ));
            }
        };

        // Step 2: authenticated Allocate
        let key = compute_long_term_key(&username, &realm, &credential);
        let tx2: [u8; 12] = rand::random();
        let mut req2 = build_turn_allocate_request(tx2);
        append_auth_attrs(&mut req2, &username, &realm, &nonce, &key);
        tokio::time::timeout(STREAM_ALLOC_TIMEOUT, stream.write_all(&req2))
            .await
            .map_err(|_| "TURN stream Allocate step 2 write timed out".to_string())?
            .map_err(|e| format!("TURN stream Allocate step 2 write failed: {e}"))?;

        let (resp, raw_frame) =
            wait_for_tx_stream(&mut stream, tx2, STREAM_ALLOC_TIMEOUT).await?;
        if resp.msg_type != TURN_ALLOCATE_SUCCESS {
            return Err(format!(
                "TURN stream Allocate failed (msg_type=0x{:04x}, error_code={:?})",
                resp.msg_type, resp.error_code
            ));
        }
        if !verify_message_integrity(&raw_frame, &key) {
            return Err(
                "TURN stream Allocate Success failed MESSAGE-INTEGRITY verification.".to_string(),
            );
        }
        let relayed_addr = resp
            .xor_relayed_addr
            .ok_or_else(|| "TURN stream Allocate Success missing XOR-RELAYED-ADDRESS.".to_string())?;
        let lifetime_secs = resp.lifetime.unwrap_or(DEFAULT_LIFETIME_SECS).max(60);

        let (mut rd, mut wr) = tokio::io::split(stream);
        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(512);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(512);

        let reader_task = tokio::spawn(async move {
            while let Ok(frame) = read_turn_stream_frame(&mut rd).await {
                if inbound_tx.send(frame).await.is_err() {
                    break;
                }
            }
        });
        let writer_task = tokio::spawn(async move {
            while let Some(frame) = outbound_rx.recv().await {
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            transport_kind,
            server_addr,
            relayed_addr,
            username,
            realm,
            nonce,
            key,
            lifetime_secs,
            last_refresh: Instant::now(),
            last_refresh_sent: None,
            allocated_at: Instant::now(),
            credential_ttl_secs: DEFAULT_CREDENTIAL_TTL_SECS,
            writer: TurnWriter::Stream(outbound_tx),
            inbound_rx,
            tasks: vec![reader_task, writer_task],
            next_channel: 0x4000,
            peer_channels: HashMap::new(),
            channel_peers: HashMap::new(),
            pending_txs: HashMap::new(),
        })
    }

    async fn send_raw(&self, frame: Vec<u8>) -> Result<usize, String> {
        let len = frame.len();
        match &self.writer {
            TurnWriter::Udp(sock, addr) => sock
                .send_to(&frame, *addr)
                .await
                .map_err(|e| format!("TURN UDP send failed: {e}")),
            TurnWriter::Stream(tx) => tx
                .send(frame)
                .await
                .map(|()| len)
                .map_err(|_| "TURN stream disconnected".to_string()),
        }
    }

    /// Receives the next raw inbound TURN datagram/frame (`None` when the transport closes).
    pub async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.inbound_rx.recv().await
    }

    fn sweep_pending_txs(&mut self, now: Instant) {
        self.pending_txs
            .retain(|_, (_, sent_at)| now.duration_since(*sent_at) < PENDING_TX_TIMEOUT);
    }

    /// Evicts expired peer channel bindings from both forward and reverse maps.
    pub fn evict_expired_channels(&mut self, now: Instant) {
        let expired: Vec<(SocketAddr, u16)> = self
            .peer_channels
            .iter()
            .filter_map(|(&peer, &(ch, bound_at))| {
                if now.duration_since(bound_at) >= CHANNEL_BIND_EXPIRY_INTERVAL {
                    Some((peer, ch))
                } else {
                    None
                }
            })
            .collect();
        for (peer, ch) in expired {
            self.peer_channels.remove(&peer);
            if self.channel_peers.get(&ch) == Some(&peer) {
                self.channel_peers.remove(&ch);
            }
        }
    }

    /// Explicitly removes a departed peer from both forward and reverse channel maps.
    pub fn remove_peer(&mut self, peer_addr: &SocketAddr) {
        if let Some((ch, _)) = self.peer_channels.remove(peer_addr) {
            if self.channel_peers.get(&ch) == Some(peer_addr) {
                self.channel_peers.remove(&ch);
            }
        }
    }

    /// Creates a TURN permission and binds a 4-byte `ChannelData` channel for `peer_addr`.
    pub async fn bind_peer(&mut self, peer_addr: SocketAddr) -> Result<u16, String> {
        let now = Instant::now();
        self.evict_expired_channels(now);
        if let Some((ch, bound_at)) = self.peer_channels.get(&peer_addr).copied() {
            if now.duration_since(bound_at) < CHANNEL_BIND_REFRESH_INTERVAL {
                return Ok(ch);
            }
            self.send_perm_and_bind(ch, peer_addr, 0).await?;
            self.peer_channels.insert(peer_addr, (ch, now));
            return Ok(ch);
        }

        // Prefer an unused channel number in 0x4000..=0x7FFF; if all are occupied, recycle cleanly.
        let mut ch = self.next_channel;
        let total_channels = (0x7FFF - 0x4000 + 1) as usize;
        if self.channel_peers.len() < total_channels {
            for _ in 0..total_channels {
                if !self.channel_peers.contains_key(&ch) {
                    break;
                }
                ch = if ch >= 0x7FFF { 0x4000 } else { ch + 1 };
            }
        }
        self.next_channel = if ch >= 0x7FFF { 0x4000 } else { ch + 1 };

        // Remove any stale forward entry before recycling `ch`.
        if let Some(old_peer) = self.channel_peers.remove(&ch) {
            self.peer_channels.remove(&old_peer);
        }

        self.send_perm_and_bind(ch, peer_addr, 0).await?;
        self.peer_channels.insert(peer_addr, (ch, now));
        self.channel_peers.insert(ch, peer_addr);
        Ok(ch)
    }

    async fn send_create_permission(&mut self, peer_addr: SocketAddr, retries: u8) -> Result<(), String> {
        let now = Instant::now();
        self.sweep_pending_txs(now);
        let tx_perm: [u8; 12] = rand::random();
        let mut perm = build_turn_create_permission(tx_perm, peer_addr);
        append_auth_attrs(&mut perm, &self.username, &self.realm, &self.nonce, &self.key);
        self.send_raw(perm).await?;
        self.pending_txs.insert(
            tx_perm,
            (PendingTurnOp::CreatePermission { peer_addr, retries }, now),
        );
        Ok(())
    }

    async fn send_channel_bind(
        &mut self,
        channel: u16,
        peer_addr: SocketAddr,
        retries: u8,
    ) -> Result<(), String> {
        let now = Instant::now();
        self.sweep_pending_txs(now);
        let tx_bind: [u8; 12] = rand::random();
        let mut bind = build_turn_channel_bind(tx_bind, channel, peer_addr);
        append_auth_attrs(&mut bind, &self.username, &self.realm, &self.nonce, &self.key);
        self.send_raw(bind).await?;
        self.pending_txs.insert(
            tx_bind,
            (
                PendingTurnOp::ChannelBind {
                    channel,
                    peer_addr,
                    retries,
                },
                now,
            ),
        );
        Ok(())
    }

    async fn send_perm_and_bind(
        &mut self,
        channel: u16,
        peer_addr: SocketAddr,
        retries: u8,
    ) -> Result<(), String> {
        self.send_create_permission(peer_addr, retries).await?;
        self.send_channel_bind(channel, peer_addr, retries).await?;
        Ok(())
    }

    async fn send_refresh(&mut self, retries: u8) -> Result<(), String> {
        let now = Instant::now();
        self.sweep_pending_txs(now);
        let tx: [u8; 12] = rand::random();
        let req = build_refresh_request(
            tx,
            DEFAULT_LIFETIME_SECS,
            &self.username,
            &self.realm,
            &self.nonce,
            &self.key,
        );
        self.send_raw(req).await?;
        self.last_refresh_sent = Some(now);
        self.pending_txs
            .insert(tx, (PendingTurnOp::Refresh { retries }, now));
        Ok(())
    }

    /// Sends encrypted WireGuard ciphertext over TURN using 4-byte `ChannelData` framing.
    /// Automatically pads to a 4-byte boundary on stream transports (TLS / TCP).
    pub async fn send_to_peer(&mut self, peer_addr: SocketAddr, wg_ciphertext: &[u8]) -> Result<usize, String> {
        let ch = self.bind_peer(peer_addr).await?;
        let frame = match self.transport_kind {
            TurnTransportKind::Udp => try_encode_channel_data(ch, wg_ciphertext),
            TurnTransportKind::Tls | TurnTransportKind::Tcp => {
                try_encode_channel_data_padded(ch, wg_ciphertext)
            }
        }
        .ok_or_else(|| format!("TURN ChannelData payload exceeds u16::MAX ({} bytes)", wg_ciphertext.len()))?;
        self.send_raw(frame).await
    }

    /// Sets the credential TTL reported by the control plane (clamped to >= 60s when non-zero).
    pub fn set_credential_ttl(&mut self, ttl_secs: u64) {
        if ttl_secs > 0 {
            self.credential_ttl_secs = ttl_secs.max(60);
        }
    }

    /// Returns `true` when 80% of the credential TTL has elapsed and fresh TURN creds should be requested.
    pub fn needs_reauth(&self) -> bool {
        let renew_after = Duration::from_secs(((self.credential_ttl_secs * 4) / 5).max(60));
        self.allocated_at.elapsed() >= renew_after
    }

    /// Handles authenticated TURN control responses for pending transactions:
    /// - Requires `tx_id` match AND valid `MESSAGE-INTEGRITY` (computed with `self.key`).
    /// - On `438 Stale Nonce`, updates `self.nonce` (never overwriting `self.realm`!) and retries
    ///   the exact failed operation (`Refresh`, `CreatePermission`, or `ChannelBind`).
    /// - Advances `self.last_refresh` strictly upon authenticated `TURN_REFRESH_SUCCESS`.
    pub async fn handle_control_frame(&mut self, buf: &[u8]) -> bool {
        let now = Instant::now();
        self.sweep_pending_txs(now);
        let Some(parsed) = parse_stun_response(buf) else {
            return false;
        };
        if !self.pending_txs.contains_key(&parsed.tx_id) {
            return false;
        }
        if !verify_message_integrity(buf, &self.key) {
            return false;
        }
        let Some((op, _)) = self.pending_txs.remove(&parsed.tx_id) else {
            return false;
        };
        if parsed.msg_type == TURN_REFRESH_SUCCESS {
            self.last_refresh = now;
            self.last_refresh_sent = None;
            if let Some(lt) = parsed.lifetime {
                self.lifetime_secs = lt.max(60);
            }
            return true;
        }
        if matches!(
            parsed.msg_type,
            TURN_CREATE_PERMISSION_SUCCESS | TURN_CHANNEL_BIND_SUCCESS
        ) {
            return true;
        }
        if parsed.error_code == Some(438) {
            if let Some(new_nonce) = parsed.nonce {
                self.nonce = new_nonce;
                // Intentionally refuse to overwrite `self.realm` because `self.key` is bound to it.
                match op {
                    PendingTurnOp::Refresh { retries } if retries < 2 => {
                        let _ = self.send_refresh(retries + 1).await;
                    }
                    PendingTurnOp::CreatePermission { peer_addr, retries } if retries < 2 => {
                        let _ = self.send_create_permission(peer_addr, retries + 1).await;
                    }
                    PendingTurnOp::ChannelBind {
                        channel,
                        peer_addr,
                        retries,
                    } if retries < 2 => {
                        let _ = self.send_channel_bind(channel, peer_addr, retries + 1).await;
                    }
                    _ => {}
                }
                return true;
            }
        }
        false
    }

    /// Refreshes the allocation before it expires (no-op if not due yet).
    /// `last_refresh` advances strictly when an authenticated `TURN_REFRESH_SUCCESS` arrives.
    pub async fn maybe_refresh(&mut self) {
        let refresh_after = Duration::from_secs((self.lifetime_secs / 2).max(60) as u64);
        if self.last_refresh.elapsed() < refresh_after {
            return;
        }
        if let Some(sent_at) = self.last_refresh_sent {
            if sent_at.elapsed() < REFRESH_RETRY_INTERVAL {
                return;
            }
        }
        let _ = self.send_refresh(0).await;
    }

    /// Zero-copy decoder for inbound TURN `ChannelData` or `Data Indication` frames.
    pub fn decode_inbound_ref<'a>(&self, buf: &'a [u8]) -> Option<(Option<SocketAddr>, &'a [u8])> {
        if let Some((ch, payload)) = decode_channel_data(buf) {
            let peer = self.channel_peers.get(&ch).copied();
            return Some((peer, payload));
        }
        parse_data_indication_ref(buf)
    }

    /// Decodes an inbound UDP datagram or stream frame from the TURN server.
    /// Returns `Some((peer_addr, wg_ciphertext))` for `ChannelData` or `Data Indication` frames,
    /// and `None` for TURN control acknowledgements.
    pub fn decode_inbound(&self, buf: &[u8]) -> Option<(Option<SocketAddr>, Vec<u8>)> {
        self.decode_inbound_ref(buf)
            .map(|(peer, payload)| (peer, payload.to_vec()))
    }
}

async fn wait_for_tx_udp(
    sock: &UdpSocket,
    buf: &mut [u8],
    expected_server: SocketAddr,
    tx_id: [u8; 12],
    timeout: Duration,
) -> Result<(ParsedStunMessage, usize), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("TURN server request timed out.".to_string());
        }
        let (n, src) = tokio::time::timeout(remaining, sock.recv_from(buf))
            .await
            .map_err(|_| "TURN server request timed out.".to_string())?
            .map_err(|e| format!("TURN recv_from failed: {e}"))?;
        if src != expected_server {
            continue;
        }
        if let Some(parsed) = parse_stun_response(&buf[..n]) {
            if parsed.tx_id == tx_id {
                return Ok((parsed, n));
            }
        }
    }
}

async fn wait_for_tx_stream<R: AsyncRead + Unpin>(
    reader: &mut R,
    tx_id: [u8; 12],
    timeout: Duration,
) -> Result<(ParsedStunMessage, Vec<u8>), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("TURN stream request timed out.".to_string());
        }
        let frame = tokio::time::timeout(remaining, read_turn_stream_frame(reader))
            .await
            .map_err(|_| "TURN stream request timed out.".to_string())??;
        if let Some(parsed) = parse_stun_response(&frame) {
            if parsed.tx_id == tx_id {
                return Ok((parsed, frame));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::WirebeamKeypair;
    use crate::ice::{
        ATTR_CHANNEL_NUMBER, TURN_ALLOCATE_REQUEST, TURN_CHANNEL_BIND_REQUEST,
        TURN_CREATE_PERMISSION_REQUEST,
    };
    use crate::wg::PeerTunnel;
    use boringtun::noise::TunnResult;
    use std::io::Cursor;
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    #[test]
    fn parse_turn_url_prefers_udp() {
        let urls = vec![
            "stun:stun.cloudflare.com:3478".to_string(),
            "turns:turn.cloudflare.com:5349?transport=tcp".to_string(),
            "turn:turn.cloudflare.com:3478?transport=tcp".to_string(),
            "turn:turn.cloudflare.com:3478?transport=udp".to_string(),
        ];
        assert_eq!(
            parse_turn_udp_url(&urls).as_deref(),
            Some("turn.cloudflare.com:3478")
        );
    }

    #[test]
    fn parse_turn_tls_urls_prioritizes_443() {
        let urls = vec![
            "turn:turn.cloudflare.com:3478?transport=udp".to_string(),
            "turns:turn.cloudflare.com:5349?transport=tcp".to_string(),
            "turn:turn.cloudflare.com:3478?transport=tcp".to_string(),
        ];
        assert_eq!(
            parse_turn_tls_urls(&urls),
            vec![
                ("turn.cloudflare.com".to_string(), 443),
                ("turn.cloudflare.com".to_string(), 5349),
            ]
        );
        assert_eq!(
            parse_turn_tcp_urls(&urls),
            vec![("turn.cloudflare.com".to_string(), 3478)]
        );
    }

    #[tokio::test]
    async fn stream_framing_handles_stun_and_padded_channel_data() {
        let payload = b"hello"; // length 5 -> requires 3 bytes padding
        let padded = encode_channel_data_padded(0x4002, payload);
        assert_eq!(padded.len(), 12);
        let stun = build_turn_allocate_request([3u8; 12]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&padded);
        wire.extend_from_slice(&stun);

        let mut cursor = Cursor::new(wire);
        let f1 = read_turn_stream_frame(&mut cursor).await.unwrap();
        let (ch, decoded) = decode_channel_data(&f1).unwrap();
        assert_eq!(ch, 0x4002);
        assert_eq!(decoded, payload);

        let f2 = read_turn_stream_frame(&mut cursor).await.unwrap();
        assert_eq!(f2, stun);
    }

    #[test]
    fn long_term_key_and_message_integrity() {
        let key = compute_long_term_key("user1", "wirebeam.io", "secret");
        let tx = [9u8; 12];
        let mut msg = build_turn_allocate_request(tx);
        append_auth_attrs(&mut msg, "user1", "wirebeam.io", "nonce1", &key);
        let msg_len = u16::from_be_bytes([msg[2], msg[3]]) as usize;
        assert_eq!(msg.len(), 20 + msg_len);
        let mi_offset = msg.len() - 24;
        assert_eq!(u16::from_be_bytes([msg[mi_offset], msg[mi_offset + 1]]), ATTR_MESSAGE_INTEGRITY);
        assert_eq!(u16::from_be_bytes([msg[mi_offset + 2], msg[mi_offset + 3]]), 20);
        let mut mac = Hmac::<Sha1>::new_from_slice(&key).unwrap();
        mac.update(&msg[..mi_offset]);
        let expected = mac.finalize().into_bytes();
        assert_eq!(&msg[mi_offset + 4..], expected.as_slice());
    }

    fn encode_xor_addr_v4(addr: SocketAddr) -> Vec<u8> {
        let mut v = vec![0u8, 0x01];
        let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        v.extend_from_slice(&xport.to_be_bytes());
        if let IpAddr::V4(ip) = addr.ip() {
            let cb = STUN_MAGIC_COOKIE.to_be_bytes();
            let oct = ip.octets();
            for i in 0..4 {
                v.push(oct[i] ^ cb[i]);
            }
        }
        v
    }

    fn build_mock_stun(msg_type: u16, tx_id: [u8; 12], attrs: Vec<(u16, Vec<u8>)>) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&msg_type.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        msg.extend_from_slice(&tx_id);
        for (t, v) in attrs {
            push_attr(&mut msg, t, &v);
        }
        let body_len = (msg.len() - 20) as u16;
        msg[2..4].copy_from_slice(&body_len.to_be_bytes());
        msg
    }

    #[tokio::test]
    async fn turn_session_allocates_and_relays_boringtun_over_channel_data() {
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server.local_addr().unwrap();
        let relayed_a: SocketAddr = "127.0.0.1:51001".parse().unwrap();
        let relayed_b: SocketAddr = "127.0.0.1:51002".parse().unwrap();

        let srv = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut clients: HashMap<SocketAddr, SocketAddr> = HashMap::new();
            let mut relayed_to_client: HashMap<SocketAddr, SocketAddr> = HashMap::new();
            let mut bindings: HashMap<(SocketAddr, u16), SocketAddr> = HashMap::new();
            let mut rev_bindings: HashMap<(SocketAddr, SocketAddr), u16> = HashMap::new();
            let mut alloc_count = 0u32;
            let mut challenged = HashMap::<SocketAddr, bool>::new();

            loop {
                let Ok((n, src)) = srv.recv_from(&mut buf).await else { break };
                let pkt = &buf[..n];
                if let Some((ch, payload)) = decode_channel_data(pkt) {
                    if let Some(&dst_relayed) = bindings.get(&(src, ch)) {
                        if let Some(&dst_client) = relayed_to_client.get(&dst_relayed) {
                            let src_relayed = clients[&src];
                            let out_ch = rev_bindings.get(&(dst_client, src_relayed)).copied().unwrap_or(0x4000);
                            let frame = try_encode_channel_data(out_ch, payload).unwrap();
                            let _ = srv.send_to(&frame, dst_client).await;
                        }
                    }
                    continue;
                }
                if pkt.len() < 20 {
                    continue;
                }
                let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
                let mut tx_id = [0u8; 12];
                tx_id.copy_from_slice(&pkt[8..20]);

                match msg_type {
                    TURN_ALLOCATE_REQUEST => {
                        if !challenged.get(&src).copied().unwrap_or(false) {
                            challenged.insert(src, true);
                            let resp = build_mock_stun(
                                TURN_ALLOCATE_ERROR,
                                tx_id,
                                vec![
                                    (ATTR_ERROR_CODE, vec![0, 0, 4, 1]),
                                    (ATTR_REALM, b"test.wirebeam".to_vec()),
                                    (ATTR_NONCE, b"nonce123".to_vec()),
                                ],
                            );
                            let _ = srv.send_to(&resp, src).await;
                        } else {
                            alloc_count += 1;
                            let (raddr, user) = if alloc_count == 1 {
                                (relayed_a, "alice")
                            } else {
                                (relayed_b, "bob")
                            };
                            clients.insert(src, raddr);
                            relayed_to_client.insert(raddr, src);
                            let mut resp = build_mock_stun(
                                TURN_ALLOCATE_SUCCESS,
                                tx_id,
                                vec![
                                    (ATTR_XOR_RELAYED_ADDRESS, encode_xor_addr_v4(raddr)),
                                    (ATTR_LIFETIME, 600u32.to_be_bytes().to_vec()),
                                ],
                            );
                            let key = compute_long_term_key(user, "test.wirebeam", "pass");
                            append_message_integrity(&mut resp, &key);
                            let _ = srv.send_to(&resp, src).await;
                        }
                    }
                    TURN_CREATE_PERMISSION_REQUEST => {
                        let resp = build_mock_stun(TURN_CREATE_PERMISSION_SUCCESS, tx_id, vec![]);
                        let _ = srv.send_to(&resp, src).await;
                    }
                    TURN_CHANNEL_BIND_REQUEST => {
                        let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
                        let mut off = 20;
                        let mut ch_num = None;
                        let mut peer_addr = None;
                        while off + 4 <= 20 + msg_len {
                            let at = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
                            let al = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
                            off += 4;
                            let val = &pkt[off..off + al];
                            if at == ATTR_CHANNEL_NUMBER && al >= 2 {
                                ch_num = Some(u16::from_be_bytes([val[0], val[1]]));
                            } else if at == ATTR_XOR_PEER_ADDRESS {
                                peer_addr = decode_xor_addr(val, &tx_id);
                            }
                            off += (al + 3) & !3;
                        }
                        if let (Some(c), Some(p)) = (ch_num, peer_addr) {
                            bindings.insert((src, c), p);
                            rev_bindings.insert((src, p), c);
                        }
                        let resp = build_mock_stun(TURN_CHANNEL_BIND_SUCCESS, tx_id, vec![]);
                        let _ = srv.send_to(&resp, src).await;
                    }
                    _ => {}
                }
            }
        });

        let urls = vec![format!("turn:{server_addr}?transport=udp")];
        let mut session_a = TurnSession::allocate(&urls, "alice".into(), "pass".into()).await.unwrap();
        let mut session_b = TurnSession::allocate(&urls, "bob".into(), "pass".into()).await.unwrap();
        assert_eq!(session_a.transport_kind, TurnTransportKind::Udp);
        assert_eq!(session_a.relayed_addr, relayed_a);
        assert_eq!(session_b.relayed_addr, relayed_b);

        session_a.bind_peer(session_b.relayed_addr).await.unwrap();
        session_b.bind_peer(session_a.relayed_addr).await.unwrap();

        let kp_a = WirebeamKeypair::generate();
        let kp_b = WirebeamKeypair::generate();
        let mut tun_a = PeerTunnel::new(&kp_a, &kp_b.public_base64(), 1).unwrap();
        let mut tun_b = PeerTunnel::new(&kp_b, &kp_a.public_base64(), 2).unwrap();
        let mut wg_a = vec![0u8; 2048];
        let mut wg_b = vec![0u8; 2048];

        let init = match tun_a.format_handshake_initiation(&mut wg_a) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            _ => panic!("expected handshake init"),
        };
        session_a.send_to_peer(session_b.relayed_addr, &init).await.unwrap();

        async fn recv_channel_data(session: &mut TurnSession) -> (Option<SocketAddr>, Vec<u8>) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let frame = session.recv_raw().await.expect("turn frame");
                    if let Some(decoded) = session.decode_inbound(&frame) {
                        return decoded;
                    }
                }
            })
            .await
            .expect("timed out waiting for TURN ChannelData")
        }

        let (peer_opt, wire) = recv_channel_data(&mut session_b).await;
        assert_eq!(peer_opt, Some(relayed_a));
        let resp = match tun_b.decapsulate(&wire, &mut wg_b) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            _ => panic!("expected handshake response"),
        };
        session_b.send_to_peer(session_a.relayed_addr, &resp).await.unwrap();

        let (_, wire2) = recv_channel_data(&mut session_a).await;
        let ack = match tun_a.decapsulate(&wire2, &mut wg_a) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            _ => panic!("expected handshake ack"),
        };
        session_a.send_to_peer(session_b.relayed_addr, &ack).await.unwrap();

        let (_, wire3) = recv_channel_data(&mut session_b).await;
        let _ = tun_b.decapsulate(&wire3, &mut wg_b);

        let mut ip_pkt = vec![0u8; 28];
        ip_pkt[0] = 0x45;
        ip_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        ip_pkt[9] = 17;
        ip_pkt[12..16].copy_from_slice(&[10, 13, 0, 2]);
        ip_pkt[16..20].copy_from_slice(&[10, 13, 0, 3]);
        ip_pkt[20..28].copy_from_slice(b"wirebeam");

        let enc = match tun_a.encapsulate(&ip_pkt, &mut wg_a) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            _ => panic!("expected encrypted packet"),
        };
        session_a.send_to_peer(session_b.relayed_addr, &enc).await.unwrap();

        let frame = tokio::time::timeout(Duration::from_secs(2), session_b.recv_raw())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame[0] & 0xC0, 0x40);
        let (_, wire4) = session_b.decode_inbound(&frame).unwrap();
        match tun_b.decapsulate(&wire4, &mut wg_b) {
            TunnResult::WriteToTunnelV4(plain, _) => assert_eq!(plain, ip_pkt.as_slice()),
            other => panic!("expected WriteToTunnelV4, got {:?}", other),
        }

        srv_task.abort();
    }

    #[tokio::test]
    async fn turn_session_stream_tcp_allocates_and_relays_padded_channel_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let relayed_a: SocketAddr = "127.0.0.1:52001".parse().unwrap();
        let relayed_b: SocketAddr = "127.0.0.1:52002".parse().unwrap();

        #[derive(Default)]
        struct Hub {
            next_idx: u32,
            relayed_to_tx: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
            bindings: HashMap<(SocketAddr, u16), SocketAddr>,
            rev_bindings: HashMap<(SocketAddr, SocketAddr), u16>,
        }
        let hub = Arc::new(Mutex::new(Hub::default()));

        let hub_srv = Arc::clone(&hub);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                let hub_c = Arc::clone(&hub_srv);
                tokio::spawn(async move {
                    let (mut rd, mut wr) = tokio::io::split(stream);
                    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
                    tokio::spawn(async move {
                        while let Some(buf) = out_rx.recv().await {
                            if wr.write_all(&buf).await.is_err() {
                                break;
                            }
                        }
                    });
                    let mut challenged = false;
                    let mut my_relayed: Option<SocketAddr> = None;
                    while let Ok(frame) = read_turn_stream_frame(&mut rd).await {
                        if let Some((ch, payload)) = decode_channel_data(&frame) {
                            if let Some(src_r) = my_relayed {
                                let h = hub_c.lock().await;
                                if let Some(&dst_r) = h.bindings.get(&(src_r, ch)) {
                                    if let Some(dst_tx) = h.relayed_to_tx.get(&dst_r) {
                                        let out_ch = h.rev_bindings.get(&(dst_r, src_r)).copied().unwrap_or(0x4000);
                                        let _ = dst_tx.send(encode_channel_data_padded(out_ch, payload)).await;
                                    }
                                }
                            }
                            continue;
                        }
                        if frame.len() < 20 {
                            continue;
                        }
                        let msg_type = u16::from_be_bytes([frame[0], frame[1]]);
                        let mut tx_id = [0u8; 12];
                        tx_id.copy_from_slice(&frame[8..20]);
                        match msg_type {
                            TURN_ALLOCATE_REQUEST => {
                                if !challenged {
                                    challenged = true;
                                    let resp = build_mock_stun(
                                        TURN_ALLOCATE_ERROR,
                                        tx_id,
                                        vec![
                                            (ATTR_ERROR_CODE, vec![0, 0, 4, 1]),
                                            (ATTR_REALM, b"test.wirebeam".to_vec()),
                                            (ATTR_NONCE, b"nonce456".to_vec()),
                                        ],
                                    );
                                    let _ = out_tx.send(resp).await;
                                } else {
                                    let mut h = hub_c.lock().await;
                                    h.next_idx += 1;
                                    let (raddr, user) = if h.next_idx == 1 {
                                        (relayed_a, "alice")
                                    } else {
                                        (relayed_b, "bob")
                                    };
                                    my_relayed = Some(raddr);
                                    h.relayed_to_tx.insert(raddr, out_tx.clone());
                                    let mut resp = build_mock_stun(
                                        TURN_ALLOCATE_SUCCESS,
                                        tx_id,
                                        vec![
                                            (ATTR_XOR_RELAYED_ADDRESS, encode_xor_addr_v4(raddr)),
                                            (ATTR_LIFETIME, 600u32.to_be_bytes().to_vec()),
                                        ],
                                    );
                                    let key = compute_long_term_key(user, "test.wirebeam", "pass");
                                    append_message_integrity(&mut resp, &key);
                                    let _ = out_tx.send(resp).await;
                                }
                            }
                            TURN_CREATE_PERMISSION_REQUEST => {
                                let resp = build_mock_stun(TURN_CREATE_PERMISSION_SUCCESS, tx_id, vec![]);
                                let _ = out_tx.send(resp).await;
                            }
                            TURN_CHANNEL_BIND_REQUEST => {
                                let msg_len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
                                let mut off = 20;
                                let mut ch_num = None;
                                let mut peer_addr = None;
                                while off + 4 <= 20 + msg_len {
                                    let at = u16::from_be_bytes([frame[off], frame[off + 1]]);
                                    let al = u16::from_be_bytes([frame[off + 2], frame[off + 3]]) as usize;
                                    off += 4;
                                    let val = &frame[off..off + al];
                                    if at == ATTR_CHANNEL_NUMBER && al >= 2 {
                                        ch_num = Some(u16::from_be_bytes([val[0], val[1]]));
                                    } else if at == ATTR_XOR_PEER_ADDRESS {
                                        peer_addr = decode_xor_addr(val, &tx_id);
                                    }
                                    off += (al + 3) & !3;
                                }
                                if let (Some(src_r), Some(c), Some(p)) = (my_relayed, ch_num, peer_addr) {
                                    let mut h = hub_c.lock().await;
                                    h.bindings.insert((src_r, c), p);
                                    h.rev_bindings.insert((src_r, p), c);
                                }
                                let resp = build_mock_stun(TURN_CHANNEL_BIND_SUCCESS, tx_id, vec![]);
                                let _ = out_tx.send(resp).await;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let urls = vec![format!("turn:{server_addr}?transport=tcp")];
        let mut session_a = TurnSession::allocate(&urls, "alice".into(), "pass".into()).await.unwrap();
        let mut session_b = TurnSession::allocate(&urls, "bob".into(), "pass".into()).await.unwrap();
        assert_eq!(session_a.transport_kind, TurnTransportKind::Tcp);
        assert_eq!(session_b.transport_kind, TurnTransportKind::Tcp);

        session_a.bind_peer(session_b.relayed_addr).await.unwrap();
        session_b.bind_peer(session_a.relayed_addr).await.unwrap();

        // Unaligned payload length (13 bytes) verifies 4-byte padding roundtrip
        let payload = b"wirebeam-tcp!";
        session_a.send_to_peer(session_b.relayed_addr, payload).await.unwrap();

        let (peer_opt, received) = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let frame = session_b.recv_raw().await.unwrap();
                if let Some(decoded) = session_b.decode_inbound(&frame) {
                    return decoded;
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(peer_opt, Some(relayed_a));
        assert_eq!(received, payload);
        srv_task.abort();
    }

    #[tokio::test]
    async fn stale_nonce_438_requires_tx_and_hmac_and_never_overwrites_realm() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_in_tx, in_rx) = mpsc::channel::<Vec<u8>>(8);
        let key = compute_long_term_key("alice", "wirebeam.io", "secret");

        let mut session = TurnSession {
            transport_kind: TurnTransportKind::Udp,
            server_addr,
            relayed_addr: "127.0.0.1:52000".parse().unwrap(),
            username: "alice".into(),
            realm: "wirebeam.io".into(),
            nonce: "old-nonce".into(),
            key,
            lifetime_secs: 600,
            last_refresh: Instant::now() - Duration::from_secs(300),
            last_refresh_sent: None,
            allocated_at: Instant::now(),
            credential_ttl_secs: 3600,
            writer: TurnWriter::Udp(client, server_addr),
            inbound_rx: in_rx,
            tasks: Vec::new(),
            next_channel: 0x4000,
            peer_channels: HashMap::new(),
            channel_peers: HashMap::new(),
            pending_txs: HashMap::new(),
        };

        // 1. Trigger a real pending Refresh (last_refresh must NOT advance before TURN_REFRESH_SUCCESS).
        let prev_refresh = session.last_refresh;
        session.maybe_refresh().await;
        assert_eq!(session.last_refresh, prev_refresh);
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let initial_req = parse_stun_response(&buf[..n]).unwrap();
        let pending_tx = initial_req.tx_id;

        // 2. Spoofed 438 with unknown tx_id rejected.
        let mut spoof_tx = build_mock_stun(
            0x0114,
            [99u8; 12],
            vec![
                (ATTR_ERROR_CODE, vec![0, 0, 4, 38]),
                (ATTR_REALM, b"evil.example".to_vec()),
                (ATTR_NONCE, b"evil-nonce".to_vec()),
            ],
        );
        append_message_integrity(&mut spoof_tx, &key);
        assert!(!session.handle_control_frame(&spoof_tx).await);
        assert_eq!(session.nonce, "old-nonce");
        assert_eq!(session.realm, "wirebeam.io");

        // 3. Spoofed 438 with matching tx_id but missing/bad MESSAGE-INTEGRITY rejected.
        let unauth = build_mock_stun(
            0x0114,
            pending_tx,
            vec![
                (ATTR_ERROR_CODE, vec![0, 0, 4, 38]),
                (ATTR_REALM, b"evil.example".to_vec()),
                (ATTR_NONCE, b"evil-nonce".to_vec()),
            ],
        );
        assert!(!session.handle_control_frame(&unauth).await);
        assert_eq!(session.nonce, "old-nonce");
        assert_eq!(session.realm, "wirebeam.io");

        // 4. Authentic 438 updates nonce, preserves original realm, and retries Refresh.
        let mut auth_438 = build_mock_stun(
            0x0114,
            pending_tx,
            vec![
                (ATTR_ERROR_CODE, vec![0, 0, 4, 38]),
                (ATTR_REALM, b"different.wirebeam.io".to_vec()),
                (ATTR_NONCE, b"fresh-nonce".to_vec()),
            ],
        );
        append_message_integrity(&mut auth_438, &key);
        assert!(session.handle_control_frame(&auth_438).await);
        assert_eq!(session.nonce, "fresh-nonce");
        assert_eq!(session.realm, "wirebeam.io");

        let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let retried = parse_stun_response(&buf[..n]).expect("valid retried TURN Refresh request");
        assert_eq!(retried.msg_type, TURN_REFRESH_REQUEST);
        assert_eq!(retried.nonce.as_deref(), Some("fresh-nonce"));
        assert_eq!(retried.realm.as_deref(), Some("wirebeam.io"));

        // 5. Authenticated TURN_REFRESH_SUCCESS advances last_refresh.
        let mut ok_refresh = build_mock_stun(
            TURN_REFRESH_SUCCESS,
            retried.tx_id,
            vec![(ATTR_LIFETIME, 900u32.to_be_bytes().to_vec())],
        );
        append_message_integrity(&mut ok_refresh, &key);
        assert!(session.handle_control_frame(&ok_refresh).await);
        assert!(session.last_refresh > prev_refresh);
        assert_eq!(session.lifetime_secs, 900);
    }

    #[tokio::test]
    async fn needs_reauth_triggers_before_credential_ttl() {
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_in_tx, in_rx) = mpsc::channel::<Vec<u8>>(8);
        let mut session = TurnSession {
            transport_kind: TurnTransportKind::Udp,
            server_addr: "127.0.0.1:3478".parse().unwrap(),
            relayed_addr: "127.0.0.1:52001".parse().unwrap(),
            username: "bob".into(),
            realm: "wirebeam.io".into(),
            nonce: "n1".into(),
            key: [0u8; 16],
            lifetime_secs: 600,
            last_refresh: Instant::now(),
            last_refresh_sent: None,
            allocated_at: Instant::now(),
            credential_ttl_secs: 100,
            writer: TurnWriter::Udp(client, "127.0.0.1:3478".parse().unwrap()),
            inbound_rx: in_rx,
            tasks: Vec::new(),
            next_channel: 0x4000,
            peer_channels: HashMap::new(),
            channel_peers: HashMap::new(),
            pending_txs: HashMap::new(),
        };

        assert!(!session.needs_reauth());
        session.set_credential_ttl(100);
        session.allocated_at = Instant::now() - Duration::from_secs(85);
        assert!(session.needs_reauth());
    }

    #[test]
    fn parse_turn_udp_urls_returns_all_udp_candidates_and_guards_padded_len() {
        let urls = vec![
            "turn:backup.example:3478".to_string(),
            "turn:primary.example:3478?transport=udp".to_string(),
            "turn:tcp.example:3478?transport=tcp".to_string(),
            "turns:tls.example:5349".to_string(),
        ];
        assert_eq!(
            parse_turn_udp_urls(&urls),
            vec![
                "primary.example:3478".to_string(),
                "backup.example:3478".to_string(),
            ]
        );
        let big = vec![0u8; (u16::MAX as usize) + 1];
        assert!(try_encode_channel_data_padded(0x4000, &big).is_none());
    }

    #[tokio::test]
    async fn channel_map_evicts_expired_and_recycles_without_stale_peer_entry() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_in_tx, in_rx) = mpsc::channel::<Vec<u8>>(8);
        let peer_old: SocketAddr = "198.51.100.10:41820".parse().unwrap();
        let peer_new: SocketAddr = "198.51.100.20:41820".parse().unwrap();
        let mut session = TurnSession {
            transport_kind: TurnTransportKind::Udp,
            server_addr,
            relayed_addr: "127.0.0.1:52002".parse().unwrap(),
            username: "carol".into(),
            realm: "wirebeam.io".into(),
            nonce: "n1".into(),
            key: [1u8; 16],
            lifetime_secs: 600,
            last_refresh: Instant::now(),
            last_refresh_sent: None,
            allocated_at: Instant::now(),
            credential_ttl_secs: 3600,
            writer: TurnWriter::Udp(client, server_addr),
            inbound_rx: in_rx,
            tasks: Vec::new(),
            next_channel: 0x4000,
            peer_channels: HashMap::new(),
            channel_peers: HashMap::new(),
            pending_txs: HashMap::new(),
        };
        session.peer_channels.insert(
            peer_old,
            (0x4000, Instant::now() - CHANNEL_BIND_EXPIRY_INTERVAL - Duration::from_secs(1)),
        );
        session.channel_peers.insert(0x4000, peer_old);
        let ch = session.bind_peer(peer_new).await.unwrap();
        assert_eq!(ch, 0x4000);
        assert!(!session.peer_channels.contains_key(&peer_old));
        assert_eq!(session.channel_peers.get(&0x4000), Some(&peer_new));
    }
}
