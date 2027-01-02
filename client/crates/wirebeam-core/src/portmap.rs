use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const PCP_NAT_PMP_PORT: u16 = 5351;
const PCP_VERSION: u8 = 2;
const PCP_OPCODE_MAP: u8 = 1;
const PCP_RESPONSE_FLAG: u8 = 0x80;
const PCP_PROTO_UDP: u8 = 17;
const PCP_REQUEST_LEN: usize = 60;

const NAT_PMP_VERSION: u8 = 0;
const NAT_PMP_OPCODE_EXT_ADDR: u8 = 0;
const NAT_PMP_OPCODE_MAP_UDP: u8 = 1;

const SSDP_MULTICAST_ADDR: &str = "239.255.255.250:1900";
const MAX_SSDP_LOCATIONS: usize = 8;
const DEFAULT_LIFETIME_SECS: u32 = 3600;
const PER_PROTOCOL_TIMEOUT: Duration = Duration::from_millis(800);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortMapProtocol {
    Pcp,
    NatPmp,
    Upnp,
}

impl std::fmt::Display for PortMapProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PortMapProtocol::Pcp => write!(f, "PCP"),
            PortMapProtocol::NatPmp => write!(f, "NAT-PMP"),
            PortMapProtocol::Upnp => write!(f, "UPnP"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMapping {
    pub external_addr: SocketAddr,
    pub protocol: PortMapProtocol,
    pub lifetime_secs: u32,
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 192 && o[1] == 168) || o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1]))
}

fn is_mesh_ip(ip: Ipv4Addr, self_mesh_ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip == self_mesh_ip || (o[0] == 10 && o[1] == 13) || (o[0] == 100 && (o[1] & 0xC0) == 64)
}

fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
            let benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
            o[0] != 0
                && !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !cgnat
                && !benchmark
                && o[0] < 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_globally_routable_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            let link_local = (s[0] & 0xFFC0) == 0xFE80;
            let ula = (s[0] & 0xFE00) == 0xFC00;
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !link_local
                && !ula
        }
    }
}

fn find_local_lan_ip(self_mesh_ip: Ipv4Addr) -> Option<Ipv4Addr> {
    let ifaces = if_addrs::get_if_addrs().ok()?;
    for iface in ifaces {
        if iface.is_loopback() || crate::ice::is_virtual_or_vpn_iface(&iface.name) {
            continue;
        }
        if let IpAddr::V4(ip) = iface.ip() {
            if !ip.is_unspecified()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !is_mesh_ip(ip, self_mesh_ip)
                && is_private_v4(ip)
            {
                return Some(ip);
            }
        }
    }
    None
}

fn discover_gateway_candidates(self_mesh_ip: Ipv4Addr) -> Vec<Ipv4Addr> {
    let mut gateways = Vec::new();

    // Linux: parse /proc/net/route for default route (destination 00000000)
    #[cfg(target_os = "linux")]
    if let Ok(contents) = std::fs::read_to_string("/proc/net/route") {
        for line in contents.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[1] == "00000000" {
                if let Ok(raw) = u32::from_str_radix(cols[2], 16) {
                    let ip = Ipv4Addr::from(raw.to_le_bytes());
                    if !ip.is_unspecified() && !gateways.contains(&ip) {
                        gateways.push(ip);
                    }
                }
            }
        }
    }

    // macOS: best-effort `route -n get default`
    #[cfg(target_os = "macos")]
    if let Ok(output) = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("gateway:") {
                    if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                        if !ip.is_unspecified() && !gateways.contains(&ip) {
                            gateways.push(ip);
                        }
                    }
                }
            }
        }
    }

    // Fallback (all OSes): derive .1 candidates from non-loopback, non-virtual private IPv4 interfaces
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() || crate::ice::is_virtual_or_vpn_iface(&iface.name) {
                continue;
            }
            if let IpAddr::V4(ip) = iface.ip() {
                if !is_mesh_ip(ip, self_mesh_ip) && is_private_v4(ip) {
                    let o = ip.octets();
                    let gw = Ipv4Addr::new(o[0], o[1], o[2], 1);
                    if !gateways.contains(&gw) {
                        gateways.push(gw);
                    }
                }
            }
        }
    }

    gateways
}

fn encode_v4_mapped_v6(ip: Ipv4Addr) -> [u8; 16] {
    ip.to_ipv6_mapped().octets()
}

fn decode_v4_mapped_v6(bytes: &[u8]) -> Option<IpAddr> {
    if bytes.len() < 16 {
        return None;
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes[..16]);
    let v6 = Ipv6Addr::from(arr);
    if let Some(v4) = v6.to_ipv4_mapped() {
        Some(IpAddr::V4(v4))
    } else if !v6.is_unspecified() {
        Some(IpAddr::V6(v6))
    } else {
        None
    }
}

/// Maps a UDP port using RFC 6887 Port Control Protocol (PCP) on UDP port 5351.
pub async fn map_pcp(
    gateway: SocketAddr,
    local_ip: Ipv4Addr,
    local_port: u16,
    lifetime_secs: u32,
) -> Result<PortMapping, String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("PCP socket bind failed: {e}"))?;

    let mut req = [0u8; PCP_REQUEST_LEN];
    req[0] = PCP_VERSION;
    req[1] = PCP_OPCODE_MAP;
    // req[2..4] reserved
    req[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    req[8..24].copy_from_slice(&encode_v4_mapped_v6(local_ip));

    // MAP opcode payload (starts at offset 24)
    let nonce: [u8; 12] = rand::random();
    req[24..36].copy_from_slice(&nonce);
    req[36] = PCP_PROTO_UDP;
    // req[37..40] reserved
    req[40..42].copy_from_slice(&local_port.to_be_bytes());
    req[42..44].copy_from_slice(&local_port.to_be_bytes());
    // Suggested external IP = :: (unspecified, let gateway pick)
    req[44..60].copy_from_slice(&[0u8; 16]);

    sock.send_to(&req, gateway)
        .await
        .map_err(|e| format!("PCP send failed: {e}"))?;

    let mut buf = [0u8; 128];
    let deadline = Instant::now() + PER_PROTOCOL_TIMEOUT;
    let n = loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("PCP request timed out".to_string());
        }
        let (n, src) = tokio::time::timeout(rem, sock.recv_from(&mut buf))
            .await
            .map_err(|_| "PCP request timed out".to_string())?
            .map_err(|e| format!("PCP recv failed: {e}"))?;
        if src.ip() == gateway.ip() && src.port() == gateway.port() {
            break n;
        }
    };

    if n < PCP_REQUEST_LEN {
        return Err(format!("PCP response too short ({n} bytes)"));
    }
    if buf[0] != PCP_VERSION || buf[1] != (PCP_OPCODE_MAP | PCP_RESPONSE_FLAG) {
        return Err(format!("PCP unexpected header: v={}, op=0x{:02x}", buf[0], buf[1]));
    }
    let result_code = buf[3];
    if result_code != 0 {
        return Err(format!("PCP error code {result_code}"));
    }
    if buf[24..36] != nonce {
        return Err("PCP nonce mismatch".to_string());
    }
    let assigned_internal_port = u16::from_be_bytes([buf[40], buf[41]]);
    if assigned_internal_port != local_port {
        return Err(format!(
            "PCP internal port mismatch (expected {local_port}, got {assigned_internal_port})"
        ));
    }
    let assigned_lifetime = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ext_port = u16::from_be_bytes([buf[42], buf[43]]);
    let ext_ip = decode_v4_mapped_v6(&buf[44..60])
        .ok_or_else(|| "PCP response missing assigned external IP".to_string())?;
    if !is_globally_routable_ip(ext_ip) {
        return Err(format!("PCP returned non-routable external IP: {ext_ip}"));
    }
    if ext_port == 0 {
        return Err("PCP response assigned port 0".to_string());
    }

    Ok(PortMapping {
        external_addr: SocketAddr::new(ext_ip, ext_port),
        protocol: PortMapProtocol::Pcp,
        lifetime_secs: assigned_lifetime,
    })
}

/// Maps a UDP port using RFC 6886 NAT-PMP on UDP port 5351.
pub async fn map_nat_pmp(
    gateway: SocketAddr,
    local_port: u16,
    lifetime_secs: u32,
) -> Result<PortMapping, String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("NAT-PMP socket bind failed: {e}"))?;

    // Step 1: External address request (2 bytes)
    let ext_req = [NAT_PMP_VERSION, NAT_PMP_OPCODE_EXT_ADDR];
    sock.send_to(&ext_req, gateway)
        .await
        .map_err(|e| format!("NAT-PMP external addr send failed: {e}"))?;

    let mut buf = [0u8; 64];
    let deadline1 = Instant::now() + PER_PROTOCOL_TIMEOUT;
    let n = loop {
        let rem = deadline1.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("NAT-PMP external addr timed out".to_string());
        }
        let (n, src) = tokio::time::timeout(rem, sock.recv_from(&mut buf))
            .await
            .map_err(|_| "NAT-PMP external addr timed out".to_string())?
            .map_err(|e| format!("NAT-PMP external addr recv failed: {e}"))?;
        if src.ip() == gateway.ip() && src.port() == gateway.port() {
            break n;
        }
    };

    if n < 12 || buf[0] != NAT_PMP_VERSION || buf[1] != (NAT_PMP_OPCODE_EXT_ADDR | 0x80) {
        return Err("NAT-PMP invalid external address response".to_string());
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return Err(format!("NAT-PMP external addr error code {result_code}"));
    }
    let ext_ip = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    if !is_globally_routable_ip(IpAddr::V4(ext_ip)) {
        return Err(format!("NAT-PMP returned non-routable external IP: {ext_ip}"));
    }

    // Step 2: UDP mapping request (12 bytes)
    let mut map_req = [0u8; 12];
    map_req[0] = NAT_PMP_VERSION;
    map_req[1] = NAT_PMP_OPCODE_MAP_UDP;
    // map_req[2..4] reserved
    map_req[4..6].copy_from_slice(&local_port.to_be_bytes());
    map_req[6..8].copy_from_slice(&local_port.to_be_bytes());
    map_req[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());

    sock.send_to(&map_req, gateway)
        .await
        .map_err(|e| format!("NAT-PMP map send failed: {e}"))?;

    let deadline2 = Instant::now() + PER_PROTOCOL_TIMEOUT;
    let n = loop {
        let rem = deadline2.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("NAT-PMP map timed out".to_string());
        }
        let (n, src) = tokio::time::timeout(rem, sock.recv_from(&mut buf))
            .await
            .map_err(|_| "NAT-PMP map timed out".to_string())?
            .map_err(|e| format!("NAT-PMP map recv failed: {e}"))?;
        if src.ip() == gateway.ip() && src.port() == gateway.port() {
            break n;
        }
    };

    if n < 16 || buf[0] != NAT_PMP_VERSION || buf[1] != (NAT_PMP_OPCODE_MAP_UDP | 0x80) {
        return Err("NAT-PMP invalid map response".to_string());
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return Err(format!("NAT-PMP map error code {result_code}"));
    }
    let returned_int_port = u16::from_be_bytes([buf[8], buf[9]]);
    if returned_int_port != local_port {
        return Err(format!(
            "NAT-PMP internal port mismatch (expected {local_port}, got {returned_int_port})"
        ));
    }
    let ext_port = u16::from_be_bytes([buf[10], buf[11]]);
    let assigned_lifetime = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if ext_port == 0 {
        return Err("NAT-PMP assigned port 0".to_string());
    }

    Ok(PortMapping {
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), ext_port),
        protocol: PortMapProtocol::NatPmp,
        lifetime_secs: assigned_lifetime,
    })
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments()[0];
            (seg & 0xfe00) == 0xfc00 // Unique Local Address (fc00::/7)
        }
    }
}

fn is_allowed_upnp_host(host: &str, expected_peer_ip: Option<IpAddr>) -> Option<IpAddr> {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    // Require a literal IP address so DNS rebinding cannot redirect to metadata/loopback.
    let ip: IpAddr = bare.parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    if let IpAddr::V4(v4) = ip {
        if v4.is_link_local() {
            return None;
        }
    }
    if let Some(expected) = expected_peer_ip {
        if ip != expected {
            return None;
        }
    }
    if is_private_lan_ip(ip) {
        return Some(ip);
    }
    #[cfg(test)]
    if ip.is_loopback() {
        return Some(ip);
    }
    None
}

fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let trimmed = url.trim();
    if trimmed
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let rest = trimmed.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if !path.starts_with('/') || path.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    if authority.contains('@') || authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let h = &authority[..=end];
        let p = authority[end + 1..]
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(80);
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port, path.to_string()))
}

async fn http_request(
    host: &str,
    port: u16,
    request_bytes: &[u8],
) -> Result<String, String> {
    let addr = format!("{host}:{port}");
    let mut stream = tokio::time::timeout(PER_PROTOCOL_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("HTTP connect timed out for {addr}"))?
        .map_err(|e| format!("HTTP connect failed for {addr}: {e}"))?;

    tokio::time::timeout(PER_PROTOCOL_TIMEOUT, stream.write_all(request_bytes))
        .await
        .map_err(|_| "HTTP write timed out".to_string())?
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    let mut resp = Vec::new();
    let mut chunk = [0u8; 2048];
    let deadline = Instant::now() + PER_PROTOCOL_TIMEOUT;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() || resp.len() >= 65_536 {
            break;
        }
        match tokio::time::timeout(rem, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => resp.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }

    if resp.is_empty() {
        return Err("Empty HTTP response".to_string());
    }
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

fn http_body(raw_response: &str) -> &str {
    if let Some(idx) = raw_response.find("\r\n\r\n") {
        &raw_response[idx + 4..]
    } else if let Some(idx) = raw_response.find("\n\n") {
        &raw_response[idx + 2..]
    } else {
        raw_response
    }
}

fn http_status_ok(raw_response: &str) -> bool {
    let first_line = raw_response.lines().next().unwrap_or("");
    first_line.contains(" 200 ") || first_line.ends_with(" 200")
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut search = xml;
    while let Some(start_idx) = search.find(&open) {
        let after_open = &search[start_idx + open.len()..];
        let gt = after_open.find('>')?;
        let next_char = after_open.as_bytes().first().copied().unwrap_or(b' ');
        if next_char == b'>' || next_char == b' ' || next_char == b'\t' || next_char == b'\n' || next_char == b'\r' {
            let content = &after_open[gt + 1..];
            let end_idx = content.find(&close)?;
            return Some(content[..end_idx].trim().to_string());
        }
        search = &after_open[gt + 1..];
    }
    None
}

fn extract_upnp_service(xml: &str) -> Option<(String, String)> {
    let service_types = [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    let lower = xml.to_ascii_lowercase();
    for st in service_types {
        let st_lower = st.to_ascii_lowercase();
        let mut offset = 0usize;
        while let Some(pos) = lower[offset..].find(&st_lower) {
            let abs_pos = offset + pos;
            let service_end = lower[abs_pos..]
                .find("</service>")
                .map(|rel| abs_pos + rel)
                .unwrap_or(xml.len());
            let slice = &xml[abs_pos..service_end];
            if let Some(ctrl_url) = extract_xml_tag(slice, "controlURL") {
                if !ctrl_url.is_empty() {
                    return Some((st.to_string(), ctrl_url));
                }
            }
            offset = abs_pos + st_lower.len();
        }
    }
    None
}

fn is_valid_control_path(path: &str) -> bool {
    path.starts_with('/')
        && !path
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
}

fn resolve_control_url(base_url: &str, control_url: &str) -> Option<(String, u16, String)> {
    let trimmed = control_url.trim();
    if trimmed
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return None;
    }
    let (host, port, path) = if trimmed.starts_with("http://") {
        parse_http_url(trimmed)?
    } else {
        let (host, port, base_path) = parse_http_url(base_url)?;
        let path = if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            let dir = base_path.rfind('/').map(|i| &base_path[..=i]).unwrap_or("/");
            format!("{dir}{trimmed}")
        };
        (host, port, path)
    };
    if !is_valid_control_path(&path) {
        return None;
    }
    Some((host, port, path))
}

async fn soap_call(
    host: &str,
    port: u16,
    path: &str,
    service_type: &str,
    action: &str,
    body_inner: &str,
) -> Result<String, String> {
    if !is_valid_control_path(path) {
        return Err(format!("Rejected invalid UPnP control path: {path}"));
    }
    let envelope = format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:{action} xmlns:u=\"{service_type}\">{body_inner}</u:{action}></s:Body></s:Envelope>"
    );
    let host_header = if port == 80 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
Host: {host_header}\r\n\
Content-Type: text/xml; charset=\"utf-8\"\r\n\
SOAPAction: \"{service_type}#{action}\"\r\n\
Content-Length: {}\r\n\
Connection: close\r\n\r\n{envelope}",
        envelope.len()
    );
    let resp = http_request(host, port, req.as_bytes()).await?;
    if !http_status_ok(&resp) {
        let first = resp.lines().next().unwrap_or("unknown");
        return Err(format!("UPnP SOAP {action} failed: {first}"));
    }
    Ok(http_body(&resp).to_string())
}

/// Maps a UDP port against a known UPnP IGD device description `LOCATION` URL.
pub async fn map_upnp_at_location(
    location_url: &str,
    local_ip: Ipv4Addr,
    local_port: u16,
    lifetime_secs: u32,
) -> Result<PortMapping, String> {
    map_upnp_at_location_checked(location_url, None, local_ip, local_port, lifetime_secs).await
}

async fn map_upnp_at_location_checked(
    location_url: &str,
    expected_peer_ip: Option<IpAddr>,
    local_ip: Ipv4Addr,
    local_port: u16,
    lifetime_secs: u32,
) -> Result<PortMapping, String> {
    let (host, port, path) =
        parse_http_url(location_url).ok_or_else(|| format!("Invalid UPnP location URL: {location_url}"))?;
    let loc_ip = is_allowed_upnp_host(&host, expected_peer_ip)
        .ok_or_else(|| format!("Rejected disallowed UPnP location host: {host}"))?;
    let host_header = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let get_req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
    );
    let desc_resp = http_request(&host, port, get_req.as_bytes()).await?;
    if !http_status_ok(&desc_resp) {
        return Err("UPnP device description GET returned non-200".to_string());
    }
    let desc_xml = http_body(&desc_resp);
    let (service_type, ctrl_url) = extract_upnp_service(desc_xml)
        .ok_or_else(|| "UPnP description missing WANIPConnection/WANPPPConnection controlURL".to_string())?;
    let (ctrl_host, ctrl_port, ctrl_path) = resolve_control_url(location_url, &ctrl_url)
        .ok_or_else(|| format!("Failed to resolve UPnP control URL: {ctrl_url}"))?;
    if is_allowed_upnp_host(&ctrl_host, Some(loc_ip)).is_none() {
        return Err(format!("Rejected disallowed UPnP control host: {ctrl_host}"));
    }

    let add_body = format!(
        "<NewRemoteHost></NewRemoteHost>\
<NewExternalPort>{local_port}</NewExternalPort>\
<NewProtocol>UDP</NewProtocol>\
<NewInternalPort>{local_port}</NewInternalPort>\
<NewInternalClient>{local_ip}</NewInternalClient>\
<NewEnabled>1</NewEnabled>\
<NewPortMappingDescription>Wirebeam</NewPortMappingDescription>\
<NewLeaseDuration>{lifetime_secs}</NewLeaseDuration>"
    );
    soap_call(&ctrl_host, ctrl_port, &ctrl_path, &service_type, "AddPortMapping", &add_body).await?;

    let ext_ip_xml = soap_call(
        &ctrl_host,
        ctrl_port,
        &ctrl_path,
        &service_type,
        "GetExternalIPAddress",
        "",
    )
    .await?;
    let ext_ip_str = extract_xml_tag(&ext_ip_xml, "NewExternalIPAddress")
        .ok_or_else(|| "UPnP GetExternalIPAddress missing NewExternalIPAddress".to_string())?;
    let ext_ip: IpAddr = ext_ip_str
        .parse()
        .map_err(|_| format!("UPnP returned invalid external IP: {ext_ip_str}"))?;
    if !is_globally_routable_ip(ext_ip) {
        return Err(format!("UPnP returned non-routable external IP: {ext_ip}"));
    }

    Ok(PortMapping {
        external_addr: SocketAddr::new(ext_ip, local_port),
        protocol: PortMapProtocol::Upnp,
        lifetime_secs,
    })
}

fn parse_ssdp_location(response: &str) -> Option<String> {
    for line in response.lines() {
        if let Some((key, val)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case("location") {
                let loc = val.trim();
                if loc.starts_with("http://") {
                    return Some(loc.to_string());
                }
            }
        }
    }
    None
}

/// Discovers a UPnP IGD router via SSDP multicast and maps `local_port` over UDP.
pub async fn map_upnp(
    local_ip: Ipv4Addr,
    local_port: u16,
    lifetime_secs: u32,
) -> Result<PortMapping, String> {
    map_upnp_with_gateways(local_ip, local_port, lifetime_secs, &[]).await
}

async fn map_upnp_with_gateways(
    local_ip: Ipv4Addr,
    local_port: u16,
    lifetime_secs: u32,
    preferred_gateways: &[Ipv4Addr],
) -> Result<PortMapping, String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("UPnP SSDP socket bind failed: {e}"))?;
    let target: SocketAddr = SSDP_MULTICAST_ADDR.parse().unwrap();

    let search_targets = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    ];
    for st in search_targets {
        let msearch = format!(
            "M-SEARCH * HTTP/1.1\r\n\
HOST: {SSDP_MULTICAST_ADDR}\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 1\r\n\
ST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(msearch.as_bytes(), target).await;
    }

    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + PER_PROTOCOL_TIMEOUT;
    let mut locations: Vec<(String, IpAddr)> = Vec::new();
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() || locations.len() >= MAX_SSDP_LOCATIONS {
            break;
        }
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                if let Some(loc) = parse_ssdp_location(&text) {
                    if !locations.iter().any(|(existing, _)| existing == &loc) {
                        locations.push((loc, src.ip()));
                    }
                }
            }
            _ => break,
        }
    }

    if locations.is_empty() {
        return Err("No UPnP IGD gateway discovered via SSDP".to_string());
    }

    if !preferred_gateways.is_empty() {
        locations.sort_by_key(|(_, src_ip)| match src_ip {
            IpAddr::V4(v4) if preferred_gateways.contains(v4) => 0u8,
            _ => 1u8,
        });
    }

    let mut last_err = "UPnP port mapping failed".to_string();
    for (loc, src_ip) in locations {
        match map_upnp_at_location_checked(&loc, Some(src_ip), local_ip, local_port, lifetime_secs).await {
            Ok(mapping) => return Ok(mapping),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Attempts automatic router port mapping in order: PCP -> NAT-PMP -> UPnP.
pub async fn discover_port_mapping(local_port: u16, self_mesh_ip: Ipv4Addr) -> Option<PortMapping> {
    if local_port == 0 {
        return None;
    }
    let (local_ip, gateways) = tokio::task::spawn_blocking(move || {
        (
            find_local_lan_ip(self_mesh_ip),
            discover_gateway_candidates(self_mesh_ip),
        )
    })
    .await
    .ok()?;

    // 1. PCP (RFC 6887)
    if let Some(lan_ip) = local_ip {
        for &gw_ip in &gateways {
            let gw = SocketAddr::new(IpAddr::V4(gw_ip), PCP_NAT_PMP_PORT);
            if let Ok(mapping) = map_pcp(gw, lan_ip, local_port, DEFAULT_LIFETIME_SECS).await {
                return Some(mapping);
            }
        }
    }

    // 2. NAT-PMP (RFC 6886)
    for &gw_ip in &gateways {
        let gw = SocketAddr::new(IpAddr::V4(gw_ip), PCP_NAT_PMP_PORT);
        if let Ok(mapping) = map_nat_pmp(gw, local_port, DEFAULT_LIFETIME_SECS).await {
            return Some(mapping);
        }
    }

    // 3. UPnP IGD
    if let Some(lan_ip) = local_ip {
        if let Ok(mapping) =
            map_upnp_with_gateways(lan_ip, local_port, DEFAULT_LIFETIME_SECS, &gateways).await
        {
            return Some(mapping);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn pcp_maps_udp_port_against_mock_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw = server.local_addr().unwrap();
        let ext_ip = Ipv4Addr::new(198, 51, 100, 42);

        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, src) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, PCP_REQUEST_LEN);
            assert_eq!(buf[0], PCP_VERSION);
            assert_eq!(buf[1], PCP_OPCODE_MAP);
            assert_eq!(buf[36], PCP_PROTO_UDP);

            let mut resp = buf;
            resp[1] = PCP_OPCODE_MAP | PCP_RESPONSE_FLAG;
            resp[3] = 0; // Success
            resp[4..8].copy_from_slice(&1800u32.to_be_bytes());
            resp[42..44].copy_from_slice(&41820u16.to_be_bytes());
            resp[44..60].copy_from_slice(&encode_v4_mapped_v6(ext_ip));
            server.send_to(&resp, src).await.unwrap();
        });

        let mapping = map_pcp(gw, Ipv4Addr::new(192, 168, 1, 10), 41820, 3600)
            .await
            .unwrap();
        assert_eq!(mapping.protocol, PortMapProtocol::Pcp);
        assert_eq!(mapping.external_addr, "198.51.100.42:41820".parse().unwrap());
        assert_eq!(mapping.lifetime_secs, 1800);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn nat_pmp_maps_udp_port_against_mock_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw = server.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            // 1. External address request
            let (n, src) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 2);
            assert_eq!(&buf[..2], &[NAT_PMP_VERSION, NAT_PMP_OPCODE_EXT_ADDR]);
            let mut resp1 = [0u8; 12];
            resp1[0] = NAT_PMP_VERSION;
            resp1[1] = NAT_PMP_OPCODE_EXT_ADDR | 0x80;
            resp1[8..12].copy_from_slice(&[203, 0, 113, 9]);
            server.send_to(&resp1, src).await.unwrap();

            // 2. UDP map request
            let (n, src) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 12);
            assert_eq!(buf[0], NAT_PMP_VERSION);
            assert_eq!(buf[1], NAT_PMP_OPCODE_MAP_UDP);
            let int_port = u16::from_be_bytes([buf[4], buf[5]]);
            let mut resp2 = [0u8; 16];
            resp2[0] = NAT_PMP_VERSION;
            resp2[1] = NAT_PMP_OPCODE_MAP_UDP | 0x80;
            resp2[8..10].copy_from_slice(&int_port.to_be_bytes());
            resp2[10..12].copy_from_slice(&55000u16.to_be_bytes());
            resp2[12..16].copy_from_slice(&7200u32.to_be_bytes());
            server.send_to(&resp2, src).await.unwrap();
        });

        let mapping = map_nat_pmp(gw, 41820, 3600).await.unwrap();
        assert_eq!(mapping.protocol, PortMapProtocol::NatPmp);
        assert_eq!(mapping.external_addr, "203.0.113.9:55000".parse().unwrap());
        assert_eq!(mapping.lifetime_secs, 7200);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn upnp_maps_udp_port_against_mock_http_soap_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("GET /desc.xml") {
                    "<root><device><serviceList><service>\
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
<controlURL>/ctl/IPConn</controlURL>\
</service></serviceList></device></root>"
                } else if req.contains("AddPortMapping") {
                    assert!(req.contains("<NewProtocol>UDP</NewProtocol>"));
                    assert!(req.contains("<NewInternalPort>41820</NewInternalPort>"));
                    "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>"
                } else if req.contains("GetExternalIPAddress") {
                    "<s:Envelope><s:Body><u:GetExternalIPAddressResponse>\
<NewExternalIPAddress>198.51.100.77</NewExternalIPAddress>\
</u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
                } else {
                    ""
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let loc = format!("http://{addr}/desc.xml");
        let mapping = map_upnp_at_location(&loc, Ipv4Addr::new(192, 168, 1, 50), 41820, 3600)
            .await
            .unwrap();
        assert_eq!(mapping.protocol, PortMapProtocol::Upnp);
        assert_eq!(mapping.external_addr, "198.51.100.77:41820".parse().unwrap());
        assert_eq!(mapping.lifetime_secs, 3600);
        srv.await.unwrap();
    }

    #[test]
    fn rejects_upnp_ssrf_and_crlf_injection() {
        assert!(parse_http_url("http://192.168.1.1/desc.xml\r\nX-Injected: 1").is_none());
        assert!(parse_http_url("http://192.168.1.1/desc.xml with space").is_none());
        assert!(parse_http_url("http://user@192.168.1.1/desc.xml").is_none());
        assert!(is_allowed_upnp_host("169.254.169.254", None).is_none());
        assert!(is_allowed_upnp_host("8.8.8.8", None).is_none());
        assert!(is_allowed_upnp_host("evil.local", None).is_none());
        assert!(is_allowed_upnp_host("192.168.1.2", Some("192.168.1.1".parse().unwrap())).is_none());
        assert_eq!(
            is_allowed_upnp_host("192.168.1.1", Some("192.168.1.1".parse().unwrap())),
            Some("192.168.1.1".parse().unwrap())
        );

        // Relative controlURL CRLF / control-byte / whitespace injection rejected.
        let base = "http://192.168.1.1:5000/root/desc.xml";
        assert!(resolve_control_url(base, "/ctl/IPConn\r\nX-Injected: 1").is_none());
        assert!(resolve_control_url(base, "rel\nHTTP/1.1").is_none());
        assert!(resolve_control_url(base, "/ctl/IP Conn").is_none());
        assert!(resolve_control_url(base, "/ctl/\0IPConn").is_none());
        assert!(resolve_control_url(base, "/ctl/\x7fIPConn").is_none());
        assert_eq!(
            resolve_control_url(base, "ctl/IPConn"),
            Some(("192.168.1.1".to_string(), 5000, "/root/ctl/IPConn".to_string()))
        );
        assert!(!is_valid_control_path("relative/no-slash"));
        assert!(!is_valid_control_path("/ok\r\nHost: evil"));

        // Non-routable external IPs rejected.
        assert!(!is_globally_routable_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("169.254.1.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("224.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_globally_routable_ip("fe80::1".parse().unwrap()));
        assert!(!is_globally_routable_ip("fd00::1".parse().unwrap()));
        assert!(is_globally_routable_ip("198.51.100.42".parse().unwrap()));
    }

    #[tokio::test]
    async fn soap_call_rejects_crlf_path_and_nat_pmp_rejects_mismatched_internal_port() {
        assert!(soap_call("127.0.0.1", 80, "/ctl\r\nEvil: 1", "s", "a", "").await.is_err());

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw = server.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (_, src) = server.recv_from(&mut buf).await.unwrap();
            let mut resp1 = [0u8; 12];
            resp1[0] = NAT_PMP_VERSION;
            resp1[1] = NAT_PMP_OPCODE_EXT_ADDR | 0x80;
            resp1[8..12].copy_from_slice(&[203, 0, 113, 9]);
            server.send_to(&resp1, src).await.unwrap();

            let (_, src) = server.recv_from(&mut buf).await.unwrap();
            let mut resp2 = [0u8; 16];
            resp2[0] = NAT_PMP_VERSION;
            resp2[1] = NAT_PMP_OPCODE_MAP_UDP | 0x80;
            resp2[8..10].copy_from_slice(&9999u16.to_be_bytes()); // wrong internal port
            resp2[10..12].copy_from_slice(&55000u16.to_be_bytes());
            resp2[12..16].copy_from_slice(&7200u32.to_be_bytes());
            server.send_to(&resp2, src).await.unwrap();
        });

        assert!(map_nat_pmp(gw, 41820, 3600).await.is_err());
        srv.await.unwrap();
    }
}
