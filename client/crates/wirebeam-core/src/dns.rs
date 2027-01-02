use crate::state::MeshState;
use std::net::Ipv4Addr;

pub const DNS_TYPE_A: u16 = 1;

/// Resolves a DNS query hostname strictly against approved mesh devices and
/// Wirebeam's per-network local `ai.<dns_suffix>` binding.
pub fn resolve_mesh_dns(state: &MeshState, qname: &str) -> Option<String> {
    let q = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if q.is_empty() {
        return None;
    }
    state.resolve_name(&q)
}

/// Resolves a DNS query across multiple simultaneously connected mesh networks:
/// 1. Exact `dns_suffix` match (`<name>.<suffix>` or `ai.<suffix>`).
/// 2. Bare hostname match across networks with BeamDNS enabled.
pub fn resolve_multi_mesh_dns(states: &[MeshState], qname: &str) -> Option<String> {
    let q = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if q.is_empty() {
        return None;
    }

    // Pass 1: exact suffix match.
    for st in states {
        let suffix = st.dns_suffix.to_ascii_lowercase();
        if !suffix.is_empty() && (q.ends_with(&format!(".{suffix}")) || q == format!("ai.{suffix}")) {
            return st.resolve_name(&q);
        }
    }

    // Pass 2: bare hostname match (no dots).
    if !q.contains('.') {
        for st in states {
            if st.magic_dns_enabled {
                if let Some(ip) = st.resolve_name(&q) {
                    return Some(ip);
                }
            }
        }
    }

    None
}

/// Parses a single DNS QNAME and QTYPE from an RFC 1035 query packet.
/// Returns `(name, qtype, question_end_offset)`.
pub fn parse_dns_query(packet: &[u8]) -> Option<(String, u16, usize)> {
    if packet.len() < 17 {
        return None;
    }
    // RFC 1035: require QR=0 (query) and OPCODE=0 (standard query).
    let flags_hi = packet[2];
    if (flags_hi & 0x80) != 0 || ((flags_hi >> 3) & 0x0f) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut labels = Vec::new();
    let mut idx = 12;
    while idx < packet.len() {
        let len = packet[idx] as usize;
        idx += 1;
        if len == 0 {
            break;
        }
        if len > 63 || idx + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[idx..idx + len]).ok()?;
        labels.push(label.to_string());
        idx += len;
    }
    if idx + 4 > packet.len() || labels.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[idx], packet[idx + 1]]);
    let qclass = u16::from_be_bytes([packet[idx + 2], packet[idx + 3]]);
    if qclass != 1 {
        return None;
    }
    // Skip QTYPE (2) and QCLASS (2)
    Some((labels.join("."), qtype, idx + 4))
}

/// Builds a minimal RFC 1035 A-record response packet (TTL 60s).
pub fn build_a_response(query: &[u8], question_end: usize, ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end + 16);
    resp.extend_from_slice(&query[..question_end]);
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80; // RA=1, NOERROR
    resp[6] = 0x00;
    resp[7] = 0x01; // ANCOUNT=1
    resp[8] = 0x00;
    resp[9] = 0x00;
    resp[10] = 0x00;
    resp[11] = 0x00;
    // Compression pointer to offset 12 (QNAME), TYPE A (1), CLASS IN (1), TTL 60, RDLEN 4
    resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04]);
    resp.extend_from_slice(&ip.octets());
    resp
}

/// Builds an instant RFC 1035 NOERROR / ANCOUNT=0 response (NODATA) so AAAA/HTTPS/SVCB
/// queries for known mesh peers don't hang waiting for a timeout.
pub fn build_nodata_response(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = query[..question_end].to_vec();
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
    resp[6] = 0x00;
    resp[7] = 0x00; // ANCOUNT=0
    resp[8] = 0x00;
    resp[9] = 0x00;
    resp[10] = 0x00;
    resp[11] = 0x00;
    resp
}

/// Builds an instant RFC 1035 NXDOMAIN response (RCODE=3) for unknown hostnames.
pub fn build_nxdomain_response(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = query[..question_end].to_vec();
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
    resp[6] = 0x00;
    resp[7] = 0x00; // ANCOUNT=0
    resp[8] = 0x00;
    resp[9] = 0x00;
    resp[10] = 0x00;
    resp[11] = 0x00;
    resp
}

/// Handles a raw RFC 1035 DNS query payload against `MeshState`.
/// Returns `None` if the packet is not a valid standard IN query.
pub fn handle_dns_query(state: &MeshState, query: &[u8]) -> Option<Vec<u8>> {
    let (qname, qtype, qend) = parse_dns_query(query)?;
    let ip_str = resolve_mesh_dns(state, &qname);
    let resp = match (qtype, ip_str.and_then(|s| s.parse::<Ipv4Addr>().ok())) {
        (DNS_TYPE_A, Some(ip)) => build_a_response(query, qend, ip),
        (_, Some(_)) => build_nodata_response(query, qend),
        (_, None) => build_nxdomain_response(query, qend),
    };
    Some(resp)
}

/// Handles a raw RFC 1035 DNS query payload across multiple simultaneous `MeshState`s.
pub fn handle_multi_dns_query(states: &[MeshState], query: &[u8]) -> Option<Vec<u8>> {
    let (qname, qtype, qend) = parse_dns_query(query)?;
    let ip_str = resolve_multi_mesh_dns(states, &qname);
    let resp = match (qtype, ip_str.and_then(|s| s.parse::<Ipv4Addr>().ok())) {
        (DNS_TYPE_A, Some(ip)) => build_a_response(query, qend, ip),
        (_, Some(_)) => build_nodata_response(query, qend),
        (_, None) => build_nxdomain_response(query, qend),
    };
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PeerInfo;

    fn mk_state(name: &str, self_ip: &str, suffix: &str, peer_name: &str, peer_ip: &str) -> MeshState {
        MeshState {
            self_name: name.into(),
            self_ipv4: format!("{self_ip}/32"),
            dns_suffix: suffix.into(),
            magic_dns_enabled: true,
            approved: true,
            peers: vec![PeerInfo {
                id: format!("p_{peer_name}"),
                name: peer_name.into(),
                wg_public_key: "pub".into(),
                ipv4_cidr: format!("{peer_ip}/32"),
                tags: vec![],
                endpoints: vec![],
                nat_type: Default::default(),
                online: true,
                approved: true,
                is_exit_node: false,
                egress_ip: None,
            }],
            ..MeshState::default()
        }
    }

    #[test]
    fn resolves_across_multiple_networks_with_distinct_suffixes() {
        let s1 = mk_state("mac", "10.13.0.2", "glass.wirebeam.io", "db", "10.13.0.3");
        let s2 = mk_state("mac", "100.64.1.2", "work.wirebeam.io", "db", "100.64.1.5");
        let states = vec![s1, s2];

        assert_eq!(
            resolve_multi_mesh_dns(&states, "db.glass.wirebeam.io"),
            Some("10.13.0.3".into())
        );
        assert_eq!(
            resolve_multi_mesh_dns(&states, "db.work.wirebeam.io"),
            Some("100.64.1.5".into())
        );
        assert_eq!(
            resolve_multi_mesh_dns(&states, "mac.work.wirebeam.io"),
            Some("100.64.1.2".into())
        );
        assert_eq!(
            resolve_multi_mesh_dns(&states, "missing.work.wirebeam.io"),
            None
        );
        // Bare name matches first enabled network.
        assert_eq!(resolve_multi_mesh_dns(&states, "db"), Some("10.13.0.3".into()));
    }
}
