use crate::state::MeshState;
use std::net::Ipv4Addr;

pub const DNS_TYPE_A: u16 = 1;

fn matches_dns_suffix_ci(q: &str, suffix: &str) -> bool {
    let s = suffix.trim_end_matches('.');
    !s.is_empty()
        && q.len() > s.len() + 1
        && q.as_bytes()[q.len() - s.len() - 1] == b'.'
        && q[q.len() - s.len()..].eq_ignore_ascii_case(s)
}

fn is_valid_dns_label(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label[0] != b'-'
        && label[label.len() - 1] != b'-'
        && label.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Parses a single DNS QNAME into a caller-supplied stack buffer without heap allocation.
/// Returns `(qname_len, qtype, question_end_offset)`.
fn parse_dns_query_buf<'a>(packet: &[u8], out: &'a mut [u8; 255]) -> Option<(&'a str, u16, usize)> {
    if packet.len() < 17 {
        return None;
    }
    // RFC 1035: require QR=0 (query) and OPCODE=0 (standard query).
    let flags_hi = packet[2];
    if (flags_hi & 0x80) != 0 || ((flags_hi >> 3) & 0x0f) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut idx = 12usize;
    let mut pos = 0usize;
    let mut label_count = 0usize;
    while idx < packet.len() {
        let len = packet[idx] as usize;
        idx += 1;
        if len == 0 {
            break;
        }
        // Reject compression pointers (high bits) and oversized labels.
        if len > 63 || idx + len > packet.len() {
            return None;
        }
        let label = &packet[idx..idx + len];
        if !is_valid_dns_label(label) {
            return None;
        }
        let needed = len + usize::from(label_count > 0);
        if pos + needed > 253 {
            return None;
        }
        if label_count > 0 {
            out[pos] = b'.';
            pos += 1;
        }
        out[pos..pos + len].copy_from_slice(label);
        pos += len;
        label_count += 1;
        idx += len;
    }
    if idx + 4 > packet.len() || label_count == 0 {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[idx], packet[idx + 1]]);
    let qclass = u16::from_be_bytes([packet[idx + 2], packet[idx + 3]]);
    if qclass != 1 {
        return None;
    }
    let qname = std::str::from_utf8(&out[..pos]).ok()?;
    Some((qname, qtype, idx + 4))
}

/// Zero-clone DNS resolution across borrowed `MeshState` references:
/// 1. Longest matching `dns_suffix` (deterministic tie-break by suffix, network_name, self_ipv4).
/// 2. Bare hostname match across BeamDNS-enabled networks in deterministic order.
pub fn resolve_multi_mesh_dns_refs(states: &[&MeshState], qname: &str) -> Option<Ipv4Addr> {
    let q = qname.trim().trim_end_matches('.');
    if q.is_empty() {
        return None;
    }

    // Pass 1: longest exact suffix match with deterministic ordering.
    let mut best_len = 0usize;
    for st in states {
        let suffix = st.dns_suffix.trim_end_matches('.');
        if matches_dns_suffix_ci(q, suffix) && suffix.len() > best_len {
            best_len = suffix.len();
        }
    }
    if best_len > 0 {
        let mut candidates: Vec<&MeshState> = states
            .iter()
            .copied()
            .filter(|st| {
                let suffix = st.dns_suffix.trim_end_matches('.');
                suffix.len() == best_len && matches_dns_suffix_ci(q, suffix)
            })
            .collect();
        candidates.sort_by(|a, b| {
            a.dns_suffix
                .to_ascii_lowercase()
                .cmp(&b.dns_suffix.to_ascii_lowercase())
                .then_with(|| a.network_name.cmp(&b.network_name))
                .then_with(|| a.self_ipv4.cmp(&b.self_ipv4))
        });
        for st in candidates {
            if let Some(ip) = st.resolve_name_ip(q) {
                return Some(ip);
            }
        }
        return None;
    }

    // Pass 2: bare hostname match (no dots), deterministic order.
    if !q.contains('.') {
        let mut candidates: Vec<&MeshState> = states
            .iter()
            .copied()
            .filter(|st| st.magic_dns_enabled)
            .collect();
        candidates.sort_by(|a, b| {
            a.dns_suffix
                .to_ascii_lowercase()
                .cmp(&b.dns_suffix.to_ascii_lowercase())
                .then_with(|| a.network_name.cmp(&b.network_name))
                .then_with(|| a.self_ipv4.cmp(&b.self_ipv4))
        });
        for st in candidates {
            if let Some(ip) = st.resolve_name_ip(q) {
                return Some(ip);
            }
        }
    }

    None
}

/// Resolves a DNS query hostname strictly against approved mesh devices and
/// Wirebeam's per-network local `ai.<dns_suffix>` binding.
pub fn resolve_mesh_dns(state: &MeshState, qname: &str) -> Option<String> {
    state.resolve_name_ip(qname).map(|ip| ip.to_string())
}

/// Resolves a DNS query across multiple simultaneously connected mesh networks:
/// 1. Longest exact `dns_suffix` match (`<name>.<suffix>` or `ai.<suffix>`).
/// 2. Bare hostname match across networks with BeamDNS enabled (deterministic order).
pub fn resolve_multi_mesh_dns(states: &[MeshState], qname: &str) -> Option<String> {
    let refs: Vec<&MeshState> = states.iter().collect();
    resolve_multi_mesh_dns_refs(&refs, qname).map(|ip| ip.to_string())
}

/// Parses a single DNS QNAME and QTYPE from an RFC 1035 query packet.
/// Returns `(name, qtype, question_end_offset)`.
pub fn parse_dns_query(packet: &[u8]) -> Option<(String, u16, usize)> {
    let mut buf = [0u8; 255];
    let (qname, qtype, qend) = parse_dns_query_buf(packet, &mut buf)?;
    Some((qname.to_string(), qtype, qend))
}

/// Builds a minimal RFC 1035 authoritative A-record response packet (TTL 60s, AA=1, RA=0).
pub fn build_a_response(query: &[u8], question_end: usize, ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end + 16);
    resp.extend_from_slice(&query[..question_end]);
    resp[2] = 0x84 | (query[2] & 0x01); // QR=1, AA=1, preserve RD
    resp[3] = 0x00; // RA=0, NOERROR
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

/// Builds an instant RFC 1035 authoritative NOERROR / ANCOUNT=0 response (NODATA, AA=1, RA=0)
/// so AAAA/HTTPS/SVCB queries for known mesh peers don't hang waiting for a timeout.
pub fn build_nodata_response(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = query[..question_end].to_vec();
    resp[2] = 0x84 | (query[2] & 0x01); // QR=1, AA=1, preserve RD
    resp[3] = 0x00; // RA=0, RCODE=0 (NOERROR)
    resp[6] = 0x00;
    resp[7] = 0x00; // ANCOUNT=0
    resp[8] = 0x00;
    resp[9] = 0x00;
    resp[10] = 0x00;
    resp[11] = 0x00;
    resp
}

/// Builds an instant RFC 1035 authoritative NXDOMAIN response (RCODE=3, AA=1, RA=0) for unknown hostnames.
pub fn build_nxdomain_response(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = query[..question_end].to_vec();
    resp[2] = 0x84 | (query[2] & 0x01); // QR=1, AA=1, preserve RD
    resp[3] = 0x03; // RA=0, RCODE=3 (NXDOMAIN)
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
    let mut buf = [0u8; 255];
    let (qname, qtype, qend) = parse_dns_query_buf(query, &mut buf)?;
    let ip = state.resolve_name_ip(qname);
    let resp = match (qtype, ip) {
        (DNS_TYPE_A, Some(ip)) => build_a_response(query, qend, ip),
        (_, Some(_)) => build_nodata_response(query, qend),
        (_, None) => build_nxdomain_response(query, qend),
    };
    Some(resp)
}

/// Handles a raw RFC 1035 DNS query payload across borrowed `MeshState` references (zero-clone).
pub fn handle_multi_dns_query_refs(states: &[&MeshState], query: &[u8]) -> Option<Vec<u8>> {
    let mut buf = [0u8; 255];
    let (qname, qtype, qend) = parse_dns_query_buf(query, &mut buf)?;
    let ip = resolve_multi_mesh_dns_refs(states, qname);
    let resp = match (qtype, ip) {
        (DNS_TYPE_A, Some(ip)) => build_a_response(query, qend, ip),
        (_, Some(_)) => build_nodata_response(query, qend),
        (_, None) => build_nxdomain_response(query, qend),
    };
    Some(resp)
}

/// Handles a raw RFC 1035 DNS query payload across multiple simultaneous `MeshState`s.
pub fn handle_multi_dns_query(states: &[MeshState], query: &[u8]) -> Option<Vec<u8>> {
    let refs: Vec<&MeshState> = states.iter().collect();
    handle_multi_dns_query_refs(&refs, query)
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
        // Bare name matches deterministically by sorted suffix (glass < work).
        assert_eq!(resolve_multi_mesh_dns(&states, "db"), Some("10.13.0.3".into()));
    }

    #[test]
    fn rejects_invalid_qdcount_and_non_ldh_labels_and_clears_ra() {
        fn build_query(qdcount: u16, labels: &[&[u8]]) -> Vec<u8> {
            let mut pkt = vec![0u8; 12];
            pkt[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
            pkt[2] = 0x01; // RD=1
            pkt[4..6].copy_from_slice(&qdcount.to_be_bytes());
            for lbl in labels {
                pkt.push(lbl.len() as u8);
                pkt.extend_from_slice(lbl);
            }
            pkt.push(0);
            pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
            pkt
        }

        let s = mk_state("mac", "10.13.0.2", "glass.wirebeam.io", "db", "10.13.0.3");
        // qdcount != 1 rejected
        assert!(parse_dns_query(&build_query(2, &[b"db", b"glass", b"wirebeam", b"io"])).is_none());
        assert!(parse_dns_query(&build_query(0, &[b"db"])).is_none());
        // Single label containing '.' rejected
        assert!(parse_dns_query(&build_query(1, &[b"db.glass.wirebeam.io"])).is_none());
        // Label containing control byte / whitespace rejected
        assert!(parse_dns_query(&build_query(1, &[b"db\x00x"])).is_none());
        assert!(parse_dns_query(&build_query(1, &[b"db name"])).is_none());
        assert!(parse_dns_query(&build_query(1, &[b"-bad"])).is_none());

        // Valid query produces authoritative response with RA=0 (bit 7 of byte 3 clear)
        let q = build_query(1, &[b"db", b"glass", b"wirebeam", b"io"]);
        let resp = handle_dns_query(&s, &q).unwrap();
        assert_eq!(resp[2] & 0x84, 0x84); // QR=1, AA=1
        assert_eq!(resp[3] & 0x80, 0x00); // RA=0
        assert_eq!(&resp[resp.len() - 4..], &[10, 13, 0, 3]);

        // Overlapping suffixes prefer longest match deterministically regardless of slice order.
        let s_short = mk_state("mac", "10.13.0.2", "wirebeam.io", "db", "10.13.0.3");
        let s_long = mk_state("mac", "10.20.0.2", "sub.wirebeam.io", "db", "10.20.0.9");
        assert_eq!(
            resolve_multi_mesh_dns(&[s_short.clone(), s_long.clone()], "db.sub.wirebeam.io"),
            Some("10.20.0.9".into())
        );
        assert_eq!(
            resolve_multi_mesh_dns(&[s_long, s_short], "db.sub.wirebeam.io"),
            Some("10.20.0.9".into())
        );
    }
}
