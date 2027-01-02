use crate::state::Protocol;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Meta {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<u8>,
    pub icmp_type: Option<u8>,
    pub icmp_id: Option<u16>,
    pub is_fragment: bool,
}

/// Parses an IPv4 packet header and extracts L3/L4 metadata for deterministic ACL enforcement.
pub fn parse_ipv4_meta(packet: &[u8]) -> Option<Ipv4Meta> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    // Check IPv4 flags/fragment offset: MF bit (0x2000) or non-zero offset (0x1fff).
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    let is_fragment = (flags_frag & 0x3fff) != 0;

    let proto_num = packet[9];
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    let (protocol, src_port, dst_port, tcp_flags, icmp_type, icmp_id) = if is_fragment {
        match proto_num {
            6 => (Protocol::Tcp, None, None, None, None, None),
            17 => (Protocol::Udp, None, None, None, None, None),
            1 => (Protocol::Icmp, None, None, None, None, None),
            _ => (Protocol::Other(proto_num), None, None, None, None, None),
        }
    } else {
        match proto_num {
            6 => {
                let flags = if packet.len() >= ihl + 14 {
                    Some(packet[ihl + 13])
                } else {
                    None
                };
                if packet.len() >= ihl + 4 {
                    let sp = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
                    let dp = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
                    (Protocol::Tcp, Some(sp), Some(dp), flags, None, None)
                } else {
                    (Protocol::Tcp, None, None, flags, None, None)
                }
            }
            17 => {
                if packet.len() >= ihl + 4 {
                    let sp = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
                    let dp = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
                    (Protocol::Udp, Some(sp), Some(dp), None, None, None)
                } else {
                    (Protocol::Udp, None, None, None, None, None)
                }
            }
            1 => {
                let itype = if packet.len() > ihl {
                    Some(packet[ihl])
                } else {
                    None
                };
                let iid = if packet.len() >= ihl + 6 && matches!(itype, Some(0) | Some(8)) {
                    Some(u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]))
                } else {
                    None
                };
                (Protocol::Icmp, None, None, None, itype, iid)
            }
            _ => (Protocol::Other(proto_num), None, None, None, None, None),
        }
    };

    Some(Ipv4Meta {
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        tcp_flags,
        icmp_type,
        icmp_id,
        is_fragment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4(proto: u8, src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&[100, 64, 0, 2]);
        p[16..20].copy_from_slice(&[100, 64, 0, 3]);
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    #[test]
    fn parses_tcp_udp_and_icmp() {
        let tcp = parse_ipv4_meta(&build_ipv4(6, 51234, 5432)).unwrap();
        assert_eq!(tcp.protocol, Protocol::Tcp);
        assert_eq!(tcp.dst_port, Some(5432));
        assert_eq!(tcp.src_ip, Ipv4Addr::new(100, 64, 0, 2));
        assert!(!tcp.is_fragment);

        let udp = parse_ipv4_meta(&build_ipv4(17, 40000, 53)).unwrap();
        assert_eq!(udp.protocol, Protocol::Udp);
        assert_eq!(udp.dst_port, Some(53));
        assert!(!udp.is_fragment);

        let icmp = parse_ipv4_meta(&build_ipv4(1, 0, 0)).unwrap();
        assert_eq!(icmp.protocol, Protocol::Icmp);
        assert_eq!(icmp.dst_port, None);
        assert!(!icmp.is_fragment);

        let gre = parse_ipv4_meta(&build_ipv4(47, 0, 0)).unwrap();
        assert_eq!(gre.protocol, Protocol::Other(47));
        assert_eq!(gre.dst_port, None);
    }

    #[test]
    fn detects_ipv4_fragments() {
        let mut mf = build_ipv4(6, 51234, 22);
        mf[6] = 0x20; // More Fragments (MF) bit
        let meta_mf = parse_ipv4_meta(&mf).unwrap();
        assert!(meta_mf.is_fragment);
        assert_eq!(meta_mf.dst_port, None);

        let mut off = build_ipv4(17, 40000, 53);
        off[7] = 0x10; // Non-zero fragment offset
        let meta_off = parse_ipv4_meta(&off).unwrap();
        assert!(meta_off.is_fragment);
        assert_eq!(meta_off.dst_port, None);

        // DF (Don't Fragment, 0x4000) is NOT fragmentation.
        let mut df = build_ipv4(6, 51234, 443);
        df[6] = 0x40;
        let meta_df = parse_ipv4_meta(&df).unwrap();
        assert!(!meta_df.is_fragment);
        assert_eq!(meta_df.dst_port, Some(443));
    }
}
