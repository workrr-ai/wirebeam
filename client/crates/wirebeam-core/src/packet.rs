use crate::state::Protocol;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerIpv4Meta {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub icmp_id: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Meta {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<u8>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub icmp_id: Option<u16>,
    pub icmp_inner: Option<Box<InnerIpv4Meta>>,
    pub is_fragment: bool,
}

fn parse_icmp_inner_ipv4(inner: &[u8]) -> Option<InnerIpv4Meta> {
    if inner.len() < 20 || (inner[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((inner[0] & 0x0f) as usize) * 4;
    if ihl < 20 || inner.len() < ihl {
        return None;
    }
    let flags_frag = u16::from_be_bytes([inner[6], inner[7]]);
    if (flags_frag & 0x3fff) != 0 {
        return None;
    }
    let proto_num = inner[9];
    let src_ip = Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]);
    let dst_ip = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
    let (protocol, src_port, dst_port, icmp_id) = match proto_num {
        6 => {
            if inner.len() < ihl + 4 {
                return None;
            }
            let sp = u16::from_be_bytes([inner[ihl], inner[ihl + 1]]);
            let dp = u16::from_be_bytes([inner[ihl + 2], inner[ihl + 3]]);
            (Protocol::Tcp, Some(sp), Some(dp), None)
        }
        17 => {
            if inner.len() < ihl + 4 {
                return None;
            }
            let sp = u16::from_be_bytes([inner[ihl], inner[ihl + 1]]);
            let dp = u16::from_be_bytes([inner[ihl + 2], inner[ihl + 3]]);
            (Protocol::Udp, Some(sp), Some(dp), None)
        }
        1 => {
            let iid = if inner.len() >= ihl + 6 && inner[ihl] == 8 {
                Some(u16::from_be_bytes([inner[ihl + 4], inner[ihl + 5]]))
            } else {
                None
            };
            (Protocol::Icmp, None, None, iid)
        }
        _ => (Protocol::Other(proto_num), None, None, None),
    };
    Some(InnerIpv4Meta {
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        icmp_id,
    })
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
    let total_length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_length < ihl || total_length > packet.len() {
        return None;
    }
    let packet = &packet[..total_length];

    // Check IPv4 flags/fragment offset: MF bit (0x2000) or non-zero offset (0x1fff).
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    let is_fragment = (flags_frag & 0x3fff) != 0;

    let proto_num = packet[9];
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    let (protocol, src_port, dst_port, tcp_flags, icmp_type, icmp_code, icmp_id, icmp_inner) =
        if is_fragment {
            match proto_num {
                6 => (Protocol::Tcp, None, None, None, None, None, None, None),
                17 => (Protocol::Udp, None, None, None, None, None, None, None),
                1 => (Protocol::Icmp, None, None, None, None, None, None, None),
                _ => (Protocol::Other(proto_num), None, None, None, None, None, None, None),
            }
        } else {
            match proto_num {
                6 => {
                    if packet.len() < ihl + 4 {
                        return None;
                    }
                    let flags = if packet.len() >= ihl + 14 {
                        Some(packet[ihl + 13])
                    } else {
                        None
                    };
                    let sp = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
                    let dp = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
                    (Protocol::Tcp, Some(sp), Some(dp), flags, None, None, None, None)
                }
                17 => {
                    if packet.len() < ihl + 4 {
                        return None;
                    }
                    let sp = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
                    let dp = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
                    (Protocol::Udp, Some(sp), Some(dp), None, None, None, None, None)
                }
                1 => {
                    let itype = if packet.len() > ihl {
                        Some(packet[ihl])
                    } else {
                        None
                    };
                    let icode = if packet.len() > ihl + 1 {
                        Some(packet[ihl + 1])
                    } else {
                        None
                    };
                    let iid = if packet.len() >= ihl + 6 && matches!(itype, Some(0) | Some(8)) {
                        Some(u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]))
                    } else {
                        None
                    };
                    let inner = if itype == Some(3) && icode == Some(4) && packet.len() >= ihl + 28 {
                        parse_icmp_inner_ipv4(&packet[ihl + 8..]).map(Box::new)
                    } else {
                        None
                    };
                    (Protocol::Icmp, None, None, None, itype, icode, iid, inner)
                }
                _ => (Protocol::Other(proto_num), None, None, None, None, None, None, None),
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
        icmp_code,
        icmp_id,
        icmp_inner,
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

    #[test]
    fn validates_total_length_and_rejects_truncated_l4_headers() {
        // total_length < ihl
        let mut short_total = build_ipv4(6, 51234, 443);
        short_total[2..4].copy_from_slice(&16u16.to_be_bytes());
        assert!(parse_ipv4_meta(&short_total).is_none());

        // total_length > packet.len()
        let mut over_total = build_ipv4(6, 51234, 443);
        over_total[2..4].copy_from_slice(&64u16.to_be_bytes());
        assert!(parse_ipv4_meta(&over_total).is_none());

        // Truncated TCP lacking 4-byte ports
        let mut trunc_tcp = vec![0u8; 22];
        trunc_tcp[0] = 0x45;
        trunc_tcp[2..4].copy_from_slice(&22u16.to_be_bytes());
        trunc_tcp[9] = 6;
        assert!(parse_ipv4_meta(&trunc_tcp).is_none());

        // Truncated UDP lacking 4-byte ports
        let mut trunc_udp = vec![0u8; 23];
        trunc_udp[0] = 0x45;
        trunc_udp[2..4].copy_from_slice(&23u16.to_be_bytes());
        trunc_udp[9] = 17;
        assert!(parse_ipv4_meta(&trunc_udp).is_none());
    }

    #[test]
    fn parses_icmp_fragmentation_needed_inner_flow() {
        // Outer IPv4 (20) + ICMP hdr (8) + Inner IPv4 (20) + Inner TCP ports/hdr (8) = 56 bytes.
        let mut pkt = vec![0u8; 56];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&56u16.to_be_bytes());
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&[10, 13, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 13, 0, 2]);
        // ICMP Type 3 (Dest Unreachable), Code 4 (Fragmentation Needed), MTU 1380
        pkt[20] = 3;
        pkt[21] = 4;
        pkt[26..28].copy_from_slice(&1380u16.to_be_bytes());
        // Embedded original outbound IPv4 packet (total_len=1420 > quoted slice)
        pkt[28] = 0x45;
        pkt[30..32].copy_from_slice(&1420u16.to_be_bytes());
        pkt[37] = 6; // TCP
        pkt[40..44].copy_from_slice(&[10, 13, 0, 2]);
        pkt[44..48].copy_from_slice(&[10, 13, 0, 3]);
        pkt[48..50].copy_from_slice(&51234u16.to_be_bytes());
        pkt[50..52].copy_from_slice(&443u16.to_be_bytes());

        let meta = parse_ipv4_meta(&pkt).unwrap();
        assert_eq!(meta.protocol, Protocol::Icmp);
        assert_eq!(meta.icmp_type, Some(3));
        assert_eq!(meta.icmp_code, Some(4));
        let inner = meta.icmp_inner.expect("expected parsed inner IPv4 meta");
        assert_eq!(inner.src_ip, Ipv4Addr::new(10, 13, 0, 2));
        assert_eq!(inner.dst_ip, Ipv4Addr::new(10, 13, 0, 3));
        assert_eq!(inner.protocol, Protocol::Tcp);
        assert_eq!(inner.src_port, Some(51234));
        assert_eq!(inner.dst_port, Some(443));
    }
}
