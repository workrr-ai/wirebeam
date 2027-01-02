use crate::crypto::{decode_public_key, CryptoError, WirebeamKeypair};
use boringtun::noise::{Tunn, TunnResult};

/// Thin per-peer WireGuard session wrapper around Cloudflare's `boringtun`.
pub struct PeerTunnel {
    tunn: Tunn,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl PeerTunnel {
    pub fn new(local: &WirebeamKeypair, peer_pub_b64: &str, index: u32) -> Result<Self, CryptoError> {
        let peer_pub = decode_public_key(peer_pub_b64)?;
        let tunn = Tunn::new(
            local.static_secret(),
            peer_pub,
            None,
            Some(25),
            index,
            None,
        );
        Ok(Self {
            tunn,
            tx_bytes: 0,
            rx_bytes: 0,
        })
    }

    pub fn format_handshake_initiation<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        self.tunn.format_handshake_initiation(dst, true)
    }

    pub fn encapsulate<'a>(&mut self, ip_packet: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        let res = self.tunn.encapsulate(ip_packet, dst);
        if let TunnResult::WriteToNetwork(data) = &res {
            self.tx_bytes += data.len() as u64;
        }
        res
    }

    pub fn decapsulate<'a>(&mut self, wire_packet: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        let res = self.tunn.decapsulate(None, wire_packet, dst);
        if let TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _) = &res {
            self.rx_bytes += data.len() as u64;
        }
        res
    }

    pub fn update_timers<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        self.tunn.update_timers(dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boringtun_handshake_and_ipv4_roundtrip() {
        let a_kp = WirebeamKeypair::generate();
        let b_kp = WirebeamKeypair::generate();
        let mut a = PeerTunnel::new(&a_kp, &b_kp.public_base64(), 1).unwrap();
        let mut b = PeerTunnel::new(&b_kp, &a_kp.public_base64(), 2).unwrap();

        let mut buf1 = vec![0u8; 2048];
        let mut buf2 = vec![0u8; 2048];

        // 1. A -> B handshake initiation
        let init = match a.format_handshake_initiation(&mut buf1) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected handshake initiation"),
        };

        // 2. B processes initiation and emits handshake response
        let resp = match b.decapsulate(&init, &mut buf2) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected handshake response"),
        };

        // 3. A processes response and emits keepalive/confirm packet
        let confirm = match a.decapsulate(&resp, &mut buf1) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected handshake confirm"),
        };
        let _ = b.decapsulate(&confirm, &mut buf2);

        // 4. Encrypt minimal valid IPv4 header + payload from A -> B
        let mut ip_pkt = vec![0u8; 28];
        ip_pkt[0] = 0x45; // IPv4, IHL=5
        let pkt_len = ip_pkt.len() as u16;
        ip_pkt[2..4].copy_from_slice(&pkt_len.to_be_bytes());
        ip_pkt[8] = 64; // TTL
        ip_pkt[9] = 17; // UDP
        ip_pkt[12..16].copy_from_slice(&[100, 64, 0, 2]);
        ip_pkt[16..20].copy_from_slice(&[100, 64, 0, 3]);
        ip_pkt[20..28].copy_from_slice(b"wirebeam");

        let wire = match a.encapsulate(&ip_pkt, &mut buf1) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected encrypted packet"),
        };
        match b.decapsulate(&wire, &mut buf2) {
            TunnResult::WriteToTunnelV4(plain, _) => assert_eq!(plain, ip_pkt.as_slice()),
            _ => panic!("expected decrypted IPv4 packet"),
        }
        assert!(a.tx_bytes > 0);
        assert!(b.rx_bytes == ip_pkt.len() as u64);
    }
}
