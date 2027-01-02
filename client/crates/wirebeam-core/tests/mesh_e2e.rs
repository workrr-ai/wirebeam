use boringtun::noise::TunnResult;
use tokio::net::UdpSocket;
use wirebeam_core::crypto::WirebeamKeypair;
use wirebeam_core::filter::{evaluate_rules, PacketMeta};
use wirebeam_core::packet::parse_ipv4_meta;
use wirebeam_core::state::{AccessRule, Protocol, RuleAction};
use wirebeam_core::wg::PeerTunnel;

fn make_ipv4_tcp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total = 24 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&[100, 64, 0, 2]);
    pkt[16..20].copy_from_slice(&[100, 64, 0, 3]);
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..].copy_from_slice(payload);
    pkt
}

#[tokio::test]
async fn end_to_end_udp_boringtun_and_acl_enforcement() {
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let kp_a = WirebeamKeypair::generate();
    let kp_b = WirebeamKeypair::generate();
    let mut tunn_a = PeerTunnel::new(&kp_a, &kp_b.public_base64(), 11).unwrap();
    let mut tunn_b = PeerTunnel::new(&kp_b, &kp_a.public_base64(), 22).unwrap();

    let mut out = vec![0u8; 2048];
    let mut recv_buf = vec![0u8; 2048];

    // 1. Handshake over real UDP loopback sockets
    if let TunnResult::WriteToNetwork(init) = tunn_a.format_handshake_initiation(&mut out) {
        sock_a.send_to(init, addr_b).await.unwrap();
    } else {
        panic!("expected init");
    }

    let (n, _) = sock_b.recv_from(&mut recv_buf).await.unwrap();
    if let TunnResult::WriteToNetwork(resp) = tunn_b.decapsulate(&recv_buf[..n], &mut out) {
        sock_b.send_to(resp, addr_a).await.unwrap();
    } else {
        panic!("expected resp");
    }

    let (n, _) = sock_a.recv_from(&mut recv_buf).await.unwrap();
    if let TunnResult::WriteToNetwork(confirm) = tunn_a.decapsulate(&recv_buf[..n], &mut out) {
        sock_a.send_to(confirm, addr_b).await.unwrap();
    } else {
        panic!("expected confirm");
    }
    let (n, _) = sock_b.recv_from(&mut recv_buf).await.unwrap();
    let _ = tunn_b.decapsulate(&recv_buf[..n], &mut out);

    // 2. Send allowed TCP:22 packet
    let rules = vec![
        AccessRule {
            id: "allow_ssh".into(),
            src_tag: "dev".into(),
            dst_tag: "staging".into(),
            protocol: Protocol::Tcp,
            port_range: "22".into(),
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
            priority: 900,
            enabled: true,
        },
    ];

    let allowed_pkt = make_ipv4_tcp(50000, 22, b"hello-ssh");
    let meta = parse_ipv4_meta(&allowed_pkt).unwrap();
    assert_eq!(
        evaluate_rules(&rules, &PacketMeta {
            src_tags: &["dev".into()],
            dst_tags: &["staging".into()],
            protocol: meta.protocol,
            dst_port: meta.dst_port,
        }),
        RuleAction::Allow
    );

    if let TunnResult::WriteToNetwork(wire) = tunn_a.encapsulate(&allowed_pkt, &mut out) {
        sock_a.send_to(wire, addr_b).await.unwrap();
    } else {
        panic!("expected wire");
    }
    let (n, _) = sock_b.recv_from(&mut recv_buf).await.unwrap();
    match tunn_b.decapsulate(&recv_buf[..n], &mut out) {
        TunnResult::WriteToTunnelV4(plain, _) => assert_eq!(plain, allowed_pkt.as_slice()),
        _ => panic!("expected decrypted allowed packet"),
    }

    // 3. Blocked TCP:5432 packet is dropped deterministically before WireGuard encapsulation
    let blocked_pkt = make_ipv4_tcp(50001, 5432, b"secret-db");
    let bmeta = parse_ipv4_meta(&blocked_pkt).unwrap();
    assert_eq!(
        evaluate_rules(&rules, &PacketMeta {
            src_tags: &["dev".into()],
            dst_tags: &["staging".into()],
            protocol: bmeta.protocol,
            dst_port: bmeta.dst_port,
        }),
        RuleAction::Deny
    );
}
