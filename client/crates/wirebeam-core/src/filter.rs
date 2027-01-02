use crate::state::{AccessRule, Protocol, RuleAction};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const CONNTRACK_MAX_ENTRIES: usize = 4096;
const CONNTRACK_TCP_TTL: Duration = Duration::from_secs(120);
const CONNTRACK_OTHER_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
}

impl FlowKey {
    pub fn reversed(&self) -> Self {
        Self {
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            protocol: self.protocol.clone(),
            src_port: self.dst_port,
            dst_port: self.src_port,
        }
    }
}

/// Bounded stateful connection-tracking table allowing return traffic for
/// locally initiated outbound flows even under default-deny inbound ACLs.
#[derive(Debug, Default)]
pub struct ConntrackTable {
    flows: HashMap<FlowKey, (Instant, Duration)>,
}

impl ConntrackTable {
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }

    fn ttl_for(protocol: &Protocol) -> Duration {
        match protocol {
            Protocol::Tcp => CONNTRACK_TCP_TTL,
            _ => CONNTRACK_OTHER_TTL,
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        self.flows
            .retain(|_, (last_seen, ttl)| now.duration_since(*last_seen) < *ttl);
    }

    pub fn record_outbound(
        &mut self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        protocol: Protocol,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        now: Instant,
    ) {
        if self.flows.len() >= CONNTRACK_MAX_ENTRIES {
            self.evict_expired(now);
            if self.flows.len() >= CONNTRACK_MAX_ENTRIES {
                if let Some(oldest_key) = self
                    .flows
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    self.flows.remove(&oldest_key);
                }
            }
        }
        let ttl = Self::ttl_for(&protocol);
        self.flows.insert(
            FlowKey {
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
            },
            (now, ttl),
        );
    }

    pub fn record_outbound_meta(&mut self, meta: &crate::packet::Ipv4Meta, now: Instant) {
        if meta.protocol == Protocol::Icmp {
            // Only track outbound ICMP Echo Request (type 8) keyed by its 16-bit identifier.
            if meta.icmp_type != Some(8) || meta.icmp_id.is_none() {
                return;
            }
            self.record_outbound(
                meta.src_ip,
                meta.dst_ip,
                Protocol::Icmp,
                meta.icmp_id,
                meta.icmp_id,
                now,
            );
            return;
        }
        self.record_outbound(
            meta.src_ip,
            meta.dst_ip,
            meta.protocol.clone(),
            meta.src_port,
            meta.dst_port,
            now,
        );
    }

    pub fn is_return_traffic(
        &mut self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        protocol: Protocol,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        now: Instant,
    ) -> bool {
        self.is_return_traffic_checked(src_ip, dst_ip, protocol, src_port, dst_port, None, None, None, now)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn is_return_traffic_checked(
        &mut self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        protocol: Protocol,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        tcp_flags: Option<u8>,
        icmp_type: Option<u8>,
        icmp_id: Option<u16>,
        now: Instant,
    ) -> bool {
        if protocol == Protocol::Tcp {
            let Some(flags) = tcp_flags else {
                // Fail closed when TCP flags are missing/truncated.
                return false;
            };
            let syn = (flags & 0x02) != 0;
            let ack = (flags & 0x10) != 0;
            // Reject unsolicited inbound TCP SYN-only packets on an existing 5-tuple.
            if syn && !ack {
                return false;
            }
        }
        let (lookup_sp, lookup_dp) = if protocol == Protocol::Icmp {
            // Only allow ICMP Echo Reply (type 0) matching a tracked Echo Request identifier.
            if icmp_type != Some(0) || icmp_id.is_none() {
                return false;
            }
            (icmp_id, icmp_id)
        } else {
            (src_port, dst_port)
        };
        let rev = FlowKey {
            src_ip,
            dst_ip,
            protocol: protocol.clone(),
            src_port: lookup_sp,
            dst_port: lookup_dp,
        }
        .reversed();
        let Some((last_seen, ttl)) = self.flows.get_mut(&rev) else {
            return false;
        };
        if now.duration_since(*last_seen) >= *ttl {
            self.flows.remove(&rev);
            return false;
        }
        let closing_tcp = protocol == Protocol::Tcp
            && tcp_flags.map(|f| (f & 0x05) != 0).unwrap_or(false); // FIN (0x01) or RST (0x04)
        if protocol == Protocol::Icmp || closing_tcp {
            self.flows.remove(&rev);
        } else {
            *last_seen = now;
        }
        true
    }
}

/// Packet metadata inspected deterministically against `mesh.rules_sync`.
#[derive(Debug, Clone)]
pub struct PacketMeta<'a> {
    pub src_tags: &'a [String],
    pub dst_tags: &'a [String],
    pub protocol: Protocol,
    pub dst_port: Option<u16>,
}

fn tag_matches(rule_tag: &str, node_tags: &[String]) -> bool {
    rule_tag == "*" || node_tags.iter().any(|t| t == rule_tag)
}

fn protocol_matches(rule_proto: &Protocol, pkt_proto: &Protocol) -> bool {
    matches!(rule_proto, Protocol::Any) || rule_proto == pkt_proto
}

fn port_matches(port_range: &str, dst_port: Option<u16>) -> bool {
    let trimmed = port_range.trim();
    if trimmed == "*" {
        return true;
    }
    let Some(port) = dst_port else {
        return false;
    };
    if let Some((a, b)) = trimmed.split_once('-') {
        if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
            return port >= start && port <= end;
        }
        return false;
    }
    trimmed.parse::<u16>().map(|p| p == port).unwrap_or(false)
}

/// Evaluates sorted access rules deterministically.
/// Default policy when no rules match is Allow (anti-bloat personal mesh default).
pub fn evaluate_rules(rules: &[AccessRule], pkt: &PacketMeta<'_>) -> RuleAction {
    evaluate_rules_with_default(rules, pkt, &RuleAction::Allow)
}

/// Evaluates sorted access rules deterministically with an explicit fallback action
/// when no enabled rule matches (supports Zero-Trust default-deny networks).
pub fn evaluate_rules_with_default(
    rules: &[AccessRule],
    pkt: &PacketMeta<'_>,
    default_action: &RuleAction,
) -> RuleAction {
    let mut active: Vec<&AccessRule> = rules.iter().filter(|r| r.enabled).collect();
    active.sort_by_key(|r| r.priority);

    for rule in active {
        if tag_matches(&rule.src_tag, pkt.src_tags)
            && tag_matches(&rule.dst_tag, pkt.dst_tags)
            && protocol_matches(&rule.protocol, &pkt.protocol)
            && port_matches(&rule.port_range, pkt.dst_port)
        {
            return rule.action.clone();
        }
    }
    default_action.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, src: &str, dst: &str, proto: Protocol, port: &str, action: RuleAction, priority: u32) -> AccessRule {
        AccessRule {
            id: id.into(),
            src_tag: src.into(),
            dst_tag: dst.into(),
            protocol: proto,
            port_range: port.into(),
            action,
            priority,
            enabled: true,
        }
    }

    #[test]
    fn allows_ssh_and_blocks_everything_else() {
        let rules = vec![
            rule("r_deny", "*", "*", Protocol::Any, "*", RuleAction::Deny, 900),
            rule("r_ssh", "dev", "staging", Protocol::Tcp, "22", RuleAction::Allow, 100),
            rule("r_range", "ci", "db", Protocol::Tcp, "5430-5435", RuleAction::Allow, 110),
        ];

        let dev = vec!["dev".into()];
        let staging = vec!["staging".into()];
        let ci = vec!["ci".into()];
        let db = vec!["db".into()];

        assert_eq!(
            evaluate_rules(&rules, &PacketMeta { src_tags: &dev, dst_tags: &staging, protocol: Protocol::Tcp, dst_port: Some(22) }),
            RuleAction::Allow
        );
        assert_eq!(
            evaluate_rules(&rules, &PacketMeta { src_tags: &dev, dst_tags: &staging, protocol: Protocol::Tcp, dst_port: Some(80) }),
            RuleAction::Deny
        );
        assert_eq!(
            evaluate_rules(&rules, &PacketMeta { src_tags: &ci, dst_tags: &db, protocol: Protocol::Tcp, dst_port: Some(5432) }),
            RuleAction::Allow
        );
        assert_eq!(
            evaluate_rules(&rules, &PacketMeta { src_tags: &ci, dst_tags: &db, protocol: Protocol::Udp, dst_port: Some(5432) }),
            RuleAction::Deny
        );
    }

    #[test]
    fn conntrack_allows_return_traffic_and_expires_old_flows() {
        let start = Instant::now();
        let mut ct = ConntrackTable::new();
        let me = Ipv4Addr::new(10, 13, 0, 2);
        let peer = Ipv4Addr::new(10, 13, 0, 3);

        // Outbound TCP connection from me:51000 -> peer:443
        ct.record_outbound(me, peer, Protocol::Tcp, Some(51000), Some(443), start);

        // Return packet from peer:443 -> me:51000 is allowed with ACK flag
        assert!(ct.is_return_traffic_checked(
            peer,
            me,
            Protocol::Tcp,
            Some(443),
            Some(51000),
            Some(0x10),
            None,
            None,
            start + Duration::from_secs(10),
        ));

        // Return TCP packet without flags fails closed
        assert!(!ct.is_return_traffic(
            peer,
            me,
            Protocol::Tcp,
            Some(443),
            Some(51000),
            start + Duration::from_secs(10),
        ));

        // Unsolicited packet on another port is NOT tracked
        assert!(!ct.is_return_traffic_checked(
            peer,
            me,
            Protocol::Tcp,
            Some(443),
            Some(51001),
            Some(0x10),
            None,
            None,
            start + Duration::from_secs(10),
        ));

        // Unsolicited packet from another IP is NOT tracked
        assert!(!ct.is_return_traffic_checked(
            Ipv4Addr::new(10, 13, 0, 99),
            me,
            Protocol::Tcp,
            Some(443),
            Some(51000),
            Some(0x10),
            None,
            None,
            start + Duration::from_secs(10),
        ));

        // Past TCP idle TTL (120s since last refresh at +10s) expires the flow
        assert!(!ct.is_return_traffic_checked(
            peer,
            me,
            Protocol::Tcp,
            Some(443),
            Some(51000),
            Some(0x10),
            None,
            None,
            start + Duration::from_secs(131),
        ));
    }

    #[test]
    fn conntrack_rejects_tcp_syn_only_closes_on_rst_and_validates_icmp_echo() {
        let start = Instant::now();
        let mut ct = ConntrackTable::new();
        let me = Ipv4Addr::new(10, 13, 0, 2);
        let peer = Ipv4Addr::new(10, 13, 0, 3);

        ct.record_outbound(me, peer, Protocol::Tcp, Some(52000), Some(443), start);
        // Unsolicited inbound SYN-only (0x02) must be rejected
        assert!(!ct.is_return_traffic_checked(
            peer, me, Protocol::Tcp, Some(443), Some(52000), Some(0x02), None, None, start + Duration::from_secs(1)
        ));
        // Normal SYN-ACK (0x12) passes
        assert!(ct.is_return_traffic_checked(
            peer, me, Protocol::Tcp, Some(443), Some(52000), Some(0x12), None, None, start + Duration::from_secs(2)
        ));
        // RST (0x04) passes once and evicts the flow
        assert!(ct.is_return_traffic_checked(
            peer, me, Protocol::Tcp, Some(443), Some(52000), Some(0x04), None, None, start + Duration::from_secs(3)
        ));
        assert!(!ct.is_return_traffic_checked(
            peer, me, Protocol::Tcp, Some(443), Some(52000), Some(0x10), None, None, start + Duration::from_secs(4)
        ));

        // ICMP Echo Request (type 8, id 42) -> allows Echo Reply (type 0, id 42) only once
        let req = crate::packet::Ipv4Meta {
            src_ip: me,
            dst_ip: peer,
            protocol: Protocol::Icmp,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: Some(8),
            icmp_id: Some(42),
            is_fragment: false,
        };
        ct.record_outbound_meta(&req, start);
        // ICMP Redirect (type 5) rejected
        assert!(!ct.is_return_traffic_checked(
            peer, me, Protocol::Icmp, None, None, None, Some(5), Some(42), start + Duration::from_secs(1)
        ));
        // Wrong ICMP ID rejected
        assert!(!ct.is_return_traffic_checked(
            peer, me, Protocol::Icmp, None, None, None, Some(0), Some(99), start + Duration::from_secs(1)
        ));
        // Matching Echo Reply passes once, then entry is removed
        assert!(ct.is_return_traffic_checked(
            peer, me, Protocol::Icmp, None, None, None, Some(0), Some(42), start + Duration::from_secs(1)
        ));
        assert!(!ct.is_return_traffic_checked(
            peer, me, Protocol::Icmp, None, None, None, Some(0), Some(42), start + Duration::from_secs(2)
        ));
    }

    #[test]
    fn default_deny_policy_blocks_unmatched_and_permits_explicit_allow() {
        let rules = vec![rule("r_ssh", "dev", "prod", Protocol::Tcp, "22", RuleAction::Allow, 10)];
        let dev = vec!["dev".into()];
        let prod = vec!["prod".into()];

        // Default Allow permits unmatched port 80
        assert_eq!(
            evaluate_rules_with_default(
                &rules,
                &PacketMeta { src_tags: &dev, dst_tags: &prod, protocol: Protocol::Tcp, dst_port: Some(80) },
                &RuleAction::Allow,
            ),
            RuleAction::Allow
        );
        // Default Deny blocks unmatched port 80 while still permitting explicit SSH allow
        assert_eq!(
            evaluate_rules_with_default(
                &rules,
                &PacketMeta { src_tags: &dev, dst_tags: &prod, protocol: Protocol::Tcp, dst_port: Some(80) },
                &RuleAction::Deny,
            ),
            RuleAction::Deny
        );
        assert_eq!(
            evaluate_rules_with_default(
                &rules,
                &PacketMeta { src_tags: &dev, dst_tags: &prod, protocol: Protocol::Tcp, dst_port: Some(22) },
                &RuleAction::Deny,
            ),
            RuleAction::Allow
        );
    }

    #[test]
    fn unknown_ip_protocol_never_acts_as_wildcard() {
        let rules = vec![rule("r_tcp", "*", "*", Protocol::Tcp, "*", RuleAction::Allow, 10)];
        let tags = vec!["dev".into()];
        // Protocol::Other(47) (GRE) must NOT match a TCP allow rule and must fall through to default Deny.
        assert_eq!(
            evaluate_rules_with_default(
                &rules,
                &PacketMeta { src_tags: &tags, dst_tags: &tags, protocol: Protocol::Other(47), dst_port: None },
                &RuleAction::Deny,
            ),
            RuleAction::Deny
        );
    }
}
