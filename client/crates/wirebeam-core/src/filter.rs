use crate::state::{AccessRule, Protocol, RuleAction};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const CONNTRACK_MAX_ENTRIES: usize = 4096;
const CONNTRACK_MAX_PER_PEER: usize = 512;
const CONNTRACK_TCP_TTL: Duration = Duration::from_secs(120);
const CONNTRACK_TCP_CLOSING_TTL: Duration = Duration::from_secs(10);
const CONNTRACK_OTHER_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpFlowState {
    SynSent,
    Established,
    Closing,
    NotTcp,
}

#[derive(Debug, Clone)]
struct FlowEntry {
    last_seen: Instant,
    ttl: Duration,
    generation: u64,
    state: TcpFlowState,
    peer_ip: Ipv4Addr,
}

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

/// Bounded stateful connection-tracking table with per-peer quotas and O(1) FIFO/LRU eviction,
/// allowing return traffic (and matching PMTU ICMP errors) for locally initiated outbound flows
/// even under default-deny inbound ACLs.
#[derive(Debug)]
pub struct ConntrackTable {
    max_entries: usize,
    max_per_peer: usize,
    flows: HashMap<FlowKey, FlowEntry>,
    order: VecDeque<(FlowKey, u64)>,
    peer_orders: HashMap<Ipv4Addr, VecDeque<(FlowKey, u64)>>,
    peer_counts: HashMap<Ipv4Addr, usize>,
    next_gen: u64,
}

impl Default for ConntrackTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ConntrackTable {
    pub fn new() -> Self {
        Self::with_limits(CONNTRACK_MAX_ENTRIES, CONNTRACK_MAX_PER_PEER)
    }

    pub fn with_limits(max_entries: usize, max_per_peer: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_per_peer: max_per_peer.max(1),
            flows: HashMap::new(),
            order: VecDeque::new(),
            peer_orders: HashMap::new(),
            peer_counts: HashMap::new(),
            next_gen: 1,
        }
    }

    fn ttl_for_state(protocol: &Protocol, state: TcpFlowState) -> Duration {
        match (protocol, state) {
            (Protocol::Tcp, TcpFlowState::Closing) => CONNTRACK_TCP_CLOSING_TTL,
            (Protocol::Tcp, _) => CONNTRACK_TCP_TTL,
            _ => CONNTRACK_OTHER_TTL,
        }
    }

    fn remove_key(&mut self, key: &FlowKey) {
        if let Some(removed) = self.flows.remove(key) {
            if let Some(cnt) = self.peer_counts.get_mut(&removed.peer_ip) {
                if *cnt <= 1 {
                    self.peer_counts.remove(&removed.peer_ip);
                    self.peer_orders.remove(&removed.peer_ip);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }

    fn compact_global_order(&mut self) {
        let flows = &self.flows;
        self.order
            .retain(|(k, g)| flows.get(k).map(|e| e.generation == *g).unwrap_or(false));
    }

    fn compact_peer_order(&mut self, peer_ip: Ipv4Addr) {
        let flows = &self.flows;
        if let Some(q) = self.peer_orders.get_mut(&peer_ip) {
            q.retain(|(k, g)| flows.get(k).map(|e| e.generation == *g).unwrap_or(false));
        }
    }

    fn evict_expired_front(&mut self, now: Instant) {
        while let Some((k, g)) = self.order.front() {
            match self.flows.get(k) {
                Some(e) if e.generation == *g => {
                    if now.duration_since(e.last_seen) >= e.ttl {
                        let k_owned = k.clone();
                        self.order.pop_front();
                        self.remove_key(&k_owned);
                    } else {
                        break;
                    }
                }
                _ => {
                    self.order.pop_front();
                }
            }
        }
    }

    fn evict_oldest_for_peer(&mut self, peer_ip: Ipv4Addr) -> bool {
        let victim = if let Some(q) = self.peer_orders.get_mut(&peer_ip) {
            let mut found = None;
            while let Some((k, g)) = q.pop_front() {
                if self.flows.get(&k).map(|e| e.generation == g).unwrap_or(false) {
                    found = Some(k);
                    break;
                }
            }
            found
        } else {
            None
        };
        if let Some(k) = victim {
            self.remove_key(&k);
            true
        } else {
            false
        }
    }

    fn evict_oldest_global(&mut self) -> bool {
        while let Some((k, g)) = self.order.pop_front() {
            if self.flows.get(&k).map(|e| e.generation == g).unwrap_or(false) {
                self.remove_key(&k);
                return true;
            }
        }
        false
    }

    fn upsert_flow(&mut self, key: FlowKey, state: TcpFlowState, now: Instant) {
        let quota_peer_ip = key.dst_ip;
        self.upsert_flow_for_peer(key, state, quota_peer_ip, now);
    }

    fn upsert_flow_for_peer(
        &mut self,
        key: FlowKey,
        state: TcpFlowState,
        quota_peer_ip: Ipv4Addr,
        now: Instant,
    ) {
        self.evict_expired_front(now);
        let ttl = Self::ttl_for_state(&key.protocol, state);

        if let Some(existing) = self.flows.get_mut(&key) {
            let peer_ip = existing.peer_ip;
            let gen = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1).max(1);
            existing.last_seen = now;
            existing.ttl = Self::ttl_for_state(&key.protocol, state);
            existing.generation = gen;
            existing.state = state;
            self.order.push_back((key.clone(), gen));
            self.peer_orders.entry(peer_ip).or_default().push_back((key, gen));
            if self.order.len() > self.max_entries * 4 {
                self.compact_global_order();
            }
            if self
                .peer_orders
                .get(&peer_ip)
                .map(|q| q.len() > self.max_per_peer * 4)
                .unwrap_or(false)
            {
                self.compact_peer_order(peer_ip);
            }
            return;
        }

        let peer_ip = quota_peer_ip;
        // Enforce per-peer quota first so one noisy peer cannot evict other peers' flows.
        if self.peer_counts.get(&peer_ip).copied().unwrap_or(0) >= self.max_per_peer {
            self.evict_oldest_for_peer(peer_ip);
        }
        if self.flows.len() >= self.max_entries {
            self.evict_oldest_global();
        }

        let gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.flows.insert(
            key.clone(),
            FlowEntry {
                last_seen: now,
                ttl,
                generation: gen,
                state,
                peer_ip,
            },
        );
        *self.peer_counts.entry(peer_ip).or_insert(0) += 1;
        self.order.push_back((key.clone(), gen));
        self.peer_orders.entry(peer_ip).or_default().push_back((key, gen));
        if self.order.len() > self.max_entries * 4 {
            self.compact_global_order();
        }
        if self
            .peer_orders
            .get(&peer_ip)
            .map(|q| q.len() > self.max_per_peer * 4)
            .unwrap_or(false)
        {
            self.compact_peer_order(peer_ip);
        }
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
        let state = if protocol == Protocol::Tcp {
            TcpFlowState::Established
        } else {
            TcpFlowState::NotTcp
        };
        self.upsert_flow(
            FlowKey {
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
            },
            state,
            now,
        );
    }

    pub fn record_outbound_meta(&mut self, meta: &crate::packet::Ipv4Meta, now: Instant) {
        self.record_meta_for_peer(meta, meta.dst_ip, now);
    }

    /// Records an allowed inbound flow attributed to `quota_peer_ip` (the remote peer rather
    /// than `meta.dst_ip` / `self_ip`) so per-peer quotas stay isolated across peers.
    pub fn record_inbound_meta(
        &mut self,
        meta: &crate::packet::Ipv4Meta,
        quota_peer_ip: Ipv4Addr,
        now: Instant,
    ) {
        self.record_meta_for_peer(meta, quota_peer_ip, now);
    }

    fn record_meta_for_peer(
        &mut self,
        meta: &crate::packet::Ipv4Meta,
        quota_peer_ip: Ipv4Addr,
        now: Instant,
    ) {
        if meta.protocol == Protocol::Icmp {
            // Only track ICMP Echo Request (type 8) keyed by its 16-bit identifier.
            if meta.icmp_type != Some(8) || meta.icmp_id.is_none() {
                return;
            }
            self.upsert_flow_for_peer(
                FlowKey {
                    src_ip: meta.src_ip,
                    dst_ip: meta.dst_ip,
                    protocol: Protocol::Icmp,
                    src_port: meta.icmp_id,
                    dst_port: meta.icmp_id,
                },
                TcpFlowState::NotTcp,
                quota_peer_ip,
                now,
            );
            return;
        }
        if meta.protocol == Protocol::Tcp {
            let Some(flags) = meta.tcp_flags else {
                // Fail closed when TCP flags are missing.
                return;
            };
            let key = FlowKey {
                src_ip: meta.src_ip,
                dst_ip: meta.dst_ip,
                protocol: Protocol::Tcp,
                src_port: meta.src_port,
                dst_port: meta.dst_port,
            };
            let syn = (flags & 0x02) != 0;
            let ack = (flags & 0x10) != 0;
            let fin = (flags & 0x01) != 0;
            let rst = (flags & 0x04) != 0;
            if rst {
                self.remove_key(&key);
                return;
            }
            if fin {
                // Never create a new conntrack entry from FIN packets.
                if let Some(entry) = self.flows.get_mut(&key) {
                    if entry.state != TcpFlowState::Closing {
                        entry.last_seen = now;
                    }
                }
                return;
            }
            if syn && !ack {
                self.upsert_flow_for_peer(key, TcpFlowState::SynSent, quota_peer_ip, now);
                return;
            }
            // Non-SYN TCP only refreshes an existing flow (does not seed unsolicited state).
            if let Some(existing) = self.flows.get(&key) {
                let next_state = existing.state;
                let existing_peer = existing.peer_ip;
                if next_state != TcpFlowState::Closing {
                    self.upsert_flow_for_peer(key, next_state, existing_peer, now);
                }
            }
            return;
        }
        self.upsert_flow_for_peer(
            FlowKey {
                src_ip: meta.src_ip,
                dst_ip: meta.dst_ip,
                protocol: meta.protocol.clone(),
                src_port: meta.src_port,
                dst_port: meta.dst_port,
            },
            TcpFlowState::NotTcp,
            quota_peer_ip,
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

    /// Checks whether an inbound packet (including ICMP type 3 code 4 PMTU errors) matches
    /// an active outbound flow in `conntrack`.
    pub fn is_return_traffic_meta(&mut self, meta: &crate::packet::Ipv4Meta, now: Instant) -> bool {
        if meta.protocol == Protocol::Icmp && meta.icmp_type == Some(3) && meta.icmp_code == Some(4) {
            let Some(ref inner) = meta.icmp_inner else {
                return false;
            };
            let (sp, dp) = if inner.protocol == Protocol::Icmp {
                if inner.icmp_id.is_none() {
                    return false;
                }
                (inner.icmp_id, inner.icmp_id)
            } else {
                (inner.src_port, inner.dst_port)
            };
            let fwd = FlowKey {
                src_ip: inner.src_ip,
                dst_ip: inner.dst_ip,
                protocol: inner.protocol.clone(),
                src_port: sp,
                dst_port: dp,
            };
            let Some(entry) = self.flows.get(&fwd) else {
                return false;
            };
            if now.duration_since(entry.last_seen) >= entry.ttl {
                self.remove_key(&fwd);
                return false;
            }
            return true;
        }
        self.is_return_traffic_checked(
            meta.src_ip,
            meta.dst_ip,
            meta.protocol.clone(),
            meta.src_port,
            meta.dst_port,
            meta.tcp_flags,
            meta.icmp_type,
            meta.icmp_id,
            now,
        )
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
            let fin = (flags & 0x01) != 0;
            let rst = (flags & 0x04) != 0;
            // Reject NULL, XMAS, SYN-only, SYN+FIN, and SYN+RST anomalies.
            if flags == 0
                || (syn && !ack)
                || (syn && fin)
                || (syn && rst)
                || (flags & 0x29) == 0x29
            {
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
        let (expired, remove_flow, next_tcp_state, prev_tcp_state) = {
            let Some(entry) = self.flows.get(&rev) else {
                return false;
            };
            if now.duration_since(entry.last_seen) >= entry.ttl {
                (true, true, entry.state, entry.state)
            } else if protocol == Protocol::Tcp {
                let flags = tcp_flags.unwrap_or(0);
                let syn = (flags & 0x02) != 0;
                let ack = (flags & 0x10) != 0;
                let fin = (flags & 0x01) != 0;
                let rst = (flags & 0x04) != 0;
                match entry.state {
                    TcpFlowState::SynSent => {
                        if rst {
                            (false, true, TcpFlowState::SynSent, entry.state)
                        } else if syn && ack && !fin {
                            (false, false, TcpFlowState::Established, entry.state)
                        } else {
                            // Reject unsolicited bare ACK/FIN/PSH before SYN-ACK completes handshake.
                            return false;
                        }
                    }
                    TcpFlowState::Established | TcpFlowState::NotTcp => {
                        if !ack && !rst {
                            return false;
                        }
                        if rst {
                            (false, true, entry.state, entry.state)
                        } else if fin {
                            (false, false, TcpFlowState::Closing, entry.state)
                        } else {
                            (false, false, TcpFlowState::Established, entry.state)
                        }
                    }
                    TcpFlowState::Closing => {
                        if !ack && !rst {
                            return false;
                        }
                        (false, rst, TcpFlowState::Closing, entry.state)
                    }
                }
            } else {
                (false, protocol == Protocol::Icmp, TcpFlowState::NotTcp, entry.state)
            }
        };
        if expired {
            self.remove_key(&rev);
            return false;
        }
        if remove_flow {
            self.remove_key(&rev);
        } else if !(prev_tcp_state == TcpFlowState::Closing && next_tcp_state == TcpFlowState::Closing) {
            let gen = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1).max(1);
            let next_ttl = Self::ttl_for_state(&protocol, next_tcp_state);
            let peer_ip = if let Some(entry) = self.flows.get_mut(&rev) {
                entry.last_seen = now;
                entry.ttl = next_ttl;
                entry.generation = gen;
                entry.state = next_tcp_state;
                entry.peer_ip
            } else {
                return false;
            };
            self.order.push_back((rev.clone(), gen));
            self.peer_orders.entry(peer_ip).or_default().push_back((rev, gen));
            if self.order.len() > self.max_entries * 4 {
                self.compact_global_order();
            }
            if self
                .peer_orders
                .get(&peer_ip)
                .map(|q| q.len() > self.max_per_peer * 4)
                .unwrap_or(false)
            {
                self.compact_peer_order(peer_ip);
            }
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

/// Filters enabled rules and pre-sorts them by priority so packet hot paths avoid re-sorting.
pub fn sort_enabled_rules(rules: &[AccessRule]) -> Vec<AccessRule> {
    let mut active: Vec<AccessRule> = rules.iter().filter(|r| r.enabled).cloned().collect();
    active.sort_by_key(|r| r.priority);
    active
}

/// Evaluates pre-filtered, priority-sorted access rules with zero allocations.
pub fn evaluate_sorted_rules(
    sorted_enabled: &[AccessRule],
    pkt: &PacketMeta<'_>,
    default_action: &RuleAction,
) -> RuleAction {
    for rule in sorted_enabled {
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
            icmp_code: Some(0),
            icmp_id: Some(42),
            icmp_inner: None,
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

    #[test]
    fn conntrack_enforces_per_peer_quota_tcp_state_and_icmp_pmtu() {
        let start = Instant::now();
        let mut ct = ConntrackTable::with_limits(8, 2);
        let me = Ipv4Addr::new(10, 13, 0, 2);
        let good_peer = Ipv4Addr::new(10, 13, 0, 3);
        let noisy_peer = Ipv4Addr::new(10, 13, 0, 99);

        // Seed an outbound SYN to good_peer -> SynSent state.
        let syn_meta = crate::packet::Ipv4Meta {
            src_ip: me,
            dst_ip: good_peer,
            protocol: Protocol::Tcp,
            src_port: Some(50000),
            dst_port: Some(443),
            tcp_flags: Some(0x02),
            icmp_type: None,
            icmp_code: None,
            icmp_id: None,
            icmp_inner: None,
            is_fragment: false,
        };
        ct.record_outbound_meta(&syn_meta, start);

        // Bare ACK/FIN/XMAS before SYN-ACK must be rejected!
        for bad_flags in [0x10u8, 0x01, 0x00, 0x29, 0x03, 0x06] {
            assert!(
                !ct.is_return_traffic_checked(
                    good_peer,
                    me,
                    Protocol::Tcp,
                    Some(443),
                    Some(50000),
                    Some(bad_flags),
                    None,
                    None,
                    start + Duration::from_secs(1),
                ),
                "expected rejection for flags 0x{bad_flags:02x}"
            );
        }

        // Noisy peer floods 10 UDP ports -> hits its own quota of 2, never evicts good_peer!
        for port in 1000..1010 {
            ct.record_outbound(me, noisy_peer, Protocol::Udp, Some(port), Some(53), start + Duration::from_secs(1));
        }

        // ICMP type 3 code 4 (PMTU Frag Needed) referencing good_peer flow is accepted without removing flow.
        let pmtu = crate::packet::Ipv4Meta {
            src_ip: Ipv4Addr::new(10, 13, 0, 1),
            dst_ip: me,
            protocol: Protocol::Icmp,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: Some(3),
            icmp_code: Some(4),
            icmp_id: None,
            icmp_inner: Some(Box::new(crate::packet::InnerIpv4Meta {
                src_ip: me,
                dst_ip: good_peer,
                protocol: Protocol::Tcp,
                src_port: Some(50000),
                dst_port: Some(443),
                icmp_id: None,
            })),
            is_fragment: false,
        };
        assert!(ct.is_return_traffic_meta(&pmtu, start + Duration::from_secs(2)));

        // SYN-ACK transitions SynSent -> Established; subsequent ACK is allowed.
        assert!(ct.is_return_traffic_checked(
            good_peer, me, Protocol::Tcp, Some(443), Some(50000), Some(0x12), None, None, start + Duration::from_secs(2)
        ));
        assert!(ct.is_return_traffic_checked(
            good_peer, me, Protocol::Tcp, Some(443), Some(50000), Some(0x10), None, None, start + Duration::from_secs(3)
        ));
        // Oldest noisy_peer entry (port 1000) was evicted by its own quota, newest (1009) retained.
        assert!(!ct.is_return_traffic(noisy_peer, me, Protocol::Udp, Some(53), Some(1000), start + Duration::from_secs(3)));
        assert!(ct.is_return_traffic(noisy_peer, me, Protocol::Udp, Some(53), Some(1009), start + Duration::from_secs(3)));

        // Pre-sorted rule helper matches evaluate_rules_with_default.
        let rules = vec![
            rule("r_deny", "*", "*", Protocol::Any, "*", RuleAction::Deny, 900),
            rule("r_allow", "dev", "db", Protocol::Tcp, "5432", RuleAction::Allow, 10),
        ];
        let sorted = sort_enabled_rules(&rules);
        assert_eq!(sorted[0].id, "r_allow");
        let dev = vec!["dev".into()];
        let db = vec!["db".into()];
        assert_eq!(
            evaluate_sorted_rules(
                &sorted,
                &PacketMeta { src_tags: &dev, dst_tags: &db, protocol: Protocol::Tcp, dst_port: Some(5432) },
                &RuleAction::Deny,
            ),
            RuleAction::Allow
        );
    }

    #[test]
    fn conntrack_compacts_peer_orders_on_return_traffic() {
        let start = Instant::now();
        let mut ct = ConntrackTable::with_limits(8, 2);
        let me = Ipv4Addr::new(10, 13, 0, 2);
        let peer = Ipv4Addr::new(10, 13, 0, 3);
        ct.record_outbound(me, peer, Protocol::Tcp, Some(50000), Some(443), start);

        for i in 0..100 {
            assert!(ct.is_return_traffic_checked(
                peer,
                me,
                Protocol::Tcp,
                Some(443),
                Some(50000),
                Some(0x10),
                None,
                None,
                start + Duration::from_millis(i),
            ));
        }

        let peer_q_len = ct.peer_orders.get(&peer).map(|q| q.len()).unwrap_or(0);
        assert!(
            peer_q_len <= ct.max_per_peer * 4,
            "peer_orders grew unbounded: {peer_q_len}"
        );
    }

    #[test]
    fn conntrack_isolates_inbound_quotas_per_remote_peer() {
        let start = Instant::now();
        let mut ct = ConntrackTable::with_limits(8, 2);
        let me = Ipv4Addr::new(10, 13, 0, 2);
        let good_peer = Ipv4Addr::new(10, 13, 0, 3);
        let noisy_peer = Ipv4Addr::new(10, 13, 0, 99);

        let good_in = crate::packet::Ipv4Meta {
            src_ip: good_peer,
            dst_ip: me,
            protocol: Protocol::Udp,
            src_port: Some(40000),
            dst_port: Some(8080),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            icmp_id: None,
            icmp_inner: None,
            is_fragment: false,
        };
        ct.record_inbound_meta(&good_in, good_peer, start);

        for port in 50000..50010 {
            let noisy_in = crate::packet::Ipv4Meta {
                src_ip: noisy_peer,
                dst_ip: me,
                protocol: Protocol::Udp,
                src_port: Some(port),
                dst_port: Some(8080),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                icmp_id: None,
                icmp_inner: None,
                is_fragment: false,
            };
            ct.record_inbound_meta(&noisy_in, noisy_peer, start + Duration::from_secs(1));
        }

        // good_peer's inbound flow must NOT be evicted into a shared self_ip bucket.
        assert!(ct.is_return_traffic(
            me,
            good_peer,
            Protocol::Udp,
            Some(8080),
            Some(40000),
            start + Duration::from_secs(2),
        ));
        assert!(!ct.peer_counts.contains_key(&me));
    }

    #[test]
    fn conntrack_tcp_fin_enters_closing_state_instead_of_immediate_delete() {
        let start = Instant::now();
        let mut ct = ConntrackTable::new();
        let me = Ipv4Addr::new(10, 13, 0, 2);
        let peer = Ipv4Addr::new(10, 13, 0, 3);

        ct.record_outbound(me, peer, Protocol::Tcp, Some(53000), Some(443), start);
        // Inbound FIN+ACK transitions to Closing (does not immediately delete).
        assert!(ct.is_return_traffic_checked(
            peer,
            me,
            Protocol::Tcp,
            Some(443),
            Some(53000),
            Some(0x11),
            None,
            None,
            start + Duration::from_secs(1),
        ));
        // Tail ACK within closing TTL is still accepted.
        assert!(ct.is_return_traffic_checked(
            peer,
            me,
            Protocol::Tcp,
            Some(443),
            Some(53000),
            Some(0x10),
            None,
            None,
            start + Duration::from_secs(5),
        ));
        // After closing TTL (10s from FIN at +1s), flow expires (even though ACK arrived at +5s).
        assert!(!ct.is_return_traffic_checked(
            peer,
            me,
            Protocol::Tcp,
            Some(443),
            Some(53000),
            Some(0x10),
            None,
            None,
            start + Duration::from_secs(11),
        ));

        // RST still deletes immediately.
        ct.record_outbound(me, peer, Protocol::Tcp, Some(53001), Some(443), start);
        assert!(ct.is_return_traffic_checked(
            peer,
            me,
            Protocol::Tcp,
            Some(443),
            Some(53001),
            Some(0x04),
            None,
            None,
            start + Duration::from_secs(1),
        ));
        assert!(!ct.is_return_traffic_checked(
            peer,
            me,
            Protocol::Tcp,
            Some(443),
            Some(53001),
            Some(0x10),
            None,
            None,
            start + Duration::from_secs(2),
        ));
    }
}
