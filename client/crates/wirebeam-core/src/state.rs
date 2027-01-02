use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NatType {
    Open,
    Cone,
    Symmetric,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PathMode {
    Direct,
    Relay,
    #[default]
    Connecting,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: String,
    pub name: String,
    pub wg_public_key: String,
    pub ipv4_cidr: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub nat_type: NatType,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub approved: bool,
    #[serde(default)]
    pub is_exit_node: bool,
    #[serde(default)]
    pub egress_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressRoute {
    pub id: String,
    pub cidr: String,
    pub exit_node_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_wildcard")]
    pub src_tag: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_wildcard() -> String {
    "*".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    #[default]
    Allow,
    Deny,
}

fn default_allow() -> RuleAction {
    RuleAction::Allow
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessRule {
    pub id: String,
    pub src_tag: String,
    pub dst_tag: String,
    pub protocol: Protocol,
    pub port_range: String,
    pub action: RuleAction,
    pub priority: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerStats {
    pub path: PathMode,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    #[serde(default)]
    pub relay_tx_bytes: u64,
    #[serde(default)]
    pub relay_rx_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshState {
    #[serde(default)]
    pub self_name: String,
    pub self_ipv4: String,
    #[serde(default)]
    pub self_tags: Vec<String>,
    #[serde(default)]
    pub self_is_exit_node: bool,
    #[serde(default)]
    pub active_exit_node: Option<String>,
    #[serde(default)]
    pub network_name: String,
    pub dns_suffix: String,
    #[serde(default = "default_true")]
    pub magic_dns_enabled: bool,
    #[serde(default)]
    pub mesh_ai_enabled: bool,
    pub approved: bool,
    #[serde(default)]
    pub key_expires_at: Option<u64>,
    #[serde(default)]
    pub key_expired: bool,
    pub peers: Vec<PeerInfo>,
    #[serde(default)]
    pub egress_routes: Vec<EgressRoute>,
    pub rules: Vec<AccessRule>,
    #[serde(default = "default_allow")]
    pub default_action: RuleAction,
    pub stats: HashMap<String, PeerStats>,
}

fn strip_dns_suffix_ci<'a>(q: &'a str, suffix: &str) -> Option<&'a str> {
    if suffix.is_empty() || q.len() <= suffix.len() + 1 {
        return None;
    }
    let split = q.len() - suffix.len();
    if q.as_bytes()[split - 1] != b'.' {
        return None;
    }
    if q[split..].eq_ignore_ascii_case(suffix) {
        Some(&q[..split - 1])
    } else {
        None
    }
}

impl MeshState {
    /// Zero-allocation hostname resolution returning a parsed `Ipv4Addr`.
    pub fn resolve_name_ip(&self, query: &str) -> Option<Ipv4Addr> {
        let q = query.trim().trim_end_matches('.');
        if q.is_empty() {
            return None;
        }
        let suffix = self.dns_suffix.trim_end_matches('.');
        let self_ip = if !self.self_ipv4.is_empty() {
            let ip_part = self.self_ipv4.split('/').next().unwrap_or(&self.self_ipv4);
            ip_part.parse::<Ipv4Addr>().ok()
        } else {
            None
        };

        // Mesh AI Binding resolves ai.<dns_suffix> to self_ipv4
        // when enabled on an approved, non-expired node (fail-closed otherwise).
        if let Some(prefix) = strip_dns_suffix_ci(q, suffix) {
            if prefix.eq_ignore_ascii_case("ai") {
                if self.mesh_ai_enabled && self.approved && !self.key_expired {
                    return self_ip;
                }
                return None;
            }
        }

        if !self.magic_dns_enabled {
            return None;
        }
        let label = strip_dns_suffix_ci(q, suffix).unwrap_or(q);
        if !self.self_name.is_empty() && label.eq_ignore_ascii_case(&self.self_name) {
            if let Some(ip) = self_ip {
                return Some(ip);
            }
        }
        self.peers
            .iter()
            .find(|p| p.approved && p.name.eq_ignore_ascii_case(label))
            .and_then(|p| {
                let ip_part = p.ipv4_cidr.split('/').next().unwrap_or(&p.ipv4_cidr);
                ip_part.parse::<Ipv4Addr>().ok()
            })
    }

    pub fn resolve_name(&self, query: &str) -> Option<String> {
        self.resolve_name_ip(query).map(|ip| ip.to_string())
    }
}
