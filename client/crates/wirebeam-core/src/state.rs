use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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

impl MeshState {
    pub fn resolve_name(&self, query: &str) -> Option<String> {
        let q = query.trim_end_matches('.').to_lowercase();
        let suffix = self.dns_suffix.to_lowercase();
        let self_ip = if !self.self_ipv4.is_empty() {
            Some(
                self.self_ipv4
                    .split('/')
                    .next()
                    .unwrap_or(&self.self_ipv4)
                    .to_string(),
            )
        } else {
            None
        };

        // Mesh AI Binding resolves ai.<dns_suffix> to self_ipv4
        // when enabled on an approved, non-expired node (fail-closed otherwise).
        if !suffix.is_empty() && q == format!("ai.{suffix}") {
            if self.mesh_ai_enabled && self.approved && !self.key_expired {
                return self_ip;
            }
            return None;
        }

        if !self.magic_dns_enabled {
            return None;
        }
        let label = q.strip_suffix(&format!(".{suffix}")).unwrap_or(&q);
        if !self.self_name.is_empty() && label == self.self_name.to_lowercase() {
            if let Some(ip) = self_ip {
                return Some(ip);
            }
        }
        self.peers
            .iter()
            .find(|p| p.approved && p.name.to_lowercase() == label)
            .map(|p| p.ipv4_cidr.split('/').next().unwrap_or(&p.ipv4_cidr).to_string())
    }
}
