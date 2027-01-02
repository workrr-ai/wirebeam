use crate::config::DeviceConfig;
use crate::state::{AccessRule, EgressRoute, MeshState, NatType, PathMode, PeerInfo, RuleAction};
use crate::VERSION;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsEnvelope<T> {
    pub v: u8,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub id: String,
    pub ts: u64,
    pub payload: T,
}

impl<T> WsEnvelope<T> {
    pub fn new(msg_type: &str, id: &str, payload: T) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_millis() as u64;
        Self {
            v: 1,
            msg_type: msg_type.to_string(),
            id: id.to_string(),
            ts,
            payload,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRegisterPayload {
    pub name: String,
    pub wg_public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub is_exit_node: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointUpdatePayload {
    pub endpoints: Vec<String>,
    pub nat_type: NatType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub nat_type: NatType,
    pub active_relays: u32,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerMapPayload {
    #[serde(default)]
    pub self_name: Option<String>,
    pub self_ipv4: String,
    #[serde(default)]
    pub self_tags: Vec<String>,
    #[serde(default)]
    pub self_is_exit_node: bool,
    #[serde(default)]
    pub network_name: String,
    pub dns_suffix: String,
    #[serde(default = "default_true")]
    pub magic_dns_enabled: bool,
    #[serde(default)]
    pub mesh_ai_enabled: bool,
    #[serde(default)]
    pub approved: bool,
    #[serde(default)]
    pub key_expires_at: Option<u64>,
    #[serde(default)]
    pub key_expired: bool,
    pub peers: Vec<PeerInfo>,
    #[serde(default)]
    pub egress_routes: Vec<EgressRoute>,
}

fn default_allow() -> RuleAction {
    RuleAction::Allow
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesSyncPayload {
    pub rules: Vec<AccessRule>,
    #[serde(default = "default_allow")]
    pub default_action: RuleAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnRequestPayload {
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnCredsResponsePayload {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub credential: String,
    #[serde(default)]
    pub ttl_seconds: u64,
    #[serde(default)]
    pub quota_remaining_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestRequestPayload {
    pub challenge: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestResponsePayload {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub challenge: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Computes exponential backoff with full jitter in `[0.5 * capped, capped]` capped at 30 seconds
/// for control-plane WebSocket reconnects.
pub fn reconnect_delay(attempt: u32, seed: u8) -> Duration {
    let base_ms = 500u64.saturating_mul(2u64.saturating_pow(attempt.min(6)));
    let capped = base_ms.min(30_000);
    let half = capped / 2;
    let span = capped - half;
    let jitter = (span.saturating_mul(seed as u64)) / 255;
    Duration::from_millis(half + jitter)
}

#[derive(Deserialize)]
struct WsRawEnvelope<'a> {
    #[serde(rename = "type")]
    msg_type: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    payload: &'a serde_json::value::RawValue,
}

async fn send_event_logged<T: Send + 'static>(
    tx: &mpsc::Sender<T>,
    event: T,
    label: &str,
    wait_on_full: Duration,
) {
    match tx.try_send(event) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Closed(_)) => {
            eprintln!("Control channel '{label}' closed; dropping inbound message.");
        }
        Err(mpsc::error::TrySendError::Full(item)) => {
            eprintln!("Control channel '{label}' full; waiting briefly for backpressure.");
            match tokio::time::timeout(wait_on_full, tx.send(item)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    eprintln!("Control channel '{label}' closed while waiting.");
                }
                Err(_) => {
                    eprintln!("Control channel '{label}' timed out while full; dropped message.");
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelHttpRequestPayload {
    pub req_id: String,
    pub tunnel_id: String,
    pub target_scheme: String,
    pub target_host: String,
    pub target_port: u16,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body_b64: String,
    #[serde(default)]
    pub body_chunks_following: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelHttpReqChunkPayload {
    pub req_id: String,
    pub seq: u32,
    #[serde(default)]
    pub data_b64: String,
    #[serde(default)]
    pub done: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeMovedPayload {
    pub target_network_id: String,
    #[serde(default)]
    pub target_network_name: String,
    pub node_id: String,
    pub node_name: String,
    pub dns_suffix: String,
    #[serde(default)]
    pub cidr_prefix: String,
    pub ipv4_cidr: String,
    pub device_token: String,
}

#[derive(Debug, Clone)]
pub enum TunnelInboundEvent {
    Request(TunnelHttpRequestPayload),
    Chunk(TunnelHttpReqChunkPayload),
}

pub fn base64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn base64_decode(b64: &str) -> Result<Vec<u8>, base64::DecodeError> {
    STANDARD.decode(b64)
}

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const WS_LIVENESS_TICK: Duration = Duration::from_secs(5);
const WS_PING_INTERVAL: Duration = Duration::from_secs(20);
const WS_PONG_TIMEOUT: Duration = Duration::from_secs(10);
const SLEEP_WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(15);

/// Detects whether the host likely slept and woke up between two liveness ticks.
/// Checks both wall-clock drift ahead of monotonic time (macOS/Linux where `Instant` pauses
/// during sleep) and monotonic overshoots past the expected tick interval (Windows/freezes).
pub fn detect_sleep_wake(
    prev_wall: SystemTime,
    prev_mono: std::time::Instant,
    now_wall: SystemTime,
    now_mono: std::time::Instant,
    expected_tick: Duration,
    jump_threshold: Duration,
) -> bool {
    let mono_elapsed = now_mono.saturating_duration_since(prev_mono);
    let wall_elapsed = now_wall.duration_since(prev_wall).unwrap_or_default();
    wall_elapsed.saturating_sub(mono_elapsed) >= jump_threshold
        || mono_elapsed > expected_tick.saturating_add(jump_threshold)
}

#[derive(Debug, Clone)]
pub enum ControlCommand {
    RequestTurn {
        reason: String,
        peer_id: Option<String>,
    },
    RequestAttestation {
        challenge: String,
    },
    UpdateEndpoints {
        endpoints: Vec<String>,
        nat_type: NatType,
    },
    ForceReconnect,
    SendRawEnvelope {
        msg_type: String,
        id: String,
        payload: serde_json::Value,
    },
}

/// Summarizes active relayed peers and strictly relayed byte counters for `node.heartbeat`.
/// Direct P2P WireGuard bytes (`tx_bytes`/`rx_bytes`) are intentionally excluded so they can
/// never leak into the monthly relay meter when a peer temporarily switches path state.
pub fn summarize_relay_heartbeat(
    stats: &std::collections::HashMap<String, crate::state::PeerStats>,
) -> (u32, u64, u64) {
    stats.values().fold((0u32, 0u64, 0u64), |acc, st| {
        let active = if st.path == PathMode::Relay { 1 } else { 0 };
        (acc.0 + active, acc.1 + st.relay_tx_bytes, acc.2 + st.relay_rx_bytes)
    })
}

pub async fn run_control_loop(
    cfg: DeviceConfig,
    state: Arc<RwLock<MeshState>>,
    endpoints: Vec<String>,
    cmd_rx: mpsc::Receiver<ControlCommand>,
    turn_creds_tx: mpsc::Sender<TurnCredsResponsePayload>,
) {
    run_control_loop_with_config_path(cfg, None, state, endpoints, cmd_rx, turn_creds_tx).await
}

/// Persistent control-plane WebSocket loop syncing peer map, ACL rules, and TURN credentials.
/// When `config_path` is `Some(path)`, reloads `device_token` from that exact file on reconnect
/// instead of hardcoding `DeviceConfig::default_path()`.
pub async fn run_control_loop_with_config_path(
    cfg: DeviceConfig,
    config_path: Option<std::path::PathBuf>,
    state: Arc<RwLock<MeshState>>,
    endpoints: Vec<String>,
    cmd_rx: mpsc::Receiver<ControlCommand>,
    turn_creds_tx: mpsc::Sender<TurnCredsResponsePayload>,
) {
    run_control_loop_with_tunnel(cfg, config_path, state, endpoints, cmd_rx, turn_creds_tx, None).await
}

pub async fn run_control_loop_with_tunnel(
    cfg: DeviceConfig,
    config_path: Option<std::path::PathBuf>,
    state: Arc<RwLock<MeshState>>,
    endpoints: Vec<String>,
    cmd_rx: mpsc::Receiver<ControlCommand>,
    turn_creds_tx: mpsc::Sender<TurnCredsResponsePayload>,
    tunnel_tx: Option<mpsc::Sender<TunnelInboundEvent>>,
) {
    run_control_loop_full(cfg, config_path, state, endpoints, cmd_rx, turn_creds_tx, tunnel_tx, None, None).await
}

/// Bundled options for `run_control_loop_with_options`.
pub struct ControlLoopOptions {
    pub cfg: DeviceConfig,
    pub config_path: Option<std::path::PathBuf>,
    pub state: Arc<RwLock<MeshState>>,
    pub endpoints: Vec<String>,
    pub cmd_rx: mpsc::Receiver<ControlCommand>,
    pub turn_creds_tx: mpsc::Sender<TurnCredsResponsePayload>,
    pub tunnel_tx: Option<mpsc::Sender<TunnelInboundEvent>>,
    pub attest_tx: Option<mpsc::Sender<AttestResponsePayload>>,
    pub moved_tx: Option<mpsc::Sender<NodeMovedPayload>>,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_control_loop_full(
    cfg: DeviceConfig,
    config_path: Option<std::path::PathBuf>,
    state: Arc<RwLock<MeshState>>,
    endpoints: Vec<String>,
    cmd_rx: mpsc::Receiver<ControlCommand>,
    turn_creds_tx: mpsc::Sender<TurnCredsResponsePayload>,
    tunnel_tx: Option<mpsc::Sender<TunnelInboundEvent>>,
    attest_tx: Option<mpsc::Sender<AttestResponsePayload>>,
    moved_tx: Option<mpsc::Sender<NodeMovedPayload>>,
) {
    run_control_loop_with_options(ControlLoopOptions {
        cfg,
        config_path,
        state,
        endpoints,
        cmd_rx,
        turn_creds_tx,
        tunnel_tx,
        attest_tx,
        moved_tx,
    })
    .await
}

pub async fn run_control_loop_with_options(opts: ControlLoopOptions) {
    let ControlLoopOptions {
        mut cfg,
        config_path,
        state,
        mut endpoints,
        mut cmd_rx,
        turn_creds_tx,
        tunnel_tx,
        attest_tx,
        moved_tx,
    } = opts;
    let mut attempt: u32 = 0;
    let mut nat_type = NatType::Cone;
    loop {
        let net_id_reload = cfg.network_id.clone();
        let cfg_path_reload = config_path.clone();
        if let Ok(Some(fresh_token)) = tokio::task::spawn_blocking(move || {
            if let Ok(multi) = crate::config::MultiNetworkConfig::load(
                &crate::config::MultiNetworkConfig::default_path(),
            ) {
                if let Some(p) = multi
                    .networks
                    .iter()
                    .find(|p| p.config.network_id == net_id_reload)
                {
                    if !p.config.device_token.is_empty() {
                        return Some(p.config.device_token.clone());
                    }
                }
            } else if let Some(ref path) = cfg_path_reload {
                if let Ok(fresh) = DeviceConfig::load(path) {
                    if fresh.network_id == net_id_reload && !fresh.device_token.is_empty() {
                        return Some(fresh.device_token);
                    }
                }
            }
            None
        })
        .await
        {
            cfg.device_token = fresh_token;
        }
        let ws_url = cfg.ws_url();
        if ws_url.is_empty() {
            eprintln!("Refusing insecure control-plane WebSocket URL.");
            tokio::time::sleep(reconnect_delay(attempt, rand::random())).await;
            attempt = attempt.saturating_add(1);
            continue;
        }
        let mut req = match ws_url.as_str().into_client_request() {
            Ok(r) => r,
            Err(_) => {
                tokio::time::sleep(reconnect_delay(attempt, rand::random())).await;
                attempt = attempt.saturating_add(1);
                continue;
            }
        };
        if cfg.device_token.trim().is_empty() {
            eprintln!("Refusing to connect control-plane WebSocket with empty device token.");
            tokio::time::sleep(reconnect_delay(attempt, rand::random())).await;
            attempt = attempt.saturating_add(1);
            continue;
        }
        let auth_header = match format!("Bearer {}", cfg.device_token).parse() {
            Ok(val) => val,
            Err(_) => {
                eprintln!("Refusing to connect control-plane WebSocket with invalid Authorization header.");
                tokio::time::sleep(reconnect_delay(attempt, rand::random())).await;
                attempt = attempt.saturating_add(1);
                continue;
            }
        };
        req.headers_mut().insert(AUTHORIZATION, auth_header);

        match tokio::time::timeout(WS_CONNECT_TIMEOUT, tokio_tungstenite::connect_async(req)).await {
            Ok(Ok((stream, _))) => {
                attempt = 0;
                let (mut sink, mut source) = stream.split();

                let (reg_tags, reg_is_exit_node) = {
                    let s = state.read().await;
                    (s.self_tags.clone(), s.self_is_exit_node)
                };
                let reg = WsEnvelope::new(
                    "node.register",
                    "reg_1",
                    NodeRegisterPayload {
                        name: cfg.node_name.clone(),
                        wg_public_key: cfg.public_key.clone(),
                        os: Some(std::env::consts::OS.to_string()),
                        client_version: Some(VERSION.to_string()),
                        tags: reg_tags,
                        is_exit_node: reg_is_exit_node,
                    },
                );
                if let Ok(json) = serde_json::to_string(&reg) {
                    if !matches!(
                        tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(Message::Text(json))).await,
                        Ok(Ok(()))
                    ) {
                        attempt = attempt.saturating_add(1);
                        tokio::time::sleep(reconnect_delay(attempt, rand::random())).await;
                        continue;
                    }
                }

                if !endpoints.is_empty() {
                    let ep = WsEnvelope::new(
                        "node.endpoint_update",
                        "ep_1",
                        EndpointUpdatePayload {
                            endpoints: endpoints.clone(),
                            nat_type: nat_type.clone(),
                        },
                    );
                    if let Ok(json) = serde_json::to_string(&ep) {
                        if !matches!(
                            tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(Message::Text(json))).await,
                            Ok(Ok(()))
                        ) {
                            attempt = attempt.saturating_add(1);
                            tokio::time::sleep(reconnect_delay(attempt, rand::random())).await;
                            continue;
                        }
                    }
                }

                let mut heartbeat = tokio::time::interval(Duration::from_secs(60));
                heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut liveness = tokio::time::interval(WS_LIVENESS_TICK);
                liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut last_wall = SystemTime::now();
                let mut last_mono = std::time::Instant::now();
                let mut last_rx = std::time::Instant::now();
                let mut pending_ping_since: Option<std::time::Instant> = None;
                let mut immediate_reconnect = false;
                loop {
                    tokio::select! {
                        Some(cmd) = cmd_rx.recv() => {
                            let send_res = match cmd {
                                ControlCommand::ForceReconnect => {
                                    println!("Forced control-plane WebSocket reconnect requested.");
                                    immediate_reconnect = true;
                                    break;
                                }
                                ControlCommand::RequestTurn { reason, peer_id } => {
                                    let env = WsEnvelope::new(
                                        "turn.request_creds",
                                        "tc",
                                        TurnRequestPayload { reason, peer_id },
                                    );
                                    serde_json::to_string(&env).ok()
                                }
                                ControlCommand::RequestAttestation { challenge } => {
                                    let env = WsEnvelope::new(
                                        "attest.request",
                                        "at",
                                        AttestRequestPayload { challenge },
                                    );
                                    serde_json::to_string(&env).ok()
                                }
                                ControlCommand::UpdateEndpoints { endpoints: next_eps, nat_type: next_nat } => {
                                    endpoints = next_eps.clone();
                                    nat_type = next_nat.clone();
                                    let env = WsEnvelope::new(
                                        "node.endpoint_update",
                                        "ep",
                                        EndpointUpdatePayload {
                                            endpoints: next_eps,
                                            nat_type: next_nat,
                                        },
                                    );
                                    serde_json::to_string(&env).ok()
                                }
                                ControlCommand::SendRawEnvelope { msg_type, id, payload } => {
                                    let env = WsEnvelope::new(&msg_type, &id, payload);
                                    serde_json::to_string(&env).ok()
                                }
                            };
                            if let Some(json_str) = send_res {
                                if !matches!(
                                    tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(Message::Text(json_str))).await,
                                    Ok(Ok(()))
                                ) {
                                    break;
                                }
                            }
                        }
                        _ = liveness.tick() => {
                            let now_wall = SystemTime::now();
                            let now_mono = std::time::Instant::now();
                            if detect_sleep_wake(
                                last_wall,
                                last_mono,
                                now_wall,
                                now_mono,
                                WS_LIVENESS_TICK,
                                SLEEP_WAKE_JUMP_THRESHOLD,
                            ) {
                                println!("System sleep/wake detected; reconnecting control-plane WebSocket...");
                                immediate_reconnect = true;
                                break;
                            }
                            last_wall = now_wall;
                            last_mono = now_mono;
                            if let Some(ping_at) = pending_ping_since {
                                if now_mono.saturating_duration_since(ping_at) >= WS_PONG_TIMEOUT {
                                    println!("Control-plane WebSocket pong timeout; reconnecting...");
                                    immediate_reconnect = true;
                                    break;
                                }
                            } else if now_mono.saturating_duration_since(last_rx) >= WS_PING_INTERVAL {
                                if !matches!(
                                    tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(Message::Ping(Vec::new()))).await,
                                    Ok(Ok(()))
                                ) {
                                    immediate_reconnect = true;
                                    break;
                                }
                                pending_ping_since = Some(now_mono);
                            }
                        }
                        _ = heartbeat.tick() => {
                            let (active_relays, tx_bytes, rx_bytes) = {
                                let s = state.read().await;
                                summarize_relay_heartbeat(&s.stats)
                            };
                            let hb = WsEnvelope::new(
                                "node.heartbeat",
                                "hb",
                                HeartbeatPayload {
                                    nat_type: nat_type.clone(),
                                    active_relays,
                                    tx_bytes,
                                    rx_bytes,
                                },
                            );
                            if let Ok(json) = serde_json::to_string(&hb) {
                                if !matches!(
                                    tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(Message::Text(json))).await,
                                    Ok(Ok(()))
                                ) {
                                    break;
                                }
                            }
                        }
                        msg = source.next() => {
                            match msg {
                                Some(Ok(Message::Text(text))) => {
                                    last_rx = std::time::Instant::now();
                                    pending_ping_since = None;
                                    if let Ok(raw) = serde_json::from_str::<WsRawEnvelope<'_>>(&text) {
                                        let payload_json = raw.payload.get();
                                        match raw.msg_type.as_ref() {
                                            "mesh.peer_map" => {
                                                if let Ok(pm) = serde_json::from_str::<PeerMapPayload>(payload_json) {
                                                    let mut s = state.write().await;
                                                    if let Some(name) = pm.self_name.filter(|v| !v.is_empty()) {
                                                        s.self_name = name;
                                                    }
                                                    s.self_ipv4 = pm.self_ipv4;
                                                    s.self_tags = pm.self_tags;
                                                    s.self_is_exit_node = pm.self_is_exit_node;
                                                    if !pm.network_name.is_empty() {
                                                        s.network_name = pm.network_name;
                                                    }
                                                    s.dns_suffix = pm.dns_suffix;
                                                    s.magic_dns_enabled = pm.magic_dns_enabled;
                                                    s.mesh_ai_enabled = pm.mesh_ai_enabled;
                                                    s.approved = pm.approved;
                                                    s.key_expires_at = pm.key_expires_at;
                                                    s.key_expired = pm.key_expired;
                                                    s.peers = pm.peers;
                                                    s.egress_routes = pm.egress_routes;
                                                    if let Some(ref exit_id) = s.active_exit_node {
                                                        let still_valid = s.peers.iter().any(|p| {
                                                            p.id == *exit_id && p.approved && p.is_exit_node
                                                        });
                                                        if !still_valid {
                                                            s.active_exit_node = None;
                                                        }
                                                    }
                                                }
                                            }
                                            "mesh.rules_sync" => {
                                                if let Ok(rs) = serde_json::from_str::<RulesSyncPayload>(payload_json) {
                                                    let mut s = state.write().await;
                                                    s.rules = rs.rules;
                                                    s.default_action = rs.default_action;
                                                }
                                            }
                                            "turn.creds_response" => {
                                                if let Ok(tc) = serde_json::from_str::<TurnCredsResponsePayload>(payload_json) {
                                                    send_event_logged(
                                                        &turn_creds_tx,
                                                        tc,
                                                        "turn_creds_tx",
                                                        Duration::from_millis(500),
                                                    )
                                                    .await;
                                                }
                                            }
                                            "attest.response" => {
                                                if let Some(ref tx) = attest_tx {
                                                    if let Ok(ar) = serde_json::from_str::<AttestResponsePayload>(payload_json) {
                                                        send_event_logged(
                                                            tx,
                                                            ar,
                                                            "attest_tx",
                                                            Duration::from_millis(500),
                                                        )
                                                        .await;
                                                    }
                                                }
                                            }
                                            "tunnel.http_request" => {
                                                if let Some(ref tx) = tunnel_tx {
                                                    if let Ok(req) = serde_json::from_str::<TunnelHttpRequestPayload>(payload_json) {
                                                        send_event_logged(
                                                            tx,
                                                            TunnelInboundEvent::Request(req),
                                                            "tunnel_tx",
                                                            Duration::from_secs(2),
                                                        )
                                                        .await;
                                                    }
                                                }
                                            }
                                            "tunnel.http_req_chunk" => {
                                                if let Some(ref tx) = tunnel_tx {
                                                    if let Ok(chunk) = serde_json::from_str::<TunnelHttpReqChunkPayload>(payload_json) {
                                                        send_event_logged(
                                                            tx,
                                                            TunnelInboundEvent::Chunk(chunk),
                                                            "tunnel_tx",
                                                            Duration::from_secs(2),
                                                        )
                                                        .await;
                                                    }
                                                }
                                            }
                                            "node.moved" => {
                                                if let Ok(moved) = serde_json::from_str::<NodeMovedPayload>(payload_json) {
                                                    if !crate::config::validate_network_id(&moved.target_network_id) {
                                                        eprintln!(
                                                            "Ignoring node.moved with invalid target_network_id."
                                                        );
                                                        continue;
                                                    }
                                                    let old_net_id = cfg.network_id.clone();
                                                    let new_cfg = DeviceConfig {
                                                        control_url: cfg.control_url.clone(),
                                                        network_id: moved.target_network_id.clone(),
                                                        network_name: moved.target_network_name.clone(),
                                                        cidr_prefix: if moved.cidr_prefix.is_empty() {
                                                            None
                                                        } else {
                                                            Some(moved.cidr_prefix.clone())
                                                        },
                                                        node_id: moved.node_id.clone(),
                                                        node_name: moved.node_name.clone(),
                                                        dns_suffix: moved.dns_suffix.clone(),
                                                        ipv4_cidr: moved.ipv4_cidr.clone(),
                                                        device_token: moved.device_token.clone(),
                                                        public_key: cfg.public_key.clone(),
                                                        private_key_path: cfg.private_key_path.clone(),
                                                    };
                                                    let multi_path = crate::config::MultiNetworkConfig::default_path();
                                                    let legacy_path = config_path.clone().unwrap_or_else(DeviceConfig::default_path);
                                                    let _ = tokio::task::spawn_blocking(move || {
                                                        let _ = crate::config::MultiNetworkConfig::update_locked(
                                                            &multi_path,
                                                            &legacy_path,
                                                            |multi| {
                                                                multi.replace_network(&old_net_id, new_cfg.clone());
                                                                if let Ok(existing_legacy) = DeviceConfig::load(&legacy_path) {
                                                                    if existing_legacy.network_id == old_net_id {
                                                                        let _ = new_cfg.save(&legacy_path);
                                                                    }
                                                                }
                                                                ((), true)
                                                            },
                                                        );
                                                    })
                                                    .await;
                                                    if let Some(ref tx) = moved_tx {
                                                        send_event_logged(
                                                            tx,
                                                            moved,
                                                            "moved_tx",
                                                            Duration::from_millis(500),
                                                        )
                                                        .await;
                                                    }
                                                    return;
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {
                                    last_rx = std::time::Instant::now();
                                    pending_ping_since = None;
                                }
                                Some(Ok(Message::Ping(payload))) => {
                                    last_rx = std::time::Instant::now();
                                    pending_ping_since = None;
                                    if !matches!(
                                        tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(Message::Pong(payload))).await,
                                        Ok(Ok(()))
                                    ) {
                                        break;
                                    }
                                }
                                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                                _ => {}
                            }
                        }
                    }
                }
                if immediate_reconnect {
                    continue;
                }
            }
            Ok(Err(_)) | Err(_) => {
                attempt = attempt.saturating_add(1);
            }
        }

        tokio::time::sleep(reconnect_delay(attempt, rand::random())).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip() {
        let env = WsEnvelope::new(
            "node.endpoint_update",
            "msg_1",
            EndpointUpdatePayload {
                endpoints: vec!["203.0.113.5:41820".into()],
                nat_type: NatType::Cone,
            },
        );
        let json = serde_json::to_string(&env).unwrap();
        let decoded: WsEnvelope<EndpointUpdatePayload> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.v, 1);
        assert_eq!(decoded.msg_type, "node.endpoint_update");
        assert_eq!(decoded.payload.nat_type, NatType::Cone);
    }

    #[test]
    fn heartbeat_counts_only_relay_bytes() {
        use crate::state::PeerStats;
        let mut stats = std::collections::HashMap::new();
        stats.insert(
            "p_direct_flipped".into(),
            PeerStats {
                path: PathMode::Relay,
                tx_bytes: 50_000_000,
                rx_bytes: 12_000_000,
                relay_tx_bytes: 0,
                relay_rx_bytes: 0,
            },
        );
        stats.insert(
            "p_upgraded_direct".into(),
            PeerStats {
                path: PathMode::Direct,
                tx_bytes: 10_000_000,
                rx_bytes: 8_000_000,
                relay_tx_bytes: 1_024,
                relay_rx_bytes: 2_048,
            },
        );
        assert_eq!(summarize_relay_heartbeat(&stats), (1, 1_024, 2_048));
    }

    #[test]
    fn detect_sleep_wake_normal_tick_is_false() {
        let base_wall = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let base_mono = std::time::Instant::now();
        let now_wall = base_wall + Duration::from_secs(5);
        let now_mono = base_mono + Duration::from_secs(5);
        assert!(!detect_sleep_wake(
            base_wall,
            base_mono,
            now_wall,
            now_mono,
            Duration::from_secs(5),
            Duration::from_secs(15),
        ));
    }

    #[test]
    fn detect_sleep_wake_wall_clock_jump_is_true() {
        let base_wall = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let base_mono = std::time::Instant::now();
        let now_wall = base_wall + Duration::from_secs(120);
        let now_mono = base_mono + Duration::from_secs(5);
        assert!(detect_sleep_wake(
            base_wall,
            base_mono,
            now_wall,
            now_mono,
            Duration::from_secs(5),
            Duration::from_secs(15),
        ));
    }

    #[test]
    fn detect_sleep_wake_monotonic_freeze_is_true() {
        let base_wall = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let base_mono = std::time::Instant::now();
        let now_wall = base_wall + Duration::from_secs(30);
        let now_mono = base_mono + Duration::from_secs(30);
        assert!(detect_sleep_wake(
            base_wall,
            base_mono,
            now_wall,
            now_mono,
            Duration::from_secs(5),
            Duration::from_secs(15),
        ));
    }

    #[test]
    fn reconnect_delay_uses_full_jitter_in_half_to_capped_range() {
        assert_eq!(reconnect_delay(10, 0), Duration::from_millis(15_000));
        assert_eq!(reconnect_delay(10, 255), Duration::from_millis(30_000));
        let mid = reconnect_delay(10, 128);
        assert!(mid >= Duration::from_millis(15_000) && mid <= Duration::from_millis(30_000));
        assert_eq!(reconnect_delay(0, 0), Duration::from_millis(250));
        assert_eq!(reconnect_delay(0, 255), Duration::from_millis(500));
    }

    #[test]
    fn raw_envelope_parses_payload_in_single_pass() {
        let json = r#"{"v":1,"type":"mesh.rules_sync","id":"r1","ts":1,"payload":{"rules":[],"default_action":"deny"}}"#;
        let raw: WsRawEnvelope<'_> = serde_json::from_str(json).unwrap();
        assert_eq!(raw.msg_type.as_ref(), "mesh.rules_sync");
        let parsed: RulesSyncPayload = serde_json::from_str(raw.payload.get()).unwrap();
        assert_eq!(parsed.default_action, RuleAction::Deny);
    }
}
