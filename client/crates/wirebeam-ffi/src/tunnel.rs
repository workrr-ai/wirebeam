use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use boringtun::noise::TunnResult;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch, RwLock};
use wirebeam_core::config::DeviceConfig;
use wirebeam_core::control::{run_control_loop, ControlCommand, TurnCredsResponsePayload};
use wirebeam_core::crypto::WirebeamKeypair;
use wirebeam_core::filter::{evaluate_rules_with_default, ConntrackTable, PacketMeta};
use wirebeam_core::ice::{
    build_endpoint_list_with_mapped, discover_local_endpoints, parse_endpoints,
    probe_nat_and_endpoints, FallbackTracker,
};
use wirebeam_core::packet::parse_ipv4_meta;
use wirebeam_core::state::{AccessRule, MeshState, PathMode, PeerInfo, PeerStats, RuleAction};
use wirebeam_core::turn::TurnSession;
use wirebeam_core::wg::PeerTunnel;
use wirebeam_core::{CLOUDFLARE_STUN_SERVER, SECONDARY_STUN_SERVER, VERSION};

const JOIN_TOKEN_PREFIX: &str = "wb_join_";

#[derive(Debug, Deserialize)]
struct JoinTokenPayload {
    u: String,
    n: String,
    k: String,
}

/// Self-contained mobile configuration stored in iOS Keychain / Android encrypted prefs.
/// Supports either inline `private_key_base64` (preferred on mobile) or `private_key_path`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileConfig {
    pub control_url: String,
    pub network_id: String,
    pub node_id: String,
    pub node_name: String,
    pub dns_suffix: String,
    pub ipv4_cidr: String,
    pub device_token: String,
    pub public_key: String,
    #[serde(default)]
    pub private_key_path: String,
    #[serde(default)]
    pub private_key_base64: Option<String>,
}

impl MobileConfig {
    fn to_device_config(&self) -> DeviceConfig {
        DeviceConfig {
            control_url: self.control_url.clone(),
            network_id: self.network_id.clone(),
            network_name: String::new(),
            cidr_prefix: None,
            node_id: self.node_id.clone(),
            node_name: self.node_name.clone(),
            dns_suffix: self.dns_suffix.clone(),
            ipv4_cidr: self.ipv4_cidr.clone(),
            device_token: self.device_token.clone(),
            public_key: self.public_key.clone(),
            private_key_path: self.private_key_path.clone(),
        }
    }

    fn load_keypair(&self) -> Result<WirebeamKeypair, String> {
        if let Some(ref priv_b64) = self.private_key_base64 {
            if !priv_b64.trim().is_empty() {
                return WirebeamKeypair::from_private_base64(priv_b64)
                    .map_err(|e| format!("Invalid private_key_base64: {e}"));
            }
        }
        self.to_device_config()
            .load_keypair()
            .map_err(|e| format!("Failed to load keypair: {e}"))
    }
}

/// Decodes a `wb_join_...` token into `(control_url, network_id, auth_key)`.
pub fn decode_join_token(token: &str) -> Result<(String, String, String), String> {
    let trimmed = token.trim();
    let encoded = trimmed
        .strip_prefix(JOIN_TOKEN_PREFIX)
        .ok_or_else(|| "Invalid join token: expected wb_join_ prefix.".to_string())?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded.trim_end_matches('='))
        .map_err(|e| format!("Invalid join token encoding: {e}"))?;
    let payload: JoinTokenPayload =
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid join token payload: {e}"))?;
    let control_url = payload.u.trim_end_matches('/').to_string();
    if control_url.is_empty() || payload.n.is_empty() || payload.k.is_empty() {
        return Err("Invalid join token: missing required fields.".to_string());
    }
    if !wirebeam_core::config::is_allowed_control_url(&control_url) {
        return Err("Invalid join token: control_url must use https:// (or loopback http:// for local testing).".to_string());
    }
    Ok((control_url, payload.n, payload.k))
}

fn sanitize_device_name(raw: &str) -> String {
    let cleaned: String = raw
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    let out = if trimmed.is_empty() {
        "mobile-device"
    } else {
        trimmed
    };
    out.chars().take(63).collect()
}

/// Enrolls this mobile device using a `wb_join_...` token and returns a self-contained `MobileConfig`.
pub fn enroll_with_join_token(
    join_token: &str,
    device_name: &str,
    os_name: &str,
) -> Result<MobileConfig, String> {
    let (control_url, network_id, auth_key) = decode_join_token(join_token)?;
    let kp = WirebeamKeypair::generate();
    let clean_name = sanitize_device_name(device_name);

    let rt = Runtime::new().map_err(|e| format!("Runtime init failed: {e}"))?;
    let body = serde_json::json!({
        "name": clean_name,
        "wg_public_key": kp.public_base64(),
        "os": os_name,
        "client_version": VERSION,
        "auth_key": auth_key,
    });

    let url = format!("{control_url}/v1/networks/{network_id}/nodes");
    let resp_json: serde_json::Value = rt.block_on(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("HTTP client error: {e}"))?;
        let resp = client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Network error contacting control plane: {e}"))?;
        let status = resp.status();
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("Invalid control-plane response: {e}"))?;
        if !status.is_success() {
            let msg = val
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Enrollment failed.");
            return Err(format!("HTTP {}: {msg}", status.as_u16()));
        }
        Ok(val)
    })?;

    let node = resp_json
        .get("node")
        .ok_or_else(|| "Missing node in enrollment response.".to_string())?;
    let device_token = resp_json
        .get("device_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing device_token in enrollment response.".to_string())?
        .to_string();
    let dns_suffix = resp_json
        .get("dns_suffix")
        .and_then(|v| v.as_str())
        .unwrap_or("wirebeam.io")
        .to_string();

    Ok(MobileConfig {
        control_url,
        network_id,
        node_id: node.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
        node_name: node.get("name").and_then(|v| v.as_str()).unwrap_or(&clean_name).to_string(),
        dns_suffix,
        ipv4_cidr: node.get("ipv4_cidr").and_then(|v| v.as_str()).unwrap_or("10.13.0.2/32").to_string(),
        device_token,
        public_key: kp.public_base64(),
        private_key_path: String::new(),
        private_key_base64: Some(kp.private_base64()),
    })
}

/// Callback invoked whenever a decrypted inbound IPv4 packet is ready for the OS tunnel.
pub type PacketCallback = extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize);

#[derive(Clone)]
pub(crate) struct CallbackSink {
    pub cb: PacketCallback,
    pub ctx: usize,
    pub active: Arc<AtomicBool>,
}

unsafe impl Send for CallbackSink {}
unsafe impl Sync for CallbackSink {}

impl CallbackSink {
    fn deliver(&self, pkt: &[u8]) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        (self.cb)(self.ctx as *mut c_void, pkt.as_ptr(), pkt.len());
    }
}

static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);
static HANDLE_REGISTRY: OnceLock<Mutex<HashMap<u64, Arc<MobileTunnelEngine>>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<u64, Arc<MobileTunnelEngine>>> {
    HANDLE_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn register_handle(engine: MobileTunnelEngine) -> u64 {
    let id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
    let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(id, Arc::new(engine));
    id
}

pub(crate) fn get_handle(id: u64) -> Option<Arc<MobileTunnelEngine>> {
    if id == 0 {
        return None;
    }
    let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    guard.get(&id).cloned()
}

pub(crate) fn remove_handle(id: u64) -> Option<Arc<MobileTunnelEngine>> {
    if id == 0 {
        return None;
    }
    let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    guard.remove(&id)
}

enum PacketSink {
    Callback(CallbackSink),
    Channel(mpsc::Sender<Vec<u8>>),
}

impl PacketSink {
    fn send_packet(&self, pkt: &[u8]) {
        match self {
            PacketSink::Callback(cb) => cb.deliver(pkt),
            PacketSink::Channel(tx) => {
                let _ = tx.try_send(pkt.to_vec());
            }
        }
    }
}

struct MobilePeer {
    info: PeerInfo,
    tunnel: PeerTunnel,
    endpoint: Option<SocketAddr>,
    relay_peer_addr: Option<SocketAddr>,
    candidates: Vec<SocketAddr>,
    tracker: FallbackTracker,
    handshake_ok: bool,
    use_relay: bool,
    last_handshake_attempt: Option<Instant>,
    relay_tx_bytes: u64,
    relay_rx_bytes: u64,
}

fn parse_ipv4_prefix(cidr: &str) -> Option<Ipv4Addr> {
    cidr.split('/').next().and_then(|s| s.parse().ok())
}

#[allow(clippy::too_many_arguments)]
fn should_accept_inbound_mobile(
    plain: &[u8],
    peer_ipv4: Ipv4Addr,
    is_active_exit_node: bool,
    self_ip: Ipv4Addr,
    peer_tags: &[String],
    self_tags: &[String],
    rules: &[AccessRule],
    default_action: &RuleAction,
    conntrack: &mut ConntrackTable,
    now: Instant,
) -> bool {
    let Some(meta) = parse_ipv4_meta(plain) else {
        return false;
    };
    if meta.is_fragment || meta.dst_ip != self_ip {
        return false;
    }
    let src_same_mesh = meta.src_ip.octets()[0] == self_ip.octets()[0]
        && meta.src_ip.octets()[1] == self_ip.octets()[1];
    if meta.src_ip != peer_ipv4 && (!is_active_exit_node || src_same_mesh) {
        return false;
    }
    if ct_return(conntrack, &meta, now) {
        return true;
    }
    let allowed = evaluate_rules_with_default(
        rules,
        &PacketMeta {
            src_tags: peer_tags,
            dst_tags: self_tags,
            protocol: meta.protocol.clone(),
            dst_port: meta.dst_port,
        },
        default_action,
    ) == RuleAction::Allow;
    if allowed {
        conntrack.record_outbound_meta(&meta, now);
    }
    allowed
}

fn should_accept_outbound_mobile(
    pkt: &[u8],
    self_tags: &[String],
    peer_tags: &[String],
    rules: &[AccessRule],
    default_action: &RuleAction,
    conntrack: &mut ConntrackTable,
    now: Instant,
) -> bool {
    let Some(meta) = parse_ipv4_meta(pkt) else {
        return false;
    };
    if meta.is_fragment {
        return false;
    }
    if ct_return(conntrack, &meta, now) {
        return true;
    }
    let allowed = evaluate_rules_with_default(
        rules,
        &PacketMeta {
            src_tags: self_tags,
            dst_tags: peer_tags,
            protocol: meta.protocol.clone(),
            dst_port: meta.dst_port,
        },
        default_action,
    ) == RuleAction::Allow;
    if allowed {
        conntrack.record_outbound_meta(&meta, now);
    }
    allowed
}

fn ct_return(ct: &mut ConntrackTable, meta: &wirebeam_core::packet::Ipv4Meta, now: Instant) -> bool {
    ct.is_return_traffic_checked(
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

/// Running Wirebeam mobile tunnel engine owned by Swift / Kotlin via opaque handle registry ID.
pub struct MobileTunnelEngine {
    runtime: Option<Runtime>,
    state: Arc<RwLock<MeshState>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    stop_tx: watch::Sender<bool>,
    callback_active: Arc<AtomicBool>,
}

impl Drop for MobileTunnelEngine {
    fn drop(&mut self) {
        self.callback_active.store(false, Ordering::Release);
        let _ = self.stop_tx.send(true);
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

impl MobileTunnelEngine {
    pub fn start_with_callback(
        config_json: &str,
        initial_exit_node: Option<String>,
        callback: PacketCallback,
        ctx: *mut c_void,
    ) -> Result<Self, String> {
        let active = Arc::new(AtomicBool::new(true));
        let sink = PacketSink::Callback(CallbackSink {
            cb: callback,
            ctx: ctx as usize,
            active: Arc::clone(&active),
        });
        Self::start_inner(config_json, initial_exit_node, sink, active)
    }

    fn start_inner(
        config_json: &str,
        initial_exit_node: Option<String>,
        sink: PacketSink,
        callback_active: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let mcfg: MobileConfig =
            serde_json::from_str(config_json).map_err(|e| format!("Invalid config JSON: {e}"))?;
        let kp = mcfg.load_keypair()?;
        let self_ip: Ipv4Addr = parse_ipv4_prefix(&mcfg.ipv4_cidr)
            .ok_or_else(|| format!("Invalid ipv4_cidr: {}", mcfg.ipv4_cidr))?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to create Tokio runtime: {e}"))?;

        let state = Arc::new(RwLock::new(MeshState {
            self_name: mcfg.node_name.clone(),
            self_ipv4: mcfg.ipv4_cidr.clone(),
            self_tags: vec![],
            self_is_exit_node: false,
            active_exit_node: initial_exit_node
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s != "off" && s != "none"),
            network_name: String::new(),
            dns_suffix: mcfg.dns_suffix.clone(),
            magic_dns_enabled: true,
            mesh_ai_enabled: false,
            // CL-17: fail closed until control plane confirms node approval via mesh.peer_map.
            approved: false,
            key_expires_at: None,
            key_expired: false,
            peers: vec![],
            egress_routes: vec![],
            rules: vec![],
            default_action: RuleAction::Allow,
            stats: HashMap::new(),
        }));

        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(512);
        let (stop_tx, stop_rx) = watch::channel(false);

        let ctrl_cfg = mcfg.to_device_config();
        let eng_state = Arc::clone(&state);
        runtime.spawn(async move {
            run_mobile_loop(ctrl_cfg, kp, self_ip, eng_state, outbound_rx, sink, stop_rx).await;
        });

        Ok(Self {
            runtime: Some(runtime),
            state,
            outbound_tx,
            stop_tx,
            callback_active,
        })
    }

    /// Starts an Android TUN-fd backed engine with symmetric reader & writer threads.
    #[cfg(unix)]
    pub fn start_with_tun_fd_io(
        config_json: &str,
        tun_fd: i32,
        initial_exit_node: Option<String>,
    ) -> Result<Self, String> {
        use std::io::{Read, Write};
        use std::os::unix::io::FromRawFd;
        if tun_fd < 0 {
            return Err("Invalid TUN file descriptor.".to_string());
        }
        extern "C" {
            fn dup(oldfd: i32) -> i32;
        }
        let read_fd = unsafe { dup(tun_fd) };
        let write_fd = unsafe { dup(tun_fd) };
        if read_fd < 0 || write_fd < 0 {
            extern "C" {
                fn close(fd: i32) -> i32;
            }
            if read_fd >= 0 {
                unsafe { close(read_fd) };
            }
            if write_fd >= 0 {
                unsafe { close(write_fd) };
            }
            return Err("Failed to duplicate TUN file descriptor.".to_string());
        }

        let (inbound_tx, mut inbound_rx) = mpsc::channel::<Vec<u8>>(512);
        let active = Arc::new(AtomicBool::new(true));
        let engine = Self::start_inner(
            config_json,
            initial_exit_node,
            PacketSink::Channel(inbound_tx),
            active,
        )?;

        let outbound_tx = engine.outbound_tx.clone();
        let stop_rx_r = engine.stop_tx.subscribe();
        let mut read_file = unsafe { std::fs::File::from_raw_fd(read_fd) };
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 2048];
            while !*stop_rx_r.borrow() {
                match read_file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = outbound_tx.try_send(buf[..n].to_vec());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        let mut write_file = unsafe { std::fs::File::from_raw_fd(write_fd) };
        let mut stop_rx_w = engine.stop_tx.subscribe();
        if let Some(ref rt) = engine.runtime {
            rt.spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop_rx_w.changed() => {
                            if *stop_rx_w.borrow() { break; }
                        }
                        pkt = inbound_rx.recv() => {
                            match pkt {
                                Some(data) => {
                                    let _ = write_file.write_all(&data);
                                }
                                None => break,
                            }
                        }
                    }
                }
            });
        }

        Ok(engine)
    }

    pub fn push_outbound_packet(&self, pkt: &[u8]) -> bool {
        if pkt.is_empty() || pkt.len() > 2048 {
            return false;
        }
        self.outbound_tx.try_send(pkt.to_vec()).is_ok()
    }

    pub fn set_exit_node(&self, target: Option<&str>) -> bool {
        let Some(ref rt) = self.runtime else {
            return false;
        };
        let state = Arc::clone(&self.state);
        let target_owned = target.map(|s| s.trim().to_string());
        rt.block_on(async move {
            let mut s = state.write().await;
            match target_owned.as_deref() {
                None | Some("") | Some("off") | Some("none") => {
                    s.active_exit_node = None;
                    true
                }
                Some(t) => {
                    let t_lc = t.to_lowercase();
                    if let Some(peer) = s.peers.iter().find(|p| {
                        p.approved && p.is_exit_node && (p.id == t || p.name.to_lowercase() == t_lc)
                    }) {
                        s.active_exit_node = Some(peer.id.clone());
                        true
                    } else {
                        // Allow pre-selecting an exit node ID before initial peer_map sync finishes.
                        if s.peers.is_empty() {
                            s.active_exit_node = Some(t.to_string());
                            true
                        } else {
                            false
                        }
                    }
                }
            }
        })
    }

    pub fn status_json(&self) -> String {
        let Some(ref rt) = self.runtime else {
            return "{}".to_string();
        };
        let state = Arc::clone(&self.state);
        let snapshot = rt.block_on(async move { state.read().await.clone() });
        serde_json::to_string(&snapshot).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn stop(&self) {
        self.callback_active.store(false, Ordering::Release);
        let _ = self.stop_tx.send(true);
    }
}

async fn run_mobile_loop(
    cfg: DeviceConfig,
    kp: WirebeamKeypair,
    self_ip: Ipv4Addr,
    state: Arc<RwLock<MeshState>>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    sink: PacketSink,
    mut stop_rx: watch::Receiver<bool>,
) {
    let udp = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => Arc::new(s),
        Err(_) => return,
    };
    let local_port = udp.local_addr().map(|a| a.port()).unwrap_or(0);
    let primary_stun = tokio::net::lookup_host(CLOUDFLARE_STUN_SERVER)
        .await
        .ok()
        .and_then(|mut it| it.find(|a| a.is_ipv4()));
    let secondary_stun = tokio::net::lookup_host(SECONDARY_STUN_SERVER)
        .await
        .ok()
        .and_then(|mut it| it.find(|a| a.is_ipv4()));
    let local_eps = discover_local_endpoints(local_port, self_ip);
    let (probe_endpoints, probe_nat_type, probe_reflexive) =
        probe_nat_and_endpoints(&udp, local_port, self_ip, primary_stun, secondary_stun).await;

    let (cmd_tx, cmd_rx) = mpsc::channel::<ControlCommand>(256);
    let (turn_creds_tx, mut turn_creds_rx) = mpsc::channel::<TurnCredsResponsePayload>(16);

    let ctrl_state = Arc::clone(&state);
    let initial_eps = probe_endpoints.clone();
    let ctrl_task = tokio::spawn(async move {
        run_control_loop(cfg, ctrl_state, initial_eps, cmd_rx, turn_creds_tx).await;
    });
    let _ = cmd_tx.try_send(ControlCommand::UpdateEndpoints {
        endpoints: probe_endpoints,
        nat_type: probe_nat_type.clone(),
    });

    let mut peers: HashMap<String, MobilePeer> = HashMap::new();
    let mut turn_session: Option<TurnSession> = None;
    let mut turn_request_inflight = false;
    let mut last_turn_retry: Option<Instant> = None;
    const TURN_RETRY_COOLDOWN: Duration = Duration::from_secs(30);
    let mut conntrack = ConntrackTable::new();
    let mut wg_buf = vec![0u8; 2048];
    let mut recv_buf = vec![0u8; 2048];
    let mut peer_idx: u32 = 1;
    let mut tick = tokio::time::interval(Duration::from_millis(250));

    loop {
        let has_turn = turn_session.is_some();
        let turn_read = async {
            match turn_session.as_mut() {
                Some(ts) => ts.recv_raw().await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            Some(tc) = turn_creds_rx.recv() => {
                turn_request_inflight = false;
                if tc.ok && !tc.urls.is_empty() {
                    match TurnSession::allocate(&tc.urls, tc.username, tc.credential).await {
                        Ok(mut ts) => {
                            ts.set_credential_ttl(tc.ttl_seconds);
                            let eps = build_endpoint_list_with_mapped(
                                probe_reflexive,
                                None,
                                &local_eps,
                                Some(ts.relayed_addr),
                            );
                            let _ = cmd_tx.try_send(ControlCommand::UpdateEndpoints {
                                endpoints: eps,
                                nat_type: probe_nat_type.clone(),
                            });
                            turn_session = Some(ts);
                        }
                        Err(_) => {
                            last_turn_retry = Some(Instant::now());
                        }
                    }
                } else {
                    last_turn_retry = Some(Instant::now());
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                if let Some(ts) = turn_session.as_mut() {
                    ts.maybe_refresh().await;
                    if ts.needs_reauth()
                        && !turn_request_inflight
                        && cmd_tx
                            .try_send(ControlCommand::RequestTurn {
                                reason: "turn_ttl_refresh".to_string(),
                                peer_id: None,
                            })
                            .is_ok()
                    {
                        turn_request_inflight = true;
                        last_turn_retry = Some(now);
                    }
                } else if !turn_request_inflight
                    && peers.values().any(|ap| ap.use_relay)
                    && last_turn_retry
                        .map(|t| now.duration_since(t) >= TURN_RETRY_COOLDOWN)
                        .unwrap_or(true)
                    && cmd_tx
                        .try_send(ControlCommand::RequestTurn {
                            reason: "turn_retry".to_string(),
                            peer_id: None,
                        })
                        .is_ok()
                {
                    turn_request_inflight = true;
                    last_turn_retry = Some(now);
                }

                let snapshot = { state.read().await.peers.clone() };
                // QR-02: evict deleted and unapproved peers across peers map and stats.
                {
                    let approved_ids: std::collections::HashSet<&str> = snapshot
                        .iter()
                        .filter(|p| p.approved)
                        .map(|p| p.id.as_str())
                        .collect();
                    peers.retain(|id, _| approved_ids.contains(id.as_str()));
                    state.write().await.stats.retain(|id, _| approved_ids.contains(id.as_str()));
                }
                for p in &snapshot {
                    if !p.approved {
                        continue;
                    }
                    let parsed = parse_endpoints(&p.endpoints);
                    if !peers.contains_key(&p.id) {
                        let idx = peer_idx;
                        peer_idx = peer_idx.wrapping_add(1).max(1);
                        if let Ok(tunnel) = PeerTunnel::new(&kp, &p.wg_public_key, idx) {
                            peers.insert(p.id.clone(), MobilePeer {
                                info: p.clone(),
                                tunnel,
                                endpoint: parsed.direct.first().copied(),
                                relay_peer_addr: parsed.relay,
                                candidates: parsed.direct.clone(),
                                tracker: FallbackTracker::new(now),
                                handshake_ok: false,
                                use_relay: false,
                                last_handshake_attempt: None,
                                relay_tx_bytes: 0,
                                relay_rx_bytes: 0,
                            });
                        }
                    } else if let Some(entry) = peers.get_mut(&p.id) {
                        entry.info = p.clone();
                        if !parsed.direct.is_empty() {
                            entry.candidates = parsed.direct;
                            if entry.endpoint.is_none() || !entry.handshake_ok {
                                entry.endpoint = entry.candidates.first().copied();
                            }
                        }
                        if parsed.relay.is_some() {
                            entry.relay_peer_addr = parsed.relay;
                        }
                    }
                }
                for entry in peers.values_mut() {
                    // QR-01: emit ControlCommand::RequestTurn using FallbackTracker when direct path stalls or fails.
                    if entry.handshake_ok
                        && !entry.use_relay
                        && entry.tracker.should_downgrade_to_relay(now, entry.info.online)
                    {
                        entry.use_relay = true;
                        entry.tracker.mark_turn_requested();
                        if turn_session.is_none()
                            && !turn_request_inflight
                            && cmd_tx
                                .try_send(ControlCommand::RequestTurn {
                                    reason: "direct_stale".to_string(),
                                    peer_id: Some(entry.info.id.clone()),
                                })
                                .is_ok()
                        {
                            turn_request_inflight = true;
                            last_turn_retry = Some(now);
                        }
                    }
                    if entry.tracker.should_request_turn(now, entry.handshake_ok) {
                        entry.tracker.mark_turn_requested();
                        if turn_session.is_none()
                            && !turn_request_inflight
                            && cmd_tx
                                .try_send(ControlCommand::RequestTurn {
                                    reason: "handshake_timeout".to_string(),
                                    peer_id: Some(entry.info.id.clone()),
                                })
                                .is_ok()
                        {
                            turn_request_inflight = true;
                            last_turn_retry = Some(now);
                        }
                    }
                    let should_init = !entry.handshake_ok
                        && entry.last_handshake_attempt.map(|t| now.duration_since(t) >= Duration::from_secs(3)).unwrap_or(true);
                    if should_init {
                        if let TunnResult::WriteToNetwork(init) = entry.tunnel.format_handshake_initiation(&mut wg_buf) {
                            for addr in entry.candidates.iter().take(4) {
                                let _ = udp.send_to(init, addr).await;
                            }
                            entry.last_handshake_attempt = Some(now);
                            entry.tracker.record_tx(now);
                        }
                    } else if let TunnResult::WriteToNetwork(ka) = entry.tunnel.update_timers(&mut wg_buf) {
                        if entry.use_relay {
                            if let (Some(ts), Some(target)) = (turn_session.as_mut(), entry.relay_peer_addr.or(entry.endpoint)) {
                                if ts.send_to_peer(target, ka).await.is_ok() {
                                    entry.relay_tx_bytes += ka.len() as u64;
                                }
                            }
                        } else if let Some(addr) = entry.endpoint {
                            let _ = udp.send_to(ka, addr).await;
                        }
                    }
                }
                let mut s = state.write().await;
                for (id, ap) in &peers {
                    s.stats.insert(id.clone(), PeerStats {
                        path: if ap.use_relay { PathMode::Relay } else if ap.handshake_ok { PathMode::Direct } else { PathMode::Connecting },
                        tx_bytes: ap.tunnel.tx_bytes,
                        rx_bytes: ap.tunnel.rx_bytes,
                        relay_tx_bytes: ap.relay_tx_bytes,
                        relay_rx_bytes: ap.relay_rx_bytes,
                    });
                }
            }
            Some(pkt) = outbound_rx.recv() => {
                let now = Instant::now();
                let Some(meta) = parse_ipv4_meta(&pkt) else { continue; };
                if meta.is_fragment { continue; }
                // QR-11: intercept UDP/53 BeamDNS queries to 10.13.0.1 (or self_ip) locally.
                if let Some(resp) = {
                    let s = state.read().await;
                    try_handle_mobile_dns_packet(&pkt, self_ip, &s)
                } {
                    sink.send_packet(&resp);
                    continue;
                }
                let (rules, default_action, self_tags, active_exit) = {
                    let s = state.read().await;
                    (s.rules.clone(), s.default_action.clone(), s.self_tags.clone(), s.active_exit_node.clone())
                };
                let dst_ip_str = meta.dst_ip.to_string();
                let dst_same_mesh = meta.dst_ip.octets()[0] == self_ip.octets()[0]
                    && meta.dst_ip.octets()[1] == self_ip.octets()[1];
                let peer_key = peers
                    .iter()
                    .find(|(_, ap)| ap.info.ipv4_cidr.split('/').next().unwrap_or("") == dst_ip_str)
                    .map(|(k, _)| k.clone())
                    .or_else(|| {
                        if !dst_same_mesh {
                            active_exit.filter(|eid| peers.get(eid).map(|ap| ap.info.approved && ap.info.is_exit_node).unwrap_or(false))
                        } else {
                            None
                        }
                    });
                if let Some(pk) = peer_key {
                    if let Some(ap) = peers.get_mut(&pk) {
                        if should_accept_outbound_mobile(&pkt, &self_tags, &ap.info.tags, &rules, &default_action, &mut conntrack, now) {
                            if let TunnResult::WriteToNetwork(wire) = ap.tunnel.encapsulate(&pkt, &mut wg_buf) {
                                // QR-04: tx_bytes is already tracked by PeerTunnel::encapsulate; do not double-count.
                                if ap.use_relay {
                                    if let (Some(ts), Some(target)) = (turn_session.as_mut(), ap.relay_peer_addr.or(ap.endpoint)) {
                                        if ts.send_to_peer(target, wire).await.is_ok() {
                                            ap.relay_tx_bytes += wire.len() as u64;
                                        }
                                    }
                                } else if let Some(addr) = ap.endpoint {
                                    let _ = udp.send_to(wire, addr).await;
                                }
                            }
                        }
                    }
                }
            }
            recv = udp.recv_from(&mut recv_buf) => {
                if let Ok((n, src)) = recv {
                    let pkt = &recv_buf[..n];
                    let now = Instant::now();
                    for ap in peers.values_mut() {
                        match ap.tunnel.decapsulate(pkt, &mut wg_buf) {
                            TunnResult::WriteToNetwork(resp) => {
                                let _ = udp.send_to(resp, src).await;
                                ap.endpoint = Some(src);
                                ap.handshake_ok = true;
                                ap.use_relay = false;
                                ap.tracker.record_direct_rx(now);
                                break;
                            }
                            TunnResult::WriteToTunnelV4(plain, _) => {
                                // QR-04: rx_bytes is already tracked by PeerTunnel::decapsulate; do not double-count.
                                ap.endpoint = Some(src);
                                ap.handshake_ok = true;
                                ap.use_relay = false;
                                ap.tracker.record_direct_rx(now);
                                let (rules, default_action, self_tags, active_exit) = {
                                    let s = state.read().await;
                                    (s.rules.clone(), s.default_action.clone(), s.self_tags.clone(), s.active_exit_node.clone())
                                };
                                if let Some(peer_ip) = parse_ipv4_prefix(&ap.info.ipv4_cidr) {
                                    let is_exit = active_exit.as_deref() == Some(ap.info.id.as_str());
                                    if should_accept_inbound_mobile(plain, peer_ip, is_exit, self_ip, &ap.info.tags, &self_tags, &rules, &default_action, &mut conntrack, now) {
                                        sink.send_packet(plain);
                                    }
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            turn_frame = turn_read, if has_turn => {
                if let Some(raw) = turn_frame {
                    let decoded = turn_session.as_ref().and_then(|ts| ts.decode_inbound(&raw));
                    if decoded.is_none() {
                        if let Some(ts) = turn_session.as_mut() {
                            let _ = ts.handle_control_frame(&raw).await;
                        }
                    } else if let Some((pa_opt, wire)) = decoded {
                        let now = Instant::now();
                        for ap in peers.values_mut() {
                            match ap.tunnel.decapsulate(&wire, &mut wg_buf) {
                                TunnResult::WriteToNetwork(resp) => {
                                    if let Some(pa) = pa_opt { ap.relay_peer_addr = Some(pa); }
                                    if let (Some(ts), Some(target)) = (turn_session.as_mut(), ap.relay_peer_addr.or(ap.endpoint)) {
                                        let _ = ts.send_to_peer(target, resp).await;
                                    }
                                    ap.handshake_ok = true;
                                    ap.use_relay = true;
                                    ap.relay_rx_bytes += wire.len() as u64;
                                    break;
                                }
                                TunnResult::WriteToTunnelV4(plain, _) => {
                                    // QR-04: rx_bytes is already tracked by PeerTunnel::decapsulate; do not double-count.
                                    if let Some(pa) = pa_opt { ap.relay_peer_addr = Some(pa); }
                                    ap.handshake_ok = true;
                                    ap.use_relay = true;
                                    ap.relay_rx_bytes += wire.len() as u64;
                                    let (rules, default_action, self_tags, active_exit) = {
                                        let s = state.read().await;
                                        (s.rules.clone(), s.default_action.clone(), s.self_tags.clone(), s.active_exit_node.clone())
                                    };
                                    if let Some(peer_ip) = parse_ipv4_prefix(&ap.info.ipv4_cidr) {
                                        let is_exit = active_exit.as_deref() == Some(ap.info.id.as_str());
                                        if should_accept_inbound_mobile(plain, peer_ip, is_exit, self_ip, &ap.info.tags, &self_tags, &rules, &default_action, &mut conntrack, now) {
                                            sink.send_packet(plain);
                                        }
                                    }
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    ctrl_task.abort();
}

const MOBILE_BEAM_DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 13, 0, 1);

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    if i < hdr.len() {
        sum += (hdr[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += 17u32; // IPPROTO_UDP
    sum += udp.len() as u32;
    let mut i = 0;
    while i + 1 < udp.len() {
        sum += u16::from_be_bytes([udp[i], udp[i + 1]]) as u32;
        i += 2;
    }
    if i < udp.len() {
        sum += (udp[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let c = !(sum as u16);
    if c == 0 { 0xffff } else { c }
}

/// QR-11: Intercepts IPv4/UDP port-53 BeamDNS packets sent to `10.13.0.1` (or `self_ip`)
/// and returns a complete IPv4/UDP DNS response packet to inject back into the mobile TUN.
pub(crate) fn try_handle_mobile_dns_packet(
    pkt: &[u8],
    self_ip: Ipv4Addr,
    state: &MeshState,
) -> Option<Vec<u8>> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if dst_ip != MOBILE_BEAM_DNS_IP && dst_ip != self_ip {
        return None;
    }
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    if dst_port != 53 {
        return None;
    }
    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
    if udp_len < 8 || ihl + udp_len > pkt.len() {
        return None;
    }
    let dns_query = &pkt[ihl + 8..ihl + udp_len];
    let dns_resp = wirebeam_core::dns::handle_dns_query(state, dns_query)?;

    let total_udp_len = 8 + dns_resp.len();
    let total_ip_len = 20 + total_udp_len;
    if total_ip_len > u16::MAX as usize {
        return None;
    }

    let mut out = vec![0u8; total_ip_len];
    out[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    out[2..4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
    out[8] = 64; // TTL
    out[9] = 17; // UDP
    out[12..16].copy_from_slice(&dst_ip.octets());
    out[16..20].copy_from_slice(&src_ip.octets());
    let ip_csum = ipv4_header_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    out[20..22].copy_from_slice(&dst_port.to_be_bytes());
    out[22..24].copy_from_slice(&src_port.to_be_bytes());
    out[24..26].copy_from_slice(&(total_udp_len as u16).to_be_bytes());
    out[28..].copy_from_slice(&dns_resp);
    let udp_csum = udp_ipv4_checksum(dst_ip, src_ip, &out[20..]);
    out[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod dns_tests {
    use super::*;
    use wirebeam_core::state::{NatType, PeerInfo};

    fn build_ipv4_udp_dns_query(src: Ipv4Addr, dst: Ipv4Addr, qname: &str) -> Vec<u8> {
        let mut dns = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in qname.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]); // A, IN
        let udp_len = 8 + dns.len();
        let ip_len = 20 + udp_len;
        let mut pkt = vec![0u8; ip_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let csum = ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&53000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..].copy_from_slice(&dns);
        pkt
    }

    fn sample_state() -> MeshState {
        MeshState {
            self_name: "phone".into(),
            self_ipv4: "10.13.0.5/32".into(),
            self_tags: vec![],
            self_is_exit_node: false,
            network_name: String::new(),
            dns_suffix: "team.wirebeam.io".into(),
            magic_dns_enabled: true,
            mesh_ai_enabled: false,
            approved: true,
            key_expires_at: None,
            key_expired: false,
            peers: vec![PeerInfo {
                id: "p1".into(),
                name: "nas".into(),
                wg_public_key: "key".into(),
                ipv4_cidr: "10.13.0.9/32".into(),
                tags: vec![],
                endpoints: vec![],
                nat_type: NatType::Open,
                online: true,
                approved: true,
                is_exit_node: false,
                egress_ip: None,
            }],
            rules: vec![],
            default_action: RuleAction::Allow,
            egress_routes: vec![],
            active_exit_node: None,
            stats: Default::default(),
        }
    }

    #[test]
    fn mobile_dns_answers_approved_peer_and_nxdomain_and_ignores_other_traffic() {
        let state = sample_state();
        let src = Ipv4Addr::new(10, 13, 0, 5);
        let q = build_ipv4_udp_dns_query(src, MOBILE_BEAM_DNS_IP, "nas.team.wirebeam.io");
        let resp = try_handle_mobile_dns_packet(&q, src, &state).expect("should answer");
        assert_eq!(&resp[12..16], &MOBILE_BEAM_DNS_IP.octets());
        assert_eq!(&resp[16..20], &src.octets());
        assert_eq!(ipv4_header_checksum(&resp[..20]), 0);
        // ANCOUNT == 1 and last 4 bytes == 10.13.0.9
        assert_eq!(&resp[34..36], &[0x00, 0x01]);
        assert_eq!(&resp[resp.len() - 4..], &[10, 13, 0, 9]);

        let q_miss = build_ipv4_udp_dns_query(src, MOBILE_BEAM_DNS_IP, "ghost.team.wirebeam.io");
        let resp_miss = try_handle_mobile_dns_packet(&q_miss, src, &state).expect("nxdomain");
        assert_eq!(resp_miss[31] & 0x0f, 3); // RCODE = NXDOMAIN

        let non_dns = build_ipv4_udp_dns_query(src, Ipv4Addr::new(1, 1, 1, 1), "nas.team.wirebeam.io");
        assert!(try_handle_mobile_dns_packet(&non_dns, src, &state).is_none());
    }
}
