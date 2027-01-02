use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use boringtun::noise::TunnResult;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch, RwLock};
use wirebeam_core::config::{validate_network_id, DeviceConfig};
use wirebeam_core::control::{run_control_loop, ControlCommand, TurnCredsResponsePayload};
use wirebeam_core::crypto::WirebeamKeypair;
use wirebeam_core::filter::{
    evaluate_sorted_rules, sort_enabled_rules, ConntrackTable, PacketMeta,
};
use wirebeam_core::ice::{
    build_endpoint_list_with_mapped, discover_local_endpoints, parse_endpoints,
    probe_nat_and_endpoints, FallbackTracker,
};
use wirebeam_core::packet::parse_ipv4_meta;
use wirebeam_core::state::{AccessRule, MeshState, PathMode, PeerInfo, PeerStats, Protocol, RuleAction};
use wirebeam_core::turn::TurnSession;
use wirebeam_core::wg::{is_handshake_initiation, PeerTunnel};
use wirebeam_core::{CLOUDFLARE_STUN_SERVER, SECONDARY_STUN_SERVER, VERSION};

const JOIN_TOKEN_PREFIX: &str = "wb_join_";
const STUN_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const TURN_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const TURN_RETRY_COOLDOWN: Duration = Duration::from_secs(30);
const TUN_WRITE_QUEUE_CAP: usize = 512;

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
    #[serde(default)]
    pub cidr_prefix: Option<String>,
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
            cidr_prefix: self.cidr_prefix.clone(),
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
    if !validate_network_id(&payload.n) {
        return Err("Invalid join token: network_id must match ^[A-Za-z0-9_-]+$.".to_string());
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
    if !validate_network_id(&network_id) {
        return Err("Invalid network_id.".to_string());
    }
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
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("HTTP client error: {e}"))?;
        let resp = client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Network error contacting control plane: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!("Unexpected redirect (HTTP {}) from control plane.", status.as_u16()));
        }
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
    let cidr_prefix = resp_json
        .get("cidr_prefix")
        .or_else(|| node.get("cidr_prefix"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(MobileConfig {
        control_url,
        network_id,
        cidr_prefix,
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

/// Thread-safe callback guard preventing TOCTOU use-after-free on `wirebeam_tunnel_stop`.
/// `deliver()` holds a read lock for the full duration of the callback invocation, while `clear()`
/// acquires the write lock to block until all in-flight callbacks return before clearing the slot.
/// Callbacks must NOT synchronously call `wirebeam_tunnel_stop` on the same tunnel handle.
#[derive(Clone)]
pub(crate) struct CallbackSink {
    slot: Arc<StdRwLock<Option<(PacketCallback, usize)>>>,
}

unsafe impl Send for CallbackSink {}
unsafe impl Sync for CallbackSink {}

impl CallbackSink {
    pub(crate) fn new(cb: PacketCallback, ctx: *mut c_void) -> Self {
        Self {
            slot: Arc::new(StdRwLock::new(Some((cb, ctx as usize)))),
        }
    }

    pub(crate) fn empty() -> Self {
        Self {
            slot: Arc::new(StdRwLock::new(None)),
        }
    }

    pub(crate) fn deliver(&self, pkt: &[u8]) {
        let guard = self.slot.read().unwrap_or_else(|e| e.into_inner());
        if let Some((cb, ctx)) = *guard {
            cb(ctx as *mut c_void, pkt.as_ptr(), pkt.len());
        }
    }

    /// Blocks until all in-flight callbacks complete, then permanently clears the slot.
    pub(crate) fn clear(&self) {
        let mut guard = self.slot.write().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

struct TunWriteQueue {
    inner: Mutex<(VecDeque<Vec<u8>>, bool)>,
    cv: Condvar,
}

impl TunWriteQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new((VecDeque::new(), false)),
            cv: Condvar::new(),
        }
    }

    fn try_push(&self, pkt: &[u8]) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.1 || guard.0.len() >= TUN_WRITE_QUEUE_CAP {
            return;
        }
        guard.0.push_back(pkt.to_vec());
        self.cv.notify_one();
    }

    #[cfg(unix)]
    fn pop_blocking(&self) -> Option<Vec<u8>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(pkt) = guard.0.pop_front() {
                return Some(pkt);
            }
            if guard.1 {
                return None;
            }
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = true;
        guard.0.clear();
        self.cv.notify_all();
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
    TunQueue(Arc<TunWriteQueue>),
}

impl PacketSink {
    fn send_packet(&self, pkt: &[u8]) {
        match self {
            PacketSink::Callback(cb) => cb.deliver(pkt),
            PacketSink::TunQueue(q) => q.try_push(pkt),
        }
    }
}

struct MobilePeer {
    info: PeerInfo,
    peer_ipv4: Option<Ipv4Addr>,
    wg_index: u32,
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

fn parse_ipv4_cidr_network(cidr: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    Some((u32::from(ip) & mask, mask))
}

fn derive_mesh_prefix(cidr_prefix: Option<&str>, self_ip: Ipv4Addr) -> (u32, u32) {
    cidr_prefix
        .and_then(parse_ipv4_cidr_network)
        .unwrap_or_else(|| (u32::from(self_ip) & 0xffff_0000, 0xffff_0000))
}

fn derive_mesh_dns_ip(cidr_prefix: Option<&str>, self_ip: Ipv4Addr) -> Ipv4Addr {
    if let Some((net, mask)) = cidr_prefix.and_then(parse_ipv4_cidr_network) {
        if mask <= 0xffff_fffc {
            return Ipv4Addr::from(net | 1);
        }
    }
    let _ = self_ip;
    MOBILE_BEAM_DNS_IP
}

#[inline]
fn is_same_mesh(ip: Ipv4Addr, mesh_net: u32, mesh_mask: u32) -> bool {
    (u32::from(ip) & mesh_mask) == mesh_net
}

/// Extracts the WireGuard `receiver_index` from Handshake Response (type 2) or Transport Data (type 4).
fn wg_receiver_index(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 8 {
        return None;
    }
    match pkt[0] {
        2 if pkt.len() >= 92 => Some(u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]])),
        4 if pkt.len() >= 32 => Some(u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]])),
        _ => None,
    }
}

#[inline]
fn can_request_turn(
    inflight_since: Option<Instant>,
    last_retry: Option<Instant>,
    now: Instant,
) -> bool {
    inflight_since.is_none()
        && last_retry
            .map(|t| now.duration_since(t) >= TURN_RETRY_COOLDOWN)
            .unwrap_or(true)
}

#[allow(clippy::too_many_arguments)]
fn should_accept_inbound_mobile(
    plain: &[u8],
    peer_ipv4: Ipv4Addr,
    is_active_exit_node: bool,
    self_ip: Ipv4Addr,
    mesh_net: u32,
    mesh_mask: u32,
    peer_tags: &[String],
    self_tags: &[String],
    sorted_rules: &[AccessRule],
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
    let src_same_mesh = is_same_mesh(meta.src_ip, mesh_net, mesh_mask);
    if meta.src_ip != peer_ipv4 && (!is_active_exit_node || src_same_mesh) {
        return false;
    }
    if conntrack.is_return_traffic_meta(&meta, now) {
        return true;
    }
    let allowed = evaluate_sorted_rules(
        sorted_rules,
        &PacketMeta {
            src_tags: peer_tags,
            dst_tags: self_tags,
            protocol: meta.protocol.clone(),
            dst_port: meta.dst_port,
        },
        default_action,
    ) == RuleAction::Allow;
    if allowed {
        conntrack.record_inbound_meta(&meta, peer_ipv4, now);
    }
    allowed
}

fn should_accept_outbound_mobile(
    meta: &wirebeam_core::packet::Ipv4Meta,
    self_tags: &[String],
    peer_tags: &[String],
    sorted_rules: &[AccessRule],
    default_action: &RuleAction,
    conntrack: &mut ConntrackTable,
    now: Instant,
) -> bool {
    if meta.is_fragment {
        return false;
    }
    if conntrack.is_return_traffic_meta(meta, now) {
        return true;
    }
    let allowed = evaluate_sorted_rules(
        sorted_rules,
        &PacketMeta {
            src_tags: self_tags,
            dst_tags: peer_tags,
            protocol: meta.protocol.clone(),
            dst_port: meta.dst_port,
        },
        default_action,
    ) == RuleAction::Allow;
    if allowed {
        conntrack.record_outbound_meta(meta, now);
    }
    allowed
}

/// Running Wirebeam mobile tunnel engine owned by Swift / Kotlin via opaque handle registry ID.
pub struct MobileTunnelEngine {
    runtime: Option<Runtime>,
    state: Arc<RwLock<MeshState>>,
    policy_rev: Arc<AtomicU64>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    stop_tx: watch::Sender<bool>,
    callback_sink: CallbackSink,
    #[cfg(unix)]
    tun_wake_tx: Mutex<Option<std::fs::File>>,
    tun_write_queue: Option<Arc<TunWriteQueue>>,
    io_threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl Drop for MobileTunnelEngine {
    fn drop(&mut self) {
        self.stop();
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

impl MobileTunnelEngine {
    /// Starts a callback-backed tunnel engine.
    /// `callback` must not synchronously call `stop()` / `wirebeam_tunnel_stop` on the same handle.
    pub fn start_with_callback(
        config_json: &str,
        initial_exit_node: Option<String>,
        callback: PacketCallback,
        ctx: *mut c_void,
    ) -> Result<Self, String> {
        let cb_sink = CallbackSink::new(callback, ctx);
        Self::start_inner(
            config_json,
            initial_exit_node,
            PacketSink::Callback(cb_sink.clone()),
            cb_sink,
            None,
        )
    }

    fn start_inner(
        config_json: &str,
        initial_exit_node: Option<String>,
        sink: PacketSink,
        callback_sink: CallbackSink,
        tun_write_queue: Option<Arc<TunWriteQueue>>,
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
            // Fail closed until control plane sends initial mesh.rules_sync.
            default_action: RuleAction::Deny,
            stats: HashMap::new(),
        }));

        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(512);
        let (stop_tx, stop_rx) = watch::channel(false);
        let policy_rev = Arc::new(AtomicU64::new(1));

        let ctrl_cfg = mcfg.to_device_config();
        let eng_state = Arc::clone(&state);
        let eng_policy_rev = Arc::clone(&policy_rev);
        runtime.spawn(async move {
            run_mobile_loop(
                ctrl_cfg,
                kp,
                self_ip,
                eng_state,
                eng_policy_rev,
                outbound_rx,
                sink,
                stop_rx,
            )
            .await;
        });

        Ok(Self {
            runtime: Some(runtime),
            state,
            policy_rev,
            outbound_tx,
            stop_tx,
            callback_sink,
            #[cfg(unix)]
            tun_wake_tx: Mutex::new(None),
            tun_write_queue,
            io_threads: Mutex::new(Vec::new()),
        })
    }

    /// Starts an Android TUN-fd backed engine with RAII-wrapped FDs, an interruptible `poll()`
    /// reader thread woken via self-pipe on `stop()`, and a dedicated OS writer thread.
    #[cfg(unix)]
    pub fn start_with_tun_fd_io(
        config_json: &str,
        tun_fd: i32,
        initial_exit_node: Option<String>,
    ) -> Result<Self, String> {
        use std::io::{Read, Write};
        use std::os::unix::io::{AsRawFd, FromRawFd};

        #[repr(C)]
        struct PollFd {
            fd: std::os::raw::c_int,
            events: std::os::raw::c_short,
            revents: std::os::raw::c_short,
        }
        const POLLIN: std::os::raw::c_short = 0x0001;
        const POLLERR: std::os::raw::c_short = 0x0008;
        const POLLHUP: std::os::raw::c_short = 0x0010;
        const POLLNVAL: std::os::raw::c_short = 0x0020;

        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        type NfdsT = std::os::raw::c_uint;

        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        type NfdsT = std::os::raw::c_ulong;

        extern "C" {
            fn dup(oldfd: std::os::raw::c_int) -> std::os::raw::c_int;
            fn pipe(fds: *mut std::os::raw::c_int) -> std::os::raw::c_int;
            fn poll(
                fds: *mut PollFd,
                nfds: NfdsT,
                timeout: std::os::raw::c_int,
            ) -> std::os::raw::c_int;
        }

        if tun_fd < 0 {
            return Err("Invalid TUN file descriptor.".to_string());
        }

        // Immediately wrap each dup'd fd in File so every error path closes it automatically.
        let read_fd = unsafe { dup(tun_fd) };
        if read_fd < 0 {
            return Err("Failed to duplicate TUN read file descriptor.".to_string());
        }
        let mut read_file = unsafe { std::fs::File::from_raw_fd(read_fd) };

        let write_fd = unsafe { dup(tun_fd) };
        if write_fd < 0 {
            return Err("Failed to duplicate TUN write file descriptor.".to_string());
        }
        let mut write_file = unsafe { std::fs::File::from_raw_fd(write_fd) };

        let mut pipe_fds = [-1 as std::os::raw::c_int; 2];
        if unsafe { pipe(pipe_fds.as_mut_ptr()) } != 0 {
            return Err("Failed to create TUN wakeup pipe.".to_string());
        }
        let wake_read = unsafe { std::fs::File::from_raw_fd(pipe_fds[0]) };
        let wake_write = unsafe { std::fs::File::from_raw_fd(pipe_fds[1]) };

        let write_queue = Arc::new(TunWriteQueue::new());
        let engine = Self::start_inner(
            config_json,
            initial_exit_node,
            PacketSink::TunQueue(Arc::clone(&write_queue)),
            CallbackSink::empty(),
            Some(Arc::clone(&write_queue)),
        )?;

        {
            let mut wake_guard = engine.tun_wake_tx.lock().unwrap_or_else(|e| e.into_inner());
            *wake_guard = Some(wake_write);
        }

        let outbound_tx = engine.outbound_tx.clone();
        let stop_rx_r = engine.stop_tx.subscribe();
        let reader_handle = std::thread::Builder::new()
            .name("wb-tun-reader".to_string())
            .spawn(move || {
                let mut buf = vec![0u8; 2048];
                let read_raw = read_file.as_raw_fd();
                let wake_raw = wake_read.as_raw_fd();
                while !*stop_rx_r.borrow() {
                    let mut fds = [
                        PollFd {
                            fd: read_raw,
                            events: POLLIN,
                            revents: 0,
                        },
                        PollFd {
                            fd: wake_raw,
                            events: POLLIN,
                            revents: 0,
                        },
                    ];
                    let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as NfdsT, -1) };
                    if rc < 0 {
                        if std::io::Error::last_os_error().kind()
                            == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        break;
                    }
                    if fds[1].revents != 0 || *stop_rx_r.borrow() {
                        break;
                    }
                    if (fds[0].revents & POLLIN) != 0 {
                        match read_file.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let _ = outbound_tx.try_send(buf[..n].to_vec());
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    } else if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
                        break;
                    }
                }
            })
            .map_err(|e| {
                engine.stop();
                format!("Failed to spawn TUN reader thread: {e}")
            })?;
        engine
            .io_threads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(reader_handle);

        let writer_handle = std::thread::Builder::new()
            .name("wb-tun-writer".to_string())
            .spawn(move || {
                while let Some(data) = write_queue.pop_blocking() {
                    if write_file.write_all(&data).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| {
                engine.stop();
                format!("Failed to spawn TUN writer thread: {e}")
            })?;
        engine
            .io_threads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(writer_handle);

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
        let policy_rev = Arc::clone(&self.policy_rev);
        let target_owned = target.map(|s| s.trim().to_string());
        rt.block_on(async move {
            let mut s = state.write().await;
            let ok = match target_owned.as_deref() {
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
            };
            if ok {
                policy_rev.fetch_add(1, Ordering::Release);
            }
            ok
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
        self.callback_sink.clear();
        let _ = self.stop_tx.send(true);
        #[cfg(unix)]
        {
            // Closing the write end of the wakeup pipe immediately unblocks poll() with POLLHUP
            // without risking SIGPIPE on a closed read end.
            let wake = self
                .tun_wake_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            drop(wake);
        }
        if let Some(ref q) = self.tun_write_queue {
            q.close();
        }
        let handles = std::mem::take(&mut *self.io_threads.lock().unwrap_or_else(|e| e.into_inner()));
        for h in handles {
            let _ = h.join();
        }
    }
}

async fn resolve_stun_ipv4(host: &str) -> Option<SocketAddr> {
    tokio::time::timeout(STUN_DNS_TIMEOUT, tokio::net::lookup_host(host))
        .await
        .ok()?
        .ok()?
        .find(|a| a.is_ipv4())
}

struct CachedPolicy {
    rev: u64,
    approved: bool,
    sorted_rules: Vec<AccessRule>,
    default_action: RuleAction,
    self_tags: Vec<String>,
    active_exit: Option<String>,
}

impl CachedPolicy {
    fn from_state(rev: u64, s: &MeshState) -> Self {
        Self {
            rev,
            approved: s.approved,
            sorted_rules: sort_enabled_rules(&s.rules),
            default_action: s.default_action.clone(),
            self_tags: s.self_tags.clone(),
            active_exit: s.active_exit_node.clone(),
        }
    }

    async fn refresh_if_needed(&mut self, state: &RwLock<MeshState>, policy_rev: &AtomicU64) {
        let rev = policy_rev.load(Ordering::Acquire);
        if rev != self.rev {
            let s = state.read().await;
            *self = Self::from_state(rev, &s);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mobile_loop(
    cfg: DeviceConfig,
    kp: WirebeamKeypair,
    self_ip: Ipv4Addr,
    state: Arc<RwLock<MeshState>>,
    policy_rev: Arc<AtomicU64>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    sink: PacketSink,
    mut stop_rx: watch::Receiver<bool>,
) {
    let udp = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => Arc::new(s),
        Err(_) => return,
    };
    let (mesh_net, mesh_mask) = derive_mesh_prefix(cfg.cidr_prefix.as_deref(), self_ip);
    let beam_dns_ip = derive_mesh_dns_ip(cfg.cidr_prefix.as_deref(), self_ip);

    let local_port = udp.local_addr().map(|a| a.port()).unwrap_or(0);
    let primary_stun = resolve_stun_ipv4(CLOUDFLARE_STUN_SERVER).await;
    let secondary_stun = resolve_stun_ipv4(SECONDARY_STUN_SERVER).await;
    let local_eps = discover_local_endpoints(local_port, self_ip);
    let (probe_endpoints, probe_nat_type, probe_reflexive) =
        probe_nat_and_endpoints(&udp, local_port, self_ip, primary_stun, secondary_stun).await;

    let (cmd_tx, cmd_rx) = mpsc::channel::<ControlCommand>(256);
    let (turn_creds_tx, mut turn_creds_rx) = mpsc::channel::<TurnCredsResponsePayload>(16);
    let (turn_alloc_tx, mut turn_alloc_rx) =
        mpsc::channel::<Result<(TurnSession, u64), String>>(2);
    let mut turn_alloc_task: Option<tokio::task::JoinHandle<()>> = None;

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
    let mut ip_to_peer: HashMap<Ipv4Addr, String> = HashMap::new();
    let mut addr_to_peer: HashMap<SocketAddr, String> = HashMap::new();
    let mut relay_addr_to_peer: HashMap<SocketAddr, String> = HashMap::new();
    let mut wg_index_to_peer: HashMap<u32, String> = HashMap::new();
    let mut policy = {
        let rev = policy_rev.load(Ordering::Acquire);
        let s = state.read().await;
        CachedPolicy::from_state(rev, &s)
    };
    let mut turn_session: Option<TurnSession> = None;
    let mut turn_request_inflight_since: Option<Instant> = None;
    let mut last_turn_retry: Option<Instant> = None;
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
                turn_request_inflight_since = None;
                if tc.ok && !tc.urls.is_empty() {
                    if let Some(prev) = turn_alloc_task.take() {
                        prev.abort();
                    }
                    let tx = turn_alloc_tx.clone();
                    let urls = tc.urls;
                    let username = tc.username;
                    let credential = tc.credential;
                    let ttl_seconds = tc.ttl_seconds;
                    turn_alloc_task = Some(tokio::spawn(async move {
                        let res = TurnSession::allocate(&urls, username, credential)
                            .await
                            .map(|ts| (ts, ttl_seconds));
                        let _ = tx.send(res).await;
                    }));
                } else {
                    last_turn_retry = Some(Instant::now());
                }
            }
            Some(alloc_res) = turn_alloc_rx.recv() => {
                turn_alloc_task = None;
                match alloc_res {
                    Ok((mut ts, ttl_seconds)) => {
                        ts.set_credential_ttl(ttl_seconds);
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
            }
            _ = tick.tick() => {
                let now = Instant::now();
                // Auto-expire stalled TURN credential requests so mobile TURN cannot deadlock.
                if let Some(since) = turn_request_inflight_since {
                    if now.duration_since(since) >= TURN_REQUEST_TIMEOUT {
                        turn_request_inflight_since = None;
                    }
                }
                if let Some(ts) = turn_session.as_mut() {
                    ts.maybe_refresh().await;
                    if ts.needs_reauth()
                        && turn_alloc_task.is_none()
                        && can_request_turn(turn_request_inflight_since, last_turn_retry, now)
                        && cmd_tx
                            .try_send(ControlCommand::RequestTurn {
                                reason: "turn_ttl_refresh".to_string(),
                                peer_id: None,
                            })
                            .is_ok()
                    {
                        turn_request_inflight_since = Some(now);
                        last_turn_retry = Some(now);
                    }
                } else if turn_alloc_task.is_none()
                    && peers.values().any(|ap| ap.use_relay)
                    && can_request_turn(turn_request_inflight_since, last_turn_retry, now)
                    && cmd_tx
                        .try_send(ControlCommand::RequestTurn {
                            reason: "turn_retry".to_string(),
                            peer_id: None,
                        })
                        .is_ok()
                {
                    turn_request_inflight_since = Some(now);
                    last_turn_retry = Some(now);
                }

                let snapshot = {
                    let rev = policy_rev.load(Ordering::Acquire);
                    let s = state.read().await;
                    policy = CachedPolicy::from_state(rev, &s);
                    s.peers.clone()
                };
                // QR-02: evict deleted and unapproved peers across peers map, lookup indices, and stats.
                {
                    let approved_ids: HashSet<&str> = snapshot
                        .iter()
                        .filter(|p| p.approved)
                        .map(|p| p.id.as_str())
                        .collect();
                    let removed_ids: Vec<String> = peers
                        .keys()
                        .filter(|id| !approved_ids.contains(id.as_str()))
                        .cloned()
                        .collect();
                    for rid in &removed_ids {
                        if let Some(removed) = peers.remove(rid) {
                            wg_index_to_peer.remove(&removed.wg_index);
                            if let Some(ep) = removed.endpoint {
                                if addr_to_peer.get(&ep).map(|s| s.as_str()) == Some(rid.as_str()) {
                                    addr_to_peer.remove(&ep);
                                }
                            }
                            if let Some(rp) = removed.relay_peer_addr {
                                if relay_addr_to_peer.get(&rp).map(|s| s.as_str()) == Some(rid.as_str()) {
                                    relay_addr_to_peer.remove(&rp);
                                }
                                if let Some(ts) = turn_session.as_mut() {
                                    ts.remove_peer(&rp);
                                }
                            }
                        }
                    }
                    if !removed_ids.is_empty() {
                        state.write().await.stats.retain(|id, _| approved_ids.contains(id.as_str()));
                    }
                }
                ip_to_peer.clear();
                for p in &snapshot {
                    if !p.approved {
                        continue;
                    }
                    let parsed = parse_endpoints(&p.endpoints);
                    let peer_ip = parse_ipv4_prefix(&p.ipv4_cidr);
                    if !peers.contains_key(&p.id) {
                        let idx = peer_idx;
                        peer_idx = peer_idx.wrapping_add(1).max(1);
                        if let Ok(tunnel) = PeerTunnel::new(&kp, &p.wg_public_key, idx) {
                            let initial_ep = parsed.direct.first().copied();
                            if let Some(ep) = initial_ep {
                                addr_to_peer.entry(ep).or_insert_with(|| p.id.clone());
                            }
                            if let Some(rp) = parsed.relay {
                                relay_addr_to_peer.entry(rp).or_insert_with(|| p.id.clone());
                            }
                            wg_index_to_peer.insert(idx, p.id.clone());
                            peers.insert(p.id.clone(), MobilePeer {
                                info: p.clone(),
                                peer_ipv4: peer_ip,
                                wg_index: idx,
                                tunnel,
                                endpoint: initial_ep,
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
                        entry.peer_ipv4 = peer_ip;
                        if !parsed.direct.is_empty() {
                            entry.candidates = parsed.direct;
                            if entry.endpoint.is_none() || !entry.handshake_ok {
                                let next_ep = entry.candidates.first().copied();
                                if next_ep != entry.endpoint {
                                    if let Some(old_ep) = entry.endpoint {
                                        if addr_to_peer.get(&old_ep).map(|s| s.as_str()) == Some(p.id.as_str()) {
                                            addr_to_peer.remove(&old_ep);
                                        }
                                    }
                                    if let Some(ep) = next_ep {
                                        addr_to_peer.insert(ep, p.id.clone());
                                    }
                                    entry.endpoint = next_ep;
                                }
                            }
                        }
                        if let Some(rp) = parsed.relay {
                            if entry.relay_peer_addr != Some(rp) {
                                if let Some(old_rp) = entry.relay_peer_addr {
                                    if relay_addr_to_peer.get(&old_rp).map(|s| s.as_str()) == Some(p.id.as_str()) {
                                        relay_addr_to_peer.remove(&old_rp);
                                    }
                                }
                                relay_addr_to_peer.insert(rp, p.id.clone());
                                entry.relay_peer_addr = Some(rp);
                            }
                        }
                    }
                    if let (Some(ip), true) = (peer_ip, peers.contains_key(&p.id)) {
                        ip_to_peer.insert(ip, p.id.clone());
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
                            && turn_alloc_task.is_none()
                            && can_request_turn(turn_request_inflight_since, last_turn_retry, now)
                            && cmd_tx
                                .try_send(ControlCommand::RequestTurn {
                                    reason: "direct_stale".to_string(),
                                    peer_id: Some(entry.info.id.clone()),
                                })
                                .is_ok()
                        {
                            turn_request_inflight_since = Some(now);
                            last_turn_retry = Some(now);
                        }
                    }
                    if entry.tracker.should_request_turn(now, entry.handshake_ok) {
                        entry.tracker.mark_turn_requested();
                        if turn_session.is_none()
                            && turn_alloc_task.is_none()
                            && can_request_turn(turn_request_inflight_since, last_turn_retry, now)
                            && cmd_tx
                                .try_send(ControlCommand::RequestTurn {
                                    reason: "handshake_timeout".to_string(),
                                    peer_id: Some(entry.info.id.clone()),
                                })
                                .is_ok()
                        {
                            turn_request_inflight_since = Some(now);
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
                // Gate the DNS state lock strictly to UDP/53 queries aimed at BeamDNS or self_ip.
                if meta.dst_port == Some(53)
                    && meta.protocol == Protocol::Udp
                    && (meta.dst_ip == beam_dns_ip || meta.dst_ip == self_ip)
                {
                    if let Some(resp) = {
                        let s = state.read().await;
                        try_handle_mobile_dns_packet_for_dns_ip(&pkt, self_ip, beam_dns_ip, &s)
                    } {
                        sink.send_packet(&resp);
                        continue;
                    }
                }
                policy.refresh_if_needed(&state, &policy_rev).await;
                if !policy.approved {
                    continue;
                }
                let dst_same_mesh = is_same_mesh(meta.dst_ip, mesh_net, mesh_mask);
                let peer_key = ip_to_peer.get(&meta.dst_ip).or_else(|| {
                    if !dst_same_mesh {
                        policy.active_exit.as_ref().filter(|eid| {
                            peers
                                .get(eid.as_str())
                                .map(|ap| ap.info.approved && ap.info.is_exit_node)
                                .unwrap_or(false)
                        })
                    } else {
                        None
                    }
                });
                if let Some(ap) = peer_key.and_then(|pk| peers.get_mut(pk)) {
                    if should_accept_outbound_mobile(
                        &meta,
                        &policy.self_tags,
                        &ap.info.tags,
                        &policy.sorted_rules,
                        &policy.default_action,
                        &mut conntrack,
                        now,
                    ) {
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
            recv = udp.recv_from(&mut recv_buf) => {
                if let Ok((n, src)) = recv {
                    let pkt = &recv_buf[..n];
                    let now = Instant::now();
                    let candidate_id = addr_to_peer
                        .get(&src)
                        .or_else(|| wg_receiver_index(pkt).and_then(|idx| wg_index_to_peer.get(&idx)))
                        .cloned();

                    let mut matched_id: Option<String> = None;
                    let mut reply_resp: Option<Vec<u8>> = None;
                    let mut deliver_plain: Option<Vec<u8>> = None;

                    if let Some(ref cid) = candidate_id {
                        if let Some(ap) = peers.get_mut(cid) {
                            match ap.tunnel.decapsulate_from(Some(src.ip()), pkt, &mut wg_buf) {
                                TunnResult::WriteToNetwork(resp) => {
                                    matched_id = Some(cid.clone());
                                    reply_resp = Some(resp.to_vec());
                                }
                                TunnResult::WriteToTunnelV4(plain, _) => {
                                    matched_id = Some(cid.clone());
                                    deliver_plain = Some(plain.to_vec());
                                }
                                _ => {}
                            }
                        }
                    }
                    // Fall back to trial decryption only for valid WG handshake initiations.
                    if matched_id.is_none() && is_handshake_initiation(pkt) {
                        for (pid, ap) in peers.iter_mut() {
                            if candidate_id.as_deref() == Some(pid.as_str()) {
                                continue;
                            }
                            match ap.tunnel.decapsulate_from(Some(src.ip()), pkt, &mut wg_buf) {
                                TunnResult::WriteToNetwork(resp) => {
                                    matched_id = Some(pid.clone());
                                    reply_resp = Some(resp.to_vec());
                                    break;
                                }
                                TunnResult::WriteToTunnelV4(plain, _) => {
                                    matched_id = Some(pid.clone());
                                    deliver_plain = Some(plain.to_vec());
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }

                    if let Some(pid) = matched_id {
                        if let Some(ap) = peers.get_mut(&pid) {
                            if ap.endpoint != Some(src) {
                                if let Some(old_ep) = ap.endpoint {
                                    if addr_to_peer.get(&old_ep).map(|s| s.as_str()) == Some(pid.as_str()) {
                                        addr_to_peer.remove(&old_ep);
                                    }
                                }
                                addr_to_peer.insert(src, pid.clone());
                                ap.endpoint = Some(src);
                            }
                            ap.handshake_ok = true;
                            ap.use_relay = false;
                            ap.tracker.record_direct_rx(now);
                        }
                        if let Some(resp) = reply_resp {
                            let _ = udp.send_to(&resp, src).await;
                        }
                        if let Some(plain) = deliver_plain {
                            policy.refresh_if_needed(&state, &policy_rev).await;
                            if policy.approved {
                                if let Some(ap) = peers.get(&pid) {
                                    if let Some(peer_ip) = ap.peer_ipv4 {
                                        let is_exit = policy.active_exit.as_deref() == Some(pid.as_str());
                                        if should_accept_inbound_mobile(
                                            &plain,
                                            peer_ip,
                                            is_exit,
                                            self_ip,
                                            mesh_net,
                                            mesh_mask,
                                            &ap.info.tags,
                                            &policy.self_tags,
                                            &policy.sorted_rules,
                                            &policy.default_action,
                                            &mut conntrack,
                                            now,
                                        ) {
                                            sink.send_packet(&plain);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            turn_frame = turn_read, if has_turn => {
                match turn_frame {
                    Some(raw) => {
                        let decoded = turn_session.as_ref().and_then(|ts| ts.decode_inbound_ref(&raw));
                        match decoded {
                            None => {
                                if let Some(ts) = turn_session.as_mut() {
                                    let _ = ts.handle_control_frame(&raw).await;
                                }
                            }
                            Some((pa_opt, wire)) => {
                                let now = Instant::now();
                                let wire_len = wire.len() as u64;
                                let candidate_id = pa_opt
                                    .and_then(|pa| relay_addr_to_peer.get(&pa))
                                    .or_else(|| wg_receiver_index(wire).and_then(|idx| wg_index_to_peer.get(&idx)))
                                    .cloned();

                                let mut matched_id: Option<String> = None;
                                let mut reply_resp: Option<Vec<u8>> = None;
                                let mut deliver_plain: Option<Vec<u8>> = None;

                                if let Some(ref cid) = candidate_id {
                                    if let Some(ap) = peers.get_mut(cid) {
                                        match ap.tunnel.decapsulate_from(pa_opt.map(|a| a.ip()), wire, &mut wg_buf) {
                                            TunnResult::WriteToNetwork(resp) => {
                                                matched_id = Some(cid.clone());
                                                reply_resp = Some(resp.to_vec());
                                            }
                                            TunnResult::WriteToTunnelV4(plain, _) => {
                                                matched_id = Some(cid.clone());
                                                deliver_plain = Some(plain.to_vec());
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                if matched_id.is_none() && is_handshake_initiation(wire) {
                                    for (pid, ap) in peers.iter_mut() {
                                        if candidate_id.as_deref() == Some(pid.as_str()) {
                                            continue;
                                        }
                                        match ap.tunnel.decapsulate_from(pa_opt.map(|a| a.ip()), wire, &mut wg_buf) {
                                            TunnResult::WriteToNetwork(resp) => {
                                                matched_id = Some(pid.clone());
                                                reply_resp = Some(resp.to_vec());
                                                break;
                                            }
                                            TunnResult::WriteToTunnelV4(plain, _) => {
                                                matched_id = Some(pid.clone());
                                                deliver_plain = Some(plain.to_vec());
                                                break;
                                            }
                                            _ => {}
                                        }
                                    }
                                }

                                if let Some(pid) = matched_id {
                                    let reply_target = if let Some(ap) = peers.get_mut(&pid) {
                                        if let Some(pa) = pa_opt {
                                            if ap.relay_peer_addr != Some(pa) {
                                                if let Some(old_rp) = ap.relay_peer_addr {
                                                    if relay_addr_to_peer.get(&old_rp).map(|s| s.as_str()) == Some(pid.as_str()) {
                                                        relay_addr_to_peer.remove(&old_rp);
                                                    }
                                                }
                                                relay_addr_to_peer.insert(pa, pid.clone());
                                                ap.relay_peer_addr = Some(pa);
                                            }
                                        }
                                        ap.handshake_ok = true;
                                        ap.use_relay = true;
                                        ap.relay_rx_bytes += wire_len;
                                        ap.relay_peer_addr.or(ap.endpoint)
                                    } else {
                                        None
                                    };
                                    if let (Some(resp), Some(ts), Some(target)) = (reply_resp, turn_session.as_mut(), reply_target) {
                                        let _ = ts.send_to_peer(target, &resp).await;
                                    }
                                    if let Some(plain) = deliver_plain {
                                        policy.refresh_if_needed(&state, &policy_rev).await;
                                        if policy.approved {
                                            if let Some(ap) = peers.get(&pid) {
                                                if let Some(peer_ip) = ap.peer_ipv4 {
                                                    let is_exit = policy.active_exit.as_deref() == Some(pid.as_str());
                                                    if should_accept_inbound_mobile(
                                                        &plain,
                                                        peer_ip,
                                                        is_exit,
                                                        self_ip,
                                                        mesh_net,
                                                        mesh_mask,
                                                        &ap.info.tags,
                                                        &policy.self_tags,
                                                        &policy.sorted_rules,
                                                        &policy.default_action,
                                                        &mut conntrack,
                                                        now,
                                                    ) {
                                                        sink.send_packet(&plain);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        let now = Instant::now();
                        handle_mobile_turn_disconnect(
                            &mut turn_session,
                            turn_alloc_task.is_some(),
                            probe_reflexive,
                            &local_eps,
                            &probe_nat_type,
                            &cmd_tx,
                            &mut turn_request_inflight_since,
                            &mut last_turn_retry,
                            now,
                        );
                    }
                }
            }
        }
    }

    if let Some(h) = turn_alloc_task.take() {
        h.abort();
    }
    ctrl_task.abort();
}

#[allow(clippy::too_many_arguments)]
fn handle_mobile_turn_disconnect(
    turn_session: &mut Option<TurnSession>,
    turn_alloc_inflight: bool,
    probe_reflexive: Option<SocketAddr>,
    local_eps: &[String],
    probe_nat_type: &wirebeam_core::state::NatType,
    cmd_tx: &mpsc::Sender<ControlCommand>,
    turn_request_inflight_since: &mut Option<Instant>,
    last_turn_retry: &mut Option<Instant>,
    now: Instant,
) {
    *turn_session = None;
    let eps = build_endpoint_list_with_mapped(probe_reflexive, None, local_eps, None);
    let _ = cmd_tx.try_send(ControlCommand::UpdateEndpoints {
        endpoints: eps,
        nat_type: probe_nat_type.clone(),
    });
    if !turn_alloc_inflight
        && can_request_turn(*turn_request_inflight_since, *last_turn_retry, now)
        && cmd_tx
            .try_send(ControlCommand::RequestTurn {
                reason: "turn_disconnected".to_string(),
                peer_id: None,
            })
            .is_ok()
    {
        *turn_request_inflight_since = Some(now);
        *last_turn_retry = Some(now);
    }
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

/// QR-11: Intercepts IPv4/UDP port-53 BeamDNS packets sent to the mesh DNS IP (or `self_ip`)
/// and returns a complete IPv4/UDP DNS response packet to inject back into the mobile TUN.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn try_handle_mobile_dns_packet(
    pkt: &[u8],
    self_ip: Ipv4Addr,
    state: &MeshState,
) -> Option<Vec<u8>> {
    try_handle_mobile_dns_packet_for_dns_ip(pkt, self_ip, MOBILE_BEAM_DNS_IP, state)
}

pub(crate) fn try_handle_mobile_dns_packet_for_dns_ip(
    pkt: &[u8],
    self_ip: Ipv4Addr,
    beam_dns_ip: Ipv4Addr,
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
    if dst_ip != beam_dns_ip && dst_ip != self_ip {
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
    let dns_resp = handle_mobile_dns_query(state, dns_query)?;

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

/// Handles BeamDNS queries on mobile TUN:
/// - Mesh names (`*.<dns_suffix>` or bare hostnames when BeamDNS is enabled) are answered
///   authoritatively via `wirebeam_core::dns::handle_dns_query` (`A`, `NODATA`, or `NXDOMAIN`).
/// - Non-mesh domains return `REFUSED` (`AA=0, RA=0, RCODE=5`) so OS resolvers fall back to
///   the secondary resolver (e.g. `1.1.1.1` routed through the encrypted exit-node tunnel)
///   instead of treating an authoritative `NXDOMAIN` as final.
fn handle_mobile_dns_query(state: &MeshState, dns_query: &[u8]) -> Option<Vec<u8>> {
    let (qname, _qtype, qend) = wirebeam_core::dns::parse_dns_query(dns_query)?;
    let trimmed = qname.trim().trim_end_matches('.');
    let suffix = state.dns_suffix.trim().trim_end_matches('.');
    let is_suffix_match = !suffix.is_empty()
        && trimmed.len() > suffix.len() + 1
        && trimmed.as_bytes()[trimmed.len() - suffix.len() - 1] == b'.'
        && trimmed[trimmed.len() - suffix.len()..].eq_ignore_ascii_case(suffix);
    let is_bare_mesh_name = state.magic_dns_enabled && !trimmed.contains('.');
    if is_suffix_match || is_bare_mesh_name {
        return wirebeam_core::dns::handle_dns_query(state, dns_query);
    }
    let mut resp = Vec::with_capacity(qend);
    resp.extend_from_slice(&dns_query[..qend]);
    resp[2] = 0x80 | (dns_query[2] & 0x01); // QR=1, AA=0, preserve RD
    resp[3] = 0x05; // RA=0, RCODE=5 (REFUSED)
    resp[6] = 0x00;
    resp[7] = 0x00;
    resp[8] = 0x00;
    resp[9] = 0x00;
    resp[10] = 0x00;
    resp[11] = 0x00;
    Some(resp)
}

#[cfg(test)]
mod dns_tests {
    use super::*;
    use wirebeam_core::state::{NatType, PeerInfo};

    fn build_ipv4_udp_dns_query(src: Ipv4Addr, dst: Ipv4Addr, qname: &str) -> Vec<u8> {
        let mut dns = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in qname.split('.').filter(|l| !l.is_empty()) {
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

        let q_ext = build_ipv4_udp_dns_query(src, MOBILE_BEAM_DNS_IP, "example.com");
        let resp_ext = try_handle_mobile_dns_packet(&q_ext, src, &state).expect("refused");
        assert_eq!(resp_ext[30] & 0x04, 0); // AA = 0 (non-authoritative)
        assert_eq!(resp_ext[31] & 0x0f, 5); // RCODE = REFUSED so OS falls back to exit-tunnel DNS

        let non_dns = build_ipv4_udp_dns_query(src, Ipv4Addr::new(1, 1, 1, 1), "nas.team.wirebeam.io");
        assert!(try_handle_mobile_dns_packet(&non_dns, src, &state).is_none());
    }

    #[test]
    fn mobile_dns_uses_derived_cidr_dns_ip() {
        let mut state = sample_state();
        state.self_ipv4 = "100.64.1.5/24".into();
        let src = Ipv4Addr::new(100, 64, 1, 5);
        let dns_ip = derive_mesh_dns_ip(Some("100.64.1.0/24"), src);
        assert_eq!(dns_ip, Ipv4Addr::new(100, 64, 1, 1));
        assert_eq!(derive_mesh_dns_ip(None, src), MOBILE_BEAM_DNS_IP);

        let q = build_ipv4_udp_dns_query(src, dns_ip, "nas.team.wirebeam.io");
        assert!(try_handle_mobile_dns_packet_for_dns_ip(&q, src, dns_ip, &state).is_some());
        assert!(try_handle_mobile_dns_packet_for_dns_ip(&q, src, MOBILE_BEAM_DNS_IP, &state).is_none());
    }

    #[test]
    fn mobile_dns_handles_bare_names_case_trailing_dot_empty_suffix_and_truncated() {
        let mut state = sample_state();
        let src = Ipv4Addr::new(10, 13, 0, 5);

        // 1. Bare mesh hostname resolved when magic_dns_enabled == true, REFUSED when false.
        let q_bare = build_ipv4_udp_dns_query(src, MOBILE_BEAM_DNS_IP, "nas");
        let resp_bare = try_handle_mobile_dns_packet(&q_bare, src, &state).expect("bare hit");
        assert_eq!(&resp_bare[34..36], &[0x00, 0x01]);
        assert_eq!(&resp_bare[resp_bare.len() - 4..], &[10, 13, 0, 9]);

        let q_bare_miss = build_ipv4_udp_dns_query(src, MOBILE_BEAM_DNS_IP, "ghost");
        let resp_bare_miss = try_handle_mobile_dns_packet(&q_bare_miss, src, &state).expect("bare nxdomain");
        assert_eq!(resp_bare_miss[31] & 0x0f, 3);

        state.magic_dns_enabled = false;
        let resp_bare_off = try_handle_mobile_dns_packet(&q_bare, src, &state).expect("bare refused");
        assert_eq!(resp_bare_off[30] & 0x04, 0);
        assert_eq!(resp_bare_off[31] & 0x0f, 5);
        state.magic_dns_enabled = true;

        // 2. Trailing-dot and mixed-case FQDN suffix matching.
        let q_mixed = build_ipv4_udp_dns_query(src, MOBILE_BEAM_DNS_IP, "NaS.TeAm.WiReBeAm.Io.");
        let resp_mixed = try_handle_mobile_dns_packet(&q_mixed, src, &state).expect("mixed case hit");
        assert_eq!(&resp_mixed[34..36], &[0x00, 0x01]);
        assert_eq!(&resp_mixed[resp_mixed.len() - 4..], &[10, 13, 0, 9]);

        // 3. Empty dns_suffix refuses FQDNs while bare hostnames still respect magic_dns_enabled.
        state.dns_suffix.clear();
        let q_fqdn = build_ipv4_udp_dns_query(src, MOBILE_BEAM_DNS_IP, "nas.team.wirebeam.io");
        let resp_empty_sfx = try_handle_mobile_dns_packet(&q_fqdn, src, &state).expect("empty suffix refused");
        assert_eq!(resp_empty_sfx[31] & 0x0f, 5);
        let resp_bare_empty_sfx = try_handle_mobile_dns_packet(&q_bare, src, &state).expect("bare still answered");
        assert_eq!(&resp_bare_empty_sfx[resp_bare_empty_sfx.len() - 4..], &[10, 13, 0, 9]);

        // 4. Truncated / malformed DNS payloads return None.
        assert!(handle_mobile_dns_query(&state, &[]).is_none());
        assert!(handle_mobile_dns_query(&state, &[0x12, 0x34, 0x01]).is_none());
        let mut trunc = build_ipv4_udp_dns_query(src, MOBILE_BEAM_DNS_IP, "nas.team.wirebeam.io");
        trunc.truncate(32); // cut inside DNS question
        trunc[2..4].copy_from_slice(&(32u16).to_be_bytes());
        trunc[24..26].copy_from_slice(&(12u16).to_be_bytes());
        assert!(try_handle_mobile_dns_packet(&trunc, src, &state).is_none());
    }

    #[test]
    fn mobile_turn_disconnect_clears_session_removes_relay_and_requests_turn() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
        let mut turn_session: Option<TurnSession> = None;
        let mut inflight = None;
        let mut last_retry = None;
        let now = Instant::now();
        let local_eps = vec!["192.168.1.5:41820".to_string()];

        handle_mobile_turn_disconnect(
            &mut turn_session,
            false,
            Some("203.0.113.5:41820".parse().unwrap()),
            &local_eps,
            &NatType::Cone,
            &cmd_tx,
            &mut inflight,
            &mut last_retry,
            now,
        );
        assert!(turn_session.is_none());
        assert!(inflight.is_some());
        match cmd_rx.try_recv().unwrap() {
            ControlCommand::UpdateEndpoints { endpoints, .. } => {
                assert!(endpoints.iter().all(|e| !e.starts_with("relay:")));
            }
            _ => panic!("expected UpdateEndpoints without relay"),
        }
        match cmd_rx.try_recv().unwrap() {
            ControlCommand::RequestTurn { reason, .. } => {
                assert_eq!(reason, "turn_disconnected");
            }
            _ => panic!("expected RequestTurn"),
        }

        // Second disconnect inside cooldown window must NOT emit another RequestTurn.
        handle_mobile_turn_disconnect(
            &mut turn_session,
            false,
            None,
            &local_eps,
            &NatType::Cone,
            &cmd_tx,
            &mut inflight,
            &mut last_retry,
            now + Duration::from_secs(1),
        );
        assert!(matches!(cmd_rx.try_recv(), Ok(ControlCommand::UpdateEndpoints { .. })));
        assert!(cmd_rx.try_recv().is_err());
    }

    #[test]
    fn network_id_validation_and_redirect_refusal() {
        let make_tok = |u: &str, n: &str| {
            let raw = serde_json::json!({ "u": u, "n": n, "k": "wb_key_test" }).to_string();
            format!("wb_join_{}", URL_SAFE_NO_PAD.encode(raw.as_bytes()))
        };
        assert!(decode_join_token(&make_tok("https://app.wirebeam.io", "net_abc-123")).is_ok());
        for bad in [
            "../admin",
            "net/123",
            "net#frag",
            "net?x=1",
            "net space",
            "",
            &"a".repeat(129),
        ] {
            let tok = make_tok("https://app.wirebeam.io", bad);
            assert!(decode_join_token(&tok).is_err(), "expected rejection for {bad:?}");
            assert!(enroll_with_join_token(&tok, "phone", "ios").is_err());
        }

        // Verify enrollment client refuses HTTP redirects instead of following them.
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        });
        let tok = make_tok(&format!("http://{addr}"), "net_ok");
        let err = enroll_with_join_token(&tok, "phone", "ios").unwrap_err();
        assert!(err.contains("302"), "expected redirect refusal, got: {err}");
        srv.join().unwrap();
    }

    #[test]
    fn callback_sink_stop_waits_for_inflight_and_blocks_future_calls() {
        use std::sync::atomic::AtomicBool;

        struct Probe {
            entered: AtomicBool,
            inside: AtomicBool,
            completed: AtomicU64,
        }

        extern "C" fn slow_cb(ctx: *mut c_void, _data: *const u8, _len: usize) {
            let probe = unsafe { &*(ctx as *const Probe) };
            probe.inside.store(true, Ordering::SeqCst);
            probe.entered.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(80));
            probe.inside.store(false, Ordering::SeqCst);
            probe.completed.fetch_add(1, Ordering::SeqCst);
        }

        let probe = Box::new(Probe {
            entered: AtomicBool::new(false),
            inside: AtomicBool::new(false),
            completed: AtomicU64::new(0),
        });
        let probe_ptr: *const Probe = &*probe;
        let sink = CallbackSink::new(slow_cb, probe_ptr as *mut c_void);
        let worker_sink = sink.clone();
        let t = std::thread::spawn(move || {
            worker_sink.deliver(&[0x45u8; 20]);
        });

        while !probe.entered.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        // clear() must block until slow_cb finishes and clears inside/increments completed.
        sink.clear();
        assert!(!probe.inside.load(Ordering::SeqCst));
        assert_eq!(probe.completed.load(Ordering::SeqCst), 1);
        t.join().unwrap();

        // Post-clear delivery must be a no-op.
        sink.deliver(&[0x45u8; 20]);
        assert_eq!(probe.completed.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn helper_checks_cidr_wg_index_turn_cooldown_and_rules() {
        let self_ip = Ipv4Addr::new(100, 64, 1, 5);
        let (net, mask) = derive_mesh_prefix(Some("100.64.1.0/24"), self_ip);
        assert!(is_same_mesh(Ipv4Addr::new(100, 64, 1, 200), net, mask));
        assert!(!is_same_mesh(Ipv4Addr::new(100, 64, 2, 1), net, mask));

        let mut hs_resp = [0u8; 92];
        hs_resp[0] = 2;
        hs_resp[4..8].copy_from_slice(&42u32.to_le_bytes());
        assert_eq!(wg_receiver_index(&hs_resp), Some(42));
        let mut transport = [0u8; 32];
        transport[0] = 4;
        transport[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(wg_receiver_index(&transport), Some(99));
        assert_eq!(wg_receiver_index(&[2, 0, 0, 0, 1, 2, 3, 4]), None);

        let now = Instant::now();
        assert!(can_request_turn(None, None, now));
        assert!(!can_request_turn(Some(now), None, now));
        assert!(!can_request_turn(None, Some(now), now));
        assert!(can_request_turn(None, Some(now - TURN_RETRY_COOLDOWN), now));

        // Inbound mobile check enforces CIDR anti-spoof and default-deny.
        let mut ct = ConntrackTable::new();
        let pkt = build_ipv4_udp_dns_query(
            Ipv4Addr::new(100, 64, 1, 9),
            self_ip,
            "nas.team.wirebeam.io",
        );
        assert!(!should_accept_inbound_mobile(
            &pkt,
            Ipv4Addr::new(100, 64, 1, 9),
            false,
            self_ip,
            net,
            mask,
            &[],
            &[],
            &[],
            &RuleAction::Deny,
            &mut ct,
            now,
        ));
        let spoof_same_24 = build_ipv4_udp_dns_query(
            Ipv4Addr::new(100, 64, 1, 250),
            self_ip,
            "nas.team.wirebeam.io",
        );
        assert!(!should_accept_inbound_mobile(
            &spoof_same_24,
            Ipv4Addr::new(100, 64, 1, 9),
            true,
            self_ip,
            net,
            mask,
            &[],
            &[],
            &[],
            &RuleAction::Allow,
            &mut ct,
            now,
        ));
        // Traffic from 100.64.2.9 is outside /24 so allowed via active exit node.
        let exit_external = build_ipv4_udp_dns_query(
            Ipv4Addr::new(100, 64, 2, 9),
            self_ip,
            "example.com",
        );
        assert!(should_accept_inbound_mobile(
            &exit_external,
            Ipv4Addr::new(100, 64, 1, 9),
            true,
            self_ip,
            net,
            mask,
            &[],
            &[],
            &[],
            &RuleAction::Allow,
            &mut ct,
            now,
        ));
    }

    #[cfg(unix)]
    #[test]
    fn start_with_tun_fd_io_socketpair_roundtrip_and_prompt_stop() {
        use std::io::Write;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        extern "C" {
            fn socketpair(
                domain: std::os::raw::c_int,
                ty: std::os::raw::c_int,
                protocol: std::os::raw::c_int,
                sv: *mut std::os::raw::c_int,
            ) -> std::os::raw::c_int;
            fn pipe(fds: *mut std::os::raw::c_int) -> std::os::raw::c_int;
        }
        const AF_UNIX: std::os::raw::c_int = 1;
        const SOCK_DGRAM: std::os::raw::c_int = 2;

        let kp = WirebeamKeypair::generate();
        let cfg = serde_json::json!({
            "control_url": "http://127.0.0.1:9",
            "network_id": "net_tun_test",
            "cidr_prefix": "10.13.0.0/24",
            "node_id": "node_tun",
            "node_name": "android-test",
            "dns_suffix": "team.wirebeam.io",
            "ipv4_cidr": "10.13.0.5/32",
            "device_token": "tok_test",
            "public_key": kp.public_base64(),
            "private_key_base64": kp.private_base64()
        })
        .to_string();

        // Negative fd rejected cleanly.
        assert!(MobileTunnelEngine::start_with_tun_fd_io(&cfg, -1, None).is_err());

        // Invalid config with valid fd fails without leaking or closing caller's fd.
        let mut p = [-1 as std::os::raw::c_int; 2];
        assert_eq!(unsafe { pipe(p.as_mut_ptr()) }, 0);
        let pipe_r = unsafe { std::fs::File::from_raw_fd(p[0]) };
        let mut pipe_w = unsafe { std::fs::File::from_raw_fd(p[1]) };
        assert!(MobileTunnelEngine::start_with_tun_fd_io("{bad json", pipe_r.as_raw_fd(), None).is_err());

        // Completely idle pipe (no bytes written, write end still open) must stop promptly.
        let idle_engine = MobileTunnelEngine::start_with_tun_fd_io(&cfg, pipe_r.as_raw_fd(), None).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let stop_start = Instant::now();
        idle_engine.stop();
        assert!(
            stop_start.elapsed() < Duration::from_secs(2),
            "idle TUN reader did not stop promptly"
        );
        drop(idle_engine);
        pipe_w.write_all(b"ok").unwrap();
        drop(pipe_w);
        drop(pipe_r);

        // Datagram socketpair end-to-end BeamDNS roundtrip through reader + writer OS threads.
        let mut sv = [-1 as std::os::raw::c_int; 2];
        assert_eq!(unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, sv.as_mut_ptr()) }, 0);
        let tun_end = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(sv[0]) };
        let peer_end = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(sv[1]) };
        peer_end.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        let engine = MobileTunnelEngine::start_with_tun_fd_io(&cfg, tun_end.as_raw_fd(), None).unwrap();
        let query = build_ipv4_udp_dns_query(
            Ipv4Addr::new(10, 13, 0, 5),
            MOBILE_BEAM_DNS_IP,
            "ghost.team.wirebeam.io",
        );
        peer_end.send(&query).unwrap();

        let mut resp_buf = [0u8; 2048];
        let n = peer_end.recv(&mut resp_buf).expect("expected synthesized DNS response");
        assert!(n >= 40);
        assert_eq!(&resp_buf[12..16], &MOBILE_BEAM_DNS_IP.octets());
        assert_eq!(&resp_buf[16..20], &[10, 13, 0, 5]);
        assert_eq!(resp_buf[31] & 0x0f, 3); // NXDOMAIN

        let stop_t0 = Instant::now();
        engine.stop();
        assert!(stop_t0.elapsed() < Duration::from_secs(2));
        // Double-stop must be a safe no-op.
        engine.stop();
    }
}
