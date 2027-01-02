mod ai_proxy;
mod attest;
mod dns;
mod engine;
mod ipc;
mod routes;
mod tun_device;
mod tunnel;
mod updater;

use ipc::{
    default_socket_path, strip_and_verify_ipc_auth, IpcRequest, IpcResponse, NetworkStatusEntry,
    MAX_IPC_LINE_BYTES,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, watch, Mutex, RwLock, Semaphore};
use tokio::task::JoinHandle;
use wirebeam_core::config::{is_allowed_control_url, validate_network_id, DeviceConfig, MultiNetworkConfig};
use wirebeam_core::control::NodeMovedPayload;
use wirebeam_core::state::MeshState;

pub(crate) type DnsStates = Arc<RwLock<Vec<Arc<RwLock<MeshState>>>>>;
type ConfigLock = Arc<Mutex<()>>;
type ActiveSlotSummary = (String, String, String, Option<String>, bool, Arc<RwLock<MeshState>>);

pub(crate) struct NetworkSlot {
    cfg: DeviceConfig,
    state: Arc<RwLock<MeshState>>,
    device_token: Arc<RwLock<String>>,
    iface_hint: Option<String>,
    shutdown_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

pub(crate) struct NetworkManagerState {
    slots: HashMap<String, NetworkSlot>,
    epoch: u64,
}

#[derive(Clone)]
pub(crate) struct NetworkManager(Arc<Mutex<NetworkManagerState>>);

impl NetworkManager {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(NetworkManagerState {
            slots: HashMap::new(),
            epoch: 0,
        })))
    }

    pub(crate) async fn lock(&self) -> tokio::sync::MutexGuard<'_, NetworkManagerState> {
        self.0.lock().await
    }
}

const SLOT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

fn make_initial_mesh_state(cfg: &DeviceConfig) -> MeshState {
    MeshState {
        self_name: cfg.node_name.clone(),
        self_ipv4: cfg.ipv4_cidr.clone(),
        self_tags: vec![],
        self_is_exit_node: false,
        active_exit_node: None,
        network_name: cfg.network_name.clone(),
        dns_suffix: cfg.dns_suffix.clone(),
        magic_dns_enabled: true,
        mesh_ai_enabled: false,
        approved: false,
        key_expires_at: None,
        key_expired: false,
        peers: vec![],
        egress_routes: vec![],
        rules: vec![],
        default_action: wirebeam_core::state::RuleAction::Allow,
        stats: Default::default(),
    }
}

fn pick_iface_hint(slots: &HashMap<String, NetworkSlot>) -> Option<String> {
    if cfg!(target_os = "macos") {
        return None;
    }
    for idx in 0..64 {
        let candidate = format!("wirebeam{idx}");
        if !slots
            .values()
            .any(|s| s.iface_hint.as_deref() == Some(candidate.as_str()))
        {
            return Some(candidate);
        }
    }
    None
}

async fn sync_dns_states(manager: &NetworkManager, dns_states: &DnsStates) {
    let arcs: Vec<Arc<RwLock<MeshState>>> = {
        let guard = manager.lock().await;
        guard.slots.values().map(|s| Arc::clone(&s.state)).collect()
    };
    *dns_states.write().await = arcs;
}

async fn graceful_stop_slot(mut slot: NetworkSlot) {
    let _ = slot.shutdown_tx.send(true);
    if tokio::time::timeout(SLOT_SHUTDOWN_TIMEOUT, &mut slot.handle)
        .await
        .is_err()
    {
        slot.handle.abort();
        let _ = slot.handle.await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_network_slot_with_epoch(
    cfg: DeviceConfig,
    manager: &NetworkManager,
    dns_states: &DnsStates,
    attest_hub: attest::AttestHub,
    moved_tx: mpsc::Sender<(String, NodeMovedPayload)>,
    dns_addr: String,
    dry_run: bool,
    expected_epoch: Option<u64>,
) -> bool {
    let network_id = cfg.network_id.clone();
    let state = Arc::new(RwLock::new(make_initial_mesh_state(&cfg)));
    let device_token = Arc::new(RwLock::new(cfg.device_token.clone()));

    let (start_epoch, prev_slot) = {
        let mut guard = manager.lock().await;
        if let Some(exp) = expected_epoch {
            if guard.epoch != exp {
                return false;
            }
        }
        let epoch = expected_epoch.unwrap_or(guard.epoch);
        let prev = guard.slots.remove(&network_id);
        (epoch, prev)
    };
    if let Some(prev) = prev_slot {
        graceful_stop_slot(prev).await;
    }

    let mut guard = manager.lock().await;
    // If stop_all_slots ran while we were stopping `prev`, do not resurrect a live slot.
    if guard.epoch != start_epoch {
        return false;
    }
    let iface_hint = pick_iface_hint(&guard.slots);
    let eng_state = Arc::clone(&state);
    let eng_tok = Arc::clone(&device_token);
    let eng_cfg = cfg.clone();
    let eng_iface = iface_hint.clone();
    let net_id_for_move = network_id.clone();
    let (slot_moved_tx, mut slot_moved_rx) = mpsc::channel::<NodeMovedPayload>(4);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        if let Some(payload) = slot_moved_rx.recv().await {
            let _ = moved_tx.send((net_id_for_move, payload)).await;
        }
    });
    let handle = tokio::spawn(async move {
        if let Err(e) = engine::run_mesh_engine(
            eng_cfg,
            eng_state,
            eng_tok,
            dns_addr,
            dry_run,
            attest_hub,
            eng_iface,
            Some(slot_moved_tx),
            shutdown_rx,
        )
        .await
        {
            eprintln!("Mesh engine error: {e}");
        }
    });
    guard.slots.insert(
        network_id,
        NetworkSlot {
            cfg,
            state,
            device_token,
            iface_hint,
            shutdown_tx,
            handle,
        },
    );
    drop(guard);
    sync_dns_states(manager, dns_states).await;
    true
}

async fn spawn_network_slot(
    cfg: DeviceConfig,
    manager: &NetworkManager,
    dns_states: &DnsStates,
    attest_hub: attest::AttestHub,
    moved_tx: mpsc::Sender<(String, NodeMovedPayload)>,
    dns_addr: String,
    dry_run: bool,
) -> bool {
    spawn_network_slot_with_epoch(
        cfg,
        manager,
        dns_states,
        attest_hub,
        moved_tx,
        dns_addr,
        dry_run,
        None,
    )
    .await
}

async fn stop_network_slot(
    network_id: &str,
    manager: &NetworkManager,
    dns_states: &DnsStates,
) -> bool {
    let removed = {
        let mut guard = manager.lock().await;
        guard.slots.remove(network_id)
    };
    if let Some(slot) = removed {
        graceful_stop_slot(slot).await;
        sync_dns_states(manager, dns_states).await;
        true
    } else {
        false
    }
}

pub(crate) async fn stop_all_slots(
    manager: &NetworkManager,
    dns_states: &DnsStates,
    attest_hub: &attest::AttestHub,
) {
    let drained: Vec<NetworkSlot> = {
        let mut guard = manager.lock().await;
        guard.epoch = guard.epoch.wrapping_add(1);
        guard.slots.drain().map(|(_, v)| v).collect()
    };
    for slot in &drained {
        let _ = slot.shutdown_tx.send(true);
    }
    for mut slot in drained {
        if tokio::time::timeout(SLOT_SHUTDOWN_TIMEOUT, &mut slot.handle)
            .await
            .is_err()
        {
            slot.handle.abort();
            let _ = slot.handle.await;
        }
    }
    attest_hub.write().await.clear();
    sync_dns_states(manager, dns_states).await;
}

async fn collect_network_statuses(manager: &NetworkManager) -> (Vec<NetworkStatusEntry>, Option<MeshState>) {
    let multi = tokio::task::spawn_blocking(MultiNetworkConfig::load_default)
        .await
        .unwrap_or_default();
    let active_entries: Vec<ActiveSlotSummary> = {
        let guard = manager.lock().await;
        guard
            .slots
            .values()
            .map(|s| {
                (
                    s.cfg.network_id.clone(),
                    if s.cfg.network_name.is_empty() {
                        s.cfg.network_id.clone()
                    } else {
                        s.cfg.network_name.clone()
                    },
                    s.cfg.dns_suffix.clone(),
                    s.cfg.cidr_prefix.clone(),
                    !s.handle.is_finished(),
                    Arc::clone(&s.state),
                )
            })
            .collect()
    };

    let mut out = Vec::new();
    let mut primary_state: Option<MeshState> = None;

    for (nid, name, dns_suffix, cidr_prefix, connected, st_arc) in active_entries {
        let st = st_arc.read().await.clone();
        if connected && primary_state.is_none() {
            primary_state = Some(st.clone());
        }
        let eff_suffix = if st.dns_suffix.is_empty() {
            dns_suffix
        } else {
            st.dns_suffix.clone()
        };
        let eff_name = if !st.network_name.is_empty() {
            st.network_name.clone()
        } else if name != nid && !name.is_empty() {
            name
        } else if let Some(label) = eff_suffix.split('.').next().filter(|s| !s.is_empty()) {
            label.to_string()
        } else {
            nid.clone()
        };
        out.push(NetworkStatusEntry {
            network_id: nid,
            network_name: eff_name,
            dns_suffix: eff_suffix,
            cidr_prefix,
            connected,
            state: if connected { Some(st) } else { None },
        });
    }

    for profile in multi.networks {
        if out.iter().any(|e| e.network_id == profile.config.network_id) {
            continue;
        }
        out.push(NetworkStatusEntry {
            network_id: profile.config.network_id.clone(),
            network_name: if profile.config.network_name.is_empty() {
                profile.config.network_id.clone()
            } else {
                profile.config.network_name.clone()
            },
            dns_suffix: profile.config.dns_suffix.clone(),
            cidr_prefix: profile.config.cidr_prefix.clone(),
            connected: false,
            state: None,
        });
    }

    out.sort_by_key(|a| a.network_name.to_lowercase());
    (out, primary_state)
}

/// Reads a single newline-delimited IPC message capped at `max_bytes` to prevent OOM DoS.
async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "IPC message exceeded maximum length",
                ));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC message exceeded maximum length",
            ));
        }
        buf.extend_from_slice(available);
        let len = available.len();
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

struct IpcContext {
    manager: NetworkManager,
    dns_states: DnsStates,
    attest_hub: attest::AttestHub,
    config_lock: ConfigLock,
    moved_tx: mpsc::Sender<(String, NodeMovedPayload)>,
    shutdown_tx: watch::Sender<bool>,
    dns_addr: String,
    dry_run: bool,
    required_token: Option<String>,
}

async fn handle_ipc_stream<S>(stream: S, ctx: Arc<IpcContext>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let manager = &ctx.manager;
    let dns_states = &ctx.dns_states;
    let attest_hub = &ctx.attest_hub;
    let config_lock = &ctx.config_lock;
    let moved_tx = &ctx.moved_tx;
    let dns_addr = &ctx.dns_addr;
    let dry_run = ctx.dry_run;
    let required_token = ctx.required_token.as_deref();
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    while let Ok(Ok(Some(line))) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read_bounded_line(&mut reader, MAX_IPC_LINE_BYTES),
    )
    .await
    {
        let Some(json_line) = strip_and_verify_ipc_auth(&line, required_token) else {
            let err = IpcResponse {
                ok: false,
                message: "unauthorized ipc request".into(),
                state: None,
                networks: vec![],
            };
            if let Ok(json) = serde_json::to_string(&err) {
                let _ = writer.write_all(json.as_bytes()).await;
                let _ = writer.write_all(b"\n").await;
            }
            break;
        };
        let resp = match serde_json::from_str::<IpcRequest>(json_line) {
            Ok(IpcRequest::Status) => {
                let (networks, primary) = collect_network_statuses(manager).await;
                let active_count = networks.iter().filter(|n| n.connected).count();
                IpcResponse {
                    ok: true,
                    message: if active_count > 0 {
                        "running".into()
                    } else {
                        "stopped".into()
                    },
                    state: primary,
                    networks,
                }
            }
            Ok(IpcRequest::Networks) => {
                let (networks, primary) = collect_network_statuses(manager).await;
                let active_count = networks.iter().filter(|n| n.connected).count();
                IpcResponse {
                    ok: true,
                    message: format!("{active_count}/{} network(s) connected", networks.len()),
                    state: primary,
                    networks,
                }
            }
            Ok(IpcRequest::Up) => {
                let multi = tokio::task::spawn_blocking(MultiNetworkConfig::load_default)
                    .await
                    .unwrap_or_default();
                let enabled: Vec<DeviceConfig> = multi
                    .networks
                    .into_iter()
                    .filter(|p| p.enabled)
                    .map(|p| p.config)
                    .collect();
                if enabled.is_empty() {
                    IpcResponse {
                        ok: false,
                        message: "not logged in — run wirebeam up".into(),
                        state: None,
                        networks: vec![],
                    }
                } else {
                    let up_epoch = manager.lock().await.epoch;
                    for cfg in enabled {
                        if !spawn_network_slot_with_epoch(
                            cfg,
                            manager,
                            dns_states,
                            Arc::clone(attest_hub),
                            moved_tx.clone(),
                            dns_addr.clone(),
                            dry_run,
                            Some(up_epoch),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    let (networks, primary) = collect_network_statuses(manager).await;
                    IpcResponse {
                        ok: true,
                        message: "tunnel up".into(),
                        state: primary,
                        networks,
                    }
                }
            }
            Ok(IpcRequest::ConnectNetwork { network_id }) => {
                if !validate_network_id(&network_id) {
                    IpcResponse {
                        ok: false,
                        message: "invalid network_id".into(),
                        state: None,
                        networks: vec![],
                    }
                } else {
                    let profile_opt = {
                        let _cfg_guard = config_lock.lock().await;
                        let multi_path = MultiNetworkConfig::default_path();
                        let legacy_path = DeviceConfig::default_path();
                        let nid = network_id.clone();
                        tokio::task::spawn_blocking(move || {
                            MultiNetworkConfig::update_locked(&multi_path, &legacy_path, |multi| {
                                let found = multi
                                    .networks
                                    .iter()
                                    .find(|p| p.config.network_id == nid)
                                    .map(|p| p.config.clone());
                                let changed = found.is_some() && multi.set_enabled(&nid, true);
                                (found, changed)
                            })
                            .ok()
                            .flatten()
                        })
                        .await
                        .ok()
                        .flatten()
                    };
                    if let Some(profile) = profile_opt {
                        spawn_network_slot(
                            profile,
                            manager,
                            dns_states,
                            Arc::clone(attest_hub),
                            moved_tx.clone(),
                            dns_addr.clone(),
                            dry_run,
                        )
                        .await;
                        let (networks, primary) = collect_network_statuses(manager).await;
                        IpcResponse {
                            ok: true,
                            message: format!("connected {network_id}"),
                            state: primary,
                            networks,
                        }
                    } else {
                        IpcResponse {
                            ok: false,
                            message: format!("network '{network_id}' is not enrolled on this device"),
                            state: None,
                            networks: vec![],
                        }
                    }
                }
            }
            Ok(IpcRequest::DisconnectNetwork { network_id }) => {
                if !validate_network_id(&network_id) {
                    IpcResponse {
                        ok: false,
                        message: "invalid network_id".into(),
                        state: None,
                        networks: vec![],
                    }
                } else {
                    {
                        let _cfg_guard = config_lock.lock().await;
                        let multi_path = MultiNetworkConfig::default_path();
                        let legacy_path = DeviceConfig::default_path();
                        let nid = network_id.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = MultiNetworkConfig::update_locked(
                                &multi_path,
                                &legacy_path,
                                |multi| {
                                    let changed = multi.set_enabled(&nid, false);
                                    ((), changed)
                                },
                            );
                        })
                        .await;
                    }
                    let stopped = stop_network_slot(&network_id, manager, dns_states).await;
                    let (networks, primary) = collect_network_statuses(manager).await;
                    IpcResponse {
                        ok: true,
                        message: if stopped {
                            format!("disconnected {network_id}")
                        } else {
                            format!("network {network_id} was not running")
                        },
                        state: primary,
                        networks,
                    }
                }
            }
            Ok(IpcRequest::Down) => {
                stop_all_slots(manager, dns_states, attest_hub).await;
                IpcResponse {
                    ok: true,
                    message: "tunnel down".into(),
                    state: None,
                    networks: vec![],
                }
            }
            Ok(IpcRequest::Restart) => {
                stop_all_slots(manager, dns_states, attest_hub).await;
                let resp = IpcResponse {
                    ok: true,
                    message: "restarting".into(),
                    state: None,
                    networks: vec![],
                };
                if let Ok(json) = serde_json::to_string(&resp) {
                    let _ = writer.write_all(json.as_bytes()).await;
                    let _ = writer.write_all(b"\n").await;
                    let _ = writer.flush().await;
                }
                let _ = ctx.shutdown_tx.send(true);
                return;
            }
            Ok(IpcRequest::Rules) => {
                let (networks, primary) = collect_network_statuses(manager).await;
                let count = primary.as_ref().map(|s| s.rules.len()).unwrap_or(0);
                IpcResponse {
                    ok: true,
                    message: format!("{count} rule(s) active"),
                    state: primary,
                    networks,
                }
            }
            Ok(IpcRequest::Resolve { name }) => {
                let ip = {
                    let list = dns_states.read().await;
                    let mut guards = Vec::with_capacity(list.len());
                    for arc in list.iter() {
                        guards.push(arc.read().await);
                    }
                    let refs: Vec<&MeshState> = guards.iter().map(|g| &**g).collect();
                    dns::resolve_multi_mesh_dns_refs(&refs, &name).map(|addr| addr.to_string())
                };
                IpcResponse {
                    ok: ip.is_some(),
                    message: ip.unwrap_or_else(|| "not found".into()),
                    state: None,
                    networks: vec![],
                }
            }
            Ok(IpcRequest::ExitNode { name }) => {
                let arcs = dns_states.read().await.clone();
                match name.as_deref().map(str::trim) {
                    None | Some("") | Some("off") | Some("none") => {
                        for arc in &arcs {
                            arc.write().await.active_exit_node = None;
                        }
                        let (networks, primary) = collect_network_statuses(manager).await;
                        IpcResponse {
                            ok: true,
                            message: "exit node disabled (split mesh routing active)".into(),
                            state: primary,
                            networks,
                        }
                    }
                    Some(target) => {
                        let target_lc = target.to_lowercase();
                        let mut matched: Option<(usize, String, String)> = None;
                        for (idx, arc) in arcs.iter().enumerate() {
                            let s = arc.read().await;
                            if let Some(p) = s.peers.iter().find(|p| {
                                p.approved
                                    && p.is_exit_node
                                    && (p.id == target || p.name.to_lowercase() == target_lc)
                            }) {
                                matched = Some((idx, p.id.clone(), p.name.clone()));
                                break;
                            }
                        }
                        match matched {
                            Some((matched_idx, id, pname)) => {
                                for (idx, arc) in arcs.iter().enumerate() {
                                    let mut s = arc.write().await;
                                    s.active_exit_node = if idx == matched_idx {
                                        Some(id.clone())
                                    } else {
                                        None
                                    };
                                }
                                let (networks, primary) = collect_network_statuses(manager).await;
                                IpcResponse {
                                    ok: true,
                                    message: format!("exit node set to {pname}"),
                                    state: primary,
                                    networks,
                                }
                            }
                            None => IpcResponse {
                                ok: false,
                                message: format!(
                                    "exit node '{target}' not found or not an approved exit node"
                                ),
                                state: None,
                                networks: vec![],
                            },
                        }
                    }
                }
            }
            Err(e) => IpcResponse {
                ok: false,
                message: format!("invalid ipc request: {e}"),
                state: None,
                networks: vec![],
            },
        };
        if let Ok(json) = serde_json::to_string(&resp) {
            let _ = writer.write_all(json.as_bytes()).await;
            let _ = writer.write_all(b"\n").await;
        }
    }
}

async fn run_device_token_refresher(manager: NetworkManager, config_lock: ConfigLock) {
    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        let multi_path = MultiNetworkConfig::default_path();
        let legacy_path = DeviceConfig::default_path();
        // Snapshot only enabled profiles with safe HTTPS/loopback URLs without holding config_lock across HTTP I/O.
        let targets: Vec<(String, String, String)> = {
            let _guard = config_lock.lock().await;
            let mp = multi_path.clone();
            let lp = legacy_path.clone();
            tokio::task::spawn_blocking(move || {
                MultiNetworkConfig::load_or_migrate(&mp, &lp)
                    .networks
                    .into_iter()
                    .filter(|p| {
                        p.enabled
                            && is_allowed_control_url(&p.config.control_url)
                            && validate_network_id(&p.config.network_id)
                            && !p.config.device_token.is_empty()
                    })
                    .map(|p| {
                        (
                            p.config.network_id,
                            p.config.control_url,
                            p.config.device_token,
                        )
                    })
                    .collect()
            })
            .await
            .unwrap_or_default()
        };

        let mut rotated: Vec<(String, String, String)> = Vec::new();
        for (net_id, control_url, old_tok) in targets {
            let base = control_url.trim_end_matches('/');
            let url = format!("{base}/v1/networks/{net_id}/devices/refresh");
            if let Ok(resp) = client
                .post(&url)
                .bearer_auth(&old_tok)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(body) = resp.json::<serde_json::Value>().await {
                        if let Some(new_tok) = body.get("device_token").and_then(|v| v.as_str()) {
                            if !new_tok.is_empty() && new_tok != old_tok {
                                rotated.push((net_id, old_tok, new_tok.to_string()));
                            }
                        }
                    }
                }
            }
        }

        if !rotated.is_empty() {
            for (net_id, _, new_tok) in &rotated {
                if let Some(slot) = manager.lock().await.slots.get(net_id) {
                    *slot.device_token.write().await = new_tok.clone();
                }
            }
            let _guard = config_lock.lock().await;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = MultiNetworkConfig::update_locked(&multi_path, &legacy_path, |multi| {
                    let mut changed = false;
                    for (net_id, old_tok, new_tok) in rotated {
                        if let Some(p) = multi
                            .networks
                            .iter_mut()
                            .find(|p| p.config.network_id == net_id && p.config.device_token == old_tok)
                        {
                            p.config.device_token = new_tok.clone();
                            changed = true;
                            if let Ok(mut legacy) = DeviceConfig::load(&legacy_path) {
                                if legacy.network_id == net_id && legacy.device_token == old_tok {
                                    legacy.device_token = new_tok;
                                    let _ = legacy.save(&legacy_path);
                                }
                            }
                        }
                    }
                    ((), changed)
                });
            })
            .await;
        }

        // Refresh every 7 days (well inside the 30-day device JWT lifetime).
        tokio::time::sleep(Duration::from_secs(7 * 24 * 60 * 60)).await;
    }
}

async fn wait_for_shutdown_signal(mut shutdown_rx: watch::Receiver<bool>) {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                loop {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    if shutdown_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                loop {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    if shutdown_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {}
        }
    }
}

#[cfg(unix)]
fn safe_remove_stale_socket(sock_file: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(sock_file) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(sock_file),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "Refusing to remove non-socket path at {}",
                sock_file.display()
            ),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn bind_restricted_unix_listener(
    sock_path: &str,
    owner: Option<(u32, u32)>,
) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let sock_file = std::path::Path::new(sock_path);
    safe_remove_stale_socket(sock_file)?;
    // Avoid mutating process-wide umask in a multithreaded Tokio process; parent dir permissions
    // (0o700 for user dirs), immediate chmod 0o600, and peer_cred() checks enforce isolation.
    let listener = tokio::net::UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    if let Some((uid, gid)) = owner {
        if ipc::current_euid() == 0 && uid != 0 {
            let _ = std::os::unix::fs::chown(sock_path, Some(uid), Some(gid));
        }
    }
    Ok(listener)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sock_path = std::env::var("WIREBEAM_SOCKET").unwrap_or_else(|_| default_socket_path());
    let default_dns_addr = if cfg!(target_os = "windows") {
        "127.0.0.1:53"
    } else if cfg!(target_os = "macos") {
        // Avoid conflicting with macOS mDNSResponder on UDP 5353.
        "127.0.0.1:5354"
    } else {
        "127.0.0.1:5353"
    };
    let dns_addr = std::env::var("WIREBEAM_DNS_ADDR").unwrap_or_else(|_| default_dns_addr.into());
    let dry_run = std::env::var("WIREBEAM_NO_TUN")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);

    let cfg_path = DeviceConfig::default_path();
    let multi = MultiNetworkConfig::load_default();
    let manager = NetworkManager::new();
    let dns_states: DnsStates = Arc::new(RwLock::new(Vec::new()));
    let config_lock: ConfigLock = Arc::new(Mutex::new(()));
    let attest_hub = attest::new_attest_hub();
    let (moved_tx, mut moved_rx) = mpsc::channel::<(String, NodeMovedPayload)>(16);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Bind the IPC socket BEFORE spawning background tasks.
    #[cfg(unix)]
    let (unix_listener, unix_euid, unix_cfg_owner_uid) = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = ipc::current_euid();
        // Probe config directory owner ONCE at startup via symlink_metadata; never lazily adopt
        // whoever creates a missing directory after daemon startup.
        let cfg_owner: Option<(u32, u32)> = std::fs::symlink_metadata(DeviceConfig::default_dir())
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
            .map(|m| (m.uid(), m.gid()));
        let cfg_owner_uid = cfg_owner.map(|(u, _)| u);

        let sock_file = std::path::Path::new(&sock_path);
        if let Some(parent) = sock_file.parent() {
            if parent != std::path::Path::new("/tmp") {
                match std::fs::symlink_metadata(parent) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(format!(
                            "Refusing symlink IPC parent directory {}",
                            parent.display()
                        )
                        .into());
                    }
                    Ok(meta) if meta.file_type().is_dir() => {}
                    Ok(_) => {
                        return Err(format!(
                            "IPC parent path is not a directory: {}",
                            parent.display()
                        )
                        .into());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        use std::os::unix::fs::DirBuilderExt;
                        let dir_mode = if parent == std::path::Path::new("/var/run/wirebeam") {
                            0o755
                        } else {
                            0o700
                        };
                        std::fs::DirBuilder::new()
                            .recursive(true)
                            .mode(dir_mode)
                            .create(parent)?;
                        let _ = std::fs::set_permissions(
                            parent,
                            std::fs::Permissions::from_mode(dir_mode),
                        );
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let listener = bind_restricted_unix_listener(&sock_path, cfg_owner)?;
        (listener, euid, cfg_owner_uid)
    };

    // Handle live node.moved events by swapping only that network slot.
    let mv_manager = manager.clone();
    let mv_dns_states = Arc::clone(&dns_states);
    let mv_attest_hub = Arc::clone(&attest_hub);
    let mv_tx_loop = moved_tx.clone();
    let mv_dns_addr = dns_addr.clone();
    tokio::spawn(async move {
        while let Some((old_net_id, moved)) = moved_rx.recv().await {
            if !validate_network_id(&moved.target_network_id) {
                eprintln!(
                    "Ignoring node.moved with invalid target_network_id: {}",
                    moved.target_network_id
                );
                continue;
            }
            let (move_epoch, prev_slot) = {
                let mut guard = mv_manager.lock().await;
                (guard.epoch, guard.slots.remove(&old_net_id))
            };
            let base_cfg = if let Some(slot) = prev_slot {
                let cfg = slot.cfg.clone();
                graceful_stop_slot(slot).await;
                cfg
            } else {
                continue;
            };
            let new_cfg = DeviceConfig {
                control_url: base_cfg.control_url,
                network_id: moved.target_network_id.clone(),
                network_name: moved.target_network_name,
                cidr_prefix: if moved.cidr_prefix.is_empty() {
                    None
                } else {
                    Some(moved.cidr_prefix)
                },
                node_id: moved.node_id,
                node_name: moved.node_name,
                dns_suffix: moved.dns_suffix,
                ipv4_cidr: moved.ipv4_cidr,
                device_token: moved.device_token,
                public_key: base_cfg.public_key,
                private_key_path: base_cfg.private_key_path,
            };
            println!(
                "Node moved live: {} -> {} ({})",
                old_net_id, new_cfg.network_id, new_cfg.ipv4_cidr
            );
            let _ = spawn_network_slot_with_epoch(
                new_cfg,
                &mv_manager,
                &mv_dns_states,
                Arc::clone(&mv_attest_hub),
                mv_tx_loop.clone(),
                mv_dns_addr.clone(),
                dry_run,
                Some(move_epoch),
            )
            .await;
        }
    });

    // Launch local RFC 1035 multi-network BeamDNS responder.
    let srv_dns_states = Arc::clone(&dns_states);
    let dns_bind = dns_addr.clone();
    tokio::spawn(async move {
        if let Err(e) = dns::run_multi_dns_server(&dns_bind, srv_dns_states).await {
            eprintln!("DNS responder stopped: {e}");
        }
    });

    let control_url = multi
        .networks
        .first()
        .map(|p| p.config.control_url.clone())
        .filter(|u| !u.is_empty())
        .or_else(|| {
            if multi.control_url.is_empty() {
                None
            } else {
                Some(multi.control_url.clone())
            }
        })
        .unwrap_or_else(|| wirebeam_core::DEFAULT_CONTROL_URL.to_string());

    tokio::spawn(attest::run_attest_server(
        Arc::clone(&attest_hub),
        control_url.clone(),
    ));

    if updater::should_auto_update_enabled() {
        tokio::spawn(updater::run_auto_updater(
            control_url,
            manager.clone(),
            Arc::clone(&dns_states),
            Arc::clone(&attest_hub),
        ));
    }

    tokio::spawn(run_device_token_refresher(
        manager.clone(),
        Arc::clone(&config_lock),
    ));

    let enabled_profiles: Vec<DeviceConfig> = multi
        .networks
        .into_iter()
        .filter(|p| p.enabled)
        .map(|p| p.config)
        .collect();
    if !enabled_profiles.is_empty() {
        let start_epoch = manager.lock().await.epoch;
        for cfg in enabled_profiles {
            if !spawn_network_slot_with_epoch(
                cfg,
                &manager,
                &dns_states,
                Arc::clone(&attest_hub),
                moved_tx.clone(),
                dns_addr.clone(),
                dry_run,
                Some(start_epoch),
            )
            .await
            {
                break;
            }
        }
    } else {
        println!(
            "No device config found at {} — run `wirebeam up` to connect.",
            cfg_path.display()
        );
    }

    let ipc_sem = Arc::new(Semaphore::new(ipc::MAX_CONCURRENT_IPC_CONNS));

    #[cfg(unix)]
    {
        let euid = unix_euid;
        let cfg_owner_uid = unix_cfg_owner_uid;
        let listener = unix_listener;
        let ipc_ctx = Arc::new(IpcContext {
            manager: manager.clone(),
            dns_states: Arc::clone(&dns_states),
            attest_hub: Arc::clone(&attest_hub),
            config_lock: Arc::clone(&config_lock),
            moved_tx: moved_tx.clone(),
            shutdown_tx: shutdown_tx.clone(),
            dns_addr: dns_addr.clone(),
            dry_run,
            required_token: None,
        });
        println!(
            "wirebeam-daemon v{} listening on {} (TUN driver: {}, dry_run: {})",
            wirebeam_core::VERSION,
            sock_path,
            tun_device::platform_driver(),
            dry_run
        );
        let shutdown_fut = wait_for_shutdown_signal(shutdown_rx);
        tokio::pin!(shutdown_fut);
        loop {
            tokio::select! {
                _ = &mut shutdown_fut => {
                    println!("Received shutdown signal; cleaning up all network slots...");
                    stop_all_slots(&manager, &dns_states, &attest_hub).await;
                    let _ = safe_remove_stale_socket(std::path::Path::new(&sock_path));
                    return Ok(());
                }
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let allowed = match stream.peer_cred() {
                        Ok(cred) => {
                            let uid = cred.uid();
                            uid == 0 || uid == euid || (euid == 0 && cfg_owner_uid == Some(uid))
                        }
                        Err(_) => false,
                    };
                    if !allowed {
                        eprintln!("Rejected unauthorized IPC connection on {sock_path}");
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&ipc_sem).try_acquire_owned() else {
                        eprintln!("Rejected IPC connection: concurrency limit reached");
                        continue;
                    };
                    let ctx = Arc::clone(&ipc_ctx);
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_ipc_stream(stream, ctx).await;
                    });
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = sock_path;
        let ipc_token = ipc::generate_ipc_token();
        ipc::write_ipc_token(&ipc_token)?;
        let ipc_addr = std::env::var("WIREBEAM_IPC_ADDR").unwrap_or_else(|_| "127.0.0.1:41821".into());
        let listener = tokio::net::TcpListener::bind(&ipc_addr).await?;
        let ipc_ctx = Arc::new(IpcContext {
            manager: manager.clone(),
            dns_states: Arc::clone(&dns_states),
            attest_hub: Arc::clone(&attest_hub),
            config_lock: Arc::clone(&config_lock),
            moved_tx: moved_tx.clone(),
            shutdown_tx: shutdown_tx.clone(),
            dns_addr: dns_addr.clone(),
            dry_run,
            required_token: Some(ipc_token),
        });
        println!(
            "wirebeam-daemon v{} listening on {} (TUN driver: {}, dry_run: {}, token_auth: true)",
            wirebeam_core::VERSION,
            ipc_addr,
            tun_device::platform_driver(),
            dry_run
        );
        let shutdown_fut = wait_for_shutdown_signal(shutdown_rx);
        tokio::pin!(shutdown_fut);
        loop {
            tokio::select! {
                _ = &mut shutdown_fut => {
                    println!("Received shutdown signal; cleaning up all network slots...");
                    stop_all_slots(&manager, &dns_states, &attest_hub).await;
                    return Ok(());
                }
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let Ok(permit) = Arc::clone(&ipc_sem).try_acquire_owned() else {
                        continue;
                    };
                    let ctx = Arc::clone(&ipc_ctx);
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_ipc_stream(stream, ctx).await;
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_bounded_line_enforces_limit_and_eof() {
        let data = b"hello world\n";
        let mut reader = BufReader::new(&data[..]);
        assert_eq!(
            read_bounded_line(&mut reader, 64).await.unwrap(),
            Some("hello world".to_string())
        );
        assert_eq!(read_bounded_line(&mut reader, 64).await.unwrap(), None);

        let oversized = b"0123456789abcdef\n";
        let mut reader2 = BufReader::new(&oversized[..]);
        assert!(read_bounded_line(&mut reader2, 8).await.is_err());
    }

    #[tokio::test]
    async fn handle_ipc_stream_enforces_auth_and_serves_status_and_resolve() {
        let manager = NetworkManager::new();
        let state = Arc::new(RwLock::new(MeshState {
            self_name: "mac".into(),
            self_ipv4: "10.13.0.2/32".into(),
            dns_suffix: "team.wirebeam.io".into(),
            magic_dns_enabled: true,
            approved: true,
            ..Default::default()
        }));
        let dns_states: DnsStates = Arc::new(RwLock::new(vec![state]));
        let attest_hub = attest::new_attest_hub();
        let config_lock: ConfigLock = Arc::new(Mutex::new(()));
        let (moved_tx, _moved_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);

        let ctx = Arc::new(IpcContext {
            manager,
            dns_states,
            attest_hub,
            config_lock,
            moved_tx,
            shutdown_tx,
            dns_addr: "127.0.0.1:5354".into(),
            dry_run: true,
            required_token: Some("secret-tok".into()),
        });

        // 1. Unauthorized message rejected
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(handle_ipc_stream(server, Arc::clone(&ctx)));
        client.write_all(b"{\"cmd\":\"status\"}\n").await.unwrap();
        let mut resp_buf = BufReader::new(client);
        let line = read_bounded_line(&mut resp_buf, MAX_IPC_LINE_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert!(line.contains("\"ok\":false"));
        assert!(line.contains("unauthorized"));
        task.await.unwrap();

        // 2. Authorized status + resolve + invalid JSON
        let (mut client2, server2) = tokio::io::duplex(4096);
        let task2 = tokio::spawn(handle_ipc_stream(server2, ctx));
        client2
            .write_all(b"AUTH secret-tok\t{\"cmd\":\"resolve\",\"name\":\"mac.team.wirebeam.io\"}\n")
            .await
            .unwrap();
        client2
            .write_all(b"AUTH secret-tok\tnot-json\n")
            .await
            .unwrap();
        drop(client2.shutdown().await);
        let mut resp_buf2 = BufReader::new(client2);
        let resolve_line = read_bounded_line(&mut resp_buf2, MAX_IPC_LINE_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert!(resolve_line.contains("\"ok\":true"));
        assert!(resolve_line.contains("10.13.0.2"));
        let err_line = read_bounded_line(&mut resp_buf2, MAX_IPC_LINE_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert!(err_line.contains("\"ok\":false"));
        assert!(err_line.contains("invalid ipc request"));
        task2.await.unwrap();
    }

    #[tokio::test]
    async fn stop_all_slots_prevents_spawn_network_slot_resurrection() {
        let manager = NetworkManager::new();
        let dns_states: DnsStates = Arc::new(RwLock::new(Vec::new()));
        let attest_hub = attest::new_attest_hub();
        let (moved_tx, _moved_rx) = mpsc::channel(4);

        let cfg = DeviceConfig {
            control_url: "https://app.wirebeam.io".into(),
            network_id: "net_race".into(),
            network_name: "race".into(),
            cidr_prefix: Some("10.13.0.0/24".into()),
            node_id: "n1".into(),
            node_name: "mac".into(),
            dns_suffix: "race.wirebeam.io".into(),
            ipv4_cidr: "10.13.0.2/32".into(),
            device_token: "tok".into(),
            public_key: "pub".into(),
            private_key_path: "/nonexistent/key".into(),
        };
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (stopping_tx, stopping_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = shutdown_rx.changed().await;
            let _ = stopping_tx.send(());
            let _ = release_rx.await;
        });
        manager.lock().await.slots.insert(
            cfg.network_id.clone(),
            NetworkSlot {
                cfg: cfg.clone(),
                state: Arc::new(RwLock::new(make_initial_mesh_state(&cfg))),
                device_token: Arc::new(RwLock::new("tok".into())),
                iface_hint: None,
                shutdown_tx,
                handle,
            },
        );

        let m_spawn = manager.clone();
        let d_spawn = Arc::clone(&dns_states);
        let a_spawn = Arc::clone(&attest_hub);
        let spawn_task = tokio::spawn(async move {
            spawn_network_slot(cfg, &m_spawn, &d_spawn, a_spawn, moved_tx, "127.0.0.1:0".into(), true).await
        });

        // Wait until spawn_network_slot has removed prev_slot and is awaiting graceful_stop_slot.
        stopping_rx.await.unwrap();
        // Run stop_all_slots during the stop gap, then allow prev_slot to finish stopping.
        stop_all_slots(&manager, &dns_states, &attest_hub).await;
        let _ = release_tx.send(());

        let inserted = spawn_task.await.unwrap();
        assert!(!inserted, "spawn_network_slot must abort after stop_all_slots");
        assert!(manager.lock().await.slots.is_empty());
    }
}
