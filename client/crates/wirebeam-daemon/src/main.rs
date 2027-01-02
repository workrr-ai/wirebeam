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
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::task::JoinHandle;
use wirebeam_core::config::{DeviceConfig, MultiNetworkConfig};
use wirebeam_core::control::NodeMovedPayload;
use wirebeam_core::state::MeshState;

type EngineHandle = Arc<Mutex<Option<JoinHandle<()>>>>;
type DnsStates = Arc<RwLock<Vec<Arc<RwLock<MeshState>>>>>;

struct NetworkSlot {
    cfg: DeviceConfig,
    state: Arc<RwLock<MeshState>>,
    device_token: Arc<RwLock<String>>,
    iface_hint: Option<String>,
    handle: JoinHandle<()>,
}

type NetworkManager = Arc<Mutex<HashMap<String, NetworkSlot>>>;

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
        guard.values().map(|s| Arc::clone(&s.state)).collect()
    };
    *dns_states.write().await = arcs;
}

async fn spawn_network_slot(
    cfg: DeviceConfig,
    manager: &NetworkManager,
    dns_states: &DnsStates,
    attest_hub: attest::AttestHub,
    moved_tx: mpsc::Sender<(String, NodeMovedPayload)>,
    dns_addr: String,
    dry_run: bool,
) {
    let network_id = cfg.network_id.clone();
    let state = Arc::new(RwLock::new(make_initial_mesh_state(&cfg)));
    let device_token = Arc::new(RwLock::new(cfg.device_token.clone()));

    let mut guard = manager.lock().await;
    if let Some(prev) = guard.remove(&network_id) {
        prev.handle.abort();
    }
    let iface_hint = pick_iface_hint(&guard);
    let eng_state = Arc::clone(&state);
    let eng_tok = Arc::clone(&device_token);
    let eng_cfg = cfg.clone();
    let eng_iface = iface_hint.clone();
    let net_id_for_move = network_id.clone();
    let (slot_moved_tx, mut slot_moved_rx) = mpsc::channel::<NodeMovedPayload>(4);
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
        )
        .await
        {
            eprintln!("Mesh engine error: {e}");
        }
    });
    guard.insert(
        network_id,
        NetworkSlot {
            cfg,
            state,
            device_token,
            iface_hint,
            handle,
        },
    );
    drop(guard);
    sync_dns_states(manager, dns_states).await;
}

async fn stop_network_slot(
    network_id: &str,
    manager: &NetworkManager,
    dns_states: &DnsStates,
) -> bool {
    let removed = {
        let mut guard = manager.lock().await;
        guard.remove(network_id)
    };
    if let Some(slot) = removed {
        slot.handle.abort();
        sync_dns_states(manager, dns_states).await;
        true
    } else {
        false
    }
}

async fn stop_all_slots(
    manager: &NetworkManager,
    dns_states: &DnsStates,
    attest_hub: &attest::AttestHub,
) {
    let drained: Vec<NetworkSlot> = {
        let mut guard = manager.lock().await;
        guard.drain().map(|(_, v)| v).collect()
    };
    for slot in drained {
        slot.handle.abort();
    }
    attest_hub.write().await.clear();
    sync_dns_states(manager, dns_states).await;
}

async fn collect_network_statuses(manager: &NetworkManager) -> (Vec<NetworkStatusEntry>, Option<MeshState>) {
    let multi = MultiNetworkConfig::load_default();
    let active_entries: Vec<(String, String, String, Option<String>, bool, Arc<RwLock<MeshState>>)> = {
        let guard = manager.lock().await;
        guard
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

    out.sort_by(|a, b| a.network_name.to_lowercase().cmp(&b.network_name.to_lowercase()));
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

#[allow(clippy::too_many_arguments)]
async fn handle_ipc_stream<S>(
    stream: S,
    manager: NetworkManager,
    dns_states: DnsStates,
    attest_hub: attest::AttestHub,
    moved_tx: mpsc::Sender<(String, NodeMovedPayload)>,
    dns_addr: String,
    dry_run: bool,
    required_token: Option<String>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    while let Ok(Ok(Some(line))) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read_bounded_line(&mut reader, MAX_IPC_LINE_BYTES),
    )
    .await
    {
        let Some(json_line) = strip_and_verify_ipc_auth(&line, required_token.as_deref()) else {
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
                let (networks, primary) = collect_network_statuses(&manager).await;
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
                let (networks, primary) = collect_network_statuses(&manager).await;
                let active_count = networks.iter().filter(|n| n.connected).count();
                IpcResponse {
                    ok: true,
                    message: format!("{active_count}/{} network(s) connected", networks.len()),
                    state: primary,
                    networks,
                }
            }
            Ok(IpcRequest::Up) => {
                let multi = MultiNetworkConfig::load_default();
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
                    for cfg in enabled {
                        spawn_network_slot(
                            cfg,
                            &manager,
                            &dns_states,
                            Arc::clone(&attest_hub),
                            moved_tx.clone(),
                            dns_addr.clone(),
                            dry_run,
                        )
                        .await;
                    }
                    let (networks, primary) = collect_network_statuses(&manager).await;
                    IpcResponse {
                        ok: true,
                        message: "tunnel up".into(),
                        state: primary,
                        networks,
                    }
                }
            }
            Ok(IpcRequest::ConnectNetwork { network_id }) => {
                let mut multi = MultiNetworkConfig::load_default();
                if let Some(profile) = multi
                    .networks
                    .iter()
                    .find(|p| p.config.network_id == network_id)
                    .map(|p| p.config.clone())
                {
                    multi.set_enabled(&network_id, true);
                    let _ = multi.save(&MultiNetworkConfig::default_path());
                    spawn_network_slot(
                        profile,
                        &manager,
                        &dns_states,
                        Arc::clone(&attest_hub),
                        moved_tx.clone(),
                        dns_addr.clone(),
                        dry_run,
                    )
                    .await;
                    let (networks, primary) = collect_network_statuses(&manager).await;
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
            Ok(IpcRequest::DisconnectNetwork { network_id }) => {
                let mut multi = MultiNetworkConfig::load_default();
                multi.set_enabled(&network_id, false);
                let _ = multi.save(&MultiNetworkConfig::default_path());
                let stopped = stop_network_slot(&network_id, &manager, &dns_states).await;
                let (networks, primary) = collect_network_statuses(&manager).await;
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
            Ok(IpcRequest::Down) => {
                stop_all_slots(&manager, &dns_states, &attest_hub).await;
                IpcResponse {
                    ok: true,
                    message: "tunnel down".into(),
                    state: None,
                    networks: vec![],
                }
            }
            Ok(IpcRequest::Restart) => {
                stop_all_slots(&manager, &dns_states, &attest_hub).await;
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
                tokio::spawn(async {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    std::process::exit(0);
                });
                return;
            }
            Ok(IpcRequest::Rules) => {
                let (networks, primary) = collect_network_statuses(&manager).await;
                let count = primary.as_ref().map(|s| s.rules.len()).unwrap_or(0);
                IpcResponse {
                    ok: true,
                    message: format!("{count} rule(s) active"),
                    state: primary,
                    networks,
                }
            }
            Ok(IpcRequest::Resolve { name }) => {
                let arcs = dns_states.read().await.clone();
                let mut snapshots = Vec::with_capacity(arcs.len());
                for arc in &arcs {
                    snapshots.push(arc.read().await.clone());
                }
                let ip = dns::resolve_multi_mesh_dns(&snapshots, &name);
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
                        let (networks, primary) = collect_network_statuses(&manager).await;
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
                                let (networks, primary) = collect_network_statuses(&manager).await;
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

async fn run_device_token_refresher(manager: NetworkManager) {
    use std::time::Duration;
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        let multi_path = MultiNetworkConfig::default_path();
        let legacy_path = DeviceConfig::default_path();
        let mut multi = MultiNetworkConfig::load_or_migrate(&multi_path, &legacy_path);
        let mut changed = false;

        for profile in multi.networks.iter_mut() {
            let base = profile.config.control_url.trim_end_matches('/');
            let url = format!("{base}/v1/networks/{}/devices/refresh", profile.config.network_id);
            if let Ok(resp) = client
                .post(&url)
                .bearer_auth(&profile.config.device_token)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(body) = resp.json::<serde_json::Value>().await {
                        if let Some(new_tok) = body.get("device_token").and_then(|v| v.as_str()) {
                            if !new_tok.is_empty() && new_tok != profile.config.device_token {
                                profile.config.device_token = new_tok.to_string();
                                changed = true;
                                if let Some(slot) = manager.lock().await.get(&profile.config.network_id) {
                                    *slot.device_token.write().await = new_tok.to_string();
                                }
                                if let Ok(mut legacy) = DeviceConfig::load(&legacy_path) {
                                    if legacy.network_id == profile.config.network_id {
                                        legacy.device_token = new_tok.to_string();
                                        let _ = legacy.save(&legacy_path);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if changed {
            let _ = multi.save(&multi_path);
        }

        // Refresh every 7 days (well inside the 30-day device JWT lifetime).
        tokio::time::sleep(Duration::from_secs(7 * 24 * 60 * 60)).await;
    }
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
    let manager: NetworkManager = Arc::new(Mutex::new(HashMap::new()));
    let dns_states: DnsStates = Arc::new(RwLock::new(Vec::new()));
    let updater_handle: EngineHandle = Arc::new(Mutex::new(None));
    let attest_hub = attest::new_attest_hub();
    let (moved_tx, mut moved_rx) = mpsc::channel::<(String, NodeMovedPayload)>(16);

    // Handle live node.moved events by swapping only that network slot.
    let mv_manager = Arc::clone(&manager);
    let mv_dns_states = Arc::clone(&dns_states);
    let mv_attest_hub = Arc::clone(&attest_hub);
    let mv_tx_loop = moved_tx.clone();
    let mv_dns_addr = dns_addr.clone();
    tokio::spawn(async move {
        while let Some((old_net_id, moved)) = moved_rx.recv().await {
            let old_cfg = {
                let mut guard = mv_manager.lock().await;
                guard.remove(&old_net_id)
            };
            let base_cfg = if let Some(slot) = old_cfg {
                slot.handle.abort();
                slot.cfg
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
            spawn_network_slot(
                new_cfg,
                &mv_manager,
                &mv_dns_states,
                Arc::clone(&mv_attest_hub),
                mv_tx_loop.clone(),
                mv_dns_addr.clone(),
                dry_run,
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
        tokio::spawn(updater::run_auto_updater(control_url, updater_handle));
    }

    tokio::spawn(run_device_token_refresher(Arc::clone(&manager)));

    let enabled_profiles: Vec<DeviceConfig> = multi
        .networks
        .into_iter()
        .filter(|p| p.enabled)
        .map(|p| p.config)
        .collect();
    if !enabled_profiles.is_empty() {
        for cfg in enabled_profiles {
            spawn_network_slot(
                cfg,
                &manager,
                &dns_states,
                Arc::clone(&attest_hub),
                moved_tx.clone(),
                dns_addr.clone(),
                dry_run,
            )
            .await;
        }
    } else {
        println!(
            "No device config found at {} — run `wirebeam up` to connect.",
            cfg_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = ipc::current_euid();
        let sock_file = std::path::Path::new(&sock_path);
        if let Some(parent) = sock_file.parent() {
            if parent != std::path::Path::new("/tmp") {
                std::fs::create_dir_all(parent)?;
                let dir_mode = if parent == std::path::Path::new("/var/run/wirebeam") {
                    0o755
                } else {
                    0o700
                };
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(dir_mode));
            }
        }
        let _ = std::fs::remove_file(&sock_path);
        let listener = tokio::net::UnixListener::bind(&sock_path)?;
        let sock_mode = if euid == 0 { 0o666 } else { 0o600 };
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(sock_mode));
        let mut cfg_owner_uid = std::fs::metadata(DeviceConfig::default_dir())
            .map(|m| m.uid())
            .ok();
        println!(
            "wirebeam-daemon v{} listening on {} (TUN driver: {}, dry_run: {})",
            wirebeam_core::VERSION,
            sock_path,
            tun_device::platform_driver(),
            dry_run
        );
        loop {
            let (stream, _) = listener.accept().await?;
            if euid == 0 && cfg_owner_uid.is_none() {
                cfg_owner_uid = std::fs::metadata(DeviceConfig::default_dir())
                    .map(|m| m.uid())
                    .ok();
            }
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
            tokio::spawn(handle_ipc_stream(
                stream,
                Arc::clone(&manager),
                Arc::clone(&dns_states),
                Arc::clone(&attest_hub),
                moved_tx.clone(),
                dns_addr.clone(),
                dry_run,
                None,
            ));
        }
    }

    #[cfg(not(unix))]
    {
        let _ = sock_path;
        let ipc_token = ipc::generate_ipc_token();
        if let Err(e) = ipc::write_ipc_token(&ipc_token) {
            eprintln!("Warning: could not persist Windows IPC token ({e})");
        }
        let ipc_addr = std::env::var("WIREBEAM_IPC_ADDR").unwrap_or_else(|_| "127.0.0.1:41821".into());
        let listener = tokio::net::TcpListener::bind(&ipc_addr).await?;
        println!(
            "wirebeam-daemon v{} listening on {} (TUN driver: {}, dry_run: {}, token_auth: true)",
            wirebeam_core::VERSION,
            ipc_addr,
            tun_device::platform_driver(),
            dry_run
        );
        loop {
            let (stream, _) = listener.accept().await?;
            tokio::spawn(handle_ipc_stream(
                stream,
                Arc::clone(&manager),
                Arc::clone(&dns_states),
                Arc::clone(&attest_hub),
                moved_tx.clone(),
                dns_addr.clone(),
                dry_run,
                Some(ipc_token.clone()),
            ));
        }
    }
}
