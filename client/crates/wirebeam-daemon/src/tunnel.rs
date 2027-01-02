use crate::routes::{cidr_contains, parse_ipv4_cidr};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{redirect::Policy, Method};
use serde_json::json;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock, Semaphore};
use wirebeam_core::control::{
    base64_decode, base64_encode, ControlCommand, TunnelHttpRequestPayload, TunnelInboundEvent,
};
use wirebeam_core::filter::{evaluate_rules_with_default, PacketMeta};
use wirebeam_core::state::{MeshState, Protocol, RuleAction};
#[cfg(test)]
use wirebeam_core::state::{AccessRule, PeerInfo};

const MAX_REQUEST_BODY_BYTES: usize = 10 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 15 * 1024 * 1024;
const MAX_TOTAL_INFLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
const WS_CHUNK_BYTES: usize = 256 * 1024;
const MAX_PENDING_REQUESTS: usize = 32;
const MAX_CONCURRENT_TUNNEL_REQUESTS: usize = 32;
const PENDING_TTL: Duration = Duration::from_secs(30);
const PENDING_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

struct ByteBudget {
    used: AtomicUsize,
    max: usize,
}

struct ByteBudgetGuard {
    budget: Arc<ByteBudget>,
    reserved: usize,
}

impl ByteBudget {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
            max,
        })
    }

    fn try_reserve(self: &Arc<Self>, bytes: usize) -> Result<ByteBudgetGuard, &'static str> {
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            let next = cur
                .checked_add(bytes)
                .filter(|&v| v <= self.max)
                .ok_or("global tunnel memory budget exceeded")?;
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Relaxed)
            {
                Ok(_) => {
                    return Ok(ByteBudgetGuard {
                        budget: Arc::clone(self),
                        reserved: bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl ByteBudgetGuard {
    fn try_grow(&mut self, additional: usize) -> Result<(), &'static str> {
        let mut cur = self.budget.used.load(Ordering::Relaxed);
        loop {
            let next = cur
                .checked_add(additional)
                .filter(|&v| v <= self.budget.max)
                .ok_or("global tunnel memory budget exceeded")?;
            match self.budget.used.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.reserved += additional;
                    return Ok(());
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ByteBudgetGuard {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.budget.used.fetch_sub(self.reserved, Ordering::SeqCst);
        }
    }
}

struct PendingReq {
    req: TunnelHttpRequestPayload,
    body: Vec<u8>,
    budget_guard: ByteBudgetGuard,
    next_seq: u32,
    last_chunk_at: Instant,
}

#[derive(Clone)]
struct TunnelClients {
    normal: reqwest::Client,
    loopback_insecure: reqwest::Client,
}

impl TunnelClients {
    fn build() -> Result<Self, reqwest::Error> {
        let normal = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(25))
            .build()?;
        let loopback_insecure = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(25))
            .danger_accept_invalid_certs(true)
            .build()?;
        Ok(Self {
            normal,
            loopback_insecure,
        })
    }

    fn client_for(&self, scheme: &str, host: &str) -> &reqwest::Client {
        let is_loopback = host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost");
        if scheme == "https" && is_loopback {
            &self.loopback_insecure
        } else {
            &self.normal
        }
    }
}

pub fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

fn parse_peer_ipv4(cidr: &str) -> Option<Ipv4Addr> {
    cidr.split('/').next()?.trim().parse::<Ipv4Addr>().ok()
}

/// Validates a tunnel target strictly against loopback (`127.0.0.1`/`localhost`) or an
/// approved mesh peer's exact IPv4 address within the actual configured CIDR prefix and ACLs.
pub fn validate_local_target_checked(
    scheme: &str,
    host: &str,
    port: u16,
    mesh_cidr: &str,
    state: &MeshState,
) -> Result<(), String> {
    if scheme != "http" && scheme != "https" {
        return Err(format!("Unsupported tunnel target scheme: {scheme}"));
    }
    if port == 0 {
        return Err("Tunnel target port must be between 1 and 65535.".to_string());
    }
    let h = host.trim();
    if h == "127.0.0.1" || h.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
        let o = ip.octets();
        if o[0] == 169 && o[1] == 254 {
            return Err("Refusing link-local/metadata target address.".to_string());
        }
        if o[0] == 0 {
            return Err("Refusing unspecified target address.".to_string());
        }
        let Some((mesh_net, mesh_prefix)) = parse_ipv4_cidr(mesh_cidr) else {
            return Err("Refusing non-loopback target: invalid mesh CIDR prefix.".to_string());
        };
        if !cidr_contains(mesh_net, mesh_prefix, ip) {
            return Err(format!(
                "Refusing tunnel target host '{h}': outside mesh CIDR {mesh_net}/{mesh_prefix}."
            ));
        }
        let Some(peer) = state
            .peers
            .iter()
            .find(|p| p.approved && parse_peer_ipv4(&p.ipv4_cidr) == Some(ip))
        else {
            return Err(format!(
                "Refusing tunnel target host '{h}': not an approved mesh peer IP."
            ));
        };
        let allowed = evaluate_rules_with_default(
            &state.rules,
            &PacketMeta {
                src_tags: &state.self_tags,
                dst_tags: &peer.tags,
                protocol: Protocol::Tcp,
                dst_port: Some(port),
            },
            &state.default_action,
        ) == RuleAction::Allow;
        if !allowed {
            return Err(format!(
                "Refusing tunnel target host '{h}:{port}': denied by network ACL rules."
            ));
        }
        return Ok(());
    }
    Err(format!(
        "Refusing tunnel target host '{h}': must be 127.0.0.1, localhost, or an approved mesh peer IP."
    ))
}

async fn send_error(
    cmd_tx: &mpsc::Sender<ControlCommand>,
    req_id: &str,
    status: u16,
    message: &str,
) {
    let _ = cmd_tx
        .send(ControlCommand::SendRawEnvelope {
            msg_type: "tunnel.http_response_error".to_string(),
            id: req_id.to_string(),
            payload: json!({
                "req_id": req_id,
                "status": status,
                "message": message,
            }),
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn proxy_single_request(
    req: TunnelHttpRequestPayload,
    body: Vec<u8>,
    body_budget: ByteBudgetGuard,
    budget: Arc<ByteBudget>,
    cmd_tx: mpsc::Sender<ControlCommand>,
    state: Arc<RwLock<MeshState>>,
    clients: TunnelClients,
    mesh_cidr: String,
) {
    let target_check = {
        let s = state.read().await;
        validate_local_target_checked(
            &req.target_scheme,
            &req.target_host,
            req.target_port,
            &mesh_cidr,
            &s,
        )
    };
    if let Err(err) = target_check {
        send_error(&cmd_tx, &req.req_id, 403, &err).await;
        return;
    }

    let client = clients.client_for(&req.target_scheme, &req.target_host);

    let method = match Method::from_bytes(req.method.as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            send_error(&cmd_tx, &req.req_id, 400, "Invalid HTTP method.").await;
            return;
        }
    };

    let safe_path = if req.path.starts_with('/') {
        req.path.clone()
    } else {
        format!("/{}", req.path)
    };
    let url = format!("{}://{}:{}{}", req.target_scheme, req.target_host, req.target_port, safe_path);

    let mut hdr_map = HeaderMap::new();
    for (k, v) in &req.headers {
        if is_hop_by_hop_header(k) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            hdr_map.append(hn, hv);
        }
    }

    let mut builder = client.request(method, &url).headers(hdr_map);
    if !body.is_empty() {
        builder = builder.body(body);
    }

    let send_res = builder.send().await;
    drop(body_budget);
    let mut resp = match send_res {
        Ok(r) => r,
        Err(e) => {
            let status = if e.is_timeout() { 504 } else { 502 };
            send_error(&cmd_tx, &req.req_id, status, &format!("Upstream error: {e}")).await;
            return;
        }
    };

    let status = resp.status().as_u16();
    let mut out_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in resp.headers().iter() {
        let name = k.as_str();
        if is_hop_by_hop_header(name) {
            continue;
        }
        if let Ok(val) = v.to_str() {
            out_headers.push((name.to_string(), val.to_string()));
        }
    }

    if let Some(cl) = resp.content_length() {
        if cl > MAX_RESPONSE_BODY_BYTES as u64 {
            send_error(&cmd_tx, &req.req_id, 502, "Response exceeded 15 MB tunnel limit.").await;
            return;
        }
    }

    let mut resp_budget = match budget.try_reserve(0) {
        Ok(g) => g,
        Err(e) => {
            send_error(&cmd_tx, &req.req_id, 503, e).await;
            return;
        }
    };
    let mut bytes = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                    send_error(&cmd_tx, &req.req_id, 502, "Response exceeded 15 MB tunnel limit.").await;
                    return;
                }
                if let Err(e) = resp_budget.try_grow(chunk.len()) {
                    send_error(&cmd_tx, &req.req_id, 503, e).await;
                    return;
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                send_error(&cmd_tx, &req.req_id, 502, &format!("Failed reading upstream body: {e}")).await;
                return;
            }
        }
    }

    if cmd_tx
        .send(ControlCommand::SendRawEnvelope {
            msg_type: "tunnel.http_response_start".to_string(),
            id: req.req_id.clone(),
            payload: json!({
                "req_id": req.req_id,
                "status": status,
                "headers": out_headers,
            }),
        })
        .await
        .is_err()
    {
        return;
    }

    if bytes.is_empty() {
        let _ = cmd_tx
            .send(ControlCommand::SendRawEnvelope {
                msg_type: "tunnel.http_response_chunk".to_string(),
                id: req.req_id.clone(),
                payload: json!({
                    "req_id": req.req_id,
                    "seq": 0,
                    "data_b64": "",
                    "done": true,
                }),
            })
            .await;
        return;
    }

    let total = bytes.len();
    let mut offset = 0usize;
    let mut seq = 0u32;
    while offset < total {
        let end = (offset + WS_CHUNK_BYTES).min(total);
        let done = end >= total;
        let encoded = base64_encode(&bytes[offset..end]);
        if cmd_tx
            .send(ControlCommand::SendRawEnvelope {
                msg_type: "tunnel.http_response_chunk".to_string(),
                id: req.req_id.clone(),
                payload: json!({
                    "req_id": req.req_id,
                    "seq": seq,
                    "data_b64": encoded,
                    "done": done,
                }),
            })
            .await
            .is_err()
        {
            return;
        }
        offset = end;
        seq += 1;
    }
}

async fn evict_expired_pending(
    pending: &mut HashMap<String, PendingReq>,
    cmd_tx: &mpsc::Sender<ControlCommand>,
    now: Instant,
    ttl: Duration,
) -> usize {
    let expired: Vec<String> = pending
        .iter()
        .filter(|(_, entry)| now.duration_since(entry.last_chunk_at) >= ttl)
        .map(|(k, _)| k.clone())
        .collect();
    let count = expired.len();
    for req_id in expired {
        pending.remove(&req_id);
        send_error(cmd_tx, &req_id, 408, "Timed out waiting for request body chunks.").await;
    }
    count
}

#[allow(clippy::too_many_arguments)]
fn spawn_proxy_with_limit(
    semaphore: &Arc<Semaphore>,
    req: TunnelHttpRequestPayload,
    body: Vec<u8>,
    body_budget: ByteBudgetGuard,
    budget: Arc<ByteBudget>,
    cmd_tx: mpsc::Sender<ControlCommand>,
    state: Arc<RwLock<MeshState>>,
    clients: TunnelClients,
    mesh_cidr: String,
) {
    let Ok(permit) = Arc::clone(semaphore).try_acquire_owned() else {
        let tx = cmd_tx;
        let rid = req.req_id;
        tokio::spawn(async move {
            send_error(&tx, &rid, 503, "Too many concurrent tunnel requests.").await;
        });
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        proxy_single_request(req, body, body_budget, budget, cmd_tx, state, clients, mesh_cidr).await;
    });
}

pub async fn run_tunnel_worker(
    mut rx: mpsc::Receiver<TunnelInboundEvent>,
    cmd_tx: mpsc::Sender<ControlCommand>,
    state: Arc<RwLock<MeshState>>,
    mesh_cidr: String,
) {
    let clients = match TunnelClients::build() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Tunnel worker failed to initialize HTTP clients: {e}");
            return;
        }
    };
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_TUNNEL_REQUESTS));
    let budget = ByteBudget::new(MAX_TOTAL_INFLIGHT_BODY_BYTES);
    let mut pending: HashMap<String, PendingReq> = HashMap::new();
    let mut sweep = tokio::time::interval(PENDING_SWEEP_INTERVAL);

    loop {
        tokio::select! {
            _ = sweep.tick() => {
                if !pending.is_empty() {
                    let _ = evict_expired_pending(&mut pending, &cmd_tx, Instant::now(), PENDING_TTL).await;
                }
            }
            ev_opt = rx.recv() => {
                let Some(ev) = ev_opt else {
                    break;
                };
                match ev {
                    TunnelInboundEvent::Request(req) => {
                        if req.body_chunks_following {
                            if pending.contains_key(&req.req_id) {
                                send_error(&cmd_tx, &req.req_id, 409, "Duplicate in-flight tunnel request ID.").await;
                                continue;
                            }
                            if pending.len() >= MAX_PENDING_REQUESTS {
                                send_error(&cmd_tx, &req.req_id, 503, "Too many pending chunked tunnel requests.").await;
                                continue;
                            }
                            let Ok(guard) = budget.try_reserve(0) else {
                                send_error(&cmd_tx, &req.req_id, 503, "Global tunnel memory budget exceeded.").await;
                                continue;
                            };
                            pending.insert(
                                req.req_id.clone(),
                                PendingReq {
                                    req,
                                    body: Vec::new(),
                                    budget_guard: guard,
                                    next_seq: 0,
                                    last_chunk_at: Instant::now(),
                                },
                            );
                        } else {
                            let body = match base64_decode(&req.body_b64) {
                                Ok(b) if b.len() <= MAX_REQUEST_BODY_BYTES => b,
                                Ok(_) => {
                                    send_error(&cmd_tx, &req.req_id, 413, "Request body exceeded 10 MB limit.").await;
                                    continue;
                                }
                                Err(_) => {
                                    send_error(&cmd_tx, &req.req_id, 400, "Invalid request body encoding.").await;
                                    continue;
                                }
                            };
                            let body_budget = match budget.try_reserve(body.len()) {
                                Ok(g) => g,
                                Err(e) => {
                                    send_error(&cmd_tx, &req.req_id, 503, e).await;
                                    continue;
                                }
                            };
                            spawn_proxy_with_limit(
                                &semaphore,
                                req,
                                body,
                                body_budget,
                                Arc::clone(&budget),
                                cmd_tx.clone(),
                                Arc::clone(&state),
                                clients.clone(),
                                mesh_cidr.clone(),
                            );
                        }
                    }
                    TunnelInboundEvent::Chunk(chunk) => {
                        let Some(entry) = pending.get_mut(&chunk.req_id) else {
                            continue;
                        };
                        if chunk.seq != entry.next_seq {
                            pending.remove(&chunk.req_id);
                            send_error(&cmd_tx, &chunk.req_id, 400, "Out-of-order or duplicate request chunk.").await;
                            continue;
                        }
                        let decoded = match base64_decode(&chunk.data_b64) {
                            Ok(b) => b,
                            Err(_) => {
                                pending.remove(&chunk.req_id);
                                send_error(&cmd_tx, &chunk.req_id, 400, "Invalid request chunk encoding.").await;
                                continue;
                            }
                        };
                        if entry.body.len().saturating_add(decoded.len()) > MAX_REQUEST_BODY_BYTES {
                            pending.remove(&chunk.req_id);
                            send_error(&cmd_tx, &chunk.req_id, 413, "Request body exceeded 10 MB limit.").await;
                            continue;
                        }
                        if let Err(e) = entry.budget_guard.try_grow(decoded.len()) {
                            pending.remove(&chunk.req_id);
                            send_error(&cmd_tx, &chunk.req_id, 503, e).await;
                            continue;
                        }
                        entry.next_seq = entry.next_seq.saturating_add(1);
                        entry.last_chunk_at = Instant::now();
                        entry.body.extend_from_slice(&decoded);
                        if chunk.done {
                            if let Some(finished) = pending.remove(&chunk.req_id) {
                                spawn_proxy_with_limit(
                                    &semaphore,
                                    finished.req,
                                    finished.body,
                                    finished.budget_guard,
                                    Arc::clone(&budget),
                                    cmd_tx.clone(),
                                    Arc::clone(&state),
                                    clients.clone(),
                                    mesh_cidr.clone(),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wirebeam_core::control::TunnelHttpReqChunkPayload;
    use wirebeam_core::state::NatType;

    fn mk_peer(id: &str, ip: &str, approved: bool, tags: Vec<&str>) -> PeerInfo {
        PeerInfo {
            id: id.into(),
            name: id.into(),
            wg_public_key: String::new(),
            ipv4_cidr: format!("{ip}/32"),
            tags: tags.into_iter().map(String::from).collect(),
            endpoints: vec![],
            nat_type: NatType::Cone,
            online: true,
            approved,
            is_exit_node: false,
            egress_ip: None,
        }
    }

    #[test]
    fn validates_local_and_mesh_targets() {
        let peers = vec![
            mk_peer("p1", "10.13.0.9", true, vec!["web"]),
            mk_peer("p2", "10.13.0.10", false, vec!["web"]),
            mk_peer("p3", "10.13.5.9", true, vec!["web"]),
        ];
        let rules = vec![AccessRule {
            id: "deny_9090".into(),
            src_tag: "*".into(),
            dst_tag: "web".into(),
            protocol: Protocol::Tcp,
            port_range: "9090".into(),
            action: RuleAction::Deny,
            priority: 1,
            enabled: true,
        }];

        let mesh = MeshState {
            peers,
            rules,
            default_action: RuleAction::Allow,
            ..Default::default()
        };

        assert!(validate_local_target_checked("http", "127.0.0.1", 3000, "10.13.0.0/24", &mesh).is_ok());
        assert!(validate_local_target_checked("https", "localhost", 8443, "10.13.0.0/24", &mesh).is_ok());
        assert!(validate_local_target_checked("http", "10.13.0.9", 8080, "10.13.0.0/24", &mesh).is_ok());

        // Non-peer IP inside /24 rejected
        assert!(validate_local_target_checked("http", "10.13.0.42", 8080, "10.13.0.0/24", &mesh).is_err());
        // Approved peer outside actual /24 (even inside same /16!) rejected
        assert!(validate_local_target_checked("http", "10.13.5.9", 8080, "10.13.0.0/24", &mesh).is_err());
        // Unapproved peer rejected
        assert!(validate_local_target_checked("http", "10.13.0.10", 8080, "10.13.0.0/24", &mesh).is_err());
        // ACL-denied port rejected
        assert!(validate_local_target_checked("http", "10.13.0.9", 9090, "10.13.0.0/24", &mesh).is_err());
        // Metadata, public, unspecified, port 0, non-http rejected
        assert!(validate_local_target_checked("http", "169.254.169.254", 80, "10.13.0.0/24", &mesh).is_err());
        assert!(validate_local_target_checked("http", "8.8.8.8", 80, "10.13.0.0/24", &mesh).is_err());
        assert!(validate_local_target_checked("http", "0.0.0.0", 80, "10.13.0.0/24", &mesh).is_err());
        assert!(validate_local_target_checked("http", "127.0.0.1", 0, "10.13.0.0/24", &mesh).is_err());
        assert!(validate_local_target_checked("ftp", "127.0.0.1", 21, "10.13.0.0/24", &mesh).is_err());
    }

    #[test]
    fn filters_hop_by_hop_headers() {
        assert!(is_hop_by_hop_header("Connection"));
        assert!(is_hop_by_hop_header("transfer-encoding"));
        assert!(is_hop_by_hop_header("Host"));
        assert!(is_hop_by_hop_header("Content-Length"));
        assert!(!is_hop_by_hop_header("Content-Type"));
        assert!(!is_hop_by_hop_header("X-Wirebeam-User"));
    }

    #[tokio::test]
    async fn pending_ttl_and_chunk_seq_and_cap_enforced() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let mut pending = HashMap::new();
        let old = Instant::now() - Duration::from_secs(60);
        let mk_req = |id: &str| TunnelHttpRequestPayload {
            req_id: id.into(),
            tunnel_id: "t1".into(),
            target_scheme: "http".into(),
            target_host: "127.0.0.1".into(),
            target_port: 80,
            method: "POST".into(),
            path: "/".into(),
            headers: vec![],
            body_b64: String::new(),
            body_chunks_following: true,
        };
        let budget = ByteBudget::new(MAX_TOTAL_INFLIGHT_BODY_BYTES);
        pending.insert(
            "stale".into(),
            PendingReq {
                req: mk_req("stale"),
                body: vec![1, 2, 3],
                budget_guard: budget.try_reserve(3).unwrap(),
                next_seq: 1,
                last_chunk_at: old,
            },
        );
        let evicted = evict_expired_pending(&mut pending, &cmd_tx, Instant::now(), PENDING_TTL).await;
        assert_eq!(evicted, 1);
        assert!(pending.is_empty());
        assert_eq!(budget.used.load(Ordering::SeqCst), 0);
        match cmd_rx.recv().await.unwrap() {
            ControlCommand::SendRawEnvelope { msg_type, payload, .. } => {
                assert_eq!(msg_type, "tunnel.http_response_error");
                assert_eq!(payload["status"], 408);
            }
            _ => panic!("expected timeout error"),
        }

        // Out-of-order chunk seq rejected by run_tunnel_worker
        let (tx, rx) = mpsc::channel(16);
        let st = Arc::new(RwLock::new(MeshState::default()));
        let worker = tokio::spawn(run_tunnel_worker(rx, cmd_tx.clone(), st, "10.13.0.0/24".into()));
        tx.send(TunnelInboundEvent::Request(mk_req("seq_bad"))).await.unwrap();
        tx.send(TunnelInboundEvent::Chunk(TunnelHttpReqChunkPayload {
            req_id: "seq_bad".into(),
            seq: 2,
            data_b64: base64_encode(b"hi"),
            done: true,
        }))
        .await
        .unwrap();
        match tokio::time::timeout(Duration::from_secs(2), cmd_rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            ControlCommand::SendRawEnvelope { msg_type, payload, .. } => {
                assert_eq!(msg_type, "tunnel.http_response_error");
                assert_eq!(payload["status"], 400);
            }
            _ => panic!("expected seq error"),
        }
        drop(tx);
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn proxies_loopback_http_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req_text.starts_with("GET /hello?a=1 HTTP/1.1"));
            let body = "hello from local";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let state = Arc::new(RwLock::new(MeshState {
            self_ipv4: "10.13.0.2/16".to_string(),
            ..Default::default()
        }));

        let req = TunnelHttpRequestPayload {
            req_id: "treq_test1".to_string(),
            tunnel_id: "tun_1".to_string(),
            target_scheme: "http".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: port,
            method: "GET".to_string(),
            path: "/hello?a=1".to_string(),
            headers: vec![("accept".to_string(), "text/plain".to_string())],
            body_b64: String::new(),
            body_chunks_following: false,
        };

        let budget = ByteBudget::new(MAX_TOTAL_INFLIGHT_BODY_BYTES);
        let req_budget = budget.try_reserve(0).unwrap();
        proxy_single_request(
            req,
            Vec::new(),
            req_budget,
            Arc::clone(&budget),
            cmd_tx,
            state,
            TunnelClients::build().unwrap(),
            "10.13.0.0/16".to_string(),
        )
        .await;
        assert_eq!(budget.used.load(Ordering::SeqCst), 0);
        server.await.unwrap();

        match cmd_rx.recv().await.unwrap() {
            ControlCommand::SendRawEnvelope { msg_type, payload, .. } => {
                assert_eq!(msg_type, "tunnel.http_response_start");
                assert_eq!(payload["status"], 200);
            }
            _ => panic!("expected response_start"),
        }
        match cmd_rx.recv().await.unwrap() {
            ControlCommand::SendRawEnvelope { msg_type, payload, .. } => {
                assert_eq!(msg_type, "tunnel.http_response_chunk");
                assert_eq!(payload["done"], true);
                let data = base64_decode(payload["data_b64"].as_str().unwrap()).unwrap();
                assert_eq!(std::str::from_utf8(&data).unwrap(), "hello from local");
            }
            _ => panic!("expected response_chunk"),
        }
    }

    #[tokio::test]
    async fn rejects_oversized_upstream_response_without_buffering_all() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let claimed = MAX_RESPONSE_BODY_BYTES + 1024;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {claimed}\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let state = Arc::new(RwLock::new(MeshState::default()));
        let req = TunnelHttpRequestPayload {
            req_id: "treq_big".into(),
            tunnel_id: "tun_1".into(),
            target_scheme: "http".into(),
            target_host: "127.0.0.1".into(),
            target_port: port,
            method: "GET".into(),
            path: "/huge".into(),
            headers: vec![],
            body_b64: String::new(),
            body_chunks_following: false,
        };
        let budget = ByteBudget::new(MAX_TOTAL_INFLIGHT_BODY_BYTES);
        let req_budget = budget.try_reserve(0).unwrap();
        proxy_single_request(
            req,
            Vec::new(),
            req_budget,
            budget,
            cmd_tx,
            state,
            TunnelClients::build().unwrap(),
            "10.13.0.0/24".into(),
        )
        .await;
        server.await.unwrap();

        match cmd_rx.recv().await.unwrap() {
            ControlCommand::SendRawEnvelope { msg_type, payload, .. } => {
                assert_eq!(msg_type, "tunnel.http_response_error");
                assert_eq!(payload["status"], 502);
            }
            _ => panic!("expected 502 error"),
        }
    }

    #[test]
    fn byte_budget_caps_global_usage_and_releases_on_drop() {
        let budget = ByteBudget::new(10);
        let mut g1 = budget.try_reserve(6).unwrap();
        assert!(budget.try_reserve(5).is_err());
        assert!(g1.try_grow(5).is_err());
        g1.try_grow(4).unwrap();
        assert_eq!(budget.used.load(Ordering::SeqCst), 10);
        assert!(budget.try_reserve(1).is_err());
        drop(g1);
        assert_eq!(budget.used.load(Ordering::SeqCst), 0);
        assert!(budget.try_reserve(10).is_ok());
    }
}
