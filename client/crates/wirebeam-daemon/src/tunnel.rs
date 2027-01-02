use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{redirect::Policy, Method};
use serde_json::json;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};
use wirebeam_core::control::{
    base64_decode, base64_encode, ControlCommand, TunnelHttpRequestPayload, TunnelInboundEvent,
};
use wirebeam_core::state::MeshState;

const MAX_REQUEST_BODY_BYTES: usize = 10 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 15 * 1024 * 1024;
const WS_CHUNK_BYTES: usize = 256 * 1024;

struct PendingReq {
    req: TunnelHttpRequestPayload,
    body: Vec<u8>,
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

fn parse_mesh_prefix_octets(mesh_self_ip: &str) -> Option<[u8; 2]> {
    let ip_part = mesh_self_ip.split('/').next()?.trim();
    let ip: Ipv4Addr = ip_part.parse().ok()?;
    let o = ip.octets();
    Some([o[0], o[1]])
}

pub fn validate_local_target(
    scheme: &str,
    host: &str,
    port: u16,
    mesh_self_ip: &str,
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
        if let Some(prefix) = parse_mesh_prefix_octets(mesh_self_ip) {
            if o[0] == prefix[0] && o[1] == prefix[1] {
                return Ok(());
            }
        }
    }
    Err(format!(
        "Refusing tunnel target host '{h}': must be 127.0.0.1, localhost, or a mesh peer IP."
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

async fn proxy_single_request(
    req: TunnelHttpRequestPayload,
    body: Vec<u8>,
    cmd_tx: mpsc::Sender<ControlCommand>,
    state: Arc<RwLock<MeshState>>,
) {
    let mesh_self_ip = { state.read().await.self_ipv4.clone() };
    if let Err(err) = validate_local_target(&req.target_scheme, &req.target_host, req.target_port, &mesh_self_ip) {
        send_error(&cmd_tx, &req.req_id, 403, &err).await;
        return;
    }

    let is_loopback = req.target_host == "127.0.0.1" || req.target_host.eq_ignore_ascii_case("localhost");
    let mut client_builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(25));
    if req.target_scheme == "https" && is_loopback {
        client_builder = client_builder.danger_accept_invalid_certs(true);
    }
    let client = match client_builder.build() {
        Ok(c) => c,
        Err(e) => {
            send_error(&cmd_tx, &req.req_id, 502, &format!("HTTP client error: {e}")).await;
            return;
        }
    };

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

    let resp = match builder.send().await {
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

    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            send_error(&cmd_tx, &req.req_id, 502, &format!("Failed reading upstream body: {e}")).await;
            return;
        }
    };

    if bytes.len() > MAX_RESPONSE_BODY_BYTES {
        send_error(&cmd_tx, &req.req_id, 502, "Response exceeded 15 MB tunnel limit.").await;
        return;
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

pub async fn run_tunnel_worker(
    mut rx: mpsc::Receiver<TunnelInboundEvent>,
    cmd_tx: mpsc::Sender<ControlCommand>,
    state: Arc<RwLock<MeshState>>,
) {
    let mut pending: HashMap<String, PendingReq> = HashMap::new();

    while let Some(ev) = rx.recv().await {
        match ev {
            TunnelInboundEvent::Request(req) => {
                if req.body_chunks_following {
                    pending.insert(
                        req.req_id.clone(),
                        PendingReq {
                            req,
                            body: Vec::new(),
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
                    let tx = cmd_tx.clone();
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        proxy_single_request(req, body, tx, st).await;
                    });
                }
            }
            TunnelInboundEvent::Chunk(chunk) => {
                let Some(entry) = pending.get_mut(&chunk.req_id) else {
                    continue;
                };
                let decoded = match base64_decode(&chunk.data_b64) {
                    Ok(b) => b,
                    Err(_) => {
                        pending.remove(&chunk.req_id);
                        send_error(&cmd_tx, &chunk.req_id, 400, "Invalid request chunk encoding.").await;
                        continue;
                    }
                };
                if entry.body.len() + decoded.len() > MAX_REQUEST_BODY_BYTES {
                    pending.remove(&chunk.req_id);
                    send_error(&cmd_tx, &chunk.req_id, 413, "Request body exceeded 10 MB limit.").await;
                    continue;
                }
                entry.body.extend_from_slice(&decoded);
                if chunk.done {
                    if let Some(finished) = pending.remove(&chunk.req_id) {
                        let tx = cmd_tx.clone();
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            proxy_single_request(finished.req, finished.body, tx, st).await;
                        });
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

    #[test]
    fn validates_local_and_mesh_targets() {
        assert!(validate_local_target("http", "127.0.0.1", 3000, "10.13.0.2/16").is_ok());
        assert!(validate_local_target("https", "localhost", 8443, "10.13.0.2/16").is_ok());
        assert!(validate_local_target("http", "10.13.5.9", 8080, "10.13.0.2/16").is_ok());

        assert!(validate_local_target("http", "169.254.169.254", 80, "10.13.0.2/16").is_err());
        assert!(validate_local_target("http", "8.8.8.8", 80, "10.13.0.2/16").is_err());
        assert!(validate_local_target("http", "0.0.0.0", 80, "10.13.0.2/16").is_err());
        assert!(validate_local_target("http", "127.0.0.1", 0, "10.13.0.2/16").is_err());
        assert!(validate_local_target("ftp", "127.0.0.1", 21, "10.13.0.2/16").is_err());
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

        proxy_single_request(req, Vec::new(), cmd_tx, state).await;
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
}
