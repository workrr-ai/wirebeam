// Local-only device attestation HTTP server for Wirebeam OIDC ("Sign in with Wirebeam").
// Listens on 127.0.0.1:41823 (override via WIREBEAM_ATTEST_ADDR) and ONLY accepts requests
// whose Origin matches this daemon's configured control-plane origin.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use wirebeam_core::config::DeviceConfig;
use wirebeam_core::control::{AttestResponsePayload, ControlCommand};

pub const DEFAULT_ATTEST_ADDR: &str = "127.0.0.1:41823";
const MAX_REQUEST_BYTES: usize = 32 * 1024;
const ATTEST_FIRST_TIMEOUT: Duration = Duration::from_secs(3);
const ATTEST_RETRY_TIMEOUT: Duration = Duration::from_secs(5);

async fn request_attestation_with_timeouts(
    cmd_tx: &mpsc::Sender<ControlCommand>,
    pending: &PendingMap,
    challenge: &str,
    first_timeout: Duration,
    retry_timeout: Duration,
) -> Result<AttestResponsePayload, &'static str> {
    let (tx, rx) = oneshot::channel();
    {
        let mut map = pending.lock().await;
        map.insert(challenge.to_string(), tx);
    }
    if cmd_tx
        .send(ControlCommand::RequestAttestation {
            challenge: challenge.to_string(),
        })
        .await
        .is_err()
    {
        let mut map = pending.lock().await;
        map.remove(challenge);
        return Err("not_connected");
    }

    if let Ok(Ok(resp)) = tokio::time::timeout(first_timeout, rx).await {
        return Ok(resp);
    }

    // First attempt timed out or dropped; force a fresh WS reconnect and retry once.
    if cmd_tx.send(ControlCommand::ForceReconnect).await.is_err() {
        let mut map = pending.lock().await;
        map.remove(challenge);
        return Err("not_connected");
    }
    let (tx2, rx2) = oneshot::channel();
    {
        let mut map = pending.lock().await;
        map.insert(challenge.to_string(), tx2);
    }
    if cmd_tx
        .send(ControlCommand::RequestAttestation {
            challenge: challenge.to_string(),
        })
        .await
        .is_err()
    {
        let mut map = pending.lock().await;
        map.remove(challenge);
        return Err("not_connected");
    }

    match tokio::time::timeout(retry_timeout, rx2).await {
        Ok(Ok(resp)) => Ok(resp),
        _ => {
            let mut map = pending.lock().await;
            map.remove(challenge);
            Err("timeout_or_disconnected")
        }
    }
}

async fn request_attestation_with_retry(
    cmd_tx: &mpsc::Sender<ControlCommand>,
    pending: &PendingMap,
    challenge: &str,
) -> Result<AttestResponsePayload, &'static str> {
    request_attestation_with_timeouts(
        cmd_tx,
        pending,
        challenge,
        ATTEST_FIRST_TIMEOUT,
        ATTEST_RETRY_TIMEOUT,
    )
    .await
}

pub type PendingMap = Arc<Mutex<HashMap<String, oneshot::Sender<AttestResponsePayload>>>>;

pub struct ActiveAttest {
    pub control_plane_url: String,
    pub cmd_tx: mpsc::Sender<ControlCommand>,
    pub pending: PendingMap,
}

pub type AttestHub = Arc<RwLock<HashMap<String, ActiveAttest>>>;

pub fn new_attest_hub() -> AttestHub {
    Arc::new(RwLock::new(HashMap::new()))
}

async fn resolve_active_attest(
    hub: &AttestHub,
    network_id: Option<&str>,
) -> Option<(String, mpsc::Sender<ControlCommand>, PendingMap)> {
    let guard = hub.read().await;
    let entry = match network_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(nid) => guard.get(nid),
        None => guard.values().next(),
    };
    entry.map(|a| (a.control_plane_url.clone(), a.cmd_tx.clone(), Arc::clone(&a.pending)))
}

async fn any_control_plane_url(hub: &AttestHub) -> Option<String> {
    let guard = hub.read().await;
    guard.values().next().map(|a| a.control_plane_url.clone())
}

pub fn spawn_attest_dispatcher(
    mut attest_rx: mpsc::Receiver<AttestResponsePayload>,
) -> (PendingMap, tokio::task::JoinHandle<()>) {
    let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let pending_rx = Arc::clone(&pending);
    let dispatcher = tokio::spawn(async move {
        while let Some(resp) = attest_rx.recv().await {
            let tx = {
                let mut map = pending_rx.lock().await;
                map.remove(&resp.challenge)
            };
            if let Some(sender) = tx {
                let _ = sender.send(resp);
            }
        }
    });
    (pending, dispatcher)
}

/// Extracts scheme + host (+ optional port) from a URL string, lowercased.
pub fn extract_origin(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let scheme_end = trimmed.find("://")?;
    let scheme = trimmed[..scheme_end].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = &trimmed[scheme_end + 3..];
    let authority_end = rest.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
    let authority = rest[..authority_end].to_ascii_lowercase();
    if authority.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

fn is_loopback_origin(origin: &str) -> bool {
    let host_part = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or("");
    let host = if let Some(rest) = host_part.strip_prefix('[') {
        rest.find(']').map(|i| &rest[..i]).unwrap_or(rest)
    } else {
        host_part.split(':').next().unwrap_or(host_part)
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn extract_host_lower(origin: &str) -> Option<String> {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))?;
    let host = if let Some(bracket) = rest.strip_prefix('[') {
        bracket.find(']').map(|i| &bracket[..i]).unwrap_or(bracket)
    } else {
        rest.split(':').next().unwrap_or(rest)
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn is_wirebeam_sibling_https(a_origin: &str, b_origin: &str) -> bool {
    if !a_origin.starts_with("https://") || !b_origin.starts_with("https://") {
        return false;
    }
    let (Some(a_host), Some(b_host)) = (extract_host_lower(a_origin), extract_host_lower(b_origin)) else {
        return false;
    };
    let is_wb = |h: &str| matches!(h, "wirebeam.io" | "app.wirebeam.io" | "api.wirebeam.io" | "www.wirebeam.io");
    is_wb(&a_host) && is_wb(&b_host)
}

/// Strict Origin allowlist: exact match against the configured control-plane origin,
/// sibling HTTPS Wirebeam origins (e.g. api.wirebeam.io <-> app.wirebeam.io),
/// plus loopback origins only when the control plane itself runs on loopback (local dev).
pub fn is_allowed_origin(origin: &str, control_plane_url: &str) -> bool {
    let Some(req_origin) = extract_origin(origin) else {
        return false;
    };
    let Some(cp_origin) = extract_origin(control_plane_url) else {
        return false;
    };
    if req_origin == cp_origin {
        return true;
    }
    if is_wirebeam_sibling_https(&req_origin, &cp_origin) {
        return true;
    }
    is_loopback_origin(&cp_origin) && is_loopback_origin(&req_origin)
}

pub fn resolve_attest_bind_addr() -> String {
    std::env::var("WIREBEAM_ATTEST_ADDR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ATTEST_ADDR.to_string())
}

pub async fn run_attest_server(hub: AttestHub, fallback_control_url: String) {
    let bind_addr = resolve_attest_bind_addr();
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Wirebeam attest listener could not bind to {bind_addr}: {err}");
            return;
        }
    };
    println!("Wirebeam attest listener ready on http://{bind_addr}/attest");

    let fallback = Arc::new(fallback_control_url);
    loop {
        let Ok((stream, _addr)) = listener.accept().await else {
            break;
        };
        let hub_conn = Arc::clone(&hub);
        let fb_conn = Arc::clone(&fallback);
        tokio::spawn(async move {
            let _ = handle_connection(stream, hub_conn, &fb_conn).await;
        });
    }
}

/// Validates the `return_to` URL for top-level `GET /authorize` redirects so only
/// the configured Wirebeam control plane's `/oauth/authorize/complete` endpoint is accepted.
pub fn is_valid_return_to(return_to: &str, control_plane_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(return_to.trim()) else {
        return false;
    };
    if parsed.path() != "/oauth/authorize/complete" {
        return false;
    }
    if parsed.fragment().is_some() {
        return false;
    }
    let Some(origin) = extract_origin(return_to) else {
        return false;
    };
    is_allowed_origin(&origin, control_plane_url)
}

fn percent_decode(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

async fn send_redirect(stream: &mut TcpStream, location: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 302 Found\r\n\
         Location: {location}\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

async fn handle_connection(
    mut stream: TcpStream,
    hub: AttestHub,
    fallback_control_url: &str,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut temp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut temp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&temp[..n]);
        if buf.len() > MAX_REQUEST_BYTES {
            return send_json(&mut stream, 413, "Payload Too Large", None, r#"{"error":"payload_too_large"}"#).await;
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let raw_target = req_parts.next().unwrap_or("");
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    let control_plane_url = any_control_plane_url(&hub)
        .await
        .or_else(|| DeviceConfig::load(&DeviceConfig::default_path()).ok().map(|c| c.control_url))
        .unwrap_or_else(|| fallback_control_url.to_string());

    // Top-level browser navigation redirect: immune to Mixed Content & Local Network Access blocks.
    if method.eq_ignore_ascii_case("GET") && path == "/authorize" {
        let params = parse_query_params(query);
        let challenge = params.get("challenge").map(|s| s.trim().to_string()).unwrap_or_default();
        let return_to = params.get("return_to").map(|s| s.trim().to_string()).unwrap_or_default();
        let network_id = params.get("network_id").map(|s| s.trim().to_string());
        if challenge.is_empty() || challenge.len() > 2048 {
            return send_json(&mut stream, 400, "Bad Request", None, r#"{"error":"invalid_challenge"}"#).await;
        }
        if !is_valid_return_to(&return_to, &control_plane_url) {
            return send_json(&mut stream, 403, "Forbidden", None, r#"{"error":"invalid_return_to"}"#).await;
        }
        let Some((_, cmd_tx, pending)) = resolve_active_attest(&hub, network_id.as_deref()).await else {
            let loc = format!("{return_to}?error=vpn_disconnected");
            return send_redirect(&mut stream, &loc).await;
        };
        let loc = match request_attestation_with_retry(&cmd_tx, &pending, &challenge).await {
            Ok(resp) if resp.ok && resp.attestation.is_some() => {
                let att = resp.attestation.unwrap_or_default();
                format!("{return_to}?challenge={}&attestation={}", url_encode(&challenge), url_encode(&att))
            }
            Ok(resp) => {
                let err = resp.error.unwrap_or_else(|| "attestation_denied".to_string());
                format!("{return_to}?error={}", url_encode(&err))
            }
            Err(_) => format!("{return_to}?error=vpn_disconnected"),
        };
        return send_redirect(&mut stream, &loc).await;
    }

    let mut origin: Option<String> = None;
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "origin" {
                origin = Some(val.to_string());
            } else if key == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
        }
    }

    if path != "/attest" {
        return send_json(&mut stream, 404, "Not Found", None, r#"{"error":"not_found"}"#).await;
    }

    let Some(ref req_origin) = origin else {
        return send_json(&mut stream, 403, "Forbidden", None, r#"{"error":"origin_required"}"#).await;
    };
    if !is_allowed_origin(req_origin, &control_plane_url) {
        return send_json(&mut stream, 403, "Forbidden", None, r#"{"error":"origin_not_allowed"}"#).await;
    }
    let cors_origin = extract_origin(req_origin);

    if method.eq_ignore_ascii_case("OPTIONS") {
        let origin_hdr = cors_origin.as_deref().unwrap_or("");
        let resp = format!(
            "HTTP/1.1 204 No Content\r\n\
             Access-Control-Allow-Origin: {origin_hdr}\r\n\
             Access-Control-Allow-Methods: POST, OPTIONS\r\n\
             Access-Control-Allow-Headers: content-type\r\n\
             Access-Control-Allow-Private-Network: true\r\n\
             Vary: Origin\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await?;
        return stream.flush().await;
    }

    if !method.eq_ignore_ascii_case("POST") {
        return send_json(&mut stream, 405, "Method Not Allowed", cors_origin.as_deref(), r#"{"error":"method_not_allowed"}"#).await;
    }

    if content_length > MAX_REQUEST_BYTES {
        return send_json(&mut stream, 413, "Payload Too Large", cors_origin.as_deref(), r#"{"error":"payload_too_large"}"#).await;
    }
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut temp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&temp[..n]);
    }
    let body_slice = &buf[header_end..buf.len().min(header_end + content_length)];
    let parsed: serde_json::Value = match serde_json::from_slice(body_slice) {
        Ok(v) => v,
        Err(_) => {
            return send_json(&mut stream, 400, "Bad Request", cors_origin.as_deref(), r#"{"error":"invalid_json"}"#).await;
        }
    };
    let challenge = parsed.get("challenge").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if challenge.is_empty() || challenge.len() > 2048 {
        return send_json(&mut stream, 400, "Bad Request", cors_origin.as_deref(), r#"{"error":"invalid_challenge"}"#).await;
    }
    let network_id = parsed.get("network_id").and_then(|v| v.as_str()).map(|s| s.trim());
    let Some((_, cmd_tx, pending)) = resolve_active_attest(&hub, network_id).await else {
        return send_json(&mut stream, 503, "Service Unavailable", cors_origin.as_deref(), r#"{"error":"vpn_disconnected"}"#).await;
    };

    match request_attestation_with_retry(&cmd_tx, &pending, &challenge).await {
        Ok(resp) if resp.ok && resp.attestation.is_some() => {
            let body = serde_json::json!({
                "ok": true,
                "attestation": resp.attestation,
                "node_id": resp.node_id,
                "name": resp.name,
                "tags": resp.tags,
            });
            send_json(&mut stream, 200, "OK", cors_origin.as_deref(), &body.to_string()).await
        }
        Ok(resp) => {
            let body = serde_json::json!({
                "ok": false,
                "error": resp.error.unwrap_or_else(|| "attestation_denied".to_string()),
            });
            send_json(&mut stream, 403, "Forbidden", cors_origin.as_deref(), &body.to_string()).await
        }
        Err(code) => {
            let body = serde_json::json!({ "error": code });
            send_json(&mut stream, 503, "Service Unavailable", cors_origin.as_deref(), &body.to_string()).await
        }
    }
}

async fn send_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    cors_origin: Option<&str>,
    body: &str,
) -> std::io::Result<()> {
    let cors_headers = match cors_origin {
        Some(origin) => format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Private-Network: true\r\n\
             Vary: Origin\r\n"
        ),
        None => String::new(),
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Cache-Control: no-store\r\n\
         {cors_headers}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_exact_control_plane_origin() {
        assert!(is_allowed_origin("https://wirebeam.io", "https://wirebeam.io"));
        assert!(is_allowed_origin("https://wirebeam.io/", "https://wirebeam.io/v1/ws"));
        assert!(is_allowed_origin("HTTPS://WIREBEAM.IO", "https://wirebeam.io"));
        assert!(is_allowed_origin("https://app.wirebeam.io", "https://api.wirebeam.io"));
        assert!(is_allowed_origin("https://app.wirebeam.io", "https://wirebeam.io"));
    }

    #[test]
    fn rejects_unrelated_origins() {
        assert!(!is_allowed_origin("https://evil.com", "https://wirebeam.io"));
        assert!(!is_allowed_origin("https://wirebeam.io.evil.com", "https://wirebeam.io"));
        assert!(!is_allowed_origin("http://localhost:8787", "https://wirebeam.io"));
        assert!(!is_allowed_origin("null", "https://wirebeam.io"));
    }

    #[test]
    fn allows_loopback_only_when_control_plane_is_loopback() {
        assert!(is_allowed_origin("http://localhost:5173", "http://127.0.0.1:8787"));
        assert!(is_allowed_origin("http://127.0.0.1:8787", "http://localhost:8787"));
        assert!(!is_allowed_origin("https://evil.com", "http://127.0.0.1:8787"));
    }

    #[test]
    fn validates_return_to_strictly() {
        assert!(is_valid_return_to("https://app.wirebeam.io/oauth/authorize/complete", "https://api.wirebeam.io"));
        assert!(is_valid_return_to("https://wirebeam.io/oauth/authorize/complete", "https://app.wirebeam.io"));
        assert!(!is_valid_return_to("https://evil.com/oauth/authorize/complete", "https://api.wirebeam.io"));
        assert!(!is_valid_return_to("https://app.wirebeam.io/other", "https://api.wirebeam.io"));
        assert!(!is_valid_return_to("https://app.wirebeam.io/oauth/authorize/complete#frag", "https://api.wirebeam.io"));
    }

    #[tokio::test]
    async fn attest_retries_with_force_reconnect_after_timeout() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_clone = Arc::clone(&pending);

        let driver = tokio::spawn(async move {
            // First request is dropped/ignored to simulate a zombie WebSocket.
            let first = cmd_rx.recv().await.expect("first RequestAttestation");
            assert!(matches!(first, ControlCommand::RequestAttestation { ref challenge } if challenge == "chal_1"));

            let force = cmd_rx.recv().await.expect("ForceReconnect");
            assert!(matches!(force, ControlCommand::ForceReconnect));

            let second = cmd_rx.recv().await.expect("second RequestAttestation");
            assert!(matches!(second, ControlCommand::RequestAttestation { ref challenge } if challenge == "chal_1"));

            let tx = {
                let mut map = pending_clone.lock().await;
                map.remove("chal_1").expect("pending sender")
            };
            let _ = tx.send(AttestResponsePayload {
                ok: true,
                challenge: "chal_1".into(),
                attestation: Some("att_tok".into()),
                node_id: Some("node_1".into()),
                name: Some("mac".into()),
                tags: vec![],
                error: None,
            });
        });

        let res = request_attestation_with_timeouts(
            &cmd_tx,
            &pending,
            "chal_1",
            Duration::from_millis(50),
            Duration::from_millis(500),
        )
        .await;

        driver.await.unwrap();
        let resp = res.expect("retry should succeed");
        assert!(resp.ok);
        assert_eq!(resp.attestation.as_deref(), Some("att_tok"));
    }
}
