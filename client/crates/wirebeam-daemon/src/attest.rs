// Local-only device attestation HTTP server for Wirebeam OIDC ("Sign in with Wirebeam").
// Listens on 127.0.0.1:41823 (override via WIREBEAM_ATTEST_ADDR) and ONLY accepts requests
// whose Origin matches this daemon's configured control-plane origin.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock, Semaphore};
use wirebeam_core::config::DeviceConfig;
use wirebeam_core::control::{AttestResponsePayload, ControlCommand};

pub const DEFAULT_ATTEST_ADDR: &str = "127.0.0.1:41823";
const MAX_REQUEST_BYTES: usize = 32 * 1024;
const MAX_CONCURRENT_CONNS: usize = 32;
const MAX_PENDING_CHALLENGES: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const ATTEST_FIRST_TIMEOUT: Duration = Duration::from_secs(3);
const ATTEST_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
const FORCE_RECONNECT_COOLDOWN: Duration = Duration::from_secs(15);

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

async fn request_attestation_with_timeouts(
    cmd_tx: &mpsc::Sender<ControlCommand>,
    pending: &PendingMap,
    last_force_reconnect: &Arc<Mutex<Option<Instant>>>,
    challenge: &str,
    first_timeout: Duration,
    retry_timeout: Duration,
) -> Result<AttestResponsePayload, &'static str> {
    let (tx, rx) = oneshot::channel();
    {
        let mut map = pending.lock().await;
        if map.contains_key(challenge) {
            return Err("challenge_in_flight");
        }
        if map.len() >= MAX_PENDING_CHALLENGES {
            return Err("too_many_pending");
        }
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

    // Rate-limit ForceReconnect so web-originated GET /authorize floods cannot bounce the WS repeatedly.
    let should_force_reconnect = {
        let mut last = last_force_reconnect.lock().await;
        let now = Instant::now();
        if last
            .map(|t| now.duration_since(t) >= FORCE_RECONNECT_COOLDOWN)
            .unwrap_or(true)
        {
            *last = Some(now);
            true
        } else {
            false
        }
    };
    if should_force_reconnect && cmd_tx.send(ControlCommand::ForceReconnect).await.is_err() {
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
    last_force_reconnect: &Arc<Mutex<Option<Instant>>>,
    challenge: &str,
) -> Result<AttestResponsePayload, &'static str> {
    request_attestation_with_timeouts(
        cmd_tx,
        pending,
        last_force_reconnect,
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
    pub last_force_reconnect: Arc<Mutex<Option<Instant>>>,
}

pub type AttestHub = Arc<RwLock<HashMap<String, ActiveAttest>>>;

pub fn new_attest_hub() -> AttestHub {
    Arc::new(RwLock::new(HashMap::new()))
}

async fn resolve_active_attest(
    hub: &AttestHub,
    network_id: Option<&str>,
) -> Option<(
    String,
    mpsc::Sender<ControlCommand>,
    PendingMap,
    Arc<Mutex<Option<Instant>>>,
)> {
    let guard = hub.read().await;
    let entry = match network_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(nid) => guard.get(nid),
        None => guard.values().next(),
    };
    entry.map(|a| {
        (
            a.control_plane_url.clone(),
            a.cmd_tx.clone(),
            Arc::clone(&a.pending),
            Arc::clone(&a.last_force_reconnect),
        )
    })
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

fn parse_origin_url(raw: &str, require_origin_only: bool) -> Option<reqwest::Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || has_ascii_control(trimmed)
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
        || trimmed.contains('@')
    {
        return None;
    }
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    if require_origin_only
        && ((parsed.path() != "/" && !parsed.path().is_empty())
            || parsed.query().is_some()
            || parsed.fragment().is_some())
    {
        return None;
    }
    Some(parsed)
}

/// Extracts canonical scheme + host (+ non-default port) from a URL string, lowercased.
pub fn extract_origin(url: &str) -> Option<String> {
    let parsed = parse_origin_url(url, false)?;
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        None
    } else {
        Some(origin)
    }
}

/// Strictly validates an HTTP `Origin` header value (no control chars, whitespace, userinfo,
/// query, fragment, or non-root path) and returns its canonical serialized origin.
fn extract_strict_origin_header(origin: &str) -> Option<String> {
    let parsed = parse_origin_url(origin, true)?;
    let serialized = parsed.origin().ascii_serialization();
    if serialized == "null" {
        None
    } else {
        Some(serialized)
    }
}

fn is_loopback_origin(url: &reqwest::Url) -> bool {
    matches!(
        url.host_str(),
        Some("localhost" | "127.0.0.1" | "[::1]")
    )
}

fn is_wirebeam_sibling_https(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    if a.scheme() != "https" || b.scheme() != "https" {
        return false;
    }
    if a.port_or_known_default() != Some(443) || b.port_or_known_default() != Some(443) {
        return false;
    }
    let (Some(a_host), Some(b_host)) = (a.host_str(), b.host_str()) else {
        return false;
    };
    let is_wb = |h: &str| matches!(h, "wirebeam.io" | "app.wirebeam.io" | "api.wirebeam.io" | "www.wirebeam.io");
    is_wb(a_host) && is_wb(b_host)
}

/// Strict Origin allowlist: exact match against the configured control-plane origin,
/// sibling HTTPS Wirebeam origins (e.g. api.wirebeam.io <-> app.wirebeam.io on port 443),
/// plus loopback origins only when the control plane itself runs on loopback (local dev).
pub fn is_allowed_origin(origin: &str, control_plane_url: &str) -> bool {
    let Some(req_url) = parse_origin_url(origin, true) else {
        return false;
    };
    let Some(cp_url) = parse_origin_url(control_plane_url, false) else {
        return false;
    };
    let req_origin = req_url.origin().ascii_serialization();
    let cp_origin = cp_url.origin().ascii_serialization();
    if req_origin == "null" || cp_origin == "null" {
        return false;
    }
    if req_origin == cp_origin {
        return true;
    }
    if is_wirebeam_sibling_https(&req_url, &cp_url) {
        return true;
    }
    is_loopback_origin(&cp_url) && is_loopback_origin(&req_url)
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
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        let Ok((stream, addr)) = listener.accept().await else {
            break;
        };
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let hub_conn = Arc::clone(&hub);
        let fb_conn = Arc::clone(&fallback);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_connection_with_peer(stream, addr.ip(), hub_conn, &fb_conn).await;
        });
    }
}

/// Validates and normalizes `return_to` strictly for top-level `GET /authorize` redirects.
/// Rejects raw ASCII control characters (preventing WHATWG parser CR/LF/TAB stripping and HTTP
/// response splitting), query strings, fragments, and userinfo, and returns the canonical URL.
pub fn validate_and_normalize_return_to(return_to: &str, control_plane_url: &str) -> Option<String> {
    if has_ascii_control(return_to) {
        return None;
    }
    let trimmed = return_to.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    if parsed.path() != "/oauth/authorize/complete" {
        return None;
    }
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let canonical = parsed.as_str();
    let origin = extract_origin(canonical)?;
    if !is_allowed_origin(&origin, control_plane_url) {
        return None;
    }
    Some(canonical.to_string())
}

/// Validates the `return_to` URL for top-level `GET /authorize` redirects so only
/// the configured Wirebeam control plane's `/oauth/authorize/complete` endpoint is accepted.
#[cfg(test)]
pub fn is_valid_return_to(return_to: &str, control_plane_url: &str) -> bool {
    validate_and_normalize_return_to(return_to, control_plane_url).is_some()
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
    if has_ascii_control(location) {
        return send_json(stream, 400, "Bad Request", None, r#"{"error":"invalid_redirect"}"#).await;
    }
    let resp = format!(
        "HTTP/1.1 302 Found\r\n\
         Location: {location}\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    let write_res = tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await;
    match write_res {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out")),
    }
}

async fn handle_connection_with_peer(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    hub: AttestHub,
    fallback_control_url: &str,
) -> std::io::Result<()> {
    if !peer_ip.is_loopback() {
        let res = send_json(&mut stream, 403, "Forbidden", None, r#"{"error":"loopback_only"}"#).await;
        let _ = stream.shutdown().await;
        return res;
    }
    let mut buf = Vec::with_capacity(4096);
    let mut temp = [0u8; 2048];
    let mut scan_from = 0usize;
    let header_end = match tokio::time::timeout(IO_TIMEOUT, async {
        loop {
            let n = stream.read(&mut temp).await?;
            if n == 0 {
                return Ok::<Option<usize>, std::io::Error>(None);
            }
            buf.extend_from_slice(&temp[..n]);
            if buf.len() > MAX_REQUEST_BYTES {
                send_json(&mut stream, 413, "Payload Too Large", None, r#"{"error":"payload_too_large"}"#).await?;
                return Ok(None);
            }
            if let Some(rel) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(scan_from + rel + 4));
            }
            scan_from = buf.len().saturating_sub(3);
        }
    })
    .await
    {
        Ok(Ok(Some(pos))) => pos,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return send_json(&mut stream, 408, "Request Timeout", None, r#"{"error":"request_timeout"}"#).await;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let head_trimmed = head.strip_suffix("\r\n\r\n").unwrap_or(&head);
    let mut lines = head_trimmed.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let raw_target = req_parts.next().unwrap_or("");
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    let control_plane_url = match any_control_plane_url(&hub).await {
        Some(u) => u,
        None => tokio::task::spawn_blocking(|| {
            DeviceConfig::load(&DeviceConfig::default_path())
                .ok()
                .map(|c| c.control_url)
        })
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| fallback_control_url.to_string()),
    };

    // Top-level browser navigation redirect: immune to Mixed Content & Local Network Access blocks.
    if method.eq_ignore_ascii_case("GET") && path == "/authorize" {
        let params = parse_query_params(query);
        let challenge = params.get("challenge").map(|s| s.trim().to_string()).unwrap_or_default();
        let return_to = params.get("return_to").map(|s| s.to_string()).unwrap_or_default();
        let network_id = params.get("network_id").map(|s| s.trim().to_string());
        if challenge.is_empty() || challenge.len() > 2048 || has_ascii_control(&challenge) {
            return send_json(&mut stream, 400, "Bad Request", None, r#"{"error":"invalid_challenge"}"#).await;
        }
        let Some(canonical_return_to) = validate_and_normalize_return_to(&return_to, &control_plane_url) else {
            return send_json(&mut stream, 403, "Forbidden", None, r#"{"error":"invalid_return_to"}"#).await;
        };
        let Some((_, cmd_tx, pending, last_fr)) = resolve_active_attest(&hub, network_id.as_deref()).await else {
            let loc = format!("{canonical_return_to}?error=vpn_disconnected");
            return send_redirect(&mut stream, &loc).await;
        };
        let loc = match request_attestation_with_retry(&cmd_tx, &pending, &last_fr, &challenge).await {
            Ok(resp) if resp.ok && resp.attestation.is_some() => {
                let att = resp.attestation.unwrap_or_default();
                format!(
                    "{canonical_return_to}?challenge={}&attestation={}",
                    url_encode(&challenge),
                    url_encode(&att)
                )
            }
            Ok(resp) => {
                let err = resp.error.unwrap_or_else(|| "attestation_denied".to_string());
                format!("{canonical_return_to}?error={}", url_encode(&err))
            }
            Err(_) => format!("{canonical_return_to}?error=vpn_disconnected"),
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
                content_length = val.parse::<usize>().unwrap_or(usize::MAX);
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
    let Some(cors_origin_val) = extract_strict_origin_header(req_origin) else {
        return send_json(&mut stream, 403, "Forbidden", None, r#"{"error":"origin_not_allowed"}"#).await;
    };
    let cors_origin = Some(cors_origin_val);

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
        return match tokio::time::timeout(IO_TIMEOUT, async {
            stream.write_all(resp.as_bytes()).await?;
            stream.flush().await
        })
        .await
        {
            Ok(r) => r,
            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out")),
        };
    }

    if !method.eq_ignore_ascii_case("POST") {
        return send_json(&mut stream, 405, "Method Not Allowed", cors_origin.as_deref(), r#"{"error":"method_not_allowed"}"#).await;
    }

    if content_length > MAX_REQUEST_BYTES {
        return send_json(&mut stream, 413, "Payload Too Large", cors_origin.as_deref(), r#"{"error":"payload_too_large"}"#).await;
    }
    let body_read = tokio::time::timeout(IO_TIMEOUT, async {
        while buf.len() < header_end + content_length {
            let n = stream.read(&mut temp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&temp[..n]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    match body_read {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return send_json(&mut stream, 408, "Request Timeout", cors_origin.as_deref(), r#"{"error":"request_timeout"}"#).await;
        }
    }
    let body_slice = &buf[header_end..buf.len().min(header_end + content_length)];
    let parsed: serde_json::Value = match serde_json::from_slice(body_slice) {
        Ok(v) => v,
        Err(_) => {
            return send_json(&mut stream, 400, "Bad Request", cors_origin.as_deref(), r#"{"error":"invalid_json"}"#).await;
        }
    };
    let challenge = parsed.get("challenge").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if challenge.is_empty() || challenge.len() > 2048 || has_ascii_control(&challenge) {
        return send_json(&mut stream, 400, "Bad Request", cors_origin.as_deref(), r#"{"error":"invalid_challenge"}"#).await;
    }
    let network_id = parsed.get("network_id").and_then(|v| v.as_str()).map(|s| s.trim());
    let Some((_, cmd_tx, pending, last_fr)) = resolve_active_attest(&hub, network_id).await else {
        return send_json(&mut stream, 503, "Service Unavailable", cors_origin.as_deref(), r#"{"error":"vpn_disconnected"}"#).await;
    };

    match request_attestation_with_retry(&cmd_tx, &pending, &last_fr, &challenge).await {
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
    match tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await
    {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out")),
    }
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
        assert!(!is_allowed_origin("https://wirebeam.io:\rX-Injected: 1", "https://api.wirebeam.io"));
        assert!(!is_allowed_origin("https://wirebeam.io\nX-Injected: 1", "https://api.wirebeam.io"));
        assert!(!is_allowed_origin("https://wirebeam.io@evil.com", "https://api.wirebeam.io"));
        assert!(!is_allowed_origin("https://wirebeam.io:abc", "https://api.wirebeam.io"));
        assert!(!is_allowed_origin("https://app.wirebeam.io:8443", "https://api.wirebeam.io"));
        assert!(!is_allowed_origin("https://app.wirebeam.io/extra", "https://api.wirebeam.io"));
        assert!(!is_allowed_origin("https://app.wirebeam.io?x=1", "https://api.wirebeam.io"));
        assert!(is_allowed_origin("https://app.wirebeam.io:443", "https://api.wirebeam.io"));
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
        assert!(!is_valid_return_to("https://app.wirebeam.io/oauth/authorize/complete?x=1", "https://api.wirebeam.io"));
        assert!(!is_valid_return_to("https://user:pass@app.wirebeam.io/oauth/authorize/complete", "https://api.wirebeam.io"));
        assert!(!is_valid_return_to("https://app.wirebeam.io/oauth/authorize/co\r\nmplete", "https://api.wirebeam.io"));
        assert!(!is_valid_return_to("https://app.wirebeam.io/oauth/authorize/complete\nX-Injected: 1", "https://api.wirebeam.io"));
        assert!(!is_valid_return_to("https://app.wirebeam.io/oauth/authorize/co\tmplete", "https://api.wirebeam.io"));
        assert!(!is_valid_return_to("https://app.wirebeam.io/oauth/authorize/complete\x7f", "https://api.wirebeam.io"));
    }

    async fn send_raw_attest_request(hub: AttestHub, peer_ip: IpAddr, req: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection_with_peer(stream, peer_ip, hub, "https://api.wirebeam.io")
                .await
                .unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(req.as_bytes()).await.unwrap();
        let _ = client.shutdown().await;
        let mut resp = Vec::new();
        let mut tmp = [0u8; 4096];
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match client.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => resp.extend_from_slice(&tmp[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !resp.is_empty() => {
                        break;
                    }
                    Err(e) => panic!("unexpected read error: {e}"),
                }
            }
        })
        .await
        .unwrap();
        srv.await.unwrap();
        String::from_utf8_lossy(&resp).to_string()
    }

    #[tokio::test]
    async fn handle_connection_blocks_crlf_origin_methods_and_non_loopback() {
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();

        // CRLF injection via percent-encoded return_to MUST be rejected with 403.
        let crlf_req = "GET /authorize?challenge=c1&return_to=https%3A%2F%2Fapp.wirebeam.io%2Foauth%2Fauthorize%2Fco%0d%0amplete HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, crlf_req).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(!resp.contains("Location:"));

        // Existing query string in return_to rejected with 403.
        let qs_req = "GET /authorize?challenge=c1&return_to=https%3A%2F%2Fapp.wirebeam.io%2Foauth%2Fauthorize%2Fcomplete%3Fx%3D1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, qs_req).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        // Valid GET /authorize when disconnected redirects cleanly using canonical URL.
        let ok_auth = "GET /authorize?challenge=c1&return_to=https%3A%2F%2Fapp.wirebeam.io%2Foauth%2Fauthorize%2Fcomplete HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, ok_auth).await;
        assert!(resp.starts_with("HTTP/1.1 302 Found"));
        assert!(resp.contains("Location: https://app.wirebeam.io/oauth/authorize/complete?error=vpn_disconnected\r\n"));

        // Non-loopback peer IP rejected with 403.
        let resp = send_raw_attest_request(
            new_attest_hub(),
            "203.0.113.9".parse().unwrap(),
            ok_auth,
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        // Missing Origin on POST /attest -> 403.
        let no_origin = "POST /attest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, no_origin).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        // OPTIONS preflight -> 204.
        let opt_req = "OPTIONS /attest HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.wirebeam.io\r\n\r\n";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, opt_req).await;
        assert!(resp.starts_with("HTTP/1.1 204 No Content"));

        // GET /attest -> 405.
        let get_req = "GET /attest HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.wirebeam.io\r\n\r\n";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, get_req).await;
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"));

        // Oversized Content-Length -> 413.
        let big_req = "POST /attest HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.wirebeam.io\r\nContent-Length: 999999\r\n\r\n{}";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, big_req).await;
        assert!(resp.starts_with("HTTP/1.1 413 Payload Too Large"));

        // Malformed JSON -> 400.
        let bad_json = "POST /attest HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.wirebeam.io\r\nContent-Length: 3\r\n\r\n{no";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, bad_json).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"));

        // Valid JSON while disconnected -> 503.
        let body = r#"{"challenge":"abc"}"#;
        let disc_req = format!(
            "POST /attest HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.wirebeam.io\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let resp = send_raw_attest_request(new_attest_hub(), loopback, &disc_req).await;
        assert!(resp.starts_with("HTTP/1.1 503 Service Unavailable"));
        assert!(resp.contains("vpn_disconnected"));

        // Bare CR and userinfo in Origin rejected with 403 without echoing injected header.
        let bare_cr_origin = "OPTIONS /attest HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://wirebeam.io:\rX-Injected: 1\r\n\r\n";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, bare_cr_origin).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(!resp.contains("X-Injected"));

        let userinfo_origin = "OPTIONS /attest HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://wirebeam.io@evil.com\r\n\r\n";
        let resp = send_raw_attest_request(new_attest_hub(), loopback, userinfo_origin).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
    }

    #[tokio::test]
    async fn attest_retries_with_force_reconnect_after_timeout() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let last_fr: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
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
            &last_fr,
            "chal_1",
            Duration::from_millis(50),
            Duration::from_millis(500),
        )
        .await;

        driver.await.unwrap();
        let resp = res.expect("retry should succeed");
        assert!(resp.ok);
        assert_eq!(resp.attestation.as_deref(), Some("att_tok"));

        // Duplicate in-flight challenge is rejected rather than overwriting existing waiter.
        let (tx_existing, _rx_existing) = oneshot::channel();
        pending.lock().await.insert("dup_chal".into(), tx_existing);
        let dup_res = request_attestation_with_timeouts(
            &cmd_tx,
            &pending,
            &last_fr,
            "dup_chal",
            Duration::from_millis(20),
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(dup_res.unwrap_err(), "challenge_in_flight");

        // Second ForceReconnect inside cooldown window is suppressed.
        let (cmd_tx2, mut cmd_rx2) = mpsc::channel(8);
        let res2 = request_attestation_with_timeouts(
            &cmd_tx2,
            &pending,
            &last_fr,
            "chal_2",
            Duration::from_millis(20),
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(res2.unwrap_err(), "timeout_or_disconnected");
        assert!(matches!(cmd_rx2.recv().await, Some(ControlCommand::RequestAttestation { .. })));
        assert!(matches!(cmd_rx2.recv().await, Some(ControlCommand::RequestAttestation { .. })));
    }
}
