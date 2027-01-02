use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 25 * 1024 * 1024; // 25 MB (audio uploads)
const MAX_TOTAL_INFLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024; // 64 MB global cap across requests
const MAX_CONCURRENT_REQUESTS: usize = 32;
pub const DEFAULT_DRY_RUN_AI_ADDR: &str = "127.0.0.1:41822";

struct BodyBudget {
    used: AtomicUsize,
    max: usize,
}

struct BodyBudgetGuard {
    budget: Arc<BodyBudget>,
    reserved: usize,
}

impl BodyBudget {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
            max,
        })
    }

    fn try_reserve(self: &Arc<Self>, bytes: usize) -> Result<BodyBudgetGuard, &'static str> {
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            let next = cur
                .checked_add(bytes)
                .filter(|&v| v <= self.max)
                .ok_or("global AI proxy body buffer budget exceeded")?;
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Relaxed)
            {
                Ok(_) => {
                    return Ok(BodyBudgetGuard {
                        budget: Arc::clone(self),
                        reserved: bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl BodyBudgetGuard {
    fn try_grow(&mut self, additional: usize) -> Result<(), &'static str> {
        let mut cur = self.budget.used.load(Ordering::Relaxed);
        loop {
            let next = cur
                .checked_add(additional)
                .filter(|&v| v <= self.budget.max)
                .ok_or("global AI proxy body buffer budget exceeded")?;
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

impl Drop for BodyBudgetGuard {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.budget.used.fetch_sub(self.reserved, Ordering::SeqCst);
        }
    }
}

/// Checks whether a normalized request `(method, path)` matches the strict OpenAI-compatible allowlist.
pub fn validate_ai_request_route(method: &str, path: &str) -> Result<(), (u16, &'static str, &'static str)> {
    let lower = path.to_ascii_lowercase();
    if path.contains("..")
        || path.contains('\\')
        || path.contains('#')
        || path.contains('?')
        || path.contains("//")
        || path.contains('\0')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ')
    {
        return Err((400, "Bad Request", "Invalid request path."));
    }
    let allowed_method = match path {
        "/v1/models" => "GET",
        "/v1/chat/completions" | "/v1/embeddings" | "/v1/audio/transcriptions" => "POST",
        _ => {
            return Err((
                404,
                "Not Found",
                "Wirebeam AI Binding serves /v1/models, /v1/chat/completions, /v1/embeddings, and /v1/audio/transcriptions.",
            ));
        }
    };
    if !method.eq_ignore_ascii_case(allowed_method) {
        return Err((405, "Method Not Allowed", "Unsupported HTTP method for this endpoint."));
    }
    Ok(())
}

fn extract_host_only(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        rest.find(']').map(|i| &rest[..i]).unwrap_or(rest)
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    }
}

/// Validates HTTP `Host` header against loopback, node mesh IP, and `ai.<dns_suffix>`.
pub fn is_allowed_host(host_header: &str, self_ip: Option<Ipv4Addr>, dns_suffix: Option<&str>) -> bool {
    let host = extract_host_only(host_header).to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
        return true;
    }
    if let Some(ip) = self_ip {
        if host == ip.to_string() {
            return true;
        }
    }
    if let Some(sfx) = dns_suffix {
        let sfx_lc = sfx.trim().trim_end_matches('.').to_ascii_lowercase();
        if !sfx_lc.is_empty() && host == format!("ai.{sfx_lc}") {
            return true;
        }
    }
    false
}

/// Rejects cross-origin browser `Origin` headers to mitigate DNS rebinding / CSRF.
pub fn is_allowed_origin(origin_header: &str, self_ip: Option<Ipv4Addr>, dns_suffix: Option<&str>) -> bool {
    let trimmed = origin_header.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    is_allowed_host(authority, self_ip, dns_suffix)
}

/// Only requests originating from this host itself (loopback or its own mesh TUN IP)
/// may consume this device's ambient AI binding identity.
pub fn is_allowed_local_peer(peer_ip: IpAddr, self_ip: Option<Ipv4Addr>) -> bool {
    if peer_ip.is_loopback() {
        return true;
    }
    match (peer_ip, self_ip) {
        (IpAddr::V4(v4), Some(self_v4)) => v4 == self_v4,
        _ => false,
    }
}

/// Resolves the local socket address for the ambient Mesh AI HTTP proxy.
pub fn resolve_ai_bind_addr(self_ip: Option<Ipv4Addr>, dry_run: bool) -> SocketAddr {
    if let Ok(override_addr) = std::env::var("WIREBEAM_AI_ADDR") {
        if let Ok(parsed) = override_addr.trim().parse::<SocketAddr>() {
            return parsed;
        }
    }
    if !dry_run {
        if let Some(ip) = self_ip {
            return SocketAddr::new(IpAddr::V4(ip), 80);
        }
    }
    DEFAULT_DRY_RUN_AI_ADDR.parse().unwrap()
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    _budget_guard: BodyBudgetGuard,
}

async fn write_simple_error(stream: &mut TcpStream, status: u16, reason: &str, msg: &str) {
    let body = serde_json::json!({
        "error": {
            "message": msg,
            "type": "proxy_error",
            "code": status
        }
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn decode_chunked_body(
    initial: &[u8],
    stream: &mut TcpStream,
    budget_guard: &mut BodyBudgetGuard,
) -> Result<Vec<u8>, (u16, &'static str, String)> {
    let mut raw = initial.to_vec();
    let mut pos = 0usize;
    let mut line_scan_from = 0usize;
    let mut out = Vec::new();

    loop {
        let line_end = loop {
            if let Some(rel) = raw[line_scan_from..].windows(2).position(|w| w == b"\r\n") {
                break line_scan_from + rel;
            }
            if raw.len().saturating_sub(pos) > 65536 {
                return Err((400, "Bad Request", "chunk header too large".into()));
            }
            line_scan_from = raw.len().saturating_sub(1).max(pos);
            let mut tmp = [0u8; 8192];
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| (400, "Bad Request", e.to_string()))?;
            if n == 0 {
                return Err((400, "Bad Request", "unexpected EOF in chunked body".into()));
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&raw[pos..line_end])
            .map_err(|_| (400, "Bad Request", "invalid chunk header".to_string()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| (400, "Bad Request", "invalid chunk size".to_string()))?;
        pos = line_end + 2;

        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err((413, "Payload Too Large", "request body too large".into()));
        }
        // Reserve global budget BEFORE reading chunk payload bytes from the socket,
        // and stream payload directly into `out` so we never double-buffer in `raw`.
        budget_guard
            .try_grow(chunk_len)
            .map_err(|e| (503, "Service Unavailable", e.to_string()))?;

        let avail = raw.len().saturating_sub(pos);
        let take = chunk_len.min(avail);
        if take > 0 {
            out.extend_from_slice(&raw[pos..pos + take]);
            pos += take;
        }
        let mut remaining = chunk_len - take;
        while remaining > 0 {
            let mut tmp = vec![0u8; remaining.min(65536)];
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| (400, "Bad Request", e.to_string()))?;
            if n == 0 {
                return Err((
                    400,
                    "Bad Request",
                    "unexpected EOF reading chunk payload".into(),
                ));
            }
            out.extend_from_slice(&tmp[..n]);
            remaining -= n;
        }

        while raw.len().saturating_sub(pos) < 2 {
            let mut tmp = [0u8; 64];
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| (400, "Bad Request", e.to_string()))?;
            if n == 0 {
                return Err((
                    400,
                    "Bad Request",
                    "unexpected EOF reading chunk terminator".into(),
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        if &raw[pos..pos + 2] != b"\r\n" {
            return Err((400, "Bad Request", "invalid chunk terminator".into()));
        }
        pos += 2;
        line_scan_from = pos;

        // Amortized compaction instead of O(N^2) drain on every small chunk.
        if pos >= 65536 && pos * 2 >= raw.len() {
            raw.copy_within(pos.., 0);
            raw.truncate(raw.len() - pos);
            pos = 0;
            line_scan_from = 0;
        }
    }
    Ok(out)
}

async fn read_http_request(
    stream: &mut TcpStream,
    budget: &Arc<BodyBudget>,
) -> Result<Option<ParsedHttpRequest>, (u16, &'static str, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut scan_from = 0usize;
    let header_end = loop {
        if let Some(rel) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            break scan_from + rel;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err((431, "Request Header Fields Too Large", "headers too large".into()));
        }
        scan_from = buf.len().saturating_sub(3);
        let mut tmp = [0u8; 4096];
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| (400, "Bad Request", e.to_string()))?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "Bad Request", "invalid header utf-8".into()))?;
    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or((400, "Bad Request", "missing request line".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or((400, "Bad Request", "missing method".into()))?
        .to_string();
    let path = parts
        .next()
        .ok_or((400, "Bad Request", "missing path".into()))?
        .to_string();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err((400, "Bad Request", "duplicate content-length".into()));
                }
                content_length = Some(
                    val.parse::<usize>()
                        .map_err(|_| (400, "Bad Request", "invalid content-length".to_string()))?,
                );
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    if is_chunked && content_length.is_some() {
        return Err((
            400,
            "Bad Request",
            "conflicting content-length and transfer-encoding".into(),
        ));
    }

    let body_start = header_end + 4;
    let mut budget_guard = budget
        .try_reserve(0)
        .map_err(|e| (503, "Service Unavailable", e.to_string()))?;
    let body = if is_chunked {
        decode_chunked_body(&buf[body_start..], stream, &mut budget_guard).await?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err((413, "Payload Too Large", "request body too large".into()));
        }
        budget_guard
            .try_grow(len)
            .map_err(|e| (503, "Service Unavailable", e.to_string()))?;
        let mut b = buf[body_start..].to_vec();
        while b.len() < len {
            let mut tmp = vec![0u8; (len - b.len()).min(65536)];
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| (400, "Bad Request", e.to_string()))?;
            if n == 0 {
                return Err((
                    400,
                    "Bad Request",
                    "unexpected EOF reading request body".into(),
                ));
            }
            b.extend_from_slice(&tmp[..n]);
        }
        b.truncate(len);
        b
    } else {
        Vec::new()
    };

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
        _budget_guard: budget_guard,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn handle_client(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    self_ip: Option<Ipv4Addr>,
    dns_suffix: Option<String>,
    control_url: String,
    device_token: Arc<RwLock<String>>,
    client: reqwest::Client,
    budget: Arc<BodyBudget>,
) {
    if !is_allowed_local_peer(peer_addr.ip(), self_ip) {
        write_simple_error(&mut stream, 403, "Forbidden", "AI binding is local-only.").await;
        return;
    }

    let req = match tokio::time::timeout(
        Duration::from_secs(30),
        read_http_request(&mut stream, &budget),
    )
    .await
    {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => return,
        Ok(Err((status, reason, msg))) => {
            write_simple_error(&mut stream, status, reason, &msg).await;
            return;
        }
        Err(_) => {
            write_simple_error(&mut stream, 408, "Request Timeout", "Timed out reading request.").await;
            return;
        }
    };

    let host_hdr = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str());
    match host_hdr {
        Some(h) if is_allowed_host(h, self_ip, dns_suffix.as_deref()) => {}
        _ => {
            write_simple_error(&mut stream, 403, "Forbidden", "Invalid Host header.").await;
            return;
        }
    }

    if let Some((_, origin)) = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
    {
        if !is_allowed_origin(origin, self_ip, dns_suffix.as_deref()) {
            write_simple_error(&mut stream, 403, "Forbidden", "Cross-origin requests are not allowed.").await;
            return;
        }
    }

    if let Err((status, reason, msg)) = validate_ai_request_route(&req.method, &req.path) {
        write_simple_error(&mut stream, status, reason, msg).await;
        return;
    }

    let method = match reqwest::Method::from_bytes(req.method.as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            write_simple_error(&mut stream, 405, "Method Not Allowed", "Unsupported HTTP method.").await;
            return;
        }
    };

    let base = control_url.trim_end_matches('/');
    let upstream_url = format!("{base}/v1/mesh-ai{}", req.path);
    let token = device_token.read().await.clone();

    let mut builder = client.request(method, &upstream_url).bearer_auth(&token);
    for (k, v) in &req.headers {
        // Strictly drop any caller-supplied Authorization/Host/Origin headers; inject only the device JWT.
        if k.eq_ignore_ascii_case("content-type")
            || k.eq_ignore_ascii_case("accept")
            || k.eq_ignore_ascii_case("x-wirebeam-workload")
            || k.eq_ignore_ascii_case("x-wirebeam-fallback-model")
        {
            builder = builder.header(k.as_str(), v.as_str());
        }
    }
    let body_budget_guard = req._budget_guard;
    if !req.body.is_empty() {
        builder = builder.body(req.body);
    }

    let send_res = builder.send().await;
    // Release request-body budget once upstream send finishes instead of holding it
    // for the full duration of the streaming response.
    drop(body_budget_guard);
    let mut upstream_resp = match send_res {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Wirebeam AI proxy upstream error: {e}");
            write_simple_error(
                &mut stream,
                502,
                "Bad Gateway",
                "Failed to reach Wirebeam AI control plane.",
            )
            .await;
            return;
        }
    };

    let status = upstream_resp.status();
    let code = status.as_u16();
    let reason = status.canonical_reason().unwrap_or("OK");
    let no_body_status = code == 204 || code == 304 || (100..200).contains(&code);
    let content_type = upstream_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json; charset=utf-8");

    let mut resp_head = if no_body_status {
        format!("HTTP/1.1 {code} {reason}\r\nConnection: close\r\n")
    } else {
        format!(
            "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
        )
    };
    for hdr in ["x-wirebeam-model", "x-wirebeam-cost-microcents", "location"] {
        if let Some(val) = upstream_resp.headers().get(hdr).and_then(|v| v.to_str().ok()) {
            if !val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                resp_head.push_str(&format!("{hdr}: {val}\r\n"));
            }
        }
    }
    resp_head.push_str("\r\n");
    if stream.write_all(resp_head.as_bytes()).await.is_err() {
        return;
    }
    if no_body_status {
        let _ = stream.flush().await;
        return;
    }

    loop {
        match upstream_resp.chunk().await {
            Ok(Some(chunk)) => {
                if chunk.is_empty() {
                    continue;
                }
                let size_line = format!("{:x}\r\n", chunk.len());
                if stream.write_all(size_line.as_bytes()).await.is_err()
                    || stream.write_all(&chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
                let _ = stream.flush().await;
            }
            Ok(None) => break,
            Err(e) => {
                // QR-09: close socket without writing terminating `0\r\n\r\n` chunk on mid-stream error.
                eprintln!("Wirebeam AI proxy mid-stream upstream error: {e}");
                return;
            }
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let _ = stream.flush().await;
}

/// Runs the local-only ambient AI HTTP proxy forwarding allowed `/v1/*` routes to `{control_url}/v1/mesh-ai/v1/*`.
pub async fn run_ai_proxy_on_listener(
    listener: TcpListener,
    self_ip: Option<Ipv4Addr>,
    dns_suffix: Option<String>,
    control_url: String,
    device_token: Arc<RwLock<String>>,
) -> std::io::Result<()> {
    if !wirebeam_core::config::is_allowed_control_url(&control_url) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing insecure non-HTTPS AI proxy control_url",
        ));
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(std::io::Error::other)?;
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    let budget = BodyBudget::new(MAX_TOTAL_INFLIGHT_BODY_BYTES);

    loop {
        let (mut stream, peer_addr) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            write_simple_error(
                &mut stream,
                503,
                "Service Unavailable",
                "Too many concurrent AI proxy requests.",
            )
            .await;
            continue;
        };
        let ctrl = control_url.clone();
        let tok = Arc::clone(&device_token);
        let cli = client.clone();
        let sfx = dns_suffix.clone();
        let bud = Arc::clone(&budget);
        tokio::spawn(async move {
            let _permit = permit;
            handle_client(stream, peer_addr, self_ip, sfx, ctrl, tok, cli, bud).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn rejects_non_local_peers() {
        let self_ip = Some(Ipv4Addr::new(10, 13, 0, 5));
        assert!(is_allowed_local_peer("127.0.0.1".parse().unwrap(), self_ip));
        assert!(is_allowed_local_peer("::1".parse().unwrap(), self_ip));
        assert!(is_allowed_local_peer("10.13.0.5".parse().unwrap(), self_ip));
        assert!(!is_allowed_local_peer("10.13.0.6".parse().unwrap(), self_ip));
        assert!(!is_allowed_local_peer("192.168.1.20".parse().unwrap(), self_ip));
        assert!(!is_allowed_local_peer("8.8.8.8".parse().unwrap(), self_ip));
    }

    #[tokio::test]
    async fn proxies_with_device_jwt_and_streams_sse() {
        // Mock control plane upstream
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(raw.starts_with("POST /v1/mesh-ai/v1/chat/completions "));
            assert!(raw.to_ascii_lowercase().contains("authorization: bearer dev_jwt_secret"));
            assert!(!raw.to_ascii_lowercase().contains("authorization: bearer fake_app_key"));

            let sse_body = "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\"}\n\ndata: [DONE]\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse_body}",
                sse_body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        // Start local ai_proxy
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let token = Arc::new(RwLock::new("dev_jwt_secret".to_string()));
        let proxy_task = tokio::spawn(run_ai_proxy_on_listener(
            proxy_listener,
            None,
            Some("team.wirebeam.io".to_string()),
            format!("http://{upstream_addr}"),
            token,
        ));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let body = r#"{"model":"wb/fast","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: ai.team.wirebeam.io\r\nAuthorization: Bearer fake_app_key\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp_bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp_bytes))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(resp_str.contains("HTTP/1.1 200 OK"));
        assert!(resp_str.contains("text/event-stream"));
        assert!(resp_str.contains("chat.completion.chunk"));
        assert!(resp_str.contains("[DONE]"));

        upstream_task.await.unwrap();
        proxy_task.abort();
    }

    #[test]
    fn validates_strict_route_allowlist_host_and_origin() {
        assert!(validate_ai_request_route("GET", "/v1/models").is_ok());
        assert!(validate_ai_request_route("POST", "/v1/chat/completions").is_ok());
        assert!(validate_ai_request_route("POST", "/v1/embeddings").is_ok());
        assert!(validate_ai_request_route("POST", "/v1/audio/transcriptions").is_ok());

        // Path traversal and smuggling rejected
        for bad in [
            "/v1/../admin",
            "/v1/%2e%2e/admin",
            "/v1/%2E%2E/models",
            "/v1//models",
            "/v1/models?x=1",
            "/v1/models#frag",
            "/v1/chat\\completions",
            "/v1/unknown",
        ] {
            assert!(validate_ai_request_route("GET", bad).is_err(), "should reject {bad}");
        }

        // Disallowed methods rejected
        assert_eq!(validate_ai_request_route("POST", "/v1/models").unwrap_err().0, 405);
        assert_eq!(validate_ai_request_route("GET", "/v1/chat/completions").unwrap_err().0, 405);
        assert_eq!(validate_ai_request_route("DELETE", "/v1/models").unwrap_err().0, 405);

        let self_ip = Some(Ipv4Addr::new(10, 13, 0, 5));
        assert!(!is_allowed_host("ai.wirebeam.io", self_ip, Some("team.wirebeam.io")));
        assert!(is_allowed_host("ai.team.wirebeam.io:80", self_ip, Some("team.wirebeam.io")));
        assert!(is_allowed_host("127.0.0.1:41822", self_ip, None));
        assert!(is_allowed_host("10.13.0.5", self_ip, None));
        assert!(!is_allowed_host("evil.example.com", self_ip, Some("team.wirebeam.io")));
        assert!(!is_allowed_origin("https://evil.example.com", self_ip, Some("team.wirebeam.io")));
        assert!(is_allowed_origin("http://127.0.0.1:41822", self_ip, None));
    }

    #[tokio::test]
    async fn drops_connection_without_zero_chunk_on_mid_stream_error() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            // Send truncated body (claims Content-Length: 500, sends only 10 bytes then drops)
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 500\r\nConnection: close\r\n\r\ndata: hi\n\n";
            let _ = sock.write_all(resp.as_bytes()).await;
            drop(sock);
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let token = Arc::new(RwLock::new("dev_jwt_secret".to_string()));
        let proxy_task = tokio::spawn(run_ai_proxy_on_listener(
            proxy_listener,
            None,
            Some("team.wirebeam.io".to_string()),
            format!("http://{upstream_addr}"),
            token,
        ));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = "POST /v1/chat/completions HTTP/1.1\r\nHost: ai.team.wirebeam.io\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp_bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp_bytes))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(resp_str.contains("HTTP/1.1 200 OK"));
        assert!(!resp_str.contains("\r\n0\r\n\r\n") && !resp_str.ends_with("0\r\n\r\n"));

        upstream_task.await.unwrap();
        proxy_task.abort();
    }

    #[test]
    fn resolves_ai_bind_addr_dry_run_and_self_ip() {
        if std::env::var("WIREBEAM_AI_ADDR").is_err() {
            let ip = Ipv4Addr::new(10, 13, 0, 5);
            assert_eq!(
                resolve_ai_bind_addr(Some(ip), true),
                DEFAULT_DRY_RUN_AI_ADDR.parse().unwrap()
            );
            assert_eq!(
                resolve_ai_bind_addr(Some(ip), false),
                SocketAddr::new(IpAddr::V4(ip), 80)
            );
            assert_eq!(
                resolve_ai_bind_addr(None, false),
                DEFAULT_DRY_RUN_AI_ADDR.parse().unwrap()
            );
        }
    }

    #[tokio::test]
    async fn chunked_decode_validates_crlf_and_handles_multiple_chunks() {
        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let budget = BodyBudget::new(MAX_TOTAL_INFLIGHT_BODY_BYTES);

        // Valid multi-chunk stream
        let writer = tokio::spawn(async move {
            let (mut s, _) = srv.accept().await.unwrap();
            s.write_all(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").await.unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut guard = budget.try_reserve(0).unwrap();
        let decoded = decode_chunked_body(b"", &mut client, &mut guard).await.unwrap();
        assert_eq!(&decoded, b"hello world");
        writer.await.unwrap();

        // Missing trailing CRLF rejected
        let srv2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = srv2.local_addr().unwrap();
        let writer2 = tokio::spawn(async move {
            let (mut s, _) = srv2.accept().await.unwrap();
            s.write_all(b"5\r\nhelloXX0\r\n\r\n").await.unwrap();
        });
        let mut client2 = TcpStream::connect(addr2).await.unwrap();
        let mut guard2 = budget.try_reserve(0).unwrap();
        assert!(decode_chunked_body(b"", &mut client2, &mut guard2).await.is_err());
        writer2.await.unwrap();

        // Global budget exhaustion rejects chunk BEFORE reading its payload from the socket.
        let tight_budget = BodyBudget::new(4);
        let srv3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = srv3.local_addr().unwrap();
        let writer3 = tokio::spawn(async move {
            let (mut s, _) = srv3.accept().await.unwrap();
            let _ = s.write_all(b"10\r\n").await;
            // Intentionally send zero payload bytes; decode must fail immediately with 503.
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let mut client3 = TcpStream::connect(addr3).await.unwrap();
        let mut guard3 = tight_budget.try_reserve(0).unwrap();
        let err = tokio::time::timeout(
            Duration::from_millis(100),
            decode_chunked_body(b"", &mut client3, &mut guard3),
        )
        .await
        .expect("should reject before waiting for payload bytes")
        .unwrap_err();
        assert_eq!(err.0, 503);
        assert_eq!(tight_budget.used.load(Ordering::SeqCst), 0);
        writer3.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_oversized_headers_and_body_and_blocks_redirects() {
        let budget = BodyBudget::new(MAX_TOTAL_INFLIGHT_BODY_BYTES);

        // Oversized headers -> 431
        let srv_hdr = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_hdr = srv_hdr.local_addr().unwrap();
        let big_hdr = format!("GET /v1/models HTTP/1.1\r\nX-Pad: {}\r\n\r\n", "a".repeat(MAX_HEADER_BYTES + 64));
        let w1 = tokio::spawn(async move {
            let (mut s, _) = srv_hdr.accept().await.unwrap();
            let _ = s.write_all(big_hdr.as_bytes()).await;
        });
        let mut c1 = TcpStream::connect(addr_hdr).await.unwrap();
        let err_hdr = read_http_request(&mut c1, &budget).await.err().unwrap();
        assert_eq!(err_hdr.0, 431);
        w1.await.unwrap();

        // Oversized Content-Length -> 413
        let srv_body = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_body = srv_body.local_addr().unwrap();
        let big_cl = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        let w2 = tokio::spawn(async move {
            let (mut s, _) = srv_body.accept().await.unwrap();
            let _ = s.write_all(big_cl.as_bytes()).await;
        });
        let mut c2 = TcpStream::connect(addr_body).await.unwrap();
        let err_body = read_http_request(&mut c2, &budget).await.err().unwrap();
        assert_eq!(err_body.0, 413);
        w2.await.unwrap();

        // Non-HTTPS non-loopback control_url refused.
        let p_bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(run_ai_proxy_on_listener(
            p_bad,
            None,
            None,
            "http://evil.example.com".to_string(),
            Arc::new(RwLock::new("tok".into())),
        )
        .await
        .is_err());

        // Upstream 302 redirect is NOT followed.
        let secret_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let secret_addr = secret_target.local_addr().unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut s, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{secret_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(run_ai_proxy_on_listener(
            proxy_listener,
            None,
            None,
            format!("http://{upstream_addr}"),
            Arc::new(RwLock::new("dev_jwt".into())),
        ));
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp_bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp_bytes))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(resp_str.starts_with("HTTP/1.1 302 Found"));
        // Redirect target must never receive a connection.
        assert!(tokio::time::timeout(Duration::from_millis(100), secret_target.accept()).await.is_err());
        up_task.await.unwrap();
        proxy_task.abort();

        // Upstream 204 No Content omits Transfer-Encoding: chunked.
        let upstream2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream2_addr = upstream2.local_addr().unwrap();
        let up2_task = tokio::spawn(async move {
            let (mut s, _) = upstream2.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let p2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2_addr = p2.local_addr().unwrap();
        let p2_task = tokio::spawn(run_ai_proxy_on_listener(
            p2,
            None,
            None,
            format!("http://{upstream2_addr}"),
            Arc::new(RwLock::new("dev_jwt".into())),
        ));
        let mut c3 = TcpStream::connect(p2_addr).await.unwrap();
        c3.write_all(b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut r3 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), c3.read_to_end(&mut r3))
            .await
            .unwrap()
            .unwrap();
        let r3_str = String::from_utf8_lossy(&r3);
        assert!(r3_str.starts_with("HTTP/1.1 204 No Content"));
        assert!(!r3_str.to_ascii_lowercase().contains("transfer-encoding: chunked"));
        up2_task.await.unwrap();
        p2_task.abort();
    }
}
