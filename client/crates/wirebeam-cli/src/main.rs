use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::json;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use wirebeam_core::config::{
    is_allowed_control_url, store_private_key_secure, validate_network_id, DeviceConfig,
    MultiNetworkConfig,
};
use wirebeam_core::crypto::WirebeamKeypair;
use wirebeam_core::{DEFAULT_CONTROL_URL, VERSION};

const JOIN_TOKEN_PREFIX: &str = "wb_join_";
const MAX_IPC_LINE_BYTES: usize = 65_536;
const MAX_UPDATE_ARCHIVE_BYTES: u64 = 200 * 1024 * 1024; // 200 MiB

#[cfg(unix)]
fn current_euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

fn encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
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

fn require_allowed_control_url(url: &str) -> Result<String, Box<dyn std::error::Error>> {
    let trimmed = url.trim().trim_end_matches('/').to_string();
    if !is_allowed_control_url(&trimmed) {
        return Err(
            "Refusing insecure control-plane URL: must use https:// (or loopback http:// for local testing)."
                .into(),
        );
    }
    Ok(trimmed)
}

fn build_http_client() -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?)
}

fn build_update_http_client() -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    Ok(reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                attempt.error("too many redirects")
            } else if !is_allowed_releases_url(attempt.url().as_str()) {
                attempt.error("refusing redirect to disallowed non-HTTPS releases URL")
            } else {
                attempt.follow()
            }
        }))
        .build()?)
}

fn read_secret_input(
    raw_arg: Option<String>,
    file_path: Option<PathBuf>,
    stdin_flag: bool,
    env_var: &str,
    label: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(path) = file_path {
        let mut s = wirebeam_core::config::read_secret_file_to_string(&path)
            .map_err(|e| format!("Failed reading {label} file {}: {e}", path.display()))?;
        let trimmed = s.trim().to_string();
        s.clear();
        if trimmed.is_empty() {
            return Err(format!("{label} file {} is empty.", path.display()).into());
        }
        return Ok(Some(trimmed));
    }
    if stdin_flag || raw_arg.as_deref() == Some("-") {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let trimmed = buf.trim().to_string();
        if trimmed.is_empty() {
            return Err(format!("{label} from stdin was empty.").into());
        }
        return Ok(Some(trimmed));
    }
    if let Some(val) = raw_arg {
        let trimmed = val.trim().to_string();
        if !trimmed.is_empty() {
            eprintln!(
                "Warning: passing {label} on argv exposes it via process listings; prefer --{label}-stdin, --{label}-file, or {env_var}."
            );
            return Ok(Some(trimmed));
        }
    }
    if let Ok(env_val) = std::env::var(env_var) {
        let trimmed = env_val.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed));
        }
    }
    Ok(None)
}

#[derive(Debug, Deserialize)]
struct JoinTokenPayload {
    u: String,
    n: String,
    k: String,
}

fn default_socket_path() -> String {
    if let Ok(env_sock) = std::env::var("WIREBEAM_SOCKET") {
        let trimmed = env_sock.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    #[cfg(unix)]
    {
        let root_sock = "/var/run/wirebeam/daemon.sock";
        if std::path::Path::new(root_sock).exists() {
            return root_sock.to_string();
        }
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                let candidate = format!("{trimmed}/wirebeam/daemon.sock");
                if std::path::Path::new(&candidate).exists() {
                    return candidate;
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                let candidate = format!("{trimmed}/.config/wirebeam/daemon.sock");
                if std::path::Path::new(&candidate).exists() {
                    return candidate;
                }
            }
        }
        root_sock.to_string()
    }
    #[cfg(not(unix))]
    {
        "/var/run/wirebeam/daemon.sock".to_string()
    }
}

#[derive(Parser)]
#[command(name = "wirebeam", version = VERSION, about = "Wirebeam zero-maintenance mesh VPN CLI")]
struct Cli {
    #[arg(long, default_value_t = default_socket_path())]
    socket: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Authenticate and register this device with Wirebeam
    Login {
        #[arg(long, default_value = DEFAULT_CONTROL_URL)]
        control_plane: String,
        /// Join token (prefer --key-stdin, --key-file, or WIREBEAM_JOIN_TOKEN; '-' reads stdin)
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        key_stdin: bool,
        #[arg(long)]
        network: Option<String>,
        /// Auth key (prefer --auth-key-stdin, --auth-key-file, or WIREBEAM_AUTH_KEY; '-' reads stdin)
        #[arg(long)]
        auth_key: Option<String>,
        #[arg(long)]
        auth_key_file: Option<PathBuf>,
        #[arg(long)]
        auth_key_stdin: bool,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Join a network in one step using a wb_join_... token
    Join {
        /// Join token (omit or pass '-' to read stdin, or use --token-file / WIREBEAM_JOIN_TOKEN)
        token: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        token_stdin: bool,
        #[arg(long)]
        name: Option<String>,
    },
    /// Connect to your Wirebeam mesh (auto-starts daemon and guides first-time login)
    Up {
        #[arg(long, default_value = DEFAULT_CONTROL_URL)]
        control_plane: String,
        /// Join token (prefer --key-stdin, --key-file, or WIREBEAM_JOIN_TOKEN; '-' reads stdin)
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        key_stdin: bool,
        #[arg(long)]
        name: Option<String>,
    },
    /// Disconnect the Wirebeam tunnel
    Down,
    /// Show mesh status and connected peers
    Status,
    /// List enrolled, connected, and available (owned/invited) networks
    Networks,
    /// Connect an additional network simultaneously (auto-enrolls if needed)
    Connect {
        /// Network ID or name
        network: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Disconnect a single network while leaving others connected
    Disconnect {
        /// Network ID or name
        network: String,
    },
    /// Resolve a peer DNS name (<node>.wirebeam.io)
    Ping { host: String },
    /// Select or clear an exit node
    ExitNode { name: Option<String> },
    /// Print active deterministic ACL rules
    Rules,
    /// Inspect Wirebeam AI Binding status
    Ai {
        #[command(subcommand)]
        action: AiCommands,
    },
    /// Create a Cloudflare-edge HTTPS tunnel to a local port (private by default)
    Share {
        port: u16,
        #[arg(long)]
        slug: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        public: bool,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long)]
        https: bool,
        #[arg(long)]
        label: Option<String>,
    },
    /// Manage HTTPS edge tunnels
    Tunnel {
        #[command(subcommand)]
        action: TunnelCommands,
    },
    /// Ensure a local Curve25519 keypair exists and print its public key
    Pubkey,
    /// Download and install the latest Wirebeam CLI & daemon release
    Update {
        #[arg(long)]
        releases_url: Option<String>,
    },
    /// Show Wirebeam CLI version
    Version,
}

#[derive(Subcommand)]
enum AiCommands {
    /// Show whether Wirebeam AI Binding is enabled and its local endpoint
    Status,
}

#[derive(Subcommand)]
enum TunnelCommands {
    /// List HTTPS tunnels in this network
    List,
    /// Remove a tunnel by ID, slug, or slug.domain
    Rm { target: String },
    /// Change tunnel access mode (private or public)
    Access { target: String, mode: String },
}

fn decode_join_token(token: &str) -> Result<(String, String, String), String> {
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
        return Err("Invalid join token: malformed network ID.".to_string());
    }
    if !wirebeam_core::config::is_allowed_control_url(&control_url) {
        return Err("Invalid join token: control_url must use https:// (or loopback http:// for local testing).".to_string());
    }
    Ok((control_url, payload.n, payload.k))
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<String> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "IPC response exceeded maximum length",
                ));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC response exceeded maximum length",
            ));
        }
        buf.extend_from_slice(available);
        let len = available.len();
        reader.consume(len);
    }
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

async fn send_ipc(socket: &str, payload: serde_json::Value) -> Result<String, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    let stream = {
        let s = tokio::net::UnixStream::connect(socket).await?;
        let cred = s.peer_cred()?;
        let euid = current_euid();
        if cred.uid() != 0 && cred.uid() != euid {
            return Err(format!(
                "Refusing IPC connection to {socket}: unexpected daemon peer UID {} (expected 0 or {euid}).",
                cred.uid()
            )
            .into());
        }
        s
    };
    #[cfg(not(unix))]
    let stream = {
        let _ = socket;
        let addr = std::env::var("WIREBEAM_IPC_ADDR").unwrap_or_else(|_| "127.0.0.1:41821".into());
        tokio::net::TcpStream::connect(&addr).await?
    };

    let (reader, mut writer) = tokio::io::split(stream);
    #[cfg(not(unix))]
    {
        let token_path = DeviceConfig::default_dir().join("ipc.token");
        let token = wirebeam_core::config::read_secret_file_to_string(&token_path)
            .map_err(|e| format!("Failed to read Windows IPC token at {}: {e}", token_path.display()))?;
        let framed = format!("AUTH {}\t{}", token.trim(), payload);
        writer.write_all(framed.as_bytes()).await?;
    }
    #[cfg(unix)]
    writer.write_all(payload.to_string().as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    let mut reader = BufReader::new(reader);
    let line = tokio::time::timeout(
        Duration::from_secs(15),
        read_bounded_line(&mut reader, MAX_IPC_LINE_BYTES),
    )
    .await
    .map_err(|_| "Timed out waiting for daemon IPC response")??;
    Ok(line)
}

fn sanitize_hostname(raw: &str) -> String {
    let cleaned: String = raw
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    cleaned.trim_matches('-').chars().take(32).collect()
}

fn default_node_name(override_name: Option<String>) -> String {
    if let Some(n) = override_name {
        let s = sanitize_hostname(&n);
        if !s.is_empty() {
            return s;
        }
    }
    let h = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .unwrap_or_else(|| "wirebeam-node".into());
    let s = sanitize_hostname(h.trim());
    if s.is_empty() {
        "wirebeam-node".into()
    } else {
        s
    }
}

fn prompt_line(label: &str) -> Result<String, Box<dyn std::error::Error>> {
    print!("{label}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn find_daemon_binary() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(if cfg!(windows) {
                "wirebeam-daemon.exe"
            } else {
                "wirebeam-daemon"
            });
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from("wirebeam-daemon")
}

async fn ensure_daemon_and_up(socket: &str) -> Result<String, Box<dyn std::error::Error>> {
    if let Ok(resp) = send_ipc(socket, json!({ "cmd": "up" })).await {
        return Ok(resp);
    }

    let bin = find_daemon_binary();
    let _ = StdCommand::new(&bin)
        .env("WIREBEAM_SOCKET", socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Could not start {} automatically ({e}). Start wirebeam-daemon manually.", bin.display()))?;

    for _ in 0..15 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(resp) = send_ipc(socket, json!({ "cmd": "up" })).await {
            return Ok(resp);
        }
    }

    Err(format!(
        "Started {} in background, but could not reach IPC socket {socket} within 1.5s.",
        bin.display()
    )
    .into())
}

async fn register_with_auth_key(
    base: &str,
    net_id: &str,
    auth_key: &str,
    name: Option<String>,
) -> Result<DeviceConfig, Box<dyn std::error::Error>> {
    let base = require_allowed_control_url(base)?;
    if !validate_network_id(net_id) {
        return Err(format!("Invalid network ID '{net_id}'.").into());
    }
    let key_path = DeviceConfig::default_key_path();
    let kp = WirebeamKeypair::load_or_generate(&key_path)?;
    store_private_key_secure(&kp, &key_path)?;
    let node_name = default_node_name(name);

    let client = build_http_client()?;
    let res = client
        .post(format!("{base}/v1/networks/{}/nodes", encode_path_segment(net_id)))
        .json(&json!({
            "name": node_name,
            "wg_public_key": kp.public_base64(),
            "auth_key": auth_key,
            "os": std::env::consts::OS,
            "client_version": VERSION,
        }))
        .send()
        .await?;
    let status = res.status();
    let body: serde_json::Value = res.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        let err = body
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("request rejected");
        return Err(format!("Registration failed (HTTP {status}): {err}").into());
    }
    if let Some(err) = body.get("error").and_then(|v| v.as_str()) {
        return Err(format!("Registration failed: {err}").into());
    }
    let device_token = body["device_token"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("Registration response missing device_token.")?
        .to_string();
    let cfg = DeviceConfig {
        control_url: base,
        network_id: net_id.to_string(),
        network_name: body["network_name"].as_str().unwrap_or("").to_string(),
        cidr_prefix: body["cidr_prefix"].as_str().map(|s| s.to_string()),
        node_id: body["node"]["id"].as_str().unwrap_or("").to_string(),
        node_name: body["node"]["name"].as_str().unwrap_or(&node_name).to_string(),
        dns_suffix: body["dns_suffix"].as_str().unwrap_or("").to_string(),
        ipv4_cidr: body["node"]["ipv4_cidr"].as_str().unwrap_or("10.13.0.2/32").to_string(),
        device_token,
        public_key: kp.public_base64(),
        private_key_path: key_path.to_string_lossy().to_string(),
    };
    cfg.save(&DeviceConfig::default_path())?;
    let cfg_clone = cfg.clone();
    MultiNetworkConfig::update_locked(
        &MultiNetworkConfig::default_path(),
        &DeviceConfig::default_path(),
        |multi| {
            multi.upsert_profile(cfg_clone, true);
            ((), true)
        },
    )?;
    println!("Connected node '{}' ({})", cfg.node_name, cfg.ipv4_cidr);
    println!("Saved device config to {}", DeviceConfig::default_path().display());
    Ok(cfg)
}

async fn interactive_email_login(
    base: &str,
    initial_email: Option<String>,
    name: Option<String>,
) -> Result<DeviceConfig, Box<dyn std::error::Error>> {
    let base = require_allowed_control_url(base)?;
    let email = match initial_email {
        Some(e) if !e.trim().is_empty() => e.trim().to_string(),
        _ => prompt_line("Email address: ")?,
    };
    if email.is_empty() {
        return Err("Email address is required.".into());
    }

    let client = build_http_client()?;
    let send_res = client
        .post(format!("{base}/v1/auth/magic-link"))
        .json(&json!({ "email": email }))
        .send()
        .await?;
    let send_status = send_res.status();
    let send_body: serde_json::Value = send_res.json().await.unwrap_or_else(|_| json!({}));
    if !send_status.is_success() {
        let err = send_body
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("request rejected");
        return Err(format!("Could not send sign-in code (HTTP {send_status}): {err}").into());
    }
    if let Some(err) = send_body.get("error").and_then(|v| v.as_str()) {
        return Err(format!("Could not send sign-in code: {err}").into());
    }
    println!("Sent a 6-digit sign-in code to {email}.");
    let code = prompt_line("6-digit code: ")?;
    let cleaned_code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if cleaned_code.len() != 6 {
        return Err("Please enter the 6-digit numeric code from your email.".into());
    }

    let verify_res = client
        .post(format!("{base}/v1/auth/verify"))
        .json(&json!({ "email": email, "code": cleaned_code }))
        .send()
        .await?;
    let verify_status = verify_res.status();
    let verify_body: serde_json::Value = verify_res.json().await.unwrap_or_else(|_| json!({}));
    if !verify_status.is_success() {
        let err = verify_body
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Invalid or expired code.");
        return Err(format!("Sign-in failed (HTTP {verify_status}): {err}").into());
    }
    let user_token = verify_body
        .get("token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            verify_body
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Invalid or expired code.")
                .to_string()
        })?;

    // Fetch existing network or create default "personal" network
    let nets_res = client
        .get(format!("{base}/v1/networks"))
        .bearer_auth(user_token)
        .send()
        .await?;
    let nets_status = nets_res.status();
    let nets_body: serde_json::Value = nets_res.json().await.unwrap_or_else(|_| json!({}));
    if !nets_status.is_success() {
        return Err(format!("Failed to list networks (HTTP {nets_status}).").into());
    }
    let net_obj = if let Some(first) = nets_body["networks"].as_array().and_then(|a| a.first()) {
        first.clone()
    } else {
        let create_res = client
            .post(format!("{base}/v1/networks"))
            .bearer_auth(user_token)
            .json(&json!({ "name": "personal" }))
            .send()
            .await?;
        let create_status = create_res.status();
        let create_body: serde_json::Value = create_res.json().await.unwrap_or_else(|_| json!({}));
        if !create_status.is_success() {
            return Err(format!("Failed to create default network (HTTP {create_status}).").into());
        }
        create_body["network"].clone()
    };

    let net_id = net_obj["id"]
        .as_str()
        .ok_or("Could not resolve network ID.")?
        .to_string();
    if !validate_network_id(&net_id) {
        return Err(format!("Control plane returned invalid network ID '{net_id}'.").into());
    }
    let net_name = net_obj["name"].as_str().unwrap_or("").to_string();
    let net_cidr = net_obj["cidr_prefix"].as_str().map(|s| s.to_string());
    let mut dns_suffix = net_obj["dns_suffix"].as_str().unwrap_or("").to_string();

    let key_path = DeviceConfig::default_key_path();
    let kp = WirebeamKeypair::load_or_generate(&key_path)?;
    store_private_key_secure(&kp, &key_path)?;
    let node_name = default_node_name(name);

    let reg_res = client
        .post(format!("{base}/v1/networks/{}/nodes", encode_path_segment(&net_id)))
        .bearer_auth(user_token)
        .json(&json!({
            "name": node_name,
            "wg_public_key": kp.public_base64(),
            "os": std::env::consts::OS,
            "client_version": VERSION,
        }))
        .send()
        .await?;
    let reg_status = reg_res.status();
    let reg_body: serde_json::Value = reg_res.json().await.unwrap_or_else(|_| json!({}));
    if !reg_status.is_success() {
        let err = reg_body
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("request rejected");
        return Err(format!("Device registration failed (HTTP {reg_status}): {err}").into());
    }
    if let Some(err) = reg_body.get("error").and_then(|v| v.as_str()) {
        return Err(format!("Device registration failed: {err}").into());
    }

    let device_token = reg_body["device_token"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("Device registration response missing device_token.")?
        .to_string();

    let node_id = reg_body["node"]["id"].as_str().unwrap_or("").to_string();
    if !node_id.is_empty() {
        let _ = client
            .patch(format!(
                "{base}/v1/networks/{}/nodes/{}",
                encode_path_segment(&net_id),
                encode_path_segment(&node_id)
            ))
            .bearer_auth(user_token)
            .json(&json!({ "approved": true }))
            .send()
            .await;
    }

    if dns_suffix.is_empty() {
        dns_suffix = reg_body["dns_suffix"].as_str().unwrap_or("").to_string();
    }

    let cfg = DeviceConfig {
        control_url: base.clone(),
        network_id: net_id,
        network_name: net_name,
        cidr_prefix: net_cidr,
        node_id,
        node_name: reg_body["node"]["name"].as_str().unwrap_or(&node_name).to_string(),
        dns_suffix,
        ipv4_cidr: reg_body["node"]["ipv4_cidr"].as_str().unwrap_or("10.13.0.2/32").to_string(),
        device_token,
        public_key: kp.public_base64(),
        private_key_path: key_path.to_string_lossy().to_string(),
    };
    cfg.save(&DeviceConfig::default_path())?;
    let cfg_clone = cfg.clone();
    let user_tok = user_token.to_string();
    MultiNetworkConfig::update_locked(
        &MultiNetworkConfig::default_path(),
        &DeviceConfig::default_path(),
        |multi| {
            multi.control_url = base;
            multi.user_token = Some(user_tok);
            multi.upsert_profile(cfg_clone, true);
            ((), true)
        },
    )?;
    println!("Connected '{}' ({})", cfg.node_name, cfg.ipv4_cidr);
    Ok(cfg)
}

#[derive(Debug, Deserialize)]
struct ReleaseTarget {
    url: String,
    sha256: String,
    sig: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReleaseManifest {
    version: String,
    build: String,
    #[allow(dead_code)]
    sig: Option<String>,
    targets: std::collections::HashMap<String, ReleaseTarget>,
}

fn parse_semver_triplet(v: &str) -> Option<(u64, u64, u64)> {
    let stripped = v.trim().trim_start_matches(['v', 'V']);
    let core = stripped.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver_triplet(current), parse_semver_triplet(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

fn is_safe_archive_entry(entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return false;
    }
    if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        return false;
    }
    !trimmed.split(['/', '\\']).any(|p| p == "..")
}

fn is_safe_tar_verbose_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Some(first) = trimmed.chars().next() else {
        return false;
    };
    if !matches!(first, '-' | 'd') {
        return false;
    }
    !(trimmed.contains(" -> ") || trimmed.contains(" link to "))
}

fn resolve_releases_url(cli_arg: Option<&str>) -> String {
    if let Some(arg) = cli_arg {
        let trimmed = arg.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(env_url) = std::env::var("WIREBEAM_RELEASES_URL") {
        let trimmed = env_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "https://wirebeam.io/releases".to_string()
}

fn fixed_tool_path(candidates: &[&str]) -> Result<PathBuf, Box<dyn std::error::Error>> {
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    Err(format!("Required system tool not found at fixed path(s): {}", candidates.join(", ")).into())
}

#[cfg(target_os = "windows")]
fn windows_system_tool(rel_under_system32: &str) -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    Path::new(&sys_root).join("System32").join(rel_under_system32)
}

fn validate_install_dir(raw: &str) -> Result<String, Box<dyn std::error::Error>> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("Invalid WIREBEAM_INSTALL_DIR: contains control characters.".into());
    }
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("Invalid WIREBEAM_INSTALL_DIR: empty.".into());
    }
    let p = Path::new(trimmed);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("Invalid WIREBEAM_INSTALL_DIR: must be an absolute path without '..'.".into());
    }
    Ok(trimmed.to_string())
}

#[allow(dead_code)]
fn resolve_install_dir() -> Result<String, Box<dyn std::error::Error>> {
    if let Ok(env_dir) = std::env::var("WIREBEAM_INSTALL_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return validate_install_dir(trimmed);
        }
    }
    Ok("/usr/local/bin".to_string())
}

fn is_allowed_releases_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if parsed.host_str().is_none() {
        return false;
    }
    if parsed.scheme() == "https" {
        return true;
    }
    if cfg!(debug_assertions) || cfg!(test) {
        return parsed.scheme() == "http"
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    }
    false
}

fn current_target_triple() -> Result<&'static str, Box<dyn std::error::Error>> {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("aarch64", "macos") => Ok("aarch64-apple-darwin"),
        ("x86_64", "macos") => Ok("x86_64-apple-darwin"),
        ("x86_64", "linux") => Ok("x86_64-unknown-linux-gnu"),
        ("aarch64", "linux") => Ok("aarch64-unknown-linux-gnu"),
        ("x86_64", "windows") => Ok("x86_64-pc-windows-msvc"),
        (arch, os) => Err(format!("Unsupported platform for self-update: {arch}-{os}").into()),
    }
}

fn make_temp_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let nonce = wirebeam_core::crypto::random_hex_token(16);
    let tmp_dir = std::env::temp_dir().join(format!("wb-update-{nonce}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&tmp_dir)?;
    }
    #[cfg(target_os = "windows")]
    {
        std::fs::DirBuilder::new().create(&tmp_dir)?;
        let icacls = windows_system_tool("icacls.exe");
        let dir_str = tmp_dir.to_string_lossy().into_owned();
        let status = StdCommand::new(&icacls)
            .args([
                &dir_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)(F)",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)(F)",
            ])
            .status();
        if !matches!(status, Ok(s) if s.success()) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to apply restrictive ACL to temporary update directory.".into());
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        std::fs::DirBuilder::new().create(&tmp_dir)?;
    }
    Ok(tmp_dir)
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false)
}

fn sha256_file_hex(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    #[cfg(target_os = "windows")]
    let out = {
        let ps_exe = windows_system_tool("WindowsPowerShell\\v1.0\\powershell.exe");
        let escaped = path.to_string_lossy().replace('\'', "''");
        let script = format!("(Get-FileHash -LiteralPath '{escaped}' -Algorithm SHA256).Hash.ToLower()");
        StdCommand::new(&ps_exe)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()?
    };
    #[cfg(target_os = "macos")]
    let out = {
        let shasum = fixed_tool_path(&["/usr/bin/shasum"])?;
        StdCommand::new(shasum).args(["-a", "256"]).arg(path).output()?
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let out = {
        let sha256sum = fixed_tool_path(&["/usr/bin/sha256sum", "/bin/sha256sum"])?;
        StdCommand::new(sha256sum).arg(path).output()?
    };
    if !out.status.success() {
        return Err("Failed to compute SHA-256 checksum.".into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let hash = text.split_whitespace().next().unwrap_or("").to_lowercase();
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Unexpected SHA-256 output.".into());
    }
    Ok(hash)
}

async fn download_to_file_capped(
    client: &reqwest::Client,
    url: &str,
    dst: &Path,
    max_bytes: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut resp = client.get(url).send().await?.error_for_status()?;
    if !is_allowed_releases_url(resp.url().as_str()) {
        return Err("Release archive redirect targeted an insecure non-HTTPS URL.".into());
    }
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes {
            return Err(format!("Release archive exceeds maximum size limit ({cl} bytes).").into());
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dst)?;
    let mut total = 0u64;
    while let Some(chunk) = resp.chunk().await? {
        total = total.saturating_add(chunk.len() as u64);
        if total > max_bytes {
            drop(file);
            let _ = std::fs::remove_file(dst);
            return Err(format!("Release archive exceeded maximum size limit ({max_bytes} bytes).").into());
        }
        file.write_all(&chunk)?;
    }
    file.flush()?;
    Ok(())
}

async fn run_self_update(releases_url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let base = releases_url.trim_end_matches('/');
    if !is_allowed_releases_url(base) {
        return Err("Refusing to download updates over an insecure non-HTTPS URL.".into());
    }
    let target_key = current_target_triple()?;
    let client = build_update_http_client()?;
    let manifest_resp = client
        .get(format!("{base}/latest.json"))
        .header("Cache-Control", "no-cache")
        .send()
        .await?
        .error_for_status()?;
    if !is_allowed_releases_url(manifest_resp.url().as_str()) {
        return Err("Refusing release manifest redirected to an insecure non-HTTPS URL.".into());
    }
    let manifest: ReleaseManifest = manifest_resp.json().await?;
    if !is_newer_version(VERSION, &manifest.version) {
        println!(
            "Wirebeam is already up to date (current v{VERSION}, latest v{}).",
            manifest.version
        );
        return Ok(());
    }
    let target = manifest
        .targets
        .get(target_key)
        .ok_or_else(|| format!("No release target found for {target_key}"))?;
    if !is_allowed_releases_url(&target.url) {
        return Err("Refusing to download release archive over an insecure non-HTTPS URL.".into());
    }
    // Release builds never honor runtime override flags (WIREBEAM_ALLOW_UNSIGNED_UPDATES /
    // WIREBEAM_ALLOW_CUSTOM_PUBKEY / WIREBEAM_RELEASE_PUBKEY).
    #[cfg(debug_assertions)]
    let (env_pubkey, allow_custom, allow_unsigned) = (
        std::env::var("WIREBEAM_RELEASE_PUBKEY").ok(),
        matches!(
            std::env::var("WIREBEAM_ALLOW_CUSTOM_PUBKEY").as_deref(),
            Ok("1" | "true" | "TRUE")
        ),
        true,
    );
    #[cfg(not(debug_assertions))]
    let (env_pubkey, allow_custom, allow_unsigned): (Option<String>, bool, bool) =
        (None, false, false);

    let release_pubkey = resolve_release_pubkey(
        option_env!("WIREBEAM_RELEASE_PUBKEY"),
        env_pubkey.as_deref(),
        allow_custom,
        allow_unsigned,
    )?;
    if let Some(pubkey_b64) = release_pubkey {
        let sig_b64 = target
            .sig
            .as_deref()
            .or(manifest.sig.as_deref())
            .ok_or("Release manifest is missing required Ed25519 signature (`sig`).")?;
        let signed_msg = format!(
            "{}:{}:{}:{}",
            manifest.version, manifest.build, target_key, target.sha256
        );
        wirebeam_core::crypto::verify_ed25519_signature(
            &pubkey_b64,
            signed_msg.as_bytes(),
            sig_b64,
        )
        .map_err(|_| "Release manifest Ed25519 signature verification failed!")?;
        println!("Ed25519 release manifest signature verified.");
    }

    println!(
        "Downloading Wirebeam v{} ({}) for {target_key}...",
        manifest.version, manifest.build
    );
    let tmp_dir = make_temp_dir()?;
    let archive_name = if cfg!(target_os = "windows") {
        "update.zip"
    } else {
        "update.tar.gz"
    };
    let archive_path = tmp_dir.join(archive_name);
    if let Err(e) = download_to_file_capped(&client, &target.url, &archive_path, MAX_UPDATE_ARCHIVE_BYTES).await {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(e);
    }

    let actual = match sha256_file_hex(&archive_path) {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(e);
        }
    };
    if actual != target.sha256.to_lowercase() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "Checksum mismatch: expected {}, got {}",
            target.sha256, actual
        )
        .into());
    }

    #[cfg(target_os = "windows")]
    {
        let ps_exe = windows_system_tool("WindowsPowerShell\\v1.0\\powershell.exe");
        let src_escaped = archive_path.to_string_lossy().replace('\'', "''");
        let dst_escaped = tmp_dir.to_string_lossy().replace('\'', "''");
        let ps = format!(
            "Add-Type -AssemblyName System.IO.Compression.FileSystem; $z = [System.IO.Compression.ZipFile]::OpenRead('{src_escaped}'); try {{ foreach ($e in $z.Entries) {{ $n = $e.FullName; if ($n -match '(^|[\\\\/])\\.\\.([\\\\/]|$)' -or $n.StartsWith('/') -or $n.StartsWith('\\') -or $n -match '^[A-Za-z]:') {{ throw \"Unsafe archive entry: $n\" }} }} }} finally {{ $z.Dispose() }}; Expand-Archive -LiteralPath '{src_escaped}' -DestinationPath '{dst_escaped}' -Force"
        );
        let extract = StdCommand::new(&ps_exe)
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .status()?;
        if !extract.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to extract verified update zip archive.".into());
        }
        let new_cli = tmp_dir.join("wirebeam.exe");
        let new_daemon = tmp_dir.join("wirebeam-daemon.exe");
        if !is_regular_non_symlink(&new_cli) || !is_regular_non_symlink(&new_daemon) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Update archive is missing regular wirebeam.exe or wirebeam-daemon.exe binaries.".into());
        }
        let exe_path = std::env::current_exe()?;
        let exe_dir = exe_path
            .parent()
            .ok_or("Current executable has no parent directory.")?;
        let cli_dst = exe_dir.join("wirebeam.exe");
        let daemon_dst = exe_dir.join("wirebeam-daemon.exe");
        let cli_old = exe_dir.join("wirebeam.exe.old");
        let daemon_old = exe_dir.join("wirebeam-daemon.exe.old");
        let _ = std::fs::remove_file(&cli_old);
        let _ = std::fs::remove_file(&daemon_old);
        if cli_dst.exists() {
            std::fs::rename(&cli_dst, &cli_old)?;
        }
        if let Err(e) = std::fs::copy(&new_cli, &cli_dst) {
            if cli_old.exists() {
                let _ = std::fs::rename(&cli_old, &cli_dst);
            }
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(e.into());
        }
        if daemon_dst.exists() {
            std::fs::rename(&daemon_dst, &daemon_old)?;
        }
        if let Err(e) = std::fs::copy(&new_daemon, &daemon_dst) {
            if daemon_old.exists() {
                let _ = std::fs::rename(&daemon_old, &daemon_dst);
            }
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(e.into());
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
        println!(
            "Updated Wirebeam to v{} ({}). Restart the Wirebeam service/daemon to activate.",
            manifest.version, manifest.build
        );
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let tar_bin = fixed_tool_path(&["/usr/bin/tar", "/bin/tar"])?;
        let verbose_out = StdCommand::new(&tar_bin)
            .args(["-tvzf"])
            .arg(&archive_path)
            .output()?;
        if !verbose_out.status.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to inspect update archive entry types.".into());
        }
        for line in String::from_utf8_lossy(&verbose_out.stdout).lines() {
            if !is_safe_tar_verbose_line(line) {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(format!("Unsafe archive entry type rejected: {line}").into());
            }
        }

        let list_out = StdCommand::new(&tar_bin)
            .args(["-tzf"])
            .arg(&archive_path)
            .output()?;
        if !list_out.status.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to inspect update archive entries.".into());
        }
        for line in String::from_utf8_lossy(&list_out.stdout).lines() {
            if !is_safe_archive_entry(line) {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(format!("Unsafe archive entry rejected: {line}").into());
            }
        }

        let extract = StdCommand::new(&tar_bin)
            .args(["-xzf"])
            .arg(&archive_path)
            .args(["-C"])
            .arg(&tmp_dir)
            .status()?;
        if !extract.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to extract update archive.".into());
        }

        let install_dir = resolve_install_dir()?;
        let install_path = Path::new(&install_dir);
        wirebeam_core::config::ensure_not_symlink(install_path)?;
        std::fs::create_dir_all(install_path)?;
        let new_cli = tmp_dir.join("wirebeam");
        let new_daemon = tmp_dir.join("wirebeam-daemon");
        if !is_regular_non_symlink(&new_cli) || !is_regular_non_symlink(&new_daemon) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Update archive is missing regular wirebeam or wirebeam-daemon binaries.".into());
        }
        let install_bin = fixed_tool_path(&["/usr/bin/install", "/bin/install"])?;
        let cli_dst = format!("{install_dir}/wirebeam");
        let daemon_dst = format!("{install_dir}/wirebeam-daemon");
        let installed_direct = StdCommand::new(&install_bin)
            .args(["-m", "0755"])
            .arg(&new_cli)
            .arg(&cli_dst)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            && StdCommand::new(&install_bin)
                .args(["-m", "0755"])
                .arg(&new_daemon)
                .arg(&daemon_dst)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

        if !installed_direct {
            let sudo_bin = fixed_tool_path(&["/usr/bin/sudo"])?;
            let install_str = install_bin.to_string_lossy().into_owned();
            let s1 = StdCommand::new(&sudo_bin)
                .args([&install_str, "-m", "0755"])
                .arg(&new_cli)
                .arg(&cli_dst)
                .status()?;
            let s2 = StdCommand::new(&sudo_bin)
                .args([&install_str, "-m", "0755"])
                .arg(&new_daemon)
                .arg(&daemon_dst)
                .status()?;
            if !s1.success() || !s2.success() {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(format!("Failed to install updated binaries to {install_dir}.").into());
            }
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);

        if cfg!(target_os = "linux") {
            if let Ok(systemctl) = fixed_tool_path(&["/usr/bin/systemctl", "/bin/systemctl"]) {
                let _ = StdCommand::new(systemctl)
                    .args(["restart", "wirebeam-daemon"])
                    .status();
            }
        } else if cfg!(target_os = "macos") {
            if let (Ok(sudo_bin), Ok(launchctl)) = (
                fixed_tool_path(&["/usr/bin/sudo"]),
                fixed_tool_path(&["/bin/launchctl"]),
            ) {
                let _ = StdCommand::new(sudo_bin)
                    .arg(launchctl)
                    .args(["kickstart", "-k", "system/io.wirebeam.daemon"])
                    .status();
            }
        }

        println!(
            "Updated Wirebeam to v{} ({}).",
            manifest.version, manifest.build
        );
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Version => {
            println!("wirebeam {VERSION}");
        }
        Commands::Join {
            token,
            token_file,
            token_stdin,
            name,
        } => {
            let join_tok = read_secret_input(
                token,
                token_file,
                token_stdin,
                "WIREBEAM_JOIN_TOKEN",
                "key",
            )?
            .ok_or("Join token is required (pass via stdin with --token-stdin, --token-file, or WIREBEAM_JOIN_TOKEN).")?;
            let (base, net_id, ak) = decode_join_token(&join_tok)?;
            register_with_auth_key(&base, &net_id, &ak, name).await?;
            match ensure_daemon_and_up(&cli.socket).await {
                Ok(resp) => println!("{resp}"),
                Err(e) => eprintln!("Device registered, note: {e}"),
            }
        }
        Commands::Login {
            control_plane,
            key,
            key_file,
            key_stdin,
            network,
            auth_key,
            auth_key_file,
            auth_key_stdin,
            email,
            name,
        } => {
            let join_tok = read_secret_input(
                key,
                key_file,
                key_stdin,
                "WIREBEAM_JOIN_TOKEN",
                "key",
            )?;
            let eff_auth_key = read_secret_input(
                auth_key,
                auth_key_file,
                auth_key_stdin,
                "WIREBEAM_AUTH_KEY",
                "auth-key",
            )?;
            if let Some(join_tok) = join_tok {
                let (base, net_id, ak) = decode_join_token(&join_tok)?;
                register_with_auth_key(&base, &net_id, &ak, name).await?;
            } else if let (Some(net_id), Some(ak)) = (network.as_deref(), eff_auth_key.as_deref()) {
                register_with_auth_key(&control_plane, net_id, ak, name).await?;
            } else {
                interactive_email_login(&control_plane, email, name).await?;
            }
        }
        Commands::Up {
            control_plane,
            key,
            key_file,
            key_stdin,
            name,
        } => {
            let join_tok = read_secret_input(
                key,
                key_file,
                key_stdin,
                "WIREBEAM_JOIN_TOKEN",
                "key",
            )?;
            if let Some(join_tok) = join_tok {
                let (base, net_id, ak) = decode_join_token(&join_tok)?;
                register_with_auth_key(&base, &net_id, &ak, name).await?;
            } else if !DeviceConfig::default_path().exists()
                && MultiNetworkConfig::load_default().networks.is_empty()
            {
                interactive_email_login(&control_plane, None, name).await?;
            }
            println!("{}", ensure_daemon_and_up(&cli.socket).await?);
        }
        Commands::Down => println!("{}", send_ipc(&cli.socket, json!({ "cmd": "down" })).await?),
        Commands::Status => {
            let raw = send_ipc(&cli.socket, json!({ "cmd": "status" })).await?;
            println!("{raw}");
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(nets) = parsed.get("networks").and_then(|v| v.as_array()) {
                    if nets.len() > 1 {
                        println!("Networks:");
                        for n in nets {
                            let nid = n.get("network_id").and_then(|v| v.as_str()).unwrap_or("?");
                            let nname = n.get("network_name").and_then(|v| v.as_str()).unwrap_or(nid);
                            let sfx = n.get("dns_suffix").and_then(|v| v.as_str()).unwrap_or("");
                            let cidr = n.get("cidr_prefix").and_then(|v| v.as_str()).unwrap_or("");
                            let conn = n.get("connected").and_then(|v| v.as_bool()).unwrap_or(false);
                            let marker = if conn { "●" } else { "○" };
                            let extra = if cidr.is_empty() {
                                format!("*.{sfx}")
                            } else {
                                format!("*.{sfx} · {cidr}")
                            };
                            println!("  {marker} {nname} ({nid}) — {extra}");
                        }
                    }
                }
                if let Some(st) = parsed.get("state") {
                    let expired = st.get("key_expired").and_then(|v| v.as_bool()).unwrap_or(false);
                    if expired {
                        eprintln!("WARNING: Device key has EXPIRED. Renew or disable key expiry in the Wirebeam dashboard.");
                    } else if let Some(exp_ms) = st.get("key_expires_at").and_then(|v| v.as_u64()) {
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;
                        let days = exp_ms.saturating_sub(now_ms) / 86_400_000;
                        println!("Key expiry: {days}d remaining");
                    } else if st.get("key_expires_at").is_some() {
                        println!("Key expiry: never");
                    }
                    if let Some(routes) = st.get("egress_routes").and_then(|v| v.as_array()) {
                        let peers = st.get("peers").and_then(|v| v.as_array());
                        let active: Vec<_> = routes
                            .iter()
                            .filter(|r| r.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false))
                            .collect();
                        if !active.is_empty() {
                            println!("Scoped egress routes:");
                            for r in active {
                                let cidr = r.get("cidr").and_then(|v| v.as_str()).unwrap_or("?");
                                let eid = r.get("exit_node_id").and_then(|v| v.as_str()).unwrap_or("?");
                                let (name, ip) = peers
                                    .and_then(|ps| {
                                        ps.iter().find(|p| p.get("id").and_then(|v| v.as_str()) == Some(eid))
                                    })
                                    .map(|p| {
                                        (
                                            p.get("name").and_then(|v| v.as_str()).unwrap_or(eid),
                                            p.get("egress_ip").and_then(|v| v.as_str()).unwrap_or("unknown IP"),
                                        )
                                    })
                                    .unwrap_or((eid, "offline"));
                                println!("  {cidr} -> {name} ({ip})");
                            }
                        }
                    }
                }
            }
        }
        Commands::Networks => {
            let mut multi = MultiNetworkConfig::load_default();
            let ipc_raw = send_ipc(&cli.socket, json!({ "cmd": "networks" })).await.ok();
            let ipc_nets: Vec<serde_json::Value> = ipc_raw
                .as_deref()
                .and_then(|r| serde_json::from_str::<serde_json::Value>(r).ok())
                .and_then(|v| v.get("networks").and_then(|a| a.as_array()).cloned())
                .unwrap_or_default();

            let mut rows: Vec<(String, String, String, String, String, bool)> = Vec::new();
            for n in &ipc_nets {
                let id = n["network_id"].as_str().unwrap_or("").to_string();
                let name = n["network_name"].as_str().unwrap_or(&id).to_string();
                let dns = n["dns_suffix"].as_str().unwrap_or("").to_string();
                let cidr = n["cidr_prefix"].as_str().unwrap_or("").to_string();
                let conn = n["connected"].as_bool().unwrap_or(false);
                rows.push((id, name, dns, cidr, "enrolled".into(), conn));
            }
            for p in &multi.networks {
                if !rows.iter().any(|r| r.0 == p.config.network_id) {
                    rows.push((
                        p.config.network_id.clone(),
                        if p.config.network_name.is_empty() {
                            p.config.network_id.clone()
                        } else {
                            p.config.network_name.clone()
                        },
                        p.config.dns_suffix.clone(),
                        p.config.cidr_prefix.clone().unwrap_or_default(),
                        "enrolled".into(),
                        false,
                    ));
                }
            }
            if let Some(ref utok) = multi.user_token {
                let base_raw = if multi.control_url.is_empty() {
                    DEFAULT_CONTROL_URL
                } else {
                    multi.control_url.as_str()
                };
                if let (Ok(base), Ok(client)) = (require_allowed_control_url(base_raw), build_http_client()) {
                    if let Ok(resp) = client
                        .get(format!("{base}/v1/networks"))
                        .bearer_auth(utok)
                        .send()
                        .await
                    {
                        if resp.status().is_success() {
                            if let Ok(body) = resp.json::<serde_json::Value>().await {
                                if let Some(list) = body.get("networks").and_then(|v| v.as_array()) {
                                    for net in list {
                                        let id = net["id"].as_str().unwrap_or("").to_string();
                                        if id.is_empty() {
                                            continue;
                                        }
                                        let role = net["role"].as_str().unwrap_or("member").to_string();
                                        let name = net["name"].as_str().unwrap_or(&id).to_string();
                                        let dns = net["dns_suffix"].as_str().unwrap_or("").to_string();
                                        let cidr = net["cidr_prefix"].as_str().unwrap_or("").to_string();
                                        if let Some(existing) = rows.iter_mut().find(|r| r.0 == id) {
                                            existing.1 = name;
                                            existing.2 = dns;
                                            existing.3 = cidr;
                                            existing.4 = role;
                                        } else {
                                            rows.push((id, name, dns, cidr, role, false));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if multi.networks.is_empty() && rows.is_empty() {
                println!("No networks found. Run `wirebeam login` or `wirebeam join <token>`.");
            } else {
                for (id, name, dns, cidr, role, connected) in rows {
                    let status = if connected { "connected" } else { "disconnected" };
                    println!("{status:12}  {name} ({id})  [{role}]  *.{dns}  {cidr}");
                }
            }
            let _ = &mut multi;
        }
        Commands::Connect { network, name } => {
            let multi = MultiNetworkConfig::load_default();
            let needle = network.trim().to_lowercase();
            let mut target_id = multi
                .networks
                .iter()
                .find(|p| {
                    p.config.network_id.to_lowercase() == needle
                        || p.config.network_name.to_lowercase() == needle
                })
                .map(|p| p.config.network_id.clone());

            if target_id.is_none() {
                let utok = multi
                    .user_token
                    .clone()
                    .ok_or("Network not enrolled locally. Sign in with `wirebeam login` or use `wirebeam join <token>`.")?;
                let base = require_allowed_control_url(if multi.control_url.is_empty() {
                    DEFAULT_CONTROL_URL
                } else {
                    multi.control_url.as_str()
                })?;
                let client = build_http_client()?;
                let list_resp = client
                    .get(format!("{base}/v1/networks"))
                    .bearer_auth(&utok)
                    .send()
                    .await?;
                let list_status = list_resp.status();
                let list_body: serde_json::Value = list_resp.json().await.unwrap_or_else(|_| json!({}));
                if !list_status.is_success() {
                    return Err(format!("Failed to list networks (HTTP {list_status}).").into());
                }
                let net_obj = list_body
                    .get("networks")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        arr.iter().find(|n| {
                            n["id"].as_str().map(|s| s.to_lowercase()) == Some(needle.clone())
                                || n["name"].as_str().map(|s| s.to_lowercase()) == Some(needle.clone())
                        })
                    })
                    .cloned()
                    .ok_or_else(|| format!("Network '{network}' not found in your account."))?;

                let nid = net_obj["id"].as_str().unwrap_or("").to_string();
                if !validate_network_id(&nid) {
                    return Err(format!("Control plane returned invalid network ID '{nid}'.").into());
                }
                let nname = net_obj["name"].as_str().unwrap_or("").to_string();
                let ndns = net_obj["dns_suffix"].as_str().unwrap_or("").to_string();
                let ncidr = net_obj["cidr_prefix"].as_str().map(|s| s.to_string());
                let key_path = DeviceConfig::default_key_path();
                let kp = WirebeamKeypair::load_or_generate(&key_path)?;
                store_private_key_secure(&kp, &key_path)?;
                let node_name = default_node_name(name);
                let reg_resp = client
                    .post(format!("{base}/v1/networks/{}/nodes", encode_path_segment(&nid)))
                    .bearer_auth(&utok)
                    .json(&json!({
                        "name": node_name,
                        "wg_public_key": kp.public_base64(),
                        "os": std::env::consts::OS,
                        "client_version": VERSION,
                    }))
                    .send()
                    .await?;
                let reg_status = reg_resp.status();
                let reg_body: serde_json::Value = reg_resp.json().await.unwrap_or_else(|_| json!({}));
                if !reg_status.is_success() {
                    let err = reg_body
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("request rejected");
                    return Err(format!("Device registration failed (HTTP {reg_status}): {err}").into());
                }
                if let Some(err) = reg_body.get("error").and_then(|v| v.as_str()) {
                    return Err(format!("Device registration failed: {err}").into());
                }
                let device_token = reg_body["device_token"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Device registration response missing device_token.")?
                    .to_string();
                let node_id = reg_body["node"]["id"].as_str().unwrap_or("").to_string();
                if !node_id.is_empty() {
                    let _ = client
                        .patch(format!(
                            "{base}/v1/networks/{}/nodes/{}",
                            encode_path_segment(&nid),
                            encode_path_segment(&node_id)
                        ))
                        .bearer_auth(&utok)
                        .json(&json!({ "approved": true }))
                        .send()
                        .await;
                }
                let cfg = DeviceConfig {
                    control_url: base,
                    network_id: nid.clone(),
                    network_name: nname,
                    cidr_prefix: ncidr,
                    node_id,
                    node_name: reg_body["node"]["name"].as_str().unwrap_or(&node_name).to_string(),
                    dns_suffix: if ndns.is_empty() {
                        reg_body["dns_suffix"].as_str().unwrap_or("").to_string()
                    } else {
                        ndns
                    },
                    ipv4_cidr: reg_body["node"]["ipv4_cidr"].as_str().unwrap_or("10.13.0.2/32").to_string(),
                    device_token,
                    public_key: kp.public_base64(),
                    private_key_path: key_path.to_string_lossy().to_string(),
                };
                MultiNetworkConfig::update_locked(
                    &MultiNetworkConfig::default_path(),
                    &DeviceConfig::default_path(),
                    |m| {
                        m.upsert_profile(cfg, true);
                        ((), true)
                    },
                )?;
                target_id = Some(nid);
            }

            let nid = target_id.unwrap();
            println!(
                "{}",
                send_ipc(&cli.socket, json!({ "cmd": "connect_network", "network_id": nid })).await?
            );
        }
        Commands::Disconnect { network } => {
            let multi = MultiNetworkConfig::load_default();
            let needle = network.trim().to_lowercase();
            let nid = multi
                .networks
                .iter()
                .find(|p| {
                    p.config.network_id.to_lowercase() == needle
                        || p.config.network_name.to_lowercase() == needle
                })
                .map(|p| p.config.network_id.clone())
                .unwrap_or(network);
            println!(
                "{}",
                send_ipc(&cli.socket, json!({ "cmd": "disconnect_network", "network_id": nid })).await?
            );
        }
        Commands::Ping { host } => println!("{}", send_ipc(&cli.socket, json!({ "cmd": "resolve", "name": host })).await?),
        Commands::ExitNode { name } => println!("{}", send_ipc(&cli.socket, json!({ "cmd": "exit_node", "name": name })).await?),
        Commands::Rules => println!("{}", send_ipc(&cli.socket, json!({ "cmd": "rules" })).await?),
        Commands::Ai { action: AiCommands::Status } => {
            let raw = send_ipc(&cli.socket, json!({ "cmd": "status" })).await?;
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) {
                let state = parsed.get("state");
                let enabled = state
                    .and_then(|s| s.get("mesh_ai_enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let approved = state
                    .and_then(|s| s.get("approved"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let key_expired = state
                    .and_then(|s| s.get("key_expired"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let dns_suffix = state
                    .and_then(|s| s.get("dns_suffix"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().trim_end_matches('.'))
                    .unwrap_or("");
                let endpoint = std::env::var("WIREBEAM_AI_ADDR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|a| format!("http://{}/v1", a.trim()))
                    .unwrap_or_else(|| {
                        if !dns_suffix.is_empty() {
                            format!("http://ai.{dns_suffix}/v1")
                        } else {
                            "http://ai.<network>.wirebeam.io/v1".to_string()
                        }
                    });
                let out = json!({
                    "mesh_ai_enabled": enabled,
                    "active": enabled && approved && !key_expired,
                    "endpoint": endpoint,
                    "approved": approved,
                    "key_expired": key_expired,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("{raw}");
            }
        }
        Commands::Share {
            port,
            slug,
            domain,
            public,
            host,
            https,
            label,
        } => {
            let cfg = DeviceConfig::load(&DeviceConfig::default_path())
                .map_err(|_| "Not logged in. Run `wirebeam up` first.")?;
            let ctrl_base = require_allowed_control_url(&cfg.control_url)?;
            if !validate_network_id(&cfg.network_id) {
                return Err("Saved config contains invalid network_id.".into());
            }
            let client = build_http_client()?;
            let access_mode = if public { "public" } else { "private" };
            let target_scheme = if https { "https" } else { "http" };
            let mut body = json!({
                "target_port": port,
                "target_host": host,
                "target_scheme": target_scheme,
                "access_mode": access_mode,
            });
            if let Some(s) = slug {
                body["slug"] = json!(s);
            }
            if let Some(d) = domain {
                body["domain"] = json!(d);
            }
            if let Some(l) = label {
                body["label"] = json!(l);
            }
            let url = format!("{ctrl_base}/v1/networks/{}/tunnels", encode_path_segment(&cfg.network_id));
            let resp = client
                .post(&url)
                .bearer_auth(&cfg.device_token)
                .json(&body)
                .send()
                .await?;
            let status = resp.status();
            let parsed: serde_json::Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                let err_msg = parsed.get("error").and_then(|v| v.as_str()).unwrap_or("Failed to create tunnel.");
                return Err(format!("HTTP {status}: {err_msg}").into());
            }
            let tun = &parsed["tunnel"];
            let tun_url = tun.get("url").and_then(|v| v.as_str());
            let tun_slug = tun.get("slug").and_then(|v| v.as_str()).unwrap_or("");
            let tun_id = tun.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mode = tun.get("access_mode").and_then(|v| v.as_str()).unwrap_or(access_mode);
            if let Some(u) = tun_url {
                println!("Tunnel created: {u}");
            } else {
                println!("Tunnel created: slug={tun_slug} (set TUNNEL_BASE_DOMAINS on control plane to enable public hostname)");
            }
            println!("  id:     {tun_id}");
            println!("  target: {target_scheme}://{host}:{port}");
            println!("  access: {mode}{}", if mode == "private" { " (network members only)" } else { " (anyone with link)" });
        }
        Commands::Tunnel { action } => {
            let cfg = DeviceConfig::load(&DeviceConfig::default_path())
                .map_err(|_| "Not logged in. Run `wirebeam up` first.")?;
            let ctrl_base = require_allowed_control_url(&cfg.control_url)?;
            if !validate_network_id(&cfg.network_id) {
                return Err("Saved config contains invalid network_id.".into());
            }
            let client = build_http_client()?;
            let base = format!("{ctrl_base}/v1/networks/{}/tunnels", encode_path_segment(&cfg.network_id));
            let resolve_tunnel_id = |list_json: &serde_json::Value, target: &str| -> String {
                let net_suffix = list_json
                    .get("tunnel_network_suffix")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let scoped_target = if !net_suffix.is_empty() {
                    Some(format!("{}-{net_suffix}", target.trim().to_ascii_lowercase()))
                } else {
                    None
                };
                list_json["tunnels"]
                    .as_array()
                    .and_then(|arr| {
                        arr.iter().find(|t| {
                            let id = t.get("id").and_then(|v| v.as_str());
                            let slug = t.get("slug").and_then(|v| v.as_str());
                            let dom = t.get("domain").and_then(|v| v.as_str());
                            let fqdn = match (slug, dom) {
                                (Some(s), Some(d)) if !d.is_empty() => Some(format!("{s}.{d}")),
                                _ => None,
                            };
                            id == Some(target)
                                || slug == Some(target)
                                || fqdn.as_deref() == Some(target)
                                || (scoped_target.is_some() && slug == scoped_target.as_deref())
                        })
                    })
                    .and_then(|t| t.get("id").and_then(|v| v.as_str()))
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| target.to_string())
            };
            match action {
                TunnelCommands::List => {
                    let resp = client.get(&base).bearer_auth(&cfg.device_token).send().await?;
                    let status = resp.status();
                    let parsed: serde_json::Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    if !status.is_success() {
                        let err_msg = parsed.get("error").and_then(|v| v.as_str()).unwrap_or("Failed to list tunnels.");
                        return Err(format!("HTTP {status}: {err_msg}").into());
                    }
                    println!("{}", serde_json::to_string_pretty(&parsed)?);
                }
                TunnelCommands::Rm { target } => {
                    let list_resp = client.get(&base).bearer_auth(&cfg.device_token).send().await?;
                    let list_json: serde_json::Value = list_resp.json().await.unwrap_or_else(|_| json!({}));
                    let tunnel_id = resolve_tunnel_id(&list_json, target.as_str());
                    let resp = client
                        .delete(format!("{base}/{}", encode_path_segment(&tunnel_id)))
                        .bearer_auth(&cfg.device_token)
                        .send()
                        .await?;
                    let status = resp.status();
                    let parsed: serde_json::Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    if !status.is_success() {
                        let err_msg = parsed.get("error").and_then(|v| v.as_str()).unwrap_or("Failed to remove tunnel.");
                        return Err(format!("HTTP {status}: {err_msg}").into());
                    }
                    println!("Removed tunnel {tunnel_id}");
                }
                TunnelCommands::Access { target, mode } => {
                    let norm = mode.trim().to_ascii_lowercase();
                    if norm != "private" && norm != "public" {
                        return Err("Access mode must be 'private' or 'public'.".into());
                    }
                    let list_resp = client.get(&base).bearer_auth(&cfg.device_token).send().await?;
                    let list_json: serde_json::Value = list_resp.json().await.unwrap_or_else(|_| json!({}));
                    let tunnel_id = resolve_tunnel_id(&list_json, target.as_str());
                    let resp = client
                        .patch(format!("{base}/{}", encode_path_segment(&tunnel_id)))
                        .bearer_auth(&cfg.device_token)
                        .json(&json!({ "access_mode": norm }))
                        .send()
                        .await?;
                    let status = resp.status();
                    let parsed: serde_json::Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    if !status.is_success() {
                        let err_msg = parsed.get("error").and_then(|v| v.as_str()).unwrap_or("Failed to update tunnel.");
                        return Err(format!("HTTP {status}: {err_msg}").into());
                    }
                    println!("Updated tunnel {tunnel_id} access mode to {norm}");
                }
            }
        }
        Commands::Pubkey => {
            let key_path = DeviceConfig::default_key_path();
            let kp = WirebeamKeypair::load_or_generate(&key_path)?;
            store_private_key_secure(&kp, &key_path)?;
            println!("{}", kp.public_base64());
        }
        Commands::Update { releases_url } => {
            let url = resolve_releases_url(releases_url.as_deref());
            run_self_update(&url).await?;
        }
    }
    Ok(())
}

/// CL-04: Resolves the authoritative Ed25519 release public key.
fn resolve_release_pubkey(
    compiled: Option<&str>,
    env_override: Option<&str>,
    allow_custom_pubkey: bool,
    allow_unsigned: bool,
) -> Result<Option<String>, String> {
    let norm = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let chosen = if allow_custom_pubkey {
        norm(env_override).or_else(|| norm(compiled))
    } else {
        norm(compiled).or_else(|| norm(env_override))
    };
    match chosen {
        Some(key) => Ok(Some(key)),
        None if allow_unsigned => Ok(None),
        None => Err(
            "Release Ed25519 public key is not configured; refusing unverified update."
                .to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_valid_join_token() {
        let payload = r#"{"u":"https://wirebeam.io/","n":"net_123","k":"wb_ak_abc"}"#;
        let token = format!("{JOIN_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
        let (url, net, key) = decode_join_token(&token).expect("should decode");
        assert_eq!(url, "https://wirebeam.io");
        assert_eq!(net, "net_123");
        assert_eq!(key, "wb_ak_abc");
    }

    #[test]
    fn rejects_invalid_join_token() {
        assert!(decode_join_token("wb_ak_not_a_join_token").is_err());
        assert!(decode_join_token("wb_join_!!!").is_err());
        let missing = format!("{JOIN_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(br#"{"u":"https://x.io","n":"","k":"k"}"#));
        assert!(decode_join_token(&missing).is_err());
        let http_non_loopback = format!("{JOIN_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(br#"{"u":"http://evil.io","n":"net_1","k":"k"}"#));
        assert!(decode_join_token(&http_non_loopback).is_err());
        let http_loopback = format!("{JOIN_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(br#"{"u":"http://127.0.0.1:8787","n":"net_1","k":"k"}"#));
        assert!(decode_join_token(&http_loopback).is_ok());
    }

    #[test]
    fn enforces_semver_upgrade_and_safe_tar_entries() {
        assert!(is_newer_version("0.2.11", "0.2.12"));
        assert!(!is_newer_version("0.2.12", "0.2.12"));
        assert!(!is_newer_version("0.2.12", "0.2.11"));
        assert!(is_safe_archive_entry("wirebeam"));
        assert!(!is_safe_archive_entry("../evil"));
        assert!(!is_safe_archive_entry("/bin/sh"));
        assert!(is_safe_tar_verbose_line("-rwxr-xr-x 0 root wheel 123 Dec 24 00:00 wirebeam"));
        assert!(!is_safe_tar_verbose_line("lrwxr-xr-x 0 root wheel 0 Dec 24 00:00 wirebeam -> /bin/sh"));
        assert!(!is_safe_tar_verbose_line("hrw-r--r-- 0 root wheel 0 Dec 24 00:00 x link to /etc/passwd"));
        assert!(!is_safe_tar_verbose_line("crw-r--r-- 0 root wheel 1,3 Dec 24 00:00 null"));
    }

    #[test]
    fn release_pubkey_fails_closed_and_prefers_compiled_key() {
        assert!(resolve_release_pubkey(None, None, false, false).is_err());
        assert_eq!(resolve_release_pubkey(None, None, false, true).unwrap(), None);
        assert_eq!(
            resolve_release_pubkey(Some("compiled"), Some("env"), false, false).unwrap(),
            Some("compiled".to_string())
        );
        assert_eq!(
            resolve_release_pubkey(Some("compiled"), Some("env"), true, false).unwrap(),
            Some("env".to_string())
        );
    }

    #[test]
    fn encodes_path_segments_and_validates_install_dir_and_control_url() {
        assert_eq!(encode_path_segment("tun_123"), "tun_123");
        assert_eq!(encode_path_segment("../admin?x=1#y"), "..%2Fadmin%3Fx%3D1%23y");
        assert_eq!(encode_path_segment("a b/c"), "a%20b%2Fc");
        #[cfg(windows)]
        assert!(validate_install_dir(r"C:\Program Files\Wirebeam").is_ok());
        #[cfg(not(windows))]
        assert!(validate_install_dir("/usr/local/bin").is_ok());
        assert!(validate_install_dir("relative/bin").is_err());
        assert!(validate_install_dir("/usr/../bin").is_err());
        assert!(validate_install_dir("/usr/bin\n").is_err());
        assert!(require_allowed_control_url("https://wirebeam.io/").is_ok());
        assert!(require_allowed_control_url("http://127.0.0.1:8787").is_ok());
        assert!(require_allowed_control_url("http://evil.example.com").is_err());
    }

    #[test]
    fn default_socket_never_uses_tmp_and_secret_file_reader_works() {
        if std::env::var("WIREBEAM_SOCKET").is_err() {
            assert_ne!(default_socket_path(), "/tmp/wirebeam-daemon.sock");
        }
        let dir = std::env::temp_dir().join(format!(
            "wb-cli-sec-{}",
            wirebeam_core::crypto::random_hex_token(8)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let secret_file = dir.join("ak.txt");
        wirebeam_core::config::write_secret_file_atomic(&secret_file, b"wb_ak_secret\n").unwrap();
        assert_eq!(
            read_secret_input(None, Some(secret_file), false, "WIREBEAM_TEST_UNSET_KEY", "auth-key")
                .unwrap(),
            Some("wb_ak_secret".to_string())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cli_read_bounded_line_rejects_oversized_ipc_response() {
        let ok = b"{\"ok\":true}\n";
        let mut r = BufReader::new(&ok[..]);
        assert_eq!(read_bounded_line(&mut r, 64).await.unwrap(), "{\"ok\":true}");

        let too_big = b"0123456789abcdef\n";
        let mut r2 = BufReader::new(&too_big[..]);
        assert!(read_bounded_line(&mut r2, 8).await.is_err());
    }

    #[test]
    fn releases_url_rejects_loopback_prefix_spoofs() {
        assert!(is_allowed_releases_url("https://wirebeam.io/releases"));
        assert!(is_allowed_releases_url("http://127.0.0.1:8080/releases"));
        assert!(is_allowed_releases_url("http://localhost:8080/releases"));
        assert!(is_allowed_releases_url("http://[::1]:8080/releases"));
        assert!(!is_allowed_releases_url("http://127.0.0.1.evil.com/releases"));
        assert!(!is_allowed_releases_url("http://localhost.evil.com/releases"));
        assert!(!is_allowed_releases_url("http://wirebeam.io/releases"));
        assert!(!is_allowed_releases_url("ftp://wirebeam.io/releases"));
    }

    #[tokio::test]
    async fn api_http_client_refuses_redirects() {
        let secret_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let secret_addr = secret_srv.local_addr().unwrap();
        let redir_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_srv.local_addr().unwrap();

        let redir_task = tokio::spawn(async move {
            let (mut s, _) = redir_srv.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
            let resp = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{secret_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = tokio::io::AsyncWriteExt::write_all(&mut s, resp.as_bytes()).await;
        });

        let client = build_http_client().unwrap();
        let resp = client
            .post(format!("http://{redir_addr}/v1/networks/n1/nodes"))
            .json(&json!({ "auth_key": "wb_ak_secret" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 307);
        assert!(tokio::time::timeout(Duration::from_millis(100), secret_srv.accept()).await.is_err());
        redir_task.await.unwrap();
    }
}
