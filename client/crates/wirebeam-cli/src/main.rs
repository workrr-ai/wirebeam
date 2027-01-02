use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::json;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use wirebeam_core::config::{store_private_key_secure, DeviceConfig, MultiNetworkConfig};
use wirebeam_core::crypto::WirebeamKeypair;
use wirebeam_core::{DEFAULT_CONTROL_URL, VERSION};

const JOIN_TOKEN_PREFIX: &str = "wb_join_";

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
        let legacy = "/tmp/wirebeam-daemon.sock";
        if std::path::Path::new(legacy).exists() {
            return legacy.to_string();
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
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        auth_key: Option<String>,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Join a network in one step using a wb_join_... token
    Join {
        token: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Connect to your Wirebeam mesh (auto-starts daemon and guides first-time login)
    Up {
        #[arg(long, default_value = DEFAULT_CONTROL_URL)]
        control_plane: String,
        #[arg(long)]
        key: Option<String>,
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
    if !wirebeam_core::config::is_allowed_control_url(&control_url) {
        return Err("Invalid join token: control_url must use https:// (or loopback http:// for local testing).".to_string());
    }
    Ok((control_url, payload.n, payload.k))
}

async fn send_ipc(socket: &str, payload: serde_json::Value) -> Result<String, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(socket).await?;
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
        let token = std::fs::read_to_string(&token_path)
            .map_err(|e| format!("Failed to read Windows IPC token at {}: {e}", token_path.display()))?;
        let framed = format!("AUTH {}\t{}", token.trim(), payload);
        writer.write_all(framed.as_bytes()).await?;
    }
    #[cfg(unix)]
    writer.write_all(payload.to_string().as_bytes()).await?;
    writer.write_all(b"\n").await?;
    let mut line = String::new();
    let mut reader = BufReader::new(reader);
    reader.read_line(&mut line).await?;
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
    let base = base.trim_end_matches('/');
    let key_path = DeviceConfig::default_key_path();
    let kp = WirebeamKeypair::load_or_generate(&key_path)?;
    store_private_key_secure(&kp, &key_path)?;
    let node_name = default_node_name(name);

    let client = reqwest::Client::new();
    let res = client
        .post(format!("{base}/v1/networks/{net_id}/nodes"))
        .json(&json!({
            "name": node_name,
            "wg_public_key": kp.public_base64(),
            "auth_key": auth_key,
            "os": std::env::consts::OS,
            "client_version": VERSION,
        }))
        .send()
        .await?;
    let body: serde_json::Value = res.json().await?;
    if let Some(err) = body.get("error").and_then(|v| v.as_str()) {
        return Err(format!("Registration failed: {err}").into());
    }
    let cfg = DeviceConfig {
        control_url: base.to_string(),
        network_id: net_id.to_string(),
        network_name: body["network_name"].as_str().unwrap_or("").to_string(),
        cidr_prefix: body["cidr_prefix"].as_str().map(|s| s.to_string()),
        node_id: body["node"]["id"].as_str().unwrap_or("").to_string(),
        node_name: body["node"]["name"].as_str().unwrap_or(&node_name).to_string(),
        dns_suffix: body["dns_suffix"].as_str().unwrap_or("").to_string(),
        ipv4_cidr: body["node"]["ipv4_cidr"].as_str().unwrap_or("10.13.0.2/32").to_string(),
        device_token: body["device_token"].as_str().unwrap_or("").to_string(),
        public_key: kp.public_base64(),
        private_key_path: key_path.to_string_lossy().to_string(),
    };
    cfg.save(&DeviceConfig::default_path())?;
    let mut multi = MultiNetworkConfig::load_default();
    multi.upsert_profile(cfg.clone(), true);
    let _ = multi.save(&MultiNetworkConfig::default_path());
    println!("Connected node '{}' ({})", cfg.node_name, cfg.ipv4_cidr);
    println!("Saved device config to {}", DeviceConfig::default_path().display());
    Ok(cfg)
}

async fn interactive_email_login(
    base: &str,
    initial_email: Option<String>,
    name: Option<String>,
) -> Result<DeviceConfig, Box<dyn std::error::Error>> {
    let base = base.trim_end_matches('/');
    let email = match initial_email {
        Some(e) if !e.trim().is_empty() => e.trim().to_string(),
        _ => prompt_line("Email address: ")?,
    };
    if email.is_empty() {
        return Err("Email address is required.".into());
    }

    let client = reqwest::Client::new();
    let send_res = client
        .post(format!("{base}/v1/auth/magic-link"))
        .json(&json!({ "email": email }))
        .send()
        .await?;
    let send_body: serde_json::Value = send_res.json().await?;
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
    let verify_body: serde_json::Value = verify_res.json().await?;
    let user_token = verify_body
        .get("token")
        .and_then(|v| v.as_str())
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
    let nets_body: serde_json::Value = nets_res.json().await?;
    let net_obj = if let Some(first) = nets_body["networks"].as_array().and_then(|a| a.first()) {
        first.clone()
    } else {
        let create_res = client
            .post(format!("{base}/v1/networks"))
            .bearer_auth(user_token)
            .json(&json!({ "name": "personal" }))
            .send()
            .await?;
        let create_body: serde_json::Value = create_res.json().await?;
        create_body["network"].clone()
    };

    let net_id = net_obj["id"]
        .as_str()
        .ok_or("Could not resolve network ID.")?
        .to_string();
    let net_name = net_obj["name"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let net_cidr = net_obj["cidr_prefix"]
        .as_str()
        .map(|s| s.to_string());
    let mut dns_suffix = net_obj["dns_suffix"]
        .as_str()
        .unwrap_or("")
        .to_string();

    let key_path = DeviceConfig::default_key_path();
    let kp = WirebeamKeypair::load_or_generate(&key_path)?;
    store_private_key_secure(&kp, &key_path)?;
    let node_name = default_node_name(name);

    let reg_res = client
        .post(format!("{base}/v1/networks/{net_id}/nodes"))
        .bearer_auth(user_token)
        .json(&json!({
            "name": node_name,
            "wg_public_key": kp.public_base64(),
            "os": std::env::consts::OS,
            "client_version": VERSION,
        }))
        .send()
        .await?;
    let reg_body: serde_json::Value = reg_res.json().await?;
    if let Some(err) = reg_body.get("error").and_then(|v| v.as_str()) {
        return Err(format!("Device registration failed: {err}").into());
    }

    let node_id = reg_body["node"]["id"].as_str().unwrap_or("").to_string();
    if !node_id.is_empty() {
        let _ = client
            .patch(format!("{base}/v1/networks/{net_id}/nodes/{node_id}"))
            .bearer_auth(user_token)
            .json(&json!({ "approved": true }))
            .send()
            .await;
    }

    if dns_suffix.is_empty() {
        dns_suffix = reg_body["dns_suffix"].as_str().unwrap_or("").to_string();
    }

    let cfg = DeviceConfig {
        control_url: base.to_string(),
        network_id: net_id,
        network_name: net_name,
        cidr_prefix: net_cidr,
        node_id,
        node_name: reg_body["node"]["name"].as_str().unwrap_or(&node_name).to_string(),
        dns_suffix,
        ipv4_cidr: reg_body["node"]["ipv4_cidr"].as_str().unwrap_or("10.13.0.2/32").to_string(),
        device_token: reg_body["device_token"].as_str().unwrap_or("").to_string(),
        public_key: kp.public_base64(),
        private_key_path: key_path.to_string_lossy().to_string(),
    };
    cfg.save(&DeviceConfig::default_path())?;
    let mut multi = MultiNetworkConfig::load_default();
    multi.control_url = base.to_string();
    multi.user_token = Some(user_token.to_string());
    multi.upsert_profile(cfg.clone(), true);
    let _ = multi.save(&MultiNetworkConfig::default_path());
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

#[allow(dead_code)]
fn resolve_install_dir() -> String {
    if let Ok(env_dir) = std::env::var("WIREBEAM_INSTALL_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return trimmed.trim_end_matches('/').to_string();
        }
    }
    "/usr/local/bin".to_string()
}

fn is_allowed_releases_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") {
        return true;
    }
    if cfg!(debug_assertions) || cfg!(test) {
        return trimmed.starts_with("http://127.0.0.1") || trimmed.starts_with("http://localhost");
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

#[cfg(unix)]
fn sha256_file_hex(path: &std::path::Path) -> Result<String, Box<dyn std::error::Error>> {
    let out = if cfg!(target_os = "macos") {
        StdCommand::new("shasum")
            .args(["-a", "256"])
            .arg(path)
            .output()?
    } else {
        StdCommand::new("sha256sum").arg(path).output()?
    };
    if !out.status.success() {
        return Err("Failed to compute SHA-256 checksum.".into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let hash = text.split_whitespace().next().unwrap_or("").to_lowercase();
    if hash.len() != 64 {
        return Err("Unexpected SHA-256 output.".into());
    }
    Ok(hash)
}

#[cfg(target_os = "windows")]
async fn run_self_update(_releases_url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let status = StdCommand::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "irm https://wirebeam.io/install.ps1 | iex",
        ])
        .status()?;
    if !status.success() {
        return Err("Windows self-update failed. Re-run `irm https://wirebeam.io/install.ps1 | iex` in PowerShell.".into());
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
async fn run_self_update(releases_url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let base = releases_url.trim_end_matches('/');
    if !is_allowed_releases_url(base) {
        return Err("Refusing to download updates over an insecure non-HTTPS URL.".into());
    }
    let target_key = current_target_triple()?;
    let client = reqwest::Client::new();
    let manifest: ReleaseManifest = client
        .get(format!("{base}/latest.json"))
        .header("Cache-Control", "no-cache")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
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
    let env_pubkey = std::env::var("WIREBEAM_RELEASE_PUBKEY").ok();
    let allow_custom = matches!(
        std::env::var("WIREBEAM_ALLOW_CUSTOM_PUBKEY").as_deref(),
        Ok("1" | "true" | "TRUE")
    );
    let allow_unsigned = cfg!(debug_assertions)
        || matches!(
            std::env::var("WIREBEAM_ALLOW_UNSIGNED_UPDATES").as_deref(),
            Ok("1" | "true" | "TRUE")
        );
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
    let bytes = client
        .get(&target.url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    let nonce = {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        );
        h.finish()
    };
    let tmp_dir = std::env::temp_dir().join(format!("wb-update-{nonce:016x}"));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&tmp_dir)?;
    }
    let tar_path = tmp_dir.join("update.tar.gz");
    std::fs::write(&tar_path, &bytes)?;

    let actual = sha256_file_hex(&tar_path)?;
    if actual != target.sha256.to_lowercase() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "Checksum mismatch: expected {}, got {}",
            target.sha256, actual
        )
        .into());
    }

    let verbose_out = StdCommand::new("tar")
        .args(["-tvzf"])
        .arg(&tar_path)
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

    let list_out = StdCommand::new("tar")
        .args(["-tzf"])
        .arg(&tar_path)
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

    let extract = StdCommand::new("tar")
        .args(["-xzf"])
        .arg(&tar_path)
        .args(["-C"])
        .arg(&tmp_dir)
        .status()?;
    if !extract.success() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err("Failed to extract update archive.".into());
    }

    let install_dir = resolve_install_dir();
    std::fs::create_dir_all(&install_dir)?;
    let new_cli = tmp_dir.join("wirebeam");
    let new_daemon = tmp_dir.join("wirebeam-daemon");
    let installed_direct = StdCommand::new("install")
        .args(["-m", "0755"])
        .arg(&new_cli)
        .arg(format!("{install_dir}/wirebeam"))
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        && StdCommand::new("install")
            .args(["-m", "0755"])
            .arg(&new_daemon)
            .arg(format!("{install_dir}/wirebeam-daemon"))
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

    if !installed_direct {
        let s1 = StdCommand::new("sudo")
            .args(["install", "-m", "0755"])
            .arg(&new_cli)
            .arg(format!("{install_dir}/wirebeam"))
            .status()?;
        let s2 = StdCommand::new("sudo")
            .args(["install", "-m", "0755"])
            .arg(&new_daemon)
            .arg(format!("{install_dir}/wirebeam-daemon"))
            .status()?;
        if !s1.success() || !s2.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(format!("Failed to install updated binaries to {install_dir}.").into());
        }
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);

    if cfg!(target_os = "linux") {
        let _ = StdCommand::new("systemctl")
            .args(["restart", "wirebeam-daemon"])
            .status();
    } else if cfg!(target_os = "macos") {
        let _ = StdCommand::new("sudo")
            .args(["launchctl", "kickstart", "-k", "system/io.wirebeam.daemon"])
            .status();
    }

    println!(
        "Updated Wirebeam to v{} ({}).",
        manifest.version, manifest.build
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Version => {
            println!("wirebeam {VERSION}");
        }
        Commands::Join { token, name } => {
            let (base, net_id, ak) = decode_join_token(&token)?;
            register_with_auth_key(&base, &net_id, &ak, name).await?;
            match ensure_daemon_and_up(&cli.socket).await {
                Ok(resp) => println!("{resp}"),
                Err(e) => eprintln!("Device registered, note: {e}"),
            }
        }
        Commands::Login {
            control_plane,
            key,
            network,
            auth_key,
            email,
            name,
        } => {
            if let Some(join_tok) = key {
                let (base, net_id, ak) = decode_join_token(&join_tok)?;
                register_with_auth_key(&base, &net_id, &ak, name).await?;
            } else if let (Some(net_id), Some(ak)) = (network.as_deref(), auth_key.as_deref()) {
                register_with_auth_key(&control_plane, net_id, ak, name).await?;
            } else {
                interactive_email_login(&control_plane, email, name).await?;
            }
        }
        Commands::Up {
            control_plane,
            key,
            name,
        } => {
            if let Some(join_tok) = key {
                let (base, net_id, ak) = decode_join_token(&join_tok)?;
                register_with_auth_key(&base, &net_id, &ak, name).await?;
            } else if !DeviceConfig::default_path().exists() {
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
                let base = if multi.control_url.is_empty() {
                    DEFAULT_CONTROL_URL.to_string()
                } else {
                    multi.control_url.trim_end_matches('/').to_string()
                };
                if let Ok(resp) = reqwest::Client::new()
                    .get(format!("{base}/v1/networks"))
                    .bearer_auth(utok)
                    .send()
                    .await
                {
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
            let mut multi = MultiNetworkConfig::load_default();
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
                let base = if multi.control_url.is_empty() {
                    DEFAULT_CONTROL_URL.to_string()
                } else {
                    multi.control_url.trim_end_matches('/').to_string()
                };
                let client = reqwest::Client::new();
                let list_body: serde_json::Value = client
                    .get(format!("{base}/v1/networks"))
                    .bearer_auth(&utok)
                    .send()
                    .await?
                    .json()
                    .await?;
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
                let nname = net_obj["name"].as_str().unwrap_or("").to_string();
                let ndns = net_obj["dns_suffix"].as_str().unwrap_or("").to_string();
                let ncidr = net_obj["cidr_prefix"].as_str().map(|s| s.to_string());
                let key_path = DeviceConfig::default_key_path();
                let kp = WirebeamKeypair::load_or_generate(&key_path)?;
                store_private_key_secure(&kp, &key_path)?;
                let node_name = default_node_name(name);
                let reg_body: serde_json::Value = client
                    .post(format!("{base}/v1/networks/{nid}/nodes"))
                    .bearer_auth(&utok)
                    .json(&json!({
                        "name": node_name,
                        "wg_public_key": kp.public_base64(),
                        "os": std::env::consts::OS,
                        "client_version": VERSION,
                    }))
                    .send()
                    .await?
                    .json()
                    .await?;
                if let Some(err) = reg_body.get("error").and_then(|v| v.as_str()) {
                    return Err(format!("Device registration failed: {err}").into());
                }
                let node_id = reg_body["node"]["id"].as_str().unwrap_or("").to_string();
                if !node_id.is_empty() {
                    let _ = client
                        .patch(format!("{base}/v1/networks/{nid}/nodes/{node_id}"))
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
                    device_token: reg_body["device_token"].as_str().unwrap_or("").to_string(),
                    public_key: kp.public_base64(),
                    private_key_path: key_path.to_string_lossy().to_string(),
                };
                multi.upsert_profile(cfg, true);
                multi.save(&MultiNetworkConfig::default_path())?;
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
            let client = reqwest::Client::new();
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
            let url = format!("{}/v1/networks/{}/tunnels", cfg.control_url.trim_end_matches('/'), cfg.network_id);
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
            let client = reqwest::Client::new();
            let base = format!("{}/v1/networks/{}/tunnels", cfg.control_url.trim_end_matches('/'), cfg.network_id);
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
                        .delete(format!("{base}/{tunnel_id}"))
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
                        .patch(format!("{base}/{tunnel_id}"))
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
            "Release Ed25519 public key is not configured; refusing unverified update (set WIREBEAM_ALLOW_UNSIGNED_UPDATES=1 to override in local dev)."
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
}
