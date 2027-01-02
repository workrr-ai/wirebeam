use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::RwLock;
use wirebeam_core::dns::handle_multi_dns_query_refs;
#[cfg(test)]
use wirebeam_core::dns::handle_dns_query;
#[cfg(test)]
pub use wirebeam_core::dns::resolve_mesh_dns;
pub use wirebeam_core::dns::resolve_multi_mesh_dns_refs;
#[cfg(test)]
use std::net::Ipv4Addr;
#[cfg(test)]
use wirebeam_core::dns::{
    build_a_response, build_nodata_response, build_nxdomain_response, parse_dns_query, DNS_TYPE_A,
};
use wirebeam_core::state::MeshState;

#[allow(dead_code)]
pub const RESOLVER_MARKER: &str = "# Managed by Wirebeam BeamDNS";
#[allow(dead_code)]
pub const LEGACY_RESOLVER_MARKER: &str = "# Managed by Wirebeam MagicDNS";

/// Reserved Wirebeam control-plane domains that BeamDNS must never hijack.
const RESERVED_CONTROL_DOMAINS: &[&str] = &[
    "wirebeam.io",
    "www.wirebeam.io",
    "app.wirebeam.io",
    "dev.wirebeam.io",
    "api.wirebeam.io",
    "admin.wirebeam.io",
    "staging.wirebeam.io",
    "ai.wirebeam.io",
    "auth.wirebeam.io",
];

#[cfg(target_os = "macos")]
fn write_resolver_file_safe(dir: &std::path::Path, filename: &str, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // macOS O_NOFOLLOW = 0x0100.
    const O_NOFOLLOW: i32 = 0x0100;
    wirebeam_core::config::ensure_not_symlink(dir)?;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(filename);
    wirebeam_core::config::ensure_not_symlink(&path)?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(O_NOFOLLOW)
        .open(&path)?;
    f.write_all(contents.as_bytes())?;
    f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn remove_managed_resolver_file_safe(dir: &std::path::Path, filename: &str) {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    const O_NOFOLLOW: i32 = 0x0100;
    let path = dir.join(filename);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return;
    }
    let Ok(mut f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(&path)
    else {
        return;
    };
    let mut content = String::new();
    if f.read_to_string(&mut content).is_ok()
        && (content.contains(RESOLVER_MARKER) || content.contains(LEGACY_RESOLVER_MARKER))
    {
        drop(f);
        let _ = std::fs::remove_file(&path);
    }
}

/// Validates a DNS suffix strictly before writing `/etc/resolver/<suffix>` or invoking OS tools.
pub fn is_valid_dns_suffix(suffix: &str) -> bool {
    if suffix.is_empty() || suffix.len() > 253 || !suffix.contains('.') {
        return false;
    }
    let lower = suffix.to_ascii_lowercase();
    if RESERVED_CONTROL_DOMAINS.contains(&lower.as_str()) {
        return false;
    }
    for label in suffix.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    true
}

/// Formats a macOS `/etc/resolver/<dns_suffix>` split-DNS configuration file.
#[allow(dead_code)]
pub fn format_macos_resolver(dns_addr: &str) -> Option<String> {
    let addr: SocketAddr = dns_addr.parse().ok()?;
    Some(format!(
        "{RESOLVER_MARKER}\nnameserver {}\nport {}\nsearch_order 1\ntimeout 2\n",
        addr.ip(),
        addr.port()
    ))
}

/// Strictly extracts and validates an IP address from a `host:port` or raw IP string.
#[allow(dead_code)]
pub fn extract_validated_dns_ip(dns_addr: &str) -> Option<std::net::IpAddr> {
    if let Ok(sa) = dns_addr.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    dns_addr.parse::<std::net::IpAddr>().ok()
}

/// Registers OS split-DNS so `*.<dns_suffix>` resolves directly through Wirebeam's local
/// BeamDNS responder with zero impact on normal internet DNS and zero public DNS records.
pub fn apply_split_dns(iface: &str, dns_suffix: &str, dns_addr: &str, dry_run: bool) {
    if !is_valid_dns_suffix(dns_suffix) {
        eprintln!("BeamDNS skipped: invalid dns_suffix '{dns_suffix}'");
        return;
    }
    if dry_run {
        println!("[dry-run] split-dns enable: *.{dns_suffix} -> {dns_addr} (iface={iface})");
        return;
    }

    #[cfg(target_os = "macos")]
    {
        let _ = iface;
        let Some(contents) = format_macos_resolver(dns_addr) else {
            eprintln!("BeamDNS skipped: invalid WIREBEAM_DNS_ADDR '{dns_addr}'");
            return;
        };
        let dir = std::path::Path::new("/etc/resolver");
        let path = dir.join(dns_suffix);
        if let Err(e) = write_resolver_file_safe(dir, dns_suffix, &contents) {
            eprintln!(
                "BeamDNS: could not write {} ({e}) — run wirebeam-daemon with sudo for system-wide *.{dns_suffix} resolution.",
                path.display()
            );
        } else {
            println!("BeamDNS enabled: *.{dns_suffix} -> {dns_addr} ({})", path.display());
        }
    }

    #[cfg(target_os = "linux")]
    {
        let Some(dns_ip) = extract_validated_dns_ip(dns_addr) else {
            eprintln!("BeamDNS skipped: invalid WIREBEAM_DNS_ADDR '{dns_addr}'");
            return;
        };
        let dns_ip_str = dns_ip.to_string();
        let ok_dns = std::process::Command::new("resolvectl")
            .args(["dns", iface, &dns_ip_str])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let domain_arg = format!("~{dns_suffix}");
        let ok_dom = std::process::Command::new("resolvectl")
            .args(["domain", iface, &domain_arg])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok_dns && ok_dom {
            println!("BeamDNS enabled: *.{dns_suffix} -> {dns_ip_str} (iface={iface})");
        } else {
            eprintln!(
                "BeamDNS: resolvectl split-DNS setup failed for {iface} (is systemd-resolved running with sufficient privileges?)."
            );
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = iface;
        let Some(ip) = extract_validated_dns_ip(dns_addr) else {
            eprintln!("BeamDNS skipped: invalid WIREBEAM_DNS_ADDR '{dns_addr}'");
            return;
        };
        let ps = format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'WirebeamBeamDNS' -or $_.Comment -eq 'WirebeamMagicDNS' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Add-DnsClientNrptRule -Namespace '.{dns_suffix}' -NameServers '{ip}' -Comment 'WirebeamBeamDNS'"
        );
        match std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .status()
        {
            Ok(s) if s.success() => {
                println!("BeamDNS enabled: *.{dns_suffix} -> {ip} (NRPT)");
            }
            _ => {
                eprintln!(
                    "BeamDNS: could not add Windows NRPT rule for .{dns_suffix} (Administrator privileges required)."
                );
            }
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (iface, dns_addr);
    }
}

/// Removes OS split-DNS configuration created by `apply_split_dns`.
pub fn cleanup_split_dns(iface: &str, dns_suffix: &str, dry_run: bool) {
    if !is_valid_dns_suffix(dns_suffix) {
        return;
    }
    if dry_run {
        println!("[dry-run] split-dns cleanup: *.{dns_suffix} (iface={iface})");
        return;
    }

    #[cfg(target_os = "macos")]
    {
        let _ = iface;
        remove_managed_resolver_file_safe(std::path::Path::new("/etc/resolver"), dns_suffix);
    }

    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("resolvectl")
            .args(["revert", iface])
            .status();
    }

    #[cfg(target_os = "windows")]
    {
        let _ = iface;
        let ps = "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'WirebeamBeamDNS' -or $_.Comment -eq 'WirebeamMagicDNS' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue";
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .status();
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = iface;
    }
}

/// Syncs Linux `resolvectl domain` with both BeamDNS suffix and `ai.<dns_suffix>` in one call
/// because `resolvectl domain <iface>` replaces all domains on the interface.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
fn sync_linux_domains(iface: &str, magic_dns_suffix: Option<&str>, ai_hostname: Option<&str>, dns_addr: &str) {
    let mut domains: Vec<String> = Vec::new();
    if let Some(sfx) = magic_dns_suffix {
        if is_valid_dns_suffix(sfx) {
            domains.push(format!("~{sfx}"));
        }
    }
    if let Some(ai_host) = ai_hostname {
        if is_valid_dns_suffix(ai_host) {
            domains.push(format!("~{ai_host}"));
        }
    }
    if domains.is_empty() {
        let _ = std::process::Command::new("resolvectl")
            .args(["revert", iface])
            .status();
        return;
    }
    let Some(dns_ip) = extract_validated_dns_ip(dns_addr) else {
        eprintln!("BeamDNS skipped: invalid WIREBEAM_DNS_ADDR '{dns_addr}'");
        return;
    };
    let dns_ip_str = dns_ip.to_string();
    let _ = std::process::Command::new("resolvectl")
        .args(["dns", iface, &dns_ip_str])
        .status();
    let mut args = vec!["domain".to_string(), iface.to_string()];
    args.extend(domains);
    let _ = std::process::Command::new("resolvectl").args(&args).status();
}

/// Registers narrow OS split-DNS exclusively for `ai.<dns_suffix>` (never touching bare `wirebeam.io`,
/// `ai.wirebeam.io`, or `api.wirebeam.io`) so Mesh AI Binding resolves locally and fails closed when disabled.
pub fn apply_ai_split_dns(
    iface: &str,
    dns_suffix: &str,
    magic_dns_enabled: bool,
    dns_addr: &str,
    dry_run: bool,
) {
    let sfx = dns_suffix.trim().trim_end_matches('.').to_ascii_lowercase();
    if sfx.is_empty() || !is_valid_dns_suffix(&sfx) {
        return;
    }
    let ai_host = format!("ai.{sfx}");
    if dry_run {
        println!("[dry-run] ai split-dns enable: {ai_host} -> {dns_addr} (iface={iface})");
        return;
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (iface, magic_dns_enabled);
        let Some(contents) = format_macos_resolver(dns_addr) else {
            eprintln!("Mesh AI DNS skipped: invalid WIREBEAM_DNS_ADDR '{dns_addr}'");
            return;
        };
        let dir = std::path::Path::new("/etc/resolver");
        // Clean up any legacy ai.wirebeam.io resolver file created by older builds.
        remove_managed_resolver_file_safe(dir, "ai.wirebeam.io");
        let path = dir.join(&ai_host);
        if let Err(e) = write_resolver_file_safe(dir, &ai_host, &contents) {
            eprintln!("Mesh AI DNS: could not write {} ({e})", path.display());
        } else {
            println!("Mesh AI DNS enabled: {ai_host} -> {dns_addr} ({})", path.display());
        }
    }

    #[cfg(target_os = "linux")]
    {
        let magic_sfx = if magic_dns_enabled { Some(sfx.as_str()) } else { None };
        sync_linux_domains(iface, magic_sfx, Some(ai_host.as_str()), dns_addr);
        println!("Mesh AI DNS enabled: {ai_host} -> {dns_addr} (iface={iface})");
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (iface, magic_dns_enabled);
        let Some(ip) = extract_validated_dns_ip(dns_addr) else {
            eprintln!("Mesh AI DNS skipped: invalid WIREBEAM_DNS_ADDR '{dns_addr}'");
            return;
        };
        let ps = format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'WirebeamMeshAIDNS' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Add-DnsClientNrptRule -Namespace '{ai_host}' -NameServers '{ip}' -Comment 'WirebeamMeshAIDNS'"
        );
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .status();
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (iface, magic_dns_enabled, dns_addr, ai_host);
    }
}

/// Removes the narrow OS split-DNS rule created by `apply_ai_split_dns`.
pub fn cleanup_ai_split_dns(
    iface: &str,
    dns_suffix: &str,
    magic_dns_enabled: bool,
    dns_addr: &str,
    dry_run: bool,
) {
    let sfx = dns_suffix.trim().trim_end_matches('.').to_ascii_lowercase();
    let ai_host = if !sfx.is_empty() && is_valid_dns_suffix(&sfx) {
        Some(format!("ai.{sfx}"))
    } else {
        None
    };
    if dry_run {
        if let Some(ref host) = ai_host {
            println!("[dry-run] ai split-dns cleanup: {host} (iface={iface})");
        }
        return;
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (iface, magic_dns_enabled, dns_addr);
        let dir = std::path::Path::new("/etc/resolver");
        if let Some(host) = ai_host {
            remove_managed_resolver_file_safe(dir, &host);
        }
        // Best-effort cleanup of legacy ai.wirebeam.io resolver file.
        remove_managed_resolver_file_safe(dir, "ai.wirebeam.io");
    }

    #[cfg(target_os = "linux")]
    {
        let _ = ai_host;
        let magic_sfx = if magic_dns_enabled && !sfx.is_empty() {
            Some(sfx.as_str())
        } else {
            None
        };
        sync_linux_domains(iface, magic_sfx, None, dns_addr);
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (iface, magic_dns_enabled, dns_addr, ai_host);
        let ps = "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'WirebeamMeshAIDNS' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue";
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .status();
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (iface, magic_dns_enabled, dns_addr, ai_host);
    }
}

/// Serves BeamDNS queries on an already-bound UDP socket.
#[cfg(test)]
pub async fn serve_dns_socket(sock: UdpSocket, state: Arc<RwLock<MeshState>>) -> std::io::Result<()> {
    let mut buf = [0u8; 512];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let query = &buf[..n];
        if let Some(resp) = handle_dns_query(&*state.read().await, query) {
            let _ = sock.send_to(&resp, peer).await;
        }
    }
}

/// Serves BeamDNS queries across multiple simultaneously connected mesh networks without cloning `MeshState`.
pub async fn serve_multi_dns_socket(
    sock: UdpSocket,
    states: Arc<RwLock<Vec<Arc<RwLock<MeshState>>>>>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 512];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let query = &buf[..n];
        let resp = {
            let list = states.read().await;
            let mut guards = Vec::with_capacity(list.len());
            for arc in list.iter() {
                guards.push(arc.read().await);
            }
            let refs: Vec<&MeshState> = guards.iter().map(|g| &**g).collect();
            handle_multi_dns_query_refs(&refs, query)
        };
        if let Some(resp) = resp {
            let _ = sock.send_to(&resp, peer).await;
        }
    }
}

/// Runs the local UDP DNS responder across multiple simultaneously connected mesh networks.
pub async fn run_multi_dns_server(
    bind_addr: &str,
    states: Arc<RwLock<Vec<Arc<RwLock<MeshState>>>>>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    serve_multi_dns_socket(sock, states).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use wirebeam_core::state::{NatType, PeerInfo};

    fn sample_state() -> MeshState {
        MeshState {
            self_name: "laptop".into(),
            self_ipv4: "100.64.0.2/32".into(),
            self_tags: vec![],
            self_is_exit_node: false,
            active_exit_node: None,
            network_name: String::new(),
            dns_suffix: "team.wirebeam.io".into(),
            magic_dns_enabled: true,
            mesh_ai_enabled: false,
            approved: true,
            key_expires_at: None,
            key_expired: false,
            peers: vec![
                PeerInfo {
                    id: "n1".into(),
                    name: "db".into(),
                    wg_public_key: "pub1".into(),
                    ipv4_cidr: "100.64.0.3/32".into(),
                    tags: vec!["db".into()],
                    endpoints: vec![],
                    nat_type: NatType::Cone,
                    online: true,
                    approved: true,
                    is_exit_node: false,
                    egress_ip: None,
                },
                PeerInfo {
                    id: "n2".into(),
                    name: "pending".into(),
                    wg_public_key: "pub2".into(),
                    ipv4_cidr: "100.64.0.4/32".into(),
                    tags: vec![],
                    endpoints: vec![],
                    nat_type: NatType::Unknown,
                    online: false,
                    approved: false,
                    is_exit_node: false,
                    egress_ip: None,
                },
            ],
            egress_routes: vec![],
            rules: vec![],
            default_action: wirebeam_core::state::RuleAction::Allow,
            stats: Default::default(),
        }
    }

    fn build_query(labels: &[&str], qtype: u16) -> Vec<u8> {
        let mut q = vec![0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in labels {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0x00);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        q
    }

    #[test]
    fn resolves_approved_peer_dns_and_builds_rfc1035_response() {
        let state = sample_state();
        assert_eq!(resolve_mesh_dns(&state, "db.team.wirebeam.io"), Some("100.64.0.3".into()));
        assert_eq!(resolve_mesh_dns(&state, "laptop.team.wirebeam.io"), Some("100.64.0.2".into()));
        assert_eq!(resolve_mesh_dns(&state, "pending.team.wirebeam.io"), None);

        let q = build_query(&["db", "team", "wirebeam", "io"], DNS_TYPE_A);
        let (name, qtype, qend) = parse_dns_query(&q).unwrap();
        assert_eq!(name, "db.team.wirebeam.io");
        assert_eq!(qtype, DNS_TYPE_A);

        let resp = build_a_response(&q, qend, Ipv4Addr::new(100, 64, 0, 3));
        assert_eq!(&resp[0..2], &[0xaa, 0xbb]);
        assert_eq!(resp[3] & 0x0f, 0); // NOERROR
        assert_eq!(resp[7], 1); // ANCOUNT=1
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 3]);

        let nodata = build_nodata_response(&q, qend);
        assert_eq!(nodata[3] & 0x0f, 0); // NOERROR
        assert_eq!(nodata[7], 0); // ANCOUNT=0

        let nx = build_nxdomain_response(&q, qend);
        assert_eq!(nx[3] & 0x0f, 3); // NXDOMAIN
        assert_eq!(nx[7], 0); // ANCOUNT=0
    }

    #[test]
    fn validates_dns_suffix_safely() {
        assert!(is_valid_dns_suffix("team.wirebeam.io"));
        assert!(is_valid_dns_suffix("personal-0a65de.wirebeam.io"));
        assert!(is_valid_dns_suffix("e2e-linux-abc123.dev.wirebeam.io"));
        assert!(is_valid_dns_suffix("homelab.internal"));
        assert!(!is_valid_dns_suffix("wirebeam.io"));
        assert!(!is_valid_dns_suffix("www.wirebeam.io"));
        assert!(!is_valid_dns_suffix("WWW.WIREBEAM.IO"));
        assert!(!is_valid_dns_suffix("app.wirebeam.io"));
        assert!(!is_valid_dns_suffix("dev.wirebeam.io"));
        assert!(!is_valid_dns_suffix("api.wirebeam.io"));
        assert!(!is_valid_dns_suffix("admin.wirebeam.io"));
        assert!(!is_valid_dns_suffix("staging.wirebeam.io"));
        assert!(!is_valid_dns_suffix("ai.wirebeam.io"));
        assert!(!is_valid_dns_suffix("auth.wirebeam.io"));
        assert!(!is_valid_dns_suffix("localhost"));
        assert!(!is_valid_dns_suffix("../etc/passwd"));
        assert!(!is_valid_dns_suffix("team.wirebeam.io; rm -rf /"));
        assert!(!is_valid_dns_suffix("-bad.wirebeam.io"));
        assert!(!is_valid_dns_suffix("bad..wirebeam.io"));
        assert!(!is_valid_dns_suffix(""));
    }

    #[test]
    fn validates_windows_dns_ip_strictly() {
        assert_eq!(extract_validated_dns_ip("127.0.0.1:53"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(extract_validated_dns_ip("127.0.0.1"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(extract_validated_dns_ip("127.0.0.1';calc.exe;':53"), None);
        assert_eq!(extract_validated_dns_ip("not-an-ip"), None);
    }

    #[test]
    fn formats_macos_resolver_file() {
        let txt = format_macos_resolver("127.0.0.1:5353").unwrap();
        assert!(txt.contains(RESOLVER_MARKER));
        assert!(txt.contains("nameserver 127.0.0.1"));
        assert!(txt.contains("port 5353"));
        assert!(format_macos_resolver("not-an-addr").is_none());
    }

    #[tokio::test]
    async fn udp_dns_server_answers_a_aaaa_and_nxdomain() {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv_sock.local_addr().unwrap();
        let state = Arc::new(RwLock::new(sample_state()));
        let task = tokio::spawn(serve_dns_socket(srv_sock, state));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];

        // 1. A query for approved peer -> NOERROR + IPv4
        let q_a = build_query(&["db", "team", "wirebeam", "io"], 1);
        client.send_to(&q_a, addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf[3] & 0x0f, 0);
        assert_eq!(buf[7], 1);
        assert_eq!(&buf[n - 4..n], &[100, 64, 0, 3]);

        // 2. AAAA query for approved peer -> instant NODATA (NOERROR, ANCOUNT=0)
        let q_aaaa = build_query(&["db", "team", "wirebeam", "io"], 28);
        client.send_to(&q_aaaa, addr).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf[3] & 0x0f, 0);
        assert_eq!(buf[7], 0);

        // 3. A query for unknown peer -> instant NXDOMAIN (RCODE=3)
        let q_nx = build_query(&["missing", "team", "wirebeam", "io"], 1);
        client.send_to(&q_nx, addr).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf[3] & 0x0f, 3);
        assert_eq!(buf[7], 0);

        task.abort();
    }

    #[test]
    fn resolves_ai_binding_only_when_enabled_approved_and_unexpired() {
        let mut state = sample_state();
        // Disabled by default (fail-closed)
        assert_eq!(resolve_mesh_dns(&state, "ai.wirebeam.io"), None);
        assert_eq!(resolve_mesh_dns(&state, "ai.team.wirebeam.io"), None);

        // Enabled on approved node -> only ai.<dns_suffix> resolves to self_ipv4
        state.mesh_ai_enabled = true;
        assert_eq!(resolve_mesh_dns(&state, "ai.wirebeam.io"), None);
        assert_eq!(resolve_mesh_dns(&state, "AI.WIREBEAM.IO."), None);
        assert_eq!(resolve_mesh_dns(&state, "ai.team.wirebeam.io"), Some("100.64.0.2".into()));
        assert_eq!(resolve_mesh_dns(&state, "AI.TEAM.WIREBEAM.IO."), Some("100.64.0.2".into()));
        // Never hijacks api.wirebeam.io or bare wirebeam.io
        assert_eq!(resolve_mesh_dns(&state, "api.wirebeam.io"), None);
        assert_eq!(resolve_mesh_dns(&state, "wirebeam.io"), None);

        // Unapproved -> fail-closed
        state.approved = false;
        assert_eq!(resolve_mesh_dns(&state, "ai.team.wirebeam.io"), None);

        // Expired -> fail-closed
        state.approved = true;
        state.key_expired = true;
        assert_eq!(resolve_mesh_dns(&state, "ai.team.wirebeam.io"), None);
    }

    #[test]
    fn rejects_dns_responses_non_standard_opcodes_and_non_in_qclass() {
        let mut q_resp = build_query(&["db", "team", "wirebeam", "io"], DNS_TYPE_A);
        q_resp[2] |= 0x80; // QR=1 (response)
        assert!(parse_dns_query(&q_resp).is_none());

        let mut q_opcode = build_query(&["db", "team", "wirebeam", "io"], DNS_TYPE_A);
        q_opcode[2] |= 0x10; // OPCODE=2
        assert!(parse_dns_query(&q_opcode).is_none());

        let mut q_chaos = build_query(&["db", "team", "wirebeam", "io"], DNS_TYPE_A);
        let len = q_chaos.len();
        q_chaos[len - 2..len].copy_from_slice(&3u16.to_be_bytes()); // QCLASS CH
        assert!(parse_dns_query(&q_chaos).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolver_file_helpers_refuse_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!(
            "wb-resolver-sec-{}",
            wirebeam_core::crypto::random_hex_token(8)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, RESOLVER_MARKER).unwrap();
        let link = dir.join("team.wirebeam.io");
        symlink(&victim, &link).unwrap();

        assert!(write_resolver_file_safe(&dir, "team.wirebeam.io", "evil").is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), RESOLVER_MARKER);
        remove_managed_resolver_file_safe(&dir, "team.wirebeam.io");
        assert!(victim.exists());
        assert!(link.symlink_metadata().is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
