use crate::crypto::{CryptoError, WirebeamKeypair};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub fn is_allowed_control_url(url: &str) -> bool {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        return !authority.is_empty();
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let host = if host_port.starts_with('[') {
            host_port
                .find(']')
                .map(|end| &host_port[1..end])
                .unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or(host_port)
        };
        return matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1");
    }
    false
}

#[cfg(unix)]
const fn o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}

/// Rejects symlink targets and returns an error if `path` is a symlink.
pub fn ensure_not_symlink(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Refusing to access symlink: {}", path.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Opens a sensitive file for writing safely:
/// - Ensures parent directory exists (mode `0o700` on Unix).
/// - Rejects symlink targets (`symlink_metadata` + `O_NOFOLLOW` on Unix).
/// - Tightens permissions to `0o600` via `fchmod` after opening (even for pre-existing `0o644` files).
pub fn open_secret_file_write(path: &Path) -> Result<fs::File, std::io::Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    ensure_not_symlink(path)?;
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let nf = o_nofollow_flag();
        if nf != 0 {
            opts.custom_flags(nf);
        }
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn geteuid() -> u32;
            fn fchown(fd: i32, owner: u32, group: u32) -> i32;
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        if unsafe { geteuid() } == 0 {
            if let Some(parent) = path.parent() {
                if let Ok(meta) = fs::metadata(parent) {
                    let uid = meta.uid();
                    let gid = meta.gid();
                    if uid != 0 {
                        let _ = unsafe { fchown(file.as_raw_fd(), uid, gid) };
                    }
                }
            }
        }
    }
    Ok(file)
}

/// Reads a sensitive file as UTF-8 while rejecting symlink targets on Unix.
pub fn read_secret_file_to_string(path: &Path) -> Result<String, std::io::Error> {
    use std::io::Read;
    ensure_not_symlink(path)?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nf = o_nofollow_flag();
        if nf != 0 {
            opts.custom_flags(nf);
        }
    }
    let mut file = opts.open(path)?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    Ok(raw)
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub control_url: String,
    pub network_id: String,
    #[serde(default)]
    pub network_name: String,
    #[serde(default)]
    pub cidr_prefix: Option<String>,
    pub node_id: String,
    pub node_name: String,
    pub dns_suffix: String,
    pub ipv4_cidr: String,
    pub device_token: String,
    pub public_key: String,
    pub private_key_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProfile {
    #[serde(flatten)]
    pub config: DeviceConfig,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MultiNetworkConfig {
    pub control_url: String,
    #[serde(default)]
    pub user_token: Option<String>,
    #[serde(default)]
    pub networks: Vec<NetworkProfile>,
}

impl MultiNetworkConfig {
    pub fn default_path() -> PathBuf {
        DeviceConfig::default_dir().join("networks.json")
    }

    pub fn load(path: &Path) -> Result<Self, std::io::Error> {
        let raw = read_secret_file_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    pub fn save(&self, path: &Path) -> Result<(), std::io::Error> {
        use std::io::Write;
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut file = open_secret_file_write(path)?;
        file.write_all(json.as_bytes())?;
        Ok(())
    }

    pub fn load_or_migrate(multi_path: &Path, legacy_path: &Path) -> Self {
        if let Ok(cfg) = Self::load(multi_path) {
            if !cfg.networks.is_empty() || cfg.user_token.is_some() {
                return cfg;
            }
        }
        if let Ok(legacy) = DeviceConfig::load(legacy_path) {
            return Self {
                control_url: legacy.control_url.clone(),
                user_token: None,
                networks: vec![NetworkProfile {
                    config: legacy,
                    enabled: true,
                }],
            };
        }
        Self::default()
    }

    pub fn load_default() -> Self {
        Self::load_or_migrate(&Self::default_path(), &DeviceConfig::default_path())
    }

    pub fn upsert_profile(&mut self, cfg: DeviceConfig, enabled: bool) {
        if self.control_url.is_empty() {
            self.control_url = cfg.control_url.clone();
        }
        if let Some(existing) = self
            .networks
            .iter_mut()
            .find(|p| p.config.network_id == cfg.network_id)
        {
            existing.config = cfg;
            existing.enabled = enabled;
        } else {
            self.networks.push(NetworkProfile {
                config: cfg,
                enabled,
            });
        }
    }

    pub fn remove_profile(&mut self, network_id: &str) -> bool {
        let before = self.networks.len();
        self.networks.retain(|p| p.config.network_id != network_id);
        self.networks.len() != before
    }

    pub fn set_enabled(&mut self, network_id: &str, enabled: bool) -> bool {
        if let Some(existing) = self
            .networks
            .iter_mut()
            .find(|p| p.config.network_id == network_id)
        {
            existing.enabled = enabled;
            true
        } else {
            false
        }
    }

    pub fn replace_network(&mut self, old_network_id: &str, new_cfg: DeviceConfig) {
        let was_enabled = self
            .networks
            .iter()
            .find(|p| p.config.network_id == old_network_id)
            .map(|p| p.enabled)
            .unwrap_or(true);
        self.networks
            .retain(|p| p.config.network_id != old_network_id && p.config.network_id != new_cfg.network_id);
        self.networks.push(NetworkProfile {
            config: new_cfg,
            enabled: was_enabled,
        });
    }
}

impl DeviceConfig {
    pub fn default_dir() -> PathBuf {
        if let Ok(custom) = std::env::var("WIREBEAM_CONFIG_DIR") {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        #[cfg(target_os = "linux")]
        {
            let home = std::env::var("HOME").unwrap_or_default();
            if home.is_empty() || home == "/root" {
                return PathBuf::from("/var/lib/wirebeam");
            }
            return PathBuf::from(home).join(".config").join("wirebeam");
        }
        #[cfg(not(target_os = "linux"))]
        {
            let home = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(".config").join("wirebeam")
        }
    }

    pub fn default_path() -> PathBuf {
        Self::default_dir().join("state.json")
    }

    pub fn default_key_path() -> PathBuf {
        Self::default_dir().join("private.key")
    }

    pub fn load(path: &Path) -> Result<Self, std::io::Error> {
        let raw = read_secret_file_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    pub fn save(&self, path: &Path) -> Result<(), std::io::Error> {
        use std::io::Write;
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut file = open_secret_file_write(path)?;
        file.write_all(json.as_bytes())?;
        Ok(())
    }

    pub fn ws_url(&self) -> String {
        let base = self.control_url.trim_end_matches('/');
        if !is_allowed_control_url(base) {
            return String::new();
        }
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return String::new();
        };
        format!("{ws_base}/v1/networks/{}/ws", self.network_id)
    }

    pub fn load_keypair(&self) -> Result<WirebeamKeypair, CryptoError> {
        WirebeamKeypair::load_or_generate(Path::new(&self.private_key_path))
    }
}

/// Persists the WireGuard private key strictly via atomic 0600 file storage.
/// Avoids passing secret key material through process argv (e.g. `security -w`).
/// A native Security.framework Keychain integration can be layered in without argv exposure.
pub fn store_private_key_secure(kp: &WirebeamKeypair, key_path: &Path) -> Result<(), CryptoError> {
    kp.save_private_key(key_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(control_url: &str) -> DeviceConfig {
        DeviceConfig {
            control_url: control_url.to_string(),
            network_id: "net_1".to_string(),
            network_name: "personal".to_string(),
            cidr_prefix: Some("10.13.0.0/16".to_string()),
            node_id: "node_1".to_string(),
            node_name: "mac".to_string(),
            dns_suffix: "team.wirebeam.io".to_string(),
            ipv4_cidr: "10.13.0.2/32".to_string(),
            device_token: "tok_secret".to_string(),
            public_key: "pub".to_string(),
            private_key_path: "/tmp/nonexistent".to_string(),
        }
    }

    #[test]
    fn multi_network_migrates_upserts_toggles_and_replaces() {
        let dir = std::env::temp_dir().join(format!("wb-multi-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let legacy_path = dir.join("state.json");
        let multi_path = dir.join("networks.json");

        let n1 = sample_cfg("https://app.wirebeam.io");
        n1.save(&legacy_path).unwrap();

        let mut multi = MultiNetworkConfig::load_or_migrate(&multi_path, &legacy_path);
        assert_eq!(multi.networks.len(), 1);
        assert_eq!(multi.networks[0].config.network_id, "net_1");
        assert!(multi.networks[0].enabled);

        let mut n2 = sample_cfg("https://app.wirebeam.io");
        n2.network_id = "net_2".into();
        n2.network_name = "work".into();
        n2.cidr_prefix = Some("100.64.1.0/24".into());
        n2.dns_suffix = "work.wirebeam.io".into();
        n2.ipv4_cidr = "100.64.1.2/32".into();
        multi.upsert_profile(n2, true);
        assert_eq!(multi.networks.len(), 2);

        assert!(multi.set_enabled("net_1", false));
        assert!(!multi.networks.iter().find(|p| p.config.network_id == "net_1").unwrap().enabled);

        let mut n3 = sample_cfg("https://app.wirebeam.io");
        n3.network_id = "net_3".into();
        n3.network_name = "glass".into();
        multi.replace_network("net_1", n3);
        assert!(multi.networks.iter().all(|p| p.config.network_id != "net_1"));
        assert!(multi.networks.iter().any(|p| p.config.network_id == "net_3"));

        multi.save(&multi_path).unwrap();
        let reloaded = MultiNetworkConfig::load(&multi_path).unwrap();
        assert_eq!(reloaded.networks.len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&multi_path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_https_for_non_loopback_control_urls() {
        assert!(is_allowed_control_url("https://app.wirebeam.io"));
        assert!(is_allowed_control_url("https://dev.wirebeam.io:8443"));
        assert!(is_allowed_control_url("http://127.0.0.1:8787"));
        assert!(is_allowed_control_url("http://localhost:8787/"));
        assert!(is_allowed_control_url("http://[::1]:8787"));
        assert!(!is_allowed_control_url("http://app.wirebeam.io"));
        assert!(!is_allowed_control_url("http://localhost.evil.com"));
        assert!(!is_allowed_control_url("http://127.0.0.1.evil.com"));
        assert!(!is_allowed_control_url("ftp://app.wirebeam.io"));

        assert_eq!(
            sample_cfg("https://app.wirebeam.io").ws_url(),
            "wss://app.wirebeam.io/v1/networks/net_1/ws"
        );
        assert_eq!(
            sample_cfg("http://127.0.0.1:8787").ws_url(),
            "ws://127.0.0.1:8787/v1/networks/net_1/ws"
        );
        assert_eq!(sample_cfg("http://evil.example.com").ws_url(), "");
    }

    #[cfg(unix)]
    #[test]
    fn tightens_existing_0644_file_and_rejects_symlink_target() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("wb-cfg-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Existing 0644 file is tightened to 0600 on save.
        let cfg_path = dir.join("state.json");
        fs::write(&cfg_path, "{}").unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o644);
        sample_cfg("https://app.wirebeam.io").save(&cfg_path).unwrap();
        assert_eq!(fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o600);

        // 2. Symlink target is rejected for both save and load without touching target.
        let victim = dir.join("victim.txt");
        fs::write(&victim, "untouched").unwrap();
        let link = dir.join("evil.json");
        symlink(&victim, &link).unwrap();
        assert!(sample_cfg("https://app.wirebeam.io").save(&link).is_err());
        assert!(DeviceConfig::load(&link).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");

        let _ = fs::remove_dir_all(&dir);
    }
}
