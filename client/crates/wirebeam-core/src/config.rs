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

/// Validates that `network_id` is a safe single path/URL identifier segment.
pub fn validate_network_id(network_id: &str) -> bool {
    !network_id.is_empty()
        && network_id.len() <= 128
        && network_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validates that `key_path` contains no parent traversal (`..`) or symlinks and resolves
/// strictly inside the canonical `allowed_dir`.
pub fn validate_private_key_path_in_dir(
    key_path: &Path,
    allowed_dir: &Path,
) -> Result<PathBuf, std::io::Error> {
    use std::path::Component;

    let raw = key_path.to_string_lossy();
    if raw.is_empty() || raw.bytes().any(|b| b == 0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Private key path is empty or contains NUL bytes",
        ));
    }
    if key_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Refusing private key path with '..': {}", key_path.display()),
        ));
    }
    if !key_path.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Private key path must be absolute: {}", key_path.display()),
        ));
    }

    ensure_not_symlink(allowed_dir)?;
    let canon_dir = fs::canonicalize(allowed_dir)?;

    // Accept either the raw `allowed_dir` prefix (e.g. `/var/...` on macOS where `/var` is a
    // system symlink to `/private/var`) or the canonical `canon_dir` prefix, and reject symlinks
    // on `allowed_dir` itself and every component inside it.
    let (base_dir, rel) = if let Ok(r) = key_path.strip_prefix(&canon_dir) {
        (canon_dir.clone(), r)
    } else if let Ok(r) = key_path.strip_prefix(allowed_dir) {
        (canon_dir.clone(), r)
    } else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "Private key path {} escapes allowed config directory {}",
                key_path.display(),
                canon_dir.display()
            ),
        ));
    };

    if rel.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Private key path must name a file inside the config directory",
        ));
    }

    let mut resolved = base_dir;
    let mut missing_seen = false;
    for comp in rel.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(part) => {
                resolved.push(part);
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Invalid component in private key path: {}", key_path.display()),
                ));
            }
        }
        if !missing_seen {
            match fs::symlink_metadata(&resolved) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "Refusing symlink component in private key path: {}",
                                resolved.display()
                            ),
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing_seen = true;
                }
                Err(e) => return Err(e),
            }
        }
    }

    if !resolved.starts_with(&canon_dir) || resolved == canon_dir {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "Private key path {} escapes allowed config directory {}",
                resolved.display(),
                canon_dir.display()
            ),
        ));
    }
    Ok(resolved)
}

#[cfg(windows)]
fn apply_windows_secret_acl(path: &Path, is_dir: bool) -> Result<(), std::io::Error> {
    let path_str = path.to_string_lossy();
    if path_str.is_empty() || path_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to apply Windows ACL to invalid path",
        ));
    }
    let inherit = if is_dir { "(OI)(CI)(F)" } else { "(F)" };
    let sys_grant = format!("*S-1-5-18:{inherit}");
    let admins_grant = format!("*S-1-5-32-544:{inherit}");
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let icacls = Path::new(&sys_root).join("System32").join("icacls.exe");
    let mut cmd = std::process::Command::new(&icacls);
    cmd.arg(path)
        .args(["/inheritance:r", "/grant:r", &sys_grant, "/grant:r", &admins_grant]);
    if let Ok(user) = std::env::var("USERNAME") {
        let trimmed = user.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= 128
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$' | b' '))
        {
            let user_grant = format!("{trimmed}:{inherit}");
            cmd.args(["/grant:r", &user_grant]);
        }
    }
    let status = cmd.status()?;
    if !status.success() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("icacls failed for {} with status {status}", path.display()),
        ));
    }
    Ok(())
}

fn ensure_secret_parent_dir(parent: &Path) -> Result<(), std::io::Error> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Refusing to use symlink parent directory: {}", parent.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Parent path is not a directory: {}", parent.display()),
                ));
            }
            // Do NOT chmod/chown pre-existing directories the daemon did not create.
            return Ok(());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent)?;
    }
    #[cfg(windows)]
    {
        apply_windows_secret_acl(parent, true)?;
    }
    Ok(())
}

fn open_secret_file_internal(path: &Path, create_new: bool) -> Result<fs::File, std::io::Error> {
    if let Some(parent) = path.parent() {
        ensure_secret_parent_dir(parent)?;
    }
    ensure_not_symlink(path)?;
    let mut opts = fs::OpenOptions::new();
    if create_new {
        opts.create_new(true).write(true);
    } else {
        opts.create(true).write(true).truncate(true);
    }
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
                if let Ok(meta) = fs::symlink_metadata(parent) {
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        let uid = meta.uid();
                        let gid = meta.gid();
                        if uid != 0 {
                            let _ = unsafe { fchown(file.as_raw_fd(), uid, gid) };
                        }
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        apply_windows_secret_acl(path, false)?;
    }
    Ok(file)
}

/// Opens a sensitive file for writing safely:
/// - Creates missing parent directories with mode `0o700` on Unix / restrictive DACL on Windows
///   without calling `chmod`/`chown` on pre-existing directories.
/// - Rejects symlink targets and symlink parents (`symlink_metadata` + `O_NOFOLLOW` on Unix).
/// - Tightens file permissions to `0o600` via `fchmod` after opening (even for pre-existing `0o644` files).
pub fn open_secret_file_write(path: &Path) -> Result<fs::File, std::io::Error> {
    open_secret_file_internal(path, false)
}

/// Atomically writes `bytes` to a sensitive file via a `0o600` sibling temp file + `sync_all` + `rename`.
pub fn write_secret_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_secret_parent_dir(parent)?;
    ensure_not_symlink(path)?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid target filename"))?;
    let nonce: u64 = rand::random();
    let tmp_path = parent.join(format!(".{fname}.tmp.{}.{nonce:016x}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = open_secret_file_internal(&tmp_path, true)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        ensure_not_symlink(path)?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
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

/// Acquires an exclusive cross-process advisory file lock on a sibling `<path>.lock` file
/// for the duration of `f`. Never unlinks the lockfile so concurrent lockers coordinate on the
/// same inode.
pub fn with_config_file_lock<T, F>(config_path: &Path, f: F) -> Result<T, std::io::Error>
where
    F: FnOnce() -> Result<T, std::io::Error>,
{
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_secret_parent_dir(parent)?;
    let fname = config_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid config filename")
        })?;
    let lock_path = parent.join(format!("{fname}.lock"));
    ensure_not_symlink(&lock_path)?;

    let mut opts = fs::OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let nf = o_nofollow_flag();
        if nf != 0 {
            opts.custom_flags(nf);
        }
    }
    let file = opts.open(&lock_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn geteuid() -> u32;
            fn fchown(fd: i32, owner: u32, group: u32) -> i32;
            fn flock(fd: std::os::raw::c_int, operation: std::os::raw::c_int) -> std::os::raw::c_int;
        }
        const LOCK_EX: std::os::raw::c_int = 2;
        const LOCK_UN: std::os::raw::c_int = 8;

        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        if unsafe { geteuid() } == 0 {
            if let Ok(meta) = fs::symlink_metadata(parent) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    let uid = meta.uid();
                    let gid = meta.gid();
                    if uid != 0 {
                        let _ = unsafe { fchown(file.as_raw_fd(), uid, gid) };
                    }
                }
            }
        }
        let fd = file.as_raw_fd();
        loop {
            if unsafe { flock(fd, LOCK_EX) } == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        struct FlockGuard(std::os::raw::c_int);
        impl Drop for FlockGuard {
            fn drop(&mut self) {
                let _ = unsafe { flock(self.0, LOCK_UN) };
            }
        }
        let _guard = FlockGuard(fd);
        f()
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        struct Overlapped {
            internal: usize,
            internal_high: usize,
            offset: u32,
            offset_high: u32,
            h_event: *mut std::ffi::c_void,
        }
        extern "system" {
            fn LockFileEx(
                h_file: *mut std::ffi::c_void,
                dw_flags: u32,
                dw_reserved: u32,
                n_number_of_bytes_to_lock_low: u32,
                n_number_of_bytes_to_lock_high: u32,
                lp_overlapped: *mut Overlapped,
            ) -> i32;
            fn UnlockFileEx(
                h_file: *mut std::ffi::c_void,
                dw_reserved: u32,
                n_number_of_bytes_to_unlock_low: u32,
                n_number_of_bytes_to_unlock_high: u32,
                lp_overlapped: *mut Overlapped,
            ) -> i32;
        }
        const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
        let handle = file.as_raw_handle() as *mut std::ffi::c_void;
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        };
        if unsafe { LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &mut ov) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        struct WinLockGuard(*mut std::ffi::c_void);
        impl Drop for WinLockGuard {
            fn drop(&mut self) {
                let mut ov = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    h_event: std::ptr::null_mut(),
                };
                let _ = unsafe { UnlockFileEx(self.0, 0, 1, 0, &mut ov) };
            }
        }
        let _guard = WinLockGuard(handle);
        f()
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        f()
    }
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
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_secret_file_atomic(path, json.as_bytes())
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

    /// Runs a load-modify-save cycle on `multi_path` serialized across processes via
    /// an exclusive advisory file lock on `<multi_path>.lock`.
    pub fn update_locked<T, F>(
        multi_path: &Path,
        legacy_path: &Path,
        f: F,
    ) -> Result<T, std::io::Error>
    where
        F: FnOnce(&mut Self) -> (T, bool),
    {
        with_config_file_lock(multi_path, || {
            let mut multi = Self::load_or_migrate(multi_path, legacy_path);
            let (out, changed) = f(&mut multi);
            if changed {
                multi.save(multi_path)?;
            }
            Ok(out)
        })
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
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_secret_file_atomic(path, json.as_bytes())
    }

    pub fn validate_private_key_path(&self) -> Result<PathBuf, std::io::Error> {
        validate_private_key_path_in_dir(Path::new(&self.private_key_path), &Self::default_dir())
    }

    pub fn ws_url(&self) -> String {
        if !validate_network_id(&self.network_id) {
            return String::new();
        }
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
        let key_path = self.validate_private_key_path()?;
        WirebeamKeypair::load_or_generate(&key_path)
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

    #[cfg(unix)]
    #[test]
    fn validates_private_key_path_confinement_and_rejects_traversal_and_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let base = std::env::temp_dir().join(format!("wb-cfg-confine-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cfg_dir = base.join("config");
        let outside_dir = base.join("outside");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::set_permissions(&outside_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // Valid path directly inside allowed dir (non-existent file is allowed).
        let ok_path = cfg_dir.join("private.key");
        assert!(validate_private_key_path_in_dir(&ok_path, &cfg_dir).is_ok());

        // Traversal '..' rejected.
        let trav = cfg_dir.join("../outside/private.key");
        assert!(validate_private_key_path_in_dir(&trav, &cfg_dir).is_err());

        // Relative path rejected.
        assert!(validate_private_key_path_in_dir(Path::new("private.key"), &cfg_dir).is_err());

        // Outside directory rejected.
        assert!(validate_private_key_path_in_dir(&outside_dir.join("private.key"), &cfg_dir).is_err());

        // Symlink inside allowed dir pointing outside rejected.
        let link = cfg_dir.join("evil.key");
        symlink(outside_dir.join("real.key"), &link).unwrap();
        assert!(validate_private_key_path_in_dir(&link, &cfg_dir).is_err());

        // Pre-existing parent dir permissions must NOT be modified by open_secret_file_write.
        let out_file = outside_dir.join("secret.txt");
        let _ = open_secret_file_write(&out_file).unwrap();
        assert_eq!(fs::metadata(&outside_dir).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::metadata(&out_file).unwrap().permissions().mode() & 0o777, 0o600);

        // Symlink parent dir rejected without modifying target dir.
        let sym_parent = base.join("sym_parent");
        symlink(&outside_dir, &sym_parent).unwrap();
        assert!(open_secret_file_write(&sym_parent.join("new.txt")).is_err());

        // validate_network_id checks.
        assert!(validate_network_id("net_abc-123"));
        assert!(!validate_network_id(""));
        assert!(!validate_network_id("../evil"));
        assert!(!validate_network_id("a/b"));

        // ws_url rejects invalid network_id.
        let mut bad_net = sample_cfg("https://app.wirebeam.io");
        bad_net.network_id = "../evil".into();
        assert_eq!(bad_net.ws_url(), "");

        // load_keypair enforces private_key_path confinement.
        let outside_key = sample_cfg("https://app.wirebeam.io");
        assert!(outside_key.load_keypair().is_err());

        // Cross-process advisory lock helper serializes load-modify-save updates.
        let lock_multi = base.join("networks.json");
        let lock_legacy = base.join("state.json");
        MultiNetworkConfig::update_locked(&lock_multi, &lock_legacy, |m| {
            m.upsert_profile(sample_cfg("https://app.wirebeam.io"), true);
            ((), true)
        })
        .unwrap();
        let loaded = MultiNetworkConfig::load(&lock_multi).unwrap();
        assert_eq!(loaded.networks.len(), 1);
        assert!(base.join("networks.json.lock").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
