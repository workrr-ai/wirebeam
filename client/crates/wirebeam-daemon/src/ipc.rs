use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use wirebeam_core::config::DeviceConfig;
use wirebeam_core::crypto::random_hex_token;
use wirebeam_core::state::MeshState;

pub const ROOT_SOCKET_PATH: &str = "/var/run/wirebeam/daemon.sock";
#[allow(dead_code)]
pub const MAX_IPC_LINE_BYTES: usize = 65_536;
pub const MAX_CONCURRENT_IPC_CONNS: usize = 32;
#[allow(dead_code)]
pub const IPC_AUTH_PREFIX: &str = "AUTH ";

#[allow(dead_code)]
pub fn ipc_token_path() -> PathBuf {
    DeviceConfig::default_dir().join("ipc.token")
}

#[allow(dead_code)]
pub fn generate_ipc_token() -> String {
    random_hex_token(32)
}

#[allow(dead_code)]
pub fn write_ipc_token(token: &str) -> std::io::Result<()> {
    use std::io::Write;
    let path = ipc_token_path();
    let mut f = wirebeam_core::config::open_secret_file_write(&path)?;
    f.write_all(token.as_bytes())?;
    drop(f);
    #[cfg(target_os = "windows")]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let icacls = std::path::PathBuf::from(sys_root)
            .join("System32")
            .join("icacls.exe");
        let path_str = path.to_string_lossy().into_owned();
        let status = std::process::Command::new(&icacls)
            .args([
                &path_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(F)",
                "/grant:r",
                "*S-1-5-32-544:(F)",
            ])
            .status();
        let ok = matches!(status, Ok(s) if s.success());
        if !ok {
            let _ = std::fs::remove_file(&path);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Failed to apply restrictive Windows ACL to IPC token file",
            ));
        }
        if let Ok(user) = std::env::var("USERNAME") {
            let trimmed = user.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with('-')
                && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                let grant = format!("{trimmed}:(R)");
                let u_status = std::process::Command::new(&icacls)
                    .args([&path_str, "/grant:r", &grant])
                    .status();
                if !matches!(u_status, Ok(s) if s.success()) {
                    let _ = std::fs::remove_file(&path);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Failed to grant current user read access to IPC token file",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates optional or mandatory `AUTH <token>\t<json>` IPC framing.
/// When `required_token` is `None` (Unix with `SO_PEERCRED`), accepts plain JSON or strips a valid prefix.
/// When `required_token` is `Some(expected)` (Windows TCP loopback), requires a constant-time token match.
pub fn strip_and_verify_ipc_auth<'a>(line: &'a str, required_token: Option<&str>) -> Option<&'a str> {
    if let Some(expected) = required_token {
        let rest = line.strip_prefix(IPC_AUTH_PREFIX)?;
        let (tok, json) = rest.split_once('\t')?;
        if ct_eq_bytes(tok.trim().as_bytes(), expected.trim().as_bytes()) {
            Some(json)
        } else {
            None
        }
    } else if let Some(rest) = line.strip_prefix(IPC_AUTH_PREFIX) {
        let (_, json) = rest.split_once('\t')?;
        Some(json)
    } else {
        Some(line)
    }
}

#[cfg(unix)]
pub fn current_euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

pub fn default_socket_path() -> String {
    #[cfg(unix)]
    {
        if current_euid() == 0 || std::path::Path::new(ROOT_SOCKET_PATH).exists() {
            return ROOT_SOCKET_PATH.to_string();
        }
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return format!("{trimmed}/wirebeam/daemon.sock");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return format!("{trimmed}/.config/wirebeam/daemon.sock");
            }
        }
    }
    ROOT_SOCKET_PATH.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Up,
    Down,
    Restart,
    Rules,
    Networks,
    ConnectNetwork { network_id: String },
    DisconnectNetwork { network_id: String },
    Resolve { name: String },
    ExitNode { name: Option<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStatusEntry {
    pub network_id: String,
    pub network_name: String,
    pub dns_suffix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr_prefix: Option<String>,
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<MeshState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<MeshState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NetworkStatusEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_ipc_auth_framing_strictly() {
        let tok = "deadbeef01234567";
        let framed = format!("AUTH {tok}\t{{\"cmd\":\"status\"}}");
        assert_eq!(
            strip_and_verify_ipc_auth(&framed, Some(tok)),
            Some("{\"cmd\":\"status\"}")
        );
        assert_eq!(strip_and_verify_ipc_auth(&framed, Some("wrong")), None);
        assert_eq!(strip_and_verify_ipc_auth("{\"cmd\":\"status\"}", Some(tok)), None);
        assert_eq!(
            strip_and_verify_ipc_auth("{\"cmd\":\"status\"}", None),
            Some("{\"cmd\":\"status\"}")
        );
        assert_eq!(
            strip_and_verify_ipc_auth(&framed, None),
            Some("{\"cmd\":\"status\"}")
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_ipc_token_tightens_0644_and_rejects_symlink() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("wb-ipc-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prev = std::env::var_os("WIREBEAM_CONFIG_DIR");
        std::env::set_var("WIREBEAM_CONFIG_DIR", &dir);

        let tok_path = ipc_token_path();
        std::fs::write(&tok_path, "old").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_ipc_token("newsecret").unwrap();
        assert_eq!(
            std::fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        std::fs::remove_file(&tok_path).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        symlink(&victim, &tok_path).unwrap();
        assert!(write_ipc_token("overwrite").is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");

        match prev {
            Some(v) => std::env::set_var("WIREBEAM_CONFIG_DIR", v),
            None => std::env::remove_var("WIREBEAM_CONFIG_DIR"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
