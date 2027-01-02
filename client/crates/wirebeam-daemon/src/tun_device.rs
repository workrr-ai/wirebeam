/// Cross-platform virtual TUN interface configuration.
#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    #[allow(dead_code)]
    pub ipv4_cidr: String,
    pub mtu: u16,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: if cfg!(target_os = "macos") {
                "utun".to_string()
            } else {
                "wirebeam0".to_string()
            },
            ipv4_cidr: "10.13.0.2/32".to_string(),
            mtu: 1420,
        }
    }
}

pub fn platform_driver() -> &'static str {
    if cfg!(target_os = "macos") {
        "utun"
    } else if cfg!(target_os = "linux") {
        "tun (/dev/net/tun)"
    } else if cfg!(target_os = "windows") {
        "wintun"
    } else {
        "mock"
    }
}
