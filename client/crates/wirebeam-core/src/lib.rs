pub mod config;
pub mod control;
pub mod crypto;
pub mod dns;
pub mod filter;
pub mod ice;
pub mod packet;
pub mod portmap;
pub mod state;
pub mod turn;
pub mod wg;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_CONTROL_URL: &str = "https://app.wirebeam.io";
pub const CLOUDFLARE_STUN_SERVER: &str = "stun.cloudflare.com:3478";
pub const SECONDARY_STUN_SERVER: &str = "stun.l.google.com:19302";
