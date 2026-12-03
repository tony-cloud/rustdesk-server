pub mod admission;
pub mod config;
pub mod tls;

pub use config::{HbbrConfig, HbbsConfig};

pub const VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 16 * 1024;
pub const QUIC_LEG_MASK: u32 = 1;
pub(super) const PEER_QUIC: u64 = 1;
pub(super) const PEER_QUIC_RECOVERY: u64 = PEER_QUIC | 0x10;
pub const ADMISSION_LIFETIME_SECS: u64 = 30;
pub const CLOCK_SKEW_SECS: u64 = 5;
pub const WSS_ALPN: &[u8] = b"http/1.1";
pub const QUIC_ALPN: &[u8] = b"rustdesk-relay/1";

fn valid_identity(id: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && id == id.trim() && !id.chars().any(char::is_control)
}
