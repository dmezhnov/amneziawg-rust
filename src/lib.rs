//! Userspace AmneziaWG for Linux: a port of amneziawg-go.

pub mod allowed_ips;
pub mod crypto;
pub mod hex;
pub mod obf;
pub mod range;
pub mod ratelimiter;
pub mod relay;
pub mod replay;
pub mod tai64n;

pub mod noise {
    pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
}
