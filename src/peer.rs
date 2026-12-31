//! What the device knows about one peer. The behaviour is in [`crate::device`].

use crate::cookie::CookieGenerator;
use crate::crypto::Key;
use crate::keypair::{Keypair, Keypairs};
use crate::noise::{Handshake, Identity};
use crate::packet::{DEFAULT_WINDOW, OutPacket};
use crate::queue::{InFlightGuard, Ordered};
use crate::range::Range;
use crate::relay::Relay;
use crate::timers::PeerTimers;
use crate::udp::Endpoint;
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Packets to encrypt and send with one keypair.
pub struct OutBatch {
    pub keypair: Arc<Keypair>,
    pub packets: Vec<OutPacket>,
    pub in_flight: InFlightGuard,
}

/// A received transport message at `start` in `buf`.
pub struct InPacket {
    pub buf: Vec<u8>,
    pub start: usize,
    pub keypair: Arc<Keypair>,
    pub endpoint: Endpoint,
    pub counter: u64,
    pub authentic: bool,
}

pub struct InBatch {
    pub packets: Vec<InPacket>,
    pub in_flight: InFlightGuard,
}

/// Lock order: `lifecycle`, `handshake`, `keypairs`. `staged` is taken before
/// `keypairs` and never together with `handshake`.
pub struct Peer {
    pub public_key: Key,
    pub running: AtomicBool,
    /// Held while the peer starts or stops.
    pub lifecycle: Mutex<()>,
    pub handshake: Mutex<Handshake>,
    pub keypairs: RwLock<Keypairs>,
    pub cookies: Mutex<CookieGenerator>,
    pub endpoint: Mutex<Option<Endpoint>>,
    pub relay: Mutex<Relay>,
    pub persistent_keepalive: Mutex<Range>,
    pub timers: PeerTimers,
    /// Packets that wait for a session.
    pub staged: Mutex<VecDeque<OutPacket>>,
    pub outbound: Ordered<OutBatch>,
    pub inbound: Ordered<InBatch>,
    /// Largest packet since the last received batch: smaller ones may be padded
    /// up to it.
    pub window: AtomicUsize,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    /// Nanoseconds since the UNIX epoch.
    pub last_handshake: AtomicU64,
}

impl Peer {
    pub fn new(identity: &Identity, public_key: Key) -> Self {
        Self {
            public_key,
            running: AtomicBool::new(false),
            lifecycle: Mutex::default(),
            handshake: Mutex::new(Handshake::new(identity, public_key)),
            keypairs: RwLock::default(),
            cookies: Mutex::new(CookieGenerator::new(&public_key)),
            endpoint: Mutex::default(),
            relay: Mutex::default(),
            persistent_keepalive: Mutex::default(),
            timers: PeerTimers::default(),
            staged: Mutex::default(),
            outbound: Ordered::default(),
            inbound: Ordered::default(),
            window: AtomicUsize::new(DEFAULT_WINDOW),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            last_handshake: AtomicU64::new(0),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn current_keypair(&self) -> Option<Arc<Keypair>> {
        self.keypairs.read().unwrap().current().cloned()
    }

    /// The peer sent an authentic packet from `endpoint`.
    pub fn seen_at(&self, endpoint: Endpoint) {
        // The original does this for every batch, not only when the peer moved.
        self.window.store(DEFAULT_WINDOW, Ordering::Relaxed);
        *self.endpoint.lock().unwrap() = Some(endpoint);
    }

    /// Our address may be the reason why nothing gets through.
    pub fn forget_source(&self) {
        if let Some(endpoint) = &mut *self.endpoint.lock().unwrap() {
            endpoint.source = None;
        }
    }
}

/// `peer(AbCd…WxYz)`: the ends of the key in base64.
impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const DIGITS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        // The key is 32 bytes: 43 digits, the last one holds 4 bits.
        let digit = |i: usize| {
            let bit = i * 6;
            let byte = |at: usize| u16::from(self.public_key.get(at).copied().unwrap_or(0));
            let pair = byte(bit / 8) << 8 | byte(bit / 8 + 1);
            char::from(DIGITS[usize::from(pair >> (10 - bit % 8) & 63)])
        };
        let text = |range: std::ops::Range<usize>| range.map(digit).collect::<String>();
        write!(f, "peer({}…{})", text(0..4), text(39..43))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name() {
        // base64: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
        let key = std::array::from_fn(|i| i as u8);
        let peer = Peer::new(&Identity::new([1; 32]), key);
        assert_eq!(peer.to_string(), "peer(AAEC…Hh8)".replace("Hh8", "dHh8"));
    }
}
