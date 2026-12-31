//! MACs of handshake messages and the cookies that prove a source address.

use crate::crypto::{
    Aead, Hash, Key, Mac16, TAG_SIZE, constant_time_eq, hash, hchacha20, mac16, random_fill,
};
use crate::noise::MESSAGE_COOKIE_REPLY_SIZE;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const COOKIE_REFRESH_TIME: Duration = Duration::from_secs(120);

const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";
const MAC_SIZE: usize = size_of::<Mac16>();
const NONCE_SIZE: usize = 24;

/// Offsets of the two MACs. The message must hold both.
fn mac_offsets(message: &[u8]) -> (usize, usize) {
    (message.len() - 2 * MAC_SIZE, message.len() - MAC_SIZE)
}

fn is_fresh(set: Instant, now: Instant) -> bool {
    now.saturating_duration_since(set) <= COOKIE_REFRESH_TIME
}

/// XChaCha20-Poly1305: HChaCha20 makes a key for the plain AEAD.
fn xaead(key: &Key, nonce: &[u8; NONCE_SIZE]) -> (Aead, u64) {
    let (prefix, counter) = nonce.split_first_chunk::<16>().expect("a 24-byte nonce");
    let counter = u64::from_le_bytes(counter.try_into().expect("8 bytes left"));
    (Aead::new(&hchacha20(key, prefix)), counter)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieReply {
    pub receiver: u32,
    nonce: [u8; NONCE_SIZE],
    encrypted_cookie: [u8; MAC_SIZE + TAG_SIZE],
}

impl CookieReply {
    pub fn parse(packet: &[u8; MESSAGE_COOKIE_REPLY_SIZE]) -> Self {
        let mut reply = Self {
            receiver: u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]),
            nonce: [0; NONCE_SIZE],
            encrypted_cookie: [0; MAC_SIZE + TAG_SIZE],
        };
        reply.nonce.copy_from_slice(&packet[8..32]);
        reply.encrypted_cookie.copy_from_slice(&packet[32..]);
        reply
    }

    pub fn to_bytes(&self, message_type: u32) -> [u8; MESSAGE_COOKIE_REPLY_SIZE] {
        let mut packet = [0; MESSAGE_COOKIE_REPLY_SIZE];
        packet[..4].copy_from_slice(&message_type.to_le_bytes());
        packet[4..8].copy_from_slice(&self.receiver.to_le_bytes());
        packet[8..32].copy_from_slice(&self.nonce);
        packet[32..].copy_from_slice(&self.encrypted_cookie);
        packet
    }
}

/// Checks the MACs of messages sent to us.
pub struct CookieChecker {
    mac1_key: Hash,
    encryption_key: Key,
    /// The secret the cookies are made from, and when it was made.
    secret: Mutex<Option<(Hash, Instant)>>,
}

impl CookieChecker {
    /// `public` is our own key.
    pub fn new(public: &Key) -> Self {
        Self {
            mac1_key: hash(&[LABEL_MAC1, public]),
            encryption_key: hash(&[LABEL_COOKIE, public]),
            secret: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn check_mac1(&self, message: &[u8]) -> bool {
        let (mac1, mac2) = mac_offsets(message);
        constant_time_eq(&mac16(&self.mac1_key, &message[..mac1]), &message[mac1..mac2])
    }

    /// `source` is the address and port the message came from.
    #[must_use]
    pub fn check_mac2(&self, message: &[u8], source: &[u8], now: Instant) -> bool {
        let secret = match *self.secret.lock().unwrap() {
            Some((secret, set)) if is_fresh(set, now) => secret,
            _ => return false,
        };
        let cookie = mac16(&secret, source);
        let (_, mac2) = mac_offsets(message);
        constant_time_eq(&mac16(&cookie, &message[..mac2]), &message[mac2..])
    }

    pub fn create_reply(
        &self,
        message: &[u8],
        receiver: u32,
        source: &[u8],
        now: Instant,
    ) -> CookieReply {
        let secret = {
            let mut guard = self.secret.lock().unwrap();
            match *guard {
                Some((secret, set)) if is_fresh(set, now) => secret,
                _ => {
                    let mut secret = Hash::default();
                    random_fill(&mut secret);
                    *guard = Some((secret, now));
                    secret
                }
            }
        };
        let mut nonce = [0; NONCE_SIZE];
        random_fill(&mut nonce);
        let mut encrypted_cookie = [0; MAC_SIZE + TAG_SIZE];
        encrypted_cookie[..MAC_SIZE].copy_from_slice(&mac16(&secret, source));
        let (mac1, mac2) = mac_offsets(message);
        let (aead, counter) = xaead(&self.encryption_key, &nonce);
        aead.seal(counter, &message[mac1..mac2], &mut encrypted_cookie);
        CookieReply { receiver, nonce, encrypted_cookie }
    }
}

/// Makes the MACs of messages sent to a peer.
pub struct CookieGenerator {
    mac1_key: Hash,
    encryption_key: Key,
    cookie: Option<(Mac16, Instant)>,
    last_mac1: Option<Mac16>,
}

impl CookieGenerator {
    /// `public` is the key of the peer.
    pub fn new(public: &Key) -> Self {
        Self {
            mac1_key: hash(&[LABEL_MAC1, public]),
            encryption_key: hash(&[LABEL_COOKIE, public]),
            cookie: None,
            last_mac1: None,
        }
    }

    /// Returns whether the reply answers the last message we made MACs for.
    #[must_use]
    pub fn consume_reply(&mut self, reply: &CookieReply, now: Instant) -> bool {
        let Some(last_mac1) = &self.last_mac1 else {
            return false;
        };
        let (aead, counter) = xaead(&self.encryption_key, &reply.nonce);
        let mut data = reply.encrypted_cookie;
        if !aead.open(counter, last_mac1, &mut data) {
            return false;
        }
        let cookie = data.first_chunk().expect("a cookie before the tag");
        self.cookie = Some((*cookie, now));
        true
    }

    /// Fills in MAC1, and MAC2 when there is a fresh cookie.
    pub fn add_macs(&mut self, message: &mut [u8], now: Instant) {
        let (at1, at2) = mac_offsets(message);
        let mac1 = mac16(&self.mac1_key, &message[..at1]);
        message[at1..at2].copy_from_slice(&mac1);
        self.last_mac1 = Some(mac1);
        if let Some((cookie, set)) = &self.cookie
            && is_fresh(*set, now)
        {
            let mac2 = mac16(cookie, &message[..at2]);
            message[at2..].copy_from_slice(&mac2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{new_private_key, public_key};

    const SOURCE: &[u8] = &[192, 168, 13, 37, 10, 10, 10];

    fn message(size: usize) -> Vec<u8> {
        let mut message = vec![0; size];
        random_fill(&mut message);
        message
    }

    #[test]
    fn macs_and_cookie_exchange() {
        let now = Instant::now();
        let public = public_key(&new_private_key());
        let mut generator = CookieGenerator::new(&public);
        let checker = CookieChecker::new(&public);

        for size in [128, 64, 32] {
            let mut message = message(size);
            generator.add_macs(&mut message, now);
            assert!(checker.check_mac1(&message));
            assert!(!checker.check_mac2(&message, SOURCE, now), "no cookie yet");
        }

        let mut denied = message(128);
        generator.add_macs(&mut denied, now);
        let reply = checker.create_reply(&denied, 1377, SOURCE, now);
        let reply = CookieReply::parse(&reply.to_bytes(3));
        assert_eq!(reply.receiver, 1377);
        assert!(generator.consume_reply(&reply, now));

        for size in [64, 256] {
            let mut message = message(size);
            generator.add_macs(&mut message, now);
            assert!(checker.check_mac1(&message));
            assert!(checker.check_mac2(&message, SOURCE, now));
            assert!(!checker.check_mac2(&message, &[192, 168, 13, 37, 40, 1], now));
            assert!(!checker.check_mac2(&message, &[192, 168, 13, 38, 40, 1], now));
            message[5] ^= 0x20;
            assert!(!checker.check_mac1(&message));
            assert!(!checker.check_mac2(&message, SOURCE, now));
        }
    }

    #[test]
    fn cookies_expire() {
        let start = Instant::now();
        let edge = start + COOKIE_REFRESH_TIME;
        let late = edge + Duration::from_nanos(1);
        let public = public_key(&new_private_key());
        let mut generator = CookieGenerator::new(&public);
        let checker = CookieChecker::new(&public);
        let mut first = vec![0; 64];
        generator.add_macs(&mut first, start);
        let reply = checker.create_reply(&first, 1, SOURCE, start);
        assert!(generator.consume_reply(&reply, start));

        let mut second = vec![0; 64];
        generator.add_macs(&mut second, edge);
        assert!(checker.check_mac2(&second, SOURCE, edge));
        assert!(!checker.check_mac2(&second, SOURCE, late), "the secret is too old");
        let mut third = vec![0; 64];
        generator.add_macs(&mut third, late);
        assert_eq!(third[48..], [0; 16], "the cookie is too old");

        // The next reply makes a new secret, so the old cookie is worth nothing.
        checker.create_reply(&first, 1, SOURCE, late);
        assert!(!checker.check_mac2(&second, SOURCE, late));
    }

    #[test]
    fn reply_must_answer_the_last_message() {
        let now = Instant::now();
        let public = public_key(&new_private_key());
        let mut generator = CookieGenerator::new(&public);
        let checker = CookieChecker::new(&public);
        let mut first = message(64);
        CookieGenerator::new(&public).add_macs(&mut first, now);
        let reply = checker.create_reply(&first, 1, SOURCE, now);
        assert!(!generator.consume_reply(&reply, now), "nothing was sent");
        generator.add_macs(&mut message(64), now);
        assert!(!generator.consume_reply(&reply, now), "another message was sent");
        generator.add_macs(&mut first, now);
        assert!(generator.consume_reply(&reply, now));
    }
}
