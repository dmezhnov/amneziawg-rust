//! Path data for a relay, sealed into the trailer of a handshake initiation.
//!
//! The relay reads it as `ChaCha20(key, packet[..12]) ^ packet[len - n..]`. The
//! receiving peer must have `random_trailers` on to accept the tail.

use crate::crypto::{Key, header_xor, is_zero};
use crate::hex;

pub const PATH_MAX: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Relay {
    pub key: Key,
    pub path: Vec<u8>,
}

impl Relay {
    pub fn tail_size(&self) -> usize {
        if is_zero(&self.key) { 0 } else { self.path.len() }
    }

    /// Writes the encrypted path over the end of the packet.
    pub fn seal(&self, packet: &mut [u8]) {
        let size = self.tail_size();
        if size == 0 {
            return;
        }
        let mut tail = self.path.clone();
        header_xor(&self.key, packet, &mut tail);
        let start = packet.len() - size;
        packet[start..].copy_from_slice(&tail);
    }

    pub fn set_path(&mut self, text: &str) -> Result<(), String> {
        let path = hex::decode(text)?;
        if path.len() > PATH_MAX {
            return Err(format!("path is longer than {PATH_MAX} bytes"));
        }
        self.path = path;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_fill;

    #[test]
    fn seals_only_the_tail() {
        let mut relay = Relay::default();
        relay.set_path("0102030000000000").unwrap();
        assert_eq!(relay.tail_size(), 0, "no key, no tail");
        random_fill(&mut relay.key);
        assert_eq!(relay.tail_size(), 8);

        let mut packet = [0u8; 200];
        random_fill(&mut packet);
        let before = packet;
        relay.seal(&mut packet);
        assert_eq!(packet[..192], before[..192]);

        let mut tail = packet[192..].to_vec();
        header_xor(&relay.key, &packet, &mut tail);
        assert_eq!(tail, [1, 2, 3, 0, 0, 0, 0, 0]);
        assert!(relay.set_path(&"00".repeat(65)).is_err());
        assert_eq!(relay.path.len(), 8, "a failed set changes nothing");
    }
}
