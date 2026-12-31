//! A message on the wire: random padding, the message with a protected header,
//! and an optional random trailer.

use crate::config::{Config, MessageKind};
use crate::crypto::{TAG_SIZE, header_cipher, header_xor, is_zero, random_below, random_fill};
use crate::keypair::Keypair;
use crate::noise::{
    MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_INITIATION_SIZE, MESSAGE_RESPONSE_SIZE,
    MESSAGE_TRANSPORT_HEADER_SIZE, MESSAGE_TRANSPORT_SIZE,
};
use chacha20::cipher::StreamCipher;
use std::cmp::Ordering;
use std::ops::Range;

/// Packets are filled up to this size until the peer sends or gets larger ones.
pub const DEFAULT_WINDOW: usize = 500;
const PADDING_MULTIPLE: usize = 16;

/// In the order in which a received packet is tried.
const KINDS: [(MessageKind, usize); 4] = [
    (MessageKind::Initiation, MESSAGE_INITIATION_SIZE),
    (MessageKind::Response, MESSAGE_RESPONSE_SIZE),
    (MessageKind::CookieReply, MESSAGE_COOKIE_REPLY_SIZE),
    (MessageKind::Transport, MESSAGE_TRANSPORT_SIZE),
];

fn protect(config: &Config, packet: &mut [u8], padding: usize, size: usize) {
    if !is_zero(&config.header_protection_key) {
        let (nonce, rest) = packet.split_at_mut(padding);
        header_xor(&config.header_protection_key, nonce, &mut rest[..size]);
    }
}

/// Makes a packet from a handshake message.
pub fn wrap(config: &Config, kind: MessageKind, message: &[u8], trailer: usize) -> Vec<u8> {
    let padding = config.padding(kind);
    let end = padding + message.len();
    let mut packet = vec![0; end + trailer];
    random_fill(&mut packet[..padding]);
    packet[padding..end].copy_from_slice(message);
    random_fill(&mut packet[end..]);
    protect(config, &mut packet, padding, message.len());
    packet
}

/// Finds the message in a received packet and removes the header protection.
pub fn unwrap(config: &Config, packet: &mut [u8]) -> Option<(MessageKind, Range<usize>)> {
    if packet.len() < MESSAGE_TRANSPORT_SIZE {
        return None;
    }
    let mut cipher = (!is_zero(&config.header_protection_key))
        .then(|| header_cipher(&config.header_protection_key, packet));
    let mut mask = [0; 4];
    if let Some(cipher) = &mut cipher {
        cipher.apply_keystream(&mut mask);
    }
    for (kind, size) in KINDS {
        let start = config.padding(kind);
        let is_transport = kind == MessageKind::Transport;
        let fits = match packet.len().cmp(&(start + size)) {
            Ordering::Less => false,
            Ordering::Equal => true,
            Ordering::Greater => is_transport || config.random_trailers,
        };
        if !fits {
            continue;
        }
        let header: [u8; 4] = std::array::from_fn(|i| packet[start + i] ^ mask[i]);
        if !config.header(kind).contains(u32::from_le_bytes(header)) {
            continue;
        }
        packet[start..start + 4].copy_from_slice(&header);
        let protected = if is_transport { MESSAGE_TRANSPORT_HEADER_SIZE } else { size };
        if let Some(cipher) = &mut cipher {
            cipher.apply_keystream(&mut packet[start + 4..start + protected]);
        }
        let end = if is_transport { packet.len() } else { start + size };
        return Some((kind, start..end));
    }
    None
}

/// Size of the random trailer for a packet of `size` bytes.
pub fn random_trailer(config: &Config, window: usize, size: usize) -> usize {
    if config.random_trailers {
        random_below(window.saturating_sub(size) as u32) as usize
    } else {
        0
    }
}

/// Zeroes that fill the content up to a multiple of 16, within the MTU.
fn standard_padding(content: usize, mtu: usize) -> usize {
    if mtu == 0 {
        return content.next_multiple_of(PADDING_MULTIPLE) - content;
    }
    let last_unit = if content > mtu { content % mtu } else { content };
    last_unit.next_multiple_of(PADDING_MULTIPLE).min(mtu) - last_unit
}

/// Number of zeroes to add to the content of a transport packet of `size` bytes.
fn content_padding(
    config: &Config,
    window: usize,
    size: usize,
    content: usize,
    mtu: usize,
) -> usize {
    if !config.content_padding_addition.is_zero() {
        let addition = config.content_padding_addition.pick() as usize;
        addition.min(window.saturating_sub(size))
    } else if config.random_trailers {
        random_trailer(config, window, size)
    } else {
        standard_padding(content, mtu)
    }
}

/// An IP packet to send: `headroom` free bytes and the packet. No packet at all
/// is a keepalive.
pub struct OutPacket {
    pub buf: Vec<u8>,
    pub headroom: usize,
    pub counter: u64,
    /// Set by [`Self::seal`], when the content can no longer be told apart.
    pub sealed_keepalive: bool,
}

/// Free bytes a transport packet needs before its content.
pub fn headroom(config: &Config) -> usize {
    config.padding(MessageKind::Transport) + MESSAGE_TRANSPORT_HEADER_SIZE
}

impl OutPacket {
    pub fn new(buf: Vec<u8>, headroom: usize) -> Self {
        Self { buf, headroom, counter: 0, sealed_keepalive: false }
    }

    pub fn keepalive() -> Self {
        Self::new(Vec::new(), 0)
    }

    pub fn is_keepalive(&self) -> bool {
        self.buf.len() == self.headroom
    }

    /// Size on the wire without added padding.
    pub fn wire_size(&self, config: &Config) -> usize {
        self.buf.len() - self.headroom + headroom(config) + TAG_SIZE
    }

    /// Turns `buf` into the packet for the wire. `window` is at least its
    /// [`Self::wire_size`].
    pub fn seal(&mut self, config: &Config, keypair: &Keypair, window: usize, mtu: usize) {
        self.sealed_keepalive = self.is_keepalive();
        let size = self.wire_size(config);
        let start = headroom(config);
        // S4 may have changed since the packet was read.
        match start.cmp(&self.headroom) {
            Ordering::Greater => {
                self.buf.splice(..0, std::iter::repeat_n(0, start - self.headroom));
            }
            Ordering::Less => {
                self.buf.drain(..self.headroom - start);
            }
            Ordering::Equal => {}
        }
        self.headroom = start;
        let content = self.buf.len() - start;
        let added = content_padding(config, window, size, content, mtu);
        self.buf.resize(self.buf.len() + added + TAG_SIZE, 0);

        let padding = start - MESSAGE_TRANSPORT_HEADER_SIZE;
        random_fill(&mut self.buf[..padding]);
        let header = &mut self.buf[padding..start];
        let message_type = config.header(MessageKind::Transport).pick();
        header[..4].copy_from_slice(&message_type.to_le_bytes());
        header[4..8].copy_from_slice(&keypair.remote_index.to_le_bytes());
        header[8..].copy_from_slice(&self.counter.to_le_bytes());
        keypair.send.seal(self.counter, &[], &mut self.buf[start..]);
        protect(config, &mut self.buf, padding, MESSAGE_TRANSPORT_HEADER_SIZE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn config(text: &[(&str, &str)]) -> Config {
        let mut config = Config::default();
        for (key, value) in text {
            config.set(key, value).unwrap();
        }
        config.validate().unwrap();
        config
    }

    fn configs() -> [Config; 3] {
        let key = "5c".repeat(32);
        let sizes = [("s1", "15"), ("s2", "18"), ("s3", "20"), ("s4", "25")];
        let types =
            [("h1", "100-200"), ("h2", "300-400"), ("h3", "500-600"), ("h4", "700-4294967295")];
        let protected = [("header_protection_key", key.as_str()), ("random_trailers", "1")];
        [
            Config::default(),
            config(&[&sizes[..], &types].concat()),
            config(&[&sizes[..], &types, &protected].concat()),
        ]
    }

    #[test]
    fn handshake_messages_survive() {
        for config in configs() {
            for (kind, size) in &KINDS[..3] {
                let mut message = vec![0; *size];
                random_fill(&mut message);
                message[..4].copy_from_slice(&config.header(*kind).pick().to_le_bytes());
                for trailer in [0, 1, 300] {
                    let mut packet = wrap(&config, *kind, &message, trailer);
                    if trailer > 0 && !config.random_trailers {
                        // It may still pass for a transport packet: H4 is wide.
                        let found = unwrap(&config, &mut packet);
                        assert!(found.is_none_or(|(found, _)| found != *kind), "{kind:?}");
                        continue;
                    }
                    let (found, range) = unwrap(&config, &mut packet).unwrap();
                    assert_eq!((found, &packet[range]), (*kind, &message[..]));
                }
            }
        }
    }

    #[test]
    fn transport_packets_survive() {
        let keypair = Keypair::new(&[1; 32], &[1; 32], true, 1, 0xaabbccdd, Instant::now());
        for config in configs() {
            // The packets were read with another S4.
            for headroom in [0, 16, 41, 90] {
                for content in [&b""[..], b"content"] {
                    let mut packet =
                        OutPacket::new([&vec![0; headroom], content].concat(), headroom);
                    assert_eq!(packet.is_keepalive(), content.is_empty());
                    packet.counter = 77;
                    packet.seal(&config, &keypair, 500, 1420);
                    let mut buf = packet.buf;
                    let (kind, range) = unwrap(&config, &mut buf).unwrap();
                    assert_eq!(kind, MessageKind::Transport);
                    let message = &mut buf[range];
                    assert_eq!(message[4..8], 0xaabbccddu32.to_le_bytes());
                    assert_eq!(message[8..16], 77u64.to_le_bytes());
                    assert!(keypair.receive.open(77, &[], &mut message[16..]));
                    assert_eq!(&message[16..16 + content.len()], content);
                    let zeroes = &message[16 + content.len()..message.len() - TAG_SIZE];
                    assert!(is_zero(zeroes));
                }
            }
        }
    }

    #[test]
    fn another_header_key_hides_the_type() {
        let mut ours = configs()[2].clone();
        ours.headers[3] = crate::range::Range::new(700, 700);
        let mut theirs = ours.clone();
        theirs.header_protection_key[0] ^= 1;
        let message = [100, 0, 0, 0].into_iter().chain([0; 144]).collect::<Vec<u8>>();
        let mut found = 0;
        for _ in 0..1000 {
            let mut packet = wrap(&ours, MessageKind::Initiation, &message, 0);
            found += usize::from(unwrap(&theirs, &mut packet).is_some());
        }
        assert_eq!(found, 0);
    }

    #[test]
    fn padding_sizes() {
        for (content, mtu, want) in [
            (0, 1420, 0),
            (1, 1420, 15),
            (16, 1420, 0),
            (1419, 1420, 1),
            (1420, 1420, 0),
            (1421, 1420, 15),
            (17, 0, 15),
        ] {
            assert_eq!(standard_padding(content, mtu), want, "{content} {mtu}");
        }
        let trailers = config(&[("random_trailers", "1")]);
        assert!((0..100).all(|_| random_trailer(&trailers, 500, 400) < 100));
        assert_eq!(random_trailer(&trailers, 500, 501), 0);
        assert_eq!(random_trailer(&Config::default(), 500, 100), 0);
        let both = config(&[("random_trailers", "1"), ("content_padding_addition", "40-50")]);
        assert!((0..100).all(|_| (40..=50).contains(&content_padding(&both, 500, 400, 0, 0))));
        assert_eq!(content_padding(&both, 410, 400, 0, 0), 10);
    }

    #[test]
    fn garbage_is_harmless() {
        for config in configs() {
            for size in 0..700 {
                let mut packet = vec![0; size];
                random_fill(&mut packet);
                if let Some((_, range)) = unwrap(&config, &mut packet) {
                    assert!(range.end <= size && range.len() >= MESSAGE_TRANSPORT_SIZE);
                }
            }
        }
    }
}
