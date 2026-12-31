//! The Noise_IKpsk2 handshake and its messages.
//!
//! The functions take the state they need and leave indices, locks and peer
//! lookup to the caller.

use crate::crypto::{
    Aead, Hash, InvalidPublicKey, KEY_SIZE, Key, TAG_SIZE, hash, is_zero, kdf1, kdf2, kdf3,
    new_private_key, public_key, shared_secret,
};
use crate::keypair::Keypair;
use crate::tai64n::{self, Timestamp};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
/// Initiations of one peer that come faster than this are dropped.
pub const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);

pub const MESSAGE_INITIATION_SIZE: usize = 148;
pub const MESSAGE_RESPONSE_SIZE: usize = 92;
pub const MESSAGE_COOKIE_REPLY_SIZE: usize = 64;
pub const MESSAGE_TRANSPORT_HEADER_SIZE: usize = 16;
pub const MESSAGE_TRANSPORT_SIZE: usize = MESSAGE_TRANSPORT_HEADER_SIZE + TAG_SIZE;

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

static INITIAL_CHAIN_KEY: LazyLock<Hash> = LazyLock::new(|| hash(&[CONSTRUCTION]));
static INITIAL_HASH: LazyLock<Hash> = LazyLock::new(|| hash(&[&*INITIAL_CHAIN_KEY, IDENTIFIER]));

fn field<const N: usize>(packet: &[u8], at: usize) -> [u8; N] {
    packet[at..at + N].try_into().expect("a slice of N bytes")
}

fn field_u32(packet: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(field(packet, at))
}

/// Handshake initiation without the message type and the MACs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initiation {
    pub sender: u32,
    pub ephemeral: Key,
    pub encrypted_static: [u8; KEY_SIZE + TAG_SIZE],
    pub encrypted_timestamp: [u8; size_of::<Timestamp>() + TAG_SIZE],
}

impl Initiation {
    pub fn parse(packet: &[u8; MESSAGE_INITIATION_SIZE]) -> Self {
        Self {
            sender: field_u32(packet, 4),
            ephemeral: field(packet, 8),
            encrypted_static: field(packet, 40),
            encrypted_timestamp: field(packet, 88),
        }
    }

    /// The packet with zeroes in place of the MACs.
    pub fn to_bytes(&self, message_type: u32) -> [u8; MESSAGE_INITIATION_SIZE] {
        let mut packet = [0; MESSAGE_INITIATION_SIZE];
        packet[..4].copy_from_slice(&message_type.to_le_bytes());
        packet[4..8].copy_from_slice(&self.sender.to_le_bytes());
        packet[8..40].copy_from_slice(&self.ephemeral);
        packet[40..88].copy_from_slice(&self.encrypted_static);
        packet[88..116].copy_from_slice(&self.encrypted_timestamp);
        packet
    }
}

/// Handshake response without the message type and the MACs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub sender: u32,
    pub receiver: u32,
    pub ephemeral: Key,
    pub encrypted_empty: [u8; TAG_SIZE],
}

impl Response {
    pub fn parse(packet: &[u8; MESSAGE_RESPONSE_SIZE]) -> Self {
        Self {
            sender: field_u32(packet, 4),
            receiver: field_u32(packet, 8),
            ephemeral: field(packet, 12),
            encrypted_empty: field(packet, 44),
        }
    }

    /// The packet with zeroes in place of the MACs.
    pub fn to_bytes(&self, message_type: u32) -> [u8; MESSAGE_RESPONSE_SIZE] {
        let mut packet = [0; MESSAGE_RESPONSE_SIZE];
        packet[..4].copy_from_slice(&message_type.to_le_bytes());
        packet[4..8].copy_from_slice(&self.sender.to_le_bytes());
        packet[8..12].copy_from_slice(&self.receiver.to_le_bytes());
        packet[12..44].copy_from_slice(&self.ephemeral);
        packet[44..60].copy_from_slice(&self.encrypted_empty);
        packet
    }
}

/// The static key pair of the device.
#[derive(Clone)]
pub struct Identity {
    pub private: Key,
    pub public: Key,
}

impl Identity {
    pub fn new(private: Key) -> Self {
        Self { private, public: public_key(&private) }
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

/// Transcript hash and chain key.
#[derive(Clone, PartialEq, Eq)]
struct Symmetric {
    hash: Hash,
    chain_key: Hash,
}

impl Symmetric {
    /// The state both sides start from: the responder's public key is known.
    fn new(responder: &Key) -> Self {
        Self { hash: hash(&[&*INITIAL_HASH, responder]), chain_key: *INITIAL_CHAIN_KEY }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = hash(&[&self.hash, data]);
    }

    fn mix_key(&mut self, data: &[u8]) {
        self.chain_key = kdf1(&self.chain_key, data);
    }

    fn mix_ephemeral(&mut self, ephemeral: &Key) {
        self.mix_hash(ephemeral);
        self.mix_key(ephemeral);
    }

    fn mix_key_and_get_aead(&mut self, data: &[u8]) -> Aead {
        let (chain_key, mut key) = kdf2(&self.chain_key, data);
        self.chain_key = chain_key;
        let aead = Aead::new(&key);
        key.zeroize();
        aead
    }

    fn mix_preshared_key(&mut self, preshared_key: &Key) -> Aead {
        let (chain_key, tau, mut key) = kdf3(&self.chain_key, preshared_key);
        self.chain_key = chain_key;
        self.mix_hash(&tau);
        let aead = Aead::new(&key);
        key.zeroize();
        aead
    }

    /// Encrypts everything but the tag at the end of `data` and mixes it in.
    fn seal(&mut self, aead: &Aead, data: &mut [u8]) {
        aead.seal(0, &self.hash, data);
        self.mix_hash(data);
    }

    /// Mixes `data` in and decrypts it in place.
    #[must_use]
    fn open(&mut self, aead: &Aead, data: &mut [u8]) -> bool {
        let next = hash(&[&self.hash, data]);
        let ok = aead.open(0, &self.hash, data);
        self.hash = next;
        ok
    }
}

impl Drop for Symmetric {
    fn drop(&mut self) {
        self.hash.zeroize();
        self.chain_key.zeroize();
    }
}

/// An initiation whose sender is known but not yet authenticated.
pub struct OpenedInitiation {
    pub peer: Key,
    symmetric: Symmetric,
    sender: u32,
    ephemeral: Key,
    encrypted_timestamp: [u8; size_of::<Timestamp>() + TAG_SIZE],
}

/// First half of consuming an initiation: finds out which peer sent it.
pub fn open_initiation(identity: &Identity, message: &Initiation) -> Option<OpenedInitiation> {
    let mut symmetric = Symmetric::new(&identity.public);
    symmetric.mix_ephemeral(&message.ephemeral);
    let mut secret = shared_secret(&identity.private, &message.ephemeral).ok()?;
    let aead = symmetric.mix_key_and_get_aead(&secret);
    secret.zeroize();
    let mut peer = message.encrypted_static;
    if !symmetric.open(&aead, &mut peer) {
        return None;
    }
    Some(OpenedInitiation {
        peer: field(&peer, 0),
        symmetric,
        sender: message.sender,
        ephemeral: message.ephemeral,
        encrypted_timestamp: message.encrypted_timestamp,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    /// The message does not authenticate.
    Invalid,
    /// Not newer than the last accepted initiation.
    Replay,
    /// Too soon after the last accepted initiation.
    Flood,
}

/// A handshake function was called in a state it does not fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongState;

enum State {
    Zeroed,
    InitiationCreated { symmetric: Symmetric, ephemeral: Key },
    InitiationConsumed { symmetric: Symmetric, remote_index: u32, remote_ephemeral: Key },
    ResponseCreated { symmetric: Symmetric, remote_index: u32 },
    ResponseConsumed { symmetric: Symmetric, remote_index: u32 },
}

impl Drop for State {
    fn drop(&mut self) {
        if let Self::InitiationCreated { ephemeral, .. } = self {
            ephemeral.zeroize();
        }
    }
}

/// Handshake state of one peer.
pub struct Handshake {
    state: State,
    preshared_key: Key,
    remote_static: Key,
    /// All zeroes when the DH result is not usable.
    static_static: Key,
    /// Our index of the handshake in progress; the caller owns its table entry.
    local_index: Option<u32>,
    last_timestamp: Timestamp,
    last_initiation_consumption: Option<Instant>,
    pub last_sent: Option<Instant>,
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.preshared_key.zeroize();
        self.static_static.zeroize();
    }
}

impl Handshake {
    pub fn new(identity: &Identity, remote_static: Key) -> Self {
        let mut handshake = Self {
            state: State::Zeroed,
            preshared_key: [0; KEY_SIZE],
            remote_static,
            static_static: [0; KEY_SIZE],
            local_index: None,
            last_timestamp: Timestamp::default(),
            last_initiation_consumption: None,
            last_sent: None,
        };
        handshake.set_identity(identity);
        handshake
    }

    /// Redoes the static-static DH. The caller expires the current sessions.
    pub fn set_identity(&mut self, identity: &Identity) {
        self.static_static =
            shared_secret(&identity.private, &self.remote_static).unwrap_or_default();
    }

    pub fn set_preshared_key(&mut self, key: Key) {
        self.preshared_key = key;
    }

    pub fn preshared_key(&self) -> &Key {
        &self.preshared_key
    }

    pub fn remote_static(&self) -> &Key {
        &self.remote_static
    }

    /// Forgets the handshake in progress and returns the index to release.
    #[must_use = "the index has to be removed from the table"]
    pub fn clear(&mut self) -> Option<u32> {
        self.state = State::Zeroed;
        self.local_index.take()
    }

    /// `new_index` gets the previous index to release and returns a new one.
    pub fn create_initiation(
        &mut self,
        identity: &Identity,
        new_index: impl FnOnce(Option<u32>) -> u32,
    ) -> Result<Initiation, InvalidPublicKey> {
        let mut ephemeral = new_private_key();
        let ephemeral_public = public_key(&ephemeral);
        let mut symmetric = Symmetric::new(&self.remote_static);
        symmetric.mix_ephemeral(&ephemeral_public);

        let mut secret = shared_secret(&ephemeral, &self.remote_static)?;
        let aead = symmetric.mix_key_and_get_aead(&secret);
        secret.zeroize();
        let mut encrypted_static = [0; KEY_SIZE + TAG_SIZE];
        encrypted_static[..KEY_SIZE].copy_from_slice(&identity.public);
        symmetric.seal(&aead, &mut encrypted_static);

        if is_zero(&self.static_static) {
            return Err(InvalidPublicKey);
        }
        let aead = symmetric.mix_key_and_get_aead(&self.static_static);
        let timestamp = tai64n::now();
        let mut encrypted_timestamp = [0; size_of::<Timestamp>() + TAG_SIZE];
        encrypted_timestamp[..timestamp.len()].copy_from_slice(&timestamp);
        symmetric.seal(&aead, &mut encrypted_timestamp);

        let sender = new_index(self.local_index.take());
        self.local_index = Some(sender);
        self.state = State::InitiationCreated { symmetric, ephemeral };
        ephemeral.zeroize();
        Ok(Initiation {
            sender,
            ephemeral: ephemeral_public,
            encrypted_static,
            encrypted_timestamp,
        })
    }

    /// Second half of consuming an initiation. A rejected one changes nothing.
    pub fn consume_initiation(
        &mut self,
        opened: OpenedInitiation,
        now: Instant,
    ) -> Result<(), Rejected> {
        let OpenedInitiation { mut symmetric, mut encrypted_timestamp, .. } = opened;
        if is_zero(&self.static_static) {
            return Err(Rejected::Invalid);
        }
        let aead = symmetric.mix_key_and_get_aead(&self.static_static);
        if !symmetric.open(&aead, &mut encrypted_timestamp) {
            return Err(Rejected::Invalid);
        }
        let timestamp: Timestamp = field(&encrypted_timestamp, 0);
        if timestamp <= self.last_timestamp {
            return Err(Rejected::Replay);
        }
        if self
            .last_initiation_consumption
            .is_some_and(|last| now.saturating_duration_since(last) <= HANDSHAKE_INITIATION_RATE)
        {
            return Err(Rejected::Flood);
        }
        self.last_timestamp = timestamp;
        self.last_initiation_consumption = Some(now);
        self.state = State::InitiationConsumed {
            symmetric,
            remote_index: opened.sender,
            remote_ephemeral: opened.ephemeral,
        };
        Ok(())
    }

    /// `new_index` as in [`Self::create_initiation`]. On an error the state stays.
    pub fn create_response(
        &mut self,
        new_index: impl FnOnce(Option<u32>) -> u32,
    ) -> Result<Response, CreateResponseError> {
        let State::InitiationConsumed { symmetric, remote_index, remote_ephemeral } = &self.state
        else {
            return Err(CreateResponseError::WrongState);
        };
        let (mut symmetric, remote_index) = (symmetric.clone(), *remote_index);

        let mut ephemeral = new_private_key();
        let ephemeral_public = public_key(&ephemeral);
        symmetric.mix_ephemeral(&ephemeral_public);
        for public in [remote_ephemeral, &self.remote_static] {
            let mut secret = shared_secret(&ephemeral, public)
                .map_err(|InvalidPublicKey| CreateResponseError::InvalidPublicKey)?;
            symmetric.mix_key(&secret);
            secret.zeroize();
        }
        ephemeral.zeroize();

        let aead = symmetric.mix_preshared_key(&self.preshared_key);
        let mut encrypted_empty = [0; TAG_SIZE];
        symmetric.seal(&aead, &mut encrypted_empty);

        let sender = new_index(self.local_index.take());
        self.local_index = Some(sender);
        self.state = State::ResponseCreated { symmetric, remote_index };
        Ok(Response {
            sender,
            receiver: remote_index,
            ephemeral: ephemeral_public,
            encrypted_empty,
        })
    }

    /// Returns whether the response authenticates; a wrong one changes nothing.
    ///
    /// The caller has found this handshake by `message.receiver`. It is compared
    /// here again because the lookup happens before the handshake is locked.
    #[must_use]
    pub fn consume_response(&mut self, identity: &Identity, message: &Response) -> bool {
        let State::InitiationCreated { symmetric, ephemeral } = &self.state else {
            return false;
        };
        if self.local_index != Some(message.receiver) {
            return false;
        }
        let mut symmetric = symmetric.clone();
        symmetric.mix_ephemeral(&message.ephemeral);
        for private in [ephemeral, &identity.private] {
            let Ok(mut secret) = shared_secret(private, &message.ephemeral) else {
                return false;
            };
            symmetric.mix_key(&secret);
            secret.zeroize();
        }
        let aead = symmetric.mix_preshared_key(&self.preshared_key);
        let mut empty = message.encrypted_empty;
        if !symmetric.open(&aead, &mut empty) {
            return false;
        }
        self.state = State::ResponseConsumed { symmetric, remote_index: message.sender };
        true
    }

    /// Derives the transport keys and ends the handshake. The keypair takes over
    /// the local index.
    pub fn begin_session(&mut self, now: Instant) -> Result<Keypair, WrongState> {
        let (symmetric, remote_index, is_initiator) = match &self.state {
            State::ResponseConsumed { symmetric, remote_index } => (symmetric, *remote_index, true),
            State::ResponseCreated { symmetric, remote_index } => (symmetric, *remote_index, false),
            State::Zeroed | State::InitiationCreated { .. } | State::InitiationConsumed { .. } => {
                return Err(WrongState);
            }
        };
        let local_index = self.local_index.ok_or(WrongState)?;
        let (mut first, mut second) = kdf2(&symmetric.chain_key, &[]);
        let (send, receive) = if is_initiator { (&first, &second) } else { (&second, &first) };
        let keypair = Keypair::new(send, receive, is_initiator, local_index, remote_index, now);
        first.zeroize();
        second.zeroize();
        self.local_index = None;
        self.state = State::Zeroed;
        Ok(keypair)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateResponseError {
    /// No initiation was consumed.
    WrongState,
    InvalidPublicKey,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookie::{CookieChecker, CookieGenerator, CookieReply};
    use crate::hex;

    /// Two peers that know each other: `a` starts the handshakes.
    struct Pair {
        a: Identity,
        b: Identity,
        at_a: Handshake,
        at_b: Handshake,
    }

    impl Pair {
        fn new() -> Self {
            let (a, b) = (Identity::new(new_private_key()), Identity::new(new_private_key()));
            let (mut at_a, mut at_b) = (Handshake::new(&a, b.public), Handshake::new(&b, a.public));
            let psk = new_private_key();
            at_a.set_preshared_key(psk);
            at_b.set_preshared_key(psk);
            Self { a, b, at_a, at_b }
        }

        fn initiation(&mut self) -> Initiation {
            self.at_a.create_initiation(&self.a, |_| 11).unwrap()
        }

        fn consume(&mut self, message: &Initiation, now: Instant) -> Result<(), Rejected> {
            let opened = open_initiation(&self.b, message).ok_or(Rejected::Invalid)?;
            assert_eq!(opened.peer, self.a.public);
            self.at_b.consume_initiation(opened, now)
        }
    }

    fn assert_talks(from: &Keypair, to: &Keypair) {
        let mut data = *b"wireguard test message 1 + space for tag";
        from.send.seal(0, &[], &mut data);
        assert!(to.receive.open(0, &[], &mut data));
        assert_eq!(&data[..24], b"wireguard test message 1");
    }

    #[test]
    fn full_handshake() {
        let now = Instant::now();
        let mut pair = Pair::new();
        assert!(pair.at_a.static_static == pair.at_b.static_static);

        let initiation = pair.initiation();
        let initiation = Initiation::parse(&initiation.to_bytes(1));
        assert_eq!(pair.consume(&initiation, now), Ok(()));

        let response = pair.at_b.create_response(|_| 22).unwrap();
        let response = Response::parse(&response.to_bytes(2));
        assert_eq!((response.sender, response.receiver), (22, 11));
        assert!(pair.at_a.consume_response(&pair.a, &response));

        let at_a = pair.at_a.begin_session(now).unwrap();
        let at_b = pair.at_b.begin_session(now).unwrap();
        assert_eq!((at_a.local_index, at_a.remote_index, at_a.is_initiator), (11, 22, true));
        assert_eq!((at_b.local_index, at_b.remote_index, at_b.is_initiator), (22, 11, false));
        assert_talks(&at_a, &at_b);
        assert_talks(&at_b, &at_a);

        // The index now belongs to the keypair, and the state is used up.
        assert_eq!(pair.at_a.clear(), None);
        assert!(pair.at_a.begin_session(now).is_err());
        assert!(!pair.at_a.consume_response(&pair.a, &response));
    }

    #[test]
    fn replay_and_flood() {
        let now = Instant::now();
        let mut pair = Pair::new();
        let first = pair.initiation();
        assert_eq!(pair.consume(&first, now), Ok(()));
        let later = now + Duration::from_secs(1);
        assert_eq!(pair.consume(&first, later), Err(Rejected::Replay));

        // Timestamps are rounded to about 16 ms.
        std::thread::sleep(Duration::from_millis(40));
        let second = pair.initiation();
        assert_eq!(pair.consume(&second, now + HANDSHAKE_INITIATION_RATE), Err(Rejected::Flood));
        assert_eq!(pair.consume(&second, later), Ok(()));
    }

    #[test]
    fn rejects_foreign_and_changed_messages() {
        let now = Instant::now();
        let mut pair = Pair::new();
        let initiation = pair.initiation();
        assert!(open_initiation(&pair.a, &initiation).is_none(), "sent to somebody else");

        let mut bad = initiation.clone();
        bad.encrypted_static[0] ^= 1;
        assert_eq!(pair.consume(&bad, now), Err(Rejected::Invalid));
        let mut bad = initiation.clone();
        bad.encrypted_timestamp[0] ^= 1;
        assert_eq!(pair.consume(&bad, now), Err(Rejected::Invalid));
        let mut bad = initiation.clone();
        bad.ephemeral = [0; 32];
        assert_eq!(pair.consume(&bad, now), Err(Rejected::Invalid));

        // None of them spoiled the state.
        assert_eq!(pair.at_b.create_response(|_| 22), Err(CreateResponseError::WrongState));
        assert_eq!(pair.consume(&initiation, now), Ok(()));
        let response = pair.at_b.create_response(|_| 22).unwrap();

        let mut bad = response.clone();
        bad.encrypted_empty[0] ^= 1;
        assert!(!pair.at_a.consume_response(&pair.a, &bad));
        let mut bad = response.clone();
        bad.receiver = 12;
        assert!(!pair.at_a.consume_response(&pair.a, &bad));
        assert!(pair.at_a.consume_response(&pair.a, &response));
    }

    #[test]
    fn different_preshared_keys_do_not_connect() {
        let mut pair = Pair::new();
        pair.at_b.set_preshared_key([1; 32]);
        let initiation = pair.initiation();
        assert_eq!(pair.consume(&initiation, Instant::now()), Ok(()));
        let response = pair.at_b.create_response(|_| 22).unwrap();
        assert!(!pair.at_a.consume_response(&pair.a, &response));
    }

    #[test]
    fn indices_are_handed_back() {
        let mut pair = Pair::new();
        let mut released = Vec::new();
        for index in [1, 2] {
            let create = |old| {
                released.push(old);
                index
            };
            pair.at_a.create_initiation(&pair.a, create).unwrap();
        }
        assert_eq!(released, [None, Some(1)]);
        assert_eq!(pair.at_a.clear(), Some(2));
    }

    #[test]
    fn unusable_peer_key() {
        let identity = Identity::new(new_private_key());
        let mut handshake = Handshake::new(&identity, [0; 32]);
        let create = |_| panic!("no index for a failed initiation");
        assert_eq!(handshake.create_initiation(&identity, create), Err(InvalidPublicKey));
    }

    /// A handshake recorded from amneziawg-go v3.1.20261221, see
    /// tests/data/README.md.
    fn recorded(name: &str) -> Vec<u8> {
        let line = include_str!("../tests/data/go-handshake.txt")
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_else(|| panic!("no {name} in the recording"));
        hex::decode(line).unwrap()
    }

    fn recorded_key(name: &str) -> Key {
        recorded(name).try_into().unwrap()
    }

    #[test]
    fn go_handshake_from_the_responder_side() {
        let a_public = public_key(&recorded_key("initiator_private"));
        let b = Identity::new(recorded_key("responder_private"));
        let mut at_b = Handshake::new(&b, a_public);
        let packet = recorded("initiation").try_into().unwrap();
        let opened = open_initiation(&b, &Initiation::parse(&packet)).unwrap();
        assert_eq!(opened.peer, a_public);
        assert_eq!(at_b.consume_initiation(opened, Instant::now()), Ok(()));
        let State::InitiationConsumed { symmetric, .. } = &at_b.state else { panic!() };
        assert_eq!(symmetric.hash, recorded_key("initiation_hash"));
        assert_eq!(symmetric.chain_key, recorded_key("initiation_chain_key"));
    }

    #[test]
    fn go_handshake_from_the_initiator_side() {
        let now = Instant::now();
        let a = Identity::new(recorded_key("initiator_private"));
        let b_public = public_key(&recorded_key("responder_private"));
        let mut at_a = Handshake::new(&a, b_public);
        at_a.set_preshared_key(recorded_key("preshared"));
        let response = Response::parse(&recorded("response").try_into().unwrap());
        at_a.local_index = Some(response.receiver);
        at_a.state = State::InitiationCreated {
            symmetric: Symmetric {
                hash: recorded_key("initiation_hash"),
                chain_key: recorded_key("initiation_chain_key"),
            },
            ephemeral: recorded_key("initiator_ephemeral"),
        };
        assert!(at_a.consume_response(&a, &response));
        let keys = at_a.begin_session(now).unwrap();

        let mut from_b = recorded("from_responder_9");
        assert!(keys.receive.open(9, &[], &mut from_b));
        assert_eq!(&from_b[..from_b.len() - TAG_SIZE], b"wireguard test message 2");
        let mut to_b = [b"wireguard test message 1".as_slice(), &[0; TAG_SIZE]].concat();
        keys.send.seal(7, &[], &mut to_b);
        assert_eq!(to_b, recorded("from_initiator_7"));
    }

    #[test]
    fn go_macs_and_cookie() {
        let now = Instant::now();
        let b_public = public_key(&recorded_key("responder_private"));
        let want = recorded("initiation");
        assert!(CookieChecker::new(&b_public).check_mac1(&want));

        let mut packet = want.clone();
        packet[116..].fill(0);
        let mut generator = CookieGenerator::new(&b_public);
        generator.add_macs(&mut packet, now);
        assert_eq!(packet, want);

        let reply = CookieReply::parse(&recorded("cookie_reply").try_into().unwrap());
        assert_eq!(reply.receiver, field_u32(&want, 4));
        assert!(generator.consume_reply(&reply, now));
        generator.add_macs(&mut packet, now);
        assert_eq!(packet, recorded("initiation_with_cookie"));
    }
}
