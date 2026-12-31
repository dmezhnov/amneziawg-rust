//! Primitives the protocol is built from: X25519, BLAKE2s, HKDF and ChaCha20.

use blake2::digest::consts::U16;
use blake2::digest::{Digest, KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::{ChaCha20, R20, hchacha};
use rand::Rng;
use ring::aead;
use zeroize::Zeroize;

pub const KEY_SIZE: usize = 32;
pub const TAG_SIZE: usize = 16;
pub const HASH_SIZE: usize = 32;
/// Bytes of the packet prefix that the header protection uses as its nonce.
pub const HEADER_NONCE_SIZE: usize = 12;

pub type Key = [u8; KEY_SIZE];
pub type Hash = [u8; HASH_SIZE];
pub type Mac16 = [u8; 16];

/// A DH result was all zeroes: the public key has a small order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPublicKey;

impl std::fmt::Display for InvalidPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid public key")
    }
}

impl std::error::Error for InvalidPublicKey {}

pub fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, b| acc | b) == 0
}

/// Compares without leaking the position of the first difference.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

pub fn random_fill(buf: &mut [u8]) {
    rand::rng().fill_bytes(buf);
}

/// Uniform number in `0..n`; 0 when `n` is 0.
pub fn random_below(n: u32) -> u32 {
    ((u64::from(rand::rng().next_u32()) * u64::from(n)) >> 32) as u32
}

pub fn clamp(key: &mut Key) {
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
}

pub fn new_private_key() -> Key {
    let mut key = [0; KEY_SIZE];
    random_fill(&mut key);
    clamp(&mut key);
    key
}

pub fn public_key(private: &Key) -> Key {
    x25519_dalek::x25519(*private, x25519_dalek::X25519_BASEPOINT_BYTES)
}

pub fn shared_secret(private: &Key, public: &Key) -> Result<Key, InvalidPublicKey> {
    let secret = x25519_dalek::x25519(*private, *public);
    if is_zero(&secret) {
        return Err(InvalidPublicKey);
    }
    Ok(secret)
}

pub fn hash(parts: &[&[u8]]) -> Hash {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Keyed BLAKE2s with a 16-byte output. `key` is at most 32 bytes.
pub fn mac16(key: &[u8], data: &[u8]) -> Mac16 {
    let mut mac = Blake2sMac::<U16>::new_from_slice(key).expect("BLAKE2s key of at most 32 bytes");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Hash {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..HASH_SIZE].copy_from_slice(&hash(&[key]));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Blake2s256::new();
    inner.update(block.map(|b| b ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let mut outer = Blake2s256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    block.zeroize();
    outer.finalize().into()
}

pub fn kdf1(key: &[u8], input: &[u8]) -> Hash {
    let mut prk = hmac(key, &[input]);
    let t0 = hmac(&prk, &[&[1]]);
    prk.zeroize();
    t0
}

pub fn kdf2(key: &[u8], input: &[u8]) -> (Hash, Hash) {
    let mut prk = hmac(key, &[input]);
    let t0 = hmac(&prk, &[&[1]]);
    let t1 = hmac(&prk, &[&t0, &[2]]);
    prk.zeroize();
    (t0, t1)
}

pub fn kdf3(key: &[u8], input: &[u8]) -> (Hash, Hash, Hash) {
    let mut prk = hmac(key, &[input]);
    let t0 = hmac(&prk, &[&[1]]);
    let t1 = hmac(&prk, &[&t0, &[2]]);
    let t2 = hmac(&prk, &[&t1, &[3]]);
    prk.zeroize();
    (t0, t1, t2)
}

/// ChaCha20-Poly1305 with the WireGuard nonce: 4 zero bytes and the counter.
pub struct Aead(aead::LessSafeKey);

impl Aead {
    pub fn new(key: &Key) -> Self {
        let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key).expect("32-byte key");
        Self(aead::LessSafeKey::new(key))
    }

    fn nonce(counter: u64) -> aead::Nonce {
        let mut nonce = [0; aead::NONCE_LEN];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        aead::Nonce::assume_unique_for_key(nonce)
    }

    /// Encrypts `data[..len - TAG_SIZE]` in place and writes the tag after it.
    pub fn seal(&self, counter: u64, aad: &[u8], data: &mut [u8]) {
        let (content, tag_out) = data.split_at_mut(data.len() - TAG_SIZE);
        let tag = self
            .0
            .seal_in_place_separate_tag(Self::nonce(counter), aead::Aad::from(aad), content)
            .expect("message within the ChaCha20-Poly1305 length limit");
        tag_out.copy_from_slice(tag.as_ref());
    }

    /// Decrypts `data` in place; the content is `data[..len - TAG_SIZE]`.
    #[must_use]
    pub fn open(&self, counter: u64, aad: &[u8], data: &mut [u8]) -> bool {
        data.len() >= TAG_SIZE
            && self.0.open_in_place(Self::nonce(counter), aead::Aad::from(aad), data).is_ok()
    }
}

/// The key XChaCha20 derives from the first 16 bytes of its nonce.
pub fn hchacha20(key: &Key, nonce: &[u8; 16]) -> Key {
    hchacha::<R20>(&(*key).into(), &(*nonce).into()).into()
}

/// Key stream of the header protection for one packet.
pub fn header_cipher(key: &Key, nonce: &[u8]) -> ChaCha20 {
    let nonce: [u8; HEADER_NONCE_SIZE] =
        nonce[..HEADER_NONCE_SIZE].try_into().expect("12-byte nonce");
    ChaCha20::new(&(*key).into(), &nonce.into())
}

/// XORs the start of the key stream into `data`.
pub fn header_xor(key: &Key, nonce: &[u8], data: &mut [u8]) {
    header_cipher(key, nonce).apply_keystream(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn kdf_vectors() {
        let vectors = [
            (
                "746573742d6b6579",
                "746573742d696e707574",
                "6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633",
                "df1194df20802a4fe594cde27e92991c8cae66c366e8106aaa937a55fa371e8a",
                "fac6e2745a325f5dc5d11a5b165aad08b0ada28e7b4e666b7c077934a4d76c24",
            ),
            (
                "776972656775617264",
                "776972656775617264",
                "491d43bbfdaa8750aaf535e334ecbfe5129967cd64635101c566d4caefda96e8",
                "1e71a379baefd8a79aa4662212fcafe19a23e2b609a3db7d6bcba8f560e3d25f",
                "31e1ae48bddfbe5de38f295e5452b1909a1b4e38e183926af3780b0c1e1f0160",
            ),
            (
                "",
                "",
                "8387b46bf43eccfcf349552a095d8315c4055beb90208fb1be23b894bc2ed5d0",
                "58a0e5f6faefccf4807bff1f05fa8a9217945762040bcec2f4b4a62bdfe0e86e",
                "0ce6ea98ec548f8e281e93e32db65621c45eb18dc6f0a7ad94178610a2f7338e",
            ),
        ];
        for (key, input, t0, t1, t2) in vectors {
            let key = hex::decode(key).unwrap();
            let input = hex::decode(input).unwrap();
            let want = |s: &str| <Hash>::try_from(hex::decode(s).unwrap()).unwrap();
            assert_eq!(kdf3(&key, &input), (want(t0), want(t1), want(t2)));
            assert_eq!(kdf2(&key, &input), (want(t0), want(t1)));
            assert_eq!(kdf1(&key, &input), want(t0));
        }
    }

    #[test]
    fn both_sides_get_the_same_secret() {
        let (a, b) = (new_private_key(), new_private_key());
        assert_eq!(shared_secret(&a, &public_key(&b)), shared_secret(&b, &public_key(&a)));
        assert_eq!(shared_secret(&a, &[0; 32]), Err(InvalidPublicKey));
    }

    #[test]
    fn aead_rejects_changes() {
        let key = Aead::new(&[7; 32]);
        let mut data = *b"content and room for tag........";
        key.seal(5, b"", &mut data);
        let sealed = data;
        assert!(key.open(5, b"", &mut data));
        assert_eq!(&data[..16], b"content and room");
        for (counter, flip) in [(6, 0), (5, 1)] {
            let mut bad = sealed;
            bad[3] ^= flip;
            assert!(!key.open(counter, b"", &mut bad));
        }
        assert!(!key.open(5, b"", &mut [0; 4]));
    }

    #[test]
    fn random_below_stays_in_range() {
        assert_eq!(random_below(0), 0);
        assert_eq!(random_below(1), 0);
        let seen: std::collections::HashSet<u32> = (0..1000).map(|_| random_below(5)).collect();
        assert_eq!(seen, (0..5).collect());
    }
}
