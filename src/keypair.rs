//! Transport keys of a peer and the table that finds them by index.

use crate::crypto::{Aead, Key};
use crate::noise::REJECT_AFTER_MESSAGES;
use crate::replay::Filter;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

pub struct Keypair {
    pub send: Aead,
    pub receive: Aead,
    /// Counter of the next packet to send.
    pub send_counter: AtomicU64,
    pub replay_filter: Mutex<Filter>,
    pub is_initiator: bool,
    pub created: Instant,
    pub local_index: u32,
    pub remote_index: u32,
}

impl Keypair {
    pub fn new(
        send: &Key,
        receive: &Key,
        is_initiator: bool,
        local_index: u32,
        remote_index: u32,
        created: Instant,
    ) -> Self {
        Self {
            send: Aead::new(send),
            receive: Aead::new(receive),
            send_counter: AtomicU64::new(0),
            replay_filter: Mutex::default(),
            is_initiator,
            created,
            local_index,
            remote_index,
        }
    }

    /// No packet is sent with these keys any more.
    fn expire(&self) {
        self.send_counter.store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
    }
}

/// Keypairs that left the rotation: their indices have to be released.
pub type Retired = [Option<Arc<Keypair>>; 3];

#[derive(Default)]
pub struct Keypairs {
    current: Option<Arc<Keypair>>,
    previous: Option<Arc<Keypair>>,
    /// Made as the responder; not used for sending until the peer uses it.
    next: Option<Arc<Keypair>>,
}

impl Keypairs {
    pub fn current(&self) -> Option<&Arc<Keypair>> {
        self.current.as_ref()
    }

    pub fn add(&mut self, keypair: Arc<Keypair>) -> Retired {
        if keypair.is_initiator {
            let old_previous = self.previous.take();
            let old_current = self.current.replace(keypair);
            match self.next.take() {
                Some(next) => {
                    self.previous = Some(next);
                    [old_previous, old_current, None]
                }
                None => {
                    self.previous = old_current;
                    [old_previous, None, None]
                }
            }
        } else {
            [self.next.replace(keypair), self.previous.take(), None]
        }
    }

    pub fn is_next(&self, keypair: &Arc<Keypair>) -> bool {
        self.next.as_ref().is_some_and(|next| Arc::ptr_eq(next, keypair))
    }

    /// The peer sent a packet with `keypair`. If that confirms the next keypair,
    /// it becomes the current one.
    pub fn confirm(&mut self, keypair: &Arc<Keypair>) -> Option<Retired> {
        if !self.is_next(keypair) {
            return None;
        }
        let next = self.next.take();
        let old_current = std::mem::replace(&mut self.current, next);
        Some([std::mem::replace(&mut self.previous, old_current), None, None])
    }

    pub fn clear(&mut self) -> Retired {
        [self.previous.take(), self.current.take(), self.next.take()]
    }

    /// Stops sending with the current keys; packets on the way still decrypt.
    pub fn expire(&self) {
        for keypair in [&self.current, &self.next].into_iter().flatten() {
            keypair.expire();
        }
    }
}

/// What an index of ours in a received packet stands for.
pub enum IndexEntry<P> {
    Handshake(Arc<P>),
    Keypair(Arc<P>, Arc<Keypair>),
}

/// Random 32-bit indices of handshakes and keypairs. `P` is the peer.
pub struct IndexTable<P>(RwLock<HashMap<u32, IndexEntry<P>>>);

impl<P> Default for IndexTable<P> {
    fn default() -> Self {
        Self(RwLock::default())
    }
}

impl<P> IndexTable<P> {
    /// Releases `old` and returns a new index for a handshake of `peer`.
    pub fn replace(&self, old: Option<u32>, peer: &Arc<P>) -> u32 {
        let mut table = self.0.write().unwrap();
        if let Some(old) = old {
            table.remove(&old);
        }
        loop {
            let index = rand::random();
            if let Entry::Vacant(entry) = table.entry(index) {
                entry.insert(IndexEntry::Handshake(peer.clone()));
                return index;
            }
        }
    }

    /// The handshake behind the keypair's index is over. Does nothing if the
    /// index was released in the meantime.
    pub fn set_keypair(&self, keypair: &Arc<Keypair>) {
        if let Some(entry) = self.0.write().unwrap().get_mut(&keypair.local_index) {
            let (IndexEntry::Handshake(peer) | IndexEntry::Keypair(peer, _)) = &*entry;
            *entry = IndexEntry::Keypair(peer.clone(), keypair.clone());
        }
    }

    pub fn remove(&self, index: Option<u32>) {
        if let Some(index) = index {
            self.0.write().unwrap().remove(&index);
        }
    }

    pub fn retire(&self, keypairs: Retired) {
        for keypair in keypairs.into_iter().flatten() {
            self.remove(Some(keypair.local_index));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.read().unwrap().is_empty()
    }

    /// The peer behind an index of either kind.
    pub fn peer(&self, index: u32) -> Option<Arc<P>> {
        let table = self.0.read().unwrap();
        let (IndexEntry::Handshake(peer) | IndexEntry::Keypair(peer, _)) = table.get(&index)?;
        Some(peer.clone())
    }

    pub fn handshake(&self, index: u32) -> Option<Arc<P>> {
        match self.0.read().unwrap().get(&index)? {
            IndexEntry::Handshake(peer) => Some(peer.clone()),
            IndexEntry::Keypair(..) => None,
        }
    }

    pub fn keypair(&self, index: u32) -> Option<(Arc<P>, Arc<Keypair>)> {
        match self.0.read().unwrap().get(&index)? {
            IndexEntry::Handshake(_) => None,
            IndexEntry::Keypair(peer, keypair) => Some((peer.clone(), keypair.clone())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(index: u32, is_initiator: bool) -> Arc<Keypair> {
        Arc::new(Keypair::new(&[1; 32], &[2; 32], is_initiator, index, 0, Instant::now()))
    }

    fn indices(retired: Retired) -> Vec<u32> {
        let mut out: Vec<u32> = retired.into_iter().flatten().map(|k| k.local_index).collect();
        out.sort_unstable();
        out
    }

    /// Indices of current, previous and next; 0 is none.
    fn slots(keypairs: &Keypairs) -> [u32; 3] {
        [&keypairs.current, &keypairs.previous, &keypairs.next]
            .map(|k| k.as_ref().map_or(0, |k| k.local_index))
    }

    #[test]
    fn rotation_as_initiator() {
        let mut keypairs = Keypairs::default();
        assert_eq!(indices(keypairs.add(keypair(1, true))), []);
        assert_eq!(indices(keypairs.add(keypair(2, true))), []);
        assert_eq!(slots(&keypairs), [2, 1, 0]);
        assert_eq!(indices(keypairs.add(keypair(3, true))), [1]);
        assert_eq!(slots(&keypairs), [3, 2, 0]);
        // An unconfirmed keypair is kept for receiving, not the current one.
        assert_eq!(indices(keypairs.add(keypair(4, false))), [2]);
        assert_eq!(slots(&keypairs), [3, 0, 4]);
        assert_eq!(indices(keypairs.add(keypair(5, true))), [3]);
        assert_eq!(slots(&keypairs), [5, 4, 0]);
        assert_eq!(indices(keypairs.clear()), [4, 5]);
        assert_eq!(slots(&keypairs), [0, 0, 0]);
    }

    #[test]
    fn rotation_as_responder() {
        let mut keypairs = Keypairs::default();
        let (first, second, third) = (keypair(1, false), keypair(2, false), keypair(3, false));
        keypairs.add(first.clone());
        assert!(keypairs.current().is_none(), "not confirmed yet");
        assert_eq!(indices(keypairs.confirm(&first).unwrap()), []);
        assert!(keypairs.confirm(&first).is_none(), "confirmed once");
        assert_eq!(slots(&keypairs), [1, 0, 0]);
        keypairs.add(second.clone());
        assert_eq!(indices(keypairs.add(third.clone())), [2]);
        assert!(keypairs.confirm(&second).is_none(), "replaced");
        assert_eq!(indices(keypairs.confirm(&third).unwrap()), []);
        assert_eq!(slots(&keypairs), [3, 1, 0]);
    }

    #[test]
    fn expired_keys_do_not_send() {
        let mut keypairs = Keypairs::default();
        let (current, next) = (keypair(1, true), keypair(2, false));
        keypairs.add(current.clone());
        keypairs.add(next.clone());
        keypairs.expire();
        for keypair in [current, next] {
            assert_eq!(keypair.send_counter.load(Ordering::Relaxed), REJECT_AFTER_MESSAGES);
        }
    }

    #[test]
    fn index_life() {
        let table = IndexTable::default();
        let peer = Arc::new("peer");
        let first = table.replace(None, &peer);
        let second = table.replace(Some(first), &peer);
        assert!(table.handshake(first).is_none() || first == second);
        assert!(table.handshake(second).is_some() && table.keypair(second).is_none());

        let keys = keypair(second, true);
        table.set_keypair(&keys);
        assert!(table.handshake(second).is_none());
        let (found_peer, found) = table.keypair(second).unwrap();
        assert!(Arc::ptr_eq(&found_peer, &peer) && Arc::ptr_eq(&found, &keys));

        table.retire([Some(keys.clone()), None, None]);
        table.set_keypair(&keys);
        assert!(table.keypair(second).is_none(), "a released index does not come back");
    }
}
