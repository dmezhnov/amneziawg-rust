//! From the interface to the network.
//!
//! The TUN reader sorts packets by peer. Under the lock of the staged packets
//! they get their counters and join the ordered queue of the peer; then any
//! thread encrypts them, and they are sent in the order of that queue.

use super::{CryptoJob, Device, Own};
use crate::allowed_ips::AddrField;
use crate::config::{Config, MessageKind};
use crate::crypto::{random_below, random_fill};
use crate::keypair::Keypair;
use crate::noise::{REJECT_AFTER_MESSAGES, REKEY_AFTER_MESSAGES};
use crate::packet::{OutPacket, headroom, random_trailer, wrap};
use crate::peer::{OutBatch, Peer};
use crate::queue::Job;
use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Packets that are encrypted or decrypted by one thread in one go.
pub(super) const BATCH: usize = 128;
/// Packets that wait for a session, per peer. The oldest are dropped.
const MAX_STAGED: usize = 1024;
/// The TUN reader stops while more packets than this are on their way out.
const MAX_OUTGOING: usize = 4096;
/// Smaller batches are not worth waking another thread.
pub(super) const INLINE_BATCH: usize = 4;

fn is_usable(keypair: &Keypair, config: &Config) -> bool {
    keypair.send_counter.load(Ordering::Relaxed) < REJECT_AFTER_MESSAGES
        && keypair.created.elapsed() < config.timings.session_expiry()
}

fn junk_packets(config: &Config) -> impl Iterator<Item = Vec<u8>> {
    let junk = config.junk.clone();
    (0..junk.count).map(move |_| {
        let mut packet = vec![0; (junk.min + random_below(junk.max - junk.min)) as usize];
        random_fill(&mut packet);
        packet
    })
}

impl Device {
    pub(super) fn run_tun_reader(&self) {
        let mut packets = Vec::new();
        loop {
            self.outgoing.wait_below(MAX_OUTGOING);
            packets.clear();
            let headroom = headroom(&self.config());
            if let Err(e) = self.tun.read(&mut packets, headroom) {
                if e.kind() != io::ErrorKind::InvalidData {
                    if e.kind() != io::ErrorKind::BrokenPipe {
                        self.log.error(format_args!("Failed to read packet from TUN device: {e}"));
                    }
                    self.fail();
                    return;
                }
                self.log.verbose(format_args!("Dropped a packet from the TUN device: {e}"));
            }
            let mut by_peer: Vec<(Arc<Peer>, Vec<OutPacket>)> = Vec::new();
            for buf in packets.drain(..) {
                let owner =
                    self.allowed_ips.lookup_packet(&buf[headroom..], AddrField::Destination);
                let Some(peer) = owner else { continue };
                let packet = OutPacket::new(buf, headroom);
                match by_peer.iter_mut().find(|(p, _)| Arc::ptr_eq(p, &peer)) {
                    Some((_, list)) => list.push(packet),
                    None => by_peer.push((peer, vec![packet])),
                }
            }
            for (peer, list) in by_peer {
                self.stage(&peer, list);
                self.send_staged(&peer);
            }
        }
    }

    fn stage(&self, peer: &Peer, packets: Vec<OutPacket>) {
        let mut staged = peer.staged.lock().unwrap();
        if peer.is_running() {
            staged.extend(packets);
            let excess = staged.len().saturating_sub(MAX_STAGED);
            staged.drain(..excess);
        }
    }

    pub(super) fn send_keepalive(&self, peer: &Arc<Peer>) {
        {
            let mut staged = peer.staged.lock().unwrap();
            if staged.is_empty() && peer.is_running() {
                staged.push_back(OutPacket::keepalive());
            }
        }
        self.send_staged(peer);
    }

    /// Sends what waits for a session, or asks the peer for one.
    pub(super) fn send_staged(&self, peer: &Arc<Peer>) {
        loop {
            let mut staged = peer.staged.lock().unwrap();
            if staged.is_empty() || !self.is_up() || !peer.is_running() {
                return;
            }
            let config = self.config();
            let usable = peer.current_keypair().filter(|keypair| is_usable(keypair, &config));
            let Some(keypair) = usable else {
                drop(staged);
                self.send_initiation(peer, false);
                return;
            };
            let packets = take_with_counters(&mut staged, &keypair);
            if packets.is_empty() {
                // The counters ran out: next time the keypair is not usable.
                continue;
            }
            let in_flight = self.outgoing.add(packets.len());
            let inline = packets.len() <= INLINE_BATCH;
            let job = Job::new(OutBatch { keypair, packets, in_flight });
            peer.outbound.push(job.clone());
            drop(staged);
            if inline {
                self.seal_and_send(peer, &job);
            } else {
                self.crypto_jobs.push(CryptoJob::Seal(peer.clone(), job));
            }
        }
    }

    pub(super) fn seal_and_send(&self, peer: &Arc<Peer>, job: &Job<OutBatch>) {
        let seal = |batch: &mut OutBatch| {
            let config = self.config();
            let mtu = self.mtu.load(Ordering::Relaxed);
            for packet in &mut batch.packets {
                let size = packet.wire_size(&config);
                let window = peer.window.fetch_max(size, Ordering::Relaxed).max(size);
                packet.seal(&config, &batch.keypair, window, mtu);
            }
        };
        peer.outbound.finish(job, seal, |batch| self.send_batch(peer, batch));
    }

    fn send_batch(&self, peer: &Arc<Peer>, batch: &mut OutBatch) {
        if !peer.is_running() {
            return;
        }
        self.packet_sent(peer);
        let packets: Vec<&[u8]> = batch.packets.iter().map(|packet| &packet.buf[..]).collect();
        let result = self.send_to_peer(peer, &packets);
        if batch.packets.iter().any(|packet| !packet.sealed_keepalive) {
            self.data_sent(peer);
        }
        match result {
            Ok(()) => self.renew_when_sending(peer),
            Err(e) => {
                self.log.error(format_args!("{peer} - Failed to send data packets: {e}"));
            }
        }
    }

    pub(super) fn send_to_peer(&self, peer: &Peer, packets: &[&[u8]]) -> io::Result<()> {
        // Held while sending, so that the sockets are not in use when they change.
        let net = self.net.read().unwrap();
        let Some(bind) = &net.bind else {
            return Ok(());
        };
        let endpoint = *peer.endpoint.lock().unwrap();
        let endpoint = endpoint.ok_or_else(|| io::Error::other("no known endpoint for peer"))?;
        if let Err(e) = bind.send(packets, &endpoint) {
            // Our address may be gone; what the error is then depends on the kernel.
            if endpoint.source.is_none() || bind.send(packets, &endpoint.addr.into()).is_err() {
                return Err(e);
            }
            peer.forget_source();
        }
        let size: usize = packets.iter().map(|packet| packet.len()).sum();
        peer.tx_bytes.fetch_add(size as u64, Ordering::Relaxed);
        Ok(())
    }

    fn renew_when_sending(&self, peer: &Arc<Peer>) {
        let Some(keypair) = peer.current_keypair() else { return };
        let used_up = keypair.send_counter.load(Ordering::Relaxed) > REKEY_AFTER_MESSAGES;
        let is_old = || keypair.created.elapsed() > self.config().timings.renew_when_sending();
        if used_up || keypair.is_initiator && is_old() {
            self.send_initiation(peer, false);
        }
    }

    pub(super) fn send_initiation(&self, peer: &Arc<Peer>, is_retry: bool) {
        let config = self.config();
        if !is_retry {
            peer.timers.restart_attempts(&config.timings);
        }
        let now = Instant::now();
        let message = {
            let mut handshake = peer.handshake.lock().unwrap();
            let interval = config.timings.min_initiation_interval();
            let too_soon = |sent| now.saturating_duration_since(sent) < interval;
            if !peer.is_running() || handshake.last_sent.is_some_and(too_soon) {
                return;
            }
            handshake.last_sent = Some(now);
            let own: Arc<Own> = self.own();
            handshake.create_initiation(&own.identity, |old| self.index_table.replace(old, peer))
        };
        let message = match message {
            Ok(message) => message,
            Err(e) => {
                self.log.error(format_args!("{peer} - Failed to create initiation message: {e}"));
                return;
            }
        };
        self.log.verbose(format_args!("{peer} - Sending handshake initiation"));

        let kind = MessageKind::Initiation;
        let mut message = message.to_bytes(config.header(kind).pick());
        peer.cookies.lock().unwrap().add_macs(&mut message, now);
        let relay = peer.relay.lock().unwrap().clone();
        let size = config.padding(kind) + message.len() + relay.tail_size();
        let window = peer.window.load(Ordering::Relaxed);
        let trailer = relay.tail_size() + random_trailer(&config, window, size);
        let mut packet = wrap(&config, kind, &message, trailer);
        relay.seal(&mut packet);

        let signature = config.signature_packets.iter().flatten().map(|chain| chain.build());
        let mut packets: Vec<Vec<u8>> = signature.chain(junk_packets(&config)).collect();
        packets.push(packet);
        self.packet_sent(peer);
        let packets: Vec<&[u8]> = packets.iter().map(|packet| &packet[..]).collect();
        if let Err(e) = self.send_to_peer(peer, &packets) {
            self.log.error(format_args!("{peer} - Failed to send handshake initiation: {e}"));
        }
        self.initiation_sent(peer);
    }

    pub(super) fn send_response(&self, peer: &Arc<Peer>) {
        let config = self.config();
        let now = Instant::now();
        let response = {
            let mut handshake = peer.handshake.lock().unwrap();
            if !peer.is_running() {
                return;
            }
            handshake.last_sent = Some(now);
            handshake.create_response(|old| self.index_table.replace(old, peer))
        };
        let response = match response {
            Ok(response) => response,
            Err(e) => {
                self.log.error(format_args!("{peer} - Failed to create response message: {e:?}"));
                return;
            }
        };
        self.log.verbose(format_args!("{peer} - Sending handshake response"));

        let kind = MessageKind::Response;
        let mut message = response.to_bytes(config.header(kind).pick());
        peer.cookies.lock().unwrap().add_macs(&mut message, now);
        if !self.begin_session(peer) {
            return;
        }
        self.packet_sent(peer);
        let size = config.padding(kind) + message.len();
        let trailer = random_trailer(&config, peer.window.load(Ordering::Relaxed), size);
        let packet = wrap(&config, kind, &message, trailer);
        if let Err(e) = self.send_to_peer(peer, &[&packet]) {
            self.log.error(format_args!("{peer} - Failed to send handshake response: {e}"));
        }
    }

    /// Turns the finished handshake into the next session.
    pub(super) fn begin_session(&self, peer: &Arc<Peer>) -> bool {
        let mut handshake = peer.handshake.lock().unwrap();
        if !peer.is_running() {
            return false;
        }
        let Ok(keypair) = handshake.begin_session(Instant::now()) else {
            self.log.verbose(format_args!("{peer} - The handshake was replaced by another one"));
            return false;
        };
        let keypair = Arc::new(keypair);
        self.index_table.set_keypair(&keypair);
        self.index_table.retire(peer.keypairs.write().unwrap().add(keypair));
        drop(handshake);
        self.session_derived(peer);
        true
    }

    /// Asks the current peers for a sign of life, for example after a rebind.
    pub fn send_keepalives(&self) {
        let expiry: Duration = self.config().timings.session_expiry();
        for peer in self.all_peers() {
            if peer.current_keypair().is_some_and(|keypair| keypair.created.elapsed() <= expiry) {
                self.send_keepalive(&peer);
            }
        }
    }
}

/// Takes up to a batch of packets, as many as the keypair has counters for.
fn take_with_counters(staged: &mut VecDeque<OutPacket>, keypair: &Keypair) -> Vec<OutPacket> {
    let count = staged.len().min(BATCH);
    let first = keypair.send_counter.fetch_add(count as u64, Ordering::Relaxed);
    let left = REJECT_AFTER_MESSAGES.saturating_sub(first);
    if left < count as u64 {
        keypair.send_counter.store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
    }
    let count = count.min(usize::try_from(left).unwrap_or(usize::MAX));
    let mut packets: Vec<OutPacket> = staged.drain(..count).collect();
    for (packet, counter) in packets.iter_mut().zip(first..) {
        packet.counter = counter;
    }
    packets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_run_out() {
        let keypair = Keypair::new(&[1; 32], &[2; 32], true, 1, 2, Instant::now());
        keypair.send_counter.store(REJECT_AFTER_MESSAGES - 3, Ordering::Relaxed);
        let mut staged: VecDeque<OutPacket> = (0..5).map(|_| OutPacket::keepalive()).collect();
        let taken = take_with_counters(&mut staged, &keypair);
        let counters: Vec<u64> = taken.iter().map(|packet| packet.counter).collect();
        assert_eq!(counters, [3, 2, 1].map(|n| REJECT_AFTER_MESSAGES - n));
        assert_eq!(staged.len(), 2, "the rest waits for the next session");
        assert!(!is_usable(&keypair, &Config::default()));
        assert!(take_with_counters(&mut staged, &keypair).is_empty());
        assert_eq!(keypair.send_counter.load(Ordering::Relaxed), REJECT_AFTER_MESSAGES);
    }
}
