//! From the network to the interface.

use super::send::{BATCH, INLINE_BATCH};
use super::{CryptoJob, Device};
use crate::allowed_ips::AddrField;
use crate::config::MessageKind;
use crate::cookie::CookieReply;
use crate::crypto::TAG_SIZE;
use crate::noise::{
    Initiation, MESSAGE_TRANSPORT_HEADER_SIZE, MESSAGE_TRANSPORT_SIZE, REJECT_AFTER_MESSAGES,
    Response, open_initiation,
};
use crate::packet::{DEFAULT_WINDOW, random_trailer, unwrap, wrap};
use crate::peer::{InBatch, InPacket, Peer};
use crate::queue::Job;
use crate::udp::{Bind, Endpoint, Family};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const MAX_HANDSHAKES: usize = 1024;
/// Waiting handshakes that count as load.
const LOAD_HANDSHAKES: usize = MAX_HANDSHAKES / 8;
const LOAD_DURATION: Duration = Duration::from_secs(1);
/// The receivers stop while more packets than this are on their way in.
const MAX_INCOMING: usize = 4096;
const MAX_ERRORS: u32 = 10;

/// A message of the handshake without padding, trailer and header protection.
pub(super) struct HandshakeMessage {
    kind: MessageKind,
    message: Vec<u8>,
    endpoint: Endpoint,
}

/// Length of the IP packet at the start of `content`, which may have padding.
fn ip_length(content: &[u8]) -> Option<usize> {
    let field = |at: usize| usize::from(u16::from_be_bytes([content[at], content[at + 1]]));
    let length = match content.first()? >> 4 {
        4 if content.len() >= 20 => field(2),
        6 if content.len() >= 40 => 40 + field(4),
        _ => return None,
    };
    let least = if content[0] >> 4 == 4 { 20 } else { 40 };
    (least..=content.len()).contains(&length).then_some(length)
}

impl Device {
    pub(super) fn run_receiver(&self, bind: &Bind, family: Family) {
        let mut receiver = match bind.receiver(family) {
            Ok(receiver) => receiver,
            Err(e) => {
                self.log.error(format_args!("No {family:?} socket to receive from: {e}"));
                return;
            }
        };
        let mut errors = 0;
        let mut datagrams = Vec::new();
        loop {
            self.incoming.wait_below(MAX_INCOMING);
            match receiver.receive(&mut datagrams) {
                Ok(true) => errors = 0,
                Ok(false) => return,
                Err(e) => {
                    errors += 1;
                    self.log.error(format_args!("Failed to receive {family:?} packet: {e}"));
                    if errors > MAX_ERRORS {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(333));
                }
            }
            self.receive(datagrams.drain(..));
        }
    }

    fn receive(&self, datagrams: impl Iterator<Item = (Vec<u8>, Endpoint)>) {
        let config = self.config();
        let expiry = config.timings.session_expiry();
        let mut by_peer: Vec<(Arc<Peer>, Vec<InPacket>)> = Vec::new();
        for (mut buf, endpoint) in datagrams {
            let Some((kind, range)) = unwrap(&config, &mut buf) else { continue };
            if kind != MessageKind::Transport {
                let message = buf[range].to_vec();
                let message = HandshakeMessage { kind, message, endpoint };
                self.handshakes.push_below(MAX_HANDSHAKES, message);
                continue;
            }
            let start = range.start;
            let header = &buf[start..start + MESSAGE_TRANSPORT_HEADER_SIZE];
            let index = u32::from_le_bytes(header[4..8].try_into().expect("4 bytes"));
            let counter = u64::from_le_bytes(header[8..].try_into().expect("8 bytes"));
            let Some((peer, keypair)) = self.index_table.keypair(index) else { continue };
            if keypair.created.elapsed() > expiry {
                continue;
            }
            let packet = InPacket { buf, start, keypair, endpoint, counter, authentic: false };
            let has_room = |(p, list): &&mut (Arc<Peer>, Vec<InPacket>)| {
                Arc::ptr_eq(p, &peer) && list.len() < BATCH
            };
            match by_peer.iter_mut().find(has_room) {
                Some((_, list)) => list.push(packet),
                None => by_peer.push((peer, vec![packet])),
            }
        }
        for (peer, packets) in by_peer {
            if !peer.is_running() {
                continue;
            }
            let in_flight = self.incoming.add(packets.len());
            let inline = packets.len() <= INLINE_BATCH;
            let job = Job::new(InBatch { packets, in_flight });
            peer.inbound.push(job.clone());
            if inline {
                self.open_and_deliver(&peer, &job);
            } else {
                self.crypto_jobs.push(CryptoJob::Open(peer, job));
            }
        }
    }

    pub(super) fn open_and_deliver(&self, peer: &Arc<Peer>, job: &Job<InBatch>) {
        let open = |batch: &mut InBatch| {
            for packet in &mut batch.packets {
                let content = &mut packet.buf[packet.start + MESSAGE_TRANSPORT_HEADER_SIZE..];
                packet.authentic = packet.keypair.receive.open(packet.counter, &[], content);
            }
        };
        peer.inbound.finish(job, open, |batch| self.deliver(peer, batch));
    }

    fn deliver(&self, peer: &Arc<Peer>, batch: &mut InBatch) {
        if !peer.is_running() {
            return;
        }
        let mut last_endpoint = None;
        let mut has_data = false;
        let mut rx_bytes = 0;
        let mut out: Vec<&[u8]> = Vec::with_capacity(batch.packets.len());
        for packet in batch.packets.iter().filter(|packet| packet.authentic) {
            let mut filter = packet.keypair.replay_filter.lock().unwrap();
            if !filter.validate(packet.counter, REJECT_AFTER_MESSAGES) {
                continue;
            }
            drop(filter);
            last_endpoint = Some(packet.endpoint);
            self.confirm_session(peer, packet);

            let start = packet.start + MESSAGE_TRANSPORT_HEADER_SIZE;
            let end = packet.buf.len() - TAG_SIZE;
            let content = &packet.buf[start..end];
            rx_bytes += content.len() + MESSAGE_TRANSPORT_SIZE;
            peer.window.fetch_max(end, Ordering::Relaxed);
            // Padding of a keepalive is zeroes too.
            if content.first().is_none_or(|first| *first == 0) {
                continue;
            }
            has_data = true;
            let Some(length) = ip_length(content) else { continue };
            let owner = self.allowed_ips.lookup_packet(content, AddrField::Source);
            if owner.is_some_and(|owner| Arc::ptr_eq(&owner, peer)) {
                out.push(&content[..length]);
            } else {
                self.log.verbose(format_args!("Packet with disallowed source from {peer}"));
            }
        }
        peer.rx_bytes.fetch_add(rx_bytes as u64, Ordering::Relaxed);
        if let Some(endpoint) = last_endpoint {
            peer.seen_at(endpoint);
            self.renew_when_receiving(peer);
            self.packet_received(peer);
        }
        if has_data {
            self.data_received(peer);
        }
        if !out.is_empty()
            && let Err(e) = self.tun.write(&out)
        {
            self.log.error(format_args!("Failed to write packets to TUN device: {e}"));
        }
    }

    /// The first packet with the keys of a session we answered makes it current.
    fn confirm_session(&self, peer: &Arc<Peer>, packet: &InPacket) {
        if !peer.keypairs.read().unwrap().is_next(&packet.keypair) {
            return;
        }
        let retired = peer.keypairs.write().unwrap().confirm(&packet.keypair);
        if let Some(retired) = retired {
            self.index_table.retire(retired);
            peer.seen_at(packet.endpoint);
            self.handshake_complete(peer);
            self.send_staged(peer);
        }
    }

    fn renew_when_receiving(&self, peer: &Arc<Peer>) {
        let sent = &peer.timers.sent_last_minute_handshake;
        if sent.load(Ordering::Relaxed) {
            return;
        }
        let is_old =
            |created: Instant| created.elapsed() > self.config().timings.renew_when_receiving();
        if peer.current_keypair().is_some_and(|k| k.is_initiator && is_old(k.created)) {
            sent.store(true, Ordering::Relaxed);
            self.send_initiation(peer, false);
        }
    }

    pub(super) fn run_handshakes(&self) {
        while let Some(message) = self.handshakes.pop() {
            self.handle_handshake(&message);
        }
    }

    fn is_under_load(&self) -> bool {
        let now = self.clock.now();
        if self.handshakes.len() >= LOAD_HANDSHAKES {
            let until = now.saturating_add(LOAD_DURATION.as_nanos() as u64);
            self.under_load_until.store(until, Ordering::Relaxed);
            return true;
        }
        self.under_load_until.load(Ordering::Relaxed) > now
    }

    fn handle_handshake(&self, received: &HandshakeMessage) {
        let HandshakeMessage { kind, message, endpoint } = received;
        let from = endpoint.addr;
        if *kind == MessageKind::CookieReply {
            self.handle_cookie_reply(message);
            return;
        }
        let now = Instant::now();
        let own = self.own();
        if !own.cookies.check_mac1(message) {
            self.log.verbose(format_args!("Received packet with invalid mac1 from {from}"));
            return;
        }
        if !self.config().disable_cookies && self.is_under_load() {
            if !own.cookies.check_mac2(message, &endpoint.cookie_source(), now) {
                self.send_cookie_reply(received, now);
                return;
            }
            if !self.ratelimiter.allow(from.ip()) {
                return;
            }
        }
        match kind {
            MessageKind::Initiation => {
                let message = message[..].try_into().expect("the size of an initiation");
                match self.consume_initiation(&Initiation::parse(message), now) {
                    Ok(peer) => {
                        self.log.verbose(format_args!("{peer} - Received handshake initiation"));
                        self.packet_received(&peer);
                        peer.seen_at(*endpoint);
                        peer.rx_bytes.fetch_add(received.message.len() as u64, Ordering::Relaxed);
                        self.send_response(&peer);
                    }
                    Err(why) => {
                        self.log.verbose(format_args!("Rejected initiation from {from}: {why}"));
                    }
                }
            }
            MessageKind::Response => {
                let message = message[..].try_into().expect("the size of a response");
                let message = Response::parse(message);
                let peer = self.index_table.handshake(message.receiver).filter(|peer| {
                    peer.handshake.lock().unwrap().consume_response(&own.identity, &message)
                });
                let Some(peer) = peer else {
                    self.log.verbose(format_args!("Received invalid response from {from}"));
                    return;
                };
                self.log.verbose(format_args!("{peer} - Received handshake response"));
                peer.seen_at(*endpoint);
                peer.rx_bytes.fetch_add(received.message.len() as u64, Ordering::Relaxed);
                self.packet_received(&peer);
                if self.begin_session(&peer) {
                    self.handshake_complete(&peer);
                    self.send_keepalive(&peer);
                }
            }
            MessageKind::CookieReply | MessageKind::Transport => {
                unreachable!("not in the handshake queue")
            }
        }
    }

    fn consume_initiation(&self, message: &Initiation, now: Instant) -> Result<Arc<Peer>, String> {
        let opened = open_initiation(&self.own().identity, message).ok_or("invalid")?;
        let peer = self.peer(&opened.peer).filter(|peer| peer.is_running());
        let peer = peer.ok_or("unknown peer")?;
        let result = peer.handshake.lock().unwrap().consume_initiation(opened, now);
        result.map_err(|why| format!("{why:?}"))?;
        Ok(peer)
    }

    fn handle_cookie_reply(&self, message: &[u8]) {
        let reply = CookieReply::parse(message.try_into().expect("the size of a cookie reply"));
        let Some(peer) = self.index_table.peer(reply.receiver) else { return };
        if !peer.cookies.lock().unwrap().consume_reply(&reply, Instant::now()) {
            self.log.verbose(format_args!("{peer} - Could not decrypt invalid cookie response"));
        }
    }

    fn send_cookie_reply(&self, denied: &HandshakeMessage, now: Instant) {
        let config = self.config();
        let kind = MessageKind::CookieReply;
        let sender = u32::from_le_bytes(denied.message[4..8].try_into().expect("4 bytes"));
        let source = denied.endpoint.cookie_source();
        let reply = self.own().cookies.create_reply(&denied.message, sender, &source, now);
        let message = reply.to_bytes(config.header(kind).pick());
        let size = config.padding(kind) + message.len();
        let trailer = random_trailer(&config, DEFAULT_WINDOW, size);
        let packet = wrap(&config, kind, &message, trailer);
        let net = self.net.read().unwrap();
        if let Some(bind) = &net.bind
            && let Err(e) = bind.send(&[&packet], &denied.endpoint)
        {
            self.log.error(format_args!("Failed to send cookie reply: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_lengths() {
        let mut v4 = [0; 60];
        (v4[0], v4[3]) = (0x45, 40);
        assert_eq!(ip_length(&v4), Some(40));
        assert_eq!(ip_length(&v4[..39]), None, "cut off");
        v4[3] = 19;
        assert_eq!(ip_length(&v4), None, "shorter than its header");
        let mut v6 = [0; 60];
        (v6[0], v6[5]) = (0x60, 20);
        assert_eq!(ip_length(&v6), Some(60));
        v6[4] = 0xff;
        assert_eq!(ip_length(&v6), None);
        assert_eq!(ip_length(&[0x50; 60]), None);
        assert_eq!(ip_length(&[0x45]), None);
    }
}
