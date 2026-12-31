//! What happens when a timer of a peer goes off, and what sets the timers.

use super::{Device, State};
use crate::peer::Peer;
use crate::timers::{Timer, jitter};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

impl Device {
    pub(super) fn run_timers(&self) {
        while self.state() != State::Closed {
            self.clock.begin_round();
            let now = self.clock.now();
            let mut earliest = u64::MAX;
            for peer in self.all_peers() {
                for timer in peer.timers.take_due(now) {
                    if self.timers_active(&peer) {
                        self.expired(&peer, timer);
                    }
                }
                earliest = earliest.min(peer.timers.earliest());
            }
            self.clock.sleep_until(earliest);
        }
    }

    fn timers_active(&self, peer: &Peer) -> bool {
        peer.is_running() && self.is_up()
    }

    fn set_timer(&self, peer: &Peer, timer: Timer, after: Duration) {
        if self.timers_active(peer) {
            self.clock.set(&peer.timers, timer, after);
        }
    }

    fn set_timer_unless_pending(&self, peer: &Peer, timer: Timer, after: Duration) {
        if !peer.timers.is_pending(timer) {
            self.set_timer(peer, timer, after);
        }
    }

    fn expired(&self, peer: &Arc<Peer>, timer: Timer) {
        let config = self.config();
        let timings = &config.timings;
        match timer {
            Timer::RetransmitHandshake => {
                let max = peer.timers.max_handshake_attempts.load(Relaxed);
                if peer.timers.handshake_attempts.load(Relaxed) > max {
                    self.log.verbose(format_args!(
                        "{peer} - Handshake did not complete after {} attempts, giving up",
                        u64::from(max) + 2
                    ));
                    peer.timers.cancel(Timer::SendKeepalive);
                    peer.staged.lock().unwrap().clear();
                    let forget = timings.session_expiry() * 3;
                    self.set_timer_unless_pending(peer, Timer::ZeroKeyMaterial, forget);
                } else {
                    let attempts = peer.timers.handshake_attempts.fetch_add(1, Relaxed);
                    self.log.verbose(format_args!(
                        "{peer} - Handshake did not complete, retrying (try {})",
                        u64::from(attempts) + 2
                    ));
                    peer.forget_source();
                    self.send_initiation(peer, true);
                }
            }
            Timer::SendKeepalive => {
                self.send_keepalive(peer);
                if peer.timers.need_another_keepalive.swap(false, Relaxed) {
                    self.set_timer(peer, Timer::SendKeepalive, timings.keepalive());
                }
            }
            Timer::NewHandshake => {
                self.log.verbose(format_args!(
                    "{peer} - Retrying handshake because we stopped hearing back"
                ));
                peer.forget_source();
                self.send_initiation(peer, false);
            }
            Timer::ZeroKeyMaterial => {
                self.log.verbose(format_args!(
                    "{peer} - Removing all keys, since we haven't received a new one"
                ));
                self.forget_sessions(peer);
            }
            Timer::PersistentKeepalive => {
                if !peer.persistent_keepalive.lock().unwrap().is_zero() {
                    self.send_keepalive(peer);
                }
            }
        }
    }

    pub(super) fn data_sent(&self, peer: &Peer) {
        let after = self.config().timings.new_handshake() + jitter();
        self.set_timer_unless_pending(peer, Timer::NewHandshake, after);
    }

    pub(super) fn data_received(&self, peer: &Peer) {
        if peer.timers.is_pending(Timer::SendKeepalive) {
            peer.timers.need_another_keepalive.store(true, Relaxed);
        } else {
            self.set_timer(peer, Timer::SendKeepalive, self.config().timings.keepalive());
        }
    }

    /// Any authenticated packet is about to be sent.
    pub(super) fn packet_sent(&self, peer: &Peer) {
        peer.timers.cancel(Timer::SendKeepalive);
        self.packet_passed(peer);
    }

    /// Any authenticated packet was received.
    pub(super) fn packet_received(&self, peer: &Peer) {
        peer.timers.cancel(Timer::NewHandshake);
        self.packet_passed(peer);
    }

    fn packet_passed(&self, peer: &Peer) {
        let interval = *peer.persistent_keepalive.lock().unwrap();
        if !interval.is_zero() {
            let after = Duration::from_secs(u64::from(interval.pick()));
            self.set_timer(peer, Timer::PersistentKeepalive, after);
        }
    }

    pub(super) fn initiation_sent(&self, peer: &Peer) {
        let after = self.config().timings.retransmit() + jitter();
        self.set_timer(peer, Timer::RetransmitHandshake, after);
    }

    pub(super) fn session_derived(&self, peer: &Peer) {
        let after = self.config().timings.session_expiry() * 3;
        self.set_timer(peer, Timer::ZeroKeyMaterial, after);
    }

    /// The peer has proved that it has the new keys.
    pub(super) fn handshake_complete(&self, peer: &Peer) {
        peer.timers.cancel(Timer::RetransmitHandshake);
        peer.timers.restart_attempts(&self.config().timings);
        peer.timers.sent_last_minute_handshake.store(false, Relaxed);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        peer.last_handshake.store(u64::try_from(now.as_nanos()).unwrap_or(u64::MAX), Relaxed);
    }
}
