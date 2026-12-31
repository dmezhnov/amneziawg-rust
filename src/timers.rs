//! When a peer has to do something without a packet asking for it.
//!
//! One thread serves the timers of all peers: every timer is a deadline in an
//! atomic, and the thread sleeps until the earliest one.

use crate::config::Timings;
use crate::crypto::random_below;
use crate::range::Range;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

const REKEY_AFTER_TIME: u32 = 120;
const REKEY_TIMEOUT: u32 = 5;
const REJECT_AFTER_TIME: u32 = 180;
const KEEPALIVE_TIMEOUT: u32 = 10;
const MAX_HANDSHAKE_ATTEMPTS: u32 = 90 / REKEY_TIMEOUT;
const JITTER_MAX_MS: u32 = 334;

fn seconds(n: u32) -> Duration {
    Duration::from_secs(u64::from(n))
}

fn or_default(range: Range, default: u32) -> Range {
    if range.is_zero() { Range::new(default, default) } else { range }
}

pub fn jitter() -> Duration {
    Duration::from_millis(u64::from(random_below(JITTER_MAX_MS)))
}

/// Every function picks a new random value from the ranges of the configuration.
impl Timings {
    fn rekey_timeout_range(&self) -> Range {
        or_default(self.rekey_timeout, REKEY_TIMEOUT)
    }

    fn keepalive_range(&self) -> Range {
        or_default(self.keepalive_timeout, KEEPALIVE_TIMEOUT)
    }

    fn reject_range(&self) -> Range {
        or_default(self.reject_after_time, REJECT_AFTER_TIME)
    }

    /// How long to wait for a handshake response.
    pub fn retransmit(&self) -> Duration {
        seconds(self.rekey_timeout_range().pick())
    }

    /// Two initiations are at least this far apart.
    pub fn min_initiation_interval(&self) -> Duration {
        seconds(self.rekey_timeout_range().lo)
    }

    /// Silence after received data that a keepalive ends.
    pub fn keepalive(&self) -> Duration {
        seconds(self.keepalive_range().pick())
    }

    /// Silence after sent data that means the session is dead.
    pub fn new_handshake(&self) -> Duration {
        seconds(self.keepalive_range().hi) + seconds(self.rekey_timeout_range().pick())
    }

    /// Age at which the initiator renews a session it sends with.
    pub fn renew_when_sending(&self) -> Duration {
        seconds(or_default(self.rekey_after_time, REKEY_AFTER_TIME).pick())
    }

    /// Age at which the initiator renews a session it only receives with.
    pub fn renew_when_receiving(&self) -> Duration {
        let margin = seconds(self.keepalive_range().lo) + seconds(self.rekey_timeout_range().lo);
        seconds(self.reject_range().pick()).saturating_sub(margin)
    }

    /// Age at which a session is not used any more.
    pub fn session_expiry(&self) -> Duration {
        seconds(self.reject_range().hi)
    }

    pub fn handshake_attempts(&self) -> u32 {
        or_default(self.max_handshake_attempts, MAX_HANDSHAKE_ATTEMPTS).pick()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timer {
    RetransmitHandshake,
    SendKeepalive,
    NewHandshake,
    ZeroKeyMaterial,
    PersistentKeepalive,
}

const TIMERS: [Timer; 5] = [
    Timer::RetransmitHandshake,
    Timer::SendKeepalive,
    Timer::NewHandshake,
    Timer::ZeroKeyMaterial,
    Timer::PersistentKeepalive,
];

/// Timer state of one peer.
#[derive(Default)]
pub struct PeerTimers {
    /// Nanoseconds since the start of the [`Clock`]; 0 is not set.
    deadlines: [AtomicU64; TIMERS.len()],
    pub handshake_attempts: AtomicU32,
    pub max_handshake_attempts: AtomicU32,
    pub need_another_keepalive: AtomicBool,
    pub sent_last_minute_handshake: AtomicBool,
}

impl PeerTimers {
    pub fn is_pending(&self, timer: Timer) -> bool {
        self.deadlines[timer as usize].load(Ordering::SeqCst) != 0
    }

    pub fn cancel(&self, timer: Timer) {
        self.deadlines[timer as usize].store(0, Ordering::SeqCst);
    }

    pub fn cancel_all(&self) {
        TIMERS.into_iter().for_each(|timer| self.cancel(timer));
    }

    pub fn restart_attempts(&self, timings: &Timings) {
        self.handshake_attempts.store(0, Ordering::Relaxed);
        self.max_handshake_attempts.store(timings.handshake_attempts(), Ordering::Relaxed);
    }

    /// Cancels the timers that are due at `now` and returns them.
    pub fn take_due(&self, now: u64) -> impl Iterator<Item = Timer> {
        TIMERS.into_iter().filter(move |timer| {
            let slot = &self.deadlines[*timer as usize];
            let deadline = slot.load(Ordering::SeqCst);
            deadline != 0
                && deadline <= now
                && slot.compare_exchange(deadline, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok()
        })
    }

    /// `u64::MAX` when no timer is set.
    pub fn earliest(&self) -> u64 {
        let set = self.deadlines.iter().map(|d| d.load(Ordering::SeqCst)).filter(|d| *d != 0);
        set.min().unwrap_or(u64::MAX)
    }
}

/// Wakes the timer thread.
pub struct Clock {
    start: Instant,
    /// When the thread wakes up by itself. `u64::MAX` while it is looking at the
    /// timers: then every new deadline wakes it.
    wakes_at: AtomicU64,
    notified: Mutex<bool>,
    changed: Condvar,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            start: Instant::now(),
            wakes_at: AtomicU64::new(u64::MAX),
            notified: Mutex::new(false),
            changed: Condvar::new(),
        }
    }
}

impl Clock {
    pub fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    pub fn set(&self, timers: &PeerTimers, timer: Timer, after: Duration) {
        let after = u64::try_from(after.as_nanos()).unwrap_or(u64::MAX);
        let deadline = self.now().saturating_add(after).clamp(1, u64::MAX - 1);
        timers.deadlines[timer as usize].store(deadline, Ordering::SeqCst);
        if deadline < self.wakes_at.load(Ordering::SeqCst) {
            self.wake();
        }
    }

    pub fn wake(&self) {
        *self.notified.lock().unwrap() = true;
        self.changed.notify_one();
    }

    /// Call before looking at the timers.
    pub fn begin_round(&self) {
        self.wakes_at.store(u64::MAX, Ordering::SeqCst);
    }

    /// Sleeps until `earliest` or an earlier new deadline.
    pub fn sleep_until(&self, earliest: u64) {
        self.wakes_at.store(earliest, Ordering::SeqCst);
        let guard = self.notified.lock().unwrap();
        let mut guard = if earliest == u64::MAX {
            self.changed.wait_while(guard, |notified| !*notified).unwrap()
        } else {
            let timeout = Duration::from_nanos(earliest.saturating_sub(self.now()));
            self.changed.wait_timeout_while(guard, timeout, |notified| !*notified).unwrap().0
        };
        *guard = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_and_configured_values() {
        let standard = Timings::default();
        let values = |t: &Timings| {
            [
                t.retransmit(),
                t.min_initiation_interval(),
                t.keepalive(),
                t.new_handshake(),
                t.renew_when_sending(),
                t.renew_when_receiving(),
                t.session_expiry(),
            ]
            .map(|d| d.as_secs())
        };
        assert_eq!(values(&standard), [5, 5, 10, 15, 120, 165, 180]);
        assert_eq!(standard.handshake_attempts(), 18);

        let custom = Timings {
            rekey_after_time: Range::new(100, 100),
            rekey_timeout: Range::new(3, 4),
            reject_after_time: Range::new(20, 30),
            keepalive_timeout: Range::new(6, 7),
            max_handshake_attempts: Range::new(2, 2),
        };
        for _ in 0..100 {
            let [retransmit, interval, keepalive, new, sending, receiving, expiry] =
                values(&custom);
            assert!((3..=4).contains(&retransmit) && (6..=7).contains(&keepalive));
            assert!((10..=11).contains(&new) && (11..=21).contains(&receiving));
            assert_eq!((interval, sending, expiry), (3, 100, 30));
        }
        let short = Timings { reject_after_time: Range::new(5, 5), ..Timings::default() };
        assert_eq!(short.renew_when_receiving(), Duration::ZERO);
    }

    #[test]
    fn deadlines() {
        let (clock, timers) = (Clock::default(), PeerTimers::default());
        assert_eq!(timers.earliest(), u64::MAX);
        clock.set(&timers, Timer::SendKeepalive, Duration::from_secs(5));
        clock.set(&timers, Timer::NewHandshake, Duration::from_secs(3));
        assert!(timers.is_pending(Timer::SendKeepalive));
        assert_eq!(timers.take_due(clock.now()).count(), 0);
        let due: Vec<Timer> = timers.take_due(timers.earliest()).collect();
        assert_eq!(due, [Timer::NewHandshake]);
        assert!(!timers.is_pending(Timer::NewHandshake));
        timers.cancel_all();
        assert_eq!(timers.earliest(), u64::MAX);
    }

    #[test]
    fn an_earlier_deadline_wakes_the_thread() {
        let (clock, timers) = (Clock::default(), PeerTimers::default());
        let start = Instant::now();
        std::thread::scope(|scope| {
            let sleeper = scope.spawn(|| {
                let mut fired = 0;
                while fired == 0 {
                    clock.begin_round();
                    fired = timers.take_due(clock.now()).count();
                    if fired == 0 {
                        clock.sleep_until(timers.earliest());
                    }
                }
            });
            clock.set(&timers, Timer::SendKeepalive, Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(20));
            assert!(!sleeper.is_finished());
            clock.set(&timers, Timer::SendKeepalive, Duration::from_millis(20));
        });
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(40) && took < Duration::from_secs(5), "{took:?}");
    }
}
