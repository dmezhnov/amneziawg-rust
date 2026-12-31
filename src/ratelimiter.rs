//! Token bucket per source address for handshakes under load.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PACKETS_PER_SECOND: u64 = 20;
const PACKETS_BURSTABLE: u64 = 5;
const PACKET_COST: u64 = 1_000_000_000 / PACKETS_PER_SECOND;
const MAX_TOKENS: u64 = PACKET_COST * PACKETS_BURSTABLE;
const GARBAGE_COLLECT_TIME: Duration = Duration::from_secs(1);

struct Entry {
    last: Instant,
    tokens: u64,
}

#[derive(Default)]
struct Table {
    entries: HashMap<IpAddr, Entry>,
    cleaned: Option<Instant>,
}

#[derive(Default)]
pub struct Ratelimiter(Mutex<Table>);

impl Ratelimiter {
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut table = self.0.lock().unwrap();
        // Idle entries are dropped here instead of by a timer: the table only
        // grows while this function is called.
        if table.cleaned.is_none_or(|at| now.duration_since(at) > GARBAGE_COLLECT_TIME) {
            table.entries.retain(|_, e| now.duration_since(e.last) <= GARBAGE_COLLECT_TIME);
            table.cleaned = Some(now);
        }
        let entry = table.entries.entry(ip).or_insert(Entry { last: now, tokens: MAX_TOKENS });
        let earned = now.duration_since(entry.last).as_nanos().min(u128::from(MAX_TOKENS)) as u64;
        entry.last = now;
        entry.tokens = (entry.tokens + earned).min(MAX_TOKENS);
        if entry.tokens < PACKET_COST {
            return false;
        }
        entry.tokens -= PACKET_COST;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_refill() {
        let limiter = Ratelimiter::default();
        let ips: Vec<IpAddr> = ["127.0.0.1", "192.168.1.1", "2001:db8:a0b:12f0::1", "::2"]
            .map(|s| s.parse().unwrap())
            .to_vec();
        let one = Duration::from_nanos(PACKET_COST);
        let mut steps = vec![(true, Duration::ZERO); PACKETS_BURSTABLE as usize];
        steps.extend([
            (false, Duration::ZERO),
            (true, one),
            (false, Duration::ZERO),
            (true, one * 2),
            (true, Duration::ZERO),
            (false, Duration::ZERO),
        ]);
        let mut now = Instant::now();
        for (i, (want, wait)) in steps.into_iter().enumerate() {
            now += wait + Duration::from_nanos(1);
            for ip in &ips {
                assert_eq!(limiter.allow_at(*ip, now), want, "step {i} {ip}");
            }
        }
    }

    #[test]
    fn forgets_idle_addresses() {
        let limiter = Ratelimiter::default();
        let now = Instant::now();
        for i in 0..100u8 {
            limiter.allow_at(IpAddr::from([10, 0, 0, i]), now);
        }
        limiter.allow_at(IpAddr::from([10, 0, 1, 1]), now + Duration::from_secs(3));
        assert_eq!(limiter.0.lock().unwrap().entries.len(), 1);
    }
}
