//! TAI64N timestamps of handshake initiations, rounded down to about 16 ms.

use std::time::{SystemTime, UNIX_EPOCH};

const BASE: u64 = 0x4000_0000_0000_000a;
const WHITENER_MASK: u32 = 0x100_0000 - 1;

/// Compares byte by byte, which is the order of time.
pub type Timestamp = [u8; 12];

fn stamp(time: SystemTime) -> Timestamp {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut out = [0; 12];
    out[..8].copy_from_slice(&(BASE + since.as_secs()).to_be_bytes());
    out[8..].copy_from_slice(&(since.subsec_nanos() & !WHITENER_MASK).to_be_bytes());
    out
}

pub fn now() -> Timestamp {
    stamp(SystemTime::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn whitened_but_monotonic() {
        let start = UNIX_EPOCH + Duration::from_nanos(123_456_789);
        for (add, after) in [
            (Duration::from_nanos(10), false),
            (Duration::from_micros(10), false),
            (Duration::from_millis(1), false),
            (Duration::from_millis(10), false),
            (Duration::from_millis(20), true),
        ] {
            assert_eq!(stamp(start + add) > stamp(start), after, "{add:?}");
        }
    }
}
