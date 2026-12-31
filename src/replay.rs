//! Anti-replay window over message counters, RFC 6479.

const BLOCK_BITS: u64 = 64;
const RING_BLOCKS: u64 = 1 << 7;
pub const WINDOW_SIZE: u64 = (RING_BLOCKS - 1) * BLOCK_BITS;

pub struct Filter {
    last: u64,
    ring: [u64; RING_BLOCKS as usize],
}

impl Default for Filter {
    fn default() -> Self {
        Self { last: 0, ring: [0; RING_BLOCKS as usize] }
    }
}

impl Filter {
    /// Accepts each counter below `limit` once, unless it fell out of the window.
    pub fn validate(&mut self, counter: u64, limit: u64) -> bool {
        if counter >= limit {
            return false;
        }
        let block = counter / BLOCK_BITS;
        if counter > self.last {
            let current = self.last / BLOCK_BITS;
            for i in 1..=(block - current).min(RING_BLOCKS) {
                self.ring[((current + i) % RING_BLOCKS) as usize] = 0;
            }
            self.last = counter;
        } else if self.last - counter > WINDOW_SIZE {
            return false;
        }
        let slot = &mut self.ring[(block % RING_BLOCKS) as usize];
        let bit = 1 << (counter % BLOCK_BITS);
        let fresh = *slot & bit == 0;
        *slot |= bit;
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::REJECT_AFTER_MESSAGES as REJECT;

    #[test]
    fn kernel_sequence() {
        const LIM: u64 = WINDOW_SIZE + 1;
        let mut filter = Filter::default();
        let steps = [
            (0, true),
            (1, true),
            (1, false),
            (9, true),
            (8, true),
            (7, true),
            (7, false),
            (LIM, true),
            (LIM - 1, true),
            (LIM - 1, false),
            (LIM - 2, true),
            (2, true),
            (2, false),
            (LIM + 16, true),
            (3, false),
            (LIM + 16, false),
            (LIM * 4, true),
            (LIM * 4 - (LIM - 1), true),
            (10, false),
            (LIM * 4 - LIM, false),
            (LIM * 4 - (LIM + 1), false),
            (LIM * 4 - (LIM - 2), true),
            (LIM * 4 + 1 - LIM, false),
            (0, false),
            (REJECT, false),
            (REJECT - 1, true),
            (REJECT, false),
            (REJECT - 1, false),
            (REJECT - 2, true),
            (REJECT + 1, false),
            (REJECT + 2, false),
            (REJECT - 2, false),
            (REJECT - 3, true),
            (0, false),
        ];
        for (i, (counter, want)) in steps.into_iter().enumerate() {
            assert_eq!(filter.validate(counter, REJECT), want, "step {} counter {counter}", i + 1);
        }
    }

    fn run(counters: impl Iterator<Item = u64>, tail: &[(u64, bool)]) {
        let mut filter = Filter::default();
        for counter in counters {
            assert!(filter.validate(counter, REJECT), "{counter}");
        }
        for &(counter, want) in tail {
            assert_eq!(filter.validate(counter, REJECT), want, "{counter}");
        }
    }

    #[test]
    fn bulk() {
        run(1..=WINDOW_SIZE, &[(0, true), (0, false)]);
        run(2..=WINDOW_SIZE + 1, &[(1, true), (0, false)]);
        run((1..=WINDOW_SIZE + 1).rev(), &[]);
        run((2..=WINDOW_SIZE + 2).rev(), &[(0, false)]);
        run((1..=WINDOW_SIZE).rev(), &[(WINDOW_SIZE + 1, true), (0, false)]);
        run((1..=WINDOW_SIZE).rev(), &[(0, true), (WINDOW_SIZE + 1, true)]);
    }
}
