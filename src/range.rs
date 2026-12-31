//! `a` or `a-b`: the inclusive number ranges of the AmneziaWG parameters.

use crate::crypto::random_below;
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Range {
    pub lo: u32,
    pub hi: u32,
}

impl Range {
    pub const fn new(lo: u32, hi: u32) -> Self {
        Self { lo, hi }
    }

    /// `0` means "not set".
    pub fn is_zero(self) -> bool {
        self.lo == 0 && self.hi == 0
    }

    pub fn contains(self, n: u32) -> bool {
        self.lo <= n && n <= self.hi
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.lo <= other.hi && other.lo <= self.hi
    }

    pub fn pick(self) -> u32 {
        match (self.hi - self.lo).checked_add(1) {
            Some(width) => self.lo + random_below(width),
            // The range covers every u32.
            None => rand::random(),
        }
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.lo == self.hi {
            write!(f, "{}", self.lo)
        } else {
            write!(f, "{}-{}", self.lo, self.hi)
        }
    }
}

/// Decimal digits only: `u32::from_str` would also take a leading `+`.
pub fn parse_u32(text: &str) -> Result<u32, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid number {text:?}"));
    }
    text.parse().map_err(|_| format!("number out of range: {text}"))
}

impl FromStr for Range {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (lo, hi) = match text.split_once('-') {
            Some((lo, hi)) => (parse_u32(lo)?, parse_u32(hi)?),
            None => {
                let n = parse_u32(text)?;
                (n, n)
            }
        };
        if hi < lo {
            return Err("wrong range specified".into());
        }
        Ok(Self { lo, hi })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_prints() {
        for text in ["0", "7", "10-100", "0-4294967295"] {
            assert_eq!(text.parse::<Range>().unwrap().to_string(), text);
        }
        for text in ["", "-", "5-", "-5", "9-1", "1-2-3", "4294967296", "+1", "a"] {
            assert!(text.parse::<Range>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn picks_inside() {
        let range = Range::new(5, 7);
        assert!((0..200).all(|_| range.contains(range.pick())));
        assert_eq!(Range::new(9, 9).pick(), 9);
        Range::new(0, u32::MAX).pick();
    }

    #[test]
    fn overlap_is_symmetric() {
        let (a, b, c) = (Range::new(1, 5), Range::new(5, 9), Range::new(6, 9));
        assert!(a.overlaps(b) && b.overlaps(a));
        assert!(!a.overlaps(c) && !c.overlaps(a));
    }
}
