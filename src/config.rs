//! Obfuscation parameters and timings of the device.
//!
//! A change makes a new [`Config`], which is checked as a whole and then replaces
//! the old one, so packets never see half of a change.

use crate::crypto::{HEADER_NONCE_SIZE, KEY_SIZE, Key, is_zero};
use crate::hex;
use crate::obf::Chain;
use crate::range::{Range, parse_u32};
use std::fmt::Write;
use std::sync::Arc;

/// Index into [`Config::headers`] and [`Config::paddings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Initiation,
    Response,
    CookieReply,
    Transport,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Junk {
    pub count: u32,
    pub min: u32,
    pub max: u32,
}

/// Zero means the standard value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Timings {
    pub rekey_after_time: Range,
    pub rekey_timeout: Range,
    pub reject_after_time: Range,
    pub keepalive_timeout: Range,
    pub max_handshake_attempts: Range,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub junk: Junk,
    /// S1-S4: random bytes before the message.
    pub paddings: [u16; 4],
    /// H1-H4: values of the message type.
    pub headers: [Range; 4],
    /// I1-I5.
    pub signature_packets: [Option<Arc<Chain>>; 5],
    /// All zeroes: no header protection.
    pub header_protection_key: Key,
    pub content_padding_addition: Range,
    pub timings: Timings,
    pub random_trailers: bool,
    pub disable_cookies: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            junk: Junk::default(),
            paddings: [0; 4],
            headers: [1, 2, 3, 4].map(|n| Range::new(n, n)),
            signature_packets: Default::default(),
            header_protection_key: [0; KEY_SIZE],
            content_padding_addition: Range::default(),
            timings: Timings::default(),
            random_trailers: false,
            disable_cookies: false,
        }
    }
}

fn parse_u16(text: &str) -> Result<u16, String> {
    u16::try_from(parse_u32(text)?).map_err(|_| format!("number out of range: {text}"))
}

fn parse_bool(text: &str) -> Result<bool, String> {
    match text {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err(format!("invalid boolean {text:?}")),
    }
}

impl Config {
    pub fn header(&self, kind: MessageKind) -> Range {
        self.headers[kind as usize]
    }

    pub fn padding(&self, kind: MessageKind) -> usize {
        usize::from(self.paddings[kind as usize])
    }

    /// Takes one parameter of the control protocol. Call [`Self::validate`] after
    /// the last one.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "jc" => self.junk.count = parse_u32(value)?,
            "jmin" => self.junk.min = parse_u32(value)?,
            "jmax" => self.junk.max = parse_u32(value)?,
            "s1" => self.paddings[0] = parse_u16(value)?,
            "s2" => self.paddings[1] = parse_u16(value)?,
            "s3" => self.paddings[2] = parse_u16(value)?,
            "s4" => self.paddings[3] = parse_u16(value)?,
            "h1" => self.headers[0] = value.parse()?,
            "h2" => self.headers[1] = value.parse()?,
            "h3" => self.headers[2] = value.parse()?,
            "h4" => self.headers[3] = value.parse()?,
            "i1" => self.signature_packets[0] = Chain::parse(value)?.map(Arc::new),
            "i2" => self.signature_packets[1] = Chain::parse(value)?.map(Arc::new),
            "i3" => self.signature_packets[2] = Chain::parse(value)?.map(Arc::new),
            "i4" => self.signature_packets[3] = Chain::parse(value)?.map(Arc::new),
            "i5" => self.signature_packets[4] = Chain::parse(value)?.map(Arc::new),
            "header_protection_key" => self.header_protection_key = hex::decode_key(value)?,
            "content_padding_addition" => self.content_padding_addition = value.parse()?,
            "rekey_after_time" => self.timings.rekey_after_time = value.parse()?,
            "rekey_timeout" => self.timings.rekey_timeout = value.parse()?,
            "reject_after_time" => self.timings.reject_after_time = value.parse()?,
            "keepalive_timeout" => self.timings.keepalive_timeout = value.parse()?,
            "max_handshake_attempts" => self.timings.max_handshake_attempts = value.parse()?,
            "random_trailers" => self.random_trailers = parse_bool(value)?,
            "disable_cookies" => self.disable_cookies = parse_bool(value)?,
            _ => return Err("unknown device key".into()),
        }
        Ok(())
    }

    /// Checks what depends on several parameters.
    pub fn validate(&self) -> Result<(), String> {
        for (i, left) in self.headers.iter().enumerate() {
            if self.headers[i + 1..].iter().any(|right| left.overlaps(*right)) {
                return Err("headers must not overlap".into());
            }
        }
        // The nonce of the header protection is taken from the padding.
        if !is_zero(&self.header_protection_key) {
            for (i, padding) in self.paddings.iter().enumerate() {
                if usize::from(*padding) < HEADER_NONCE_SIZE {
                    return Err(format!(
                        "S{} must be at least {HEADER_NONCE_SIZE} to use header protection, \
                         got {padding}",
                        i + 1
                    ));
                }
            }
        }
        if self.junk.min > self.junk.max {
            return Err(format!(
                "jmin ({}) must not be greater than jmax ({})",
                self.junk.min, self.junk.max
            ));
        }
        Ok(())
    }

    /// Appends the parameters as lines of the control protocol, without unset ones.
    pub fn write(&self, out: &mut String) {
        let mut line = |key: &str, value: &dyn std::fmt::Display| {
            writeln!(out, "{key}={value}").expect("writing to a String");
        };
        for (key, n) in [("jc", self.junk.count), ("jmin", self.junk.min), ("jmax", self.junk.max)]
        {
            if n != 0 {
                line(key, &n);
            }
        }
        for (key, padding) in ["s1", "s2", "s3", "s4"].iter().zip(self.paddings) {
            if padding != 0 {
                line(key, &padding);
            }
        }
        let ranges = |line: &mut dyn FnMut(&str, &dyn std::fmt::Display),
                      list: &[(&str, Range)]| {
            for (key, range) in list.iter().filter(|(_, range)| !range.is_zero()) {
                line(key, range);
            }
        };
        let [h1, h2, h3, h4] = self.headers;
        ranges(&mut line, &[("h1", h1), ("h2", h2), ("h3", h3), ("h4", h4)]);
        for (key, chain) in ["i1", "i2", "i3", "i4", "i5"].iter().zip(&self.signature_packets) {
            if let Some(chain) = chain {
                line(key, &chain.spec);
            }
        }
        if !is_zero(&self.header_protection_key) {
            line("header_protection_key", &hex::encode(&self.header_protection_key));
        }
        ranges(
            &mut line,
            &[
                ("content_padding_addition", self.content_padding_addition),
                ("rekey_after_time", self.timings.rekey_after_time),
                ("rekey_timeout", self.timings.rekey_timeout),
                ("reject_after_time", self.timings.reject_after_time),
                ("keepalive_timeout", self.timings.keepalive_timeout),
                ("max_handshake_attempts", self.timings.max_handshake_attempts),
            ],
        );
        line("random_trailers", &u8::from(self.random_trailers));
        line("disable_cookies", &u8::from(self.disable_cookies));
    }
}
