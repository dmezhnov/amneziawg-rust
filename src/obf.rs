//! Signature packets I1-I5: a sequence of tags such as `<b 0x01ff><r 16><t>`.

use crate::crypto::random_fill;
use crate::hex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, PartialEq, Eq)]
enum Tag {
    /// `<b 0x...>`: the bytes as they are.
    Bytes(Vec<u8>),
    /// `<t>`: UNIX time, 4 bytes, big endian.
    Timestamp,
    /// `<r n>`: random bytes.
    Random(usize),
    /// `<rc n>`: random letters.
    Letters(usize),
    /// `<rd n>`: random digits.
    Digits(usize),
    /// `<dz n>`: the data size. A signature packet has no data, so n zeroes.
    DataSize(usize),
    /// `<d>`, `<ds>`: the data. Always empty in a signature packet.
    Data,
}

/// A packet cannot be longer than one UDP datagram.
const MAX_LEN: usize = 65507;

#[derive(Debug, PartialEq, Eq)]
pub struct Chain {
    pub spec: String,
    tags: Vec<Tag>,
}

fn parse_len(text: &str) -> Result<usize, String> {
    crate::range::parse_u32(text).map(|n| n as usize)
}

fn parse_tag(name: &str, arg: &str) -> Result<Tag, String> {
    match name {
        "b" => {
            let digits = arg.strip_prefix("0x").unwrap_or(arg);
            if digits.is_empty() {
                return Err("empty argument".into());
            }
            hex::decode(digits).map(Tag::Bytes)
        }
        "t" => Ok(Tag::Timestamp),
        "r" => parse_len(arg).map(Tag::Random),
        "rc" => parse_len(arg).map(Tag::Letters),
        "rd" => parse_len(arg).map(Tag::Digits),
        "dz" => parse_len(arg).map(Tag::DataSize),
        "d" | "ds" => Ok(Tag::Data),
        _ => Err("unknown tag".into()),
    }
}

impl Chain {
    /// `None` when the text holds no tags: the packet is not sent.
    pub fn parse(spec: &str) -> Result<Option<Self>, String> {
        let mut tags = Vec::new();
        let mut rest = spec;
        while let Some(start) = rest.find('<') {
            let Some(len) = rest[start..].find('>') else {
                return Err("missing enclosing >".into());
            };
            let mut words = rest[start + 1..start + len].split_whitespace();
            let name = words.next().ok_or("empty tag")?;
            let tag = parse_tag(name, words.next().unwrap_or(""))
                .map_err(|e| format!("failed to build <{name}>: {e}"))?;
            tags.push(tag);
            rest = &rest[start + len + 1..];
        }
        if tags.is_empty() {
            return Ok(None);
        }
        let chain = Self { spec: spec.to_string(), tags };
        if chain.len() > MAX_LEN {
            return Err(format!("packet of {} bytes does not fit a datagram", chain.len()));
        }
        Ok(Some(chain))
    }

    fn len(&self) -> usize {
        self.tags.iter().fold(0usize, |sum, tag| {
            sum.saturating_add(match tag {
                Tag::Bytes(bytes) => bytes.len(),
                Tag::Timestamp => 4,
                Tag::Random(n) | Tag::Letters(n) | Tag::Digits(n) | Tag::DataSize(n) => *n,
                Tag::Data => 0,
            })
        })
    }

    pub fn build(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len());
        let random = |out: &mut Vec<u8>, n: usize, alphabet: Option<&[u8]>| {
            let start = out.len();
            out.resize(start + n, 0);
            random_fill(&mut out[start..]);
            if let Some(alphabet) = alphabet {
                for b in &mut out[start..] {
                    *b = alphabet[*b as usize % alphabet.len()];
                }
            }
        };
        for tag in &self.tags {
            match tag {
                Tag::Bytes(bytes) => out.extend_from_slice(bytes),
                Tag::Timestamp => {
                    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
                    out.extend_from_slice(&(now.as_secs() as u32).to_be_bytes());
                }
                Tag::Random(n) => random(&mut out, *n, None),
                Tag::Letters(n) => random(
                    &mut out,
                    *n,
                    Some(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"),
                ),
                Tag::Digits(n) => random(&mut out, *n, Some(b"0123456789")),
                Tag::DataSize(n) => out.resize(out.len() + n, 0),
                Tag::Data => {}
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_every_tag() {
        let chain =
            Chain::parse("<b 0x01ff><rd 20> <rc 20><t><r 5><dz 2><d><ds>").unwrap().unwrap();
        let packet = chain.build();
        assert_eq!(packet.len(), 2 + 20 + 20 + 4 + 5 + 2);
        assert_eq!(packet[..2], [1, 0xff]);
        assert!(packet[2..22].iter().all(u8::is_ascii_digit));
        assert!(packet[22..42].iter().all(u8::is_ascii_alphabetic));
        assert_eq!(packet[51..], [0, 0]);
    }

    #[test]
    fn rejects_bad_specs() {
        for spec in [
            "<b 0x1>",
            "<b>",
            "<b 0xzz>",
            "<r -1>",
            "<rc -5>",
            "<rd x>",
            "<dz>",
            "<x 1>",
            "<>",
            "<r 5",
            "<r 70000>",
            "<r 4294967295><r 4294967295>",
        ] {
            assert!(Chain::parse(spec).is_err(), "{spec}");
        }
        assert_eq!(Chain::parse(""), Ok(None));
        assert_eq!(Chain::parse("no tags"), Ok(None));
    }
}
