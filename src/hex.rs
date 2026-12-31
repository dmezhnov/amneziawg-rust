//! Lowercase hex, the key format of the control socket.

use std::fmt::Write;

pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").expect("writing to a String");
    }
    out
}

pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    if !text.len().is_multiple_of(2) {
        return Err("odd length hex string".into());
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| match (digit(pair[0]), digit(pair[1])) {
            (Some(hi), Some(lo)) => Ok(hi << 4 | lo),
            _ => Err("invalid hex character".to_string()),
        })
        .collect()
}

pub fn decode_key(text: &str) -> Result<[u8; 32], String> {
    decode(text)?.try_into().map_err(|_| "hex string does not fit the key".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_errors() {
        assert_eq!(encode(&[0, 0xab, 0xff]), "00abff");
        assert_eq!(decode("00ABff"), Ok(vec![0, 0xab, 0xff]));
        assert!(decode("abc").is_err());
        assert!(decode("zz").is_err());
        assert!(decode("ё").is_err());
        assert!(decode_key("00").is_err());
    }
}
