//! Text of the control protocol: what `awg` sends and what it gets back.
//!
//! A `set` request is parsed and checked completely before anything is applied,
//! unlike in amneziawg-go, where the lines before a wrong one stay in force.

use crate::allowed_ips::Prefix;
use crate::config::Config;
use crate::crypto::{Key, clamp, is_zero};
use crate::hex;
use crate::range::{Range, parse_u32};
use crate::relay::Relay;
use std::ffi::CString;
use std::fmt::Write;
use std::net::SocketAddr;
use std::time::Duration;

/// Answer to a failed request: `errno` is negative, as in the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub errno: i32,
    pub message: String,
}

impl Error {
    pub fn new(errno: i32, message: impl Into<String>) -> Self {
        Self { errno: -errno, message: message.into() }
    }

    fn invalid(key: &str, message: impl std::fmt::Display) -> Self {
        Self::new(libc::EINVAL, format!("{key}: {message}"))
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IPC error {}: {}", self.errno, self.message)
    }
}

impl std::error::Error for Error {}

/// Changes to one peer. `None` leaves a value as it is.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PeerChange {
    pub public_key: Key,
    /// Do not create the peer.
    pub update_only: bool,
    pub remove: bool,
    pub preshared_key: Option<Key>,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: Option<Range>,
    pub replace_allowed_ips: bool,
    /// In the order of the request.
    pub allowed_ips: Vec<(AllowedIpChange, Prefix)>,
    pub relay_key: Option<Key>,
    pub relay_path: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedIpChange {
    Add,
    Remove,
}

/// A whole `set` request.
#[derive(Debug, PartialEq, Eq)]
pub struct SetRequest {
    pub private_key: Option<Key>,
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    pub replace_peers: bool,
    /// The current configuration with the changes, already validated.
    pub config: Config,
    /// One peer may occur more than once.
    pub peers: Vec<PeerChange>,
}

fn parse_true(value: &str) -> Result<bool, String> {
    if value == "true" { Ok(true) } else { Err(format!("invalid value: {value}")) }
}

fn parse_private_key(value: &str) -> Result<Key, String> {
    let mut key = hex::decode_key(value)?;
    // All zeroes removes the key.
    if !is_zero(&key) {
        clamp(&mut key);
    }
    Ok(key)
}

/// `1.2.3.4:5`, `[::1]:5` or `[fe80::1%eth0]:5`.
fn parse_endpoint(value: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = value.parse() {
        return Ok(addr);
    }
    let bad = || format!("invalid endpoint {value:?}");
    // The standard parser takes a scope only as a number.
    let (addr, rest) = value.split_once('%').ok_or_else(bad)?;
    let (zone, port) = rest.split_once(']').ok_or_else(bad)?;
    let zone = CString::new(zone).map_err(|_| bad())?;
    // SAFETY: `zone` is a NUL-terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(zone.as_ptr()) };
    if index == 0 {
        return Err(format!("{}: {}", bad(), std::io::Error::last_os_error()));
    }
    format!("{addr}%{index}]{port}").parse().map_err(|_| bad())
}

impl PeerChange {
    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "update_only" => self.update_only = parse_true(value)?,
            "remove" => self.remove = parse_true(value)?,
            "preshared_key" => self.preshared_key = Some(hex::decode_key(value)?),
            "endpoint" => self.endpoint = Some(parse_endpoint(value)?),
            "persistent_keepalive_interval" => self.persistent_keepalive = Some(value.parse()?),
            "replace_allowed_ips" => {
                self.replace_allowed_ips = parse_true(value)?;
                self.allowed_ips.clear();
            }
            "allowed_ip" => {
                let (change, prefix) = match value.strip_prefix('-') {
                    Some(prefix) => (AllowedIpChange::Remove, prefix),
                    None => (AllowedIpChange::Add, value),
                };
                self.allowed_ips.push((change, prefix.parse()?));
            }
            "relay_key" => self.relay_key = Some(hex::decode_key(value)?),
            "relay_path" => {
                let mut relay = Relay::default();
                relay.set_path(value)?;
                self.relay_path = Some(relay.path);
            }
            "protocol_version" if value == "1" => {}
            "protocol_version" => return Err(format!("invalid protocol version: {value}")),
            _ => return Err("unknown peer key".into()),
        }
        Ok(())
    }
}

impl SetRequest {
    /// `current` is the configuration the request changes. The lines end at the
    /// first empty one.
    pub fn parse(text: &str, current: &Config) -> Result<Self, Error> {
        let mut request = Self {
            private_key: None,
            listen_port: None,
            fwmark: None,
            replace_peers: false,
            config: current.clone(),
            peers: Vec::new(),
        };
        for line in text.lines().take_while(|line| !line.is_empty()) {
            let Some((key, value)) = line.split_once('=') else {
                // The line may be a part of a key, so it is not shown.
                return Err(Error::new(libc::EPROTO, "a line without \"=\""));
            };
            if key == "public_key" {
                let public_key = hex::decode_key(value).map_err(|e| Error::invalid(key, e))?;
                request.peers.push(PeerChange { public_key, ..PeerChange::default() });
                continue;
            }
            match request.peers.last_mut() {
                Some(peer) => peer.set(key, value),
                None => request.set_device(key, value),
            }
            .map_err(|e| Error::invalid(key, e))?;
        }
        request.config.validate().map_err(|e| Error::new(libc::EINVAL, e))?;
        Ok(request)
    }

    fn set_device(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "private_key" => self.private_key = Some(parse_private_key(value)?),
            "listen_port" => {
                let port = u16::try_from(parse_u32(value)?);
                self.listen_port = Some(port.map_err(|_| format!("port out of range: {value}"))?);
            }
            "fwmark" => self.fwmark = Some(parse_u32(value)?),
            "replace_peers" => self.replace_peers = parse_true(value)?,
            _ => self.config.set(key, value)?,
        }
        Ok(())
    }
}

/// The device part of the answer to `get`.
pub struct DeviceStatus<'a> {
    pub private_key: &'a Key,
    pub listen_port: u16,
    pub fwmark: u32,
    pub config: &'a Config,
}

/// One peer in the answer to `get`.
pub struct PeerStatus<'a> {
    pub public_key: &'a Key,
    pub preshared_key: &'a Key,
    pub endpoint: Option<SocketAddr>,
    /// Since the UNIX epoch; zero when there was none.
    pub last_handshake: Duration,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub persistent_keepalive: Range,
    pub relay: &'a Relay,
    pub allowed_ips: &'a [Prefix],
}

macro_rules! line {
    ($out:expr, $($arg:tt)*) => {
        writeln!($out, $($arg)*).expect("writing to a String")
    };
}

impl DeviceStatus<'_> {
    pub fn write(&self, out: &mut String) {
        if !is_zero(self.private_key) {
            line!(out, "private_key={}", hex::encode(self.private_key));
        }
        if self.listen_port != 0 {
            line!(out, "listen_port={}", self.listen_port);
        }
        if self.fwmark != 0 {
            line!(out, "fwmark={}", self.fwmark);
        }
        self.config.write(out);
    }
}

impl PeerStatus<'_> {
    pub fn write(&self, out: &mut String) {
        line!(out, "public_key={}", hex::encode(self.public_key));
        line!(out, "preshared_key={}", hex::encode(self.preshared_key));
        line!(out, "protocol_version=1");
        if let Some(endpoint) = self.endpoint {
            line!(out, "endpoint={endpoint}");
        }
        line!(out, "last_handshake_time_sec={}", self.last_handshake.as_secs());
        line!(out, "last_handshake_time_nsec={}", self.last_handshake.subsec_nanos());
        line!(out, "tx_bytes={}", self.tx_bytes);
        line!(out, "rx_bytes={}", self.rx_bytes);
        if !self.persistent_keepalive.is_zero() {
            line!(out, "persistent_keepalive_interval={}", self.persistent_keepalive);
        }
        if !is_zero(&self.relay.key) {
            line!(out, "relay_key={}", hex::encode(&self.relay.key));
        }
        if !self.relay.path.is_empty() {
            line!(out, "relay_path={}", hex::encode(&self.relay.path));
        }
        for prefix in self.allowed_ips {
            line!(out, "allowed_ip={prefix}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Splits `## name` sections.
    fn sections(text: &str) -> Vec<(&str, String)> {
        let mut out: Vec<(&str, String)> = Vec::new();
        for line in text.lines() {
            match line.strip_prefix("## ") {
                Some(name) => out.push((name, String::new())),
                None => {
                    let (_, body) = out.last_mut().expect("a section before the first line");
                    body.push_str(line);
                    body.push('\n');
                }
            }
        }
        out
    }

    /// What `get` shows on a fresh device with at most one peer after `text`.
    fn set_and_get(text: &str) -> Result<String, Error> {
        let request = SetRequest::parse(text, &Config::default())?;
        let mut out = String::new();
        DeviceStatus {
            private_key: &request.private_key.unwrap_or_default(),
            listen_port: request.listen_port.unwrap_or_default(),
            fwmark: request.fwmark.unwrap_or_default(),
            config: &request.config,
        }
        .write(&mut out);
        for peer in request.peers.iter().filter(|peer| !peer.remove && !peer.update_only) {
            let mut allowed_ips = Vec::new();
            for (change, prefix) in &peer.allowed_ips {
                allowed_ips.retain(|p| p != prefix);
                if *change == AllowedIpChange::Add {
                    allowed_ips.push(*prefix);
                }
            }
            PeerStatus {
                public_key: &peer.public_key,
                preshared_key: &peer.preshared_key.unwrap_or_default(),
                endpoint: peer.endpoint,
                last_handshake: Duration::ZERO,
                tx_bytes: 0,
                rx_bytes: 0,
                persistent_keepalive: peer.persistent_keepalive.unwrap_or_default(),
                relay: &Relay {
                    key: peer.relay_key.unwrap_or_default(),
                    path: peer.relay_path.clone().unwrap_or_default(),
                },
                allowed_ips: &allowed_ips,
            }
            .write(&mut out);
        }
        Ok(out)
    }

    /// The answers were recorded from amneziawg-go, see tests/data/README.md.
    #[test]
    fn same_answers_as_go() {
        let answers: HashMap<_, _> =
            sections(include_str!("../tests/data/uapi-answers.txt")).into_iter().collect();
        let cases = sections(include_str!("../tests/data/uapi-cases.txt"));
        assert_eq!(cases.len(), answers.len());
        for (name, text) in cases {
            let got = match set_and_get(&text) {
                Ok(status) => format!("errno=0\n{status}"),
                Err(error) => format!("errno={}\n", error.errno),
            };
            assert_eq!(got, answers[name], "{name}");
        }
    }

    #[test]
    fn a_change_keeps_the_rest() {
        let config = SetRequest::parse("jc=3\njmax=9\ns1=20\n", &Config::default()).unwrap().config;
        let request = SetRequest::parse("jmin=5\n\njc=7\n", &config).unwrap();
        assert_eq!((request.config.junk.count, request.config.junk.min), (3, 5));
        assert_eq!(request.config.paddings, [20, 0, 0, 0]);
        assert!(SetRequest::parse("jmin=10\n", &config).is_err(), "above the current jmax");
    }

    #[test]
    fn output_can_be_read_back() {
        let text =
            "h1=10-20\nh2=30\nh3=40\nh4=50-60\ni2=<r 9>\nrekey_timeout=4-7\nrandom_trailers=1\n";
        let config = SetRequest::parse(text, &Config::default()).unwrap().config;
        let mut out = String::new();
        config.write(&mut out);
        assert_eq!(SetRequest::parse(&out, &Config::default()).unwrap().config, config);
    }

    #[test]
    fn endpoint_scopes() {
        let named = parse_endpoint("[fe80::1%lo]:5").unwrap();
        assert_eq!(named, "[fe80::1%1]:5".parse().unwrap());
        for bad in ["[fe80::1%no-such-link]:5", "[fe80::1%lo]", "fe80::1%lo", "%]", "[::1%a\0]:1"] {
            assert!(parse_endpoint(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn errors_do_not_show_keys() {
        let secret = "ab".repeat(31);
        for text in [format!("private_key={secret}\n"), format!("{secret}\n")] {
            let error = SetRequest::parse(&text, &Config::default()).unwrap_err();
            assert!(!error.message.contains("abab"), "{error}");
        }
    }
}
