//! Longest-prefix match from an address to the peer that owns it.
//!
//! One hash map per prefix length in use, longest first. Tunnels use few
//! lengths (usually only /32 and /128), so a lookup is one or two probes.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasherDefault, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Arc, RwLock};

/// Multiplicative hash. The keys come from the configuration, not from packets,
/// so nobody outside can fill the map with collisions.
#[derive(Default)]
struct AddrHasher(u64);

impl Hasher for AddrHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_ne_bytes(word));
        }
    }
    fn write_u32(&mut self, n: u32) {
        self.write_u64(u64::from(n));
    }
    fn write_u64(&mut self, n: u64) {
        let mixed = (self.0 ^ n).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.0 = mixed ^ (mixed >> 32);
    }
    fn write_u128(&mut self, n: u128) {
        self.write_u64((n >> 64) as u64);
        self.write_u64(n as u64);
    }
}

type Map<K, P> = HashMap<K, Arc<P>, BuildHasherDefault<AddrHasher>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

fn mask4(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

fn mask6(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

impl Prefix {
    /// Host bits are cleared; `None` when `len` is too long for the family.
    pub fn new(addr: IpAddr, len: u8) -> Option<Self> {
        let addr = match addr {
            IpAddr::V4(ip) if len <= 32 => Ipv4Addr::from(u32::from(ip) & mask4(len)).into(),
            IpAddr::V6(ip) if len <= 128 => Ipv6Addr::from(u128::from(ip) & mask6(len)).into(),
            _ => return None,
        };
        Some(Self { addr, len })
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl FromStr for Prefix {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || format!("invalid prefix {text:?}");
        let (addr, len) = text.split_once('/').ok_or_else(bad)?;
        let len = crate::range::parse_u32(len).ok().and_then(|n| u8::try_from(n).ok());
        Self::new(addr.parse().map_err(|_| bad())?, len.ok_or_else(bad)?).ok_or_else(bad)
    }
}

struct Tables<P> {
    /// Sorted by prefix length, longest first; empty maps are removed.
    v4: Vec<(u8, Map<u32, P>)>,
    v6: Vec<(u8, Map<u128, P>)>,
    /// Prefixes in the order they were added, for the control socket.
    order: Vec<(Prefix, Arc<P>)>,
}

pub struct AllowedIps<P>(RwLock<Tables<P>>);

impl<P> Default for AllowedIps<P> {
    fn default() -> Self {
        Self(RwLock::new(Tables { v4: Vec::new(), v6: Vec::new(), order: Vec::new() }))
    }
}

fn put<K: std::hash::Hash + Eq, P>(
    tables: &mut Vec<(u8, Map<K, P>)>,
    len: u8,
    key: K,
    peer: Arc<P>,
) {
    let at = match tables.binary_search_by(|(l, _)| len.cmp(l)) {
        Ok(at) => at,
        Err(at) => {
            tables.insert(at, (len, Map::default()));
            at
        }
    };
    tables[at].1.insert(key, peer);
}

fn take<K: std::hash::Hash + Eq, P>(tables: &mut Vec<(u8, Map<K, P>)>, len: u8, key: K) {
    if let Ok(at) = tables.binary_search_by(|(l, _)| len.cmp(l)) {
        tables[at].1.remove(&key);
        if tables[at].1.is_empty() {
            tables.remove(at);
        }
    }
}

impl<P> Tables<P> {
    fn forget(&mut self, prefix: Prefix) {
        match prefix.addr {
            IpAddr::V4(ip) => take(&mut self.v4, prefix.len, u32::from(ip)),
            IpAddr::V6(ip) => take(&mut self.v6, prefix.len, u128::from(ip)),
        }
    }
}

impl<P> AllowedIps<P> {
    /// Gives the prefix to `peer`, taking it away from its previous owner.
    pub fn insert(&self, prefix: Prefix, peer: &Arc<P>) {
        let mut tables = self.0.write().unwrap();
        tables.order.retain(|(p, _)| *p != prefix);
        tables.order.push((prefix, peer.clone()));
        match prefix.addr {
            IpAddr::V4(ip) => put(&mut tables.v4, prefix.len, u32::from(ip), peer.clone()),
            IpAddr::V6(ip) => put(&mut tables.v6, prefix.len, u128::from(ip), peer.clone()),
        }
    }

    /// Does nothing when the prefix belongs to another peer.
    pub fn remove(&self, prefix: Prefix, peer: &Arc<P>) {
        let mut tables = self.0.write().unwrap();
        let before = tables.order.len();
        tables.order.retain(|(p, owner)| *p != prefix || !Arc::ptr_eq(owner, peer));
        if tables.order.len() != before {
            tables.forget(prefix);
        }
    }

    pub fn remove_peer(&self, peer: &Arc<P>) {
        let mut tables = self.0.write().unwrap();
        let (gone, kept): (Vec<_>, Vec<_>) =
            std::mem::take(&mut tables.order).into_iter().partition(|(_, p)| Arc::ptr_eq(p, peer));
        tables.order = kept;
        for (prefix, _) in gone {
            tables.forget(prefix);
        }
    }

    pub fn prefixes(&self, peer: &Arc<P>) -> Vec<Prefix> {
        let tables = self.0.read().unwrap();
        tables
            .order
            .iter()
            .filter(|(_, p)| Arc::ptr_eq(p, peer))
            .map(|(prefix, _)| *prefix)
            .collect()
    }

    pub fn lookup4(&self, ip: [u8; 4]) -> Option<Arc<P>> {
        let ip = u32::from_be_bytes(ip);
        let tables = self.0.read().unwrap();
        tables.v4.iter().find_map(|(len, map)| map.get(&(ip & mask4(*len))).cloned())
    }

    pub fn lookup6(&self, ip: [u8; 16]) -> Option<Arc<P>> {
        let ip = u128::from_be_bytes(ip);
        let tables = self.0.read().unwrap();
        tables.v6.iter().find_map(|(len, map)| map.get(&(ip & mask6(*len))).cloned())
    }

    /// Owner of the source or destination address of an IP packet.
    pub fn lookup_packet(&self, packet: &[u8], field: AddrField) -> Option<Arc<P>> {
        let skip = usize::from(field == AddrField::Destination);
        match packet.first()? >> 4 {
            4 if packet.len() >= 20 => {
                let at = 12 + 4 * skip;
                self.lookup4(packet[at..at + 4].try_into().expect("4 bytes"))
            }
            6 if packet.len() >= 40 => {
                let at = 8 + 16 * skip;
                self.lookup6(packet[at..at + 16].try_into().expect("16 bytes"))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AddrField {
    Source,
    Destination,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_below;

    fn owner(table: &AllowedIps<char>, ip: &str) -> Option<char> {
        match ip.parse().unwrap() {
            IpAddr::V4(ip) => table.lookup4(ip.octets()),
            IpAddr::V6(ip) => table.lookup6(ip.octets()),
        }
        .map(|p| *p)
    }

    #[test]
    fn longest_prefix_wins() {
        let table = AllowedIps::default();
        let peers: Vec<Arc<char>> = "abcdefgh".chars().map(Arc::new).collect();
        for (prefix, peer) in [
            ("192.168.4.0/24", 0),
            ("192.168.4.4/32", 1),
            ("192.168.0.0/16", 2),
            ("192.95.5.64/27", 3),
            ("192.95.5.65/27", 2),
            ("0.0.0.0/0", 4),
            ("64.15.112.0/20", 6),
            ("64.15.123.211/25", 7),
            ("2607:5300:6000:6b00::c05f:543/128", 3),
            ("2607:5300:6000:6b00::/64", 2),
            ("::/0", 4),
        ] {
            table.insert(prefix.parse().unwrap(), &peers[peer]);
        }
        for (ip, want) in [
            ("192.168.4.20", 'a'),
            ("192.168.4.4", 'b'),
            ("192.168.200.182", 'c'),
            ("192.95.5.68", 'c'),
            ("192.95.5.96", 'e'),
            ("64.15.116.26", 'g'),
            ("64.15.123.128", 'h'),
            ("10.1.1.1", 'e'),
            ("2607:5300:6000:6b00::c05f:543", 'd'),
            ("2607:5300:6000:6b00::c02e:1ee", 'c'),
            ("2607::1", 'e'),
        ] {
            assert_eq!(owner(&table, ip), Some(want), "{ip}");
        }
        table.remove("192.168.4.4/32".parse().unwrap(), &peers[0]);
        assert_eq!(owner(&table, "192.168.4.4"), Some('b'), "only the owner removes");
        table.remove("192.168.4.4/32".parse().unwrap(), &peers[1]);
        assert_eq!(owner(&table, "192.168.4.4"), Some('a'));
        table.remove_peer(&peers[4]);
        assert_eq!(owner(&table, "10.1.1.1"), None);
        assert_eq!(owner(&table, "2607::1"), None);
        let left: Vec<String> = table.prefixes(&peers[2]).iter().map(Prefix::to_string).collect();
        assert_eq!(left, ["192.168.0.0/16", "192.95.5.64/27", "2607:5300:6000:6b00::/64"]);
    }

    #[test]
    fn agrees_with_a_linear_scan() {
        let table = AllowedIps::default();
        let peers: Vec<Arc<usize>> = (0..20).map(Arc::new).collect();
        let mut slow: Vec<(u32, u8, usize)> = Vec::new();
        for _ in 0..2000 {
            let (ip, len) = (random_below(1 << 16) << 12, random_below(33) as u8);
            let peer = random_below(20) as usize;
            let prefix = Prefix::new(Ipv4Addr::from(ip).into(), len).unwrap();
            let net = ip & mask4(len);
            if random_below(4) == 0 {
                table.remove(prefix, &peers[peer]);
                slow.retain(|e| *e != (net, len, peer));
            } else {
                table.insert(prefix, &peers[peer]);
                slow.retain(|(n, l, _)| (*n, *l) != (net, len));
                slow.push((net, len, peer));
            }
        }
        for _ in 0..5000 {
            let ip = random_below(1 << 16) << 12;
            let want = slow
                .iter()
                .filter(|(net, len, _)| ip & mask4(*len) == *net)
                .max_by_key(|(_, len, _)| *len)
                .map(|(_, _, peer)| *peer);
            assert_eq!(table.lookup4(ip.to_be_bytes()).map(|p| *p), want);
        }
    }

    #[test]
    fn prefix_text() {
        assert_eq!("10.1.2.3/8".parse::<Prefix>().unwrap().to_string(), "10.0.0.0/8");
        assert_eq!("::1/0".parse::<Prefix>().unwrap().to_string(), "::/0");
        for bad in ["10.0.0.0", "10.0.0.0/33", "::/129", "10.0.0.0/-1", "x/8", "10.0.0.0/256"] {
            assert!(bad.parse::<Prefix>().is_err(), "{bad}");
        }
    }

    #[test]
    fn short_packets_have_no_owner() {
        let table = AllowedIps::default();
        table.insert("0.0.0.0/0".parse().unwrap(), &Arc::new('a'));
        for packet in [&[][..], &[0x45; 19], &[0x65; 39], &[0x15; 60]] {
            assert!(table.lookup_packet(packet, AddrField::Source).is_none());
        }
        assert!(table.lookup_packet(&[0x45; 20], AddrField::Destination).is_some());
    }
}
