//! Large packets between the system and the interface: the kernel hands over
//! many segments as one packet with a `virtio_net_hdr` in front, and takes them
//! back the same way.

use std::io;

/// Size of `virtio_net_hdr`.
pub const VNET_HEADER_SIZE: usize = 10;
/// Free capacity behind a packet, for the padding and the tag.
const TAILROOM: usize = 64;
const MAX_PACKET: usize = 65535;
/// The limit of the kernel for UDP.
const MAX_UDP_SEGMENTS: usize = 64;

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const UDP_HEADER: usize = 8;
const TCP_FLAGS: usize = 13;
const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const TCP: u8 = libc::IPPROTO_TCP as u8;
const UDP: u8 = libc::IPPROTO_UDP as u8;
const TCP_CHECKSUM: usize = 16;
const UDP_CHECKSUM: usize = 6;

const NEEDS_CHECKSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const GSO_UDP_L4: u8 = 5;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct VnetHeader {
    flags: u8,
    gso_type: u8,
    header_size: u16,
    segment_size: u16,
    checksum_start: u16,
    checksum_offset: u16,
}

impl VnetHeader {
    fn parse(bytes: &[u8; VNET_HEADER_SIZE]) -> Self {
        let field = |at: usize| u16::from_ne_bytes([bytes[at], bytes[at + 1]]);
        Self {
            flags: bytes[0],
            gso_type: bytes[1],
            header_size: field(2),
            segment_size: field(4),
            checksum_start: field(6),
            checksum_offset: field(8),
        }
    }

    fn to_bytes(self) -> [u8; VNET_HEADER_SIZE] {
        let mut bytes = [0; VNET_HEADER_SIZE];
        (bytes[0], bytes[1]) = (self.flags, self.gso_type);
        let fields =
            [self.header_size, self.segment_size, self.checksum_start, self.checksum_offset];
        for (out, field) in bytes[2..].as_chunks_mut::<2>().0.iter_mut().zip(fields) {
            *out = field.to_ne_bytes();
        }
        bytes
    }
}

fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    sum as u16
}

/// The Internet checksum before the final inversion.
fn checksum(data: &[u8], initial: u64) -> u16 {
    // The sum does not depend on the byte order, except for that of its own bytes.
    let (words, rest) = data.as_chunks::<4>();
    let mut last = [0; 4];
    last[..rest.len()].copy_from_slice(rest);
    let word = |bytes: &[u8; 4]| u64::from(u32::from_ne_bytes(*bytes));
    let sum = words.iter().map(word).sum::<u64>() + word(&last);
    fold(u64::from(u16::from_be(fold(sum))) + initial)
}

/// `addresses` are the source and the destination.
fn pseudo_header(protocol: u8, addresses: &[u8], size: usize) -> u64 {
    u64::from(checksum(addresses, 0)) + u64::from(protocol) + size as u64
}

fn addresses(packet: &[u8]) -> &[u8] {
    if packet[0] >> 4 == 6 { &packet[8..40] } else { &packet[12..20] }
}

fn get_u16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

fn get_u32(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(data[at..at + 4].try_into().expect("4 bytes"))
}

fn put_u16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_be_bytes());
}

/// Sets the length fields of the IP header and the checksum of IPv4.
fn set_ip_length(packet: &mut [u8], ip_header: usize, size: usize) {
    if packet[0] >> 4 == 6 {
        put_u16(packet, 4, (size - ip_header) as u16);
    } else {
        put_u16(packet, 2, size as u16);
        put_u16(packet, 10, 0);
        let sum = !checksum(&packet[..ip_header], 0);
        put_u16(packet, 10, sum);
    }
}

/// In UDP a checksum of zero means that there is none.
fn final_checksum(sum: u16, is_udp: bool) -> u16 {
    if is_udp && sum == 0xffff { 0xffff } else { !sum }
}

fn invalid(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.into())
}

/// Takes what was read from the interface and appends the packets in it, each
/// with `headroom` free bytes in front.
pub fn split(input: &mut [u8], headroom: usize, out: &mut Vec<Vec<u8>>) -> io::Result<()> {
    let (header, input) =
        input.split_first_chunk_mut().ok_or_else(|| invalid("no virtio_net_hdr"))?;
    let header = VnetHeader::parse(header);
    let start = usize::from(header.checksum_start);
    let checksum_at = start + usize::from(header.checksum_offset);
    let is_udp = usize::from(header.checksum_offset) == UDP_CHECKSUM;
    let new_packet = |size| {
        let mut packet = Vec::with_capacity(headroom + size + TAILROOM);
        packet.resize(headroom, 0);
        packet
    };

    if header.gso_type == GSO_NONE {
        if header.flags & NEEDS_CHECKSUM != 0 {
            if checksum_at + 2 > input.len() {
                return Err(invalid("the checksum is outside of the packet"));
            }
            // The field holds the sum of the pseudo header.
            let sum = checksum(&input[start..], 0);
            put_u16(input, checksum_at, final_checksum(sum, is_udp));
        }
        let mut packet = new_packet(input.len());
        packet.extend_from_slice(input);
        out.push(packet);
        return Ok(());
    }

    let version = input.first().map_or(0, |first| first >> 4);
    let (protocol, transport_header) = match (version, header.gso_type) {
        (4, GSO_TCPV4) | (6, GSO_TCPV6) => {
            let field = input.get(start + 12).ok_or_else(|| invalid("no TCP header"))?;
            (TCP, usize::from(field >> 4) * 4)
        }
        (4 | 6, GSO_UDP_L4) => (UDP, UDP_HEADER),
        (_, gso_type) => {
            return Err(invalid(format!("GSO type {gso_type} in a packet of IPv{version}")));
        }
    };
    let least_start = if version == 6 { IPV6_HEADER } else { IPV4_HEADER };
    let (least_transport, checksum_offset) =
        if protocol == TCP { (20, TCP_CHECKSUM) } else { (UDP_HEADER, UDP_CHECKSUM) };
    // `header_size` of the kernel may cover the first segment when it forwards.
    let headers = start + transport_header;
    let segment = usize::from(header.segment_size);
    if start < least_start
        || transport_header < least_transport
        || usize::from(header.checksum_offset) != checksum_offset
        || headers > input.len()
        || segment == 0
    {
        return Err(invalid("wrong sizes in virtio_net_hdr"));
    }

    put_u16(input, checksum_at, 0);
    let (headers, payload) = input.split_at(headers);
    let count = payload.len().div_ceil(segment);
    for (i, part) in payload.chunks(segment).enumerate() {
        let size = headers.len() + part.len();
        let mut buf = new_packet(size);
        buf.extend_from_slice(headers);
        buf.extend_from_slice(part);
        let packet = &mut buf[headroom..];
        if version == 4 {
            put_u16(packet, 4, get_u16(headers, 4).wrapping_add(i as u16));
        }
        set_ip_length(packet, start, size);
        if protocol == TCP {
            let seq = get_u32(headers, start + 4).wrapping_add((i * segment) as u32);
            packet[start + 4..start + 8].copy_from_slice(&seq.to_be_bytes());
            if i + 1 != count {
                packet[start + TCP_FLAGS] &= !(FIN | PSH);
            }
        } else {
            put_u16(packet, start + 4, (size - start) as u16);
        }
        let pseudo = pseudo_header(protocol, addresses(headers), size - start);
        let sum = checksum(&packet[start..], pseudo);
        put_u16(packet, checksum_at, final_checksum(sum, protocol == UDP));
        out.push(buf);
    }
    Ok(())
}

/// Where a packet may join a group.
enum Place {
    Before,
    After,
}

/// One packet, or several of one flow that go to the system as a single one.
pub struct Group<'a> {
    /// The packet whose headers are used.
    first: &'a [u8],
    /// Of a packet that can be merged.
    flow: Option<Flow>,
    /// Empty while there is only one packet.
    payloads: Vec<&'a [u8]>,
    payload_size: usize,
    /// Payload of every packet but the last, which may be shorter.
    segment: usize,
    /// Whether the checksum of the only packet is right, once that is known.
    is_valid: Option<bool>,
}

#[derive(Clone, Copy)]
struct Flow {
    protocol: u8,
    ip_header: usize,
    /// Of IP and TCP or UDP together.
    headers: usize,
    /// Of TCP.
    seq: u32,
    push: bool,
}

/// The largest headers of a merged packet.
pub const MAX_HEAD: usize = VNET_HEADER_SIZE + IPV6_HEADER + 60;

impl Flow {
    /// `None` for packets that are never merged.
    fn of(packet: &[u8], with_udp: bool) -> Option<Self> {
        if packet.len() > MAX_PACKET {
            return None;
        }
        let (ip_header, protocol) = match *packet {
            // No options and no fragments.
            [0x45, _, _, _, _, _, flags, offset, _, protocol, ..]
                if packet.len() >= IPV4_HEADER
                    && usize::from(get_u16(packet, 2)) == packet.len()
                    && flags & 0x3f == 0
                    && offset == 0 =>
            {
                (IPV4_HEADER, protocol)
            }
            [first, _, _, _, _, _, protocol, ..]
                if first >> 4 == 6
                    && packet.len() >= IPV6_HEADER
                    && usize::from(get_u16(packet, 4)) == packet.len() - IPV6_HEADER =>
            {
                (IPV6_HEADER, protocol)
            }
            _ => return None,
        };
        let transport = &packet[ip_header..];
        let mut flow = Self { protocol, ip_header, headers: ip_header, seq: 0, push: false };
        if protocol == TCP && transport.len() >= 20 {
            let size = usize::from(transport[12] >> 4) * 4;
            let flags = transport[TCP_FLAGS];
            if size < 20 || flags & !PSH != ACK {
                return None;
            }
            flow.headers += size;
            flow.seq = get_u32(transport, 4);
            flow.push = flags & PSH != 0;
        } else if protocol == UDP && with_udp {
            // The system drops a datagram with a wrong length; merged it would be repaired.
            if transport.len() < UDP_HEADER || usize::from(get_u16(transport, 4)) != transport.len()
            {
                return None;
            }
            flow.headers += UDP_HEADER;
        } else {
            return None;
        }
        // Without a payload there is nothing to merge.
        (packet.len() > flow.headers).then_some(flow)
    }

    fn is_valid(&self, packet: &[u8]) -> bool {
        let transport = &packet[self.ip_header..];
        let pseudo = pseudo_header(self.protocol, addresses(packet), transport.len());
        checksum(transport, pseudo) == 0xffff
    }
}

/// Fields of the IP header that must be equal in a merged packet.
fn same_ip_fields(a: &[u8], b: &[u8]) -> bool {
    if a[0] >> 4 == 6 {
        // Traffic class, hop limit.
        a[0] == b[0] && a[1] >> 4 == b[1] >> 4 && a[7] == b[7]
    } else {
        // Type of service, the flags, time to live.
        a[1] == b[1] && a[6] >> 5 == b[6] >> 5 && a[8] == b[8]
    }
}

impl<'a> Group<'a> {
    fn new(packet: &'a [u8], flow: Option<Flow>) -> Self {
        let payload_size = flow.map_or(0, |flow| packet.len() - flow.headers);
        Self {
            first: packet,
            flow,
            payloads: Vec::new(),
            payload_size,
            segment: payload_size,
            is_valid: None,
        }
    }

    fn is_same_flow(&self, packet: &[u8], flow: &Flow) -> bool {
        let Some(own) = &self.flow else { return false };
        let ip = flow.ip_header;
        own.protocol == flow.protocol
            && own.ip_header == ip
            && addresses(self.first) == addresses(packet)
            && self.first[ip..ip + 4] == packet[ip..ip + 4]
            // Other acknowledgements must reach the system one by one.
            && (flow.protocol == UDP || self.first[ip + 8..ip + 12] == packet[ip + 8..ip + 12])
    }

    fn place_for(&self, packet: &[u8], flow: &Flow) -> Option<Place> {
        let own = self.flow.as_ref()?;
        let size = packet.len() - flow.headers;
        let ends_short = !self.payload_size.is_multiple_of(self.segment);
        if own.headers != flow.headers
            || !same_ip_fields(self.first, packet)
            || self.first.len().max(packet.len()).max(flow.headers + self.payload_size + size)
                > MAX_PACKET
        {
            return None;
        }
        if flow.protocol == UDP {
            let has_place =
                !ends_short && size <= self.segment && self.payloads.len() < MAX_UDP_SEGMENTS;
            return has_place.then_some(Place::After);
        }
        let options = flow.ip_header + 20..flow.headers;
        // Unlike the original, but like the kernel: a change of the window must get through.
        let window = flow.ip_header + 14..flow.ip_header + 16;
        if self.first[options.clone()] != packet[options]
            || self.first[window.clone()] != packet[window]
        {
            return None;
        }
        if flow.seq == own.seq.wrapping_add(self.payload_size as u32) {
            // The flag and the short segment are only allowed at the end.
            (!own.push && !ends_short && size <= self.segment).then_some(Place::After)
        } else if flow.seq.wrapping_add(size as u32) == own.seq {
            let fits = size == self.segment || size > self.segment && self.payloads.is_empty();
            (!flow.push && fits).then_some(Place::Before)
        } else {
            None
        }
    }

    fn is_valid(&mut self) -> bool {
        let Some(flow) = &self.flow else { return false };
        // Merged packets were checked before.
        *self.is_valid.get_or_insert_with(|| flow.is_valid(self.first))
    }

    fn merge(&mut self, packet: &'a [u8], flow: &Flow, place: &Place) {
        let own = self.flow.as_mut().expect("only flows are merged");
        if self.payloads.is_empty() {
            self.payloads.push(&self.first[own.headers..]);
        }
        let payload = &packet[flow.headers..];
        match place {
            Place::Before => {
                self.payloads.insert(0, payload);
                self.first = packet;
                self.segment = payload.len();
                own.seq = flow.seq;
            }
            Place::After => {
                self.payloads.push(payload);
                own.push |= flow.push;
            }
        }
        self.payload_size += payload.len();
    }

    /// The parts to write to the interface in one call. `head` is space for the
    /// headers.
    pub fn parts<'b>(&'b self, head: &'b mut [u8; MAX_HEAD]) -> impl Iterator<Item = &'b [u8]> {
        let (size, payloads) = match &self.flow {
            Some(flow) if !self.payloads.is_empty() => {
                self.write_head(flow, head);
                (VNET_HEADER_SIZE + flow.headers, &self.payloads[..])
            }
            _ => {
                head[..VNET_HEADER_SIZE].fill(0);
                (VNET_HEADER_SIZE, std::slice::from_ref(&self.first))
            }
        };
        std::iter::once(&head[..size]).chain(payloads.iter().copied())
    }

    fn write_head(&self, flow: &Flow, head: &mut [u8; MAX_HEAD]) {
        let is_v6 = flow.ip_header == IPV6_HEADER;
        let (gso_type, checksum_offset) = match flow.protocol {
            UDP => (GSO_UDP_L4, UDP_CHECKSUM),
            _ if is_v6 => (GSO_TCPV6, TCP_CHECKSUM),
            _ => (GSO_TCPV4, TCP_CHECKSUM),
        };
        let header = VnetHeader {
            flags: NEEDS_CHECKSUM,
            gso_type,
            header_size: flow.headers as u16,
            segment_size: self.segment as u16,
            checksum_start: flow.ip_header as u16,
            checksum_offset: checksum_offset as u16,
        };
        let (vnet, rest) = head.split_at_mut(VNET_HEADER_SIZE);
        vnet.copy_from_slice(&header.to_bytes());
        let headers = &mut rest[..flow.headers];
        headers.copy_from_slice(&self.first[..flow.headers]);
        let size = flow.headers + self.payload_size;
        set_ip_length(headers, flow.ip_header, size);
        let transport_size = size - flow.ip_header;
        if flow.protocol == UDP {
            put_u16(headers, flow.ip_header + 4, transport_size as u16);
        } else if flow.push {
            headers[flow.ip_header + TCP_FLAGS] |= PSH;
        }
        // The kernel adds the rest of the checksum.
        let pseudo = fold(pseudo_header(flow.protocol, addresses(headers), transport_size));
        put_u16(headers, flow.ip_header + checksum_offset, pseudo);
    }
}

/// Merges what belongs together. Every packet ends up in exactly one group.
pub fn coalesce<'a>(packets: &[&'a [u8]], with_udp: bool) -> Vec<Group<'a>> {
    let mut groups: Vec<Group<'a>> = Vec::new();
    for packet in packets {
        if let Some(group) = join(&mut groups, packet, with_udp) {
            groups.push(group);
        }
    }
    groups
}

/// Returns a new group unless the packet joined one of `groups`.
fn join<'a>(groups: &mut [Group<'a>], packet: &'a [u8], with_udp: bool) -> Option<Group<'a>> {
    let Some(flow) = Flow::of(packet, with_udp) else {
        return Some(Group::new(packet, None));
    };
    let mut new = Group::new(packet, Some(flow));
    for group in groups.iter_mut().rev().filter(|group| group.is_same_flow(packet, &flow)) {
        // A merged packet gets a new checksum, so a wrong one must not get in.
        if let Some(place) = group.place_for(packet, &flow)
            && group.is_valid()
        {
            if new.is_valid() {
                group.merge(packet, &flow, &place);
                return None;
            }
            break;
        }
        if flow.protocol == UDP {
            // Datagrams must not overtake each other.
            break;
        }
    }
    Some(new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{random_below, random_fill};

    const FLAGS_ACK: u8 = ACK;

    /// A valid packet of one flow. `extra` is the size of the TCP options.
    fn packet(is_v6: bool, protocol: u8, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let ip = if is_v6 { IPV6_HEADER } else { IPV4_HEADER };
        let transport = if protocol == TCP { 32 } else { UDP_HEADER };
        let size = ip + transport + payload.len();
        let mut p = vec![0; ip + transport];
        if is_v6 {
            (p[0], p[6], p[7]) = (0x60, protocol, 64);
            (p[23], p[39]) = (1, 2);
        } else {
            (p[0], p[6], p[8], p[9]) = (0x45, 0x40, 64, protocol);
            p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        }
        p.extend_from_slice(payload);
        set_ip_length(&mut p, ip, size);
        p[ip..ip + 4].copy_from_slice(&[0x12, 0x34, 0, 80]);
        let checksum_at = ip + if protocol == TCP { TCP_CHECKSUM } else { UDP_CHECKSUM };
        if protocol == TCP {
            p[ip + 4..ip + 8].copy_from_slice(&seq.to_be_bytes());
            (p[ip + 12], p[ip + TCP_FLAGS]) = (0x80, flags);
        } else {
            put_u16(&mut p, ip + 4, (size - ip) as u16);
        }
        let sum = checksum(&p[ip..], pseudo_header(protocol, addresses(&p), size - ip));
        put_u16(&mut p, checksum_at, final_checksum(sum, protocol == UDP));
        p
    }

    fn payload(size: usize) -> Vec<u8> {
        let mut payload = vec![0; size];
        random_fill(&mut payload);
        payload
    }

    /// Packets in a row: every one but the last of 1000 bytes.
    fn run(is_v6: bool, protocol: u8, count: usize, last: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| {
                let is_last = i + 1 == count;
                let flags = if is_last { ACK | PSH } else { ACK };
                let size = if is_last { last } else { 1000 };
                let mut p = packet(is_v6, protocol, (i * 1000) as u32, flags, &payload(size));
                if !is_v6 {
                    put_u16(&mut p, 4, i as u16);
                    let size = p.len();
                    set_ip_length(&mut p, IPV4_HEADER, size);
                }
                p
            })
            .collect()
    }

    fn sizes(packets: &[Vec<u8>], with_udp: bool) -> Vec<usize> {
        let packets: Vec<&[u8]> = packets.iter().map(|p| &p[..]).collect();
        coalesce(&packets, with_udp).iter().map(|group| group.payloads.len().max(1)).collect()
    }

    /// What the system would send if it got the groups back.
    fn there_and_back(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let packets: Vec<&[u8]> = packets.iter().map(|p| &p[..]).collect();
        let mut out = Vec::new();
        for group in coalesce(&packets, true) {
            let mut head = [0; MAX_HEAD];
            let mut whole: Vec<u8> = group.parts(&mut head).flatten().copied().collect();
            split(&mut whole, 7, &mut out).unwrap();
        }
        out.into_iter().map(|p| p[7..].to_vec()).collect()
    }

    #[test]
    fn checksum_of_the_rfc() {
        // RFC 1071, section 3.
        assert_eq!(checksum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7], 0), 0xddf2);
        assert_eq!(checksum(&[0, 1, 0xf2, 3, 0xf4], 0), fold(1 + 0xf203 + 0xf400));
        assert_eq!(checksum(&[], 0x1_0001), 2);
    }

    #[test]
    fn merged_packets_split_into_the_same_ones() {
        for is_v6 in [false, true] {
            for protocol in [TCP, UDP] {
                for last in [1000, 999, 1] {
                    let packets = run(is_v6, protocol, 5, last);
                    assert_eq!(sizes(&packets, true), [5], "v6 {is_v6}, {protocol}, {last}");
                    assert_eq!(there_and_back(&packets), packets);
                }
            }
        }
    }

    fn run_sorted(mut packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        packets.sort_by_key(|p| get_u32(p, IPV6_HEADER + 4));
        packets
    }

    #[test]
    fn tcp_in_the_wrong_order() {
        let mut packets = run(true, TCP, 4, 1000);
        packets.swap(0, 1);
        // 1, then 0 before it, then 2 and 3 behind.
        assert_eq!(sizes(&packets, false), [4]);
        packets.swap(0, 1);
        packets.reverse();
        assert_eq!(sizes(&packets, false), [4]);
        assert_eq!(there_and_back(&packets), run_sorted(packets));
        let front = packet(true, TCP, 0, ACK | PSH, &payload(1000));
        let back = packet(true, TCP, 1000, ACK, &payload(1000));
        assert_eq!(sizes(&[back, front], false), [1, 1], "PSH is only for the end");
    }

    #[test]
    fn what_is_not_merged() {
        let tcp = |seq, flags, size| packet(false, TCP, seq, flags, &payload(size));
        let first = tcp(0, FLAGS_ACK, 100);
        let next = tcp(100, FLAGS_ACK, 100);
        assert_eq!(sizes(&[first.clone(), next.clone()], false), [2]);
        let change = |at: usize, value: u8| {
            let mut p = next.clone();
            p[at] = value;
            // Keep the checksums right: the change is the reason.
            let size = p.len();
            set_ip_length(&mut p, 20, size);
            put_u16(&mut p, 36, 0);
            let sum = checksum(&p[20..], pseudo_header(TCP, addresses(&p), size - 20));
            put_u16(&mut p, 36, !sum);
            p
        };
        assert_eq!(sizes(&[first.clone(), change(4, 9)], false), [2], "another ID is fine");
        for (what, second) in [
            ("gap", tcp(101, FLAGS_ACK, 100)),
            ("larger", tcp(100, FLAGS_ACK, 101)),
            ("empty", tcp(100, FLAGS_ACK, 0)),
            ("SYN", tcp(100, ACK | 2, 100)),
            ("FIN", tcp(100, ACK | FIN, 100)),
            ("type of service", change(1, 4)),
            ("may be fragmented", change(6, 0)),
            ("fragment", change(6, 0x20)),
            ("fragment offset", change(7, 1)),
            ("time to live", change(8, 63)),
            ("address", change(19, 3)),
            ("port", change(23, 81)),
            ("acknowledgement", change(31, 1)),
            ("options", change(45, 1)),
            ("UDP", packet(false, UDP, 0, 0, &payload(100))),
            ("IPv6", packet(true, TCP, 100, ACK, &payload(100))),
        ] {
            assert_eq!(sizes(&[first.clone(), second], true), [1, 1], "{what}");
        }
        let pushed = tcp(0, ACK | PSH, 100);
        assert_eq!(sizes(&[pushed, next.clone()], false), [1, 1], "behind PSH");
        let short = [first.clone(), tcp(100, ACK, 50), tcp(150, ACK, 50)];
        assert_eq!(sizes(&short, false), [2, 1], "behind a short one");
        let udp = run(false, UDP, 3, 1000);
        assert_eq!(sizes(&udp, false), [1, 1, 1], "the system cannot do UDP");
        assert_eq!(sizes(&run(false, UDP, 130, 1000), true), [64, 64, 2]);
        assert_eq!(sizes(&run(false, TCP, 130, 1000), true), [65, 65], "64 KB at most");
    }

    #[test]
    fn wrong_checksums_stay_wrong() {
        for protocol in [TCP, UDP] {
            for bad in 0..3 {
                let mut packets = run(false, protocol, 3, 1000);
                *packets[bad].last_mut().unwrap() ^= 1;
                let mut back = there_and_back(&packets);
                back.sort();
                packets.sort();
                assert_eq!(back, packets, "{protocol}, packet {bad}");
            }
        }
    }

    #[test]
    fn datagrams_keep_their_order() {
        let mut packets = run(false, UDP, 4, 1000);
        packets[1].truncate(500);
        let size = packets[1].len();
        packets[1] = packet(false, UDP, 0, 0, &packets[1][28..size]);
        *packets[2].last_mut().unwrap() ^= 1;
        assert_eq!(sizes(&packets, true), [2, 1, 1]);
        let back = there_and_back(&packets);
        assert!(back.iter().zip(&packets).all(|(a, b)| a[28..] == b[28..]));
    }

    #[test]
    fn a_change_of_the_window_gets_through() {
        let mut packets = run(true, TCP, 4, 1000);
        for packet in &mut packets[2..] {
            put_u16(packet, IPV6_HEADER + 14, 7);
            put_u16(packet, IPV6_HEADER + TCP_CHECKSUM, 0);
            let pseudo = pseudo_header(TCP, addresses(packet), packet.len() - IPV6_HEADER);
            let sum = checksum(&packet[IPV6_HEADER..], pseudo);
            put_u16(packet, IPV6_HEADER + TCP_CHECKSUM, final_checksum(sum, false));
        }
        assert_eq!(sizes(&packets, true), [2, 2]);
        assert_eq!(there_and_back(&packets), packets);
    }

    #[test]
    fn a_wrong_udp_length_is_not_repaired() {
        for is_v6 in [false, true] {
            let ip = if is_v6 { 40 } else { 20 };
            let mut packets = run(is_v6, UDP, 3, 100);
            assert_eq!(sizes(&packets, true), [3]);
            let packet = &mut packets[1];
            put_u16(packet, ip + 4, 50);
            put_u16(packet, ip + UDP_CHECKSUM, 0);
            let pseudo = pseudo_header(UDP, addresses(packet), packet.len() - ip);
            let sum = checksum(&packet[ip..], pseudo);
            put_u16(packet, ip + UDP_CHECKSUM, final_checksum(sum, true));
            // The one in the middle stays alone.
            assert_eq!(sizes(&packets, true), [2, 1]);
            assert_eq!(coalesce(&[&packets[1]], true)[0].first, packets[1]);
        }
    }

    #[test]
    fn a_checksum_left_to_us() {
        for protocol in [TCP, UDP] {
            let whole = packet(true, protocol, 1, ACK, &payload(77));
            let offset = if protocol == TCP { TCP_CHECKSUM } else { UDP_CHECKSUM };
            let mut partial = whole.clone();
            let pseudo = pseudo_header(protocol, addresses(&whole), whole.len() - 40);
            put_u16(&mut partial, 40 + offset, fold(pseudo));
            let header = VnetHeader {
                flags: NEEDS_CHECKSUM,
                checksum_start: 40,
                checksum_offset: offset as u16,
                ..VnetHeader::default()
            };
            let mut out = Vec::new();
            split(&mut [&header.to_bytes()[..], &partial].concat(), 0, &mut out).unwrap();
            assert_eq!(out, [whole]);
        }
    }

    #[test]
    fn garbage_from_the_interface() {
        let good = run(false, TCP, 3, 100);
        let packets: Vec<&[u8]> = good.iter().map(|p| &p[..]).collect();
        let mut head = [0; MAX_HEAD];
        let group = &coalesce(&packets, true)[0];
        let whole: Vec<u8> = group.parts(&mut head).flatten().copied().collect();
        for n in 0..50_000 {
            let mut bad = whole.clone();
            for _ in 0..1 + n % 3 {
                let at = random_below(60) as usize;
                bad[at] = random_below(256) as u8;
            }
            bad.truncate(random_below(whole.len() as u32 + 1) as usize);
            // Any result will do, but no panic.
            let _ = split(&mut bad, 0, &mut Vec::new());
            let packet = bad.get(VNET_HEADER_SIZE..).unwrap_or_default();
            let _ = coalesce(&[packet, packets[1], packet], true);
        }
    }
}
