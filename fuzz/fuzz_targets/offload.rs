//! Packets of a peer on their way to the interface: merged and split again
//! they must be the same ones.
#![no_main]

use amneziawg::offload::{MAX_HEAD, VNET_HEADER_SIZE, coalesce, split};
use libfuzzer_sys::fuzz_target;

const TCP: u8 = 6;

fn sum(data: &[u8]) -> u32 {
    let mut sum = 0_u32;
    for pair in data.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    sum
}

/// A packet of one of a few flows, from the first bytes of the input.
fn packet(control: &[u8; 8], fill: u8) -> Vec<u8> {
    let [kind, seq, size, change_at, change, options, flags, small] = *control;
    let is_v6 = kind & 1 != 0;
    let is_tcp = kind & 2 != 0;
    let ip = if is_v6 { 40 } else { 20 };
    let headers = if is_tcp { 20 + usize::from(options % 4) * 4 } else { 8 };
    let payload = usize::from(size) * if small & 1 == 0 { 100 } else { 1 };
    let mut packet = vec![fill; ip + headers + payload];
    packet[..ip].fill(0);
    let whole = packet.len() as u16;
    if is_v6 {
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(whole - 40).to_be_bytes());
        packet[6..8].copy_from_slice(&[if is_tcp { TCP } else { 17 }, 64]);
    } else {
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&whole.to_be_bytes());
        packet[8..10].copy_from_slice(&[64, if is_tcp { TCP } else { 17 }]);
    }
    let transport = &mut packet[ip..];
    transport[..4].copy_from_slice(&[0, kind >> 2 & 1, 0, 9]);
    if is_tcp {
        // Next to each other when the sizes are equal, also over the wrap.
        let seq = (u32::from(seq) * payload as u32).wrapping_sub(3000);
        transport[4..8].copy_from_slice(&seq.to_be_bytes());
        transport[8..12].fill(0);
        transport[12] = (headers as u8 / 4) << 4;
        transport[13] = if flags & 7 == 7 { flags } else { 0x10 | (flags & 8) };
    } else {
        transport[4..6].copy_from_slice(&(whole - ip as u16).to_be_bytes());
    }
    if kind & 0x80 != 0 {
        packet[usize::from(change_at) % (ip + headers)] ^= change;
    }
    if kind & 0x40 == 0 {
        let at = ip + if is_tcp { 16 } else { 6 };
        packet[at..at + 2].fill(0);
        let addresses = if is_v6 { 8..40 } else { 12..20 };
        let pseudo = if is_tcp { TCP.into() } else { 17 } + (packet.len() - ip) as u32;
        let pseudo = pseudo + sum(&packet[addresses]) + sum(&packet[ip..]);
        let checksum = !(sum(&pseudo.to_be_bytes()) as u16);
        packet[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
    }
    packet
}

/// Without what a merge may change: the identification or the flow label with the
/// checksum of IP, where the PSH flag is, and how zero is written as a checksum.
fn essence(packet: &[u8]) -> Vec<u8> {
    let mut packet = packet.to_vec();
    let ip = if packet[0] >> 4 == 6 {
        packet[1] &= 0xf0;
        packet[2..4].fill(0);
        40
    } else {
        packet[4..6].fill(0);
        packet[6] &= 0xe0;
        packet[10..12].fill(0);
        20
    };
    let is_tcp = packet[if ip == 40 { 6 } else { 9 }] == TCP;
    if is_tcp {
        packet[ip + 13] &= !8;
        // Without the URG flag, and with it nothing is merged, this means nothing.
        packet[ip + 18..ip + 20].fill(0);
    }
    let at = ip + if is_tcp { 16 } else { 6 };
    packet[at..at + 2].fill(0);
    packet
}

fuzz_target!(|data: &[u8]| {
    let (controls, _) = data.as_chunks::<8>();
    let packets: Vec<Vec<u8>> =
        controls.iter().take(128).enumerate().map(|(i, c)| packet(c, i as u8)).collect();
    let slices: Vec<&[u8]> = packets.iter().map(|packet| &packet[..]).collect();
    for with_udp in [false, true] {
        let mut merged = Vec::new();
        let mut single = Vec::new();
        for group in coalesce(&slices, with_udp) {
            let mut head = [0; MAX_HEAD];
            let mut written: Vec<u8> = group.parts(&mut head).flatten().copied().collect();
            assert!(written.len() <= VNET_HEADER_SIZE + 65535);
            if written[..VNET_HEADER_SIZE] == [0; VNET_HEADER_SIZE] {
                single.push(written.split_off(VNET_HEADER_SIZE));
            } else {
                split(&mut written, 0, &mut merged).unwrap();
            }
        }
        assert_eq!(merged.len() + single.len(), packets.len());
        // What was not merged is untouched, and the rest is the same packets.
        let mut before: Vec<&Vec<u8>> = packets.iter().collect();
        for packet in &single {
            let at = before.iter().position(|p| *p == packet).expect("a changed packet");
            before.swap_remove(at);
        }
        let mut before: Vec<_> = before.into_iter().map(|p| essence(p)).collect();
        let mut after: Vec<_> = merged.iter().map(|p| essence(p)).collect();
        before.sort();
        after.sort();
        assert!(before == after, "merged packets differ");
    }
});
