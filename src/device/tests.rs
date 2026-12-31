//! Two devices in one process, connected over the loopback interface.

use super::*;
use crate::config::MessageKind;
use crate::crypto::{new_private_key, public_key, random_below, random_fill};
use crate::hex;
use crate::log::Level;
use crate::tun::channel::{self, Host};
use std::net::UdpSocket;
use std::time::Instant;

const TIMEOUT: Duration = Duration::from_secs(8);

const OBFUSCATED: &str = "jc=5\njmin=50\njmax=100\ns1=15\ns2=18\ns3=20\ns4=25\nh1=123456-123500\n\
    h2=67543-67550\nh3=123123-123200\nh4=32345-32350\ni1=<b 0xf6ab><t><r 10>\ni2=<rc 7><rd 7>\n\
    header_protection_key=5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c\n\
    random_trailers=1\n";

struct Side {
    device: Arc<Device>,
    host: Host,
    private: Key,
    ip: [u8; 4],
}

struct Pair([Side; 2]);

impl Drop for Side {
    fn drop(&mut self) {
        self.device.close();
    }
}

fn ip_packet(from: [u8; 4], to: [u8; 4], size: usize) -> Vec<u8> {
    let mut packet = vec![0; size];
    random_fill(&mut packet);
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    packet[12..16].copy_from_slice(&from);
    packet[16..20].copy_from_slice(&to);
    packet
}

impl Side {
    fn new(n: u8) -> Self {
        let (tun, host) = channel::new();
        let level =
            if std::env::var_os("AWG_TEST_LOG").is_some() { Level::Verbose } else { Level::Silent };
        let device = Device::new(Box::new(tun), Log::new(level, format!("dev{n}: "))).unwrap();
        Self { device, host, private: new_private_key(), ip: [10, 0, 0, n] }
    }

    fn port(&self) -> u16 {
        self.device.net.read().unwrap().port
    }

    fn set(&self, text: &str) {
        self.device.set(text).unwrap();
    }

    fn peer(&self) -> Arc<Peer> {
        self.device.all_peers().pop().expect("a peer")
    }

    fn receive(&self) -> Option<Vec<u8>> {
        self.host.receive(TIMEOUT)
    }
}

impl Pair {
    /// Both sides are up; side 0 knows where side 1 is.
    fn new(first: &str, second: &str) -> Self {
        let pair = Self([Side::new(1), Side::new(2)]);
        for (i, extra) in [first, second].into_iter().enumerate() {
            let (side, other) = (&pair.0[i], &pair.0[1 - i]);
            let [a, b, c, d] = other.ip;
            side.set(&format!(
                "private_key={}\n{extra}public_key={}\nallowed_ip={a}.{b}.{c}.{d}/32\n",
                hex::encode(&side.private),
                hex::encode(&public_key(&other.private)),
            ));
            side.device.up().unwrap();
        }
        pair.0[0].set(&format!("{}endpoint=127.0.0.1:{}\n", pair.peer_line(0), pair.0[1].port()));
        pair
    }

    fn peer_line(&self, side: usize) -> String {
        format!("public_key={}\n", hex::encode(&public_key(&self.0[1 - side].private)))
    }

    /// Whether a packet from `from` gets to the other side, maybe after older ones.
    fn ping(&self, from: usize) -> bool {
        let (from, to) = (&self.0[from], &self.0[1 - from]);
        let packet = ip_packet(from.ip, to.ip, 20 + random_below(1300) as usize);
        from.host.send(packet.clone());
        std::iter::from_fn(|| to.receive()).any(|received| received == packet)
    }
}

fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < TIMEOUT, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn ping_both_ways() {
    for extra in ["", OBFUSCATED, "content_padding_addition=1-40\ndisable_cookies=1\n"] {
        let pair = Pair::new(extra, extra);
        assert!(pair.ping(0) && pair.ping(1), "{extra}");
        let status = pair.0[1].device.get();
        assert!(status.contains(&format!("endpoint=127.0.0.1:{}\n", pair.0[0].port())), "{status}");
        assert!(!status.contains("last_handshake_time_sec=0\n"));
        let (tx, rx) = (&pair.0[0].peer().tx_bytes, &pair.0[0].peer().rx_bytes);
        assert!(tx.load(Ordering::Relaxed) > 0 && rx.load(Ordering::Relaxed) > 0);
    }
}

#[test]
fn different_parameters_do_not_connect() {
    let other_key = OBFUSCATED.replace("key=5c", "key=5d");
    let pair = Pair::new(OBFUSCATED, &other_key);
    pair.0[0].host.send(ip_packet(pair.0[0].ip, pair.0[1].ip, 100));
    assert!(pair.0[1].host.receive(Duration::from_secs(1)).is_none());
    assert_eq!(pair.0[1].peer().last_handshake.load(Ordering::Relaxed), 0);
    // The same pair with the right key: the key was the reason.
    pair.0[1].set(OBFUSCATED);
    assert!(pair.0[1].receive().is_some(), "the retry goes through");
}

#[test]
fn a_bulk_transfer_keeps_the_order() {
    const PACKETS: usize = 20_000;
    let pair = Pair::new(OBFUSCATED, OBFUSCATED);
    assert!(pair.ping(0));
    let [from, to] = &pair.0;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for n in 0..PACKETS {
                let mut packet = ip_packet(from.ip, to.ip, 1000);
                packet[20..28].copy_from_slice(&n.to_be_bytes());
                from.host.send(packet);
                // The kernel may drop datagrams when the receiver is slower.
                if n % 500 == 499 {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let mut last = None;
        let mut count = 0;
        while last != Some(PACKETS - 1) {
            let Some(packet) = to.host.receive(Duration::from_secs(2)) else { break };
            let n = usize::from_be_bytes(packet[20..28].try_into().unwrap());
            assert!(last.is_none_or(|last| last < n), "{n} after {last:?}");
            last = Some(n);
            count += 1;
        }
        assert!(count > PACKETS * 9 / 10, "{count} of {PACKETS} arrived");
    });
}

#[test]
fn only_allowed_sources() {
    let pair = Pair::new("", "");
    assert!(pair.ping(0));
    let [from, to] = &pair.0;
    from.host.send(ip_packet([10, 9, 9, 9], to.ip, 100));
    let honest = ip_packet(from.ip, to.ip, 100);
    from.host.send(honest.clone());
    assert_eq!(to.receive(), Some(honest));
}

#[test]
fn sessions_are_renewed() {
    let fast = "rekey_after_time=1\nrekey_timeout=1\n";
    let pair = Pair::new(fast, fast);
    assert!(pair.ping(0));
    let handshake = || pair.0[0].peer().last_handshake.load(Ordering::Relaxed);
    let first = handshake();
    let start = Instant::now();
    while handshake() == first && start.elapsed() < TIMEOUT {
        assert!(pair.ping(0) && pair.ping(1), "no packet is lost meanwhile");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_ne!(handshake(), first);
    assert!(start.elapsed() > Duration::from_millis(500));
    assert!(pair.ping(0) && pair.ping(1));
}

#[test]
fn lost_sessions_come_back() {
    let fast = "keepalive_timeout=1\nrekey_timeout=1\n";
    let pair = Pair::new(fast, fast);
    assert!(pair.ping(0));
    // Side 1 forgets everything, side 0 learns it from the silence.
    pair.0[1].device.down();
    pair.0[1].device.up().unwrap();
    // The port must stay for this.
    pair.0[0].host.send(ip_packet(pair.0[0].ip, pair.0[1].ip, 100));
    let first = pair.0[0].peer().last_handshake.load(Ordering::Relaxed);
    wait_for("a new handshake", || {
        pair.0[0].peer().last_handshake.load(Ordering::Relaxed) != first
    });
    assert!(pair.ping(0) && pair.ping(1));
}

#[test]
fn persistent_keepalive_opens_the_session() {
    let pair = Pair::new("", "");
    pair.0[0].set(&format!("{}persistent_keepalive_interval=1\n", pair.peer_line(0)));
    let received = || pair.0[1].peer().rx_bytes.load(Ordering::Relaxed);
    wait_for("the first keepalive", || received() > 148);
    let first = received();
    wait_for("the next keepalives", || received() >= first + 64);
    assert!(pair.0[1].host.receive(Duration::ZERO).is_none(), "keepalives are not for the system");
}

#[test]
fn a_peer_moves() {
    let pair = Pair::new("", "");
    assert!(pair.ping(0) && pair.ping(1));
    let old = pair.0[0].port();
    pair.0[0].set("listen_port=0\n");
    assert_ne!(pair.0[0].port(), old);
    assert!(pair.ping(0), "from the new port");
    assert!(pair.ping(1), "to the new port");
}

#[test]
fn a_change_does_not_interrupt_other_peers() {
    let pair = Pair::new("", "");
    assert!(pair.ping(0));
    let handshake = pair.0[1].peer().last_handshake.load(Ordering::Relaxed);
    let peer = pair.0[1].peer();
    for n in 0..50 {
        pair.0[1].set(&format!(
            "listen_port={}\npublic_key={}\nallowed_ip=10.1.0.{n}/32\n",
            pair.0[1].port(),
            hex::encode(&public_key(&new_private_key())),
        ));
        assert!(pair.ping(0) && pair.ping(1));
    }
    assert_eq!(pair.0[1].device.all_peers().len(), 51);
    assert_eq!(peer.last_handshake.load(Ordering::Relaxed), handshake);
}

#[test]
fn a_wrong_request_changes_nothing() {
    let side = Side::new(1);
    side.set("jc=1\njmax=5\n");
    let before = side.device.get();
    let peer = format!("public_key={}\n", hex::encode(&public_key(&new_private_key())));
    for bad in [format!("jc=2\n{peer}allowed_ip=x\n"), "jc=2\njmin=6\n".into()] {
        assert_eq!(side.device.set(&bad).unwrap_err().errno, -libc::EINVAL);
        assert_eq!(side.device.get(), before);
    }
    let busy = UdpSocket::bind("0.0.0.0:0").unwrap();
    side.device.up().unwrap();
    let port = busy.local_addr().unwrap().port();
    let error = side.device.set(&format!("listen_port={port}\n")).unwrap_err();
    assert_eq!(error.errno, -libc::EADDRINUSE);
    side.set("listen_port=0\n");
    assert_ne!(side.port(), 0);
}

#[test]
fn removed_peers_are_freed() {
    let pair = Pair::new("", "");
    assert!(pair.ping(0) && pair.ping(1));
    let peers: Vec<_> = pair.0.iter().map(|side| Arc::downgrade(&side.peer())).collect();
    pair.0[0].set("replace_peers=true\n");
    pair.0[1].set(&format!("{}remove=true\n", pair.peer_line(1)));
    wait_for("nothing refers to the peers", || peers.iter().all(|p| p.strong_count() == 0));
    assert!(pair.0.iter().all(|side| side.device.index_table.is_empty()));
}

#[test]
fn a_new_private_key_cuts_the_sessions() {
    let pair = Pair::new("", "");
    assert!(pair.ping(0));
    let [a, b] = &pair.0;
    let own = hex::encode(&a.private);
    a.set(&format!("private_key={}\n", hex::encode(&new_private_key())));
    a.host.send(ip_packet(a.ip, b.ip, 100));
    assert!(b.host.receive(Duration::from_millis(500)).is_none());
    a.set(&format!("private_key={own}\n"));
    assert!(pair.ping(0));
    // A peer with our own key is ignored, and removed when the key becomes ours.
    a.set(&format!("public_key={}\n", hex::encode(&public_key(&a.private))));
    assert_eq!(a.device.all_peers().len(), 1);
    a.set(&format!("private_key={}\n", hex::encode(&b.private)));
    assert!(a.device.all_peers().is_empty());
}

#[test]
fn cookies_under_load() {
    let pair = Pair::new(OBFUSCATED, OBFUSCATED);
    pair.0[1].device.under_load_until.store(u64::MAX, Ordering::Relaxed);
    pair.0[0].set("rekey_timeout=1\n");
    // The first initiation gets a cookie, the second one brings it back.
    let start = Instant::now();
    assert!(pair.ping(0));
    assert!(start.elapsed() > Duration::from_millis(900), "there was no cookie");
}

#[test]
fn garbage_does_not_hurt() {
    let pair = Pair::new(OBFUSCATED, OBFUSCATED);
    assert!(pair.ping(0));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = ("127.0.0.1", pair.0[1].port());
    let config = pair.0[1].device.config();
    for n in 0..20_000 {
        let mut packet = vec![0; random_below(700) as usize];
        random_fill(&mut packet);
        // Every other one looks like a real message up to the cryptography.
        if n % 2 == 0 {
            let kind = [MessageKind::Initiation, MessageKind::Response, MessageKind::CookieReply]
                [n / 2 % 3];
            packet.resize([148, 92, 64][n / 2 % 3], 1);
            packet[..4].copy_from_slice(&config.header(kind).pick().to_le_bytes());
            packet = crate::packet::wrap(&config, kind, &packet, 0);
        }
        socket.send_to(&packet, to).unwrap();
    }
    assert!(pair.ping(0) && pair.ping(1));
}

#[test]
fn up_and_down_at_any_moment() {
    let pair = Pair::new("", "");
    for (i, side) in pair.0.iter().enumerate() {
        side.set(&format!("{}persistent_keepalive_interval=1\n", pair.peer_line(i)));
    }
    std::thread::scope(|scope| {
        for side in &pair.0 {
            scope.spawn(|| {
                for _ in 0..100 {
                    side.device.up().unwrap();
                    std::thread::sleep(Duration::from_micros(u64::from(random_below(500))));
                    side.device.down();
                    side.host.send(ip_packet(side.ip, [10, 0, 0, 1], 60));
                }
            });
        }
    });
    assert!(pair.0.iter().all(|side| side.device.index_table.is_empty()));
}

#[test]
fn changes_during_traffic() {
    let pair = Pair::new("", "");
    assert!(pair.ping(0));
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        for i in 0..2 {
            let (pair, done) = (&pair, &done);
            scope.spawn(move || {
                let (from, to) = (&pair.0[i], &pair.0[1 - i]);
                while !done.load(Ordering::Relaxed) {
                    for _ in 0..50 {
                        from.host.send(ip_packet(from.ip, to.ip, 500));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
        }
        let port = pair.0[1].port();
        for n in 0..100 {
            pair.0[0].set("listen_port=0\n");
            pair.0[1].set(&format!("listen_port=0\nlisten_port={port}\ns4={}\n", n % 2 * 30));
            pair.0[0].set(&format!("s4={}\n", n % 2 * 30));
            pair.0[0].device.send_keepalives();
        }
        done.store(true, Ordering::Relaxed);
    });
    for side in &pair.0 {
        while side.host.receive(Duration::from_millis(100)).is_some() {}
    }
    assert!(pair.ping(0) && pair.ping(1));
}

#[test]
fn a_lost_interface_is_reported() {
    let side = Side::new(1);
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| side.device.wait_until_failed());
        std::thread::sleep(Duration::from_millis(20));
        assert!(!waiter.is_finished());
        side.device.tun.close();
    });
}

/// Everything somebody with the keys of a peer can send: broken handshakes with
/// right MACs, sealed nonsense, wrong counters, old packets.
struct Attacker<'a> {
    pair: &'a Pair,
    socket: UdpSocket,
    old: Vec<Vec<u8>>,
    /// A counter near the end is the last one of its session, so these come late.
    may_end_sessions: bool,
}

fn change_some_bytes(message: &mut [u8], from: usize) {
    for _ in 0..random_below(4) {
        let at = from + random_below((message.len() - from) as u32) as usize;
        message[at] = random_below(256) as u8;
    }
}

impl Attacker<'_> {
    fn send(&mut self, packet: Vec<u8>) {
        // Too large ones are refused by the system.
        let _ = self.socket.send_to(&packet, ("127.0.0.1", self.pair.0[1].port()));
        self.old.push(packet);
        if self.old.len() > 1000 {
            self.old.swap_remove(random_below(1000) as usize);
        }
    }

    fn handshake(&self) -> Vec<u8> {
        let [from, to] = &self.pair.0;
        let config = to.device.config();
        let public = public_key(&to.private);
        let index = to.peer().current_keypair().map_or(0, |keypair| keypair.local_index);
        let (kind, mut message) = match random_below(4) {
            0 => {
                let mut message = vec![0; 92];
                random_fill(&mut message);
                message[8..12].copy_from_slice(&index.to_le_bytes());
                (MessageKind::Response, message)
            }
            1 => {
                let mut message = vec![0; 64];
                random_fill(&mut message);
                message[4..8].copy_from_slice(&index.to_le_bytes());
                (MessageKind::CookieReply, message)
            }
            _ => {
                let mut handshake =
                    crate::noise::Handshake::new(&from.device.own().identity, public);
                let initiation = handshake
                    .create_initiation(&from.device.own().identity, |_| random_below(u32::MAX));
                (MessageKind::Initiation, initiation.unwrap().to_bytes(0).to_vec())
            }
        };
        message[..4].copy_from_slice(&config.header(kind).pick().to_le_bytes());
        change_some_bytes(&mut message, 4);
        if random_below(16) == 0 {
            // A point of low order.
            message[8..40].fill(0);
        }
        if kind != MessageKind::CookieReply && random_below(8) > 0 {
            crate::cookie::CookieGenerator::new(&public).add_macs(&mut message, Instant::now());
        }
        crate::packet::wrap(&config, kind, &message, random_below(300) as usize)
    }

    fn transport(&self) -> Option<Vec<u8>> {
        let [from, to] = &self.pair.0;
        let keypair = from.peer().current_keypair()?;
        let mut content = ip_packet(from.ip, to.ip, 20 + random_below(1380) as usize);
        // Of the kernel's interest: the protocol, the checksums, TCP with options.
        content[9] = [6, 17, 1][random_below(3) as usize];
        content[6..8].fill(0);
        match random_below(4) {
            0 => content.truncate(random_below(60) as usize),
            1 => change_some_bytes(&mut content, 0),
            2 => content[2..4].copy_from_slice(&(random_below(1 << 16) as u16).to_be_bytes()),
            _ => {}
        }
        let config = to.device.config();
        let headroom = crate::packet::headroom(&config);
        let mut packet =
            crate::packet::OutPacket::new([vec![0; headroom], content].concat(), headroom);
        let next = keypair.send_counter.fetch_add(1, Ordering::Relaxed);
        packet.counter = match random_below(200) {
            0 if self.may_end_sessions => u64::MAX - u64::from(random_below(1 << 14)),
            1..20 => next.saturating_sub(u64::from(random_below(10_000))),
            _ => next,
        };
        let window = packet.wire_size(&config) + random_below(200) as usize;
        packet.seal(&config, &keypair, window, 1420);
        Some(packet.buf)
    }

    fn attack(&mut self) {
        let packet = match random_below(10) {
            0 => {
                let mut packet = vec![0; random_below(1500) as usize];
                random_fill(&mut packet);
                Some(packet)
            }
            1 if !self.old.is_empty() => {
                let mut packet = self.old[random_below(self.old.len() as u32) as usize].clone();
                if !packet.is_empty() && random_below(2) == 0 {
                    change_some_bytes(&mut packet, 0);
                    packet.truncate(random_below(packet.len() as u32 + 1) as usize);
                }
                Some(packet)
            }
            2..5 => Some(self.handshake()),
            _ => self.transport(),
        };
        if let Some(packet) = packet {
            self.send(packet);
        }
    }
}

/// Longer with `mise run fuzz`.
#[test]
fn a_malicious_peer() {
    const PACKETS: usize = 20_000;
    static PANICS: AtomicUsize = AtomicUsize::new(0);
    let show = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Not the threads of the tests, which have their names.
        let current = std::thread::current();
        let name = current.name().unwrap_or_default();
        if name.starts_with("udp-")
            || ["crypto", "handshake", "timers", "tun-reader"].contains(&name)
        {
            PANICS.fetch_add(1, Ordering::SeqCst);
        }
        show(info);
    }));
    let seconds = std::env::var("AWG_FUZZ_SECONDS").map_or(3, |text| text.parse().unwrap());
    let fast = "rekey_timeout=1\nkeepalive_timeout=1\nrekey_after_time=3\nreject_after_time=6\n";
    let parameters = [fast.to_owned(), format!("{OBFUSCATED}{fast}")];
    let start = Instant::now();
    let mut sent = 0;
    let mut delivered = 0;
    for parameters in parameters.iter().cycle() {
        if start.elapsed() > Duration::from_secs(seconds) && sent >= 2 * PACKETS {
            break;
        }
        let pair = &Pair::new(parameters, parameters);
        assert!(pair.ping(0));
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut attacker = Attacker { pair, socket, old: Vec::new(), may_end_sessions: false };
        let [from, to] = &pair.0;
        for n in 0..PACKETS {
            attacker.may_end_sessions = n > PACKETS * 9 / 10;
            attacker.attack();
            sent += 1;
            if n % 50 == 0 {
                std::thread::sleep(Duration::from_millis(1));
                while let Some(packet) = to.host.receive(Duration::ZERO) {
                    // Whatever gets out is a whole packet from its owner.
                    let size = u16::from_be_bytes([packet[2], packet[3]]);
                    assert_eq!((packet[0] >> 4, usize::from(size)), (4, packet.len()));
                    assert_eq!(packet[12..16], from.ip);
                    delivered += 1;
                }
            }
            if n % 5000 == 0 {
                let until = if random_below(2) == 0 { u64::MAX } else { 0 };
                to.device.under_load_until.store(until, Ordering::Relaxed);
                to.device.send_initiation(&to.peer(), false);
            }
        }
        to.device.under_load_until.store(0, Ordering::Relaxed);
        from.device.send_initiation(&from.peer(), false);
        let works = || pair.ping(0) && pair.ping(1);
        assert!(works() || works(), "no traffic after the attack");
        assert_eq!(PANICS.load(Ordering::SeqCst), 0);
    }
    assert!(delivered > sent / 20, "{delivered} of {sent} were let through: no real attack");
    println!("{sent} packets sent, {delivered} let through");
}
