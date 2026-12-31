//! Two devices with real interfaces, each in a network namespace of its own:
//! the TCP of the kernel talks through them.

mod common;

use amneziawg::crypto::{new_private_key, public_key, random_fill};
use amneziawg::device::Device;
use amneziawg::hex;
use amneziawg::log::{Level, Log};
use amneziawg::tun::{Event, LinuxTun, Tun};
use common::{in_namespace, run};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);
const OBFUSCATED: &str = "s1=15\ns2=18\ns3=20\ns4=25\nh1=123456-123500\nh2=67543-67550\n\
    h3=123123-123200\nh4=32345-32350\nrandom_trailers=1\n\
    header_protection_key=5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c\n";

type Task = Box<dyn FnOnce() + Send>;

/// A thread in its own network namespace, which lives as long as this.
struct Namespace {
    tasks: Option<Sender<Task>>,
    thread: Option<JoinHandle<()>>,
}

impl Namespace {
    fn new() -> Self {
        let (tasks, receiver) = channel::<Task>();
        let thread = std::thread::spawn(move || {
            // SAFETY: no pointers; only this thread moves.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            receiver.iter().for_each(|task| task());
        });
        Self { tasks: Some(tasks), thread: Some(thread) }
    }

    fn call<T: Send + 'static>(&self, task: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, result) = channel();
        let task = Box::new(move || sender.send(task()).unwrap());
        self.tasks.as_ref().unwrap().send(task).unwrap();
        result.recv().expect("the task has panicked")
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        self.tasks.take();
        let _ = self.thread.take().unwrap().join();
    }
}

struct Side {
    namespace: Namespace,
    device: Arc<Device>,
}

impl Drop for Side {
    fn drop(&mut self) {
        self.device.close();
    }
}

fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < TIMEOUT, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn port(device: &Device) -> u16 {
    let status = device.get();
    let line = status.lines().find_map(|line| line.strip_prefix("listen_port="));
    line.map_or(0, |port| port.parse().unwrap())
}

/// Side n has the addresses 10.7.0.n and fd07::n.
fn tunnel(parameters: &str) -> [Side; 2] {
    let keys = [new_private_key(), new_private_key()];
    let level =
        if std::env::var_os("AWG_TEST_LOG").is_some() { Level::Verbose } else { Level::Error };
    let sides = [0, 1].map(|i| {
        let namespace = Namespace::new();
        let tun = namespace.call(move || {
            let tun = LinuxTun::create("awg%d", 1420).unwrap();
            assert_eq!(tun.name().unwrap(), "awg0");
            assert_eq!(tun.mtu().unwrap(), 1420);
            let n = i + 1;
            run("ip", &["address", "add", &format!("10.7.0.{n}/24"), "dev", "awg0"]);
            run("ip", &["address", "add", &format!("fd07::{n}/64"), "dev", "awg0", "nodad"]);
            tun
        });
        let device = Device::new(Box::new(tun), Log::new(level, format!("dev{i}: "))).unwrap();
        let other = 2 - i;
        let private = hex::encode(&keys[i]);
        let peer = hex::encode(&public_key(&keys[1 - i]));
        let text = format!(
            "private_key={private}\n{parameters}public_key={peer}\n\
             allowed_ip=10.7.0.{other}/32\nallowed_ip=fd07::{other}/128\n"
        );
        device.set(&text).unwrap();
        // The device comes up together with its interface.
        assert_eq!(port(&device), 0);
        namespace.call(|| run("ip", &["link", "set", "awg0", "up"]));
        wait_for("the device is up", || port(&device) != 0);
        Side { namespace, device }
    });
    let peer = hex::encode(&public_key(&keys[1]));
    let to = port(&sides[1].device);
    let text = format!("public_key={peer}\nendpoint=127.0.0.1:{to}\n");
    sides[0].device.set(&text).unwrap();
    sides
}

/// Sends `size` bytes from one side to the other and compares them.
fn transfer(from: &Side, to: &Side, ip: &str, size: usize) -> Duration {
    let addr = SocketAddr::new(ip.parse().unwrap(), 5000);
    let listener = to.namespace.call(move || TcpListener::bind(addr).unwrap());
    let mut stream =
        from.namespace.call(move || TcpStream::connect_timeout(&addr, TIMEOUT).unwrap());
    let (mut other, _) = listener.accept().unwrap();
    other.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    let mut data = vec![0; size];
    random_fill(&mut data);
    let start = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            stream.write_all(&data).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let mut got = Vec::new();
        other.read_to_end(&mut got).unwrap();
        assert!(got == data, "{} of {size} bytes, or others", got.len());
    });
    start.elapsed()
}

#[test]
fn tcp_through_the_tunnel() {
    if !in_namespace("tcp_through_the_tunnel") {
        return;
    }
    const SIZE: usize = 50 << 20;
    for parameters in ["", OBFUSCATED] {
        let [a, b] = &tunnel(parameters);
        for (from, to, ip) in [(a, b, "10.7.0.2"), (b, a, "10.7.0.1"), (a, b, "fd07::2")] {
            let time = transfer(from, to, ip, SIZE);
            let speed = SIZE as f64 * 8.0 / 1e9 / time.as_secs_f64();
            println!("to {ip}: {speed:.1} Gbit/s");
        }
        // The large packets really were large: far fewer than of the MTU.
        let count = |side: &Side, what: &'static str| {
            side.namespace.call(move || {
                let all = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
                let line = all.lines().find(|line| line.trim().starts_with("awg0:")).unwrap();
                let fields: Vec<u64> = line
                    .split_once(':')
                    .unwrap()
                    .1
                    .split_whitespace()
                    .map(|field| field.parse().unwrap())
                    .collect();
                // The columns: received bytes and packets, ..., sent ones.
                if what == "received" { fields[0] / fields[1] } else { fields[8] / fields[9] }
            })
        };
        for side in [a, b] {
            let (received, sent) = (count(side, "received"), count(side, "sent"));
            println!("bytes per packet: {received} received, {sent} sent");
            assert!(received > 2000 && sent > 2000);
        }
    }
}

#[test]
fn datagrams_through_the_tunnel() {
    if !in_namespace("datagrams_through_the_tunnel") {
        return;
    }
    let [a, b] = &tunnel(OBFUSCATED);
    for (ip, local) in [("10.7.0.2", "10.7.0.1"), ("fd07::2", "fd07::1")] {
        let to = SocketAddr::new(ip.parse().unwrap(), 5001);
        let from = SocketAddr::new(local.parse().unwrap(), 0);
        let receiver = b.namespace.call(move || UdpSocket::bind(to).unwrap());
        let sender = a.namespace.call(move || UdpSocket::bind(from).unwrap());
        receiver.set_read_timeout(Some(TIMEOUT)).unwrap();
        // The kernel splits this one after our tunnel, if at all.
        // SAFETY: the pointer and the size describe `segment`.
        unsafe {
            use std::os::fd::AsRawFd;
            let segment: libc::c_int = 1000;
            let result = libc::setsockopt(
                sender.as_raw_fd(),
                libc::SOL_UDP,
                libc::UDP_SEGMENT,
                (&raw const segment).cast(),
                4,
            );
            assert_eq!(result, 0);
        }
        for round in 0..100_u8 {
            let mut data = vec![round; 20_500];
            data.iter_mut().step_by(1000).enumerate().for_each(|(i, byte)| *byte = i as u8);
            sender.send_to(&data, to).unwrap();
            let mut got = Vec::new();
            let mut buf = [0; 2000];
            while got.len() < data.len() {
                let size = receiver.recv(&mut buf).expect("nothing is lost");
                assert_eq!(size, 1000.min(data.len() - got.len()));
                got.extend_from_slice(&buf[..size]);
            }
            assert!(got == data);
        }
    }
}

#[test]
fn events_of_the_interface() {
    if !in_namespace("events_of_the_interface") {
        return;
    }
    let tun = LinuxTun::create("test", 1400).unwrap();
    let next = || {
        let start = Instant::now();
        let event = tun.next_event();
        assert!(start.elapsed() < Duration::from_millis(500), "{event:?} took long");
        event
    };
    assert_eq!(next(), Some(Event::Mtu(1400)));
    assert_eq!(next(), Some(Event::Down));
    run("ip", &["link", "set", "test", "up"]);
    assert_eq!(next(), Some(Event::Up));
    run("ip", &["link", "set", "test", "mtu", "1300"]);
    assert_eq!(next(), Some(Event::Mtu(1300)));
    run("ip", &["link", "set", "test", "down"]);
    assert_eq!(next(), Some(Event::Down));
    run("ip", &["link", "set", "test", "name", "other"]);
    assert_eq!(tun.name().unwrap(), "other");
    run("ip", &["link", "set", "other", "mtu", "1200"]);
    assert_eq!(next(), Some(Event::Mtu(1200)));
    // Out of sight for netlink: only the probe tells.
    run("ip", &["link", "delete", "other"]);
    assert_eq!(next(), None);
    assert!(LinuxTun::create("a-name-that-is-too-long", 1400).is_err());
}

#[test]
fn a_deleted_interface_ends_the_device() {
    if !in_namespace("a_deleted_interface_ends_the_device") {
        return;
    }
    let tun = LinuxTun::create("test", 1400).unwrap();
    let device = Device::new(Box::new(tun), Log::new(Level::Silent, "")).unwrap();
    run("ip", &["link", "set", "test", "up"]);
    wait_for("the device is up", || port(&device) != 0);
    let start = Instant::now();
    run("ip", &["link", "delete", "test"]);
    device.wait_until_failed();
    assert!(start.elapsed() < TIMEOUT);
    device.close();
}

#[test]
fn a_new_route_changes_the_source() {
    if !in_namespace("a_new_route_changes_the_source") {
        return;
    }
    // Two ways to the peer, which is a plain socket in another namespace.
    let far = Namespace::new();
    let pid = far.call(|| {
        // SAFETY: no pointers.
        unsafe { libc::syscall(libc::SYS_gettid) }.to_string()
    });
    for (n, name) in [(1, "one"), (2, "two")] {
        run("ip", &["link", "add", name, "type", "veth", "peer", "name", name, "netns", &pid]);
        run("ip", &["address", "add", &format!("10.8.{n}.1/24"), "dev", name]);
        run("ip", &["link", "set", name, "up"]);
        far.call(move || {
            run("ip", &["address", "add", &format!("10.8.{n}.2/24"), "dev", name]);
            run("ip", &["link", "set", name, "up"]);
        });
    }
    far.call(|| run("ip", &["address", "add", "10.9.0.1/32", "dev", "one"]));
    let route = |via: &str| run("ip", &["route", "replace", "10.9.0.1/32", "via", via]);
    route("10.8.1.2");

    // The device answers handshakes, so the far side is a device too.
    let keys = [new_private_key(), new_private_key()];
    let new_device = |i: usize, extra: String| {
        let device = move || {
            let tun = LinuxTun::create("awg0", 1400).unwrap();
            run("ip", &["link", "set", "awg0", "up"]);
            let device = Device::new(Box::new(tun), Log::new(Level::Error, "")).unwrap();
            let private = hex::encode(&keys[i]);
            let peer = hex::encode(&public_key(&keys[1 - i]));
            let text = format!("private_key={private}\n{extra}\npublic_key={peer}\n");
            device.set(&text).unwrap();
            // Before the endpoint: the sockets belong to this namespace.
            device.up().unwrap();
            device
        };
        if i == 0 { device() } else { far.call(device) }
    };
    let near = new_device(0, "listen_port=7000".into());
    let other = new_device(1, "listen_port=7000".into());
    let peer = hex::encode(&public_key(&keys[1]));
    near.set(&format!(
        "public_key={peer}\nendpoint=10.9.0.1:7000\npersistent_keepalive_interval=1\n"
    ))
    .unwrap();
    let seen_from = |ip: &str| {
        wait_for(&format!("packets from {ip}"), || {
            other.get().contains(&format!("endpoint={ip}:7000\n"))
        });
    };
    seen_from("10.8.1.1");
    // Something must come back, or there is no source to forget.
    std::thread::sleep(Duration::from_millis(1500));
    route("10.8.2.2");
    seen_from("10.8.2.1");
    near.close();
    other.close();
}
