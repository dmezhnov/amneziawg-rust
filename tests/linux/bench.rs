//! Measures our daemon beside the original one as the server, limited to two
//! processors. Started by `mise run bench`.

use crate::common::{DAEMON, Namespace, enter, new_keys, run, socket, wait_for, write};
use crate::interop::{CLIENT, LATEST, ON_THE_SERVER, SERVER};
use std::io::{Read, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const DURATION: Duration = Duration::from_secs(4);
/// One thread of each core, so that they do not share it with the others.
const SERVER_CPUS: &str = "0,2";
const CLIENT_CPUS: &str = "4-7";
const TRAFFIC_CPUS: std::ops::Range<usize> = 8..12;
const MANY: usize = 16;
/// Of a small packet and of one that fits into the MTU of the tunnel.
const SMALL: usize = 64;
const LARGE: usize = 1200;
/// Packets a second of the steady load, about 50 Mbit/s of large ones.
const STEADY: u32 = 5000;

fn use_cpus(cpus: impl Iterator<Item = usize>) {
    // SAFETY: an all-zero set is valid, and the size is that of the set.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        cpus.for_each(|cpu| libc::CPU_SET(cpu, &mut set));
        assert_eq!(libc::sched_setaffinity(0, size_of_val(&set), &set), 0);
    }
}

fn use_traffic_cpus() {
    use_cpus(TRAFFIC_CPUS);
}

/// Millions of steps a second of a fixed calculation while all cores are busy:
/// tells a slower daemon from a machine that has become slower.
fn machine_speed() -> f64 {
    const STEPS: u64 = 300_000_000;
    let spin = |cpu: usize| {
        use_cpus(std::iter::once(cpu));
        let start = Instant::now();
        let mut x = 1_u64;
        for _ in 0..STEPS {
            x = std::hint::black_box(x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1));
        }
        STEPS as f64 / 1e6 / start.elapsed().as_secs_f64()
    };
    std::thread::scope(|scope| {
        let threads = [0, 2, 4, 6, 8, 10].map(|cpu| scope.spawn(move || spin(cpu)));
        threads.map(|thread| thread.join().unwrap())[0]
    })
}

/// The process of the daemon of this interface.
fn find_daemon(interface: &str) -> u32 {
    let is_daemon = |pid: &u32| {
        let line = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let mut words = line.split_terminator('\0');
        words.next().is_some() && words.next() == Some(interface) && words.next().is_none()
    };
    let entries = std::fs::read_dir("/proc").unwrap();
    let pids = entries.filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok());
    let found: Vec<u32> = pids.filter(is_daemon).collect();
    assert_eq!(found.len(), 1, "daemons of {interface}: {found:?}");
    found[0]
}

/// Seconds of processor time, user and system.
fn cpu_time(pid: u32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let fields: Vec<&str> = stat.rsplit_once(')').unwrap().1.split_whitespace().collect();
    // SAFETY: no pointers.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    (fields[11].parse::<f64>().unwrap() + fields[12].parse::<f64>().unwrap()) / ticks
}

/// Megabytes of `VmRSS` or `VmHWM`.
fn memory(pid: u32, what: &str) -> f64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find(|line| line.starts_with(what)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<f64>().unwrap() / 1024.0
}

struct Stand {
    server: Namespace,
    clients: Namespace,
    count: usize,
    pid: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum Direction {
    ToServer,
    ToClient,
}

fn start_daemon(namespace: &Namespace, program: &str, cpus: &'static str, name: &str) {
    let (program, interface) = (program.to_owned(), name.to_owned());
    let status = namespace.call(move || {
        Command::new("taskset").args(["-c", cpus, &program, &interface]).status().unwrap()
    });
    assert!(status.success());
    wait_for("the socket", || Path::new(&socket(name)).exists());
}

fn ip(namespace: &Namespace, arguments: &str) {
    let arguments = arguments.to_owned();
    namespace.call(move || run("ip", &arguments.split(' ').collect::<Vec<_>>()));
}

impl Stand {
    /// Every client is an interface with a daemon of its own. The server has an
    /// address for each, so that the routes tell the interfaces apart.
    fn new(server_program: &str, client_program: &str, count: usize) -> Self {
        let [server, clients] = [Namespace::new(), Namespace::new()];
        // SAFETY: no pointers.
        let thread = || unsafe { libc::syscall(libc::SYS_gettid) };
        let [a, b] = [server.call(thread), clients.call(thread)];
        let cable = format!("link add cable netns {a} type veth peer cable netns {b}");
        run("ip", &cable.split(' ').collect::<Vec<_>>());
        for (namespace, address) in [(&server, "192.168.7.2/24"), (&clients, "192.168.7.1/24")] {
            ip(namespace, &format!("address add {address} dev cable"));
            ip(namespace, "link set cable up");
        }
        start_daemon(&server, server_program, SERVER_CPUS, "server");
        let (server_private, server_public) = new_keys();
        let key = run("awg", &["genkey"]);
        let key = format!("HeaderProtectionKey = {}\n", key.trim());
        let mut config =
            format!("[Interface]\nPrivateKey = {server_private}\nListenPort = 7000\n{key}{SERVER}");
        for i in 1..=count {
            let (private, public) = new_keys();
            config += &format!("[Peer]\nPublicKey = {public}\nAllowedIPs = 10.7.1.{i}/32\n");
            let name = &format!("client{i}");
            start_daemon(&clients, client_program, CLIENT_CPUS, name);
            let text = format!(
                "[Interface]\nPrivateKey = {private}\nListenPort = {}\n{key}{CLIENT}{SERVER}\
                 [Peer]\nPublicKey = {server_public}\nAllowedIPs = 10.7.2.{i}/32\n\
                 Endpoint = 192.168.7.2:7000\n",
                7000 + i,
            );
            run("awg", &["setconf", name, &write(name, &text)]);
            ip(&clients, &format!("address add 10.7.1.{i}/32 dev {name}"));
            ip(&clients, &format!("link set {name} mtu 1376 up"));
            ip(&clients, &format!("route add 10.7.2.{i}/32 dev {name} src 10.7.1.{i}"));
            ip(&server, &format!("address add 10.7.2.{i}/32 dev server"));
        }
        run("awg", &["setconf", "server", &write("server", &config)]);
        ip(&server, "link set server mtu 1376 up");
        for i in 1..=count {
            ip(&server, &format!("route add 10.7.1.{i}/32 dev server src 10.7.2.{i}"));
            clients.call(move || {
                let address = format!("10.7.2.{i}");
                run("ping", &["-c", "3", "-i", "0.1", "-W", "8", &address])
            });
        }
        let pid = find_daemon("server");
        Self { server, clients, count, pid }
    }

    /// Of the sender and the receiver, and the address of the latter.
    fn ends(&self, direction: Direction, stream: usize) -> (&Namespace, &Namespace, SocketAddr) {
        let client = stream % self.count + 1;
        let port = 5000 + stream;
        match direction {
            Direction::ToServer => {
                (&self.clients, &self.server, format!("10.7.2.{client}:{port}").parse().unwrap())
            }
            Direction::ToClient => {
                (&self.server, &self.clients, format!("10.7.1.{client}:{port}").parse().unwrap())
            }
        }
    }

    /// Gbit/s and the processor time of the server for a gigabyte.
    fn tcp(&self, direction: Direction, streams: usize) -> [f64; 2] {
        let pairs: Vec<_> = (0..streams)
            .map(|stream| {
                let (from, to, address) = self.ends(direction, stream);
                let listener = to.call(move || TcpListener::bind(address).unwrap());
                let sender = from.call(move || TcpStream::connect(address).unwrap());
                (sender, listener.accept().unwrap().0)
            })
            .collect();
        let received = &AtomicU64::new(0);
        let stop = &AtomicBool::new(false);
        std::thread::scope(|scope| {
            for (mut sender, mut receiver) in pairs {
                scope.spawn(move || {
                    use_traffic_cpus();
                    let data = vec![0x5a; 128 << 10];
                    while !stop.load(Ordering::Relaxed) {
                        sender.write_all(&data).unwrap();
                    }
                });
                scope.spawn(move || {
                    use_traffic_cpus();
                    let mut buffer = vec![0; 128 << 10];
                    while let Ok(size @ 1..) = receiver.read(&mut buffer) {
                        received.fetch_add(size as u64, Ordering::Relaxed);
                    }
                });
            }
            let [bytes, seconds, cpu] = self.measure(received);
            stop.store(true, Ordering::Relaxed);
            [bytes * 8.0 / 1e9 / seconds, cpu / (bytes / 1e9)]
        })
    }

    /// What was counted, in how many seconds and with how much processor time.
    fn measure(&self, received: &AtomicU64) -> [f64; 3] {
        std::thread::sleep(Duration::from_millis(500));
        let now = || (received.load(Ordering::Relaxed), Instant::now(), cpu_time(self.pid));
        let before = now();
        std::thread::sleep(DURATION);
        let after = now();
        let seconds = after.1.duration_since(before.1).as_secs_f64();
        [(after.0 - before.0) as f64, seconds, after.2 - before.2]
    }

    /// Received packets a second, the lost part, and the processor time of the
    /// server for a million received ones. Without a rate, as many as possible.
    fn udp(&self, direction: Direction, size: usize, rate: Option<u32>) -> [f64; 3] {
        let streams = if rate.is_some() { 1 } else { 2 };
        let [received, sent] = [&AtomicU64::new(0), &AtomicU64::new(0)];
        let stop = &AtomicBool::new(false);
        std::thread::scope(|scope| {
            for stream in 0..streams {
                let (from, to, address) = self.ends(direction, stream);
                let receiver = to.call(move || UdpSocket::bind(address).unwrap());
                receiver.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
                let sender = from.call(move || {
                    let sender = UdpSocket::bind("0.0.0.0:0").unwrap();
                    sender.connect(address).unwrap();
                    sender
                });
                scope.spawn(move || {
                    use_traffic_cpus();
                    let mut buffer = [0; 2048];
                    while !stop.load(Ordering::Relaxed) {
                        if receiver.recv(&mut buffer).is_ok() {
                            received.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
                scope.spawn(move || {
                    use_traffic_cpus();
                    let data = vec![0x5a; size];
                    let start = Instant::now();
                    let mut count = 0;
                    while !stop.load(Ordering::Relaxed) {
                        // A full queue of the interface is a lost packet as well.
                        let _ = sender.send(&data);
                        sent.fetch_add(1, Ordering::Relaxed);
                        count += 1;
                        if let Some(rate) = rate {
                            let due = start + Duration::from_secs(1) * count / rate;
                            std::thread::sleep(due.saturating_duration_since(Instant::now()));
                        }
                    }
                });
            }
            let before = sent.load(Ordering::Relaxed);
            let first = received.load(Ordering::Relaxed);
            let [packets, seconds, cpu] = self.measure(received);
            stop.store(true, Ordering::Relaxed);
            let sent = (sent.load(Ordering::Relaxed) - before) as f64;
            let all = (received.load(Ordering::Relaxed) - first) as f64;
            [packets / seconds, (1.0 - all / sent).max(0.0) * 100.0, cpu / (packets / 1e6)]
        })
    }

    /// The average round trip in microseconds, without other traffic.
    fn round_trip(&self) -> f64 {
        let text = self
            .clients
            .call(|| run("ping", &["-q", "-c", "300", "-i", "0.01", "-W", "8", "10.7.2.1"]));
        let times = text.rsplit_once("= ").unwrap().1;
        times.split('/').nth(1).unwrap().parse::<f64>().unwrap() * 1000.0
    }
}

impl Drop for Stand {
    fn drop(&mut self) {
        ip(&self.server, "link delete server");
        for i in 1..=self.count {
            ip(&self.clients, &format!("link delete client{i}"));
        }
        let gone = || !Path::new(&format!("/proc/{}", self.pid)).exists();
        wait_for("the daemon ends", gone);
    }
}

type Rows = Vec<(String, f64)>;
const TCP: [&str; 2] = ["Gbit/s", "CPU s/GB"];
const UDP: [&str; 3] = ["packets/s", "lost %", "CPU s/M"];

fn add<const N: usize>(rows: &mut Rows, name: &str, units: [&str; N], values: [f64; N]) {
    rows.extend(units.iter().zip(values).map(|(unit, value)| (format!("{name}, {unit}"), value)));
}

fn measure_all(server: &str, client: &str, only_many: bool) -> Rows {
    use Direction::{ToClient, ToServer};
    let rows = &mut Rows::new();
    add(rows, "machine", ["M steps/s"], [machine_speed()]);
    if !only_many {
        measure_one(rows, server, client);
    }
    let stand = Stand::new(server, client, MANY);
    add(rows, "16 clients in", TCP, stand.tcp(ToServer, MANY));
    add(rows, "16 clients out", TCP, stand.tcp(ToClient, MANY));
    add(rows, "16 clients RSS peak", ["MB"], [memory(stand.pid, "VmHWM")]);
    add(rows, "machine after", ["M steps/s"], [machine_speed()]);
    std::mem::take(rows)
}

fn measure_one(rows: &mut Rows, server: &str, client: &str) {
    use Direction::{ToClient, ToServer};
    let stand = Stand::new(server, client, 1);
    add(rows, "RSS idle", ["MB"], [memory(stand.pid, "VmRSS")]);
    add(rows, "ping", ["us"], [stand.round_trip()]);
    add(rows, "TCP in", TCP, stand.tcp(ToServer, 4));
    add(rows, "TCP out", TCP, stand.tcp(ToClient, 4));
    add(rows, "small in", UDP, stand.udp(ToServer, SMALL, None));
    add(rows, "small out", UDP, stand.udp(ToClient, SMALL, None));
    add(rows, "steady in", UDP, stand.udp(ToServer, LARGE, Some(STEADY)));
    add(rows, "steady out", UDP, stand.udp(ToClient, LARGE, Some(STEADY)));
    add(rows, "RSS after", ["MB"], [memory(stand.pid, "VmRSS")]);
    add(rows, "RSS peak", ["MB"], [memory(stand.pid, "VmHWM")]);
}

/// The median, and the range as text.
fn summary(mut values: Vec<f64>) -> (f64, String) {
    values.sort_by(f64::total_cmp);
    (values[values.len() / 2], format!("{:.2}..{:.2}", values[0], values[values.len() - 1]))
}

#[test]
#[ignore = "measures for minutes: mise run bench"]
fn beside_the_original() {
    if !enter("bench::beside_the_original") {
        return;
    }
    let directory = std::env::var("AWG_GO_DIRECTORY").expect("run this with `mise run bench`");
    let ours = std::env::var("AWG_BENCH_DAEMON").unwrap_or_else(|_| DAEMON.to_owned());
    let original = format!("{directory}/{ON_THE_SERVER}");
    let latest = format!("{directory}/{LATEST}");
    let rounds = std::env::var("AWG_BENCH_ROUNDS").map_or(3, |n| n.parse().unwrap());
    let only_many = std::env::var("AWG_BENCH_ONLY_MANY").is_ok_and(|v| v == "true");
    for (title, client) in [("our client", &ours), ("original client", &latest)] {
        // In turns, so that a change of the machine meets both.
        let mut results = [Vec::new(), Vec::new()];
        for _ in 0..rounds {
            for (server, results) in [&original, &ours].into_iter().zip(&mut results) {
                results.push(measure_all(server, client, only_many));
            }
        }
        println!("\n{title:<30}{:>26}{:>26}{:>24}", "original", "ours", "ratio in a round");
        for (row, (name, _)) in results[0][0].iter().enumerate() {
            let [original, ours] = [&results[0], &results[1]]
                .map(|rounds| rounds.iter().map(|rows| rows[row].1).collect::<Vec<_>>());
            let ratios = original.iter().zip(&ours).map(|(a, b)| b / a).collect();
            let text = |values| {
                let (median, range) = summary(values);
                format!("{median:.2} ({range})")
            };
            let [original, ours, ratios] = [original, ours, ratios].map(text);
            println!("{name:<30}{original:>26}{ours:>26}{ratios:>24}");
        }
    }
}
