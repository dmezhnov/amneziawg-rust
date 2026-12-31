//! The daemon as `awg` and `awg-quick` see it. Both must be installed.

mod common;

use common::{in_namespace, run};
use std::fmt::Write as _;
use std::io::{Read, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const DAEMON: &str = env!("CARGO_BIN_EXE_amneziawg-rust");
const TIMEOUT: Duration = Duration::from_secs(10);

/// Every parameter of version 3.1 that `awg` knows about.
const PARAMETERS: &str = "Jc = 4\nJmin = 10\nJmax = 50\nS1 = 15\nS2 = 18\nS3 = 20\nS4 = 25\n\
    H1 = 123456-123500\nH2 = 67543-67550\nH3 = 123123-123200\nH4 = 32345-32350\n";

fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < TIMEOUT, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn socket(interface: &str) -> String {
    format!("/run/amneziawg/{interface}.sock")
}

fn has_link(interface: &str) -> bool {
    Command::new("ip")
        .args(["link", "show", interface])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// Hides a directory of the system behind an empty one that we may write to,
/// with links to what was in it. Only for the namespace of the test.
fn make_writable(directory: &str) {
    let copy = std::env::temp_dir().join(format!("awg-test-{}", std::process::id()));
    std::fs::create_dir_all(&copy).unwrap();
    let copy = copy.to_str().unwrap();
    run("mount", &["-t", "tmpfs", "tmpfs", copy]);
    let old = format!("{copy}/.old");
    std::fs::create_dir(&old).unwrap();
    run("mount", &["--rbind", directory, &old]);
    for entry in std::fs::read_dir(&old).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let target = format!("{directory}/.old/{name}");
        std::os::unix::fs::symlink(target, format!("{copy}/{name}")).unwrap();
    }
    run("mount", &["--rbind", copy, directory]);
}

/// Prepares the namespace; `false` in the process outside of it.
fn enter(name: &str) -> bool {
    let inside = in_namespace(name);
    if inside {
        make_writable("/run");
    }
    inside
}

fn new_keys() -> (String, String) {
    let private = run("awg", &["genkey"]).trim().to_owned();
    let mut child = Command::new("awg")
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(private.as_bytes()).unwrap();
    let public = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    (private, public.trim().to_owned())
}

fn write(name: &str, text: &str) -> String {
    let path = format!("/run/{name}");
    std::fs::write(&path, text).unwrap();
    path
}

fn foreground(interface: &str) -> Child {
    let child = Command::new(DAEMON).args(["-f", interface]).spawn().unwrap();
    wait_for("the socket", || Path::new(&socket(interface)).exists());
    child
}

#[test]
fn awg_configures_the_daemon() {
    if !enter("awg_configures_the_daemon") {
        return;
    }
    // Returns while the daemon goes on, and does not keep our output open.
    run(DAEMON, &["awg0"]);
    assert!(has_link("awg0") && Path::new(&socket("awg0")).exists());

    let (private, public) = new_keys();
    let (_, peer) = new_keys();
    let (_, second) = new_keys();
    let interface = format!("[Interface]\nPrivateKey = {private}\nListenPort = 7100\n{PARAMETERS}");
    let peer_text = |key: &str, ip: &str| {
        format!("[Peer]\nPublicKey = {key}\nAllowedIPs = {ip}\nEndpoint = 127.0.0.1:9\n")
    };
    let config = write("a.conf", &(interface.clone() + &peer_text(&peer, "10.0.0.2/32")));
    run("awg", &["setconf", "awg0", &config]);
    let shown = run("awg", &["show", "awg0"]);
    for line in [&format!("public key: {public}"), "listening port: 7100", "jc: 4", "s4: 25"] {
        assert!(shown.contains(line), "{line:?} in {shown}");
    }
    assert!(shown.contains(&format!("peer: {peer}")), "{shown}");
    assert_eq!(run("awg", &["show", "interfaces"]).trim(), "awg0");
    let dump = run("awg", &["show", "awg0", "dump"]);
    assert_eq!(dump.lines().count(), 2, "{dump}");
    assert!(dump.lines().nth(1).unwrap().starts_with(&peer));

    // The configuration survives the way out and back.
    let saved = run("awg", &["showconf", "awg0"]);
    let again = write("b.conf", &saved);
    run("awg", &["setconf", "awg0", &again]);
    assert_eq!(run("awg", &["showconf", "awg0"]), saved);

    let two = interface + &peer_text(&second, "10.0.0.3/32");
    run("awg", &["syncconf", "awg0", &write("c.conf", &two)]);
    assert_eq!(run("awg", &["show", "awg0", "peers"]).trim(), second);
    run("awg", &["set", "awg0", "peer", &second, "remove"]);
    assert_eq!(run("awg", &["show", "awg0", "peers"]).trim(), "");

    // The interface goes, the daemon follows.
    run("ip", &["link", "delete", "awg0"]);
    wait_for("the daemon ends", || !Path::new(&socket("awg0")).exists());
}

#[test]
fn ends_of_the_daemon() {
    if !enter("ends_of_the_daemon") {
        return;
    }
    let ends_after = |what: &str, act: &dyn Fn(&Child)| {
        let mut child = foreground("awg0");
        act(&child);
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < TIMEOUT, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "{what}: {status}");
        assert!(!has_link("awg0") && !Path::new(&socket("awg0")).exists(), "{what}");
    };
    let kill = |signal: &'static str| {
        move |child: &Child| _ = run("kill", &[signal, &child.id().to_string()])
    };
    ends_after("SIGTERM", &kill("-TERM"));
    ends_after("SIGINT", &kill("-INT"));
    ends_after("the socket", &|_| std::fs::remove_file(socket("awg0")).unwrap());
    ends_after("the interface", &|_| _ = run("ip", &["link", "delete", "awg0"]));

    // A killed daemon leaves its socket behind; the next one takes its place.
    let mut child = foreground("awg0");
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(Path::new(&socket("awg0")).exists());
    run(DAEMON, &["awg0"]);
    assert_eq!(run("awg", &["show", "interfaces"]).trim(), "awg0");
    // But not that of a living one.
    let second = Command::new(DAEMON).arg("awg0").output().unwrap();
    assert!(!second.status.success());
    assert_eq!(run("awg", &["show", "interfaces"]).trim(), "awg0");
    run("ip", &["link", "delete", "awg0"]);
    wait_for("the daemon ends", || !Path::new(&socket("awg0")).exists());
    assert!(!Command::new(DAEMON).arg("--typo").output().unwrap().status.success());
}

#[test]
fn requests_over_the_socket() {
    if !enter("requests_over_the_socket") {
        return;
    }
    let mut child = foreground("awg0");
    let ask = |text: &str| {
        let mut stream = UnixStream::connect(socket("awg0")).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.write_all(text.as_bytes()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    };
    assert_eq!(ask("set=1\njc=3\njmax=9\n\n"), "errno=0\n\n");
    assert!(ask("get=1\n\n").contains("jc=3\n"));
    // Two on one connection.
    assert!(ask("set=1\njc=4\n\nget=1\n\n").contains("jc=4\n"));
    assert_eq!(ask("set=1\njc=x\n\n"), "errno=-22\n\n");
    assert_eq!(ask("get=1\nx=1\n\n"), "errno=-22\n\n");
    for silent in ["", "\n", "other=1\n\n", "set=1\njc=5\n", "set=1\njc=5"] {
        assert_eq!(ask(silent), "", "{silent:?}");
    }
    assert!(ask("get=1\n\n").contains("jc=4\n"), "half a request changes nothing");
    // Clients that say nothing hold up nobody.
    let idle: Vec<_> = (0..20).map(|_| UnixStream::connect(socket("awg0")).unwrap()).collect();
    assert!(ask("get=1\n\n").ends_with("errno=0\n\n"));
    drop(idle);
    child.kill().unwrap();
    child.wait().unwrap();
}

/// The real `awg-quick` brings up both ends, the second one in another network
/// namespace, and `syncconf` does not disturb a transfer.
#[test]
fn awg_quick_and_syncconf_during_a_transfer() {
    if !enter("awg_quick_and_syncconf_during_a_transfer") {
        return;
    }
    // Without the kernel module it takes the daemon, like on the server.
    run("mount", &["-t", "tmpfs", "tmpfs", "/sys/module"]);
    let quick = |action: &str, config: &str| {
        let output = Command::new("awg-quick")
            .args([action, config])
            .env("WG_QUICK_USERSPACE_IMPLEMENTATION", DAEMON)
            // Bash takes this function instead of the program.
            .env(
                "BASH_FUNC_ip%%",
                "() { [[ \"$*\" != *\" type amneziawg\" ]] && command ip \"$@\"; }",
            )
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "awg-quick {action} {config}: {text}");
        text
    };
    let (keys, peer_keys) = (new_keys(), new_keys());
    let config = |own: &(String, String), other: &(String, String), n: u8, more: &str| {
        let m = 3 - n;
        format!(
            "[Interface]\nPrivateKey = {}\nListenPort = 710{n}\nAddress = 10.7.0.{n}/24\n\
             {PARAMETERS}{more}[Peer]\nPublicKey = {}\nAllowedIPs = 10.7.0.{m}/32\n\
             Endpoint = 127.0.0.1:710{m}\n",
            own.0, other.1,
        )
    };
    let first = config(&keys, &peer_keys, 1, "");
    let path = write("one.conf", &first);
    let text = quick("up", &path);
    assert!(text.contains(DAEMON), "it used something else: {text}");
    quick("up", &write("two.conf", &config(&peer_keys, &keys, 2, "Table = off\n")));

    // Its sockets stay here, its interface moves: else the system would talk to
    // itself without the tunnel.
    let mut far = Command::new("unshare").args(["--net", "sleep", "60"]).spawn().unwrap();
    let pid = far.id().to_string();
    let own = std::fs::read_link("/proc/self/ns/net").unwrap();
    let far_namespace = format!("/proc/{pid}/ns/net");
    wait_for("the namespace", || {
        std::fs::read_link(&far_namespace).is_ok_and(|other| other != own)
    });
    run("ip", &["link", "set", "two", "netns", &pid]);
    let inside = |arguments: &[&str]| {
        run("nsenter", &[&[&format!("--net={far_namespace}")[..]], arguments].concat())
    };
    inside(&["ip", "address", "add", "10.7.0.2/24", "dev", "two"]);
    inside(&["ip", "link", "set", "two", "up"]);

    run("ping", &["-c", "3", "-i", "0.05", "-W", "5", "10.7.0.2"]);
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let ping = scope.spawn(|| {
            let mut lost = String::new();
            while !done.load(Ordering::Relaxed) {
                let text = run("ping", &["-c", "50", "-i", "0.01", "-W", "5", "10.7.0.2"]);
                if !text.contains(" 0% packet loss") {
                    lost = text;
                }
            }
            lost
        });
        let mut more = run("awg-quick", &["strip", &path]);
        for n in 0..50 {
            let (_, public) = new_keys();
            write!(more, "[Peer]\nPublicKey = {public}\nAllowedIPs = 10.9.0.{n}/32\n").unwrap();
            run("awg", &["syncconf", "one", &write("sync.conf", &more)]);
        }
        done.store(true, Ordering::Relaxed);
        assert_eq!(ping.join().unwrap(), "");
    });
    assert_eq!(run("awg", &["show", "one", "peers"]).lines().count(), 51);

    quick("down", &path);
    wait_for("the daemon ends", || !Path::new(&socket("one")).exists());
    assert!(!has_link("one"));
    far.kill().unwrap();
    far.wait().unwrap();
    wait_for("the interface dies with its namespace", || !Path::new(&socket("two")).exists());
}
