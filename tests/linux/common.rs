//! Runs a test as root in its own user and network namespace, so that it can
//! make interfaces without touching the system and without privileges.

use amneziawg::crypto::random_fill;
use std::ffi::CString;
use std::io;
use std::io::{Read, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const DAEMON: &str = env!("CARGO_BIN_EXE_amneziawg-rust");
pub const TIMEOUT: Duration = Duration::from_secs(10);
const INSIDE: &str = "AWG_TEST_NAMESPACE";

/// Only makes system calls: it runs between `fork` and `exec`.
fn enter_namespaces(id_maps: &[(CString, CString)]) -> io::Result<()> {
    let check = |ok: bool| if ok { Ok(()) } else { Err(io::Error::last_os_error()) };
    // SAFETY: the pointers are those of C strings with their sizes.
    unsafe {
        let namespaces = libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS;
        check(libc::unshare(namespaces) == 0)?;
        for (path, text) in id_maps {
            let fd = libc::open(path.as_ptr(), libc::O_WRONLY);
            check(fd >= 0)?;
            let size = text.as_bytes().len();
            check(libc::write(fd, text.as_ptr().cast(), size) == size as isize)?;
            libc::close(fd);
        }
    }
    Ok(())
}

/// `true` inside of the namespaces. Outside it runs the test `name` of this
/// program there and returns `false` once that has passed.
pub fn in_namespace(name: &str) -> bool {
    if std::env::var_os(INSIDE).is_some() {
        run("ip", &["link", "set", "lo", "up"]);
        return true;
    }
    // SAFETY: no pointers, no errors.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let id_maps = [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("0 {uid} 1")),
        ("/proc/self/gid_map", format!("0 {gid} 1")),
    ]
    .map(|(path, text)| (CString::new(path).unwrap(), CString::new(text).unwrap()));
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", name, "--nocapture", "--include-ignored"]).env(INSIDE, "1");
    // SAFETY: the closure does not allocate or lock.
    unsafe { command.pre_exec(move || enter_namespaces(&id_maps)) };
    let mut child = command.spawn().expect("user namespaces are needed for this test");
    let namespace = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/user")).ok();
    let own = namespace(&child.id().to_string());
    assert!(own.is_some() && own != namespace("self"));
    let status = child.wait().unwrap();
    // A failed test leaves its daemons behind.
    for entry in std::fs::read_dir("/proc").unwrap() {
        let pid = entry.unwrap().file_name().into_string().unwrap();
        if namespace(&pid) == own
            && let Ok(pid) = pid.parse()
        {
            // SAFETY: no pointers. The process is one of ours: it is in our namespace.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    assert!(status.success(), "{name} failed in its namespace");
    false
}

#[track_caller]
pub fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap_or_else(|e| {
        panic!("{program}: {e}");
    });
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{program} {args:?}: {stderr}");
    String::from_utf8(output.stdout).unwrap()
}

type Task = Box<dyn FnOnce() + Send>;

/// A thread in its own network namespace, which lives as long as this.
pub struct Namespace {
    tasks: Option<Sender<Task>>,
    thread: Option<JoinHandle<()>>,
}

impl Namespace {
    pub fn new() -> Self {
        let (tasks, receiver) = channel::<Task>();
        let thread = std::thread::spawn(move || {
            // SAFETY: no pointers; only this thread moves.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            receiver.iter().for_each(|task| task());
        });
        Self { tasks: Some(tasks), thread: Some(thread) }
    }

    #[track_caller]
    pub fn call<T: Send + 'static>(&self, task: impl FnOnce() -> T + Send + 'static) -> T {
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

pub fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < TIMEOUT, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Sends `size` bytes from one side to the other and compares them.
pub fn transfer(from: &Namespace, to: &Namespace, ip: &str, size: usize) -> Duration {
    let addr = SocketAddr::new(ip.parse().unwrap(), 5000);
    let listener = to.call(move || TcpListener::bind(addr).unwrap());
    let mut stream = from.call(move || TcpStream::connect_timeout(&addr, TIMEOUT).unwrap());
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

pub fn socket(interface: &str) -> String {
    format!("/run/amneziawg/{interface}.sock")
}

pub fn has_link(interface: &str) -> bool {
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
pub fn enter(name: &str) -> bool {
    let inside = in_namespace(name);
    if inside {
        make_writable("/run");
    }
    inside
}

pub fn new_keys() -> (String, String) {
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

pub fn write(name: &str, text: &str) -> String {
    let path = format!("/run/{name}");
    std::fs::write(&path, text).unwrap();
    path
}
