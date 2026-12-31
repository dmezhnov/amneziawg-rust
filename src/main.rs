//! The daemon. Started like `amneziawg-go`: `amneziawg-rust <interface>` makes the
//! interface and the control socket, hands them over to a copy of itself in the
//! background and returns.

use amneziawg::control::{Control, listen, socket_path};
use amneziawg::device::{DEFAULT_MTU, Device};
use amneziawg::log::{Level, Log};
use amneziawg::sys::check;
use amneziawg::tun::LinuxTun;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::mpsc::channel;

const TUN_FD: &str = "WG_TUN_FD";
const CONTROL_FD: &str = "WG_UAPI_FD";
const FOREGROUND: &str = "WG_PROCESS_FOREGROUND";
const LOG_LEVEL: &str = "LOG_LEVEL";

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().filter_map(|a| a.to_str()).collect();
    let (interface, foreground) = match arguments[..] {
        ["--version"] => {
            println!(
                "amneziawg-rust v{}\n\nUserspace AmneziaWG daemon for Linux, an unofficial port \
                 of amneziawg-go.\nInformation available at {}",
                env!("CARGO_PKG_VERSION"),
                env!("CARGO_PKG_REPOSITORY"),
            );
            return ExitCode::SUCCESS;
        }
        ["-f" | "--foreground", interface] => (interface, true),
        [interface] if !interface.starts_with('-') => (interface, false),
        _ => {
            println!("Usage: amneziawg-rust [-f/--foreground] INTERFACE-NAME");
            // Unlike the original: a typo in a script should not look like success.
            return if matches!(arguments[..], ["-h" | "--help"]) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            };
        }
    };
    let foreground = foreground || std::env::var(FOREGROUND).as_deref() == Ok("1");
    let level = match std::env::var(LOG_LEVEL).as_deref() {
        Ok("verbose" | "debug") => Level::Verbose,
        Ok("silent") => Level::Silent,
        _ => Level::Error,
    };
    match start(interface, foreground, level) {
        Ok(()) => ExitCode::SUCCESS,
        Err((log, e)) => {
            log.error(e);
            ExitCode::FAILURE
        }
    }
}

/// The descriptor in the environment variable `name`, if there is one.
fn inherited(name: &str) -> io::Result<Option<OwnedFd>> {
    let Some(value) = std::env::var_os(name).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let fd = value.to_str().and_then(|value| value.parse::<RawFd>().ok()).filter(|fd| *fd > 2);
    let fd = fd.ok_or_else(|| io::Error::other(format!("{name} is not a descriptor")))?;
    // Fails when it is not open. Our children must not get it.
    // SAFETY: no pointers.
    check(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
    // SAFETY: it is open, and whoever started us left it to us.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Removes the file of our socket when the daemon fails before it serves it.
struct SocketFile(PathBuf);

impl Drop for SocketFile {
    fn drop(&mut self) {
        // It may already be gone.
        let _ = std::fs::remove_file(&self.0);
    }
}

fn start(interface: &str, foreground: bool, level: Level) -> Result<(), (Log, String)> {
    let new_log = |name: &str| Log::new(level, format!("({name}) "));
    // Made by the process that started us in the background.
    let inherited_file = std::env::var_os(CONTROL_FD).map(|_| SocketFile(socket_path(interface)));
    let tun = inherited(TUN_FD).and_then(|fd| match fd {
        Some(fd) => LinuxTun::from_fd(fd, DEFAULT_MTU),
        None => LinuxTun::create(interface, DEFAULT_MTU),
    });
    let tun = tun.map_err(|e| (new_log(interface), format!("Failed to create TUN device: {e}")))?;
    // The system may have chosen another name.
    let interface = &tun.name().unwrap_or_else(|_| interface.into());
    let log = Arc::new(new_log(interface));
    let fail =
        |what: &'static str| move |e: io::Error| (new_log(interface), format!("{what}: {e}"));

    let path = socket_path(interface);
    let listener = match inherited(CONTROL_FD).map_err(fail("UAPI listen error"))? {
        Some(fd) => UnixListener::from(fd),
        None => listen(&path).map_err(fail("UAPI listen error"))?,
    };
    std::mem::forget(inherited_file);
    let file = SocketFile(path.clone());
    if !foreground {
        continue_in_background(&tun, &listener, level).map_err(fail("Failed to daemonize"))?;
        // It belongs to the other process now.
        std::mem::forget(file);
        return Ok(());
    }

    // Before the first thread, so that all of them inherit it.
    let signals = block_signals().map_err(fail("Failed to handle signals"))?;
    log.verbose(format_args!("Starting amneziawg-rust v{}", env!("CARGO_PKG_VERSION")));
    let device = Device::new(Box::new(tun), new_log(interface))
        .map_err(fail("Failed to start the device"))?;
    let control = Control::new(listener, path)
        .map(Arc::new)
        .map_err(fail("Failed to listen on uapi socket"))?;

    // The first of these to end ends the daemon.
    let (ended, end) = channel();
    let spawn = |run: Box<dyn FnOnce() -> String + Send>| {
        let ended = ended.clone();
        // Nobody listens any more once the first one has ended.
        std::thread::spawn(move || _ = ended.send(run()));
    };
    spawn(Box::new(move || wait_for_signal(&signals)));
    spawn(Box::new({
        let device = device.clone();
        move || {
            device.wait_until_failed();
            "the interface is gone".into()
        }
    }));
    spawn(Box::new({
        let (control, device, log) = (control.clone(), device.clone(), log.clone());
        move || match control.serve(&device, &log) {
            Ok(()) => "the control socket is gone".into(),
            Err(e) => format!("the control socket failed: {e}"),
        }
    }));
    let reason = end.recv().unwrap_or_default();
    log.verbose(format_args!("Shutting down: {reason}"));
    control.close();
    // Now, not at the end: by then it may be that of the next daemon.
    drop(file);
    device.close();
    Ok(())
}

/// Starts this program again with the interface and the socket already open.
fn continue_in_background(tun: &LinuxTun, listener: &UnixListener, level: Level) -> io::Result<()> {
    let with_output = std::env::var_os(LOG_LEVEL).is_some() && level != Level::Silent;
    let output = || if with_output { Stdio::inherit() } else { Stdio::null() };
    // Copies above the numbers they get in the end, so that none is overwritten.
    let copy = |fd: RawFd| {
        // SAFETY: no pointers; the new descriptor has no other owner.
        unsafe {
            check(libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10)).map(|fd| OwnedFd::from_raw_fd(fd))
        }
    };
    let (tun, listener) = (copy(tun.as_fd().as_raw_fd())?, copy(listener.as_raw_fd())?);
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(std::env::args_os().skip(1))
        .env(TUN_FD, "3")
        .env(CONTROL_FD, "4")
        .env(FOREGROUND, "1")
        .stdin(Stdio::null())
        .stdout(output())
        .stderr(output());
    // SAFETY: only system calls without pointers between `fork` and `exec`.
    unsafe {
        command.pre_exec(move || {
            check(libc::dup2(tun.as_raw_fd(), 3))?;
            check(libc::dup2(listener.as_raw_fd(), 4))?;
            Ok(())
        });
    }
    // It goes on without us.
    command.spawn().map(drop)
}

/// From now on the signals that end the daemon are read from the descriptor.
fn block_signals() -> io::Result<OwnedFd> {
    // SAFETY: `signals` is initialized by sigemptyset and outlives the calls.
    unsafe {
        let mut signals: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut signals);
        libc::sigaddset(&raw mut signals, libc::SIGTERM);
        libc::sigaddset(&raw mut signals, libc::SIGINT);
        check(libc::sigprocmask(libc::SIG_BLOCK, &raw const signals, std::ptr::null_mut()))?;
        let fd = check(libc::signalfd(-1, &raw const signals, libc::SFD_CLOEXEC))?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn wait_for_signal(signals: &OwnedFd) -> String {
    let mut info = [0_u8; size_of::<libc::signalfd_siginfo>()];
    loop {
        // SAFETY: the pointer and the size describe `info`.
        let size = unsafe { libc::read(signals.as_raw_fd(), info.as_mut_ptr().cast(), info.len()) };
        if size > 0 {
            return "a signal".into();
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return format!("no signals can be read: {error}");
        }
    }
}
