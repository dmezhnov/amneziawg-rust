//! The control socket, over which `awg` talks to the daemon.

use crate::device::Device;
use crate::log::Log;
use crate::sys::{Stop, check, poll_fd, wait};
use crate::uapi::Error;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DIRECTORY: &str = "/var/run/amneziawg";

pub fn socket_path(interface: &str) -> PathBuf {
    Path::new(DIRECTORY).join(format!("{interface}.sock"))
}

/// Makes the socket, only for the owner. Replaces one that nobody listens to.
/// Changes the umask for a moment, so no other thread should make files.
pub fn listen(path: &Path) -> io::Result<UnixListener> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    // SAFETY: no pointers, no errors.
    let old_mask = unsafe { libc::umask(0o077) };
    let result = bind(path);
    // SAFETY: as above.
    unsafe { libc::umask(old_mask) };
    result
}

fn bind(path: &Path) -> io::Result<UnixListener> {
    match UnixListener::bind(path) {
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
        other => return other,
    }
    if UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AddrInUse, "unix socket in use"));
    }
    fs::remove_file(path)?;
    UnixListener::bind(path)
}

/// The socket at `path` and a watch over its directory.
pub struct Control {
    listener: UnixListener,
    path: PathBuf,
    changes: OwnedFd,
    stop: Stop,
}

impl Control {
    pub fn new(listener: UnixListener, path: PathBuf) -> io::Result<Self> {
        // `accept` must not wait for a client that has given up.
        listener.set_nonblocking(true)?;
        let directory = path.parent().unwrap_or(Path::new("/"));
        let name = std::ffi::CString::new(directory.as_os_str().as_bytes())?;
        // SAFETY: the name is a C string; the new descriptor has no other owner.
        let changes = unsafe {
            let changes = check(libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK))?;
            let changes = OwnedFd::from_raw_fd(changes);
            // Not the file itself: the kernel reports that its number of links has
            // changed shortly before its name is gone, and nothing after that.
            let events = libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_DELETE_SELF;
            check(libc::inotify_add_watch(changes.as_raw_fd(), name.as_ptr(), events))?;
            changes
        };
        Ok(Self { listener, path, changes, stop: Stop::new()? })
    }

    /// Answers requests until the file of the socket is gone or [`Self::close`].
    pub fn serve(&self, device: &Arc<Device>, log: &Arc<Log>) -> io::Result<()> {
        while self.path.symlink_metadata().is_ok() {
            let mut fds = [
                poll_fd(&self.listener, libc::POLLIN),
                poll_fd(&self.changes, libc::POLLIN),
                poll_fd(&self.stop.as_fd(), libc::POLLIN),
            ];
            wait(&mut fds, -1)?;
            if fds[2].revents != 0 {
                return Ok(());
            }
            if fds[1].revents != 0 {
                let mut events = [0_u8; 4096];
                // SAFETY: the pointer and the size describe `events`. What they say
                // does not matter: the loop looks at the file.
                unsafe {
                    libc::read(self.changes.as_raw_fd(), events.as_mut_ptr().cast(), events.len())
                };
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let (device, thread_log) = (device.clone(), log.clone());
                    let thread = std::thread::Builder::new().name("control".into());
                    let spawned = thread.spawn(move || {
                        if let Err(e) = answer(&stream, &device, &thread_log) {
                            thread_log.verbose(format_args!("Control connection: {e}"));
                        }
                    });
                    if let Err(e) = spawned {
                        log.error(format_args!("No thread for a control connection: {e}"));
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn close(&self) {
        self.stop.stop();
    }
}

/// Reads up to an empty line. `None` when the client leaves before it: half a
/// request must not be applied.
fn read_request(reader: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut text = String::new();
    loop {
        let start = text.len();
        if reader.read_line(&mut text)? == 0 || !text.ends_with('\n') {
            return Ok(None);
        }
        if text[start..] == *"\n" {
            return Ok(Some(text));
        }
    }
}

/// Answers the requests of one client until it leaves.
fn answer(stream: &UnixStream, device: &Arc<Device>, log: &Log) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut writer = stream;
    while let Some(request) = read_request(&mut reader)? {
        let (operation, rest) = request.split_once('\n').unwrap_or_default();
        let result = match operation {
            "set=1" => device.set(rest).map(|()| String::new()),
            "get=1" if rest == "\n" => Ok(device.get()),
            "get=1" => Err(Error::new(libc::EINVAL, "trailing text in UAPI get")),
            _ => {
                log.error("Invalid UAPI operation");
                return Ok(());
            }
        };
        let answer = match result {
            Ok(status) => format!("{status}errno=0\n\n"),
            Err(error) => {
                log.error(&error);
                format!("errno={}\n\n", error.errno)
            }
        };
        writer.write_all(answer.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests() {
        let read = |text: &str| read_request(&mut text.as_bytes()).unwrap();
        assert_eq!(read("get=1\n\nset=1\n").as_deref(), Some("get=1\n\n"));
        assert_eq!(read("set=1\na=b\n\n").as_deref(), Some("set=1\na=b\n\n"));
        for unfinished in ["", "set=1\n", "set=1\na=b\n", "set=1\na=b\nc"] {
            assert_eq!(read(unfinished), None, "{unfinished:?}");
        }
    }
}
