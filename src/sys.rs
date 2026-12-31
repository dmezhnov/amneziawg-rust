//! Linux calls that the standard library does not have.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

pub fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

pub fn check_size(result: isize) -> io::Result<usize> {
    usize::try_from(result).map_err(|_| io::Error::last_os_error())
}

pub fn set_option(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let size = size_of_val(&value) as libc::socklen_t;
    // SAFETY: the pointer and the size describe `value`, which outlives the call.
    check(unsafe { libc::setsockopt(fd, level, name, (&raw const value).cast(), size) })?;
    Ok(())
}

pub fn get_option(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut size = size_of_val(&value) as libc::socklen_t;
    // SAFETY: the pointers describe `value` and `size`, which outlive the call.
    check(unsafe { libc::getsockopt(fd, level, name, (&raw mut value).cast(), &raw mut size) })?;
    Ok(value)
}

pub fn socket(
    domain: libc::c_int,
    kind: libc::c_int,
    protocol: libc::c_int,
) -> io::Result<OwnedFd> {
    // SAFETY: no pointers; the new descriptor has no other owner.
    unsafe {
        let fd = check(libc::socket(domain, kind | libc::SOCK_CLOEXEC, protocol))?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// A route socket that gets the messages of the multicast `groups`.
pub fn netlink_socket(groups: libc::c_int) -> io::Result<OwnedFd> {
    let socket = socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE)?;
    // SAFETY: all zeroes is a valid sockaddr_nl; the pointer and the size describe it.
    unsafe {
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = groups.cast_unsigned();
        let size = size_of_val(&addr) as libc::socklen_t;
        check(libc::bind(socket.as_raw_fd(), (&raw const addr).cast(), size))?;
    }
    Ok(socket)
}

/// Throws away what waits in a socket, whose arrival was all that mattered.
pub fn drain(socket: &impl AsRawFd) {
    let mut buf = [0_u8; 4096];
    loop {
        let flags = libc::MSG_DONTWAIT | libc::MSG_TRUNC;
        // SAFETY: the pointer and the size describe `buf`.
        let result = check_size(unsafe {
            libc::recv(socket.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), flags)
        });
        match result {
            Ok(1..) => {}
            // Messages were lost, but more may wait.
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(0) | Err(_) => return,
        }
    }
}

pub fn poll_fd(fd: &impl AsRawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd { fd: fd.as_raw_fd(), events, revents: 0 }
}

/// Waits for one of `fds`; `false` after `timeout` milliseconds, -1 is forever.
pub fn wait(fds: &mut [libc::pollfd], timeout: libc::c_int) -> io::Result<bool> {
    loop {
        // SAFETY: the pointer and the length describe `fds`.
        match check(unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other.map(|ready| ready > 0),
        }
    }
}

/// Wakes the threads that wait for a descriptor, once and for all.
pub struct Stop(OwnedFd);

/// Readable after [`Stop::stop`].
impl AsFd for Stop {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Stop {
    pub fn new() -> io::Result<Self> {
        // SAFETY: no pointers; the new descriptor has no other owner.
        unsafe {
            let fd = check(libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK))?;
            Ok(Self(OwnedFd::from_raw_fd(fd)))
        }
    }

    pub fn stop(&self) {
        // SAFETY: no pointers. It only fails when the counter is full, which is as good.
        unsafe { libc::eventfd_write(self.0.as_raw_fd(), 1) };
    }

    /// Waits until `fd` is ready for `events`; `false` when stopped.
    pub fn wait_for(&self, fd: &impl AsRawFd, events: libc::c_short) -> io::Result<bool> {
        let mut fds = [poll_fd(fd, events), poll_fd(&self.0, libc::POLLIN)];
        wait(&mut fds, -1)?;
        Ok(fds[1].revents == 0)
    }

    /// The same for at most `timeout` milliseconds.
    pub fn wait_at_most(&self, fd: &impl AsRawFd, timeout: libc::c_int) -> io::Result<bool> {
        let mut fds = [poll_fd(fd, libc::POLLIN), poll_fd(&self.0, libc::POLLIN)];
        wait(&mut fds, timeout)?;
        Ok(fds[1].revents == 0)
    }
}
