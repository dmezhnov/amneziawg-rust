//! The UDP sockets of the device: one for IPv4 and one for IPv6 on the same port.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

const BUFFER_SIZE: libc::c_int = 7 << 20;
/// Attempts to find a port that is free for both families.
const PORT_ATTEMPTS: usize = 100;
const MAX_DATAGRAM: usize = 65535;
const BATCH: usize = 128;

/// Where a peer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub addr: SocketAddr,
}

impl Endpoint {
    /// The source as covered by a cookie.
    pub fn cookie_source(&self) -> Vec<u8> {
        let port = self.addr.port().to_be_bytes();
        match self.addr {
            SocketAddr::V4(addr) => [&addr.ip().octets()[..], &port].concat(),
            SocketAddr::V6(addr) => [&addr.ip().octets()[..], &port].concat(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

pub struct Bind {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    pub port: u16,
    closed: AtomicBool,
    /// Readable after [`Self::close`].
    stop: OwnedFd,
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

fn set_option(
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

fn open_socket(family: Family, port: u16, mark: u32) -> io::Result<UdpSocket> {
    let domain = match family {
        Family::V4 => libc::AF_INET,
        Family::V6 => libc::AF_INET6,
    };
    let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: no pointers; the new descriptor is owned by `socket` alone.
    let socket = unsafe { UdpSocket::from_raw_fd(check(libc::socket(domain, kind, 0))?) };
    let fd = socket.as_raw_fd();
    for (forced, plain) in
        [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)]
    {
        // Going over the system limit needs a privilege; less is fine too.
        if set_option(fd, libc::SOL_SOCKET, forced, BUFFER_SIZE).is_err() {
            set_option(fd, libc::SOL_SOCKET, plain, BUFFER_SIZE)?;
        }
    }
    set_mark(&socket, mark)?;
    let result = match family {
        Family::V4 => {
            // SAFETY: all zeroes is a valid sockaddr_in.
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = domain as libc::sa_family_t;
            addr.sin_port = port.to_be();
            // SAFETY: the pointer and the size describe `addr`.
            unsafe { libc::bind(fd, (&raw const addr).cast(), size_of_val(&addr) as _) }
        }
        Family::V6 => {
            set_option(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
            // SAFETY: all zeroes is a valid sockaddr_in6.
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = domain as libc::sa_family_t;
            addr.sin6_port = port.to_be();
            // SAFETY: the pointer and the size describe `addr`.
            unsafe { libc::bind(fd, (&raw const addr).cast(), size_of_val(&addr) as _) }
        }
    };
    check(result)?;
    Ok(socket)
}

fn set_mark(socket: &UdpSocket, mark: u32) -> io::Result<()> {
    // Setting even the default mark needs a privilege.
    let mut current: libc::c_int = 0;
    let mut size = size_of_val(&current) as libc::socklen_t;
    let fd = socket.as_raw_fd();
    // SAFETY: the pointers describe `current` and `size`, which outlive the call.
    check(unsafe {
        let value = (&raw mut current).cast();
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_MARK, value, &raw mut size)
    })?;
    if current.cast_unsigned() == mark {
        return Ok(());
    }
    set_option(fd, libc::SOL_SOCKET, libc::SO_MARK, mark.cast_signed())
}

fn wait(fds: &mut [libc::pollfd]) -> io::Result<()> {
    loop {
        // SAFETY: the pointer and the length describe `fds`.
        match check(unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, -1) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other.map(|_| ()),
        }
    }
}

fn poll_fd(fd: &impl AsRawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd { fd: fd.as_raw_fd(), events, revents: 0 }
}

impl Bind {
    /// Port 0 picks a free one.
    pub fn open(port: u16, mark: u32) -> io::Result<Self> {
        // SAFETY: no pointers; the new descriptor is owned by `stop` alone.
        let stop = unsafe {
            OwnedFd::from_raw_fd(check(libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK))?)
        };
        let (v4, v6) = Self::open_pair(port, mark)?;
        let any = v4.as_ref().or(v6.as_ref()).ok_or(io::ErrorKind::Unsupported)?;
        let port = any.local_addr()?.port();
        Ok(Self { v4, v6, port, closed: AtomicBool::new(false), stop })
    }

    fn open_pair(port: u16, mark: u32) -> io::Result<(Option<UdpSocket>, Option<UdpSocket>)> {
        let open = |family, port| match open_socket(family, port, mark) {
            Ok(socket) => Ok(Some(socket)),
            // The system may have only one of the families.
            Err(e)
                if matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        };
        let mut attempt = 1;
        loop {
            let v4 = open(Family::V4, port)?;
            let v6_port = match &v4 {
                Some(socket) => socket.local_addr()?.port(),
                None => port,
            };
            match open(Family::V6, v6_port) {
                Err(e)
                    if e.kind() == io::ErrorKind::AddrInUse
                        && port == 0
                        && attempt < PORT_ATTEMPTS =>
                {
                    attempt += 1;
                }
                v6 => return Ok((v4, v6?)),
            }
        }
    }

    pub fn families(&self) -> Vec<Family> {
        let mut families = Vec::new();
        if self.v4.is_some() {
            families.push(Family::V4);
        }
        if self.v6.is_some() {
            families.push(Family::V6);
        }
        families
    }

    fn socket(&self, family: Family) -> io::Result<&UdpSocket> {
        match family {
            Family::V4 => self.v4.as_ref(),
            Family::V6 => self.v6.as_ref(),
        }
        .ok_or_else(|| io::ErrorKind::Unsupported.into())
    }

    pub fn set_mark(&self, mark: u32) -> io::Result<()> {
        [&self.v4, &self.v6].into_iter().flatten().try_for_each(|socket| set_mark(socket, mark))
    }

    /// Makes [`Self::receive`] return `false`. The port is free once the last
    /// reference is gone.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        // SAFETY: the counter is not at its maximum, so the call does not fail.
        unsafe { libc::eventfd_write(self.stop.as_raw_fd(), 1) };
    }

    /// Waits for datagrams and appends them. Returns `false` when closed.
    pub fn receive(&self, family: Family, out: &mut Vec<(Vec<u8>, Endpoint)>) -> io::Result<bool> {
        let socket = self.socket(family)?;
        let mut buf = [0; MAX_DATAGRAM];
        while !self.closed.load(Ordering::SeqCst) {
            match socket.recv_from(&mut buf) {
                Ok((size, addr)) => {
                    out.push((buf[..size].to_vec(), Endpoint { addr }));
                    if out.len() == BATCH {
                        return Ok(true);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if !out.is_empty() {
                        return Ok(true);
                    }
                    wait(&mut [poll_fd(socket, libc::POLLIN), poll_fd(&self.stop, libc::POLLIN)])?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    pub fn send(&self, packets: &[&[u8]], endpoint: &Endpoint) -> io::Result<()> {
        let family = if endpoint.addr.is_ipv4() { Family::V4 } else { Family::V6 };
        let socket = self.socket(family)?;
        for packet in packets {
            loop {
                match socket.send_to(packet, endpoint.addr) {
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        wait(&mut [poll_fd(socket, libc::POLLOUT)])?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_families_on_one_port() {
        let (a, b) = (Bind::open(0, 0).unwrap(), Bind::open(0, 0).unwrap());
        assert_ne!(a.port, b.port);
        for (family, ip) in [(Family::V4, "127.0.0.1"), (Family::V6, "::1")] {
            if !b.families().contains(&family) {
                continue;
            }
            let to = Endpoint { addr: SocketAddr::new(ip.parse().unwrap(), b.port) };
            a.send(&[b"one", b"two"], &to).unwrap();
            let mut got = Vec::new();
            while got.len() < 2 {
                assert!(b.receive(family, &mut got).unwrap());
            }
            assert_eq!([&got[0].0[..], &got[1].0], [b"one", b"two"]);
            assert_eq!(got[0].1.addr, SocketAddr::new(ip.parse().unwrap(), a.port));
        }
        let busy = Bind::open(a.port, 0).err().expect("the port is taken");
        assert_eq!(busy.kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn close_ends_a_waiting_receiver() {
        let bind = Bind::open(0, 0).unwrap();
        std::thread::scope(|scope| {
            let receiver = scope.spawn(|| bind.receive(Family::V4, &mut Vec::new()).unwrap());
            std::thread::sleep(std::time::Duration::from_millis(20));
            bind.close();
            assert!(!receiver.join().unwrap());
        });
        let port = bind.port;
        drop(bind);
        Bind::open(port, 0).expect("the port is free again");
    }
}
