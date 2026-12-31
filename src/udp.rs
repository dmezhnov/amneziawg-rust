//! The UDP sockets of the device: one for IPv4 and one for IPv6 on the same port.
//!
//! The kernel merges datagrams of equal size on their way in and splits them on
//! their way out, and one call moves several of these.

use crate::sys::{Stop, check, get_option, poll_fd, set_option, socket, wait};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::ops::Range;
use std::os::fd::{AsRawFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

const BUFFER_SIZE: libc::c_int = 7 << 20;
/// Attempts to find a port that is free for both families.
const PORT_ATTEMPTS: usize = 100;
const MAX_DATAGRAM: usize = 65535;
/// Messages per call, each of up to [`MAX_SEGMENTS`] datagrams.
const RECEIVE_BATCH: usize = 8;
/// The limit of the kernel.
const MAX_SEGMENTS: usize = 64;
/// Of a merged message, less the headers of IPv4 and UDP.
const MAX_PAYLOAD: usize = 65535 - 20 - 8;

/// Our side of the path to a peer: answers leave from where its packets arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub ip: IpAddr,
    pub interface: u32,
}

/// Where a peer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub addr: SocketAddr,
    /// `None`: the system chooses.
    pub source: Option<Source>,
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Self { addr, source: None }
    }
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
    stop: Stop,
    /// Whether the kernel splits large messages for us.
    can_split: AtomicBool,
}

/// An address as the system has it.
fn to_system(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: all zeroes is valid for all three types, and the storage is large
    // and aligned enough for the other two.
    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        let size = match addr {
            SocketAddr::V4(addr) => {
                let out = &mut *(&raw mut storage).cast::<libc::sockaddr_in>();
                out.sin_family = libc::AF_INET as libc::sa_family_t;
                out.sin_port = addr.port().to_be();
                out.sin_addr.s_addr = u32::from_ne_bytes(addr.ip().octets());
                size_of_val(out)
            }
            SocketAddr::V6(addr) => {
                let out = &mut *(&raw mut storage).cast::<libc::sockaddr_in6>();
                out.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                out.sin6_port = addr.port().to_be();
                out.sin6_addr.s6_addr = addr.ip().octets();
                out.sin6_scope_id = addr.scope_id();
                size_of_val(out)
            }
        };
        (storage, size as libc::socklen_t)
    }
}

fn from_system(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    // SAFETY: the family says which of the types this is.
    unsafe {
        match libc::c_int::from(storage.ss_family) {
            libc::AF_INET => {
                let addr = &*ptr::from_ref(storage).cast::<libc::sockaddr_in>();
                let ip = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
                Some(SocketAddrV4::new(ip, u16::from_be(addr.sin_port)).into())
            }
            libc::AF_INET6 => {
                let addr = &*ptr::from_ref(storage).cast::<libc::sockaddr_in6>();
                let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
                let port = u16::from_be(addr.sin6_port);
                Some(SocketAddrV6::new(ip, port, 0, addr.sin6_scope_id).into())
            }
            _ => None,
        }
    }
}

/// Control messages of one message: the source and the size of the segments.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
struct Control([u8; 128]);

impl Control {
    const EMPTY: Self = Self([0; 128]);

    fn push<T>(&mut self, used: &mut usize, level: libc::c_int, kind: libc::c_int, data: T) {
        // SAFETY: these only compute sizes.
        let (space, size, start) = unsafe {
            let size = size_of::<T>() as libc::c_uint;
            (libc::CMSG_SPACE(size) as usize, libc::CMSG_LEN(size), libc::CMSG_LEN(0) as usize)
        };
        let place = &mut self.0[*used..*used + space];
        // SAFETY: all zeroes is a valid header; both writes stay in `place`.
        unsafe {
            let mut header: libc::cmsghdr = std::mem::zeroed();
            header.cmsg_len = size as _;
            header.cmsg_level = level;
            header.cmsg_type = kind;
            place.as_mut_ptr().cast::<libc::cmsghdr>().write_unaligned(header);
            place[start..].as_mut_ptr().cast::<T>().write_unaligned(data);
        }
        *used += space;
    }

    fn push_source(&mut self, used: &mut usize, source: &Source) {
        match source.ip {
            IpAddr::V4(ip) => {
                let info = libc::in_pktinfo {
                    ipi_ifindex: source.interface as _,
                    ipi_spec_dst: libc::in_addr { s_addr: u32::from_ne_bytes(ip.octets()) },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                self.push(used, libc::IPPROTO_IP, libc::IP_PKTINFO, info);
            }
            IpAddr::V6(ip) => {
                let info = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr { s6_addr: ip.octets() },
                    ipi6_ifindex: source.interface as _,
                };
                self.push(used, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info);
            }
        }
    }
}

/// The source and the segment size in the control messages of `message`.
///
/// # Safety
/// `message` must be as the kernel left it after a successful receive.
unsafe fn parse_control(message: &libc::msghdr) -> (Option<Source>, Option<usize>) {
    let (mut source, mut segment) = (None, None);
    // SAFETY: the kernel only writes whole control messages, with the data of
    // the type that belongs to their level and type.
    unsafe {
        let mut next = libc::CMSG_FIRSTHDR(message);
        while let Some(header) = next.as_ref() {
            let data = libc::CMSG_DATA(header);
            match (header.cmsg_level, header.cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info = data.cast::<libc::in_pktinfo>().read_unaligned();
                    let ip = Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes());
                    source = Some(Source { ip: ip.into(), interface: info.ipi_ifindex as u32 });
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info = data.cast::<libc::in6_pktinfo>().read_unaligned();
                    let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                    source = Some(Source { ip: ip.into(), interface: info.ipi6_ifindex as u32 });
                }
                (libc::SOL_UDP, libc::UDP_GRO) => {
                    let size = data.cast::<libc::c_int>().read_unaligned();
                    segment = usize::try_from(size).ok().filter(|size| *size > 0);
                }
                _ => {}
            }
            next = libc::CMSG_NXTHDR(message, header);
        }
    }
    (source, segment)
}

fn open_socket(family: Family, port: u16, mark: u32) -> io::Result<UdpSocket> {
    let (domain, any): (_, IpAddr) = match family {
        Family::V4 => (libc::AF_INET, Ipv4Addr::UNSPECIFIED.into()),
        Family::V6 => (libc::AF_INET6, Ipv6Addr::UNSPECIFIED.into()),
    };
    let socket = UdpSocket::from(socket(domain, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0)?);
    let fd = socket.as_raw_fd();
    for (forced, plain) in
        [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)]
    {
        // Going over the system limit needs a privilege; less is fine too.
        if set_option(fd, libc::SOL_SOCKET, forced, BUFFER_SIZE).is_err() {
            set_option(fd, libc::SOL_SOCKET, plain, BUFFER_SIZE)?;
        }
    }
    match family {
        Family::V4 => set_option(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?,
        Family::V6 => {
            set_option(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
            set_option(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
        }
    }
    // Without it every datagram comes alone.
    let _ = set_option(fd, libc::SOL_UDP, libc::UDP_GRO, 1);
    set_mark(&socket, mark)?;
    let (addr, size) = to_system(SocketAddr::new(any, port));
    // SAFETY: the pointer and the size describe `addr`.
    check(unsafe { libc::bind(fd, (&raw const addr).cast(), size) })?;
    Ok(socket)
}

fn set_mark(socket: &UdpSocket, mark: u32) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    // Setting even the default mark needs a privilege.
    if get_option(fd, libc::SOL_SOCKET, libc::SO_MARK)?.cast_unsigned() == mark {
        return Ok(());
    }
    set_option(fd, libc::SOL_SOCKET, libc::SO_MARK, mark.cast_signed())
}

/// Splits packets of these sizes into runs that can go as one message: all of
/// one size, only the last one may be shorter.
fn runs(sizes: &[usize]) -> Vec<Range<usize>> {
    let mut runs = Vec::new();
    let mut start = 0;
    while start < sizes.len() {
        let segment = sizes[start];
        let mut total = segment;
        let mut end = start + 1;
        while end < sizes.len()
            && end - start < MAX_SEGMENTS
            && sizes[end - 1] == segment
            && (1..=segment).contains(&sizes[end])
            && total + sizes[end] <= MAX_PAYLOAD
        {
            total += sizes[end];
            end += 1;
        }
        runs.push(start..end);
        start = end;
    }
    runs
}

/// Sends every run as one message. On an error also says how many went out.
fn send_runs(
    fd: RawFd,
    packets: &[&[u8]],
    runs: &[Range<usize>],
    endpoint: &Endpoint,
) -> Result<(), (usize, io::Error)> {
    let (addr, addr_size) = to_system(endpoint.addr);
    let mut parts: Vec<libc::iovec> = packets
        .iter()
        .map(|packet| libc::iovec {
            iov_base: packet.as_ptr().cast_mut().cast(),
            iov_len: packet.len(),
        })
        .collect();
    let mut controls = vec![Control::EMPTY; runs.len()];
    let mut messages: Vec<libc::mmsghdr> = Vec::with_capacity(runs.len());
    for (run, control) in runs.iter().zip(&mut controls) {
        let mut used = 0;
        if let Some(source) = &endpoint.source {
            control.push_source(&mut used, source);
        }
        if run.len() > 1 {
            let segment = packets[run.start].len() as u16;
            control.push(&mut used, libc::SOL_UDP, libc::UDP_SEGMENT, segment);
        }
        // SAFETY: all zeroes is a valid mmsghdr.
        let mut message: libc::mmsghdr = unsafe { std::mem::zeroed() };
        let header = &mut message.msg_hdr;
        header.msg_name = (&raw const addr).cast_mut().cast();
        header.msg_namelen = addr_size;
        header.msg_iov = parts[run.clone()].as_mut_ptr();
        header.msg_iovlen = run.len() as _;
        if used > 0 {
            header.msg_control = control.0.as_mut_ptr().cast();
            header.msg_controllen = used as _;
        }
        messages.push(message);
    }
    let mut sent = 0;
    while sent < messages.len() {
        let rest = &mut messages[sent..];
        // SAFETY: the messages point to `addr`, `parts` and `controls`, which outlive
        // the call and do not move; the kernel does not write to them.
        match check(unsafe { libc::sendmmsg(fd, rest.as_mut_ptr(), rest.len() as _, 0) }) {
            Ok(count) => sent += count as usize,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait(&mut [poll_fd(&fd, libc::POLLOUT)], -1).map_err(|e| (sent, e))?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err((sent, e)),
        }
    }
    Ok(())
}

impl Bind {
    /// Port 0 picks a free one.
    pub fn open(port: u16, mark: u32) -> io::Result<Self> {
        let (v4, v6) = Self::open_pair(port, mark)?;
        let any = v4.as_ref().or(v6.as_ref()).ok_or(io::ErrorKind::Unsupported)?;
        let port = any.local_addr()?.port();
        let can_split = get_option(any.as_raw_fd(), libc::SOL_UDP, libc::UDP_SEGMENT).is_ok();
        Ok(Self {
            v4,
            v6,
            port,
            closed: AtomicBool::new(false),
            stop: Stop::new()?,
            can_split: AtomicBool::new(can_split),
        })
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

    /// Makes [`Receiver::receive`] return `false`. The port is free once the last
    /// reference is gone.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.stop.stop();
    }

    pub fn receiver(&self, family: Family) -> io::Result<Receiver<'_>> {
        Ok(Receiver {
            bind: self,
            socket: self.socket(family)?,
            buffers: vec![0; RECEIVE_BATCH * MAX_DATAGRAM],
            is_empty: true,
        })
    }

    /// Sends the packets in order and stops at the first error.
    pub fn send(&self, packets: &[&[u8]], endpoint: &Endpoint) -> io::Result<()> {
        let family = if endpoint.addr.is_ipv4() { Family::V4 } else { Family::V6 };
        let fd = self.socket(family)?.as_raw_fd();
        let one_by_one = |count: usize| (0..count).map(|n| n..n + 1).collect::<Vec<_>>();
        let sizes: Vec<usize> = packets.iter().map(|packet| packet.len()).collect();
        let runs = if self.can_split.load(Ordering::Relaxed) {
            runs(&sizes)
        } else {
            one_by_one(sizes.len())
        };
        let Err((sent, error)) = send_runs(fd, packets, &runs, endpoint) else {
            return Ok(());
        };
        if runs[sent].len() == 1 {
            return Err(error);
        }
        match error.raw_os_error() {
            // The network card cannot do checksums.
            Some(libc::EIO) => self.can_split.store(false, Ordering::Relaxed),
            // A segment does not fit the path to this peer: it needs fragments.
            Some(libc::EINVAL | libc::EMSGSIZE) => {}
            _ => return Err(error),
        }
        let rest = &packets[runs[sent].start..];
        send_runs(fd, rest, &one_by_one(rest.len()), endpoint).map_err(|(_, error)| error)
    }
}

/// The reading side of one socket, with its buffers.
pub struct Receiver<'a> {
    bind: &'a Bind,
    socket: &'a UdpSocket,
    buffers: Vec<u8>,
    /// The last call took everything there was.
    is_empty: bool,
}

impl Receiver<'_> {
    /// Waits for datagrams and appends them. Returns `false` when closed.
    pub fn receive(&mut self, out: &mut Vec<(Vec<u8>, Endpoint)>) -> io::Result<bool> {
        while !self.bind.closed.load(Ordering::SeqCst) {
            if self.is_empty && !self.bind.stop.wait_for(self.socket, libc::POLLIN)? {
                break;
            }
            match self.receive_now(out) {
                Ok(count) => {
                    self.is_empty = count < RECEIVE_BATCH;
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.is_empty = true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// Returns the number of messages, which may hold several datagrams.
    fn receive_now(&mut self, out: &mut Vec<(Vec<u8>, Endpoint)>) -> io::Result<usize> {
        // SAFETY: all zeroes is valid for these types.
        let (mut names, mut messages) = unsafe {
            (
                std::mem::zeroed::<[libc::sockaddr_storage; RECEIVE_BATCH]>(),
                std::mem::zeroed::<[libc::mmsghdr; RECEIVE_BATCH]>(),
            )
        };
        let mut controls = [Control::EMPTY; RECEIVE_BATCH];
        let mut chunks = self.buffers.as_chunks_mut::<MAX_DATAGRAM>().0.iter_mut();
        let mut parts: [libc::iovec; RECEIVE_BATCH] = std::array::from_fn(|_| {
            let buffer = chunks.next().expect("a buffer for each message");
            libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() }
        });
        for (i, message) in messages.iter_mut().enumerate() {
            let header = &mut message.msg_hdr;
            header.msg_name = (&raw mut names[i]).cast();
            header.msg_namelen = size_of_val(&names[i]) as _;
            header.msg_iov = &raw mut parts[i];
            header.msg_iovlen = 1;
            header.msg_control = controls[i].0.as_mut_ptr().cast();
            header.msg_controllen = size_of_val(&controls[i]) as _;
        }
        // SAFETY: the messages point to `names`, `parts`, `controls` and the buffers,
        // which outlive the call and do not move.
        let count = check(unsafe {
            libc::recvmmsg(
                self.socket.as_raw_fd(),
                messages.as_mut_ptr(),
                RECEIVE_BATCH as _,
                0,
                ptr::null_mut(),
            )
        })? as usize;
        for (i, message) in messages[..count].iter().enumerate() {
            let Some(addr) = from_system(&names[i]) else { continue };
            // SAFETY: the kernel has just filled in this message.
            let (source, segment) = unsafe { parse_control(&message.msg_hdr) };
            let endpoint = Endpoint { addr, source };
            let start = i * MAX_DATAGRAM;
            let data = &self.buffers[start..start + message.msg_len as usize];
            let datagrams = data.chunks(segment.unwrap_or(MAX_DATAGRAM));
            out.extend(datagrams.map(|datagram| (datagram.to_vec(), endpoint)));
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: [(Family, &str); 2] = [(Family::V4, "127.0.0.1"), (Family::V6, "::1")];

    fn receive(bind: &Bind, family: Family, count: usize) -> Vec<(Vec<u8>, Endpoint)> {
        let mut receiver = bind.receiver(family).unwrap();
        let mut got = Vec::new();
        while got.len() < count {
            assert!(receiver.receive(&mut got).unwrap());
        }
        got
    }

    #[test]
    fn both_families_on_one_port() {
        let (a, b) = (Bind::open(0, 0).unwrap(), Bind::open(0, 0).unwrap());
        assert_ne!(a.port, b.port);
        for (family, ip) in LOCAL {
            if !b.families().contains(&family) {
                continue;
            }
            let ip = ip.parse().unwrap();
            // Among them: a merged run, a shorter end and an empty datagram.
            let sizes = [5, 1200, 1200, 1200, 700, 700, 900, 0, 0, 3, 65000, 65000];
            let packets: Vec<Vec<u8>> =
                sizes.iter().enumerate().map(|(i, size)| vec![i as u8; *size]).collect();
            let slices: Vec<&[u8]> = packets.iter().map(|packet| &packet[..]).collect();
            a.send(&slices, &SocketAddr::new(ip, b.port).into()).unwrap();
            // The empty ones are nothing to us and come as nothing.
            let got = receive(&b, family, sizes.len() - 2);
            let filled: Vec<&Vec<u8>> = packets.iter().filter(|p| !p.is_empty()).collect();
            assert!(got.iter().map(|(data, _)| data).eq(filled), "{family:?}");
            for (_, from) in &got {
                assert_eq!(from.addr, SocketAddr::new(ip, a.port));
                assert_eq!(from.source.expect("our address").ip, ip);
            }
        }
        let busy = Bind::open(a.port, 0).err().expect("the port is taken");
        assert_eq!(busy.kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn answers_leave_from_the_address_that_was_asked() {
        let (a, b) = (Bind::open(0, 0).unwrap(), Bind::open(0, 0).unwrap());
        let asked = SocketAddr::from(([127, 0, 0, 77], b.port));
        a.send(&[b"question"], &asked.into()).unwrap();
        let from = receive(&b, Family::V4, 1)[0].1;
        b.send(&[b"to", b"us"], &from).unwrap();
        assert!(receive(&a, Family::V4, 2).iter().all(|(_, from)| from.addr == asked));
        b.send(&[b"to us"], &from.addr.into()).unwrap();
        let other = receive(&a, Family::V4, 1)[0].1.addr;
        assert_ne!(other, asked, "without the source the system chooses another one");
    }

    #[test]
    fn runs_of_packets() {
        let lengths = |sizes: &[usize]| {
            let runs = runs(sizes);
            assert!(runs.iter().flat_map(Range::clone).eq(0..sizes.len()));
            runs.iter().map(ExactSizeIterator::len).collect::<Vec<_>>()
        };
        assert_eq!(lengths(&[]), []);
        assert_eq!(lengths(&[9]), [1]);
        assert_eq!(lengths(&[9, 9, 9]), [3]);
        assert_eq!(lengths(&[9, 9, 8, 8, 9]), [3, 1, 1]);
        assert_eq!(lengths(&[0, 0, 5, 0, 5]), [1; 5]);
        assert_eq!(lengths(&[1; 130]), [64, 64, 2]);
        assert_eq!(lengths(&[1400; 60]), [46, 14], "64 KB at most");
    }

    #[test]
    fn a_failed_run_goes_one_by_one() {
        let (a, b) = (Bind::open(0, 0).unwrap(), Bind::open(0, 0).unwrap());
        // Too large for one message, so it is not a run, and too large at all.
        let to = SocketAddr::from(([127, 0, 0, 1], b.port)).into();
        let large = vec![0; 65535];
        assert!(a.send(&[b"first", &large, b"last"], &to).is_err());
        assert_eq!(receive(&b, Family::V4, 1)[0].0, b"first");
        a.can_split.store(false, Ordering::Relaxed);
        a.send(&[b"one", b"two"], &to).unwrap();
        assert_eq!(receive(&b, Family::V4, 2).len(), 2);
    }

    #[test]
    fn close_ends_a_waiting_receiver() {
        let bind = Bind::open(0, 0).unwrap();
        std::thread::scope(|scope| {
            let receiver = scope
                .spawn(|| bind.receiver(Family::V4).unwrap().receive(&mut Vec::new()).unwrap());
            std::thread::sleep(std::time::Duration::from_millis(20));
            bind.close();
            assert!(!receiver.join().unwrap());
        });
        let port = bind.port;
        drop(bind);
        Bind::open(port, 0).expect("the port is free again");
    }
}
