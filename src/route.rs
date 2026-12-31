//! Changes of the IPv4 routes: a peer may then be reached from another address.

use crate::sys::{Stop, check, check_size, drain, netlink_socket, set_option};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};

const HEADER: usize = size_of::<libc::nlmsghdr>();
/// Of `rtmsg`.
const ROUTE_HEADER: usize = 12;
const NLMSG_ERROR: u16 = libc::NLMSG_ERROR as u16;

pub struct Routes {
    changes: OwnedFd,
    questions: OwnedFd,
    sequence: AtomicU32,
    stop: Stop,
}

fn attribute(message: &mut Vec<u8>, kind: u16, value: [u8; 4]) {
    message.extend_from_slice(&8_u16.to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&value);
}

fn question(to: Ipv4Addr, from: Ipv4Addr, mark: u32, sequence: u32) -> Vec<u8> {
    let mut message = Vec::with_capacity(HEADER + ROUTE_HEADER + 24);
    let size = (HEADER + ROUTE_HEADER + 24) as u32;
    message.extend_from_slice(&size.to_ne_bytes());
    message.extend_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
    message.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    message.extend_from_slice(&[0; 4]);
    // Family and the lengths of both prefixes; the rest is zero.
    message.extend_from_slice(&[libc::AF_INET as u8, 32, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    attribute(&mut message, libc::RTA_DST, to.octets());
    attribute(&mut message, libc::RTA_SRC, from.octets());
    attribute(&mut message, libc::RTA_MARK, mark.to_ne_bytes());
    message
}

/// The outgoing interface in the answer with `sequence`. `None`: not our answer.
fn answer(message: &[u8], sequence: u32) -> Option<io::Result<u32>> {
    let u16_at =
        |data: &[u8], at: usize| Some(u16::from_ne_bytes(data.get(at..at + 2)?.try_into().ok()?));
    let u32_at =
        |data: &[u8], at: usize| Some(u32::from_ne_bytes(data.get(at..at + 4)?.try_into().ok()?));
    let kind = u16_at(message, 4)?;
    if u32_at(message, 8)? != sequence {
        return None;
    }
    if kind == NLMSG_ERROR {
        let errno = u32_at(message, HEADER)?.cast_signed();
        return Some(Err(io::Error::from_raw_os_error(-errno)));
    }
    if kind != libc::RTM_NEWROUTE {
        return None;
    }
    let mut rest = message.get(HEADER + ROUTE_HEADER..)?;
    while let (Some(size), Some(kind)) = (u16_at(rest, 0), u16_at(rest, 2)) {
        let size = usize::from(size);
        if kind == libc::RTA_OIF && size == 8 {
            return u32_at(rest, 4).map(Ok);
        }
        if size < 4 {
            break;
        }
        rest = rest.get(size.next_multiple_of(4)..).unwrap_or_default();
    }
    Some(Err(io::ErrorKind::NotFound.into()))
}

impl Routes {
    pub fn new() -> io::Result<Self> {
        let questions = netlink_socket(0)?;
        let timeout = libc::timeval { tv_sec: 1, tv_usec: 0 };
        // SAFETY: the pointer and the size describe `timeout`.
        check(unsafe {
            libc::setsockopt(
                questions.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                size_of_val(&timeout) as libc::socklen_t,
            )
        })?;
        let changes = netlink_socket(libc::RTMGRP_IPV4_ROUTE)?;
        // A lost message is still a change: no error is needed.
        set_option(changes.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_NO_ENOBUFS, 1)?;
        Ok(Self { changes, questions, sequence: AtomicU32::new(0), stop: Stop::new()? })
    }

    /// Waits for a change; `false` when closed.
    pub fn wait(&self) -> io::Result<bool> {
        let is_open = self.stop.wait_for(&self.changes, libc::POLLIN)?;
        drain(&self.changes);
        Ok(is_open)
    }

    /// The interface through which the system sends such packets. For one thread
    /// at a time.
    pub fn interface(&self, to: Ipv4Addr, from: Ipv4Addr, mark: u32) -> io::Result<u32> {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let message = question(to, from, mark, sequence);
        let fd = self.questions.as_raw_fd();
        // SAFETY: the pointer and the size describe `message`.
        check_size(unsafe { libc::send(fd, message.as_ptr().cast(), message.len(), 0) })?;
        let mut buf = [0_u8; 4096];
        loop {
            // SAFETY: the pointer and the size describe `buf`.
            let size =
                check_size(unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) })?;
            if let Some(answer) = answer(&buf[..size], sequence) {
                return answer;
            }
        }
    }

    pub fn close(&self) {
        self.stop.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_way_to_ourselves() {
        let routes = Routes::new().unwrap();
        let local = Ipv4Addr::LOCALHOST;
        // SAFETY: the name is a C string.
        let loopback = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        for _ in 0..3 {
            assert_eq!(routes.interface(local, local, 0).unwrap(), loopback);
        }
        // Not an address of this machine.
        assert!(routes.interface(local, Ipv4Addr::new(192, 0, 2, 1), 0).is_err());
        assert_eq!(routes.interface(local, local, 0).unwrap(), loopback);
    }

    #[test]
    fn close_ends_the_wait() {
        let routes = Routes::new().unwrap();
        routes.close();
        while routes.wait().unwrap() {}
    }
}
