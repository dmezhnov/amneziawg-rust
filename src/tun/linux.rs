//! An interface of `/dev/net/tun`.

use super::{Event, Tun};
use crate::offload::{MAX_HEAD, VNET_HEADER_SIZE, coalesce, split};
use crate::sys::{Stop, check, check_size, drain, netlink_socket, socket};
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;

const DEVICE: &str = "/dev/net/tun";
const BATCH: usize = 128;
const FLAGS: libc::c_int = libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_VNET_HDR;
const TCP_OFFLOADS: libc::c_uint = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
/// Since Linux 6.2.
const UDP_OFFLOADS: libc::c_uint = libc::TUN_F_USO4 | libc::TUN_F_USO6;
/// Milliseconds between looks at the interface when nothing wakes us.
const PROBE_INTERVAL: libc::c_int = 1000;

pub struct LinuxTun {
    file: OwnedFd,
    /// For requests about the interface; stays in the network namespace where
    /// the interface was made.
    control: OwnedFd,
    /// Something is readable when an interface changes.
    links: OwnedFd,
    udp_offload: bool,
    stop: Stop,
    read_buffer: Mutex<Vec<u8>>,
    reported: Mutex<Reported>,
}

/// The last events.
#[derive(Default)]
struct Reported {
    is_up: Option<bool>,
    mtu: Option<usize>,
}

fn request(name: &str) -> io::Result<libc::ifreq> {
    // SAFETY: all zeroes is a valid ifreq.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // The last byte stays zero.
    if name.len() >= request.ifr_name.len() || name.contains('\0') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "wrong interface name"));
    }
    for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    Ok(request)
}

fn ioctl(fd: &OwnedFd, number: libc::Ioctl, request: &mut libc::ifreq) -> io::Result<()> {
    // SAFETY: only used with numbers that take a pointer to an ifreq.
    check(unsafe { libc::ioctl(fd.as_raw_fd(), number, &raw mut *request) })?;
    Ok(())
}

impl LinuxTun {
    /// Makes the interface, or takes over one that is persistent. An empty name
    /// or one with `%d` lets the system choose.
    pub fn create(name: &str, mtu: usize) -> io::Result<Self> {
        let mut request = request(name)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(DEVICE)
            .map_err(|e| io::Error::new(e.kind(), format!("{DEVICE}: {e}")))?;
        let file = OwnedFd::from(file);
        request.ifr_ifru.ifru_flags = FLAGS as libc::c_short;
        ioctl(&file, libc::TUNSETIFF as libc::Ioctl, &mut request)?;
        Self::from_fd(file, mtu)
    }

    /// `file` is an interface made by [`Self::create`], maybe in another process.
    pub fn from_fd(file: OwnedFd, mtu: usize) -> io::Result<Self> {
        let set_offloads = |offloads: libc::c_uint| {
            let number = libc::TUNSETOFFLOAD as libc::Ioctl;
            // SAFETY: the argument is a number.
            check(unsafe { libc::ioctl(file.as_raw_fd(), number, libc::c_ulong::from(offloads)) })
        };
        let mut current = request("")?;
        ioctl(&file, libc::TUNGETIFF as libc::Ioctl, &mut current)?;
        // SAFETY: TUNGETIFF fills in the flags.
        let flags = libc::c_int::from(unsafe { current.ifr_ifru.ifru_flags });
        if flags & FLAGS != FLAGS {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not an interface of ours"));
        }
        set_offloads(TCP_OFFLOADS)?;
        let udp_offload = set_offloads(TCP_OFFLOADS | UDP_OFFLOADS).is_ok();
        let tun = Self {
            file,
            control: socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?,
            links: netlink_socket(libc::RTMGRP_LINK)?,
            udp_offload,
            stop: Stop::new()?,
            read_buffer: Mutex::new(vec![0; VNET_HEADER_SIZE + 65535]),
            reported: Mutex::default(),
        };
        let mut request = self::request(&tun.name()?)?;
        request.ifr_ifru.ifru_mtu = mtu as libc::c_int;
        ioctl(&tun.control, libc::SIOCSIFMTU as libc::Ioctl, &mut request)?;
        Ok(tun)
    }

    /// The current name: the interface may be renamed at any time.
    pub fn name(&self) -> io::Result<String> {
        let mut request = request("")?;
        ioctl(&self.file, libc::TUNGETIFF as libc::Ioctl, &mut request)?;
        let name = request.ifr_name.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
        String::from_utf8(name).map_err(io::Error::other)
    }

    fn read_once(&self, buffer: &mut [u8]) -> io::Result<usize> {
        // SAFETY: the pointer and the size describe `buffer`.
        check_size(unsafe {
            libc::read(self.file.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len())
        })
    }

    /// `None` when the interface is gone.
    fn is_up(&self) -> Option<bool> {
        // An empty write is refused as such only while there is an interface. The
        // original also tells up from down by it, but kernels check the size first.
        // SAFETY: nothing is read from the pointer.
        let result = unsafe { libc::write(self.file.as_raw_fd(), [0_u8; 0].as_ptr().cast(), 0) };
        match check_size(result).map_err(|e| e.raw_os_error()) {
            Err(Some(libc::EIO)) => return Some(false),
            Err(Some(libc::EINVAL)) => {}
            _ => return None,
        }
        let mut request = request(&self.name().ok()?).ok()?;
        match ioctl(&self.control, libc::SIOCGIFFLAGS as libc::Ioctl, &mut request) {
            // SAFETY: SIOCGIFFLAGS fills in the flags.
            Ok(()) => {
                let flags = libc::c_int::from(unsafe { request.ifr_ifru.ifru_flags });
                Some(flags & libc::IFF_UP != 0)
            }
            // It was moved to another network namespace, where we cannot look.
            Err(_) => Some(true),
        }
    }
}

impl AsFd for LinuxTun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl Tun for LinuxTun {
    fn read(&self, packets: &mut Vec<Vec<u8>>, headroom: usize) -> io::Result<()> {
        let mut buffer = self.read_buffer.lock().unwrap();
        while packets.len() < BATCH {
            match self.read_once(&mut buffer) {
                Ok(size) => split(&mut buffer[..size], headroom, packets)?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if !packets.is_empty() {
                        break;
                    }
                    if !self.stop.wait_for(&self.file, libc::POLLIN)? {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.raw_os_error() == Some(libc::EBADFD) => {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn write(&self, packets: &[&[u8]]) -> io::Result<()> {
        let mut result = Ok(());
        let mut parts = Vec::new();
        for group in coalesce(packets, self.udp_offload) {
            let mut head = [0; MAX_HEAD];
            parts.clear();
            parts.extend(group.parts(&mut head).map(|part| libc::iovec {
                iov_base: part.as_ptr().cast_mut().cast(),
                iov_len: part.len(),
            }));
            // SAFETY: the parts point to slices that outlive the call; it only reads them.
            let written = check_size(unsafe {
                libc::writev(self.file.as_raw_fd(), parts.as_ptr(), parts.len() as libc::c_int)
            });
            if let Err(e) = written {
                // The others may still get through.
                result = Err(e);
            }
        }
        result
    }

    fn mtu(&self) -> io::Result<usize> {
        let mut request = request(&self.name()?)?;
        ioctl(&self.control, libc::SIOCGIFMTU as libc::Ioctl, &mut request)?;
        // SAFETY: SIOCGIFMTU fills in the MTU.
        let mtu = unsafe { request.ifr_ifru.ifru_mtu };
        usize::try_from(mtu).map_err(io::Error::other)
    }

    fn next_event(&self) -> Option<Event> {
        let mut reported = self.reported.lock().unwrap();
        loop {
            let is_up = self.is_up()?;
            if let Ok(mtu) = self.mtu()
                && reported.mtu.replace(mtu) != Some(mtu)
            {
                return Some(Event::Mtu(mtu));
            }
            if reported.is_up.replace(is_up) != Some(is_up) {
                return Some(if is_up { Event::Up } else { Event::Down });
            }
            if !self.stop.wait_at_most(&self.links, PROBE_INTERVAL).ok()? {
                return None;
            }
            drain(&self.links);
        }
    }

    fn close(&self) {
        self.stop.stop();
    }
}
