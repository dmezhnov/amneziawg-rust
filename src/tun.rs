//! The network interface whose packets go through the tunnel.

mod linux;

pub use linux::LinuxTun;
use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Up,
    Down,
    /// The new MTU.
    Mtu(usize),
}

pub trait Tun: Send + Sync {
    /// Waits for packets and appends each as `headroom` free bytes and the packet.
    /// Fails after [`Self::close`] and when the interface is gone, both with
    /// [`io::ErrorKind::BrokenPipe`]. With [`io::ErrorKind::InvalidData`] only one
    /// packet is lost.
    fn read(&self, packets: &mut Vec<Vec<u8>>, headroom: usize) -> io::Result<()>;

    /// Hands IP packets over to the system.
    fn write(&self, packets: &[&[u8]]) -> io::Result<()>;

    fn mtu(&self) -> io::Result<usize>;

    /// Waits for a change, the first time for the current state. `None` when the
    /// interface is gone or closed.
    fn next_event(&self) -> Option<Event>;

    fn close(&self);
}

/// Interface without a system behind it: the test is the system.
#[cfg(test)]
pub mod channel {
    use super::*;
    use crate::queue::WorkQueue;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Default)]
    struct Outbound {
        packets: WorkQueue<Vec<u8>>,
        events: WorkQueue<Event>,
        closed: AtomicBool,
    }

    pub struct ChannelTun {
        outbound: Arc<Outbound>,
        inbound: Sender<Vec<u8>>,
    }

    /// The system's side of the interface.
    pub struct Host {
        outbound: Arc<Outbound>,
        inbound: Mutex<Receiver<Vec<u8>>>,
    }

    impl Host {
        /// Sends a packet into the tunnel.
        pub fn send(&self, packet: Vec<u8>) {
            self.outbound.packets.push(packet);
        }

        /// Reports a change of the interface.
        pub fn change(&self, event: Event) {
            self.outbound.events.push(event);
        }

        /// The next packet out of the tunnel.
        pub fn receive(&self, timeout: Duration) -> Option<Vec<u8>> {
            self.inbound.lock().unwrap().recv_timeout(timeout).ok()
        }
    }

    pub fn new() -> (ChannelTun, Host) {
        let outbound = Arc::new(Outbound::default());
        let (sender, inbound) = channel();
        (
            ChannelTun { outbound: outbound.clone(), inbound: sender },
            Host { outbound, inbound: Mutex::new(inbound) },
        )
    }

    impl Tun for ChannelTun {
        fn read(&self, packets: &mut Vec<Vec<u8>>, headroom: usize) -> io::Result<()> {
            let packet = self.outbound.packets.pop().ok_or(io::ErrorKind::BrokenPipe)?;
            if self.outbound.closed.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            packets.push([vec![0; headroom], packet].concat());
            Ok(())
        }

        fn write(&self, packets: &[&[u8]]) -> io::Result<()> {
            for packet in packets {
                self.inbound.send(packet.to_vec()).map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            Ok(())
        }

        fn mtu(&self) -> io::Result<usize> {
            Ok(1420)
        }

        fn next_event(&self) -> Option<Event> {
            self.outbound.events.pop()
        }

        fn close(&self) {
            self.outbound.closed.store(true, Ordering::SeqCst);
            self.outbound.packets.close();
            self.outbound.events.close();
        }
    }
}
