//! The device: its state, its threads and its configuration.

mod receive;
mod send;
#[cfg(test)]
mod tests;
mod timers;

use crate::allowed_ips::AllowedIps;
use crate::config::Config;
use crate::cookie::CookieChecker;
use crate::crypto::Key;
use crate::keypair::IndexTable;
use crate::log::Log;
use crate::noise::Identity;
use crate::peer::{InBatch, OutBatch, Peer};
use crate::queue::{InFlight, Job, WorkQueue};
use crate::ratelimiter::Ratelimiter;
use crate::route::Routes;
use crate::timers::Clock;
use crate::tun::{Event, Tun};
use crate::uapi::{AllowedIpChange, DeviceStatus, Error, PeerChange, PeerStatus, SetRequest};
use crate::udp::{Bind, Endpoint, Source};
use receive::HandshakeMessage;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

pub const DEFAULT_MTU: usize = 1420;
const MAX_MTU: usize = 65535 - crate::noise::MESSAGE_TRANSPORT_SIZE;
const MAX_PEERS: usize = 1 << 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum State {
    Down,
    Up,
    /// Final.
    Closed,
}

/// Our key and what is derived from it.
struct Own {
    identity: Identity,
    cookies: CookieChecker,
}

impl Own {
    fn new(private: Key) -> Arc<Self> {
        let identity = Identity::new(private);
        let cookies = CookieChecker::new(&identity.public);
        Arc::new(Self { identity, cookies })
    }
}

#[derive(Default)]
struct Net {
    bind: Option<Arc<Bind>>,
    port: u16,
    mark: u32,
}

enum CryptoJob {
    Seal(Arc<Peer>, Arc<Job<OutBatch>>),
    Open(Arc<Peer>, Arc<Job<InBatch>>),
}

/// Lock order: `state`, `set_lock`, `receivers`, `net`, `peers`, then the locks of
/// a peer.
pub struct Device {
    log: Log,
    tun: Box<dyn Tun>,
    mtu: AtomicUsize,
    /// A copy of the state for readers that do not wait for a change to finish.
    state_now: AtomicU8,
    state: Mutex<()>,
    /// Held while the configuration is changed or read as a whole.
    set_lock: Mutex<()>,
    config: RwLock<Arc<Config>>,
    own: RwLock<Arc<Own>>,
    net: RwLock<Net>,
    /// Threads that read from the current sockets. Held while the sockets change.
    receivers: Mutex<Vec<JoinHandle<()>>>,
    peers: RwLock<HashMap<Key, Arc<Peer>>>,
    allowed_ips: AllowedIps<Peer>,
    index_table: IndexTable<Peer>,
    crypto_jobs: WorkQueue<CryptoJob>,
    handshakes: WorkQueue<HandshakeMessage>,
    /// Packets read but not sent, and received but not written.
    outgoing: Arc<InFlight>,
    incoming: Arc<InFlight>,
    ratelimiter: Ratelimiter,
    /// On the clock; handshakes need a cookie until then.
    under_load_until: AtomicU64,
    clock: Clock,
    /// `None` when the system does not tell.
    routes: Option<Routes>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    failed: Mutex<bool>,
    failed_changed: Condvar,
}

impl Device {
    /// The device starts down and without a key.
    pub fn new(tun: Box<dyn Tun>, log: Log) -> io::Result<Arc<Self>> {
        let mtu = tun.mtu().unwrap_or_else(|e| {
            log.error(format_args!("Trouble determining MTU, assuming default: {e}"));
            DEFAULT_MTU
        });
        let routes = Routes::new()
            .inspect_err(|e| log.error(format_args!("Changes of the routes are not seen: {e}")))
            .ok();
        let device = Arc::new(Self {
            log,
            tun,
            mtu: AtomicUsize::new(mtu.min(MAX_MTU)),
            state_now: AtomicU8::new(State::Down as u8),
            state: Mutex::default(),
            set_lock: Mutex::default(),
            config: RwLock::default(),
            own: RwLock::new(Own::new(Key::default())),
            net: RwLock::default(),
            receivers: Mutex::default(),
            peers: RwLock::default(),
            allowed_ips: AllowedIps::default(),
            index_table: IndexTable::default(),
            crypto_jobs: WorkQueue::default(),
            handshakes: WorkQueue::default(),
            outgoing: Arc::default(),
            incoming: Arc::default(),
            ratelimiter: Ratelimiter::default(),
            under_load_until: AtomicU64::new(0),
            clock: Clock::default(),
            routes,
            threads: Mutex::default(),
            failed: Mutex::default(),
            failed_changed: Condvar::new(),
        });
        if let Err(e) = device.start_threads() {
            device.close();
            return Err(e);
        }
        Ok(device)
    }

    fn spawn(self: &Arc<Self>, name: &str, run: fn(&Self)) -> io::Result<JoinHandle<()>> {
        let device = self.clone();
        std::thread::Builder::new().name(name.into()).spawn(move || run(&device))
    }

    fn start_threads(self: &Arc<Self>) -> io::Result<()> {
        let mut threads = self.threads.lock().unwrap();
        for _ in 0..std::thread::available_parallelism()?.get() {
            threads.push(self.spawn("crypto", Self::run_crypto_jobs)?);
            threads.push(self.spawn("handshake", Self::run_handshakes)?);
        }
        threads.push(self.spawn("timers", Self::run_timers)?);
        threads.push(self.spawn("tun-reader", Self::run_tun_reader)?);
        threads.push(self.spawn("routes", Self::run_routes)?);
        let device = self.clone();
        let events = std::thread::Builder::new().name("tun-events".into());
        threads.push(events.spawn(move || device.run_tun_events())?);
        Ok(())
    }

    fn run_crypto_jobs(&self) {
        while let Some(job) = self.crypto_jobs.pop() {
            match job {
                CryptoJob::Seal(peer, job) => self.seal_and_send(&peer, &job),
                CryptoJob::Open(peer, job) => self.open_and_deliver(&peer, &job),
            }
        }
    }

    /// The device follows its interface.
    fn run_tun_events(self: &Arc<Self>) {
        while let Some(event) = self.tun.next_event() {
            match event {
                // The reason of a failure is in the log.
                Event::Up => _ = self.up(),
                Event::Down => self.down(),
                Event::Mtu(mtu) => self.set_mtu(mtu),
            }
        }
        self.fail();
    }

    /// Forgets our side of the path to a peer when the system would now use
    /// another one.
    fn run_routes(&self) {
        let Some(routes) = &self.routes else { return };
        loop {
            match routes.wait() {
                Ok(true) => {}
                Ok(false) => return,
                Err(e) => {
                    self.log.error(format_args!("Changes of the routes are no longer seen: {e}"));
                    return;
                }
            }
            let mark = self.net.read().unwrap().mark;
            for peer in self.all_peers() {
                let endpoint = *peer.endpoint.lock().unwrap();
                let Some(Endpoint { addr: SocketAddr::V4(to), source: Some(source) }) = endpoint
                else {
                    continue;
                };
                let Source { ip: IpAddr::V4(from), interface } = source else { continue };
                // Without an answer everything stays as it is.
                if routes.interface(*to.ip(), from, mark).is_ok_and(|now| now != interface) {
                    let mut current = peer.endpoint.lock().unwrap();
                    if *current == endpoint {
                        *current = Some(SocketAddr::V4(to).into());
                    }
                }
            }
        }
    }

    fn state(&self) -> State {
        match self.state_now.load(Ordering::SeqCst) {
            0 => State::Down,
            1 => State::Up,
            _ => State::Closed,
        }
    }

    fn set_state(&self, state: State) {
        self.state_now.store(state as u8, Ordering::SeqCst);
    }

    fn is_up(&self) -> bool {
        self.state() == State::Up
    }

    fn config(&self) -> Arc<Config> {
        self.config.read().unwrap().clone()
    }

    fn own(&self) -> Arc<Own> {
        self.own.read().unwrap().clone()
    }

    fn all_peers(&self) -> Vec<Arc<Peer>> {
        self.peers.read().unwrap().values().cloned().collect()
    }

    fn peer(&self, public_key: &Key) -> Option<Arc<Peer>> {
        self.peers.read().unwrap().get(public_key).cloned()
    }

    pub fn set_mtu(&self, mtu: usize) {
        let mtu = mtu.min(MAX_MTU);
        if self.mtu.swap(mtu, Ordering::Relaxed) != mtu {
            self.log.verbose(format_args!("MTU updated: {mtu}"));
        }
    }

    pub fn up(self: &Arc<Self>) -> io::Result<()> {
        let _state = self.state.lock().unwrap();
        if self.state() != State::Down {
            return Ok(());
        }
        self.set_state(State::Up);
        if let Err(e) = self.update_bind() {
            self.log.error(format_args!("Unable to update bind: {e}"));
            self.set_state(State::Down);
            self.close_bind(&mut self.receivers.lock().unwrap());
            return Err(e);
        }
        // A configuration in progress starts its new peers itself.
        let _set = self.set_lock.lock().unwrap();
        for peer in self.all_peers() {
            self.start_peer(&peer);
            if !peer.persistent_keepalive.lock().unwrap().is_zero() {
                self.send_keepalive(&peer);
            }
        }
        self.log.verbose("Interface is up");
        Ok(())
    }

    pub fn down(&self) {
        let _state = self.state.lock().unwrap();
        if self.state() == State::Up {
            self.set_state(State::Down);
            self.stop_everything();
            self.log.verbose("Interface is down");
        }
    }

    fn stop_everything(&self) {
        self.close_bind(&mut self.receivers.lock().unwrap());
        for peer in self.all_peers() {
            self.stop_peer(&peer);
        }
    }

    /// Ends all threads. Not to be called from one of them.
    pub fn close(&self) {
        self.shut_down();
        // Without the locks: a thread may wait for them before it ends.
        for thread in self.threads.lock().unwrap().drain(..) {
            if thread.join().is_err() {
                self.log.error("A thread has panicked");
            }
        }
        self.fail();
    }

    fn shut_down(&self) {
        let _state = self.state.lock().unwrap();
        let _set = self.set_lock.lock().unwrap();
        if self.state() == State::Closed {
            return;
        }
        self.set_state(State::Closed);
        self.log.verbose("Device closing");
        self.tun.close();
        self.stop_everything();
        self.remove_all_peers();
        self.crypto_jobs.close();
        self.handshakes.close();
        self.clock.wake();
        if let Some(routes) = &self.routes {
            routes.close();
        }
    }

    /// The device cannot go on; the owner should close it.
    fn fail(&self) {
        *self.failed.lock().unwrap() = true;
        self.failed_changed.notify_all();
    }

    /// Returns when the interface is gone or the device is closed.
    pub fn wait_until_failed(&self) {
        let _failed =
            self.failed_changed.wait_while(self.failed.lock().unwrap(), |failed| !*failed).unwrap();
    }

    fn close_bind(&self, receivers: &mut Vec<JoinHandle<()>>) {
        // The receivers send too, so they must not be joined under this lock.
        let bind = self.net.write().unwrap().bind.take();
        if let Some(bind) = bind {
            bind.close();
        }
        for receiver in receivers.drain(..) {
            if receiver.join().is_err() {
                self.log.error("A receiver has panicked");
            }
        }
    }

    /// Opens the sockets again, for a new port or after the device went up.
    fn update_bind(self: &Arc<Self>) -> io::Result<()> {
        let mut receivers = self.receivers.lock().unwrap();
        self.close_bind(&mut receivers);
        if !self.is_up() {
            return Ok(());
        }
        let mut net = self.net.write().unwrap();
        let bind = match Bind::open(net.port, net.mark) {
            Ok(bind) => Arc::new(bind),
            Err(e) => {
                net.port = 0;
                return Err(e);
            }
        };
        net.port = bind.port;
        net.bind = Some(bind.clone());
        drop(net);
        self.forget_sources();
        for family in bind.families() {
            let (device, bind) = (self.clone(), bind.clone());
            let thread = std::thread::Builder::new().name(format!("udp-{family:?}"));
            receivers.push(thread.spawn(move || device.run_receiver(&bind, family))?);
        }
        self.log.verbose(format_args!("Listening on port {}", bind.port));
        Ok(())
    }

    fn set_port(self: &Arc<Self>, port: u16) -> io::Result<()> {
        {
            let mut net = self.net.write().unwrap();
            // Unlike the original: the same port again must not interrupt anybody.
            if port != 0 && net.port == port && net.bind.is_some() {
                return Ok(());
            }
            net.port = port;
        }
        self.update_bind()
    }

    fn set_mark(&self, mark: u32) -> io::Result<()> {
        {
            let mut net = self.net.write().unwrap();
            net.mark = mark;
            net.bind.as_ref().map_or(Ok(()), |bind| bind.set_mark(mark))?;
        }
        self.forget_sources();
        Ok(())
    }

    /// The system chooses our side of the paths again.
    fn forget_sources(&self) {
        self.all_peers().iter().for_each(|peer| peer.forget_source());
    }

    fn set_private_key(&self, private: Key) {
        if self.own().identity.private == private {
            return;
        }
        let own = Own::new(private);
        self.remove_peer(&own.identity.public);
        *self.own.write().unwrap() = own.clone();
        for peer in self.all_peers() {
            let mut handshake = peer.handshake.lock().unwrap();
            handshake.set_identity(&own.identity);
            self.index_table.remove(handshake.clear());
            handshake.last_sent = None;
            peer.keypairs.read().unwrap().expire();
        }
    }

    fn add_peer(&self, public_key: Key) -> Result<Arc<Peer>, String> {
        let mut peers = self.peers.write().unwrap();
        if peers.len() >= MAX_PEERS {
            return Err("too many peers".into());
        }
        let peer = Arc::new(Peer::new(&self.own().identity, public_key));
        self.log.verbose(format_args!("{peer} - Created"));
        peers.insert(public_key, peer.clone());
        Ok(peer)
    }

    fn remove_peer(&self, public_key: &Key) {
        let peer = self.peers.write().unwrap().remove(public_key);
        if let Some(peer) = peer {
            self.log.verbose(format_args!("{peer} - Removing"));
            self.allowed_ips.remove_peer(&peer);
            self.stop_peer(&peer);
        }
    }

    fn remove_all_peers(&self) {
        for peer in self.all_peers() {
            self.remove_peer(&peer.public_key);
        }
    }

    fn start_peer(&self, peer: &Peer) {
        let _lifecycle = peer.lifecycle.lock().unwrap();
        if peer.is_running() {
            return;
        }
        peer.handshake.lock().unwrap().last_sent = None;
        peer.timers.restart_attempts(&self.config().timings);
        peer.timers.sent_last_minute_handshake.store(false, Ordering::Relaxed);
        peer.timers.need_another_keepalive.store(false, Ordering::Relaxed);
        peer.running.store(true, Ordering::SeqCst);
    }

    /// Whoever adds a session, an index or a packet checks `running` under the
    /// lock taken here, so nothing is left behind.
    fn stop_peer(&self, peer: &Peer) {
        let _lifecycle = peer.lifecycle.lock().unwrap();
        if peer.running.swap(false, Ordering::SeqCst) {
            peer.timers.cancel_all();
            self.forget_sessions(peer);
        }
    }

    fn forget_sessions(&self, peer: &Peer) {
        let mut handshake = peer.handshake.lock().unwrap();
        self.index_table.remove(handshake.clear());
        self.index_table.retire(peer.keypairs.write().unwrap().clear());
        drop(handshake);
        peer.staged.lock().unwrap().clear();
    }

    /// Applies the lines of a `set` request, or none of them if one is wrong.
    pub fn set(self: &Arc<Self>, text: &str) -> Result<(), Error> {
        let _set = self.set_lock.lock().unwrap();
        if self.state() == State::Closed {
            return Err(Error::new(libc::EIO, "the device is closed"));
        }
        let request = SetRequest::parse(text, &self.config())?;
        let net_error = |what| move |e| Error::new(libc::EADDRINUSE, format!("{what}: {e}"));

        *self.config.write().unwrap() = Arc::new(request.config);
        if let Some(private) = request.private_key {
            self.set_private_key(private);
        }
        if let Some(mark) = request.fwmark {
            self.set_mark(mark).map_err(net_error("failed to update fwmark"))?;
        }
        if let Some(port) = request.listen_port {
            self.set_port(port).map_err(net_error("failed to set listen_port"))?;
        }
        if request.replace_peers {
            self.remove_all_peers();
        }
        request.peers.into_iter().try_for_each(|change| self.change_peer(change))
    }

    fn change_peer(&self, change: PeerChange) -> Result<(), Error> {
        if change.remove {
            self.remove_peer(&change.public_key);
            return Ok(());
        }
        if change.public_key == self.own().identity.public {
            return Ok(());
        }
        let peer = match self.peer(&change.public_key) {
            Some(peer) => peer,
            None if change.update_only => return Ok(()),
            None => self
                .add_peer(change.public_key)
                .map_err(|e| Error::new(libc::EINVAL, format!("failed to create new peer: {e}")))?,
        };
        if let Some(key) = change.preshared_key {
            peer.handshake.lock().unwrap().set_preshared_key(key);
        }
        if let Some(addr) = change.endpoint {
            *peer.endpoint.lock().unwrap() = Some(addr.into());
        }
        let mut turned_on = false;
        if let Some(interval) = change.persistent_keepalive {
            let old = std::mem::replace(&mut *peer.persistent_keepalive.lock().unwrap(), interval);
            turned_on = old.is_zero() && !interval.is_zero();
        }
        if change.replace_allowed_ips {
            self.allowed_ips.remove_peer(&peer);
        }
        for (what, prefix) in change.allowed_ips {
            match what {
                AllowedIpChange::Add => self.allowed_ips.insert(prefix, &peer),
                AllowedIpChange::Remove => self.allowed_ips.remove(prefix, &peer),
            }
        }
        {
            let mut relay = peer.relay.lock().unwrap();
            if let Some(key) = change.relay_key {
                relay.key = key;
            }
            if let Some(path) = change.relay_path {
                relay.path = path;
            }
        }
        if self.is_up() {
            self.start_peer(&peer);
            if turned_on {
                self.send_keepalive(&peer);
            }
            self.send_staged(&peer);
        }
        Ok(())
    }

    /// The answer to `get`.
    pub fn get(&self) -> String {
        let _set = self.set_lock.lock().unwrap();
        let mut out = String::new();
        let (listen_port, fwmark) = {
            let net = self.net.read().unwrap();
            (net.port, net.mark)
        };
        DeviceStatus {
            private_key: &self.own().identity.private,
            listen_port,
            fwmark,
            config: &self.config(),
        }
        .write(&mut out);
        for peer in self.all_peers() {
            let preshared_key = *peer.handshake.lock().unwrap().preshared_key();
            let endpoint = peer.endpoint.lock().unwrap().map(|endpoint| endpoint.addr);
            let persistent_keepalive = *peer.persistent_keepalive.lock().unwrap();
            let relay = peer.relay.lock().unwrap().clone();
            PeerStatus {
                public_key: &peer.public_key,
                preshared_key: &preshared_key,
                endpoint,
                last_handshake: Duration::from_nanos(peer.last_handshake.load(Ordering::Relaxed)),
                tx_bytes: peer.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: peer.rx_bytes.load(Ordering::Relaxed),
                persistent_keepalive,
                relay: &relay,
                allowed_ips: &self.allowed_ips.prefixes(&peer),
            }
            .write(&mut out);
        }
        out
    }
}
