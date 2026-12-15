//! Relay sockets: one UDP socket per allocation, where peers send
//! traffic for the client.
//!
//! Sockets live in a slab, a `Vec` of slots reused through a free list,
//! and each is registered with the event loop under the token
//! [`token`]`(slot)`, so an event leads straight to
//! its socket without hashing.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;

use mio::net::UdpSocket;
use mio::{Interest, Registry, Token};

use crate::batch::SendBatch;
use crate::buffer::{human, set_buffers};
use crate::hooks::Counts;
use crate::stats::Sent;

/// The default relay ports: the dynamic range, as RFC 8656 (section
/// 7.2) recommends.
pub const DEFAULT_PORTS: RangeInclusive<u16> = 49152..=65535;

/// Random ports tried before giving up. With most ports free, the first
/// try almost always works; this bounds the work when nearly full.
const PORT_ATTEMPTS: usize = 32;

/// One open relay socket.
struct Relay {
    socket: UdpSocket,
    /// The relayed address it is bound to.
    addr: SocketAddr,
    /// What went through it so far.
    traffic: Traffic,
}

/// Data relayed through one socket since it was opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Queued to go out to peers.
    pub to_peers: Counts,
    /// Received from peers and passed on to the client.
    pub to_client: Counts,
}

/// The relay sockets of every allocation.
pub struct Relays {
    /// The address relayed transport addresses are bound on.
    ip: IpAddr,
    registry: Registry,
    /// The open sockets.
    slots: Vec<Option<Relay>>,
    /// Empty slots, reused before the `Vec` grows.
    free: Vec<usize>,
    /// Relayed address to slot, to close a socket when its allocation ends.
    by_addr: HashMap<SocketAddr, usize>,
    /// Receive and send buffer size asked for on each socket.
    buffer: usize,
    /// Ports relay sockets are bound on, chosen at random.
    ports: RangeInclusive<u16>,
    /// Set once the kernel has capped a relay buffer, so that is logged
    /// once rather than for every allocation.
    warned: bool,
    /// Datagrams queued to go out of one relay socket, sent together.
    pending: SendBatch,
    /// The slot whose socket `pending` is for.
    pending_slot: Option<usize>,
    /// Totals of every flush so far, for the stats.
    sent: Sent,
}

impl Relays {
    /// No sockets yet. New ones are bound on `ip`, given `buffer`-byte
    /// receive and send buffers, and registered with `registry`.
    pub fn new(ip: IpAddr, registry: Registry, buffer: usize, ports: RangeInclusive<u16>) -> Self {
        Self {
            ip,
            registry,
            ports,
            slots: Vec::new(),
            free: Vec::new(),
            by_addr: HashMap::new(),
            buffer,
            warned: false,
            pending: SendBatch::new(),
            pending_slot: None,
            sent: Sent::default(),
        }
    }

    /// Binds a socket on a random port from 49152 to 65535, registers
    /// it for reading, and returns its address.
    ///
    /// Random ports make relayed addresses hard to guess (RFC 6056).
    ///
    /// # Errors
    ///
    /// Fails if no free port was found in [`PORT_ATTEMPTS`] tries, or if
    /// binding or registering fails for another reason.
    pub fn open(&mut self) -> io::Result<SocketAddr> {
        for _ in 0..PORT_ATTEMPTS {
            let mut socket =
                match UdpSocket::bind(SocketAddr::new(self.ip, random_port(&self.ports)?)) {
                    Ok(socket) => socket,
                    Err(err) if err.kind() == io::ErrorKind::AddrInUse => continue,
                    Err(err) => return Err(err),
                };
            let addr = socket.local_addr()?;
            let granted = set_buffers(&socket, self.buffer);
            if granted < self.buffer && !self.warned {
                eprintln!(
                    "relay buffers capped at {} (asked {}): raise the kernel limit, see DEPLOYMENT.md",
                    human(granted),
                    human(self.buffer)
                );
                self.warned = true;
            }
            let slot = self.free.pop().unwrap_or(self.slots.len());
            self.registry
                .register(&mut socket, token(slot), Interest::READABLE)?;
            let relay = Some(Relay {
                socket,
                addr,
                traffic: Traffic::default(),
            });
            if slot == self.slots.len() {
                self.slots.push(relay);
            } else {
                self.slots[slot] = relay;
            }
            self.by_addr.insert(addr, slot);
            return Ok(addr);
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no free relay port found",
        ))
    }

    /// Deregisters and closes the socket bound to `addr`, if any, and
    /// returns what went through it.
    pub fn close(&mut self, addr: SocketAddr) -> Option<Traffic> {
        self.flush();
        let slot = self.by_addr.remove(&addr)?;
        let mut relay = self.slots[slot].take()?;
        // Deregistering can only fail if the socket was never registered;
        // closing it is what matters.
        let _ = self.registry.deregister(&mut relay.socket);
        self.free.push(slot);
        Some(relay.traffic)
    }

    /// The socket in `slot` (see [`slot`]) and the relayed
    /// address it is bound to.
    pub fn get(&self, slot: usize) -> Option<(&UdpSocket, SocketAddr)> {
        let relay = self.slots.get(slot)?.as_ref()?;
        Some((&relay.socket, relay.addr))
    }

    /// What went through the socket bound to `addr` so far.
    pub fn traffic(&self, addr: SocketAddr) -> Option<Traffic> {
        let slot = *self.by_addr.get(&addr)?;
        Some(self.slots[slot].as_ref()?.traffic)
    }

    /// Adds `counts` to what the socket in `slot` passed on to its client.
    pub fn delivered(&mut self, slot: usize, counts: Counts) {
        if let Some(Some(relay)) = self.slots.get_mut(slot) {
            relay.traffic.to_client.packets += counts.packets;
            relay.traffic.to_client.bytes += counts.bytes;
        }
    }

    /// Queues `data` for `peer`, to go out of the relay socket bound to
    /// `relayed` at the next [`Self::flush`].
    ///
    /// Datagrams for the same socket in a row are sent with one system
    /// call. A datagram for a different socket sends the queue first, so
    /// each socket's datagrams keep their order.
    pub fn queue(&mut self, relayed: SocketAddr, data: &[u8], peer: SocketAddr) {
        let Some(&slot) = self.by_addr.get(&relayed) else {
            return;
        };
        if let Some(Some(relay)) = self.slots.get_mut(slot) {
            relay.traffic.to_peers.add(data.len());
        }
        if self.pending_slot != Some(slot) || self.pending.is_full() {
            self.flush();
            self.pending_slot = Some(slot);
        }
        self.pending.push(data, peer);
    }

    /// Sends every queued datagram. Errors drop the datagrams, as UDP
    /// allows; see [`SendBatch::flush`].
    pub fn flush(&mut self) {
        if let Some(slot) = self.pending_slot.take() {
            match self.slots.get(slot).and_then(Option::as_ref) {
                Some(relay) => self.sent.add(self.pending.flush(&relay.socket)),
                None => self.pending.clear(),
            }
        }
    }

    /// What every flush to peers so far did with its datagrams.
    pub fn sent(&self) -> Sent {
        self.sent
    }

    /// How many relay sockets are open.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.by_addr.len()
    }
}

/// The event token of relay socket `slot`.
///
/// Tokens are laid out so a run queue indexed by token stays small: 0,
/// 1 and 2 are the UDP, TCP and TLS listeners, even tokens from 4 are
/// relay sockets, odd ones from 5 are TCP and TLS connections.
pub fn token(slot: usize) -> Token {
    Token(4 + 2 * slot)
}

/// The relay socket slot behind `token`, if it is a relay socket's.
pub fn slot(token: Token) -> Option<usize> {
    (token.0 >= 4 && token.0.is_multiple_of(2)).then(|| (token.0 - 4) / 2)
}

/// A uniformly random port from 49152 to 65535.
fn random_port(ports: &RangeInclusive<u16>) -> io::Result<u16> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    let count = u32::from(*ports.end()) - u32::from(*ports.start()) + 1;
    // At most 65536 ports: the remainder of a 32-bit random number is
    // uniform to within one part in 65536.
    let offset = u32::from_be_bytes(bytes) % count;
    Ok(*ports.start() + u16::try_from(offset).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mio::Poll;

    fn relays() -> (Poll, Relays) {
        let poll = Poll::new().unwrap();
        let registry = poll.registry().try_clone().unwrap();
        (
            poll,
            Relays::new(
                IpAddr::from([127, 0, 0, 1]),
                registry,
                64 * 1024,
                DEFAULT_PORTS,
            ),
        )
    }

    #[test]
    fn opens_sockets_on_random_dynamic_ports() {
        let (_poll, mut relays) = relays();
        let a = relays.open().unwrap();
        let b = relays.open().unwrap();
        assert_ne!(a, b);
        for addr in [a, b] {
            assert_eq!(addr.ip(), IpAddr::from([127, 0, 0, 1]));
            assert!(DEFAULT_PORTS.contains(&addr.port()));
        }
        assert_eq!(relays.len(), 2);
    }

    #[test]
    fn tokens_interleave_with_tcp_connections() {
        assert_eq!(token(0), Token(4));
        assert_eq!(token(5), Token(14));
        assert_eq!(slot(Token(14)), Some(5));
        // 0 to 2 are the listeners, odd tokens are connections.
        for listener in 0..4 {
            assert_eq!(slot(Token(listener)), None);
            assert_eq!(crate::tcp::connection(Token(listener)), None);
        }
        assert_eq!(slot(Token(9)), None);
        assert_eq!(crate::tcp::connection(Token(9)), Some(2));
        assert_eq!(crate::tcp::connection(Token(14)), None);
    }

    #[test]
    fn random_ports_stay_in_the_range() {
        for _ in 0..1000 {
            assert!((40000..=40003).contains(&random_port(&(40000..=40003)).unwrap()));
        }
        assert_eq!(random_port(&(5000..=5000)).unwrap(), 5000);
        assert!(random_port(&(0..=65535)).is_ok());
    }

    #[test]
    fn close_frees_the_slot_for_reuse() {
        let (_poll, mut relays) = relays();
        let a = relays.open().unwrap();
        relays.open().unwrap();
        relays.close(a);
        relays.close(a); // closing twice is harmless
        assert_eq!(relays.len(), 1);
        relays.open().unwrap();
        // The freed slot was reused instead of growing the slab.
        assert_eq!(relays.slots.len(), 2);
        assert_eq!(relays.len(), 2);
    }
}
