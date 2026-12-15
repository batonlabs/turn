//! One event loop: a listening socket, the relay sockets of its
//! allocations, and the `Server` state they share.
//!
//! I/O runs on a mio event loop (epoll on Linux, kqueue on macOS): the
//! thread waits for any registered socket to become readable, then gives
//! each readable socket a turn.

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token};
use turn::{FiveTuple, Transport, is_channel_data};

use crate::batch::{self, MAX_DATAGRAM, RecvBatch, SendBatch};
use crate::ready::ReadyQueue;
use crate::relay::Relays;
use crate::server::{Config, Server};
use crate::stats;

/// Identifies the listening socket in readiness events. Relay sockets
/// use tokens from 1 up.
const LISTENER: Token = Token(0);

/// Most readiness events taken from the OS per wakeup.
const EVENTS_CAPACITY: usize = 1024;

/// The listener gets a turn at least this often, counted in relay socket
/// turns. Every client's datagrams and requests arrive on the listener,
/// so under load it must not wait for every relay socket to have its turn.
const LISTENER_EVERY: usize = 16;

/// How often expired allocations are cleaned up.
const TICK: Duration = Duration::from_secs(1);

/// Runs an event loop on `socket` until an unrecoverable error.
///
/// `nonce_secret` keys the nonces; `relay_buffer` is the buffer size for
/// each relay socket; with `stats`, a line of counters is printed once a
/// second.
pub fn run(
    mut socket: UdpSocket,
    config: &Config,
    nonce_secret: &[u8],
    relay_buffer: usize,
    stats: bool,
) -> io::Result<()> {
    let local = socket.local_addr()?;
    let mut poll = Poll::new()?;
    poll.registry()
        .register(&mut socket, LISTENER, Interest::READABLE)?;
    let relays = Relays::new(config.relay_ip, poll.registry().try_clone()?, relay_buffer);
    let mut server = Server::new(config, nonce_secret, relays);

    let mut events = Events::with_capacity(EVENTS_CAPACITY);
    let mut io = Io {
        socket,
        local,
        received: RecvBatch::new(),
        to_clients: SendBatch::new(),
        response: [0u8; MAX_DATAGRAM],
    };
    let mut last_expire = 0;
    let mut stats_line = stats.then(|| StatsLine::new(&server, unix_now()));
    // Sockets that may still have datagrams after their last turn.
    let mut ready = ReadyQueue::default();
    loop {
        // Sleep until a socket is readable or a tick passes; but if
        // sockets are still waiting for a turn, only check for new events.
        let timeout = if ready.is_empty() {
            TICK
        } else {
            Duration::ZERO
        };
        if let Err(err) = poll.poll(&mut events, Some(timeout)) {
            if err.kind() == ErrorKind::Interrupted {
                continue; // a signal woke us; just wait again
            }
            return Err(err);
        }
        let pass_started = Instant::now();
        let now = unix_now();
        for event in &events {
            ready.push(event.token());
        }

        pass(&mut io, &mut server, &mut ready, now);
        if let Some(line) = &mut stats_line {
            line.pass(pass_started.elapsed());
        }

        if now != last_expire {
            server.expire(now);
            last_expire = now;
            if let Some(line) = &mut stats_line {
                line.print(&server, now);
            }
        }
    }
}

/// The `--stats` line: counters since the last line, and the longest
/// pass of the event loop in that time.
struct StatsLine {
    last: stats::Stats,
    last_at: u64,
    longest_pass: Duration,
}

impl StatsLine {
    fn new(server: &Server, now: u64) -> Self {
        Self {
            last: server.stats(),
            last_at: now,
            longest_pass: Duration::ZERO,
        }
    }

    /// Records how long one pass of the event loop took.
    fn pass(&mut self, took: Duration) {
        self.longest_pass = self.longest_pass.max(took);
    }

    /// Prints the change since the last line. It normally covers one
    /// second, more if the loop was busy for longer.
    fn print(&mut self, server: &Server, now: u64) {
        let totals = server.stats();
        eprintln!(
            "stats ({} s): longest pass {:.2} ms  allocations {}  {}",
            now - self.last_at,
            self.longest_pass.as_secs_f64() * 1000.0,
            server.allocation_count(),
            totals.since(&self.last)
        );
        self.last = totals;
        self.last_at = now;
        self.longest_pass = Duration::ZERO;
    }
}

/// The listening socket and the buffers its turns use.
struct Io {
    socket: UdpSocket,
    /// The listener's address: the server half of every 5-tuple.
    local: SocketAddr,
    /// Received datagrams, from clients and peers alike: one socket has a
    /// turn at a time.
    received: RecvBatch,
    /// Datagrams for clients, sent together from the listener.
    to_clients: SendBatch,
    /// Single responses: STUN replies and Data indications.
    response: [u8; MAX_DATAGRAM],
}

/// One pass of the event loop: every waiting socket gets one turn of one
/// batch, and goes to the back of the queue if it may have more. No
/// socket can hold the loop. The listener carries every client's traffic
/// and requests, so it also gets a turn every [`LISTENER_EVERY`] relay
/// socket turns.
fn pass(io: &mut Io, server: &mut Server, ready: &mut ReadyQueue, now: u64) {
    let mut relay_turns = 0;
    for _ in 0..ready.len() {
        let Some(token) = ready.pop() else { break };
        let more = match token {
            LISTENER => io.listener_turn(server, now),
            Token(token) => {
                relay_turns += 1;
                if relay_turns % LISTENER_EVERY == 0 && io.listener_turn(server, now) {
                    ready.push(LISTENER);
                }
                io.relay_turn(server, token - 1, now)
            }
        };
        if more {
            ready.push(token);
        }
    }
}

impl Io {
    /// Gives the listener one turn: reads one batch of datagrams from
    /// clients and handles each. Returns whether more may be waiting,
    /// which is true when the batch came back full.
    fn listener_turn(&mut self, server: &mut Server, now: u64) -> bool {
        let count = match self.received.recv(&self.socket) {
            Ok(count) => count,
            Err(err) => {
                // A failed read may have left data behind: try next pass.
                eprintln!("recv error: {err}");
                return true;
            }
        };
        for i in 0..count {
            let (buf, len, from) = self.received.get_mut(i);
            let datagram = &buf[batch::HEADROOM..];
            debug_assert_eq!(datagram.len(), len);
            let tuple = FiveTuple {
                client: from,
                server: self.local,
                transport: Transport::Udp,
            };

            // The first byte tells ChannelData (64 to 79) from STUN (0 to 3).
            if datagram.first().copied().is_some_and(is_channel_data) {
                server.channel_data(datagram, &tuple, now);
            } else if let Some(reply) = server.handle(datagram, tuple, now, &mut self.response) {
                send(&self.socket, reply, from);
            }
        }
        // Everything this batch queued for peers goes out now, grouped by
        // relay socket.
        server.flush_to_peers();
        count == batch::BATCH
    }

    /// Gives relay socket `slot` one turn: one batch of datagrams from
    /// peers, sent on to their clients together. Returns whether more may
    /// be waiting.
    fn relay_turn(&mut self, server: &mut Server, slot: usize, now: u64) -> bool {
        let Self {
            socket,
            received,
            to_clients,
            response,
            ..
        } = self;
        let mut sent = stats::Sent::default();
        let more = server.relay_turn(slot, now, received, response, |packet, tuple| {
            if to_clients.is_full() {
                sent.add(to_clients.flush(socket));
            }
            to_clients.push(packet, tuple.client);
        });
        sent.add(to_clients.flush(socket));
        server.sent_to_clients(sent);
        more
    }
}

/// Sends a datagram to a client.
///
/// A non-blocking send fails with `WouldBlock` when the send buffer is
/// full. The datagram is dropped, as UDP allows: a STUN client
/// retransmits, and media copes with loss. That case is not logged, as
/// it happens under load and logging would add to it.
fn send(socket: &UdpSocket, packet: &[u8], to: SocketAddr) {
    match socket.send_to(packet, to) {
        Err(err) if err.kind() != ErrorKind::WouldBlock => eprintln!("send to {to} failed: {err}"),
        _ => {}
    }
}

/// Seconds since the Unix epoch.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
