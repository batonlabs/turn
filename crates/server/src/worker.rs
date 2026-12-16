//! One event loop: a UDP listening socket, optionally a TCP one and its
//! connections, the relay sockets of its allocations, and the `Server`
//! state they share.
//!
//! I/O runs on a mio event loop (epoll on Linux, kqueue on macOS): the
//! thread waits for any registered socket to become readable, then gives
//! each readable socket a turn.

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mio::net::{TcpListener, UdpSocket};
use mio::{Events, Interest, Poll, Token};
use turn::{FiveTuple, Transport};

use crate::batch::{self, MAX_DATAGRAM, RecvBatch, SendBatch};
use crate::control::Control;
use crate::hooks::Hooks;
use crate::ready::ReadyQueue;
use crate::relay::{self, Relays};
use crate::server::{Config, Server};
use crate::stats::{self, Report, ReportSlot};
use crate::tcp::{self, TCP_LISTENER, TLS_LISTENER, Tcp};

/// Identifies the UDP listening socket in readiness events. See
/// `relay::token` for the other tokens.
const LISTENER: Token = Token(0);

/// Most readiness events taken from the OS per wakeup.
const EVENTS_CAPACITY: usize = 1024;

/// The listener gets a turn at least this often, counted in relay socket
/// turns. Every client's datagrams and requests arrive on the listener,
/// so under load it must not wait for every relay socket to have its turn.
const LISTENER_EVERY: usize = 16;

/// How often expired allocations are cleaned up.
const TICK: Duration = Duration::from_secs(1);

/// One worker's listening sockets: UDP, and TCP and TLS if enabled.
pub struct Sockets {
    /// The UDP listener.
    pub udp: UdpSocket,
    /// The TCP listener.
    pub tcp: Option<TcpListener>,
    /// The TLS listener, with its configuration.
    pub tls: Option<(TcpListener, Arc<rustls::ServerConfig>)>,
}

/// Runs an event loop on `sockets` until `control` says to stop, then
/// ends every allocation and returns; or until an unrecoverable error.
///
/// `nonce_secret` keys the nonces and `hooks` decide credentials;
/// `control` brings new TLS configurations and the stop. With a
/// `report` slot, the worker publishes its counters there once a second,
/// for the `--stats` line.
pub fn run(
    sockets: Sockets,
    config: &Config,
    nonce_secret: &[u8],
    hooks: Arc<dyn Hooks>,
    control: &Control,
    report: Option<&ReportSlot>,
) -> io::Result<()> {
    let Sockets {
        udp: mut socket,
        tcp: tcp_listener,
        tls: tls_listener,
    } = sockets;
    let local = socket.local_addr()?;
    let mut poll = Poll::new()?;
    poll.registry()
        .register(&mut socket, LISTENER, Interest::READABLE)?;
    let relays = Relays::new(
        config.relay_ip,
        poll.registry().try_clone()?,
        config.relay_buffer,
        config.relay_ports.clone(),
    );
    let mut server = Server::new(config, nonce_secret, relays, hooks);

    let tcp = if tcp_listener.is_some() || tls_listener.is_some() {
        Some(Tcp::new(
            tcp_listener,
            tls_listener,
            poll.registry().try_clone()?,
            config.limits.connections,
        )?)
    } else {
        None
    };
    if let Some(addr) = tcp.as_ref().and_then(Tcp::tls_addr) {
        server.set_tls_listener(addr);
    }

    let mut events = Events::with_capacity(EVENTS_CAPACITY);
    let mut io = Io {
        socket,
        tcp,
        local,
        received: RecvBatch::new(),
        to_clients: SendBatch::new(),
        response: [0u8; MAX_DATAGRAM],
    };
    let mut last_expire = 0;
    // The version of the TLS configuration in use; see `Control`.
    let mut tls_seen = 0;
    // The longest pass since the last report.
    let mut longest_pass = Duration::ZERO;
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
        longest_pass = longest_pass.max(pass_started.elapsed());

        if now != last_expire {
            if control.stopping() {
                server.shutdown(now);
                return Ok(());
            }
            if let Some(tcp) = &mut io.tcp {
                for token in tcp.paused_listeners() {
                    ready.push(token);
                }
                tcp.close_idle(&mut server, now);
                if let Some(tls) = control.tls_since(&mut tls_seen) {
                    tcp.set_tls_config(tls);
                }
            }
            server.expire(now);
            last_expire = now;
            if let Some(slot) = report {
                Report::publish(
                    slot.get(),
                    &server.stats(),
                    server.allocation_count(),
                    io.tcp.as_ref().map_or([0; 2], Tcp::open),
                    longest_pass,
                );
                longest_pass = Duration::ZERO;
            }
        }
    }
}

/// The listening sockets and the buffers their turns use.
struct Io {
    socket: UdpSocket,
    /// TURN over TCP, unless turned off.
    tcp: Option<Tcp>,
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
        if token != LISTENER {
            relay_turns += 1;
            if relay_turns % LISTENER_EVERY == 0 && io.listener_turn(server, now) {
                ready.push(LISTENER);
            }
        }
        let more = match token {
            LISTENER => io.listener_turn(server, now),
            TCP_LISTENER | TLS_LISTENER => {
                io.tcp.as_mut().is_some_and(|tcp| tcp.accept(token, now))
            }
            token => {
                if let Some(index) = tcp::connection(token) {
                    match &mut io.tcp {
                        Some(tcp) => tcp.turn(index, server, now, &mut io.response),
                        None => false,
                    }
                } else if let Some(slot) = relay::slot(token) {
                    io.relay_turn(server, slot, now)
                } else {
                    false
                }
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
            if datagram
                .first()
                .is_some_and(|&byte| server.is_channel_data(byte))
            {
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
            tcp,
            received,
            to_clients,
            response,
            ..
        } = self;
        let mut sent = stats::Sent::default();
        let more = server.relay_turn(slot, now, received, response, |packet, tuple| {
            if tuple.transport == Transport::Tcp {
                // A TCP client: onto its connection, padded.
                if let Some(tcp) = tcp.as_mut() {
                    sent.add(tcp::sent_outcome(tcp.queue_to_client(tuple.client, packet)));
                }
                return;
            }
            if to_clients.is_full() {
                sent.add(to_clients.flush(socket));
            }
            to_clients.push(packet, tuple.client);
        });
        sent.add(to_clients.flush(socket));
        if let Some(tcp) = tcp.as_mut() {
            tcp.flush_queued(server, now);
        }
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
