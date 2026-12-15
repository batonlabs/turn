//! The batonlabs TURN server.
//!
//! Answers STUN Binding requests and relays data for TURN clients over
//! UDP, authenticated with TURN REST credentials.
//!
//! ```text
//! TURN_SECRET=... turn-server [--listen ADDR] [--relay-ip IP] [--realm REALM]
//!                              [--listener-buffer SIZE] [--relay-buffer SIZE] [--stats]
//! ```
//!
//! The shared secret is read from the environment, not the command
//! line, where any user on the machine could see it with `ps`.
//!
//! I/O runs on a mio event loop (epoll on Linux, kqueue on macOS): one
//! thread waits for any registered socket to become readable, then
//! drains it.

mod batch;
mod buffer;
mod relay;
mod server;
mod stats;

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token};
use turn::{FiveTuple, Lifetimes, Transport, is_channel_data};

use crate::batch::{MAX_DATAGRAM, RecvBatch, SendBatch};
use crate::buffer::{human, parse_size, set_buffers};
use crate::relay::Relays;
use crate::server::{Config, Server};

/// Default STUN/TURN port (RFC 8489, section 18.6).
const DEFAULT_LISTEN: &str = "0.0.0.0:3478";

/// Default REALM.
const DEFAULT_REALM: &str = "batonlabs";

/// Default listener buffer. Every client's traffic arrives on the
/// listener, so it absorbs everyone's bursts.
const DEFAULT_LISTENER_BUFFER: usize = 8 * 1024 * 1024;

/// Default relay socket buffer. A relay socket carries one allocation's
/// peer traffic, so far less is enough, and there can be thousands.
const DEFAULT_RELAY_BUFFER: usize = 512 * 1024;

/// Identifies the listening socket in readiness events. Relay sockets
/// use tokens from 1 up.
const LISTENER: Token = Token(0);

/// Most readiness events taken from the OS per wakeup.
const EVENTS_CAPACITY: usize = 1024;

/// How often expired allocations are cleaned up.
const TICK: Duration = Duration::from_secs(1);

/// Everything read from the command line and environment.
struct Options {
    listen: SocketAddr,
    listener_buffer: usize,
    relay_buffer: usize,
    /// Print counters once a second.
    stats: bool,
    config: Config,
}

fn main() -> io::Result<()> {
    let Options {
        listen,
        listener_buffer,
        relay_buffer,
        stats,
        config,
    } = parse_args()?;

    let mut socket = UdpSocket::bind(listen)?;
    let local = socket.local_addr()?;
    let granted = set_buffers(&socket, listener_buffer);
    eprintln!(
        "listening on udp {local} (buffer {}), relaying on {}, realm {:?}",
        human(granted),
        config.relay_ip,
        config.realm
    );
    if granted < listener_buffer {
        eprintln!(
            "listener buffer capped at {} (asked {}): raise the kernel limit, see DEPLOYMENT.md",
            human(granted),
            human(listener_buffer)
        );
    }

    let mut poll = Poll::new()?;
    poll.registry()
        .register(&mut socket, LISTENER, Interest::READABLE)?;
    let relays = Relays::new(config.relay_ip, poll.registry().try_clone()?, relay_buffer);

    let mut nonce_secret = [0u8; 32];
    getrandom::fill(&mut nonce_secret).map_err(io::Error::other)?;
    let mut server = Server::new(&config, &nonce_secret, relays);

    let mut events = Events::with_capacity(EVENTS_CAPACITY);
    // Received datagrams, from clients and peers alike: one socket is
    // drained at a time.
    let mut received = RecvBatch::new();
    // Datagrams for clients, sent together from the listener.
    let mut to_clients = SendBatch::new();
    // Single responses: STUN replies and Data indications.
    let mut response = [0u8; MAX_DATAGRAM];
    let mut last_expire = 0;
    let mut last_stats = server.stats();
    let mut last_stats_at = unix_now();
    loop {
        // Sleep until a socket is readable, or a tick passes.
        if let Err(err) = poll.poll(&mut events, Some(TICK)) {
            if err.kind() == ErrorKind::Interrupted {
                continue; // a signal woke us; just wait again
            }
            return Err(err);
        }
        let now = unix_now();
        for event in &events {
            match event.token() {
                LISTENER => drain(
                    &socket,
                    local,
                    &mut server,
                    now,
                    &mut received,
                    &mut response,
                ),
                // A relay socket: data from a peer, for one of our clients.
                Token(token) => {
                    let mut sent = stats::Sent::default();
                    server.relay_readable(
                        token - 1,
                        now,
                        &mut received,
                        &mut response,
                        |packet, tuple| {
                            if to_clients.is_full() {
                                sent.add(to_clients.flush(&socket));
                            }
                            to_clients.push(packet, tuple.client);
                        },
                    );
                    sent.add(to_clients.flush(&socket));
                    server.sent_to_clients(sent);
                }
            }
        }
        if now != last_expire {
            server.expire(now);
            last_expire = now;
            if stats {
                // Counts cover the time since the last line: normally one
                // second, more if the loop was busy for longer.
                let totals = server.stats();
                eprintln!(
                    "stats ({} s): allocations {}  {}",
                    now - last_stats_at,
                    server.allocation_count(),
                    totals.since(&last_stats)
                );
                last_stats = totals;
                last_stats_at = now;
            }
        }
    }
}

/// Answers every datagram waiting on the listener.
///
/// mio's readiness is edge-triggered: we are told once that the socket
/// became readable, not again for each datagram. So keep reading until
/// the OS says `WouldBlock`, or the rest would wait for the next packet.
fn drain(
    socket: &UdpSocket,
    local: SocketAddr,
    server: &mut Server,
    now: u64,
    received: &mut RecvBatch,
    response: &mut [u8],
) {
    loop {
        let count = match received.recv(socket) {
            Ok(0) => return,
            Ok(count) => count,
            Err(err) => {
                eprintln!("recv error: {err}");
                continue;
            }
        };
        for i in 0..count {
            let (buf, len, from) = received.get_mut(i);
            let datagram = &buf[batch::HEADROOM..];
            let tuple = FiveTuple {
                client: from,
                server: local,
                transport: Transport::Udp,
            };
            debug_assert_eq!(datagram.len(), len);

            // The first byte tells ChannelData (64 to 79) from STUN (0 to 3).
            if datagram.first().copied().is_some_and(is_channel_data) {
                server.channel_data(datagram, &tuple, now);
            } else if let Some(reply) = server.handle(datagram, tuple, now, response) {
                send(socket, reply, from);
            }
        }
        // Everything this batch queued for peers goes out now, grouped
        // by relay socket.
        server.flush_to_peers();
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

/// Reads the listen address and settings from the command line and the
/// environment.
fn parse_args() -> io::Result<Options> {
    let invalid = |message: String| io::Error::new(ErrorKind::InvalidInput, message);

    let mut listen = DEFAULT_LISTEN.to_owned();
    let mut relay_ip = None;
    let mut realm = DEFAULT_REALM.to_owned();
    let mut listener_buffer = DEFAULT_LISTENER_BUFFER;
    let mut relay_buffer = DEFAULT_RELAY_BUFFER;
    let size = |flag: &str, value: &str| {
        parse_size(value).ok_or_else(|| invalid(format!("{flag}: not a size: {value}")))
    };
    let mut args = std::env::args().skip(1);
    let mut stats = false;
    while let Some(flag) = args.next() {
        if flag == "--stats" {
            stats = true;
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| invalid(format!("{flag} needs a value")))?;
        match flag.as_str() {
            "--listen" => listen = value,
            "--relay-ip" => relay_ip = Some(value),
            "--realm" => realm = value,
            "--listener-buffer" => listener_buffer = size(&flag, &value)?,
            "--relay-buffer" => relay_buffer = size(&flag, &value)?,
            _ => return Err(invalid(format!("unknown flag {flag}"))),
        }
    }

    let listen: SocketAddr = listen
        .parse()
        .map_err(|err| invalid(format!("--listen: {err}")))?;
    // Clients and peers must be told a concrete address. If we listen on
    // all interfaces, which one that is cannot be guessed.
    let relay_ip: IpAddr = match relay_ip {
        Some(ip) => ip
            .parse()
            .map_err(|err| invalid(format!("--relay-ip: {err}")))?,
        None if !listen.ip().is_unspecified() => listen.ip(),
        None => {
            return Err(invalid(
                "--relay-ip is required when listening on all interfaces".into(),
            ));
        }
    };
    let secret = std::env::var("TURN_SECRET")
        .map_err(|_| invalid("set TURN_SECRET to the TURN REST shared secret".into()))?;

    Ok(Options {
        listen,
        listener_buffer,
        relay_buffer,
        stats,
        config: Config {
            realm,
            secret: secret.into_bytes(),
            relay_ip,
            lifetimes: Lifetimes::RFC,
        },
    })
}

/// Seconds since the Unix epoch.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
