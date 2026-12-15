//! Many allocations at a steady rate each: the shape of real traffic.
//!
//! N clients each allocate and bind a channel to one of a few peers.
//!
//! ```text
//! out: every client sends ChannelData at <rate> pps -> server -> its peer
//! in:  peers send to every relayed address at <rate> pps -> server -> client
//! ```
//!
//! Usage: `multi <server> <secret> <out|in> <allocations> <rate per allocation> <size> <seconds>`
//!
//! A prober sends a STUN Binding request every 10 ms and times the
//! answer. Binding is handled on the server's listening socket, like
//! every client request, so this shows how quickly the server answers
//! clients while it relays the load.
//!
//! Receivers busy-poll their sockets instead of sleeping until data
//! arrives. On loopback the kernel delivers a datagram inside the
//! sender's system call, and waking a sleeping receiver is billed to the
//! sender: the server. A real network card would take that cost off the
//! server, so sleeping receivers make it look slower than it is. Set
//! `BUSY=0` to let receivers sleep anyway.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use batonlabs_turn_bench::{CHANNEL, Client, arg, pace, percentile, request, udp_socket};
use turn::{ChannelNumber, channel_data_header};

const USAGE: &str =
    "multi <server> <secret> <out|in> <allocations> <rate per allocation> <size> <seconds>";

/// Plain UDP peers the clients' channels are bound to.
const PEERS: usize = 4;

/// Threads sending the load, each pacing its share.
const SENDERS: usize = 3;

/// Threads receiving it.
const RECEIVERS: usize = 3;

#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let server: SocketAddr = arg(&args, 1, USAGE);
    let secret: String = arg(&args, 2, USAGE);
    let direction: String = arg(&args, 3, USAGE);
    let count: usize = arg(&args, 4, USAGE);
    let rate: u64 = arg(&args, 5, USAGE);
    let size: u16 = arg(&args, 6, USAGE);
    let seconds: u64 = arg(&args, 7, USAGE);
    let inbound = direction == "in";
    let busy = std::env::var("BUSY").map_or(true, |value| value != "0");

    let peers: Vec<UdpSocket> = (0..PEERS).map(|_| udp_socket()).collect();
    let peer_addrs: Vec<SocketAddr> = peers
        .iter()
        .map(|peer| peer.local_addr().expect("peer address"))
        .collect();
    let setup = Instant::now();
    let clients: Vec<Client> = (0..count)
        .map(|i| {
            let client = Client::allocate(server, secret.as_bytes(), &format!("u{i}"));
            client.bind_channel(peer_addrs[i % PEERS]);
            client
        })
        .collect();
    let total_rate = rate * count as u64;
    eprintln!(
        "{count} allocations ready in {:.1} s; {} at {rate} pps each = {total_rate} pps, \
         {size}-byte payloads",
        setup.elapsed().as_secs_f64(),
        if inbound {
            "peers -> clients"
        } else {
            "clients -> peers"
        },
    );

    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let received = Arc::new(AtomicU64::new(0));
    let start = Instant::now() + Duration::from_millis(200);
    let mut threads = Vec::new();

    // Senders: each takes every SENDERS-th allocation and paces its share.
    let frame: Vec<u8> = if inbound {
        vec![0x55; usize::from(size)]
    } else {
        let channel = ChannelNumber::new(CHANNEL).expect("valid channel");
        let mut frame = channel_data_header(channel, size).to_vec();
        frame.resize(frame.len() + usize::from(size), 0x55);
        frame
    };
    for first in 0..SENDERS {
        let targets: Vec<(UdpSocket, Option<SocketAddr>)> = (first..count)
            .step_by(SENDERS)
            .map(|i| {
                if inbound {
                    let peer = peers[i % PEERS].try_clone().expect("clone peer");
                    (peer, Some(clients[i].relayed))
                } else {
                    (clients[i].socket.try_clone().expect("clone client"), None)
                }
            })
            .collect();
        let share = total_rate * targets.len() as u64 / count.max(1) as u64;
        let (stop, sent, frame) = (stop.clone(), sent.clone(), frame.clone());
        threads.push(std::thread::spawn(move || {
            if share == 0 || targets.is_empty() {
                return;
            }
            let interval = Duration::from_nanos(1_000_000_000 / share);
            let mut n: u32 = 0;
            while !stop.load(Ordering::Relaxed) {
                pace(start + interval * n);
                let (socket, to) = &targets[n as usize % targets.len()];
                let ok = match to {
                    Some(to) => socket.send_to(&frame, *to).is_ok(),
                    None => socket.send(&frame).is_ok(),
                };
                n = n.wrapping_add(1);
                if ok {
                    sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    // Receivers: the peers (outbound) or every client socket (inbound).
    let mut shares: Vec<Vec<UdpSocket>> = (0..RECEIVERS).map(|_| Vec::new()).collect();
    let sockets = if inbound {
        clients
            .iter()
            .map(|client| client.socket.try_clone().expect("clone client"))
            .collect::<Vec<_>>()
    } else {
        peers
            .iter()
            .map(|peer| peer.try_clone().expect("clone peer"))
            .collect()
    };
    for (i, socket) in sockets.into_iter().enumerate() {
        shares[i % RECEIVERS].push(socket);
    }
    for share in shares {
        let (stop, received) = (stop.clone(), received.clone());
        threads.push(std::thread::spawn(move || {
            receive(&share, busy, &stop, &received);
        }));
    }

    let prober = {
        let stop = stop.clone();
        std::thread::spawn(move || probe(server, start + Duration::from_secs(2), &stop))
    };

    std::thread::sleep(start.saturating_duration_since(Instant::now()));
    let (mut last_sent, mut last_received) = (0, 0);
    let mut steady = Vec::new();
    for second in 1..=seconds {
        std::thread::sleep(Duration::from_secs(1));
        let (s, r) = (
            sent.load(Ordering::Relaxed),
            received.load(Ordering::Relaxed),
        );
        let (ds, dr) = (s - last_sent, r - last_received);
        (last_sent, last_received) = (s, r);
        if second > 1 {
            steady.push((ds, dr));
        }
        eprintln!("  t={second:>2}s  sent {ds:>8} pps  delivered {dr:>8} pps");
    }
    stop.store(true, Ordering::Relaxed);
    for thread in threads {
        thread.join().expect("load thread");
    }
    let (mut rtts, unanswered) = prober.join().expect("prober thread");
    rtts.sort_unstable();

    let n = steady.len().max(1) as f64;
    let (s, r) = steady.iter().fold((0, 0), |(a, b), (x, y)| (a + x, b + y));
    let (s, r) = (s as f64 / n, r as f64 / n);
    let lost = if s > 0.0 {
        100.0 * (s - r).max(0.0) / s
    } else {
        0.0
    };
    println!(
        "{count} allocations x {rate} pps: offered {s:.0} pps, delivered {r:.0} pps \
         ({lost:.2}% lost), {:.0} Mbit/s",
        r * f64::from(size) * 8.0 / 1e6
    );
    let ms = |us: u64| us as f64 / 1000.0;
    println!(
        "  Binding answered in p50 {:.2} ms, p99 {:.2} ms, max {:.2} ms ({} answered, {unanswered} not)",
        ms(percentile(&rtts, 0.5)),
        ms(percentile(&rtts, 0.99)),
        ms(percentile(&rtts, 1.0)),
        rtts.len()
    );

    for client in &clients {
        client.delete();
    }
}

/// Counts every datagram arriving on `sockets` until `stop`.
fn receive(sockets: &[UdpSocket], busy: bool, stop: &AtomicBool, received: &AtomicU64) {
    let mut buf = [0u8; 4096];
    let mut sockets: Vec<mio::net::UdpSocket> = sockets
        .iter()
        .map(|socket| {
            let socket = socket.try_clone().expect("clone socket");
            socket.set_nonblocking(true).expect("set non-blocking");
            mio::net::UdpSocket::from_std(socket)
        })
        .collect();
    if busy {
        while !stop.load(Ordering::Relaxed) {
            let mut n = 0;
            for socket in &sockets {
                while socket.recv(&mut buf).is_ok() {
                    n += 1;
                }
            }
            if n > 0 {
                received.fetch_add(n, Ordering::Relaxed);
            }
        }
        return;
    }
    let mut poll = mio::Poll::new().expect("create poll");
    for (i, socket) in sockets.iter_mut().enumerate() {
        poll.registry()
            .register(socket, mio::Token(i), mio::Interest::READABLE)
            .expect("register socket");
    }
    let mut events = mio::Events::with_capacity(1024);
    while !stop.load(Ordering::Relaxed) {
        if poll
            .poll(&mut events, Some(Duration::from_millis(100)))
            .is_err()
        {
            continue;
        }
        for event in &events {
            let socket = &sockets[event.token().0];
            let mut n = 0;
            while socket.recv(&mut buf).is_ok() {
                n += 1;
            }
            received.fetch_add(n, Ordering::Relaxed);
        }
    }
}

/// From `from` until `stop`, sends a Binding request every 10 ms and
/// times each answer. Returns the round trips in microseconds and how
/// many requests got no answer within 2 s.
fn probe(server: SocketAddr, from: Instant, stop: &AtomicBool) -> (Vec<u64>, u64) {
    let socket = udp_socket();
    socket.connect(server).expect("connect prober");
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("set timeout");
    std::thread::sleep(from.saturating_duration_since(Instant::now()));
    let (mut rtts, mut unanswered) = (Vec::new(), 0);
    let mut buf = [0u8; 2048];
    while !stop.load(Ordering::Relaxed) {
        let binding = request(stun::Method::BINDING, |_| Ok(()));
        let sent_at = Instant::now();
        let _ = socket.send(&binding);
        let mut answered = false;
        while sent_at.elapsed() < Duration::from_secs(2) && !stop.load(Ordering::Relaxed) {
            if let Ok(len) = socket.recv(&mut buf)
                && len >= 20
                && buf[8..20] == binding[8..20]
            {
                let rtt = sent_at.elapsed().as_micros();
                rtts.push(u64::try_from(rtt).unwrap_or(u64::MAX));
                answered = true;
                break;
            }
        }
        if !answered && !stop.load(Ordering::Relaxed) {
            unanswered += 1;
        }
        pace(sent_at + Duration::from_millis(10));
    }
    (rtts, unanswered)
}
