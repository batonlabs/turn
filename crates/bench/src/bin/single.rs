//! One allocation, one stream: how fast can a single allocation go?
//!
//! ```text
//! out:  client --ChannelData--> server listener --> relay socket --> peer
//! in:   peer --> relay socket --> server listener --ChannelData--> client
//! pair: client A --ChannelData--> server --ChannelData--> client B
//! ```
//!
//! In `pair`, the peer is another TURN client of the same server: A and B
//! each bind a channel to the other's relayed address. It is the only
//! shape servers with virtual relays (no relay sockets, such as turn-rs)
//! support, so it is how to compare against them.
//!
//! Usage: `single <server> <secret> <out|in|pair> <size> <seconds> <pps, 0 = flat out>`
//!
//! Sends are paced evenly (or as fast as possible with 0). Prints the
//! rate each second, then the steady-state average, skipping the first
//! second as warm-up.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use batonlabs_turn_bench::{CHANNEL, Client, arg, pace, udp_socket};
use turn::{ChannelNumber, channel_data_header};

const USAGE: &str = "single <server> <secret> <out|in|pair> <size> <seconds> <pps, 0 = flat out>";

#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let server: SocketAddr = arg(&args, 1, USAGE);
    let secret: String = arg(&args, 2, USAGE);
    let direction: String = arg(&args, 3, USAGE);
    let size: u16 = arg(&args, 4, USAGE);
    let seconds: u64 = arg(&args, 5, USAGE);
    let pps: u64 = arg(&args, 6, USAGE);
    let inbound = direction == "in";
    let pair = direction == "pair";

    let client = Client::allocate(server, secret.as_bytes(), "single");
    // The peer: a plain socket, or in `pair` a second TURN client.
    let other = pair.then(|| Client::allocate(server, secret.as_bytes(), "single-b"));
    let peer = udp_socket();
    let peer_addr = match &other {
        Some(other) => {
            other.bind_channel(client.relayed);
            other.relayed
        }
        None => peer.local_addr().expect("peer address"),
    };
    client.bind_channel(peer_addr);
    eprintln!(
        "allocation {}, peer {peer_addr}, {} {size}-byte payloads, {}",
        client.relayed,
        match direction.as_str() {
            "in" => "peer -> client",
            "pair" => "client A -> client B",
            _ => "client -> peer",
        },
        if pps == 0 {
            "flat out".to_owned()
        } else {
            format!("{pps} pps")
        }
    );

    // Who sends what to whom in each direction.
    let (tx, rx, destination, frame) = if inbound {
        let frame = vec![0x55; usize::from(size)];
        (
            peer.try_clone(),
            client.socket.try_clone(),
            Some(client.relayed),
            frame,
        )
    } else {
        let channel = ChannelNumber::new(CHANNEL).expect("valid channel");
        let mut frame = channel_data_header(channel, size).to_vec();
        frame.resize(frame.len() + usize::from(size), 0x55);
        let rx = match &other {
            Some(other) => other.socket.try_clone(),
            None => peer.try_clone(),
        };
        (client.socket.try_clone(), rx, None, frame)
    };
    let (tx, rx) = (tx.expect("clone socket"), rx.expect("clone socket"));

    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let received = Arc::new(AtomicU64::new(0));
    let counter = {
        let (stop, received) = (stop.clone(), received.clone());
        rx.set_read_timeout(Some(Duration::from_millis(100)))
            .expect("set timeout");
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                if rx.recv(&mut buf).is_ok() {
                    received.fetch_add(1, Ordering::Relaxed);
                }
            }
        })
    };
    let sender = {
        let (stop, sent) = (stop.clone(), sent.clone());
        std::thread::spawn(move || {
            let start = Instant::now();
            let interval = (pps > 0).then(|| Duration::from_nanos(1_000_000_000 / pps));
            let mut n: u32 = 0;
            while !stop.load(Ordering::Relaxed) {
                if let Some(interval) = interval {
                    pace(start + interval * n);
                }
                let ok = match destination {
                    Some(to) => tx.send_to(&frame, to).is_ok(),
                    None => tx.send(&frame).is_ok(),
                };
                if ok {
                    n = n.wrapping_add(1);
                    sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        })
    };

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
        eprintln!(
            "  t={second:>2}s  sent {ds:>8} pps  delivered {dr:>8} pps  ({:.1} Mbit/s)",
            dr as f64 * f64::from(size) * 8.0 / 1e6
        );
    }
    stop.store(true, Ordering::Relaxed);
    sender.join().expect("sender thread");
    counter.join().expect("receiver thread");

    let n = steady.len().max(1) as f64;
    let (s, r) = steady.iter().fold((0, 0), |(a, b), (x, y)| (a + x, b + y));
    let (s, r) = (s as f64 / n, r as f64 / n);
    let lost = if s > 0.0 {
        100.0 * (s - r).max(0.0) / s
    } else {
        0.0
    };
    println!(
        "offered {s:.0} pps, delivered {r:.0} pps ({lost:.1}% lost), {:.1} Mbit/s payload",
        r * f64::from(size) * 8.0 / 1e6
    );
    client.delete();
    if let Some(other) = other {
        other.delete();
    }
}
