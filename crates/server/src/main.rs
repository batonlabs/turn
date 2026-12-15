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

mod batch;
mod buffer;
mod ready;
mod relay;
mod server;
mod stats;
mod worker;

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};

use mio::net::UdpSocket;
use turn::Lifetimes;

use crate::buffer::{human, parse_size, set_buffers};
use crate::server::Config;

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

    let socket = UdpSocket::bind(listen)?;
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

    let mut nonce_secret = [0u8; 32];
    getrandom::fill(&mut nonce_secret).map_err(io::Error::other)?;
    worker::run(socket, &config, &nonce_secret, relay_buffer, stats)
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
