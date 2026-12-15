//! The batonlabs TURN server.
//!
//! Answers STUN Binding requests and relays data for TURN clients over
//! UDP, authenticated with TURN REST credentials.
//!
//! ```text
//! TURN_SECRET=... turn-server [--listen ADDR] [--relay-ip IP] [--external-ip IP] [--realm REALM]
//!                              [--listener-buffer SIZE] [--relay-buffer SIZE]
//!                              [--threads N] [--no-tcp] [--stats]
//!                              [--tls-listen ADDR --cert PEM --key PEM]
//! ```
//!
//! The shared secret is read from the environment, not the command
//! line, where any user on the machine could see it with `ps`.
//!
//! Clients reach it over UDP and, unless `--no-tcp`, over TCP on the
//! same address, for networks that block UDP; and with `--tls-listen`,
//! over TLS, usually on 443, for networks that only let HTTPS through.
//! The peer side is UDP either way.
//!
//! The server runs one worker thread per core. Each opens its own
//! listening socket on the same address with `SO_REUSEPORT`, and the
//! kernel hashes each client's address to one of them, so a client's
//! datagrams always reach the same worker. A worker owns its allocations
//! and their relay sockets outright: nothing mutable is shared, so no
//! locks are taken on the data path.

mod batch;
mod buffer;
mod ready;
mod relay;
mod server;
mod stats;
mod tcp;
mod worker;

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mio::net::{TcpListener, UdpSocket};
use socket2::{Domain, Protocol, Socket, Type};
use turn::Lifetimes;

use crate::buffer::{human, parse_size, set_buffers};
use crate::server::Config;
use crate::stats::{Report, ReportSlot};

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
    /// Worker threads, each with its own listening socket.
    threads: usize,
    /// Also listen for TURN over TCP.
    tcp: bool,
    /// Also listen for TURN over TLS, on this address with this config.
    tls: Option<(SocketAddr, Arc<rustls::ServerConfig>)>,
    config: Config,
}

fn main() -> io::Result<()> {
    let Options {
        listen,
        listener_buffer,
        relay_buffer,
        stats,
        threads,
        tcp,
        tls,
        config,
    } = parse_args()?;

    let listeners = bind_listeners(listen, threads)?;
    let local = listeners[0].local_addr()?;
    // TCP on the same address, the port the UDP sockets got included.
    let tcp_listeners: Vec<Option<TcpListener>> = if tcp {
        bind_tcp_listeners(local, threads)?
            .into_iter()
            .map(Some)
            .collect()
    } else {
        (0..threads).map(|_| None).collect()
    };
    let tls_listeners: Vec<Option<(TcpListener, Arc<rustls::ServerConfig>)>> = match &tls {
        Some((addr, tls_config)) => bind_tcp_listeners(*addr, threads)?
            .into_iter()
            .map(|listener| Some((listener, Arc::clone(tls_config))))
            .collect(),
        None => (0..threads).map(|_| None).collect(),
    };
    if let Some((addr, _)) = &tls {
        eprintln!("listening on tls {addr}");
    }
    let granted = listeners
        .iter()
        .map(|socket| set_buffers(socket, listener_buffer))
        .min()
        .unwrap_or(0);
    eprintln!(
        "listening on {} {local} with {threads} worker{} (buffer {}), relaying on {}{}, realm {:?}",
        if tcp { "udp and tcp" } else { "udp" },
        if threads == 1 { "" } else { "s" },
        human(granted),
        config.relay_ip,
        if config.external_ip == config.relay_ip {
            String::new()
        } else {
            format!(" (advertised as {})", config.external_ip)
        },
        config.realm
    );
    if granted < listener_buffer {
        eprintln!(
            "listener buffer capped at {} (asked {}): raise the kernel limit, see DEPLOYMENT.md",
            human(granted),
            human(listener_buffer)
        );
    }
    if threads > 1 && !cfg!(target_os = "linux") {
        eprintln!(
            "warning: only Linux spreads datagrams across SO_REUSEPORT sockets; \
             elsewhere use --threads 1"
        );
    }

    // One nonce key for every worker, so a nonce issued by one is valid on
    // all of them.
    let mut nonce_secret = [0u8; 32];
    getrandom::fill(&mut nonce_secret).map_err(io::Error::other)?;
    let config = Arc::new(config);
    let reports: Arc<[Mutex<Report>]> = (0..threads).map(|_| Mutex::default()).collect();

    let workers = listeners.into_iter().zip(tcp_listeners).zip(tls_listeners);
    for (i, ((socket, tcp_listener), tls_listener)) in workers.enumerate() {
        let config = Arc::clone(&config);
        let report = Arc::clone(&reports);
        std::thread::Builder::new()
            .name(format!("worker-{i}"))
            .spawn(move || {
                let slot = stats.then_some(ReportSlot {
                    reports: report,
                    index: i,
                });
                let result = worker::run(
                    socket,
                    tcp_listener,
                    tls_listener,
                    &config,
                    &nonce_secret,
                    relay_buffer,
                    slot.as_ref(),
                );
                // A worker only returns on a fatal error. Its clients would
                // go unanswered, so stop the whole server.
                if let Err(err) = result {
                    eprintln!("worker {i} failed: {err}");
                }
                std::process::exit(1);
            })?;
    }

    if stats {
        print_stats(&reports);
    }
    loop {
        std::thread::park();
    }
}

/// Binds `threads` UDP sockets to `listen`, all with `SO_REUSEPORT`, so
/// the kernel spreads clients across them. If `listen` has port 0, all
/// share the port the first one got.
fn bind_listeners(listen: SocketAddr, threads: usize) -> io::Result<Vec<UdpSocket>> {
    let mut addr = listen;
    let mut sockets = Vec::with_capacity(threads);
    for _ in 0..threads {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_port(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        let socket = UdpSocket::from_std(socket.into());
        addr = socket.local_addr()?;
        sockets.push(socket);
    }
    Ok(sockets)
}

/// Binds `threads` TCP listening sockets to `addr`, all with
/// `SO_REUSEPORT`, so the kernel spreads new connections across them.
fn bind_tcp_listeners(addr: SocketAddr, threads: usize) -> io::Result<Vec<TcpListener>> {
    (0..threads)
        .map(|_| {
            let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
            // Restarting must not wait for old connections to time out.
            socket.set_reuse_address(true)?;
            socket.set_reuse_port(true)?;
            socket.set_nonblocking(true)?;
            socket.bind(&addr.into())?;
            socket.listen(1024)?;
            Ok(TcpListener::from_std(socket.into()))
        })
        .collect()
}

/// Prints one `--stats` line a second, summed over every worker.
fn print_stats(reports: &[Mutex<Report>]) {
    let mut last = Report::take_total(reports).stats;
    let mut last_at = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let total = Report::take_total(reports);
        eprintln!(
            "stats ({:.1} s): longest pass {:.2} ms  allocations {}  {}",
            last_at.elapsed().as_secs_f64(),
            total.longest_pass.as_secs_f64() * 1000.0,
            total.allocations,
            total.stats.since(&last)
        );
        last = total.stats;
        last_at = Instant::now();
    }
}

/// Reads the listen address and settings from the command line and the
/// environment.
fn parse_args() -> io::Result<Options> {
    let invalid = |message: String| io::Error::new(ErrorKind::InvalidInput, message);

    let mut listen = DEFAULT_LISTEN.to_owned();
    let mut relay_ip = None;
    let mut external_ip = None;
    let mut realm = DEFAULT_REALM.to_owned();
    let mut listener_buffer = DEFAULT_LISTENER_BUFFER;
    let mut relay_buffer = DEFAULT_RELAY_BUFFER;
    let size = |flag: &str, value: &str| {
        parse_size(value).ok_or_else(|| invalid(format!("{flag}: not a size: {value}")))
    };
    let mut threads = default_threads();
    let (mut tls_listen, mut cert, mut key) = (None, None, None);
    let mut args = std::env::args().skip(1);
    let mut stats = false;
    let mut tcp = true;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--stats" => {
                stats = true;
                continue;
            }
            "--no-tcp" => {
                tcp = false;
                continue;
            }
            _ => {}
        }
        let value = args
            .next()
            .ok_or_else(|| invalid(format!("{flag} needs a value")))?;
        match flag.as_str() {
            "--listen" => listen = value,
            "--relay-ip" => relay_ip = Some(value),
            "--external-ip" => external_ip = Some(value),
            "--realm" => realm = value,
            "--listener-buffer" => listener_buffer = size(&flag, &value)?,
            "--relay-buffer" => relay_buffer = size(&flag, &value)?,
            "--tls-listen" => tls_listen = Some(value),
            "--cert" => cert = Some(value),
            "--key" => key = Some(value),
            "--threads" => {
                threads =
                    value.parse().ok().filter(|&n| n > 0).ok_or_else(|| {
                        invalid(format!("--threads: not a positive number: {value}"))
                    })?;
            }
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
    // Behind 1:1 NAT, clients must be told the public address instead.
    let external_ip: IpAddr = match external_ip {
        Some(ip) => ip
            .parse()
            .map_err(|err| invalid(format!("--external-ip: {err}")))?,
        None => relay_ip,
    };
    let tls = match (tls_listen, cert, key) {
        (None, None, None) => None,
        (Some(addr), Some(cert), Some(key)) => {
            let addr: SocketAddr = addr
                .parse()
                .map_err(|err| invalid(format!("--tls-listen: {err}")))?;
            Some((addr, tls_config(&cert, &key)?))
        }
        _ => {
            return Err(invalid("--tls-listen, --cert and --key go together".into()));
        }
    };
    let secret = std::env::var("TURN_SECRET")
        .map_err(|_| invalid("set TURN_SECRET to the TURN REST shared secret".into()))?;

    Ok(Options {
        listen,
        listener_buffer,
        relay_buffer,
        stats,
        threads,
        tcp,
        tls,
        config: Config {
            realm,
            secret: secret.into_bytes(),
            relay_ip,
            external_ip,
            lifetimes: Lifetimes::RFC,
        },
    })
}

/// The TLS server configuration: the certificate chain and private key in
/// PEM files, TLS 1.2 and 1.3, no client certificates.
pub(crate) fn tls_config(cert: &str, key: &str) -> io::Result<Arc<rustls::ServerConfig>> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    let invalid = |what: &str, err: &dyn std::fmt::Display| {
        io::Error::new(ErrorKind::InvalidInput, format!("{what}: {err}"))
    };
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|err| invalid(&format!("--cert {cert}"), &err))?;
    let key =
        PrivateKeyDer::from_pem_file(key).map_err(|err| invalid(&format!("--key {key}"), &err))?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| invalid("tls", &err))?
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .map_err(|err| invalid("--cert and --key", &err))?;
    Ok(Arc::new(config))
}

/// One worker per core on Linux. Elsewhere one: other kernels do not
/// spread datagrams across `SO_REUSEPORT` sockets.
fn default_threads() -> usize {
    if cfg!(target_os = "linux") {
        std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
    } else {
        1
    }
}
