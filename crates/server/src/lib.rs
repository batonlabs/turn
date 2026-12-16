//! The batonlabs TURN server, as a library.
//!
//! Answers STUN Binding requests and relays data for TURN clients. The
//! `turn-server` binary is a thin wrapper: it works out [`Options`] from
//! a config file, flags and the environment (see [`options`]) and calls
//! [`run`] with [`RestHooks`], TURN REST credentials with one shared
//! secret. A program that embeds the server builds the options itself
//! and decides credentials with [`Hooks`] of its own.
//!
//! Clients reach it over UDP and, unless TCP is turned off, over TCP on
//! the same address, for networks that block UDP; and over TLS, usually
//! on 443, for networks that only let HTTPS through. The peer side is UDP
//! either way.
//!
//! The server runs one worker thread per core. Each opens its own
//! listening socket on the same address with `SO_REUSEPORT`, and the
//! kernel hashes each client's address to one of them, so a client's
//! datagrams always reach the same worker. A worker owns its allocations
//! and their relay sockets outright: nothing mutable is shared, so no
//! locks are taken on the data path.

mod batch;
mod buffer;
mod control;
mod hooks;
mod metrics;
pub mod options;
mod ready;
mod relay;
mod server;
mod stats;
mod tcp;
mod worker;

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mio::net::{TcpListener, UdpSocket};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use socket2::{Domain, Protocol, Socket, Type};

use crate::buffer::{human, set_buffers};
use crate::control::Control;
pub use crate::hooks::{
    Allocation, Counts, Credential, EndReason, Event, Hooks, KeyRequest, Refusal, RestHooks, Usage,
};
pub use crate::options::Options;
use crate::options::Tls;
pub use crate::server::{Config, Limits};
use crate::stats::{Reader, Report, ReportSlot};
pub use stun::{LONG_TERM_KEY_LEN, RestCredentials, long_term_key};
pub use turn::Transport;

/// Starts the workers and serves, with `hooks` deciding credentials and
/// allocations, until SIGTERM or SIGINT. Then every allocation ends, with
/// its [`Event::Ended`], and it returns, so the caller can deliver the
/// last events before exiting. SIGHUP reloads the TLS certificate.
///
/// # Errors
///
/// Starting fails if a socket cannot be bound or the TLS certificate or
/// key cannot be loaded. A worker that fails later stops the process, as
/// its clients would go unanswered.
pub fn run(options: Options, hooks: impl Hooks) -> io::Result<()> {
    let Options {
        listen,
        listener_buffer,
        stats,
        metrics,
        threads,
        tcp,
        tls,
        config,
        // The hooks' business, not the server's.
        secret: _,
    } = options;
    // The files are read again on SIGHUP, for renewed certificates.
    let tls_files = tls.as_ref().map(|tls| (tls.cert.clone(), tls.key.clone()));
    let tls = match tls {
        Some(Tls { listen, cert, key }) => Some((listen, tls_config(&cert, &key)?)),
        None => None,
    };

    let listeners = bind_listeners(listen, threads)?;
    let local = listeners[0].local_addr()?;
    let (tcp_listeners, tls_listeners) = bind_stream_listeners(local, tcp, tls.as_ref(), threads)?;
    if let Some((addr, _)) = &tls {
        eprintln!("listening on tls {addr}");
    }
    let metrics = metrics.map(bind_metrics).transpose()?;
    let granted = listeners
        .iter()
        .map(|socket| set_buffers(socket, listener_buffer))
        .min()
        .unwrap_or(0);
    announce(local, tcp, threads, granted, listener_buffer, &config);

    // One nonce key for every worker, so a nonce issued by one is valid on
    // all of them.
    let mut nonce_secret = [0u8; 32];
    getrandom::fill(&mut nonce_secret).map_err(io::Error::other)?;
    // Each worker holds its share of the server-wide limits.
    let limits = config.limits.per_worker(threads);
    let config = Arc::new(Config { limits, ..config });
    let hooks: Arc<dyn Hooks> = Arc::new(hooks);
    let reports: Arc<[Mutex<Report>]> = (0..threads).map(|_| Mutex::default()).collect();
    let control = Arc::new(Control::default());
    // Signals are taken before the workers start, so none is missed.
    let mut signals = Signals::new([SIGHUP, SIGTERM, SIGINT])?;
    let mut workers = Vec::with_capacity(threads);

    let sockets = listeners.into_iter().zip(tcp_listeners).zip(tls_listeners);
    for (i, ((socket, tcp_listener), tls_listener)) in sockets.enumerate() {
        let config = Arc::clone(&config);
        let hooks = Arc::clone(&hooks);
        let report = Arc::clone(&reports);
        let control = Arc::clone(&control);
        let worker = std::thread::Builder::new()
            .name(format!("worker-{i}"))
            .spawn(move || {
                let slot = Some(ReportSlot {
                    reports: report,
                    index: i,
                });
                let sockets = worker::Sockets {
                    udp: socket,
                    tcp: tcp_listener,
                    tls: tls_listener,
                };
                let result = worker::run(
                    sockets,
                    &config,
                    &nonce_secret,
                    hooks,
                    &control,
                    slot.as_ref(),
                );
                // A worker that fails leaves its clients unanswered: stop
                // the whole server.
                if let Err(err) = result {
                    eprintln!("worker {i} failed: {err}");
                    std::process::exit(1);
                }
            })?;
        workers.push(worker);
    }

    let endpoint = metrics
        .map(|listener| {
            metrics::Endpoint::start(listener, Arc::clone(&reports), Arc::clone(&control))
        })
        .transpose()?;
    if stats {
        std::thread::Builder::new()
            .name("stats".to_owned())
            .spawn(move || print_stats(&reports))?;
    }
    for signal in signals.forever() {
        if signal == SIGHUP {
            reload_tls(tls_files.as_ref(), &control);
        } else {
            break; // SIGTERM or SIGINT
        }
    }
    eprintln!("stopping: ending every allocation");
    control.stop();
    for worker in workers {
        // A worker that panicked has aborted the process already.
        let _ = worker.join();
    }
    if let Some(endpoint) = endpoint {
        endpoint.stop();
    }
    eprintln!("stopped");
    Ok(())
}

/// Binds the metrics endpoint's socket, before anything else starts, so
/// an address in use stops the server at once.
fn bind_metrics(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind(addr)
        .map_err(|err| io::Error::new(err.kind(), format!("--metrics {addr}: {err}")))?;
    eprintln!("metrics on http://{addr}/metrics");
    Ok(listener)
}

/// Reads the certificate chain and key again, for renewed certificates,
/// and hands them to the workers for new connections. A bad pair is
/// logged, and the old one kept.
fn reload_tls(files: Option<&(String, String)>, control: &Control) {
    let Some((cert, key)) = files else {
        eprintln!("SIGHUP: no TLS to reload");
        return;
    };
    match tls_config(cert, key) {
        Ok(config) => {
            control.set_tls(config);
            eprintln!("SIGHUP: reloaded {cert} and {key}");
        }
        Err(err) => eprintln!("SIGHUP: keeping the old certificate: {err}"),
    }
}

/// Logs what the server listens and relays on, and settings the host
/// did not grant.
fn announce(
    local: SocketAddr,
    tcp: bool,
    threads: usize,
    granted: usize,
    listener_buffer: usize,
    config: &Config,
) {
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

/// TCP and TLS listening sockets for each worker: TCP on `local`, the
/// UDP address, unless `tcp` is false; TLS if configured.
#[allow(clippy::type_complexity)]
fn bind_stream_listeners(
    local: SocketAddr,
    tcp: bool,
    tls: Option<&(SocketAddr, Arc<rustls::ServerConfig>)>,
    threads: usize,
) -> io::Result<(
    Vec<Option<TcpListener>>,
    Vec<Option<(TcpListener, Arc<rustls::ServerConfig>)>>,
)> {
    let tcp_listeners = if tcp {
        bind_tcp_listeners(local, threads)?
            .into_iter()
            .map(Some)
            .collect()
    } else {
        (0..threads).map(|_| None).collect()
    };
    let tls_listeners = match tls {
        Some((addr, config)) => bind_tcp_listeners(*addr, threads)?
            .into_iter()
            .map(|listener| Some((listener, Arc::clone(config))))
            .collect(),
        None => (0..threads).map(|_| None).collect(),
    };
    Ok((tcp_listeners, tls_listeners))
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
    let mut last = Report::take_total(reports, Reader::Stats).stats;
    let mut last_at = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let total = Report::take_total(reports, Reader::Stats);
        eprintln!(
            "stats ({:.1} s): longest pass {:.2} ms  allocations {}  {}",
            last_at.elapsed().as_secs_f64(),
            total.longest_pass[0].as_secs_f64() * 1000.0,
            total.allocations,
            total.stats.since(&last)
        );
        last = total.stats;
        last_at = Instant::now();
    }
}

/// The TLS server configuration: the certificate chain and private key in
/// PEM files, TLS 1.2 and 1.3, no client certificates.
fn tls_config(cert: &str, key: &str) -> io::Result<Arc<rustls::ServerConfig>> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    let invalid = |what: &str, err: &dyn std::fmt::Display| {
        io::Error::new(ErrorKind::InvalidInput, format!("{what}: {err}"))
    };
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|err| invalid(&format!("--cert {cert}"), &err))?;
    if chain.is_empty() {
        return Err(invalid(&format!("--cert {cert}"), &"no certificate in it"));
    }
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
#[must_use]
pub fn default_threads() -> usize {
    if cfg!(target_os = "linux") {
        std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
    } else {
        1
    }
}
