//! Settings, from a TOML config file, the command line and the
//! environment.
//!
//! The file's keys follow coturn's `turnserver.conf` names, so settings
//! carry over from coturn. Command-line flags override the file, and
//! `TURN_SECRET` in the environment overrides `static-auth-secret`, so a
//! config file can be shared while the secret stays out of it. Unknown
//! keys and flags are errors: a typo should stop the server, not be
//! ignored.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde::Deserialize;
use turn::{Channels, Lifetimes};

use crate::buffer::parse_size;
use crate::relay::DEFAULT_PORTS;
use crate::server::{Config, Limits};

/// How to run it.
pub const USAGE: &str = "\
usage: TURN_SECRET=... turn-server [--config FILE] [--listen ADDR] [--relay-ip IP]
         [--external-ip IP] [--realm REALM] [--min-port N] [--max-port N]
         [--listener-buffer SIZE] [--relay-buffer SIZE] [--threads N] [--no-tcp]
         [--tls-listen ADDR --cert PEM --key PEM] [--max-connections N]
         [--max-allocations N] [--max-permissions N] [--rfc5766-channels]
         [--metrics ADDR] [--stats]";

/// Default STUN/TURN port (RFC 8489, section 18.6).
const DEFAULT_PORT: u16 = 3478;

/// Default REALM.
const DEFAULT_REALM: &str = "batonlabs";

/// Default listener buffer. Every client's traffic arrives on the
/// listener, so it absorbs everyone's bursts.
const DEFAULT_LISTENER_BUFFER: usize = 8 * 1024 * 1024;

/// Default relay socket buffer. A relay socket carries one allocation's
/// peer traffic, so far less is enough, and there can be thousands.
const DEFAULT_RELAY_BUFFER: usize = 512 * 1024;

/// Everything the server needs to start.
pub struct Options {
    /// UDP, and TCP unless turned off, listen here.
    pub listen: SocketAddr,
    /// Receive and send buffer of each listening socket, in bytes.
    pub listener_buffer: usize,
    /// Print counters once a second.
    pub stats: bool,
    /// Serve Prometheus metrics over HTTP here.
    pub metrics: Option<SocketAddr>,
    /// Worker threads, each with its own listening sockets.
    pub threads: usize,
    /// Also listen for TURN over TCP.
    pub tcp: bool,
    /// Also listen for TURN over TLS.
    pub tls: Option<Tls>,
    /// What every worker needs: realm, relay addresses and ports.
    pub config: Config,
    /// The TURN REST shared secret, from `TURN_SECRET` or
    /// `static-auth-secret`, for [`RestHooks`](crate::RestHooks).
    /// [`run`](crate::run) does not read it: credentials are up to the
    /// hooks.
    pub secret: Option<Vec<u8>>,
}

/// Where to listen for TLS, with which certificate chain and key.
#[derive(Debug, PartialEq, Eq)]
pub struct Tls {
    /// TLS listens here.
    pub listen: SocketAddr,
    /// PEM file with the certificate chain, leaf first.
    pub cert: String,
    /// PEM file with the private key.
    pub key: String,
}

/// The config file. Every key is optional.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct File {
    realm: Option<String>,
    static_auth_secret: Option<String>,
    listening_ip: Option<IpAddr>,
    listening_port: Option<u16>,
    relay_ip: Option<IpAddr>,
    external_ip: Option<IpAddr>,
    no_tcp: Option<bool>,
    /// TLS on `listening-ip` at this port; 0 is off, as in coturn.
    tls_listening_port: Option<u16>,
    cert: Option<String>,
    pkey: Option<String>,
    min_port: Option<u16>,
    max_port: Option<u16>,
    threads: Option<usize>,
    listener_buffer: Option<Size>,
    relay_buffer: Option<Size>,
    stats: Option<bool>,
    metrics_listen: Option<SocketAddr>,
    rfc5766_channel_numbers: Option<bool>,
    max_connections: Option<usize>,
    max_allocations: Option<usize>,
    max_permissions: Option<usize>,
}

/// A size in the file: bytes, or text such as `"512K"` or `"8M"`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Size {
    Bytes(usize),
    Text(String),
}

/// Works out the settings from the command-line arguments `args`
/// (without the program name), `TURN_SECRET` from the environment, and
/// the file `--config` names, read with `read`. `default_threads` is used
/// when neither sets the number of workers.
///
/// # Errors
///
/// An `InvalidInput` error saying what is wrong: an unknown flag or key,
/// a value that does not parse, and so on. A missing secret is not an
/// error here, as hooks of one's own may not need it.
pub fn parse(
    args: &[String],
    env_secret: Option<String>,
    read: impl Fn(&str) -> io::Result<String>,
    default_threads: usize,
) -> io::Result<Options> {
    // The file first, so flags can override it.
    let mut file = File::default();
    let mut pairs = args.iter();
    while let Some(flag) = pairs.next() {
        if flag == "--config" {
            let path = pairs
                .next()
                .ok_or_else(|| invalid("--config needs a file"))?;
            let text = read(path).map_err(|err| invalid(format!("{path}: {err}")))?;
            file = toml::from_str(&text).map_err(|err| invalid(format!("{path}: {err}")))?;
        }
    }

    let flags = apply_flags(args, &mut file)?;
    let Flags {
        listen,
        tls_listen,
        cert,
        key,
        stats,
        tcp,
    } = flags;

    let listen = listen.unwrap_or_else(|| {
        SocketAddr::new(
            file.listening_ip
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            file.listening_port.unwrap_or(DEFAULT_PORT),
        )
    });
    // Clients and peers must be told a concrete address. If we listen on
    // all interfaces, which one that is cannot be guessed.
    let relay_ip = match file.relay_ip {
        Some(ip) => ip,
        None if !listen.ip().is_unspecified() => listen.ip(),
        None => {
            return Err(invalid(
                "relay-ip is required when listening on all interfaces",
            ));
        }
    };

    let tls_listen = tls_listen.or(match file.tls_listening_port {
        Some(port) if port != 0 => Some(SocketAddr::new(listen.ip(), port)),
        _ => None,
    });
    let tls = match (tls_listen, cert, key) {
        (None, None, None) => None,
        (Some(listen), Some(cert), Some(key)) => Some(Tls { listen, cert, key }),
        _ => return Err(invalid("TLS needs all of tls-listen, cert and key")),
    };

    let ports = file.min_port.unwrap_or(*DEFAULT_PORTS.start())
        ..=file.max_port.unwrap_or(*DEFAULT_PORTS.end());
    if ports.is_empty() {
        return Err(invalid("min-port is above max-port"));
    }
    let threads = file.threads.unwrap_or(default_threads);
    if threads == 0 {
        return Err(invalid("threads must be at least 1"));
    }
    let defaults = Limits::default();
    let limits = Limits {
        connections: file.max_connections.unwrap_or(defaults.connections),
        allocations: file.max_allocations.or(defaults.allocations),
        permissions: file.max_permissions.unwrap_or(defaults.permissions),
    };
    if limits.permissions == 0 || limits.allocations == Some(0) {
        return Err(invalid(
            "max-allocations and max-permissions must be at least 1",
        ));
    }

    Ok(Options {
        listen,
        listener_buffer: size(
            "listener-buffer",
            file.listener_buffer,
            DEFAULT_LISTENER_BUFFER,
        )?,
        stats,
        metrics: file.metrics_listen,
        threads,
        tcp,
        tls,
        config: Config {
            realm: file.realm.unwrap_or_else(|| DEFAULT_REALM.to_owned()),
            relay_ip,
            external_ip: file.external_ip.unwrap_or(relay_ip),
            lifetimes: Lifetimes::RFC,
            relay_buffer: size("relay-buffer", file.relay_buffer, DEFAULT_RELAY_BUFFER)?,
            relay_ports: ports,
            limits,
            channels: if file.rfc5766_channel_numbers.unwrap_or(false) {
                Channels::Rfc5766
            } else {
                Channels::Rfc8656
            },
        },
        secret: env_secret
            .or(file.static_auth_secret)
            .map(String::into_bytes),
    })
}

/// What flags set that the file has no single key for.
struct Flags {
    listen: Option<SocketAddr>,
    tls_listen: Option<SocketAddr>,
    cert: Option<String>,
    key: Option<String>,
    stats: bool,
    tcp: bool,
}

/// Applies the command-line flags over the file's values, which `file`
/// holds on return wherever a flag has a matching key.
fn apply_flags(args: &[String], file: &mut File) -> io::Result<Flags> {
    let mut flags = Flags {
        listen: None,
        tls_listen: None,
        cert: file.cert.take(),
        key: file.pkey.take(),
        stats: file.stats.unwrap_or(false),
        tcp: !file.no_tcp.unwrap_or(false),
    };
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--stats" => flags.stats = true,
            "--no-tcp" => flags.tcp = false,
            "--rfc5766-channels" => file.rfc5766_channel_numbers = Some(true),
            _ => {
                let value = args
                    .next()
                    .ok_or_else(|| invalid(format!("{flag} needs a value\n{USAGE}")))?;
                match flag.as_str() {
                    "--config" => {}
                    "--listen" => flags.listen = Some(parse_value(flag, value)?),
                    "--relay-ip" => file.relay_ip = Some(parse_value(flag, value)?),
                    "--external-ip" => file.external_ip = Some(parse_value(flag, value)?),
                    "--realm" => file.realm = Some(value.clone()),
                    "--min-port" => file.min_port = Some(parse_value(flag, value)?),
                    "--max-port" => file.max_port = Some(parse_value(flag, value)?),
                    "--threads" => file.threads = Some(parse_value(flag, value)?),
                    "--listener-buffer" => file.listener_buffer = Some(Size::Text(value.clone())),
                    "--relay-buffer" => file.relay_buffer = Some(Size::Text(value.clone())),
                    "--tls-listen" => flags.tls_listen = Some(parse_value(flag, value)?),
                    "--max-connections" => file.max_connections = Some(parse_value(flag, value)?),
                    "--max-allocations" => file.max_allocations = Some(parse_value(flag, value)?),
                    "--max-permissions" => file.max_permissions = Some(parse_value(flag, value)?),
                    "--metrics" => file.metrics_listen = Some(parse_value(flag, value)?),
                    "--cert" => flags.cert = Some(value.clone()),
                    "--key" => flags.key = Some(value.clone()),
                    _ => return Err(invalid(format!("unknown flag {flag}\n{USAGE}"))),
                }
            }
        }
    }
    Ok(flags)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message.into())
}

fn parse_value<T: std::str::FromStr>(flag: &str, value: &str) -> io::Result<T>
where
    T::Err: std::fmt::Display,
{
    value
        .parse()
        .map_err(|err| invalid(format!("{flag} {value}: {err}")))
}

fn size(name: &str, value: Option<Size>, default: usize) -> io::Result<usize> {
    match value {
        None => Ok(default),
        Some(Size::Bytes(bytes)) => Ok(bytes),
        Some(Size::Text(text)) => {
            parse_size(&text).ok_or_else(|| invalid(format!("{name}: not a size: {text}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|&arg| arg.to_owned()).collect()
    }

    /// Parses `list` with `file` as the contents of any config file.
    fn parse_with(list: &[&str], file: &str, secret: Option<&str>) -> io::Result<Options> {
        let file = file.to_owned();
        parse(
            &args(list),
            secret.map(str::to_owned),
            move |_| Ok(file.clone()),
            4,
        )
    }

    fn error(result: io::Result<Options>) -> String {
        match result {
            Ok(_) => panic!("expected an error"),
            Err(err) => err.to_string(),
        }
    }

    #[test]
    fn defaults_without_a_file() {
        let options = parse_with(&["--relay-ip", "203.0.113.10"], "", Some("s")).unwrap();
        assert_eq!(options.listen, "0.0.0.0:3478".parse().unwrap());
        assert_eq!(options.config.relay_ip, IpAddr::from([203, 0, 113, 10]));
        assert_eq!(options.config.external_ip, options.config.relay_ip);
        assert_eq!(options.config.realm, "batonlabs");
        assert_eq!(options.config.relay_ports, 49152..=65535);
        assert_eq!(options.config.relay_buffer, 512 * 1024);
        assert_eq!(options.listener_buffer, 8 * 1024 * 1024);
        assert_eq!(options.threads, 4);
        assert!(options.tcp && !options.stats && options.tls.is_none());
        assert_eq!(options.metrics, None);
        assert_eq!(options.config.channels, Channels::Rfc8656);
        assert_eq!(options.secret.as_deref(), Some(&b"s"[..]));
        assert_eq!(options.config.limits, Limits::default());
    }

    #[test]
    fn reads_coturn_style_keys_from_the_file() {
        let file = r#"
            realm = "example.org"
            listening-ip = "10.0.0.5"
            listening-port = 3479
            external-ip = "203.0.113.10"
            min-port = 50000
            max-port = 50999
            threads = 2
            no-tcp = true
            stats = true
            listener-buffer = "4M"
            relay-buffer = 262144
            tls-listening-port = 443
            cert = "/etc/fullchain.pem"
            pkey = "/etc/privkey.pem"
            max-connections = 500
            max-allocations = 2000
            max-permissions = 64
            metrics-listen = "127.0.0.1:9641"
            rfc5766-channel-numbers = true
        "#;
        let options = parse_with(&["--config", "turn.toml"], file, Some("s")).unwrap();
        assert_eq!(options.listen, "10.0.0.5:3479".parse().unwrap());
        // relay-ip defaults to the listening address.
        assert_eq!(options.config.relay_ip, IpAddr::from([10, 0, 0, 5]));
        assert_eq!(options.config.external_ip, IpAddr::from([203, 0, 113, 10]));
        assert_eq!(options.config.realm, "example.org");
        assert_eq!(options.config.relay_ports, 50000..=50999);
        assert_eq!(options.threads, 2);
        assert!(!options.tcp && options.stats);
        assert_eq!(options.metrics, Some("127.0.0.1:9641".parse().unwrap()));
        assert_eq!(options.config.channels, Channels::Rfc5766);
        assert_eq!(options.listener_buffer, 4 * 1024 * 1024);
        assert_eq!(options.config.relay_buffer, 262_144);
        assert_eq!(
            options.config.limits,
            Limits {
                connections: 500,
                allocations: Some(2000),
                permissions: 64,
            }
        );
        assert_eq!(
            options.tls,
            Some(Tls {
                listen: "10.0.0.5:443".parse().unwrap(),
                cert: "/etc/fullchain.pem".into(),
                key: "/etc/privkey.pem".into(),
            })
        );
    }

    #[test]
    fn flags_override_the_file() {
        let file = "realm = \"from-file\"\nthreads = 2\nrelay-ip = \"10.0.0.5\"\n";
        let options = parse_with(
            &[
                "--config",
                "f",
                "--realm",
                "from-flag",
                "--threads",
                "8",
                "--metrics",
                "[::1]:9641",
            ],
            file,
            Some("s"),
        )
        .unwrap();
        assert_eq!(options.config.realm, "from-flag");
        assert_eq!(options.metrics, Some("[::1]:9641".parse().unwrap()));
        assert_eq!(options.threads, 8);
        assert_eq!(options.config.relay_ip, IpAddr::from([10, 0, 0, 5]));
    }

    #[test]
    fn the_environment_secret_wins_over_the_file() {
        let file = "static-auth-secret = \"from-file\"\nrelay-ip = \"10.0.0.5\"\n";
        let from_env = parse_with(&["--config", "f"], file, Some("from-env")).unwrap();
        assert_eq!(from_env.secret.as_deref(), Some(&b"from-env"[..]));
        let from_file = parse_with(&["--config", "f"], file, None).unwrap();
        assert_eq!(from_file.secret.as_deref(), Some(&b"from-file"[..]));
        let none = parse_with(&["--relay-ip", "10.0.0.5"], "", None).unwrap();
        assert_eq!(none.secret, None);
    }

    #[test]
    fn the_example_config_parses() {
        let example = include_str!("../../../turn-server.example.toml");
        let options = parse_with(&["--config", "example"], example, Some("s")).unwrap();
        assert_eq!(options.config.realm, "example.org");
        assert!(options.tls.is_none());
    }

    #[test]
    fn rejects_mistakes() {
        let typo = parse_with(&["--config", "f"], "relay_ip = \"10.0.0.5\"", Some("s"));
        assert!(error(typo).contains("relay_ip"));
        let flag = parse_with(&["--relay-ip", "10.0.0.5", "--relayip", "x"], "", Some("s"));
        assert!(error(flag).contains("unknown flag --relayip"));
        let ports = parse_with(
            &[
                "--relay-ip",
                "10.0.0.5",
                "--min-port",
                "6000",
                "--max-port",
                "5000",
            ],
            "",
            Some("s"),
        );
        assert!(error(ports).contains("min-port"));
        let half_tls = parse_with(
            &["--relay-ip", "10.0.0.5", "--cert", "c.pem"],
            "",
            Some("s"),
        );
        assert!(error(half_tls).contains("TLS needs"));
        let no_relay_ip = parse_with(&[], "", Some("s"));
        assert!(error(no_relay_ip).contains("relay-ip"));
        let missing_file = parse(
            &args(&["--config", "nope.toml"]),
            None,
            |_| Err(io::Error::from(ErrorKind::NotFound)),
            1,
        );
        assert!(error(missing_file).contains("nope.toml"));
    }
}
