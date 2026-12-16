//! Prometheus metrics over HTTP, with `--metrics ADDR`.
//!
//! The workers keep their counters as plain integers and publish them
//! about once a second (see [`Report`]); a scrape sums every worker's
//! last report, so it is at most a second behind. Serving happens on a
//! thread of its own and never touches the event loops.
//!
//! `GET /metrics` returns the metrics in Prometheus' text format, and
//! `GET /` answers "ok" for health checks.

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::control::Control;
use crate::stats::{
    AUTH_FAILURES, CODES, DURATION_BUCKETS, END_REASONS, FAMILIES, METHODS, Reader, Report, Stats,
    TRANSPORTS,
};

/// How long a scraper gets to send its request and take the response,
/// so one that stalls cannot hold up the next.
const TIMEOUT: Duration = Duration::from_secs(2);

/// Most bytes read of a request: the request line and headers.
const MAX_REQUEST: usize = 8 * 1024;

/// The metrics endpoint's thread, until [`Self::stop`].
pub struct Endpoint {
    addr: SocketAddr,
    thread: JoinHandle<()>,
}

impl Endpoint {
    /// Serves the sum of `reports` on `listener`, one request at a time,
    /// until `control` says stop.
    ///
    /// # Errors
    ///
    /// If the listener's address cannot be read or the thread not started.
    pub fn start(
        listener: TcpListener,
        reports: Arc<[Mutex<Report>]>,
        control: Arc<Control>,
    ) -> io::Result<Self> {
        let addr = listener.local_addr()?;
        let thread = std::thread::Builder::new()
            .name("metrics".to_owned())
            .spawn(move || {
                for stream in listener.incoming() {
                    if control.stopping() {
                        break;
                    }
                    if let Ok(stream) = stream {
                        // A scraper that goes away is its own problem.
                        let _ = answer(stream, &reports);
                    }
                }
            })?;
        Ok(Self { addr, thread })
    }

    /// Stops serving and closes the listening socket. Call it after
    /// [`Control::stop`]: it wakes the thread with a connection of its own.
    pub fn stop(self) {
        let ip = match self.addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        let wake = SocketAddr::new(ip, self.addr.port());
        if TcpStream::connect_timeout(&wake, TIMEOUT).is_ok() {
            let _ = self.thread.join();
        }
    }
}

/// Reads one request from `stream` and answers it.
fn answer(mut stream: TcpStream, reports: &[Mutex<Report>]) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let mut request = Vec::new();
    let mut buf = [0u8; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") && request.len() < MAX_REQUEST {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        request.extend_from_slice(&buf[..n]);
    }
    let line = request.split(|&b| b == b'\r').next().unwrap_or_default();
    let mut parts = line.split(|&b| b == b' ');
    let (method, target) = (parts.next(), parts.next());
    let path = target.map(|t| t.split(|&b| b == b'?').next().unwrap_or_default());
    let (status, content_type, body) = match (method, path) {
        (Some(b"GET"), Some(b"/metrics")) => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            render(&Report::take_total(reports, Reader::Metrics)),
        ),
        (Some(b"GET"), Some(b"/")) => ("200 OK", "text/plain", "ok\n".to_owned()),
        _ => ("404 Not Found", "text/plain", "not found\n".to_owned()),
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())
}

/// Writes a metric's HELP and TYPE lines.
fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

/// The metrics in Prometheus' text format, from the workers' summed
/// reports.
#[must_use]
pub fn render(total: &Report) -> String {
    let mut out = String::with_capacity(8 * 1024);
    traffic(&mut out, &total.stats);
    requests(&mut out, &total.stats);
    allocations(&mut out, &total.stats);
    health(&mut out, total);
    out
}

/// Datagrams and bytes relayed, and drops.
fn traffic(o: &mut String, s: &Stats) {
    header(
        o,
        "turn_datagrams_total",
        "counter",
        "Datagrams read from clients and peers, and sent to them.",
    );
    for (direction, count) in [
        ("from_clients", s.from_clients),
        ("to_peers", s.to_peers),
        ("from_peers", s.from_peers),
        ("to_clients", s.to_clients),
    ] {
        let _ = writeln!(
            o,
            "turn_datagrams_total{{direction=\"{direction}\"}} {count}"
        );
    }

    header(
        o,
        "turn_relayed_bytes_total",
        "counter",
        "Application data relayed, in bytes, without TURN framing.",
    );
    for (direction, bytes) in [
        ("to_peers", s.bytes_to_peers),
        ("to_clients", s.bytes_to_clients),
    ] {
        let _ = writeln!(
            o,
            "turn_relayed_bytes_total{{direction=\"{direction}\"}} {bytes}"
        );
    }

    header(
        o,
        "turn_dropped_total",
        "counter",
        "Datagrams dropped, by reason. Drops by the kernel before the server reads them are not counted.",
    );
    for (reason, count) in [
        ("no_allocation", s.no_allocation),
        ("no_channel", s.no_channel),
        ("no_permission", s.no_permission),
        ("malformed", s.malformed),
        ("send_full", s.send_full),
        ("send_failed", s.send_failed),
    ] {
        let _ = writeln!(o, "turn_dropped_total{{reason=\"{reason}\"}} {count}");
    }
}

/// Responses and refused credentials.
fn requests(o: &mut String, s: &Stats) {
    header(
        o,
        "turn_responses_total",
        "counter",
        "Responses sent, by request method and code: 200 for success, else the error code.",
    );
    for (method, row) in METHODS.iter().zip(&s.responses) {
        for (i, &count) in row.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let code = CODES
                .get(i)
                .map_or_else(|| "other".to_owned(), u16::to_string);
            let _ = writeln!(
                o,
                "turn_responses_total{{method=\"{method}\",code=\"{code}\"}} {count}"
            );
        }
    }

    header(
        o,
        "turn_auth_failures_total",
        "counter",
        "Credentials refused, by cause. The 401 challenge to a request without credentials is not one.",
    );
    for (cause, count) in AUTH_FAILURES.iter().zip(s.auth_failures) {
        let _ = writeln!(o, "turn_auth_failures_total{{cause=\"{cause}\"}} {count}");
    }
}

/// Allocations open, created and ended, and how long they lasted.
fn allocations(o: &mut String, s: &Stats) {
    header(
        o,
        "turn_allocations",
        "gauge",
        "Allocations open, by the transport the client came over and the relayed address family.",
    );
    for (transport, row) in TRANSPORTS.iter().zip(s.allocations()) {
        for (family, count) in FAMILIES.iter().zip(row) {
            let _ = writeln!(
                o,
                "turn_allocations{{transport=\"{transport}\",family=\"{family}\"}} {count}"
            );
        }
    }

    header(
        o,
        "turn_allocations_created_total",
        "counter",
        "Allocations the hooks accepted.",
    );
    let created: u64 = s.allocations_created.iter().flatten().sum();
    let _ = writeln!(o, "turn_allocations_created_total {created}");

    header(
        o,
        "turn_allocations_ended_total",
        "counter",
        "Allocations that ended, by reason.",
    );
    for (reason, count) in END_REASONS.iter().zip(s.ended_by_reason) {
        let _ = writeln!(
            o,
            "turn_allocations_ended_total{{reason=\"{reason}\"}} {count}"
        );
    }

    header(
        o,
        "turn_allocation_duration_seconds",
        "histogram",
        "How long ended allocations lasted.",
    );
    let mut cumulative = 0;
    for (bound, count) in DURATION_BUCKETS.iter().zip(s.durations) {
        cumulative += count;
        let _ = writeln!(
            o,
            "turn_allocation_duration_seconds_bucket{{le=\"{bound}\"}} {cumulative}"
        );
    }
    let ended: u64 = s.durations.iter().sum();
    let _ = writeln!(
        o,
        "turn_allocation_duration_seconds_bucket{{le=\"+Inf\"}} {ended}\n\
         turn_allocation_duration_seconds_sum {}\n\
         turn_allocation_duration_seconds_count {ended}",
        s.duration_seconds
    );
}

/// Connections, how busy the workers are, and the version.
fn health(o: &mut String, total: &Report) {
    header(
        o,
        "turn_connections",
        "gauge",
        "TCP and TLS connections open.",
    );
    for (transport, count) in ["tcp", "tls"].iter().zip(total.connections) {
        let _ = writeln!(o, "turn_connections{{transport=\"{transport}\"}} {count}");
    }

    header(
        o,
        "turn_longest_pass_seconds",
        "gauge",
        "The longest event-loop pass of any worker since the last scrape. Tens of milliseconds means a worker is saturated.",
    );
    let _ = writeln!(
        o,
        "turn_longest_pass_seconds {}",
        total.longest_pass[Reader::Metrics as usize].as_secs_f64()
    );

    header(o, "turn_build_info", "gauge", "The server's version.");
    let _ = writeln!(
        o,
        "turn_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::EndReason;
    use crate::stats::AllocationKind;

    fn line<'a>(text: &'a str, prefix: &str) -> &'a str {
        text.lines()
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("no line starting {prefix}"))
    }

    #[test]
    fn renders_counters_gauges_and_the_histogram() {
        let mut stats = Stats {
            from_clients: 12,
            send_full: 3,
            bytes_to_peers: 1200,
            ..Stats::default()
        };
        stats.responses[1][0] = 2; // allocate, 200
        stats.responses[0][CODES.len()] = 1; // binding, an unlisted code
        let udp = AllocationKind {
            transport: 0,
            family: 0,
        };
        let tls_v6 = AllocationKind {
            transport: 2,
            family: 1,
        };
        stats.count_created(udp);
        stats.count_created(tls_v6);
        stats.count_ended(udp, EndReason::Deleted, 45);
        let report = Report {
            stats,
            allocations: 1,
            connections: [0, 1],
            longest_pass: [Duration::from_millis(3); 2],
        };
        let text = render(&report);

        assert_eq!(
            line(&text, "turn_datagrams_total{direction=\"from_clients\"}"),
            "turn_datagrams_total{direction=\"from_clients\"} 12"
        );
        assert!(text.contains("turn_dropped_total{reason=\"send_full\"} 3\n"));
        assert!(text.contains("turn_relayed_bytes_total{direction=\"to_peers\"} 1200\n"));
        assert!(text.contains("turn_responses_total{method=\"allocate\",code=\"200\"} 2\n"));
        assert!(text.contains("turn_responses_total{method=\"binding\",code=\"other\"} 1\n"));
        // Codes never sent are left out.
        assert!(!text.contains("code=\"401\""));
        assert!(text.contains("turn_allocations{transport=\"udp\",family=\"ipv4\"} 0\n"));
        assert!(text.contains("turn_allocations{transport=\"tls\",family=\"ipv6\"} 1\n"));
        assert!(text.contains("turn_allocations_created_total 2\n"));
        assert!(text.contains("turn_allocations_ended_total{reason=\"deleted\"} 1\n"));
        // 45 s: above the 30 s bucket, in the 60 s one and every later one.
        assert!(text.contains("turn_allocation_duration_seconds_bucket{le=\"30\"} 0\n"));
        assert!(text.contains("turn_allocation_duration_seconds_bucket{le=\"60\"} 1\n"));
        assert!(text.contains("turn_allocation_duration_seconds_bucket{le=\"+Inf\"} 1\n"));
        assert!(text.contains("turn_allocation_duration_seconds_sum 45\n"));
        assert!(text.contains("turn_allocation_duration_seconds_count 1\n"));
        assert!(text.contains("turn_connections{transport=\"tls\"} 1\n"));
        assert!(text.contains("turn_longest_pass_seconds 0.003\n"));
        assert!(text.contains("turn_build_info{version=\""));
        // Every metric has its HELP and TYPE.
        let helps = text.lines().filter(|l| l.starts_with("# HELP")).count();
        let types = text.lines().filter(|l| l.starts_with("# TYPE")).count();
        assert_eq!((helps, types), (12, 12));
    }

    /// Sends `request` to `addr` and returns the whole response.
    fn get(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn serves_metrics_and_a_health_check_until_stopped() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let reports: Arc<[Mutex<Report>]> = (0..2).map(|_| Mutex::default()).collect();
        reports[0].lock().unwrap().stats.from_clients = 5;
        reports[1].lock().unwrap().stats.from_clients = 7;
        let control = Arc::new(Control::default());
        let endpoint =
            Endpoint::start(listener, Arc::clone(&reports), Arc::clone(&control)).unwrap();

        let metrics = get(addr, "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(metrics.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(metrics.contains("Content-Type: text/plain; version=0.0.4"));
        // Summed over both workers.
        assert!(metrics.contains("turn_datagrams_total{direction=\"from_clients\"} 12\n"));

        let health = get(addr, "GET / HTTP/1.0\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n") && health.ends_with("ok\n"));
        let other = get(addr, "GET /other HTTP/1.1\r\n\r\n");
        assert!(other.starts_with("HTTP/1.1 404"));
        let post = get(addr, "POST /metrics HTTP/1.1\r\n\r\n");
        assert!(post.starts_with("HTTP/1.1 404"));

        control.stop();
        endpoint.stop();
        assert!(TcpStream::connect(addr).is_err());
    }
}
