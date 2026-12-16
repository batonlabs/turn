//! Counters for what the server does with each datagram.
//!
//! Every datagram that arrives is either relayed or dropped for a
//! reason, and each outcome has a counter. The event loop owns them on
//! one thread, so they are plain integers: counting costs about a
//! nanosecond per datagram.
//!
//! With `--stats`, the server prints the change in each counter once a
//! second; with `--metrics`, it serves them to Prometheus. The kernel's
//! own drops, datagrams lost before the server read them, are not
//! visible here; see DEPLOYMENT.md for those.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use stun::{AttributeType, Class, Message, Method, decode_error_code};
use turn::method;

use crate::hooks::EndReason;

/// Request methods, as labels, in the order of [`Stats::responses`].
pub const METHODS: [&str; 5] = [
    "binding",
    "allocate",
    "refresh",
    "create_permission",
    "channel_bind",
];

/// Response codes with a label of their own, 200 for success, in the
/// order of [`Stats::responses`]; any other code counts as "other", the
/// last.
pub const CODES: [u16; 13] = [
    200, 400, 401, 403, 420, 437, 438, 441, 442, 443, 486, 500, 508,
];

/// Why a request's credentials were refused, in the order of
/// [`Stats::auth_failures`]. A request without credentials gets the
/// usual 401 challenge, which is not a failure.
pub const AUTH_FAILURES: [&str; 4] = [
    // The hooks had no key for the username: unknown or expired.
    "no_key",
    // MESSAGE-INTEGRITY did not match the key.
    "wrong_key",
    // The right key, but an expired nonce or one issued to another address.
    "stale_nonce",
    // MESSAGE-INTEGRITY without USERNAME, REALM or NONCE.
    "bad_request",
];

/// Why a credential was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthFailure {
    /// The hooks had no key for the username.
    NoKey,
    /// MESSAGE-INTEGRITY did not match the key.
    WrongKey,
    /// The nonce expired or was issued to another address.
    StaleNonce,
    /// MESSAGE-INTEGRITY without USERNAME, REALM or NONCE.
    BadRequest,
}

/// Transports clients reach the server over, in the order of
/// [`Stats::allocations_created`].
pub const TRANSPORTS: [&str; 3] = ["udp", "tcp", "tls"];

/// Families of relayed addresses, in the order of
/// [`Stats::allocations_created`].
pub const FAMILIES: [&str; 2] = ["ipv4", "ipv6"];

/// Why allocations ended, in the order of [`Stats::ended_by_reason`].
pub const END_REASONS: [&str; 5] = [
    "expired",
    "deleted",
    "connection_closed",
    "shutdown",
    "credential_expired",
];

/// Upper bounds of the allocation duration histogram, in seconds: 10 s
/// to 8 h. [`Stats::durations`] has one more bucket, for longer ones.
pub const DURATION_BUCKETS: [u64; 10] = [10, 30, 60, 300, 900, 1800, 3600, 7200, 14400, 28800];

/// Totals since the server started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Datagrams read from clients on the listener.
    pub from_clients: u64,
    /// Datagrams sent to peers from relay sockets.
    pub to_peers: u64,
    /// Datagrams read from peers on relay sockets.
    pub from_peers: u64,
    /// Datagrams sent to clients from the listener.
    pub to_clients: u64,
    /// STUN requests answered (Binding, Allocate, Refresh, and so on).
    pub requests: u64,

    /// Dropped: ChannelData or a Send indication on a 5-tuple without an
    /// allocation, or peer data on a relay socket being closed.
    pub no_allocation: u64,
    /// Dropped: ChannelData on a channel that is not bound.
    pub no_channel: u64,
    /// Dropped: data to or from a peer IP without a permission.
    pub no_permission: u64,
    /// Dropped: neither valid STUN nor valid ChannelData.
    pub malformed: u64,
    /// Dropped: the socket's send buffer was full.
    pub send_full: u64,
    /// Dropped: sending failed for another reason.
    pub send_failed: u64,

    /// Application data relayed to peers, in bytes, without TURN framing.
    pub bytes_to_peers: u64,
    /// Application data relayed to clients, in bytes, without TURN
    /// framing.
    pub bytes_to_clients: u64,

    /// Responses sent, by method ([`METHODS`]) and code ([`CODES`], then
    /// "other").
    pub responses: [[u64; CODES.len() + 1]; METHODS.len()],
    /// Credentials refused, by [`AUTH_FAILURES`].
    pub auth_failures: [u64; AUTH_FAILURES.len()],

    /// Allocations the hooks accepted, by transport ([`TRANSPORTS`]) and
    /// relayed family ([`FAMILIES`]).
    pub allocations_created: [[u64; FAMILIES.len()]; TRANSPORTS.len()],
    /// Of those, the ones that have ended, the same way.
    pub allocations_ended: [[u64; FAMILIES.len()]; TRANSPORTS.len()],
    /// Ended allocations by [`END_REASONS`].
    pub ended_by_reason: [u64; END_REASONS.len()],
    /// Ended allocations by how long they lasted: one count per bucket
    /// of [`DURATION_BUCKETS`] (not cumulative), then longer ones.
    pub durations: [u64; DURATION_BUCKETS.len() + 1],
    /// The seconds every ended allocation lasted, added up.
    pub duration_seconds: u64,
}

impl Stats {
    /// How each counter changed since `earlier`.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Self {
        let mut delta = *self;
        delta.combine(earlier, u64::wrapping_sub);
        delta
    }

    /// Adds every counter of `other` to this one.
    pub fn add(&mut self, other: &Self) {
        self.combine(other, u64::wrapping_add);
    }

    /// Applies `op` to each counter and the same one of `other`.
    fn combine(&mut self, other: &Self, op: fn(u64, u64) -> u64) {
        fn each<const N: usize>(a: &mut [u64; N], b: &[u64; N], op: fn(u64, u64) -> u64) {
            for (a, b) in a.iter_mut().zip(b) {
                *a = op(*a, *b);
            }
        }
        let scalars = [
            (&mut self.from_clients, other.from_clients),
            (&mut self.to_peers, other.to_peers),
            (&mut self.from_peers, other.from_peers),
            (&mut self.to_clients, other.to_clients),
            (&mut self.requests, other.requests),
            (&mut self.no_allocation, other.no_allocation),
            (&mut self.no_channel, other.no_channel),
            (&mut self.no_permission, other.no_permission),
            (&mut self.malformed, other.malformed),
            (&mut self.send_full, other.send_full),
            (&mut self.send_failed, other.send_failed),
            (&mut self.bytes_to_peers, other.bytes_to_peers),
            (&mut self.bytes_to_clients, other.bytes_to_clients),
            (&mut self.duration_seconds, other.duration_seconds),
        ];
        for (a, b) in scalars {
            *a = op(*a, b);
        }
        for (a, b) in self.responses.iter_mut().zip(&other.responses) {
            each(a, b, op);
        }
        each(&mut self.auth_failures, &other.auth_failures, op);
        for (a, b) in self
            .allocations_created
            .iter_mut()
            .zip(&other.allocations_created)
        {
            each(a, b, op);
        }
        for (a, b) in self
            .allocations_ended
            .iter_mut()
            .zip(&other.allocations_ended)
        {
            each(a, b, op);
        }
        each(&mut self.ended_by_reason, &other.ended_by_reason, op);
        each(&mut self.durations, &other.durations, op);
    }

    /// Counts the response about to be sent: its method, and 200 or its
    /// error code. Anything that does not parse is not counted.
    pub fn count_response(&mut self, response: &[u8]) {
        let Ok(message) = Message::parse(response) else {
            return;
        };
        let kind = message.message_type();
        let Some(method) = method_index(kind.method) else {
            return;
        };
        let code = match kind.class {
            Class::SuccessResponse => 200,
            Class::ErrorResponse => message
                .attribute(AttributeType::ERROR_CODE)
                .and_then(|attr| decode_error_code(attr.value()).ok())
                .map_or(0, |error| error.code.value()),
            _ => return,
        };
        let column = CODES.iter().position(|&c| c == code).unwrap_or(CODES.len());
        self.responses[method][column] += 1;
    }

    /// Counts a refused credential.
    pub fn count_auth_failure(&mut self, failure: AuthFailure) {
        self.auth_failures[failure as usize] += 1;
    }

    /// Counts an allocation the hooks accepted.
    pub fn count_created(&mut self, kind: AllocationKind) {
        self.allocations_created[kind.transport][kind.family] += 1;
    }

    /// Counts an allocation that ended after `seconds`.
    pub fn count_ended(&mut self, kind: AllocationKind, reason: EndReason, seconds: u64) {
        self.allocations_ended[kind.transport][kind.family] += 1;
        let reason = match reason {
            EndReason::Expired => 0,
            EndReason::Deleted => 1,
            EndReason::ConnectionClosed => 2,
            EndReason::Shutdown => 3,
            EndReason::CredentialExpired => 4,
        };
        self.ended_by_reason[reason] += 1;
        let bucket = DURATION_BUCKETS
            .iter()
            .position(|&bound| seconds <= bound)
            .unwrap_or(DURATION_BUCKETS.len());
        self.durations[bucket] += 1;
        self.duration_seconds += seconds;
    }

    /// Allocations open now, by transport and family.
    #[must_use]
    pub fn allocations(&self) -> [[u64; FAMILIES.len()]; TRANSPORTS.len()] {
        let mut open = self.allocations_created;
        for (open, ended) in open.iter_mut().zip(&self.allocations_ended) {
            for (open, ended) in open.iter_mut().zip(ended) {
                *open = open.wrapping_sub(*ended);
            }
        }
        open
    }

    /// Adds the outcome of one flush of queued datagrams.
    pub fn add_sent(&mut self, sent: Sent, to_peers: bool) {
        if to_peers {
            self.to_peers += sent.ok;
        } else {
            self.to_clients += sent.ok;
        }
        self.send_full += sent.full;
        self.send_failed += sent.failed;
    }
}

/// Where an allocation's client came from, and its relayed family: its
/// labels in the allocation metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocationKind {
    /// Index into [`TRANSPORTS`].
    pub transport: usize,
    /// Index into [`FAMILIES`].
    pub family: usize,
}

/// The index of `method` in [`METHODS`].
fn method_index(m: Method) -> Option<usize> {
    match m {
        Method::BINDING => Some(0),
        method::ALLOCATE => Some(1),
        method::REFRESH => Some(2),
        method::CREATE_PERMISSION => Some(3),
        method::CHANNEL_BIND => Some(4),
        _ => None,
    }
}

/// One line per second: traffic each way, then every drop reason.
impl fmt::Display for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "clients->peers {}/{}  peers->clients {}/{}  requests {}  drops: no-allocation {} \
             no-channel {} no-permission {} malformed {} send-full {} send-failed {}",
            self.from_clients,
            self.to_peers,
            self.from_peers,
            self.to_clients,
            self.requests,
            self.no_allocation,
            self.no_channel,
            self.no_permission,
            self.malformed,
            self.send_full,
            self.send_failed
        )
    }
}

/// What one worker publishes for the `--stats` line and the metrics,
/// about once a second. Each worker has its own, so the lock is never
/// contended.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// The worker's counters since it started.
    pub stats: Stats,
    /// Allocations the worker holds now.
    pub allocations: usize,
    /// TCP and TLS connections open now, in that order.
    pub connections: [usize; 2],
    /// The worker's longest event-loop pass since each reader last
    /// looked, indexed by [`Reader`]: they look at different times.
    pub longest_pass: [Duration; 2],
}

/// Who reads the reports: each keeps its own longest pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader {
    /// The `--stats` line.
    Stats,
    /// A Prometheus scrape.
    Metrics,
}

impl Report {
    /// Updates the report from its worker.
    pub fn publish(
        slot: &Mutex<Self>,
        stats: &Stats,
        allocations: usize,
        connections: [usize; 2],
        pass: Duration,
    ) {
        let mut report = slot.lock().unwrap_or_else(PoisonError::into_inner);
        report.stats = *stats;
        report.allocations = allocations;
        report.connections = connections;
        for longest in &mut report.longest_pass {
            *longest = (*longest).max(pass);
        }
    }

    /// Sums every worker's report, and starts `reader`'s longest pass
    /// afresh. The result's longest pass is `reader`'s, in both places.
    pub fn take_total(slots: &[Mutex<Self>], reader: Reader) -> Self {
        let mut total = Self::default();
        let mut longest = Duration::ZERO;
        for slot in slots {
            let mut report = slot.lock().unwrap_or_else(PoisonError::into_inner);
            total.stats.add(&report.stats);
            total.allocations += report.allocations;
            total.connections[0] += report.connections[0];
            total.connections[1] += report.connections[1];
            longest = longest.max(report.longest_pass[reader as usize]);
            report.longest_pass[reader as usize] = Duration::ZERO;
        }
        total.longest_pass = [longest; 2];
        total
    }
}

/// One worker's place among every worker's reports.
pub struct ReportSlot {
    /// Every worker's report, for the printer to sum.
    pub reports: Arc<[Mutex<Report>]>,
    /// Which one is this worker's.
    pub index: usize,
}

impl ReportSlot {
    /// This worker's report.
    pub fn get(&self) -> &Mutex<Report> {
        &self.reports[self.index]
    }
}

/// What happened to the datagrams in one flush.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    /// Handed to the kernel.
    pub ok: u64,
    /// Dropped because the send buffer was full.
    pub full: u64,
    /// Dropped because sending failed for another reason.
    pub failed: u64,
}

impl Sent {
    /// Adds another flush's outcome to this one.
    pub fn add(&mut self, other: Sent) {
        self.ok += other.ok;
        self.full += other.full;
        self.failed += other.failed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_subtracts_every_counter() {
        let earlier = Stats {
            from_clients: 10,
            send_full: 1,
            ..Stats::default()
        };
        let now = Stats {
            from_clients: 25,
            send_full: 4,
            no_permission: 2,
            ..Stats::default()
        };
        let delta = now.since(&earlier);
        assert_eq!(delta.from_clients, 15);
        assert_eq!(delta.send_full, 3);
        assert_eq!(delta.no_permission, 2);
    }

    #[test]
    fn sent_goes_to_the_right_direction() {
        let mut stats = Stats::default();
        let flush = Sent {
            ok: 30,
            full: 2,
            failed: 0,
        };
        stats.add_sent(flush, true);
        stats.add_sent(flush, false);
        assert_eq!((stats.to_peers, stats.to_clients), (30, 30));
        assert_eq!(stats.send_full, 4);
    }
}
