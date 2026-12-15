//! Counters for what the server does with each datagram.
//!
//! Every datagram that arrives is either relayed or dropped for a
//! reason, and each outcome has a counter. The event loop owns them on
//! one thread, so they are plain integers: counting costs about a
//! nanosecond per datagram.
//!
//! With `--stats`, the server prints the change in each counter once a
//! second. The kernel's own drops, datagrams lost before the server read
//! them, are not visible here; see DEPLOYMENT.md for those.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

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
}

impl Stats {
    /// How each counter changed since `earlier`.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            from_clients: self.from_clients - earlier.from_clients,
            to_peers: self.to_peers - earlier.to_peers,
            from_peers: self.from_peers - earlier.from_peers,
            to_clients: self.to_clients - earlier.to_clients,
            requests: self.requests - earlier.requests,
            no_allocation: self.no_allocation - earlier.no_allocation,
            no_channel: self.no_channel - earlier.no_channel,
            no_permission: self.no_permission - earlier.no_permission,
            malformed: self.malformed - earlier.malformed,
            send_full: self.send_full - earlier.send_full,
            send_failed: self.send_failed - earlier.send_failed,
        }
    }

    /// Adds every counter of `other` to this one.
    pub fn add(&mut self, other: &Self) {
        self.from_clients += other.from_clients;
        self.to_peers += other.to_peers;
        self.from_peers += other.from_peers;
        self.to_clients += other.to_clients;
        self.requests += other.requests;
        self.no_allocation += other.no_allocation;
        self.no_channel += other.no_channel;
        self.no_permission += other.no_permission;
        self.malformed += other.malformed;
        self.send_full += other.send_full;
        self.send_failed += other.send_failed;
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

/// What one worker publishes for the `--stats` line, about once a
/// second. Each worker has its own, so the lock is never contended.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// The worker's counters since it started.
    pub stats: Stats,
    /// Allocations the worker holds now.
    pub allocations: usize,
    /// The worker's longest event-loop pass since the line was printed.
    pub longest_pass: Duration,
}

impl Report {
    /// Updates the report from its worker.
    pub fn publish(slot: &Mutex<Self>, stats: Stats, allocations: usize, pass: Duration) {
        let mut report = slot.lock().unwrap_or_else(PoisonError::into_inner);
        report.stats = stats;
        report.allocations = allocations;
        report.longest_pass = report.longest_pass.max(pass);
    }

    /// Sums every worker's report, and starts their longest pass afresh.
    pub fn take_total(slots: &[Mutex<Self>]) -> Self {
        let mut total = Self::default();
        for slot in slots {
            let mut report = slot.lock().unwrap_or_else(PoisonError::into_inner);
            total.stats.add(&report.stats);
            total.allocations += report.allocations;
            total.longest_pass = total.longest_pass.max(report.longest_pass);
            report.longest_pass = Duration::ZERO;
        }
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
