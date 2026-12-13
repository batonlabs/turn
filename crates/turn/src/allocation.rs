//! The allocation table: the server's core TURN state (RFC 8656,
//! sections 3.2, 7.2 and 8.2).
//!
//! An allocation is created by an Allocate request and identified by
//! the request's 5-tuple: the client's address as the server sees it,
//! the server address it was sent to, and the transport. It owns one
//! relayed address, where peers send traffic for the client, and an
//! expiry time that Refresh requests push forward.
//!
//! Each allocation also holds permissions: the peer IP addresses allowed
//! to send to its relayed address (section 9). A packet from any other
//! IP is dropped.
//!
//! The table does no I/O and reads no clock. The caller binds the
//! relay sockets, passes the current time (Unix seconds) to each
//! call, and calls [`Allocations::expire`] periodically, closing the
//! relay socket of each allocation it returns.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use stun::TRANSACTION_ID_LEN;

/// The transport between client and server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    /// UDP. TURN over DTLS also counts as UDP here.
    Udp,
    /// TCP. TURN over TLS also counts as TCP here.
    Tcp,
}

/// Identifies an allocation: which client, which of our listening
/// addresses, and which transport.
///
/// A client wanting a second allocation must use a different 5-tuple,
/// for example a different source port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FiveTuple {
    /// The client's address as seen by the server (server-reflexive).
    pub client: SocketAddr,
    /// The server address the client sent to.
    pub server: SocketAddr,
    /// The transport between them.
    pub transport: Transport,
}

/// How long allocations live, in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetimes {
    /// Used when the client asks for less, or does not ask.
    pub default: u32,
    /// The most a client can get.
    pub max: u32,
}

impl Lifetimes {
    /// The RFC's values: 600 seconds by default, at most 3600.
    pub const RFC: Self = Self {
        default: 600,
        max: 3600,
    };

    /// The lifetime to grant for a non-zero request (RFC 8656, section
    /// 7.2): the request capped at `max`, but never below `default`.
    ///
    /// No request means `default`. A zero (delete) is handled by
    /// [`Allocations::refresh`] before this is called.
    #[must_use]
    pub fn grant(&self, requested: Option<u32>) -> u32 {
        match requested {
            Some(requested) => requested.min(self.max).max(self.default),
            None => self.default,
        }
    }
}

impl Default for Lifetimes {
    fn default() -> Self {
        Self::RFC
    }
}

/// How long a permission lasts, in seconds. Fixed by RFC 8656 (section
/// 9): the client cannot ask for a different value.
pub const PERMISSION_LIFETIME: u32 = 300;

/// One allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allocation {
    relayed: SocketAddr,
    username: String,
    transaction_id: [u8; TRANSACTION_ID_LEN],
    expires_at: u64,
    /// Peer IP to the time its permission expires, in Unix seconds.
    /// Ports are not part of a permission.
    permissions: HashMap<IpAddr, u64>,
}

impl Allocation {
    /// The relayed address: where peers send traffic for this client.
    #[must_use]
    pub fn relayed(&self) -> SocketAddr {
        self.relayed
    }

    /// The username that created the allocation. Later requests on it
    /// must use the same one, or get 441 (Wrong Credentials).
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The transaction ID of the Allocate request that created it.
    ///
    /// Over UDP a lost response makes the client retransmit the same
    /// request. If an Allocate arrives on this 5-tuple with this ID, it
    /// is that retransmission: answer with success again, not 437.
    #[must_use]
    pub fn transaction_id(&self) -> &[u8; TRANSACTION_ID_LEN] {
        &self.transaction_id
    }

    /// When it expires, in Unix seconds.
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Whether `peer` may send to the relayed address at `now`: it has a
    /// permission that has not expired. Only the IP counts, not the port.
    #[must_use]
    pub fn is_permitted(&self, peer: IpAddr, now: u64) -> bool {
        self.permissions
            .get(&peer)
            .is_some_and(|&expires_at| now < expires_at)
    }

    /// Seconds left at `now`, for the LIFETIME attribute in responses.
    #[must_use]
    pub fn remaining(&self, now: u64) -> u32 {
        let left = self.expires_at.saturating_sub(now);
        u32::try_from(left).unwrap_or(u32::MAX)
    }
}

/// The result of a successful Refresh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refreshed {
    /// The allocation now lives this many more seconds.
    Extended(u32),
    /// LIFETIME was 0: the allocation was deleted. Close its relay socket.
    Deleted(Allocation),
}

/// All allocations on the server, by 5-tuple and by relayed address.
#[derive(Debug, Default)]
pub struct Allocations {
    by_tuple: HashMap<FiveTuple, Allocation>,
    /// Data from a peer arrives on a relayed address; this finds whose it is.
    by_relayed: HashMap<SocketAddr, FiveTuple>,
    lifetimes: Lifetimes,
}

impl Allocations {
    /// An empty table using these lifetimes.
    #[must_use]
    pub fn new(lifetimes: Lifetimes) -> Self {
        Self {
            by_tuple: HashMap::new(),
            by_relayed: HashMap::new(),
            lifetimes,
        }
    }

    /// Creates an allocation for `tuple` on the relayed address the
    /// caller has bound, and returns it.
    ///
    /// `requested` is the LIFETIME from the request, if any. The
    /// granted lifetime is [`Allocation::remaining`] at `now`.
    ///
    /// # Errors
    ///
    /// [`AllocationError::Exists`] if `tuple` already has an allocation
    /// (437, unless it is a retransmission: see
    /// [`Allocation::transaction_id`]), or
    /// [`AllocationError::RelayedInUse`] if another allocation already
    /// owns `relayed`. On error nothing changes.
    pub fn create(
        &mut self,
        tuple: FiveTuple,
        relayed: SocketAddr,
        username: &str,
        transaction_id: &[u8; TRANSACTION_ID_LEN],
        requested: Option<u32>,
        now: u64,
    ) -> Result<&Allocation, AllocationError> {
        if self.by_tuple.contains_key(&tuple) {
            return Err(AllocationError::Exists);
        }
        if self.by_relayed.contains_key(&relayed) {
            return Err(AllocationError::RelayedInUse);
        }
        let allocation = Allocation {
            relayed,
            username: username.to_owned(),
            transaction_id: *transaction_id,
            expires_at: now + u64::from(self.lifetimes.grant(requested)),
            permissions: HashMap::new(),
        };
        self.by_relayed.insert(relayed, tuple);
        Ok(self.by_tuple.entry(tuple).or_insert(allocation))
    }

    /// The allocation for `tuple`, if any.
    #[must_use]
    pub fn get(&self, tuple: &FiveTuple) -> Option<&Allocation> {
        self.by_tuple.get(tuple)
    }

    /// The allocation owning `relayed`, with its 5-tuple: used when a
    /// peer's packet arrives on a relayed address.
    #[must_use]
    pub fn by_relayed(&self, relayed: SocketAddr) -> Option<(&FiveTuple, &Allocation)> {
        let tuple = self.by_relayed.get(&relayed)?;
        self.by_tuple
            .get(tuple)
            .map(|allocation| (tuple, allocation))
    }

    /// Handles a Refresh (RFC 8656, section 8.2). `requested` is the
    /// LIFETIME from the request: `Some(0)` deletes the allocation;
    /// anything else extends it from `now`.
    ///
    /// # Errors
    ///
    /// [`AllocationError::NotFound`] if `tuple` has no allocation (437).
    pub fn refresh(
        &mut self,
        tuple: &FiveTuple,
        requested: Option<u32>,
        now: u64,
    ) -> Result<Refreshed, AllocationError> {
        if requested == Some(0) {
            return self
                .remove(tuple)
                .map(Refreshed::Deleted)
                .ok_or(AllocationError::NotFound);
        }
        let allocation = self
            .by_tuple
            .get_mut(tuple)
            .ok_or(AllocationError::NotFound)?;
        let lifetime = self.lifetimes.grant(requested);
        allocation.expires_at = now + u64::from(lifetime);
        Ok(Refreshed::Extended(lifetime))
    }

    /// Installs or refreshes a permission for each peer IP, valid until
    /// `now` + [`PERMISSION_LIFETIME`] (RFC 8656, section 10.2).
    ///
    /// All or nothing: every peer is checked before any is installed.
    /// The iterator is walked twice, hence `Clone`.
    ///
    /// # Errors
    ///
    /// [`AllocationError::NotFound`] if `tuple` has no allocation (437),
    /// or [`AllocationError::PeerFamilyMismatch`] if a peer is IPv4 and
    /// the relayed address IPv6, or the other way round (443).
    pub fn create_permissions<I>(
        &mut self,
        tuple: &FiveTuple,
        peers: I,
        now: u64,
    ) -> Result<(), AllocationError>
    where
        I: IntoIterator<Item = IpAddr>,
        I::IntoIter: Clone,
    {
        let allocation = self
            .by_tuple
            .get_mut(tuple)
            .ok_or(AllocationError::NotFound)?;
        let peers = peers.into_iter();
        let relayed_is_v4 = allocation.relayed.is_ipv4();
        if peers.clone().any(|peer| peer.is_ipv4() != relayed_is_v4) {
            return Err(AllocationError::PeerFamilyMismatch);
        }
        let expires_at = now + u64::from(PERMISSION_LIFETIME);
        for peer in peers {
            allocation.permissions.insert(peer, expires_at);
        }
        Ok(())
    }

    /// Removes the allocation for `tuple` and returns it.
    pub fn remove(&mut self, tuple: &FiveTuple) -> Option<Allocation> {
        let allocation = self.by_tuple.remove(tuple)?;
        self.by_relayed.remove(&allocation.relayed);
        Some(allocation)
    }

    /// Removes every allocation that has expired at `now` and returns
    /// them, so the caller can close their relay sockets. Also drops
    /// expired permissions from the allocations that remain.
    ///
    /// Call it periodically, for example once a second. Until it runs,
    /// an expired allocation is still found by lookups. Expired
    /// permissions are refused by [`Allocation::is_permitted`] either way.
    pub fn expire(&mut self, now: u64) -> Vec<(FiveTuple, Allocation)> {
        let expired: Vec<_> = self
            .by_tuple
            .extract_if(|_, allocation| allocation.expires_at <= now)
            .collect();
        for (_, allocation) in &expired {
            self.by_relayed.remove(&allocation.relayed);
        }
        for allocation in self.by_tuple.values_mut() {
            allocation
                .permissions
                .retain(|_, &mut expires_at| now < expires_at);
        }
        expired
    }

    /// How many allocations exist.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_tuple.len()
    }

    /// Whether there are no allocations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_tuple.is_empty()
    }
}

/// Why an allocation operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocationError {
    /// The 5-tuple already has an allocation.
    Exists,
    /// The 5-tuple has no allocation.
    NotFound,
    /// Another allocation already owns the relayed address.
    RelayedInUse,
    /// A peer address is not the same family (IPv4 or IPv6) as the
    /// relayed address.
    PeerFamilyMismatch,
}

impl core::fmt::Display for AllocationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Exists => "the 5-tuple already has an allocation",
            Self::NotFound => "the 5-tuple has no allocation",
            Self::RelayedInUse => "the relayed address belongs to another allocation",
            Self::PeerFamilyMismatch => "the peer address family differs from the relayed address",
        })
    }
}

impl std::error::Error for AllocationError {}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const TID: [u8; 12] = [7; 12];

    fn tuple(client_port: u16) -> FiveTuple {
        FiveTuple {
            client: SocketAddr::from(([203, 0, 113, 7], client_port)),
            server: SocketAddr::from(([192, 0, 2, 1], 3478)),
            transport: Transport::Udp,
        }
    }

    fn relayed(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    #[test]
    fn grants_lifetimes_by_the_rfc_rule() {
        let l = Lifetimes::RFC;
        assert_eq!(l.grant(None), 600);
        assert_eq!(l.grant(Some(30)), 600); // below default: default
        assert_eq!(l.grant(Some(1200)), 1200);
        assert_eq!(l.grant(Some(86_400)), 3600); // capped at max
    }

    #[test]
    fn creates_and_finds_an_allocation_both_ways() {
        let mut table = Allocations::default();
        let created = table
            .create(tuple(5000), relayed(50000), "alice", &TID, Some(1200), NOW)
            .unwrap();
        assert_eq!(created.relayed(), relayed(50000));
        assert_eq!(created.username(), "alice");
        assert_eq!(created.transaction_id(), &TID);
        assert_eq!(created.remaining(NOW), 1200);
        assert_eq!(created.remaining(NOW + 200), 1000);

        assert_eq!(table.get(&tuple(5000)).unwrap().relayed(), relayed(50000));
        let (owner, _) = table.by_relayed(relayed(50000)).unwrap();
        assert_eq!(owner, &tuple(5000));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn rejects_a_second_allocation_on_the_same_tuple_or_relay() {
        let mut table = Allocations::default();
        table
            .create(tuple(5000), relayed(50000), "alice", &TID, None, NOW)
            .unwrap();
        assert_eq!(
            table.create(tuple(5000), relayed(50001), "alice", &TID, None, NOW),
            Err(AllocationError::Exists)
        );
        assert_eq!(
            table.create(tuple(5001), relayed(50000), "bob", &TID, None, NOW),
            Err(AllocationError::RelayedInUse)
        );
        // A different 5-tuple and relay is a separate allocation.
        table
            .create(tuple(5001), relayed(50001), "alice", &TID, None, NOW)
            .unwrap();
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn refresh_extends_from_now() {
        let mut table = Allocations::default();
        table
            .create(tuple(5000), relayed(50000), "alice", &TID, None, NOW)
            .unwrap();
        assert_eq!(
            table.refresh(&tuple(5000), Some(3000), NOW + 500),
            Ok(Refreshed::Extended(3000))
        );
        assert_eq!(table.get(&tuple(5000)).unwrap().expires_at(), NOW + 3500);
        // No LIFETIME: back to the default.
        assert_eq!(
            table.refresh(&tuple(5000), None, NOW + 500),
            Ok(Refreshed::Extended(600))
        );
    }

    #[test]
    fn refresh_with_zero_deletes() {
        let mut table = Allocations::default();
        table
            .create(tuple(5000), relayed(50000), "alice", &TID, None, NOW)
            .unwrap();
        let Ok(Refreshed::Deleted(gone)) = table.refresh(&tuple(5000), Some(0), NOW) else {
            panic!("expected the allocation to be deleted");
        };
        assert_eq!(gone.relayed(), relayed(50000));
        assert!(table.is_empty());
        assert!(table.by_relayed(relayed(50000)).is_none());
        // A retransmitted delete gets 437, which the client treats as success.
        assert_eq!(
            table.refresh(&tuple(5000), Some(0), NOW),
            Err(AllocationError::NotFound)
        );
    }

    #[test]
    fn refresh_without_an_allocation_is_not_found() {
        let mut table = Allocations::default();
        assert_eq!(
            table.refresh(&tuple(5000), None, NOW),
            Err(AllocationError::NotFound)
        );
    }

    #[test]
    fn expire_removes_only_expired_allocations_and_frees_their_relays() {
        let mut table = Allocations::default();
        table
            .create(tuple(5000), relayed(50000), "alice", &TID, None, NOW) // until NOW+600
            .unwrap();
        table
            .create(tuple(5001), relayed(50001), "bob", &TID, Some(1200), NOW) // until NOW+1200
            .unwrap();

        assert!(table.expire(NOW + 599).is_empty());
        let expired = table.expire(NOW + 600);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, tuple(5000));
        assert_eq!(expired[0].1.relayed(), relayed(50000));

        assert!(table.get(&tuple(5000)).is_none());
        assert!(table.get(&tuple(5001)).is_some());
        // The freed relay can be reused.
        table
            .create(tuple(5002), relayed(50000), "carol", &TID, None, NOW + 600)
            .unwrap();
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, last])
    }

    fn with_allocation() -> Allocations {
        let mut table = Allocations::default();
        table
            .create(tuple(5000), relayed(50000), "alice", &TID, Some(3600), NOW)
            .unwrap();
        table
    }

    #[test]
    fn permissions_start_empty_and_allow_only_listed_ips() {
        let mut table = with_allocation();
        assert!(!table.get(&tuple(5000)).unwrap().is_permitted(ip(2), NOW));

        table
            .create_permissions(&tuple(5000), [ip(2), ip(3)], NOW)
            .unwrap();
        let allocation = table.get(&tuple(5000)).unwrap();
        assert!(allocation.is_permitted(ip(2), NOW));
        assert!(allocation.is_permitted(ip(3), NOW));
        assert!(!allocation.is_permitted(ip(4), NOW));
    }

    #[test]
    fn permissions_last_300_seconds_and_refresh_resets_them() {
        let mut table = with_allocation();
        table
            .create_permissions(&tuple(5000), [ip(2)], NOW)
            .unwrap();
        let allocation = table.get(&tuple(5000)).unwrap();
        assert!(allocation.is_permitted(ip(2), NOW + 299));
        assert!(!allocation.is_permitted(ip(2), NOW + 300));

        // Refreshing at +200 moves the expiry to +500.
        table
            .create_permissions(&tuple(5000), [ip(2)], NOW + 200)
            .unwrap();
        let allocation = table.get(&tuple(5000)).unwrap();
        assert!(allocation.is_permitted(ip(2), NOW + 499));
        assert!(!allocation.is_permitted(ip(2), NOW + 500));
    }

    #[test]
    fn rejects_a_peer_of_the_other_family_and_installs_nothing() {
        let mut table = with_allocation(); // IPv4 relay
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            table.create_permissions(&tuple(5000), [ip(2), v6], NOW),
            Err(AllocationError::PeerFamilyMismatch)
        );
        // ip(2) came first and was valid, but nothing was installed.
        assert!(!table.get(&tuple(5000)).unwrap().is_permitted(ip(2), NOW));
    }

    #[test]
    fn create_permissions_needs_an_allocation() {
        let mut table = Allocations::default();
        assert_eq!(
            table.create_permissions(&tuple(5000), [ip(2)], NOW),
            Err(AllocationError::NotFound)
        );
    }

    #[test]
    fn expire_drops_expired_permissions_from_live_allocations() {
        let mut table = with_allocation();
        table
            .create_permissions(&tuple(5000), [ip(2)], NOW)
            .unwrap();
        table
            .create_permissions(&tuple(5000), [ip(3)], NOW + 100)
            .unwrap();

        assert!(table.expire(NOW + 300).is_empty()); // the allocation lives on
        let allocation = table.get(&tuple(5000)).unwrap();
        assert_eq!(allocation.permissions.len(), 1);
        assert!(allocation.is_permitted(ip(3), NOW + 300));
    }
}
