//! Request handling: turns one request from a client into one response.
//!
//! The protocol decisions live in the `stun` and `turn` crates; this
//! module wires them together. Its only I/O goes through [`Relays`]:
//! opening and closing relay sockets, and moving data between them and
//! peers. Sending to clients is left to the caller, which owns the
//! listening socket.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use stun::{
    AttributeType, Authentication, Authenticator, Class, EncodeError, ErrorCode, Message,
    MessageType, MessageWriter, Method, Nonces, Rejection, TRANSACTION_ID_LEN, decode_xor_address,
};
use turn::attribute::{
    CHANNEL_NUMBER, DATA, FAMILY_IPV4, FAMILY_IPV6, LIFETIME, PROTOCOL_UDP,
    REQUESTED_ADDRESS_FAMILY, REQUESTED_TRANSPORT, TurnAttributeError, XOR_PEER_ADDRESS,
    XOR_RELAYED_ADDRESS, decode_channel_number_in, decode_lifetime,
    decode_requested_address_family, decode_requested_transport, lifetime,
};
use turn::{
    AllocationError, Allocations, CHANNEL_DATA_HEADER_LEN, ChannelData, Channels, FiveTuple,
    Lifetimes, Refreshed, Transport, channel_data_header, error_code, method,
};

use crate::batch::{BATCH, RecvBatch};
use crate::hooks::{self, EndReason, Event, Hooks, KeyRequest, Refusal, Usage};
use crate::relay::{Relays, Traffic};
use crate::stats::{AllocationKind, AuthFailure, Stats};

/// Sent in the SOFTWARE attribute of every response.
const SOFTWARE: &[u8] = concat!("batonlabs-turn ", env!("CARGO_PKG_VERSION")).as_bytes();

/// How long a nonce stays valid, in seconds.
const NONCE_LIFETIME: u64 = 3600;

/// How often each allocation's usage is reported, in seconds.
const USAGE_EVERY: u64 = 60;

/// Comprehension-required attributes this server understands. A request
/// with any other type below `0x8000` is rejected with 420.
///
/// EVEN-PORT, RESERVATION-TOKEN and DONT-FRAGMENT are left out on
/// purpose: they are not supported yet, and RFC 8656 says to treat an
/// unsupported DONT-FRAGMENT as unknown.
const KNOWN_ATTRIBUTES: &[AttributeType] = &[
    AttributeType::USERNAME,
    AttributeType::MESSAGE_INTEGRITY,
    AttributeType::ERROR_CODE,
    AttributeType::UNKNOWN_ATTRIBUTES,
    AttributeType::REALM,
    AttributeType::NONCE,
    AttributeType::XOR_MAPPED_ADDRESS,
    CHANNEL_NUMBER,
    LIFETIME,
    XOR_PEER_ADDRESS,
    DATA,
    XOR_RELAYED_ADDRESS,
    REQUESTED_TRANSPORT,
    REQUESTED_ADDRESS_FAMILY,
];

/// An allocation the hooks accepted, and when its usage is next due.
struct Metered {
    allocation: hooks::Allocation,
    /// Its labels in the allocation metrics.
    kind: AllocationKind,
    /// When the credentials it was made or last refreshed with expire.
    credentials_expire: Option<u64>,
    started_at: u64,
    next_report: u64,
}

impl Metered {
    /// Its usage, given what went through its relay socket.
    fn usage(&self, traffic: Traffic) -> Usage {
        Usage {
            started_at: self.started_at,
            to_peers: traffic.to_peers,
            to_client: traffic.to_client,
        }
    }
}

/// Who a request's credentials belong to, once checked.
#[derive(Clone, Copy)]
struct Credentials<'a> {
    username: &'a [u8],
    /// Which secret the key came from, numbered by the hooks.
    secret_id: u64,
    /// When the credentials expire, if they do.
    expires_at: Option<u64>,
}

/// Settings that do not change while the server runs.
#[derive(Clone, Debug)]
pub struct Config {
    /// The REALM sent in challenges, part of every long-term key.
    pub realm: String,
    /// The address relay sockets are bound on.
    pub relay_ip: IpAddr,
    /// The address clients and peers are told in XOR-RELAYED-ADDRESS:
    /// the public address behind 1:1 NAT (AWS, GCP, Oracle), else the
    /// same as `relay_ip`.
    pub external_ip: IpAddr,
    /// Allocation lifetimes.
    pub lifetimes: Lifetimes,
    /// Receive and send buffer of each relay socket.
    pub relay_buffer: usize,
    /// Ports relay sockets are bound on.
    pub relay_ports: std::ops::RangeInclusive<u16>,
    /// Caps on what clients can make the server hold.
    pub limits: Limits,
    /// Which channel numbers clients may bind: RFC 8656's, or RFC 5766's
    /// wider range for older clients.
    pub channels: Channels,
}

/// Caps on what clients can make the server hold. Past one, the request
/// that would cross it is refused with 508 Insufficient Capacity, or a
/// new connection closed at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Open TCP and TLS connections, over the whole server.
    pub connections: usize,
    /// Allocations over the whole server; `None` for no limit but the
    /// relay port range.
    pub allocations: Option<usize>,
    /// Live permissions per allocation.
    pub permissions: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 20_000,
            allocations: None,
            permissions: 1000,
        }
    }
}

impl Limits {
    /// The share of one of `workers` workers: the server-wide caps split
    /// evenly, rounded up. The kernel spreads clients across workers by
    /// hashing their addresses, so each sees about an even share.
    #[must_use]
    pub fn per_worker(self, workers: usize) -> Self {
        let workers = workers.max(1);
        Self {
            connections: self.connections.div_ceil(workers),
            allocations: self.allocations.map(|max| max.div_ceil(workers)),
            permissions: self.permissions,
        }
    }
}

/// Everything one event loop needs to answer requests.
///
/// Not `Debug`: it holds the nonce key, which must never end up in a log.
pub struct Server {
    realm: String,
    relay_ip: IpAddr,
    nat: Nat,
    auth: Authenticator,
    hooks: Arc<dyn Hooks>,
    allocations: Allocations,
    /// Most allocations this worker holds; `None` for no limit.
    max_allocations: Option<usize>,
    /// Allocations the hooks accepted, by relayed address.
    metered: HashMap<SocketAddr, Metered>,
    relays: Relays,
    stats: Stats,
    /// The TLS listener's address: TCP clients that came through it are
    /// TLS clients in the metrics.
    tls_listener: Option<SocketAddr>,
    /// Which channel numbers are accepted.
    channels: Channels,
}

impl Server {
    /// A server with no allocations. `nonce_secret` keys the nonces; it
    /// should be random and never leave the process. `hooks` decide whose
    /// credentials are valid.
    pub fn new(
        config: &Config,
        nonce_secret: &[u8],
        relays: Relays,
        hooks: Arc<dyn Hooks>,
    ) -> Self {
        Self {
            realm: config.realm.clone(),
            relay_ip: config.relay_ip,
            nat: Nat {
                relay_ip: config.relay_ip,
                external_ip: config.external_ip,
            },
            auth: Authenticator::new(&config.realm, Nonces::new(nonce_secret, NONCE_LIFETIME)),
            hooks,
            allocations: Allocations::new(config.lifetimes)
                .with_max_permissions(config.limits.permissions),
            max_allocations: config.limits.allocations,
            metered: HashMap::new(),
            relays,
            stats: Stats::default(),
            tls_listener: None,
            channels: config.channels,
        }
    }

    /// Which channel numbers are accepted.
    #[must_use]
    pub fn channels(&self) -> Channels {
        self.channels
    }

    /// Whether a packet from a client is ChannelData, by its first byte,
    /// rather than STUN.
    #[must_use]
    pub fn is_channel_data(&self, first_byte: u8) -> bool {
        self.channels.is_channel_data(first_byte)
    }

    /// Tells the server the TLS listener's address, so allocations made
    /// through it count as TLS rather than TCP.
    pub fn set_tls_listener(&mut self, addr: SocketAddr) {
        self.tls_listener = Some(addr);
    }

    /// Builds the response to one datagram from a client, or returns
    /// `None` to drop it. `now` is the time in Unix seconds.
    pub fn handle<'out>(
        &mut self,
        datagram: &[u8],
        tuple: FiveTuple,
        now: u64,
        out: &'out mut [u8],
    ) -> Option<&'out [u8]> {
        self.stats.from_clients += 1;
        // Not STUN, or malformed: drop silently. Replying to garbage would
        // let anyone use us to send packets at a spoofed address.
        let Ok(request) = Message::parse(datagram) else {
            self.stats.malformed += 1;
            return None;
        };
        // FINGERPRINT is optional, but if present it must be correct.
        if request.attribute(AttributeType::FINGERPRINT).is_some()
            && request.verify_fingerprint().is_err()
        {
            return None;
        }
        if request.message_type() == MessageType::new(method::SEND, Class::Indication) {
            self.send_indication(&request, &tuple, now);
            return None;
        }
        if request.message_type().class != Class::Request {
            return None;
        }

        self.stats.requests += 1;
        let response = match request.message_type().method {
            Method::BINDING => binding(&request, tuple.client, out),
            method::ALLOCATE
            | method::REFRESH
            | method::CREATE_PERMISSION
            | method::CHANNEL_BIND => self.turn_request(&request, tuple, now, out),
            _ => None,
        };
        if let Some(response) = &response {
            self.stats.count_response(response);
        }
        response
    }

    /// Relays a ChannelData frame from the client to the peer bound to
    /// its channel (RFC 8656, section 12.6).
    ///
    /// Dropped silently if the frame is malformed, the 5-tuple has no
    /// allocation, or the channel is not bound. Receiving ChannelData
    /// does not refresh the binding.
    pub fn channel_data(&mut self, datagram: &[u8], tuple: &FiveTuple, now: u64) {
        self.stats.from_clients += 1;
        let Ok(frame) = ChannelData::parse_in(datagram, self.channels) else {
            self.stats.malformed += 1;
            return;
        };
        let Some(allocation) = self.allocations.get(tuple) else {
            self.stats.no_allocation += 1;
            return;
        };
        if let Some(peer) = allocation.channel_peer(frame.channel(), now) {
            let relayed = allocation.relayed();
            self.stats.bytes_to_peers += frame.data().len() as u64;
            self.relays.queue(relayed, frame.data(), peer);
        } else {
            self.stats.no_channel += 1;
        }
    }

    /// Sends the datagrams queued for peers by [`Self::channel_data`]
    /// and Send indications. Call it after each batch from clients.
    pub fn flush_to_peers(&mut self) {
        self.relays.flush();
    }

    /// Gives relay socket `slot` (see `relay::slot`) one turn:
    /// reads one batch of datagrams from peers and passes each to
    /// `deliver`, framed for the client, with the 5-tuple to send it on
    /// (RFC 8656, sections 11.3 and 12.7).
    ///
    /// Datagrams from IPs without a permission are dropped. A peer with
    /// a channel gets ChannelData, anyone else a Data indication.
    /// `batch` receives datagrams and `out` holds Data indications.
    ///
    /// Returns whether more datagrams may be waiting: true when the batch
    /// came back full. Then the socket needs another turn, since the OS
    /// will not report it readable again until new data arrives.
    pub fn relay_turn(
        &mut self,
        slot: usize,
        now: u64,
        batch: &mut RecvBatch,
        out: &mut [u8],
        mut deliver: impl FnMut(&[u8], &FiveTuple),
    ) -> bool {
        let Some((socket, relayed)) = self.relays.get(slot) else {
            return false; // closed since it was queued
        };
        // A failed read may have left data behind: try again next pass.
        let Ok(count) = batch.recv(socket) else {
            return true;
        };
        let more = count == BATCH;
        self.stats.from_peers += count as u64;
        let Some((tuple, allocation)) = self.allocations.by_relayed(relayed) else {
            // Its allocation is gone and the socket about to close.
            self.stats.no_allocation += count as u64;
            return more;
        };
        let mut delivered = hooks::Counts::default();
        for i in 0..count {
            // Each datagram sits after room for a ChannelData header, so
            // the data never has to be copied to frame it.
            let (buf, len, peer) = batch.get_mut(i);
            if !allocation.is_permitted(peer.ip(), now) {
                self.stats.no_permission += 1;
                continue; // RFC 8656, section 9: silently discard
            }
            if let Some(channel) = allocation.peer_channel(peer, now) {
                // Datagrams are far below 64 KiB, so this fits in 16 bits.
                let length = u16::try_from(len).unwrap_or(u16::MAX);
                buf[..CHANNEL_DATA_HEADER_LEN]
                    .copy_from_slice(&channel_data_header(channel, length));
                deliver(buf, tuple);
            } else if let Some(indication) =
                data_indication(out, self.nat.outward(peer), &buf[CHANNEL_DATA_HEADER_LEN..])
            {
                deliver(indication, tuple);
            } else {
                continue;
            }
            delivered.add(len);
        }
        self.stats.bytes_to_clients += delivered.bytes;
        self.relays.delivered(slot, delivered);
        more
    }

    /// Deletes the allocation of a client that is gone, such as one whose
    /// TCP connection closed, and closes its relay socket.
    pub fn close_client(&mut self, tuple: &FiveTuple, now: u64) {
        if let Some(allocation) = self.allocations.remove(tuple) {
            self.end(allocation.relayed(), EndReason::ConnectionClosed, now);
        }
    }

    /// Deletes allocations that expired at `now` and closes their relay
    /// sockets, then reports the usage of those due. Call it about once a
    /// second.
    pub fn expire(&mut self, now: u64) {
        for (_, allocation) in self.allocations.expire(now) {
            let relayed = allocation.relayed();
            // Ended by its credentials if they set its expiry, rather
            // than its lifetime running out first.
            let credentials_expired = self
                .metered
                .get(&relayed)
                .and_then(|metered| metered.credentials_expire)
                .is_some_and(|at| at <= allocation.expires_at());
            let reason = if credentials_expired {
                EndReason::CredentialExpired
            } else {
                EndReason::Expired
            };
            self.end(relayed, reason, now);
        }
        for metered in self.metered.values_mut() {
            if now >= metered.next_report {
                metered.next_report = now + USAGE_EVERY;
                let traffic = self.relays.traffic(metered.allocation.relayed);
                self.hooks.event(Event::Usage {
                    allocation: metered.allocation.clone(),
                    usage: metered.usage(traffic.unwrap_or_default()),
                });
            }
        }
    }

    /// Ends every allocation, for a server that is stopping: each gets
    /// its [`Event::Ended`], with its final usage.
    pub fn shutdown(&mut self, now: u64) {
        for (_, allocation) in self.allocations.remove_all() {
            self.end(allocation.relayed(), EndReason::Shutdown, now);
        }
    }

    /// Closes the relay socket of an allocation that was just removed
    /// and, if the hooks accepted it, reports its end.
    fn end(&mut self, relayed: SocketAddr, reason: EndReason, now: u64) {
        let traffic = self.relays.close(relayed).unwrap_or_default();
        if let Some(metered) = self.metered.remove(&relayed) {
            let lasted = now.saturating_sub(metered.started_at);
            self.stats.count_ended(metered.kind, reason, lasted);
            let usage = metered.usage(traffic);
            self.hooks.event(Event::Ended {
                allocation: metered.allocation,
                usage,
                reason,
            });
        }
    }

    /// Relays the data in a Send indication to its peer (RFC 8656,
    /// section 11.2).
    ///
    /// Indications get no response, so every failure is a silent drop:
    /// unknown comprehension-required attributes, no allocation, missing
    /// or malformed XOR-PEER-ADDRESS or DATA, or no permission for the
    /// peer's IP. Like ChannelData, it is not authenticated: the 5-tuple
    /// ties it to an allocation that was.
    fn send_indication(&mut self, request: &Message<'_>, tuple: &FiveTuple, now: u64) {
        if request
            .unknown_attributes(KNOWN_ATTRIBUTES)
            .next()
            .is_some()
        {
            return;
        }
        let Some(allocation) = self.allocations.get(tuple) else {
            self.stats.no_allocation += 1;
            return;
        };
        let (Some(peer), Some(data)) =
            (request.attribute(XOR_PEER_ADDRESS), request.attribute(DATA))
        else {
            self.stats.malformed += 1;
            return;
        };
        let Ok(peer) = decode_xor_address(peer.value(), request.transaction_id()) else {
            self.stats.malformed += 1;
            return;
        };
        let peer = self.nat.inward(peer);
        if allocation.is_permitted(peer.ip(), now) {
            let relayed = allocation.relayed();
            self.stats.bytes_to_peers += data.value().len() as u64;
            self.relays.queue(relayed, data.value(), peer);
        } else {
            self.stats.no_permission += 1;
        }
    }

    /// Authenticates a TURN request, then passes it to its handler.
    ///
    /// Every TURN request must be authenticated (RFC 8656, section 5).
    /// All but Allocate also act on the client's allocation, which must
    /// exist (437) and belong to the same user (441).
    fn turn_request<'out>(
        &mut self,
        request: &Message<'_>,
        tuple: FiveTuple,
        now: u64,
        out: &'out mut [u8],
    ) -> Option<&'out [u8]> {
        let request_method = request.message_type().method;
        let id = request.transaction_id();
        let hooks = &*self.hooks;
        let realm = self.realm.as_str();
        let verify = |key: &[u8; 16]| request.verify_integrity(key).is_ok();
        let (mut secret_id, mut expires_at) = (0, None);
        // Whether a key was looked up, and found: `None` if the request
        // had no credentials to look one up with.
        let mut found = None;
        let (username, key) = match self.auth.authenticate(request, tuple.client, now, |user| {
            found = Some(false);
            // A USERNAME that is not UTF-8 cannot be anyone's.
            let user = core::str::from_utf8(user).ok()?;
            let request = KeyRequest::new(user, realm, tuple.client, now, &verify);
            let credential = hooks.key(&request)?;
            // Expired credentials are no credentials, whatever the hooks say.
            if credential.expires_at.is_some_and(|at| at <= now) {
                return None;
            }
            found = Some(true);
            (secret_id, expires_at) = (credential.secret_id, credential.expires_at);
            Some(credential.key)
        }) {
            Authentication::Authenticated { username, key } => (username, key),
            Authentication::Rejected(rejection) => {
                let failure = match (rejection, found) {
                    (Rejection::BadRequest, _) => Some(AuthFailure::BadRequest),
                    (Rejection::StaleNonce, _) => Some(AuthFailure::StaleNonce),
                    (Rejection::Unauthorized, Some(true)) => Some(AuthFailure::WrongKey),
                    (Rejection::Unauthorized, Some(false)) => Some(AuthFailure::NoKey),
                    // No credentials: the usual challenge.
                    (Rejection::Unauthorized, None) => None,
                };
                if let Some(failure) = failure {
                    self.stats.count_auth_failure(failure);
                }
                // No MESSAGE-INTEGRITY: the client has not proved who it is.
                return reply(out, error(request_method), id, None, |w| {
                    self.auth.write_rejection(w, rejection, tuple.client, now)
                });
            }
        };
        let respond = Responder {
            method: request_method,
            id,
            key: &key,
        };

        let unknown = request.unknown_attributes(KNOWN_ATTRIBUTES);
        if unknown.clone().next().is_some() {
            return reply(out, error(request_method), id, Some(&key), |w| {
                w.add_error_code(ErrorCode::UNKNOWN_ATTRIBUTE, "Unknown Attribute")?;
                w.add_unknown_attributes(unknown)
            });
        }

        if request_method == method::ALLOCATE {
            let user = Credentials {
                username,
                secret_id,
                expires_at,
            };
            return self.allocate(request, tuple, user, now, &respond, out);
        }
        let Some(allocation) = self.allocations.get(&tuple) else {
            return respond.fail(out, error_code::ALLOCATION_MISMATCH, "Allocation Mismatch");
        };
        if allocation.username().as_bytes() != username {
            return respond.fail(out, error_code::WRONG_CREDENTIALS, "Wrong Credentials");
        }
        match request_method {
            method::REFRESH => self.refresh(request, tuple, expires_at, now, &respond, out),
            method::CREATE_PERMISSION => self.create_permission(request, tuple, now, &respond, out),
            _ => self.channel_bind(request, tuple, now, &respond, out),
        }
    }

    /// Handles an Allocate request (RFC 8656, section 7.2) from `user`.
    /// The allocation ends when `user`'s credentials expire, if not
    /// before.
    fn allocate<'out>(
        &mut self,
        request: &Message<'_>,
        tuple: FiveTuple,
        user: Credentials<'_>,
        now: u64,
        respond: &Responder<'_>,
        out: &'out mut [u8],
    ) -> Option<&'out [u8]> {
        let id = request.transaction_id();
        if let Some(existing) = self.allocations.get(&tuple) {
            // The same transaction again: our success response was lost, so
            // send it again. Anything else on this 5-tuple is a mismatch.
            if existing.transaction_id() == id {
                let (relayed, remaining) = (existing.relayed(), existing.remaining(now));
                let relayed = self.nat.outward(relayed);
                return allocated(respond, out, relayed, tuple.client, remaining);
            }
            return respond.fail(out, error_code::ALLOCATION_MISMATCH, "Allocation Mismatch");
        }

        if let Err((code, reason)) = check_relay_request(request, self.relay_ip) {
            return respond.fail(out, code, reason);
        }
        let (Ok(requested), Ok(username)) = (
            requested_lifetime(request),
            core::str::from_utf8(user.username),
        ) else {
            return respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        };

        if self
            .max_allocations
            .is_some_and(|max| self.allocations.len() >= max)
        {
            return respond.fail(
                out,
                error_code::INSUFFICIENT_CAPACITY,
                "Insufficient Capacity",
            );
        }
        let relayed = match self.relays.open() {
            Ok(relayed) => relayed,
            Err(err) => {
                eprintln!("no relay socket for {}: {err}", tuple.client);
                return respond.fail(
                    out,
                    error_code::INSUFFICIENT_CAPACITY,
                    "Insufficient Capacity",
                );
            }
        };
        let mut remaining = match self
            .allocations
            .create(tuple, relayed, username, id, requested, now)
        {
            Ok(allocation) => allocation.remaining(now),
            // Checked above, so this would be a bug: fail safely.
            Err(err) => {
                eprintln!("allocation for {} failed: {err}", tuple.client);
                self.relays.close(relayed);
                return respond.fail(out, ErrorCode::SERVER_ERROR, "Server Error");
            }
        };
        if let Some(until) = user.expires_at {
            remaining = self
                .allocations
                .cap(&tuple, until, now)
                .unwrap_or(remaining);
        }

        let allocation = hooks::Allocation {
            username: username.into(),
            secret_id: user.secret_id,
            client: tuple.client,
            transport: tuple.transport,
            relayed,
        };
        if let Err(refusal) = self.hooks.allocate(&allocation) {
            self.allocations.remove(&tuple);
            self.relays.close(relayed);
            let (code, reason) = match refusal {
                Refusal::QuotaReached => (
                    error_code::ALLOCATION_QUOTA_REACHED,
                    "Allocation Quota Reached",
                ),
                Refusal::Forbidden => (error_code::FORBIDDEN, "Forbidden"),
                Refusal::InsufficientCapacity => {
                    (error_code::INSUFFICIENT_CAPACITY, "Insufficient Capacity")
                }
            };
            return respond.fail(out, code, reason);
        }
        self.accepted(allocation, &tuple, user.expires_at, now);
        allocated(
            respond,
            out,
            self.nat.outward(relayed),
            tuple.client,
            remaining,
        )
    }

    /// Starts metering an allocation the hooks accepted, and tells them.
    fn accepted(
        &mut self,
        allocation: hooks::Allocation,
        tuple: &FiveTuple,
        credentials_expire: Option<u64>,
        now: u64,
    ) {
        let relayed = allocation.relayed;
        self.hooks.event(Event::Allocated {
            allocation: allocation.clone(),
        });
        let kind = self.kind(tuple, relayed);
        self.stats.count_created(kind);
        self.metered.insert(
            relayed,
            Metered {
                allocation,
                kind,
                credentials_expire,
                started_at: now,
                next_report: now + USAGE_EVERY,
            },
        );
    }

    /// An allocation's labels in the metrics: the transport its client
    /// came over, telling TLS from TCP by the listener, and the family of
    /// its relayed address.
    fn kind(&self, tuple: &FiveTuple, relayed: SocketAddr) -> AllocationKind {
        AllocationKind {
            transport: match tuple.transport {
                Transport::Udp => 0,
                Transport::Tcp if Some(tuple.server) == self.tls_listener => 2,
                Transport::Tcp => 1,
            },
            family: usize::from(relayed.is_ipv6()),
        }
    }

    /// Handles a Refresh request (RFC 8656, section 8.2): extends the
    /// allocation, or deletes it if LIFETIME is 0.
    fn refresh<'out>(
        &mut self,
        request: &Message<'_>,
        tuple: FiveTuple,
        credentials_expire: Option<u64>,
        now: u64,
        respond: &Responder<'_>,
        out: &'out mut [u8],
    ) -> Option<&'out [u8]> {
        let Ok(requested) = requested_lifetime(request) else {
            return respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        };
        let mismatch = (
            error_code::PEER_ADDRESS_FAMILY_MISMATCH,
            "Peer Address Family Mismatch",
        );
        if let Err((code, reason)) = check_family(request, self.relay_ip, mismatch) {
            return respond.fail(out, code, reason);
        }
        let seconds = match self.allocations.refresh(&tuple, requested, now) {
            Ok(Refreshed::Extended(seconds)) => self
                .refreshed(&tuple, credentials_expire, now)
                .unwrap_or(seconds),
            Ok(Refreshed::Deleted(allocation)) => {
                self.end(allocation.relayed(), EndReason::Deleted, now);
                0
            }
            Err(_) => {
                return respond.fail(out, error_code::ALLOCATION_MISMATCH, "Allocation Mismatch");
            }
        };
        respond.ok(out, |w| w.add_attribute(LIFETIME, &lifetime(seconds)))
    }

    /// After a Refresh with credentials expiring at `credentials_expire`:
    /// ends the allocation no later than that, and remembers it. Returns
    /// the seconds the allocation has left, if capped.
    fn refreshed(
        &mut self,
        tuple: &FiveTuple,
        credentials_expire: Option<u64>,
        now: u64,
    ) -> Option<u32> {
        let relayed = self.allocations.get(tuple)?.relayed();
        if let Some(metered) = self.metered.get_mut(&relayed) {
            metered.credentials_expire = credentials_expire;
        }
        self.allocations.cap(tuple, credentials_expire?, now)
    }

    /// Handles a CreatePermission request (RFC 8656, section 10.2): one
    /// permission per XOR-PEER-ADDRESS, all or nothing.
    fn create_permission<'out>(
        &mut self,
        request: &Message<'_>,
        tuple: FiveTuple,
        now: u64,
        respond: &Responder<'_>,
        out: &'out mut [u8],
    ) -> Option<&'out [u8]> {
        let id = request.transaction_id();
        let peers = request
            .attributes()
            .filter(|attr| attr.attr_type() == XOR_PEER_ADDRESS)
            .map(|attr| decode_xor_address(attr.value(), id));
        if peers.clone().next().is_none() || peers.clone().any(|peer| peer.is_err()) {
            return respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        }
        let nat = self.nat;
        let peers = peers.flatten().map(move |peer| nat.inward(peer).ip());
        if !peers.clone().all(|ip| peer_allowed(ip, self.relay_ip)) {
            return respond.fail(out, error_code::FORBIDDEN, "Forbidden");
        }
        match self.allocations.create_permissions(&tuple, peers, now) {
            Ok(()) => respond.ok(out, |_| Ok(())),
            Err(err) => fail_with(respond, out, err),
        }
    }

    /// Handles a ChannelBind request (RFC 8656, section 12.2).
    fn channel_bind<'out>(
        &mut self,
        request: &Message<'_>,
        tuple: FiveTuple,
        now: u64,
        respond: &Responder<'_>,
        out: &'out mut [u8],
    ) -> Option<&'out [u8]> {
        let id = request.transaction_id();
        let channel = request
            .attribute(CHANNEL_NUMBER)
            .map(|attr| decode_channel_number_in(attr.value(), self.channels));
        let peer = request
            .attribute(XOR_PEER_ADDRESS)
            .map(|attr| decode_xor_address(attr.value(), id));
        // Both must be present and valid, and the channel in range.
        let (Some(Ok(Some(channel))), Some(Ok(peer))) = (channel, peer) else {
            return respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        };
        let peer = self.nat.inward(peer);
        if !peer_allowed(peer.ip(), self.relay_ip) {
            return respond.fail(out, error_code::FORBIDDEN, "Forbidden");
        }
        match self.allocations.bind_channel(&tuple, channel, peer, now) {
            Ok(()) => respond.ok(out, |_| Ok(())),
            Err(err) => fail_with(respond, out, err),
        }
    }

    /// Whether `tuple` has an allocation.
    pub fn has_allocation(&self, tuple: &FiveTuple) -> bool {
        self.allocations.get(tuple).is_some()
    }

    /// The allocation on `tuple`, if any.
    #[cfg(test)]
    pub fn allocation(&self, tuple: &FiveTuple) -> Option<&turn::Allocation> {
        self.allocations.get(tuple)
    }

    /// Records what a flush of datagrams to clients did.
    pub fn sent_to_clients(&mut self, sent: crate::stats::Sent) {
        self.stats.add_sent(sent, false);
    }

    /// Every counter so far, including datagrams sent to peers.
    pub fn stats(&self) -> Stats {
        let mut stats = self.stats;
        stats.add_sent(self.relays.sent(), true);
        stats
    }

    /// How many allocations exist.
    pub fn allocation_count(&self) -> usize {
        self.allocations.len()
    }

    /// How many relay sockets are open.
    #[cfg(test)]
    pub fn relay_count(&self) -> usize {
        self.relays.len()
    }
}

/// Translation between the address relay sockets are bound on and the
/// address clients are told, for servers behind 1:1 NAT.
///
/// Clients only ever see the external address. When one of our clients
/// names another's relayed address as its peer, it uses the external
/// address; sending there from inside the cloud would go out through the
/// provider's NAT and back, which many providers do not do. So peer
/// addresses on the external IP are taken in as the relay IP, keeping
/// the data on this machine and matching permissions to where it will
/// come from, and addresses on the relay IP are reported back as the
/// external IP.
#[derive(Clone, Copy, Debug)]
struct Nat {
    relay_ip: IpAddr,
    external_ip: IpAddr,
}

impl Nat {
    /// A peer address from a client, as the server must use it.
    fn inward(self, addr: SocketAddr) -> SocketAddr {
        if addr.ip() == self.external_ip {
            SocketAddr::new(self.relay_ip, addr.port())
        } else {
            addr
        }
    }

    /// An address as a client must be told it.
    fn outward(self, addr: SocketAddr) -> SocketAddr {
        if addr.ip() == self.relay_ip {
            SocketAddr::new(self.external_ip, addr.port())
        } else {
            addr
        }
    }
}

/// Writes the responses to one authenticated request. Every one carries
/// MESSAGE-INTEGRITY keyed with the client's key.
struct Responder<'a> {
    method: Method,
    id: &'a [u8; TRANSACTION_ID_LEN],
    key: &'a [u8],
}

impl Responder<'_> {
    /// A success response with the attributes `body` adds.
    fn ok<'out>(
        &self,
        out: &'out mut [u8],
        body: impl FnOnce(&mut MessageWriter<'_>) -> Result<(), EncodeError>,
    ) -> Option<&'out [u8]> {
        reply(out, success(self.method), self.id, Some(self.key), body)
    }

    /// An error response with this code and reason.
    fn fail<'out>(&self, out: &'out mut [u8], code: ErrorCode, reason: &str) -> Option<&'out [u8]> {
        reply(out, error(self.method), self.id, Some(self.key), |w| {
            w.add_error_code(code, reason)
        })
    }
}

/// The error response for a failed table operation.
fn fail_with<'out>(
    respond: &Responder<'_>,
    out: &'out mut [u8],
    err: AllocationError,
) -> Option<&'out [u8]> {
    match err {
        AllocationError::PeerFamilyMismatch => respond.fail(
            out,
            error_code::PEER_ADDRESS_FAMILY_MISMATCH,
            "Peer Address Family Mismatch",
        ),
        AllocationError::ChannelConflict => {
            respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request")
        }
        AllocationError::TooManyPermissions => respond.fail(
            out,
            error_code::INSUFFICIENT_CAPACITY,
            "Insufficient Capacity",
        ),
        AllocationError::NotFound | AllocationError::Exists | AllocationError::RelayedInUse => {
            respond.fail(out, error_code::ALLOCATION_MISMATCH, "Allocation Mismatch")
        }
    }
}

/// The LIFETIME the request asks for, if it has one.
fn requested_lifetime(request: &Message<'_>) -> Result<Option<u32>, TurnAttributeError> {
    request
        .attribute(LIFETIME)
        .map(|attr| decode_lifetime(attr.value()))
        .transpose()
}

/// Whether the relay may send to `ip`.
///
/// Without this check, a client could use the relay to reach addresses
/// only the server can: its own loopback, the private network it sits
/// in, or the cloud metadata service at 169.254.169.254. That is the
/// classic TURN server-side request forgery hole, so those ranges are
/// refused with 403 (RFC 8656 allows restricting peers this way).
///
/// Our own relay address is always allowed: two clients of this server
/// relaying to each other is normal.
fn peer_allowed(ip: IpAddr, relay_ip: IpAddr) -> bool {
    if ip == relay_ip {
        return true;
    }
    match ip {
        IpAddr::V4(ip) => public_v4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            // ::ffff:a.b.c.d reaches the IPv4 address a.b.c.d.
            Some(mapped) => public_v4(mapped),
            None => {
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_unique_local()
                    || ip.is_unicast_link_local())
            }
        },
    }
}

/// Checks the relay an Allocate asks for: UDP, the only transport
/// RFC 8656 defines, in the family of `relay_ip`, where every relay
/// socket is.
fn check_relay_request(
    request: &Message<'_>,
    relay_ip: IpAddr,
) -> Result<(), (ErrorCode, &'static str)> {
    const BAD_REQUEST: (ErrorCode, &str) = (ErrorCode::BAD_REQUEST, "Bad Request");
    let transport = request.attribute(REQUESTED_TRANSPORT).ok_or(BAD_REQUEST)?;
    match decode_requested_transport(transport.value()) {
        Ok(PROTOCOL_UDP) => {}
        Ok(_) => {
            return Err((
                error_code::UNSUPPORTED_TRANSPORT_PROTOCOL,
                "Unsupported Transport Protocol",
            ));
        }
        Err(_) => return Err(BAD_REQUEST),
    }
    let unsupported = (
        error_code::ADDRESS_FAMILY_NOT_SUPPORTED,
        "Address Family not Supported",
    );
    check_family(request, relay_ip, unsupported)
}

/// Checks `request`'s REQUESTED-ADDRESS-FAMILY, if it has one, against
/// `ip`'s family. Fails with `mismatch` if it names another family, and
/// 400 if it is malformed.
fn check_family(
    request: &Message<'_>,
    ip: IpAddr,
    mismatch: (ErrorCode, &'static str),
) -> Result<(), (ErrorCode, &'static str)> {
    let Some(attr) = request.attribute(REQUESTED_ADDRESS_FAMILY) else {
        return Ok(());
    };
    let family = decode_requested_address_family(attr.value())
        .map_err(|_| (ErrorCode::BAD_REQUEST, "Bad Request"))?;
    let ours = match ip {
        IpAddr::V4(_) => FAMILY_IPV4,
        IpAddr::V6(_) => FAMILY_IPV6,
    };
    if family == ours {
        Ok(())
    } else {
        Err(mismatch)
    }
}

/// Whether an IPv4 address is outside the private and special ranges.
fn public_v4(ip: Ipv4Addr) -> bool {
    let [first, second, ..] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        // 0.0.0.0/8, "this network".
        || first == 0
        // 100.64.0.0/10, carrier-grade NAT.
        || (first == 100 && (64..128).contains(&second)))
}

/// Answers a Binding request with the client's address (RFC 8489).
/// Binding needs no credentials.
fn binding<'out>(
    request: &Message<'_>,
    client: SocketAddr,
    out: &'out mut [u8],
) -> Option<&'out [u8]> {
    let id = request.transaction_id();
    let unknown = request.unknown_attributes(KNOWN_ATTRIBUTES);
    if unknown.clone().next().is_some() {
        return reply(out, error(Method::BINDING), id, None, |w| {
            w.add_error_code(ErrorCode::UNKNOWN_ATTRIBUTE, "Unknown Attribute")?;
            w.add_unknown_attributes(unknown)
        });
    }
    reply(out, success(Method::BINDING), id, None, |w| {
        w.add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, client)
    })
}

/// A Data indication carrying `data` from `peer` (RFC 8656, section
/// 11.3), written into `out`.
///
/// Indications need a random transaction ID like any STUN message.
/// No SOFTWARE or FINGERPRINT: this is the data path, and every byte
/// counts.
fn data_indication<'out>(out: &'out mut [u8], peer: SocketAddr, data: &[u8]) -> Option<&'out [u8]> {
    let mut id = [0u8; TRANSACTION_ID_LEN];
    getrandom::fill(&mut id).ok()?;
    let mut writer =
        MessageWriter::new(out, MessageType::new(method::DATA, Class::Indication), &id).ok()?;
    writer.add_xor_address(XOR_PEER_ADDRESS, peer).ok()?;
    writer.add_attribute(DATA, data).ok()?;
    Some(writer.finish())
}

/// The Allocate success response: where the relay is, where the client
/// is, and how long the allocation lives.
fn allocated<'out>(
    respond: &Responder<'_>,
    out: &'out mut [u8],
    relayed: SocketAddr,
    client: SocketAddr,
    remaining: u32,
) -> Option<&'out [u8]> {
    respond.ok(out, |w| {
        w.add_xor_address(XOR_RELAYED_ADDRESS, relayed)?;
        w.add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, client)?;
        w.add_attribute(LIFETIME, &lifetime(remaining))
    })
}

/// Writes a response: SOFTWARE, the attributes `body` adds, then
/// MESSAGE-INTEGRITY if there is a `key`, then FINGERPRINT.
fn reply<'out>(
    out: &'out mut [u8],
    message_type: MessageType,
    id: &[u8; TRANSACTION_ID_LEN],
    key: Option<&[u8]>,
    body: impl FnOnce(&mut MessageWriter<'_>) -> Result<(), EncodeError>,
) -> Option<&'out [u8]> {
    let mut writer = MessageWriter::new(out, message_type, id).ok()?;
    writer
        .add_attribute(AttributeType::SOFTWARE, SOFTWARE)
        .ok()?;
    body(&mut writer).ok()?;
    if let Some(key) = key {
        writer.add_message_integrity(key).ok()?;
    }
    writer.add_fingerprint().ok()?;
    Some(writer.finish())
}

const fn success(method: Method) -> MessageType {
    MessageType::new(method, Class::SuccessResponse)
}

const fn error(method: Method) -> MessageType {
    MessageType::new(method, Class::ErrorResponse)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mio::Poll;
    use stun::{
        RestCredentials, decode_error_code, decode_unknown_attributes, decode_xor_address,
        long_term_key,
    };

    use crate::hooks::RestHooks;
    use turn::Transport;

    const NOW: u64 = 1_800_000_000;
    const REALM: &str = "example.org";
    const SECRET: &[u8] = b"shared secret";
    const ID: [u8; 12] = [9; 12];
    const MAX: usize = 2048;

    fn server() -> (Poll, Server) {
        server_with(Arc::new(RestHooks::new(SECRET)))
    }

    fn server_with(hooks: Arc<dyn Hooks>) -> (Poll, Server) {
        server_limited(hooks, Limits::default())
    }

    fn server_limited(hooks: Arc<dyn Hooks>, limits: Limits) -> (Poll, Server) {
        let poll = Poll::new().unwrap();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let relays = Relays::new(
            ip,
            poll.registry().try_clone().unwrap(),
            64 * 1024,
            crate::relay::DEFAULT_PORTS,
        );
        let config = Config {
            realm: REALM.to_owned(),
            relay_ip: ip,
            external_ip: ip,
            lifetimes: Lifetimes::RFC,
            relay_buffer: 64 * 1024,
            relay_ports: crate::relay::DEFAULT_PORTS,
            limits,
            channels: Channels::default(),
        };
        (poll, Server::new(&config, b"nonce secret", relays, hooks))
    }

    fn tuple() -> FiveTuple {
        FiveTuple {
            client: "203.0.113.7:54321".parse().unwrap(),
            server: "127.0.0.1:3478".parse().unwrap(),
            transport: Transport::Udp,
        }
    }

    /// A client's credentials, issued by the app backend.
    struct Client {
        username: String,
        key: [u8; 16],
    }

    fn client() -> Client {
        let (username, password) = RestCredentials::new(SECRET).issue("alice", NOW + 3600);
        let key = long_term_key(username.as_bytes(), REALM.as_bytes(), password.as_bytes());
        Client { username, key }
    }

    /// Builds an Allocate request. With a nonce, it is authenticated.
    fn allocate(id: &[u8; 12], nonce: Option<&[u8]>, transport: Option<u8>) -> Vec<u8> {
        let client = client();
        let mut buf = [0u8; MAX];
        let mut w = MessageWriter::new(
            &mut buf,
            MessageType::new(method::ALLOCATE, Class::Request),
            id,
        )
        .unwrap();
        if let Some(protocol) = transport {
            w.add_attribute(
                REQUESTED_TRANSPORT,
                &turn::attribute::requested_transport(protocol),
            )
            .unwrap();
        }
        if let Some(nonce) = nonce {
            w.add_attribute(AttributeType::USERNAME, client.username.as_bytes())
                .unwrap();
            w.add_attribute(AttributeType::REALM, REALM.as_bytes())
                .unwrap();
            w.add_attribute(AttributeType::NONCE, nonce).unwrap();
            w.add_message_integrity(&client.key).unwrap();
        }
        w.add_fingerprint().unwrap();
        w.finish().to_vec()
    }

    fn send(server: &mut Server, request: &[u8]) -> Vec<u8> {
        let mut out = [0u8; MAX];
        server
            .handle(request, tuple(), NOW, &mut out)
            .unwrap()
            .to_vec()
    }

    fn error_code_of(response: &Message<'_>) -> u16 {
        let attr = response.attribute(AttributeType::ERROR_CODE).unwrap();
        decode_error_code(attr.value()).unwrap().code.value()
    }

    /// Sends an unauthenticated Allocate and returns the nonce from the 401.
    fn challenge(server: &mut Server) -> Vec<u8> {
        let response = send(server, &allocate(&[1; 12], None, Some(PROTOCOL_UDP)));
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.message_type(), error(method::ALLOCATE));
        assert_eq!(error_code_of(&response), 401);
        assert_eq!(
            response.attribute(AttributeType::REALM).unwrap().value(),
            REALM.as_bytes()
        );
        response
            .attribute(AttributeType::NONCE)
            .unwrap()
            .value()
            .to_vec()
    }

    #[test]
    fn allocates_after_a_401_challenge() {
        let (_poll, mut server) = server();
        let nonce = challenge(&mut server);

        let response = send(
            &mut server,
            &allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP)),
        );
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.message_type(), success(method::ALLOCATE));
        assert_eq!(response.transaction_id(), &ID);
        assert_eq!(response.verify_integrity(&client().key), Ok(()));
        assert_eq!(response.verify_fingerprint(), Ok(()));

        let relayed = response.attribute(XOR_RELAYED_ADDRESS).unwrap();
        let relayed = decode_xor_address(relayed.value(), &ID).unwrap();
        assert_eq!(relayed.ip(), IpAddr::from([127, 0, 0, 1]));
        assert!(relayed.port() >= 49152);
        let mapped = response
            .attribute(AttributeType::XOR_MAPPED_ADDRESS)
            .unwrap();
        assert_eq!(decode_xor_address(mapped.value(), &ID), Ok(tuple().client));
        let granted = response.attribute(LIFETIME).unwrap();
        assert_eq!(decode_lifetime(granted.value()), Ok(600));

        assert_eq!(server.allocation_count(), 1);
        assert_eq!(server.relay_count(), 1);
    }

    /// Hooks with several secrets and usernames that do not say which
    /// one issued them: each is tried against MESSAGE-INTEGRITY.
    struct Secrets(Vec<&'static [u8]>);

    impl Hooks for Secrets {
        fn key(&self, request: &KeyRequest<'_>) -> Option<crate::hooks::Credential> {
            let username = request.username.as_bytes();
            (0u64..).zip(&self.0).find_map(|(secret_id, secret)| {
                let password = RestCredentials::new(secret).password(username);
                let key = long_term_key(username, request.realm.as_bytes(), &password);
                request.verify(&key).then_some(crate::hooks::Credential {
                    key,
                    secret_id,
                    expires_at: None,
                })
            })
        }
    }

    #[test]
    fn hooks_can_find_the_secret_by_trying_each() {
        let (_poll, mut server) = server_with(Arc::new(Secrets(vec![b"first", b"second"])));
        let nonce = challenge(&mut server);
        // A plain username, keyed with the second secret.
        let user = |secret: &[u8]| {
            let password = RestCredentials::new(secret).password(b"alice");
            Client {
                username: "alice".to_owned(),
                key: long_term_key(b"alice", REALM.as_bytes(), &password),
            }
        };
        let request = |who: &Client| {
            authed(method::ALLOCATE, who, &nonce, |w| {
                w.add_attribute(
                    REQUESTED_TRANSPORT,
                    &turn::attribute::requested_transport(PROTOCOL_UDP),
                )
                .unwrap();
            })
        };
        let second = user(b"second");
        assert_eq!(code(&mut server, &second, &request(&second)), 0);
        // A secret the hooks do not have: 401.
        let response = send_as(&mut server, tuple_b(), &request(&user(b"third")));
        assert_eq!(error_code_of(&Message::parse(&response).unwrap()), 401);
    }

    #[test]
    fn allocations_and_permissions_stop_at_their_limits() {
        let limits = Limits {
            allocations: Some(1),
            permissions: 1,
            ..Limits::default()
        };
        let (_poll, mut server) = server_limited(Arc::new(RestHooks::new(SECRET)), limits);
        let nonce = challenge(&mut server);
        let alice = client();
        let request = allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP));
        assert_eq!(code(&mut server, &alice, &request), 0);
        // A second client, with a nonce of its own: the server is full.
        let challenge = send_as(
            &mut server,
            tuple_b(),
            &allocate(&[1; 12], None, Some(PROTOCOL_UDP)),
        );
        let challenge = Message::parse(&challenge).unwrap();
        let nonce_b = challenge.attribute(AttributeType::NONCE).unwrap().value();
        let request_b = allocate(&ID, Some(nonce_b), Some(PROTOCOL_UDP));
        let response = send_as(&mut server, tuple_b(), &request_b);
        assert_eq!(error_code_of(&Message::parse(&response).unwrap()), 508);
        assert_eq!(server.relay_count(), 1);

        let permit = |last: u8| {
            authed(method::CREATE_PERMISSION, &alice, &nonce, |w| {
                w.add_xor_address(
                    XOR_PEER_ADDRESS,
                    SocketAddr::from(([198, 51, 100, last], 9)),
                )
                .unwrap();
            })
        };
        assert_eq!(code(&mut server, &alice, &permit(1)), 0);
        assert_eq!(code(&mut server, &alice, &permit(1)), 0);
        assert_eq!(code(&mut server, &alice, &permit(2)), 508);
    }

    #[test]
    fn a_retransmitted_allocate_gets_the_same_relay_and_a_new_one_gets_437() {
        let (_poll, mut server) = server();
        let nonce = challenge(&mut server);
        let request = allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP));

        let first = send(&mut server, &request);
        let again = send(&mut server, &request);
        let relayed = |bytes: &[u8]| {
            let message = Message::parse(bytes).unwrap();
            message
                .attribute(XOR_RELAYED_ADDRESS)
                .unwrap()
                .value()
                .to_vec()
        };
        assert_eq!(relayed(&first), relayed(&again));
        assert_eq!(server.relay_count(), 1);

        let other = send(
            &mut server,
            &allocate(&[2; 12], Some(&nonce), Some(PROTOCOL_UDP)),
        );
        let other = Message::parse(&other).unwrap();
        assert_eq!(error_code_of(&other), 437);
        assert_eq!(other.verify_integrity(&client().key), Ok(()));
    }

    #[test]
    fn rejects_a_missing_or_unsupported_transport() {
        let (_poll, mut server) = server();
        let nonce = challenge(&mut server);

        let missing = send(&mut server, &allocate(&ID, Some(&nonce), None));
        assert_eq!(error_code_of(&Message::parse(&missing).unwrap()), 400);

        let tcp = send(&mut server, &allocate(&ID, Some(&nonce), Some(6)));
        let tcp = Message::parse(&tcp).unwrap();
        assert_eq!(error_code_of(&tcp), 442);
        assert_eq!(tcp.verify_integrity(&client().key), Ok(()));
        assert_eq!(server.relay_count(), 0);
    }

    #[test]
    fn expired_allocations_close_their_relay_sockets() {
        let (_poll, mut server) = server();
        let nonce = challenge(&mut server);
        send(
            &mut server,
            &allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP)),
        );

        server.expire(NOW + 599);
        assert_eq!(server.relay_count(), 1);
        server.expire(NOW + 600);
        assert_eq!(server.allocation_count(), 0);
        assert_eq!(server.relay_count(), 0);
    }

    #[test]
    fn answers_binding_without_credentials() {
        let (_poll, mut server) = server();
        let mut buf = [0u8; 64];
        let mut w = MessageWriter::new(
            &mut buf,
            MessageType::new(Method::BINDING, Class::Request),
            &ID,
        )
        .unwrap();
        w.add_fingerprint().unwrap();
        let request = w.finish().to_vec();

        let response = send(&mut server, &request);
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.message_type(), success(Method::BINDING));
        let mapped = response
            .attribute(AttributeType::XOR_MAPPED_ADDRESS)
            .unwrap();
        assert_eq!(decode_xor_address(mapped.value(), &ID), Ok(tuple().client));
        assert_eq!(
            response.attribute(AttributeType::SOFTWARE).unwrap().value(),
            SOFTWARE
        );
    }

    #[test]
    fn rejects_unknown_comprehension_required_attributes_with_420() {
        let (_poll, mut server) = server();
        let mut buf = [0u8; 128];
        let mut w = MessageWriter::new(
            &mut buf,
            MessageType::new(Method::BINDING, Class::Request),
            &ID,
        )
        .unwrap();
        w.add_attribute(AttributeType(0x0031), b"?").unwrap();
        w.add_attribute(AttributeType(0x8031), b"?").unwrap(); // optional: ignored
        w.add_attribute(AttributeType(0x0032), b"?").unwrap();
        let request = w.finish().to_vec();

        let response = send(&mut server, &request);
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.message_type(), error(Method::BINDING));
        assert_eq!(error_code_of(&response), 420);
        let listed = response
            .attribute(AttributeType::UNKNOWN_ATTRIBUTES)
            .unwrap();
        let types: Vec<u16> = decode_unknown_attributes(listed.value())
            .unwrap()
            .map(|t| t.0)
            .collect();
        assert_eq!(types, [0x0031, 0x0032]);
    }

    #[test]
    fn drops_bad_fingerprints_non_stun_and_responses() {
        let (_poll, mut server) = server();
        let mut out = [0u8; MAX];
        assert!(server.handle(&[0x80; 40], tuple(), NOW, &mut out).is_none());

        let mut request = allocate(&ID, None, Some(PROTOCOL_UDP));
        let last = request.len() - 1;
        request[last] ^= 1;
        assert!(server.handle(&request, tuple(), NOW, &mut out).is_none());

        let mut buf = [0u8; 64];
        let w = MessageWriter::new(&mut buf, success(Method::BINDING), &ID).unwrap();
        let response = w.finish().to_vec();
        assert!(server.handle(&response, tuple(), NOW, &mut out).is_none());
    }

    /// Builds an authenticated request from `who`, with the attributes
    /// `extra` adds.
    fn authed(
        method: Method,
        who: &Client,
        nonce: &[u8],
        extra: impl FnOnce(&mut MessageWriter<'_>),
    ) -> Vec<u8> {
        let mut buf = [0u8; MAX];
        let mut w =
            MessageWriter::new(&mut buf, MessageType::new(method, Class::Request), &[5; 12])
                .unwrap();
        extra(&mut w);
        w.add_attribute(AttributeType::USERNAME, who.username.as_bytes())
            .unwrap();
        w.add_attribute(AttributeType::REALM, REALM.as_bytes())
            .unwrap();
        w.add_attribute(AttributeType::NONCE, nonce).unwrap();
        w.add_message_integrity(&who.key).unwrap();
        w.finish().to_vec()
    }

    /// A server where alice has an allocation; returns the nonce too.
    fn with_allocation() -> (Poll, Server, Vec<u8>) {
        let (poll, mut server) = server();
        let nonce = challenge(&mut server);
        let response = send(
            &mut server,
            &allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP)),
        );
        assert_eq!(
            Message::parse(&response).unwrap().message_type(),
            success(method::ALLOCATE)
        );
        (poll, server, nonce)
    }

    /// Sends `request`; returns the error code, or 0 for success, after
    /// checking the response is protected with `who`'s key.
    fn code(server: &mut Server, who: &Client, request: &[u8]) -> u16 {
        let response = send(server, request);
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.verify_integrity(&who.key), Ok(()));
        match response.message_type().class {
            Class::SuccessResponse => 0,
            _ => error_code_of(&response),
        }
    }

    fn bob() -> Client {
        let (username, password) = RestCredentials::new(SECRET).issue("bob", NOW + 3600);
        let key = long_term_key(username.as_bytes(), REALM.as_bytes(), password.as_bytes());
        Client { username, key }
    }

    fn peer_ip(server: &Server, ip: [u8; 4]) -> bool {
        server
            .allocation(&tuple())
            .unwrap()
            .is_permitted(IpAddr::from(ip), NOW)
    }

    /// An Allocate from alice with a REQUESTED-ADDRESS-FAMILY value.
    fn allocate_family(nonce: &[u8], family: &[u8]) -> Vec<u8> {
        authed(method::ALLOCATE, &client(), nonce, |w| {
            w.add_attribute(
                REQUESTED_TRANSPORT,
                &turn::attribute::requested_transport(PROTOCOL_UDP),
            )
            .unwrap();
            w.add_attribute(turn::attribute::REQUESTED_ADDRESS_FAMILY, family)
                .unwrap();
        })
    }

    #[test]
    fn allocate_accepts_the_relays_address_family() {
        // coturn's turnutils_uclient asks for IPv4 explicitly.
        let (_poll, mut server) = server();
        let nonce = challenge(&mut server);
        let ipv4 = turn::attribute::requested_address_family(turn::attribute::FAMILY_IPV4);
        assert_eq!(
            code(&mut server, &client(), &allocate_family(&nonce, &ipv4)),
            0
        );
        assert_eq!(server.allocation_count(), 1);
    }

    #[test]
    fn allocate_refuses_another_address_family_with_440() {
        let (_poll, mut server) = server();
        let nonce = challenge(&mut server);
        let ipv6 = turn::attribute::requested_address_family(turn::attribute::FAMILY_IPV6);
        assert_eq!(
            code(&mut server, &client(), &allocate_family(&nonce, &ipv6)),
            440
        );
        // A family that is neither IPv4 nor IPv6 is not supported either.
        assert_eq!(
            code(
                &mut server,
                &client(),
                &allocate_family(&nonce, &[3, 0, 0, 0])
            ),
            440
        );
        assert_eq!(
            code(&mut server, &client(), &allocate_family(&nonce, &[1, 0])),
            400
        );
        assert_eq!(server.allocation_count(), 0);
        assert_eq!(server.relay_count(), 0);
    }

    #[test]
    fn refresh_with_another_address_family_gets_443() {
        let (_poll, mut server, nonce) = with_allocation();
        let alice = client();
        let refresh = |family: u8| {
            authed(method::REFRESH, &alice, &nonce, |w| {
                w.add_attribute(
                    turn::attribute::REQUESTED_ADDRESS_FAMILY,
                    &turn::attribute::requested_address_family(family),
                )
                .unwrap();
            })
        };
        assert_eq!(
            code(&mut server, &alice, &refresh(turn::attribute::FAMILY_IPV6)),
            443
        );
        assert_eq!(
            code(&mut server, &alice, &refresh(turn::attribute::FAMILY_IPV4)),
            0
        );
    }

    #[test]
    fn refresh_extends_and_lifetime_zero_deletes() {
        let (_poll, mut server, nonce) = with_allocation();
        let alice = client();

        let response = send(
            &mut server,
            &authed(method::REFRESH, &alice, &nonce, |w| {
                w.add_attribute(LIFETIME, &lifetime(1200)).unwrap();
            }),
        );
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.message_type(), success(method::REFRESH));
        assert_eq!(
            decode_lifetime(response.attribute(LIFETIME).unwrap().value()),
            Ok(1200)
        );

        let delete = authed(method::REFRESH, &alice, &nonce, |w| {
            w.add_attribute(LIFETIME, &lifetime(0)).unwrap();
        });
        assert_eq!(code(&mut server, &alice, &delete), 0);
        assert_eq!(server.allocation_count(), 0);
        assert_eq!(server.relay_count(), 0);
        // A retransmitted delete: the allocation is gone.
        assert_eq!(code(&mut server, &alice, &delete), 437);
    }

    #[test]
    fn requests_on_an_allocation_need_the_same_user() {
        let (_poll, mut server, nonce) = with_allocation();
        let refresh = authed(method::REFRESH, &bob(), &nonce, |_| {});
        assert_eq!(code(&mut server, &bob(), &refresh), 441);
    }

    #[test]
    fn requests_other_than_allocate_need_an_allocation() {
        let (_poll, mut server) = server();
        let nonce = challenge(&mut server);
        let refresh = authed(method::REFRESH, &client(), &nonce, |_| {});
        assert_eq!(code(&mut server, &client(), &refresh), 437);
    }

    #[test]
    fn create_permission_installs_every_peer() {
        let (_poll, mut server, nonce) = with_allocation();
        let alice = client();
        let request = authed(method::CREATE_PERMISSION, &alice, &nonce, |w| {
            w.add_xor_address(XOR_PEER_ADDRESS, "198.51.100.2:4000".parse().unwrap())
                .unwrap();
            w.add_xor_address(XOR_PEER_ADDRESS, "198.51.100.3:9".parse().unwrap())
                .unwrap();
        });
        assert_eq!(code(&mut server, &alice, &request), 0);
        assert!(peer_ip(&server, [198, 51, 100, 2]));
        assert!(peer_ip(&server, [198, 51, 100, 3]));
        assert!(!peer_ip(&server, [198, 51, 100, 4]));
    }

    #[test]
    fn create_permission_rejects_bad_requests() {
        let (_poll, mut server, nonce) = with_allocation();
        let alice = client();

        let no_peer = authed(method::CREATE_PERMISSION, &alice, &nonce, |_| {});
        assert_eq!(code(&mut server, &alice, &no_peer), 400);

        // One private peer refuses the whole request.
        let private = authed(method::CREATE_PERMISSION, &alice, &nonce, |w| {
            w.add_xor_address(XOR_PEER_ADDRESS, "198.51.100.2:4000".parse().unwrap())
                .unwrap();
            w.add_xor_address(XOR_PEER_ADDRESS, "10.0.0.5:4000".parse().unwrap())
                .unwrap();
        });
        assert_eq!(code(&mut server, &alice, &private), 403);
        assert!(!peer_ip(&server, [198, 51, 100, 2]));

        let v6 = authed(method::CREATE_PERMISSION, &alice, &nonce, |w| {
            w.add_xor_address(XOR_PEER_ADDRESS, "[2001:db8::1]:4000".parse().unwrap())
                .unwrap();
        });
        assert_eq!(code(&mut server, &alice, &v6), 443);
    }

    #[test]
    fn channel_bind_binds_and_installs_a_permission() {
        let (_poll, mut server, nonce) = with_allocation();
        let alice = client();
        let peer: SocketAddr = "198.51.100.2:4000".parse().unwrap();
        let channel = turn::ChannelNumber::new(0x4000).unwrap();
        let bind = |channel_value: [u8; 4], peer: SocketAddr| {
            authed(method::CHANNEL_BIND, &alice, &nonce, |w| {
                w.add_attribute(CHANNEL_NUMBER, &channel_value).unwrap();
                w.add_xor_address(XOR_PEER_ADDRESS, peer).unwrap();
            })
        };
        let channel_bytes = turn::attribute::channel_number(channel);

        assert_eq!(code(&mut server, &alice, &bind(channel_bytes, peer)), 0);
        let allocation = server.allocation(&tuple()).unwrap();
        assert_eq!(allocation.channel_peer(channel, NOW), Some(peer));
        assert!(allocation.is_permitted(peer.ip(), NOW));

        // The same channel to another peer: 400.
        let other: SocketAddr = "198.51.100.3:4000".parse().unwrap();
        assert_eq!(code(&mut server, &alice, &bind(channel_bytes, other)), 400);
        // A channel number outside 0x4000-0x4FFF: 400.
        assert_eq!(
            code(&mut server, &alice, &bind([0x3F, 0xFF, 0, 0], other)),
            400
        );
        // A peer on the server's private network: 403.
        let private: SocketAddr = "192.168.1.1:4000".parse().unwrap();
        assert_eq!(
            code(&mut server, &alice, &bind([0x40, 0x01, 0, 0], private)),
            403
        );
    }

    #[test]
    fn peer_filter_refuses_internal_addresses() {
        let relay = IpAddr::from([203, 0, 113, 10]);
        let allowed = |ip: &str| peer_allowed(ip.parse().unwrap(), relay);
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254", // cloud metadata
            "100.64.0.1",      // carrier-grade NAT
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1", // IPv4-mapped loopback
        ] {
            assert!(!allowed(ip), "{ip} should be refused");
        }
        for ip in [
            "8.8.8.8",
            "198.51.100.2",
            "100.128.0.1",
            "2001:4860::8888",
            "203.0.113.10",
        ] {
            assert!(allowed(ip), "{ip} should be allowed");
        }
        // Our own relay address is allowed even when it is loopback.
        assert!(peer_allowed(
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::from([127, 0, 0, 1])
        ));
    }

    /// A peer: a plain UDP socket on loopback, the test relay address.
    fn peer() -> std::net::UdpSocket {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        peer
    }

    fn relayed_of(server: &Server) -> SocketAddr {
        server.allocation(&tuple()).unwrap().relayed()
    }

    fn permit(server: &mut Server, nonce: &[u8], peer: SocketAddr) {
        let request = authed(method::CREATE_PERMISSION, &client(), nonce, |w| {
            w.add_xor_address(XOR_PEER_ADDRESS, peer).unwrap();
        });
        assert_eq!(code(server, &client(), &request), 0);
    }

    fn bind_channel(server: &mut Server, nonce: &[u8], channel: u16, peer: SocketAddr) {
        let request = authed(method::CHANNEL_BIND, &client(), nonce, |w| {
            w.add_attribute(
                CHANNEL_NUMBER,
                &turn::attribute::channel_number(turn::ChannelNumber::new(channel).unwrap()),
            )
            .unwrap();
            w.add_xor_address(XOR_PEER_ADDRESS, peer).unwrap();
        });
        assert_eq!(code(server, &client(), &request), 0);
    }

    fn send_indication(peer: SocketAddr, data: &[u8]) -> Vec<u8> {
        let mut buf = [0u8; MAX];
        let mut w = MessageWriter::new(
            &mut buf,
            MessageType::new(method::SEND, Class::Indication),
            &[6; 12],
        )
        .unwrap();
        w.add_xor_address(XOR_PEER_ADDRESS, peer).unwrap();
        w.add_attribute(DATA, data).unwrap();
        w.finish().to_vec()
    }

    /// Waits for the relay socket to become readable, then returns what
    /// the server would send to clients, with the 5-tuple for each.
    fn from_peers(poll: &mut Poll, server: &mut Server) -> Vec<(Vec<u8>, FiveTuple)> {
        let mut events = mio::Events::with_capacity(8);
        poll.poll(&mut events, Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let (mut batch, mut out) = (RecvBatch::new(), [0u8; MAX]);
        let mut delivered = Vec::new();
        server.relay_turn(0, NOW, &mut batch, &mut out, |packet, tuple| {
            delivered.push((packet.to_vec(), *tuple));
        });
        delivered
    }

    #[test]
    fn send_indication_reaches_only_a_permitted_peer() {
        let (_poll, mut server, nonce) = with_allocation();
        let peer = peer();
        let peer_addr = peer.local_addr().unwrap();
        let mut out = [0u8; MAX];

        // No permission yet: dropped.
        assert!(
            server
                .handle(&send_indication(peer_addr, b"no"), tuple(), NOW, &mut out)
                .is_none()
        );
        permit(&mut server, &nonce, peer_addr);
        assert!(
            server
                .handle(&send_indication(peer_addr, b"yes"), tuple(), NOW, &mut out)
                .is_none()
        );

        server.flush_to_peers();

        let mut buf = [0u8; 64];
        let (len, from) = peer.recv_from(&mut buf).unwrap();
        // Only the second arrived, and from the relayed address.
        assert_eq!(&buf[..len], b"yes");
        assert_eq!(from, relayed_of(&server));
        let stats = server.stats();
        assert_eq!((stats.no_permission, stats.to_peers), (1, 1));
    }

    #[test]
    fn peer_data_reaches_the_client_as_a_data_indication_then_channel_data() {
        let (mut poll, mut server, nonce) = with_allocation();
        let peer = peer();
        let peer_addr = peer.local_addr().unwrap();
        let relayed = relayed_of(&server);
        permit(&mut server, &nonce, peer_addr);

        peer.send_to(b"hi", relayed).unwrap();
        let delivered = from_peers(&mut poll, &mut server);
        assert_eq!(delivered.len(), 1);
        let (packet, to) = &delivered[0];
        assert_eq!(to, &tuple());
        let indication = Message::parse(packet).unwrap();
        assert_eq!(
            indication.message_type(),
            MessageType::new(method::DATA, Class::Indication)
        );
        let from = indication.attribute(XOR_PEER_ADDRESS).unwrap();
        assert_eq!(
            decode_xor_address(from.value(), indication.transaction_id()),
            Ok(peer_addr)
        );
        assert_eq!(indication.attribute(DATA).unwrap().value(), b"hi");

        // With a channel bound, the same peer's data comes as ChannelData.
        bind_channel(&mut server, &nonce, 0x4000, peer_addr);
        peer.send_to(b"yo", relayed).unwrap();
        let delivered = from_peers(&mut poll, &mut server);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].0, [0x40, 0x00, 0x00, 0x02, b'y', b'o']);
    }

    #[test]
    fn peer_data_without_a_permission_is_dropped() {
        let (mut poll, mut server, _nonce) = with_allocation();
        let peer = peer();
        peer.send_to(b"knock knock", relayed_of(&server)).unwrap();
        assert!(from_peers(&mut poll, &mut server).is_empty());
        let stats = server.stats();
        assert_eq!(
            (stats.from_peers, stats.no_permission, stats.to_clients),
            (1, 1, 0)
        );
    }

    #[test]
    fn channel_data_from_the_client_reaches_the_bound_peer() {
        let (_poll, mut server, nonce) = with_allocation();
        let peer = peer();
        let peer_addr = peer.local_addr().unwrap();
        bind_channel(&mut server, &nonce, 0x4000, peer_addr);

        // An unbound channel is dropped; the bound one goes through.
        server.channel_data(&[0x40, 0x01, 0x00, 0x02, b'n', b'o'], &tuple(), NOW);
        server.channel_data(&[0x40, 0x00, 0x00, 0x03, b'a', b'b', b'c'], &tuple(), NOW);

        server.flush_to_peers();

        let mut buf = [0u8; 64];
        let (len, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"abc");
        assert_eq!(from, relayed_of(&server));
        let stats = server.stats();
        assert_eq!(stats.no_channel, 1);
        assert_eq!(stats.to_peers, 1);
    }

    #[test]
    fn rfc5766_channels_go_up_to_0x7fff_when_asked() {
        let (_poll, mut server, nonce) = with_allocation();
        let peer = peer();
        let peer_addr = peer.local_addr().unwrap();
        let bind = authed(method::CHANNEL_BIND, &client(), &nonce, |w| {
            w.add_attribute(CHANNEL_NUMBER, &[0x60, 0x00, 0, 0])
                .unwrap();
            w.add_xor_address(XOR_PEER_ADDRESS, peer_addr).unwrap();
        });
        // RFC 8656 by default: 0x6000 is not a channel number.
        assert_eq!(code(&mut server, &client(), &bind), 400);
        assert!(!server.is_channel_data(0x60));

        server.channels = Channels::Rfc5766;
        assert_eq!(code(&mut server, &client(), &bind), 0);
        assert!(server.is_channel_data(0x60));
        server.channel_data(&[0x60, 0x00, 0x00, 0x02, b'h', b'i'], &tuple(), NOW);
        server.flush_to_peers();
        let mut buf = [0u8; 64];
        let (len, _) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hi");
    }

    /// The public address of a server behind 1:1 NAT in these tests.
    const EXTERNAL: [u8; 4] = [203, 0, 113, 10];

    /// A server relaying on 127.0.0.1 that tells clients `EXTERNAL`.
    fn server_behind_nat() -> (Poll, Server) {
        let poll = Poll::new().unwrap();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let relays = Relays::new(
            ip,
            poll.registry().try_clone().unwrap(),
            64 * 1024,
            crate::relay::DEFAULT_PORTS,
        );
        let config = Config {
            realm: REALM.to_owned(),
            relay_ip: ip,
            external_ip: IpAddr::from(EXTERNAL),
            lifetimes: Lifetimes::RFC,
            relay_buffer: 64 * 1024,
            relay_ports: crate::relay::DEFAULT_PORTS,
            limits: Limits::default(),
            channels: Channels::default(),
        };
        (
            poll,
            Server::new(
                &config,
                b"nonce secret",
                relays,
                Arc::new(RestHooks::new(SECRET)),
            ),
        )
    }

    fn tuple_b() -> FiveTuple {
        FiveTuple {
            client: "203.0.113.8:40000".parse().unwrap(),
            ..tuple()
        }
    }

    fn send_as(server: &mut Server, tuple: FiveTuple, request: &[u8]) -> Vec<u8> {
        let mut out = [0u8; MAX];
        server
            .handle(request, tuple, NOW, &mut out)
            .unwrap()
            .to_vec()
    }

    /// Allocates for `tuple`; returns its nonce and the relayed address
    /// the client was told.
    fn allocate_as(server: &mut Server, tuple: FiveTuple) -> (Vec<u8>, SocketAddr) {
        let challenge = send_as(server, tuple, &allocate(&[1; 12], None, Some(PROTOCOL_UDP)));
        let challenge = Message::parse(&challenge).unwrap();
        let nonce = challenge
            .attribute(AttributeType::NONCE)
            .unwrap()
            .value()
            .to_vec();
        let response = send_as(
            server,
            tuple,
            &allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP)),
        );
        let response = Message::parse(&response).unwrap();
        let relayed = response.attribute(XOR_RELAYED_ADDRESS).unwrap();
        let relayed = decode_xor_address(relayed.value(), &ID).unwrap();
        (nonce, relayed)
    }

    /// Hooks with REST credentials that refuse allocations with `refuse`,
    /// if set, and keep every event.
    #[derive(Default)]
    struct Recorder {
        refuse: Option<Refusal>,
        /// When credentials expire, instead of the username's expiry.
        credentials_expire: Option<u64>,
        events: std::sync::Mutex<Vec<Event>>,
    }

    impl Hooks for Recorder {
        fn key(&self, request: &KeyRequest<'_>) -> Option<crate::hooks::Credential> {
            let credential = RestHooks::new(SECRET).key(request)?;
            Some(crate::hooks::Credential {
                expires_at: self.credentials_expire.or(credential.expires_at),
                ..credential
            })
        }

        fn allocate(&self, _: &hooks::Allocation) -> Result<(), Refusal> {
            self.refuse.map_or(Ok(()), Err)
        }

        fn event(&self, event: Event) {
            self.events.lock().unwrap().push(event);
        }
    }

    impl Recorder {
        fn take(&self) -> Vec<Event> {
            std::mem::take(&mut *self.events.lock().unwrap())
        }
    }

    /// A server with `hooks`, where alice asked for an allocation; returns
    /// the nonce and the Allocate's error code, or 0 for success.
    fn allocate_with(hooks: &Arc<Recorder>) -> (Poll, Server, Vec<u8>, u16) {
        let (poll, mut server) = server_with(Arc::clone(hooks) as Arc<dyn Hooks>);
        let nonce = challenge(&mut server);
        let request = allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP));
        let status = code(&mut server, &client(), &request);
        (poll, server, nonce, status)
    }

    fn alice_allocation(server: &Server) -> hooks::Allocation {
        hooks::Allocation {
            username: client().username.into(),
            secret_id: 0,
            client: tuple().client,
            transport: Transport::Udp,
            relayed: relayed_of(server),
        }
    }

    #[test]
    fn events_follow_an_allocation_and_count_its_traffic() {
        let hooks = Arc::new(Recorder::default());
        let (mut poll, mut server, nonce, status) = allocate_with(&hooks);
        assert_eq!(status, 0);
        let allocation = alice_allocation(&server);
        assert_eq!(
            hooks.take(),
            [Event::Allocated {
                allocation: allocation.clone()
            }]
        );

        // Five bytes out to a peer, three back.
        let peer = peer();
        permit(&mut server, &nonce, peer.local_addr().unwrap());
        assert!(
            server
                .handle(
                    &send_indication(peer.local_addr().unwrap(), b"hello"),
                    tuple(),
                    NOW,
                    &mut [0; MAX]
                )
                .is_none()
        );
        server.flush_to_peers();
        peer.recv_from(&mut [0; MAX]).unwrap();
        peer.send_to(b"hi!", allocation.relayed).unwrap();
        assert_eq!(from_peers(&mut poll, &mut server).len(), 1);

        let usage = Usage {
            started_at: NOW,
            to_peers: crate::hooks::Counts {
                packets: 1,
                bytes: 5,
            },
            to_client: crate::hooks::Counts {
                packets: 1,
                bytes: 3,
            },
        };
        // Nothing is due before a minute has passed.
        server.expire(NOW + USAGE_EVERY - 1);
        assert_eq!(hooks.take(), []);
        server.expire(NOW + USAGE_EVERY);
        assert_eq!(
            hooks.take(),
            [Event::Usage {
                allocation: allocation.clone(),
                usage
            }]
        );

        let delete = authed(method::REFRESH, &client(), &nonce, |w| {
            w.add_attribute(LIFETIME, &lifetime(0)).unwrap();
        });
        assert_eq!(code(&mut server, &client(), &delete), 0);
        assert_eq!(
            hooks.take(),
            [Event::Ended {
                allocation,
                usage,
                reason: EndReason::Deleted
            }]
        );
    }

    #[test]
    fn expiry_and_closed_connections_end_allocations_once() {
        let hooks = Arc::new(Recorder::default());
        let (_poll, mut server, _, _) = allocate_with(&hooks);
        hooks.take();
        server.expire(NOW + 3600);
        server.expire(NOW + 3601);
        let ended: Vec<_> = hooks
            .take()
            .into_iter()
            .filter(|event| matches!(event, Event::Ended { .. }))
            .collect();
        assert!(matches!(
            ended.as_slice(),
            [Event::Ended {
                reason: EndReason::Expired,
                ..
            }]
        ));

        let (_poll, mut server, _, _) = allocate_with(&hooks);
        hooks.take();
        server.close_client(&tuple(), NOW);
        server.close_client(&tuple(), NOW);
        assert!(matches!(
            hooks.take().as_slice(),
            [Event::Ended {
                reason: EndReason::ConnectionClosed,
                ..
            }]
        ));
    }

    #[test]
    fn shutdown_ends_every_allocation() {
        let hooks = Arc::new(Recorder::default());
        let (_poll, mut server, _, _) = allocate_with(&hooks);
        let allocation = alice_allocation(&server);
        hooks.take();
        server.shutdown(NOW);
        assert_eq!(
            hooks.take(),
            [Event::Ended {
                allocation,
                usage: Usage {
                    started_at: NOW,
                    ..Usage::default()
                },
                reason: EndReason::Shutdown
            }]
        );
        assert_eq!(server.allocation_count(), 0);
        assert_eq!(server.relay_count(), 0);
    }

    #[test]
    fn a_refused_allocation_gets_its_error_and_no_events() {
        for (refusal, expected) in [
            (Refusal::QuotaReached, 486),
            (Refusal::Forbidden, 403),
            (Refusal::InsufficientCapacity, 508),
        ] {
            let hooks = Arc::new(Recorder {
                refuse: Some(refusal),
                ..Recorder::default()
            });
            let (_poll, mut server, _, status) = allocate_with(&hooks);
            assert_eq!(status, expected);
            assert_eq!(server.allocation_count(), 0);
            assert_eq!(server.relay_count(), 0);
            server.expire(NOW + 3600);
            assert_eq!(hooks.take(), []);
        }
    }

    #[test]
    fn behind_nat_clients_are_told_the_external_address() {
        let (_poll, mut server) = server_behind_nat();
        let (_, told) = allocate_as(&mut server, tuple());
        let bound = server.allocation(&tuple()).unwrap().relayed();
        assert_eq!(told.ip(), IpAddr::from(EXTERNAL));
        assert_eq!(bound.ip(), IpAddr::from([127, 0, 0, 1]));
        assert_eq!(told.port(), bound.port());
    }

    #[test]
    fn behind_nat_two_clients_reach_each_other_on_this_machine() {
        let (mut poll, mut server) = server_behind_nat();
        let (nonce_a, a) = allocate_as(&mut server, tuple());
        let (nonce_b, b) = allocate_as(&mut server, tuple_b());
        let alice = client();
        // Each names the other by the external address it was told.
        let permit = |nonce: &[u8], peer: SocketAddr| {
            authed(method::CREATE_PERMISSION, &alice, nonce, |w| {
                w.add_xor_address(XOR_PEER_ADDRESS, peer).unwrap();
            })
        };
        for (tuple, nonce, peer) in [(tuple(), &nonce_a, b), (tuple_b(), &nonce_b, a)] {
            let response = send_as(&mut server, tuple, &permit(nonce, peer));
            let class = Message::parse(&response).unwrap().message_type().class;
            assert_eq!(class, Class::SuccessResponse);
        }

        // A sends to B's external address: it must not leave the machine.
        let mut out = [0u8; MAX];
        assert!(
            server
                .handle(&send_indication(b, b"hi"), tuple(), NOW, &mut out)
                .is_none()
        );
        server.flush_to_peers();

        // It arrives on B's relay socket (slot 1), and B is told it came
        // from A's external address.
        let mut events = mio::Events::with_capacity(8);
        poll.poll(&mut events, Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let (mut batch, mut out) = (RecvBatch::new(), [0u8; MAX]);
        let mut delivered = Vec::new();
        server.relay_turn(1, NOW, &mut batch, &mut out, |packet, to| {
            delivered.push((packet.to_vec(), *to));
        });
        assert_eq!(delivered.len(), 1);
        let (packet, to) = &delivered[0];
        assert_eq!(to, &tuple_b());
        let indication = Message::parse(packet).unwrap();
        let from = indication.attribute(XOR_PEER_ADDRESS).unwrap();
        assert_eq!(
            decode_xor_address(from.value(), indication.transaction_id()),
            Ok(a)
        );
        assert_eq!(indication.attribute(DATA).unwrap().value(), b"hi");
    }

    /// An Allocate signed with `who`'s key, with `nonce`.
    fn allocate_signed(who: &Client, nonce: &[u8]) -> Vec<u8> {
        authed(method::ALLOCATE, who, nonce, |w| {
            w.add_attribute(
                REQUESTED_TRANSPORT,
                &turn::attribute::requested_transport(PROTOCOL_UDP),
            )
            .unwrap();
        })
    }

    #[test]
    fn metrics_count_responses_by_method_and_code() {
        use crate::stats::CODES;
        let column = |code| CODES.iter().position(|&c| c == code).unwrap();
        let (_poll, mut server, _) = with_allocation();
        let mut binding = [0u8; MAX];
        let binding = MessageWriter::new(
            &mut binding,
            MessageType::new(Method::BINDING, Class::Request),
            &[9; 12],
        )
        .unwrap()
        .finish()
        .to_vec();
        send(&mut server, &binding);

        let responses = server.stats().responses;
        assert_eq!(responses[0][column(200)], 1, "binding");
        assert_eq!(responses[1][column(401)], 1, "the challenge");
        assert_eq!(responses[1][column(200)], 1, "the allocation");
        assert_eq!(responses.iter().flatten().sum::<u64>(), 3);
        // A challenge is not a failure.
        assert_eq!(server.stats().auth_failures, [0; 4]);
    }

    #[test]
    fn metrics_count_each_kind_of_auth_failure() {
        let (_poll, mut server) = server();
        let nonce = challenge(&mut server);
        let alice = client();
        let nobody = Client {
            username: "nobody".to_owned(),
            key: [7; 16],
        };
        let wrong_key = Client {
            key: [7; 16],
            ..client()
        };
        // MESSAGE-INTEGRITY without the NONCE it needs.
        let mut incomplete = [0u8; MAX];
        let mut w = MessageWriter::new(
            &mut incomplete,
            MessageType::new(method::ALLOCATE, Class::Request),
            &ID,
        )
        .unwrap();
        w.add_attribute(AttributeType::USERNAME, alice.username.as_bytes())
            .unwrap();
        w.add_message_integrity(&alice.key).unwrap();
        let incomplete = w.finish().to_vec();

        for (request, cause) in [
            (allocate_signed(&nobody, &nonce), "no_key"),
            (allocate_signed(&wrong_key, &nonce), "wrong_key"),
            (allocate_signed(&alice, b"not a nonce"), "stale_nonce"),
            (incomplete, "bad_request"),
        ] {
            let before = server.stats().auth_failures;
            send(&mut server, &request);
            let after = server.stats().auth_failures;
            let counted: Vec<_> = crate::stats::AUTH_FAILURES
                .iter()
                .zip(after.iter().zip(before))
                .filter(|(_, (after, before))| **after != *before)
                .map(|(name, _)| *name)
                .collect();
            assert_eq!(counted, [cause]);
        }
    }

    #[test]
    fn metrics_count_allocations_their_ends_and_durations() {
        let (_poll, mut server, _) = with_allocation();
        let stats = server.stats();
        assert_eq!(stats.allocations_created, [[1, 0], [0, 0], [0, 0]]);
        assert_eq!(stats.allocations(), [[1, 0], [0, 0], [0, 0]]);

        // It lapses after 600 s; the tick at 601 s ends it.
        server.expire(NOW + 601);
        let stats = server.stats();
        assert_eq!(stats.allocations(), [[0; 2]; 3]);
        assert_eq!(stats.ended_by_reason, [1, 0, 0, 0, 0]);
        // 601 s falls in the 15-minute bucket.
        let bucket = crate::stats::DURATION_BUCKETS
            .iter()
            .position(|&bound| bound == 900)
            .unwrap();
        assert_eq!(stats.durations[bucket], 1);
        assert_eq!(stats.durations.iter().sum::<u64>(), 1);
        assert_eq!(stats.duration_seconds, 601);
    }

    #[test]
    fn metrics_tell_tls_from_tcp() {
        let (_poll, mut server) = server();
        let tls_listener: SocketAddr = "127.0.0.1:443".parse().unwrap();
        server.set_tls_listener(tls_listener);
        let tcp = FiveTuple {
            transport: Transport::Tcp,
            ..tuple()
        };
        let tls = FiveTuple {
            server: tls_listener,
            ..tuple_b()
        };
        let tls = FiveTuple {
            transport: Transport::Tcp,
            ..tls
        };
        allocate_as(&mut server, tcp);
        allocate_as(&mut server, tls);
        assert_eq!(server.stats().allocations(), [[0, 0], [1, 0], [1, 0]]);
    }

    #[test]
    fn metrics_count_relayed_bytes_both_ways() {
        let (mut poll, mut server, nonce) = with_allocation();
        let peer = peer();
        permit(&mut server, &nonce, peer.local_addr().unwrap());
        let mut out = [0u8; MAX];
        let indication = send_indication(peer.local_addr().unwrap(), b"hello");
        server.handle(&indication, tuple(), NOW, &mut out);
        server.flush_to_peers();
        peer.send_to(b"seven!!", relayed_of(&server)).unwrap();
        assert_eq!(from_peers(&mut poll, &mut server).len(), 1);

        let stats = server.stats();
        assert_eq!((stats.bytes_to_peers, stats.bytes_to_clients), (5, 7));
    }

    /// The LIFETIME in a success response.
    fn granted(response: &[u8]) -> u32 {
        let response = Message::parse(response).unwrap();
        decode_lifetime(response.attribute(LIFETIME).unwrap().value()).unwrap()
    }

    #[test]
    fn allocations_end_when_their_credentials_do() {
        let hooks = Arc::new(Recorder {
            credentials_expire: Some(NOW + 100),
            ..Recorder::default()
        });
        let (_poll, mut server) = server_with(Arc::clone(&hooks) as Arc<dyn Hooks>);
        let nonce = challenge(&mut server);
        let response = send(
            &mut server,
            &allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP)),
        );
        // Asked for nothing, so 600 s, but the credentials end in 100.
        assert_eq!(granted(&response), 100);
        let refresh = authed(method::REFRESH, &client(), &nonce, |w| {
            w.add_attribute(LIFETIME, &lifetime(3000)).unwrap();
        });
        assert_eq!(granted(&send(&mut server, &refresh)), 100);

        let ended = |hooks: &Recorder| -> Vec<Event> {
            hooks
                .take()
                .into_iter()
                .filter(|event| matches!(event, Event::Ended { .. }))
                .collect()
        };
        hooks.take();
        server.expire(NOW + 99);
        assert!(ended(&hooks).is_empty());
        server.expire(NOW + 100);
        assert!(matches!(
            ended(&hooks).as_slice(),
            [Event::Ended {
                reason: EndReason::CredentialExpired,
                ..
            }]
        ));
        assert_eq!(server.stats().ended_by_reason, [0, 0, 0, 0, 1]);
    }

    #[test]
    fn rest_credentials_expire_with_their_username() {
        // alice's username expires at NOW + 3600; at NOW + 3500 she can
        // have 100 s, not the 600 she would get otherwise.
        let (_poll, mut server) = server();
        let at = NOW + 3500;
        let challenge = server
            .handle(
                &allocate(&[1; 12], None, Some(PROTOCOL_UDP)),
                tuple(),
                at,
                &mut [0; MAX],
            )
            .unwrap()
            .to_vec();
        let challenge = Message::parse(&challenge).unwrap();
        let nonce = challenge
            .attribute(AttributeType::NONCE)
            .unwrap()
            .value()
            .to_vec();
        let mut out = [0u8; MAX];
        let response = server
            .handle(
                &allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP)),
                tuple(),
                at,
                &mut out,
            )
            .unwrap();
        assert_eq!(granted(response), 100);
    }

    #[test]
    fn expired_credentials_are_refused_whatever_the_hooks_say() {
        let hooks = Arc::new(Recorder {
            credentials_expire: Some(NOW),
            ..Recorder::default()
        });
        let (_poll, mut server) = server_with(Arc::clone(&hooks) as Arc<dyn Hooks>);
        let nonce = challenge(&mut server);
        let response = send(
            &mut server,
            &allocate(&ID, Some(&nonce), Some(PROTOCOL_UDP)),
        );
        assert_eq!(error_code_of(&Message::parse(&response).unwrap()), 401);
        assert_eq!(server.stats().auth_failures, [1, 0, 0, 0]);
        assert_eq!(server.allocation_count(), 0);
    }
}
