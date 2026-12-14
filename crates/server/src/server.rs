//! Request handling: turns one request from a client into one response.
//!
//! The protocol decisions live in the `stun` and `turn` crates; this
//! module wires them together. Its only I/O is opening and closing
//! relay sockets through [`Relays`].

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use stun::{
    AttributeType, Authentication, Authenticator, Class, EncodeError, ErrorCode, Message,
    MessageType, MessageWriter, Method, Nonces, RestCredentials, TRANSACTION_ID_LEN,
    decode_xor_address,
};
use turn::attribute::{
    CHANNEL_NUMBER, DATA, LIFETIME, PROTOCOL_UDP, REQUESTED_TRANSPORT, TurnAttributeError,
    XOR_PEER_ADDRESS, XOR_RELAYED_ADDRESS, decode_channel_number, decode_lifetime,
    decode_requested_transport, lifetime,
};
use turn::{AllocationError, Allocations, FiveTuple, Lifetimes, Refreshed, error_code, method};

use crate::relay::Relays;

/// Sent in the SOFTWARE attribute of every response.
const SOFTWARE: &[u8] = concat!("batonlabs-turn ", env!("CARGO_PKG_VERSION")).as_bytes();

/// How long a nonce stays valid, in seconds.
const NONCE_LIFETIME: u64 = 3600;

/// Comprehension-required attributes this server understands. A request
/// with any other type below `0x8000` is rejected with 420.
///
/// EVEN-PORT, RESERVATION-TOKEN, REQUESTED-ADDRESS-FAMILY and
/// DONT-FRAGMENT are left out on purpose: they are not supported yet,
/// and RFC 8656 says to treat an unsupported DONT-FRAGMENT as unknown.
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
];

/// Settings that do not change while the server runs.
///
/// Not `Debug`: it holds the shared secret.
#[derive(Clone)]
pub struct Config {
    /// The REALM sent in challenges, part of every long-term key.
    pub realm: String,
    /// The secret shared with the app backend that issues TURN REST
    /// credentials.
    pub secret: Vec<u8>,
    /// The address relay sockets are bound on, and so the address
    /// clients and peers see in XOR-RELAYED-ADDRESS.
    pub relay_ip: IpAddr,
    /// Allocation lifetimes.
    pub lifetimes: Lifetimes,
}

/// Everything one event loop needs to answer requests.
///
/// Not `Debug`: it holds the shared secret and the nonce key, which must
/// never end up in a log.
pub struct Server {
    realm: String,
    relay_ip: IpAddr,
    auth: Authenticator,
    rest: RestCredentials,
    allocations: Allocations,
    relays: Relays,
}

impl Server {
    /// A server with no allocations. `nonce_secret` keys the nonces; it
    /// should be random and never leave the process.
    pub fn new(config: &Config, nonce_secret: &[u8], relays: Relays) -> Self {
        Self {
            realm: config.realm.clone(),
            relay_ip: config.relay_ip,
            auth: Authenticator::new(&config.realm, Nonces::new(nonce_secret, NONCE_LIFETIME)),
            rest: RestCredentials::new(&config.secret),
            allocations: Allocations::new(config.lifetimes),
            relays,
        }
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
        // Not STUN, or malformed: drop silently. Replying to garbage would
        // let anyone use us to send packets at a spoofed address.
        let request = Message::parse(datagram).ok()?;
        if request.message_type().class != Class::Request {
            return None;
        }
        // FINGERPRINT is optional, but if present it must be correct.
        if request.attribute(AttributeType::FINGERPRINT).is_some()
            && request.verify_fingerprint().is_err()
        {
            return None;
        }

        match request.message_type().method {
            Method::BINDING => binding(&request, tuple.client, out),
            method::ALLOCATE
            | method::REFRESH
            | method::CREATE_PERMISSION
            | method::CHANNEL_BIND => self.turn_request(&request, tuple, now, out),
            _ => None,
        }
    }

    /// Deletes allocations that expired at `now` and closes their relay
    /// sockets. Call it about once a second.
    pub fn expire(&mut self, now: u64) {
        for (_, allocation) in self.allocations.expire(now) {
            self.relays.close(allocation.relayed());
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
        let rest = &self.rest;
        let realm = self.realm.as_bytes();
        let (username, key) = match self.auth.authenticate(request, tuple.client, now, |user| {
            rest.key_for(user, realm, now)
        }) {
            Authentication::Authenticated { username, key } => (username, key),
            Authentication::Rejected(rejection) => {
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
            return self.allocate(request, tuple, username, now, &respond, out);
        }
        let Some(allocation) = self.allocations.get(&tuple) else {
            return respond.fail(out, error_code::ALLOCATION_MISMATCH, "Allocation Mismatch");
        };
        if allocation.username().as_bytes() != username {
            return respond.fail(out, error_code::WRONG_CREDENTIALS, "Wrong Credentials");
        }
        match request_method {
            method::REFRESH => self.refresh(request, tuple, now, &respond, out),
            method::CREATE_PERMISSION => self.create_permission(request, tuple, now, &respond, out),
            _ => self.channel_bind(request, tuple, now, &respond, out),
        }
    }

    /// Handles an Allocate request (RFC 8656, section 7.2).
    fn allocate<'out>(
        &mut self,
        request: &Message<'_>,
        tuple: FiveTuple,
        username: &[u8],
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
                return allocated(respond, out, relayed, tuple.client, remaining);
            }
            return respond.fail(out, error_code::ALLOCATION_MISMATCH, "Allocation Mismatch");
        }

        let Some(transport) = request.attribute(REQUESTED_TRANSPORT) else {
            return respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        };
        match decode_requested_transport(transport.value()) {
            Ok(PROTOCOL_UDP) => {}
            Ok(_) => {
                return respond.fail(
                    out,
                    error_code::UNSUPPORTED_TRANSPORT_PROTOCOL,
                    "Unsupported Transport Protocol",
                );
            }
            Err(_) => return respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request"),
        }
        let (Ok(requested), Ok(username)) =
            (requested_lifetime(request), core::str::from_utf8(username))
        else {
            return respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        };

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
        match self
            .allocations
            .create(tuple, relayed, username, id, requested, now)
        {
            Ok(allocation) => {
                let remaining = allocation.remaining(now);
                allocated(respond, out, relayed, tuple.client, remaining)
            }
            // Checked above, so this would be a bug: fail safely.
            Err(err) => {
                eprintln!("allocation for {} failed: {err}", tuple.client);
                self.relays.close(relayed);
                respond.fail(out, ErrorCode::SERVER_ERROR, "Server Error")
            }
        }
    }

    /// Handles a Refresh request (RFC 8656, section 8.2): extends the
    /// allocation, or deletes it if LIFETIME is 0.
    fn refresh<'out>(
        &mut self,
        request: &Message<'_>,
        tuple: FiveTuple,
        now: u64,
        respond: &Responder<'_>,
        out: &'out mut [u8],
    ) -> Option<&'out [u8]> {
        let Ok(requested) = requested_lifetime(request) else {
            return respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        };
        let seconds = match self.allocations.refresh(&tuple, requested, now) {
            Ok(Refreshed::Extended(seconds)) => seconds,
            Ok(Refreshed::Deleted(allocation)) => {
                self.relays.close(allocation.relayed());
                0
            }
            Err(_) => {
                return respond.fail(out, error_code::ALLOCATION_MISMATCH, "Allocation Mismatch");
            }
        };
        respond.ok(out, |w| w.add_attribute(LIFETIME, &lifetime(seconds)))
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
        let peers = peers.flatten().map(|peer| peer.ip());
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
            .map(|attr| decode_channel_number(attr.value()));
        let peer = request
            .attribute(XOR_PEER_ADDRESS)
            .map(|attr| decode_xor_address(attr.value(), id));
        // Both must be present and valid, and the channel in range.
        let (Some(Ok(Some(channel))), Some(Ok(peer))) = (channel, peer) else {
            return respond.fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        };
        if !peer_allowed(peer.ip(), self.relay_ip) {
            return respond.fail(out, error_code::FORBIDDEN, "Forbidden");
        }
        match self.allocations.bind_channel(&tuple, channel, peer, now) {
            Ok(()) => respond.ok(out, |_| Ok(())),
            Err(err) => fail_with(respond, out, err),
        }
    }

    /// The allocation on `tuple`, if any.
    #[cfg(test)]
    pub fn allocation(&self, tuple: &FiveTuple) -> Option<&turn::Allocation> {
        self.allocations.get(tuple)
    }

    /// How many allocations exist.
    #[cfg(test)]
    pub fn allocation_count(&self) -> usize {
        self.allocations.len()
    }

    /// How many relay sockets are open.
    #[cfg(test)]
    pub fn relay_count(&self) -> usize {
        self.relays.len()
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
    use stun::{decode_error_code, decode_unknown_attributes, decode_xor_address, long_term_key};
    use turn::Transport;

    const NOW: u64 = 1_800_000_000;
    const REALM: &str = "example.org";
    const SECRET: &[u8] = b"shared secret";
    const ID: [u8; 12] = [9; 12];
    const MAX: usize = 2048;

    fn server() -> (Poll, Server) {
        let poll = Poll::new().unwrap();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let relays = Relays::new(ip, poll.registry().try_clone().unwrap());
        let config = Config {
            realm: REALM.to_owned(),
            secret: SECRET.to_vec(),
            relay_ip: ip,
            lifetimes: Lifetimes::RFC,
        };
        (poll, Server::new(&config, b"nonce secret", relays))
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
}
