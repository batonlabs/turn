//! Request handling: turns one request from a client into one response.
//!
//! The protocol decisions live in the `stun` and `turn` crates; this
//! module wires them together. Its only I/O is opening and closing
//! relay sockets through [`Relays`].

use std::net::{IpAddr, SocketAddr};

use stun::{
    AttributeType, Authentication, Authenticator, Class, EncodeError, ErrorCode, Message,
    MessageType, MessageWriter, Method, Nonces, RestCredentials, TRANSACTION_ID_LEN,
};
use turn::attribute::{
    CHANNEL_NUMBER, DATA, LIFETIME, PROTOCOL_UDP, REQUESTED_TRANSPORT, XOR_PEER_ADDRESS,
    XOR_RELAYED_ADDRESS, decode_lifetime, decode_requested_transport, lifetime,
};
use turn::{Allocations, FiveTuple, Lifetimes, error_code, method};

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
#[derive(Clone, Debug)]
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
            method::ALLOCATE => self.allocate(&request, tuple, now, out),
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

    /// Handles an Allocate request (RFC 8656, section 7.2).
    fn allocate<'out>(
        &mut self,
        request: &Message<'_>,
        tuple: FiveTuple,
        now: u64,
        out: &'out mut [u8],
    ) -> Option<&'out [u8]> {
        let id = request.transaction_id();
        let rest = &self.rest;
        let realm = self.realm.as_bytes();
        let (username, key) = match self.auth.authenticate(request, tuple.client, now, |user| {
            rest.key_for(user, realm, now)
        }) {
            Authentication::Authenticated { username, key } => (username, key),
            Authentication::Rejected(rejection) => {
                // No MESSAGE-INTEGRITY: the client has not proved who it is.
                return reply(out, error(method::ALLOCATE), id, None, |w| {
                    self.auth.write_rejection(w, rejection, tuple.client, now)
                });
            }
        };
        // From here the client is authenticated, so every response carries
        // MESSAGE-INTEGRITY keyed with its key.
        let fail = |out, code, reason| {
            reply(out, error(method::ALLOCATE), id, Some(&key), |w| {
                w.add_error_code(code, reason)
            })
        };

        let unknown = request.unknown_attributes(KNOWN_ATTRIBUTES);
        if unknown.clone().next().is_some() {
            return reply(out, error(method::ALLOCATE), id, Some(&key), |w| {
                w.add_error_code(ErrorCode::UNKNOWN_ATTRIBUTE, "Unknown Attribute")?;
                w.add_unknown_attributes(unknown)
            });
        }

        if let Some(existing) = self.allocations.get(&tuple) {
            // The same transaction again: our success response was lost, so
            // send it again. Anything else on this 5-tuple is a mismatch.
            if existing.transaction_id() == id {
                let (relayed, remaining) = (existing.relayed(), existing.remaining(now));
                return allocate_success(out, id, &key, relayed, tuple.client, remaining);
            }
            return fail(out, error_code::ALLOCATION_MISMATCH, "Allocation Mismatch");
        }

        let Some(transport) = request.attribute(REQUESTED_TRANSPORT) else {
            return fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        };
        match decode_requested_transport(transport.value()) {
            Ok(PROTOCOL_UDP) => {}
            Ok(_) => {
                return fail(
                    out,
                    error_code::UNSUPPORTED_TRANSPORT_PROTOCOL,
                    "Unsupported Transport Protocol",
                );
            }
            Err(_) => return fail(out, ErrorCode::BAD_REQUEST, "Bad Request"),
        }
        let requested = match request
            .attribute(LIFETIME)
            .map(|a| decode_lifetime(a.value()))
        {
            None => None,
            Some(Ok(seconds)) => Some(seconds),
            Some(Err(_)) => return fail(out, ErrorCode::BAD_REQUEST, "Bad Request"),
        };
        let Ok(username) = core::str::from_utf8(username) else {
            return fail(out, ErrorCode::BAD_REQUEST, "Bad Request");
        };

        let relayed = match self.relays.open() {
            Ok(relayed) => relayed,
            Err(err) => {
                eprintln!("no relay socket for {}: {err}", tuple.client);
                return fail(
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
                allocate_success(out, id, &key, relayed, tuple.client, remaining)
            }
            // Checked above, so this would be a bug: fail safely.
            Err(err) => {
                eprintln!("allocation for {} failed: {err}", tuple.client);
                self.relays.close(relayed);
                fail(out, ErrorCode::SERVER_ERROR, "Server Error")
            }
        }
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
fn allocate_success<'out>(
    out: &'out mut [u8],
    id: &[u8; TRANSACTION_ID_LEN],
    key: &[u8],
    relayed: SocketAddr,
    client: SocketAddr,
    remaining: u32,
) -> Option<&'out [u8]> {
    reply(out, success(method::ALLOCATE), id, Some(key), |w| {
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
}
