//! A STUN Binding server: answers "what is my public address?".
//!
//! For each valid Binding request it receives over UDP, it sends back a
//! Binding success response carrying the address and port the request
//! came from (XOR-MAPPED-ADDRESS). A request carrying a
//! comprehension-required attribute it does not know gets a 420 error
//! instead. Anything else is dropped.
//!
//! Usage: `turn-server [listen-address]`, default `0.0.0.0:3478`.
//!
//! I/O runs on a mio event loop (epoll on Linux, kqueue on macOS): one
//! thread waits for any registered socket to become readable, then
//! drains it. There is one socket for now; relay sockets come next.

use std::io::ErrorKind;
use std::net::SocketAddr;

use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token};

use stun::{AttributeType, Class, ErrorCode, Message, MessageType, MessageWriter, Method};

/// Default STUN/TURN port (RFC 8489, section 18.6).
const DEFAULT_LISTEN: &str = "0.0.0.0:3478";

/// Sent in the SOFTWARE attribute of every response.
const SOFTWARE: &[u8] = concat!("batonlabs-turn ", env!("CARGO_PKG_VERSION")).as_bytes();

/// Largest datagram we accept. STUN messages that browsers send are a
/// few hundred bytes at most.
const MAX_DATAGRAM: usize = 2048;

const BINDING_REQUEST: MessageType = MessageType::new(Method::BINDING, Class::Request);
const BINDING_SUCCESS: MessageType = MessageType::new(Method::BINDING, Class::SuccessResponse);
const BINDING_ERROR: MessageType = MessageType::new(Method::BINDING, Class::ErrorResponse);

/// Comprehension-required attributes this server understands. A request
/// with any other type below `0x8000` is rejected with 420.
const KNOWN_ATTRIBUTES: &[AttributeType] = &[
    AttributeType::USERNAME,
    AttributeType::MESSAGE_INTEGRITY,
    AttributeType::ERROR_CODE,
    AttributeType::UNKNOWN_ATTRIBUTES,
    AttributeType::REALM,
    AttributeType::NONCE,
    AttributeType::XOR_MAPPED_ADDRESS,
];

/// Identifies the listening socket in readiness events.
const LISTENER: Token = Token(0);

/// Most readiness events taken from the OS per wakeup.
const EVENTS_CAPACITY: usize = 1024;

fn main() -> std::io::Result<()> {
    let listen: SocketAddr = std::env::args()
        .nth(1)
        .as_deref()
        .unwrap_or(DEFAULT_LISTEN)
        .parse()
        .map_err(|err| std::io::Error::new(ErrorKind::InvalidInput, err))?;
    let mut socket = UdpSocket::bind(listen)?;
    eprintln!("listening on udp {}", socket.local_addr()?);

    let mut poll = Poll::new()?;
    poll.registry()
        .register(&mut socket, LISTENER, Interest::READABLE)?;
    let mut events = Events::with_capacity(EVENTS_CAPACITY);

    let mut request = [0u8; MAX_DATAGRAM];
    let mut response = [0u8; MAX_DATAGRAM];
    loop {
        // Sleep until at least one registered socket is readable.
        if let Err(err) = poll.poll(&mut events, None) {
            if err.kind() == ErrorKind::Interrupted {
                continue; // a signal woke us; just wait again
            }
            return Err(err);
        }
        for event in &events {
            if event.token() == LISTENER {
                drain(&socket, &mut request, &mut response);
            }
        }
    }
}

/// Answers every datagram waiting on `socket`.
///
/// mio's readiness is edge-triggered: we are told once that the socket
/// became readable, not again for each datagram. So keep reading until
/// the OS says `WouldBlock`, or the rest would wait for the next packet.
fn drain(socket: &UdpSocket, request: &mut [u8], response: &mut [u8]) {
    loop {
        let (len, from) = match socket.recv_from(request) {
            Ok(received) => received,
            Err(err) if err.kind() == ErrorKind::WouldBlock => return,
            Err(err) => {
                eprintln!("recv error: {err}");
                continue;
            }
        };

        // A non-blocking send can fail with WouldBlock if the send buffer
        // is full. The reply is dropped; over UDP the client retransmits.
        if let Some(reply) = handle(&request[..len], from, response)
            && let Err(err) = socket.send_to(reply, from)
        {
            eprintln!("send to {from} failed: {err}");
        }
    }
}

/// Builds the reply to one datagram, or returns `None` to drop it.
///
/// This does no I/O, so it can be tested without a socket.
fn handle<'out>(datagram: &[u8], from: SocketAddr, out: &'out mut [u8]) -> Option<&'out [u8]> {
    // Not STUN, or malformed: drop silently. Replying to garbage would let
    // anyone use us to send packets at a spoofed address.
    let request = Message::parse(datagram).ok()?;
    if request.message_type() != BINDING_REQUEST {
        return None;
    }
    // FINGERPRINT is optional, but if present it must be correct.
    if request.attribute(AttributeType::FINGERPRINT).is_some()
        && request.verify_fingerprint().is_err()
    {
        return None;
    }

    let unknown = request.unknown_attributes(KNOWN_ATTRIBUTES);
    if unknown.clone().next().is_some() {
        let mut writer = MessageWriter::new(out, BINDING_ERROR, request.transaction_id()).ok()?;
        writer
            .add_attribute(AttributeType::SOFTWARE, SOFTWARE)
            .ok()?;
        writer
            .add_error_code(ErrorCode::UNKNOWN_ATTRIBUTE, "Unknown Attribute")
            .ok()?;
        writer.add_unknown_attributes(unknown).ok()?;
        writer.add_fingerprint().ok()?;
        return Some(writer.finish());
    }

    let mut writer = MessageWriter::new(out, BINDING_SUCCESS, request.transaction_id()).ok()?;
    writer
        .add_attribute(AttributeType::SOFTWARE, SOFTWARE)
        .ok()?;
    writer
        .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, from)
        .ok()?;
    writer.add_fingerprint().ok()?;
    Some(writer.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use stun::{decode_error_code, decode_unknown_attributes, decode_xor_address};

    const TRANSACTION_ID: [u8; 12] = [9; 12];

    fn from() -> SocketAddr {
        "203.0.113.7:54321".parse().unwrap()
    }

    fn binding_request(buf: &mut [u8], with_fingerprint: bool) -> Vec<u8> {
        let mut writer = MessageWriter::new(buf, BINDING_REQUEST, &TRANSACTION_ID).unwrap();
        if with_fingerprint {
            writer.add_fingerprint().unwrap();
        }
        writer.finish().to_vec()
    }

    #[test]
    fn answers_a_binding_request_with_the_senders_address() {
        let mut buf = [0u8; 64];
        let request = binding_request(&mut buf, true);
        let mut out = [0u8; MAX_DATAGRAM];

        let reply = Message::parse(handle(&request, from(), &mut out).unwrap()).unwrap();
        assert_eq!(reply.message_type(), BINDING_SUCCESS);
        assert_eq!(reply.transaction_id(), &TRANSACTION_ID);
        assert_eq!(
            reply.attribute(AttributeType::SOFTWARE).unwrap().value(),
            SOFTWARE
        );
        let mapped = reply.attribute(AttributeType::XOR_MAPPED_ADDRESS).unwrap();
        assert_eq!(
            decode_xor_address(mapped.value(), reply.transaction_id()),
            Ok(from())
        );
        assert_eq!(reply.verify_fingerprint(), Ok(()));
    }

    #[test]
    fn answers_a_request_without_fingerprint() {
        let mut buf = [0u8; 64];
        let request = binding_request(&mut buf, false);
        let mut out = [0u8; MAX_DATAGRAM];
        assert!(handle(&request, from(), &mut out).is_some());
    }

    #[test]
    fn drops_a_bad_fingerprint() {
        let mut buf = [0u8; 64];
        let mut request = binding_request(&mut buf, true);
        let last = request.len() - 1;
        request[last] ^= 0x01;
        let mut out = [0u8; MAX_DATAGRAM];
        assert!(handle(&request, from(), &mut out).is_none());
    }

    #[test]
    fn drops_non_stun_and_non_requests() {
        let mut out = [0u8; MAX_DATAGRAM];
        // An RTP-looking packet.
        assert!(handle(&[0x80; 40], from(), &mut out).is_none());

        // A Binding success: responses are never answered.
        let mut buf = [0u8; 64];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        writer.add_fingerprint().unwrap();
        let success = writer.finish().to_vec();
        assert!(handle(&success, from(), &mut out).is_none());
    }

    #[test]
    fn rejects_unknown_comprehension_required_attributes_with_420() {
        let mut buf = [0u8; 128];
        let mut writer = MessageWriter::new(&mut buf, BINDING_REQUEST, &TRANSACTION_ID).unwrap();
        writer.add_attribute(AttributeType(0x0031), b"?").unwrap();
        writer.add_attribute(AttributeType(0x8031), b"?").unwrap(); // optional: ignored
        writer.add_attribute(AttributeType(0x0032), b"?").unwrap();
        writer.add_fingerprint().unwrap();
        let request = writer.finish().to_vec();
        let mut out = [0u8; MAX_DATAGRAM];

        let reply = Message::parse(handle(&request, from(), &mut out).unwrap()).unwrap();
        assert_eq!(reply.message_type(), BINDING_ERROR);
        assert_eq!(reply.transaction_id(), &TRANSACTION_ID);
        let error = reply.attribute(AttributeType::ERROR_CODE).unwrap();
        assert_eq!(
            decode_error_code(error.value()).unwrap().code,
            ErrorCode::UNKNOWN_ATTRIBUTE
        );
        let listed = reply.attribute(AttributeType::UNKNOWN_ATTRIBUTES).unwrap();
        let types: Vec<u16> = decode_unknown_attributes(listed.value())
            .unwrap()
            .map(|t| t.0)
            .collect();
        assert_eq!(types, [0x0031, 0x0032]);
        assert!(reply.attribute(AttributeType::XOR_MAPPED_ADDRESS).is_none());
        assert_eq!(reply.verify_fingerprint(), Ok(()));
    }

    #[test]
    fn ignores_unknown_comprehension_optional_attributes() {
        let mut buf = [0u8; 64];
        let mut writer = MessageWriter::new(&mut buf, BINDING_REQUEST, &TRANSACTION_ID).unwrap();
        writer.add_attribute(AttributeType(0x8031), b"?").unwrap();
        let request = writer.finish().to_vec();
        let mut out = [0u8; MAX_DATAGRAM];

        let reply = Message::parse(handle(&request, from(), &mut out).unwrap()).unwrap();
        assert_eq!(reply.message_type(), BINDING_SUCCESS);
    }
}
