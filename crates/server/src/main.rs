//! A STUN Binding server: answers "what is my public address?".
//!
//! For each valid Binding request it receives over UDP, it sends back a
//! Binding success response carrying the address and port the request
//! came from (XOR-MAPPED-ADDRESS). Anything else is dropped.
//!
//! Usage: `turn-server [listen-address]`, default `0.0.0.0:3478`.

use std::net::{SocketAddr, UdpSocket};

use stun::{AttributeType, Class, Message, MessageType, MessageWriter, Method};

/// Default STUN/TURN port (RFC 8489, section 18.6).
const DEFAULT_LISTEN: &str = "0.0.0.0:3478";

/// Sent in the SOFTWARE attribute of every response.
const SOFTWARE: &[u8] = concat!("batonlabs-turn ", env!("CARGO_PKG_VERSION")).as_bytes();

/// Largest datagram we accept. STUN messages that browsers send are a
/// few hundred bytes at most.
const MAX_DATAGRAM: usize = 2048;

const BINDING_REQUEST: MessageType = MessageType::new(Method::BINDING, Class::Request);
const BINDING_SUCCESS: MessageType = MessageType::new(Method::BINDING, Class::SuccessResponse);

fn main() -> std::io::Result<()> {
    let listen = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_LISTEN.to_owned());
    let socket = UdpSocket::bind(&listen)?;
    eprintln!("listening on udp {}", socket.local_addr()?);

    let mut request = [0u8; MAX_DATAGRAM];
    let mut response = [0u8; MAX_DATAGRAM];
    loop {
        let (len, from) = match socket.recv_from(&mut request) {
            Ok(received) => received,
            Err(err) => {
                eprintln!("recv error: {err}");
                continue;
            }
        };

        if let Some(reply) = handle(&request[..len], from, &mut response)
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
    use stun::decode_xor_address;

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
}
