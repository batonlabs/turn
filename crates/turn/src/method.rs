//! TURN methods (RFC 8656, section 17).
//!
//! STUN only defines Binding; TURN adds these. Allocate, Refresh,
//! CreatePermission and ChannelBind are requests with responses. Send
//! and Data are indications only: one-way messages with no response.

use stun::Method;

/// Allocate (`0x003`): asks the server for a relayed transport address.
pub const ALLOCATE: Method = method(0x003);

/// Refresh (`0x004`): extends an allocation's lifetime, or deletes it
/// with a LIFETIME of 0.
pub const REFRESH: Method = method(0x004);

/// Send (`0x006`, indication): client to server, data to relay to a peer.
pub const SEND: Method = method(0x006);

/// Data (`0x007`, indication): server to client, data received from a peer.
pub const DATA: Method = method(0x007);

/// CreatePermission (`0x008`): lets peers at the given IP addresses send
/// to the relayed address.
pub const CREATE_PERMISSION: Method = method(0x008);

/// ChannelBind (`0x009`): binds a channel number to a peer, so data can
/// flow in compact ChannelData frames instead of Send and Data.
pub const CHANNEL_BIND: Method = method(0x009);

/// Builds a method constant; a value over 12 bits fails to compile.
const fn method(value: u16) -> Method {
    match Method::new(value) {
        Some(method) => method,
        None => panic!("TURN method does not fit in 12 bits"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stun::{Class, MessageType};

    #[test]
    fn methods_have_the_rfc_values() {
        let values = [
            ALLOCATE,
            REFRESH,
            SEND,
            DATA,
            CREATE_PERMISSION,
            CHANNEL_BIND,
        ]
        .map(Method::value);
        assert_eq!(values, [0x003, 0x004, 0x006, 0x007, 0x008, 0x009]);
    }

    #[test]
    fn allocate_request_is_0x0003_on_the_wire() {
        // RFC 8656 example (section 20): Allocate request 0x0003,
        // success 0x0103, error 0x0113.
        assert_eq!(MessageType::new(ALLOCATE, Class::Request).to_bits(), 0x0003);
        assert_eq!(
            MessageType::new(ALLOCATE, Class::SuccessResponse).to_bits(),
            0x0103
        );
        assert_eq!(
            MessageType::new(ALLOCATE, Class::ErrorResponse).to_bits(),
            0x0113
        );
        // Data indication: class bits 01.
        assert_eq!(MessageType::new(DATA, Class::Indication).to_bits(), 0x0017);
    }
}
