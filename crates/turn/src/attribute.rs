//! TURN attributes (RFC 8656, section 18).
//!
//! The types are [`AttributeType`] values from the `stun` crate. The
//! address attributes (XOR-PEER-ADDRESS, XOR-RELAYED-ADDRESS) use the
//! same encoding as XOR-MAPPED-ADDRESS, so [`stun::decode_xor_address`]
//! and [`stun::MessageWriter::add_xor_address`] handle them. The decoders
//! here cover the fixed-size attributes.

use core::fmt;

use stun::AttributeType;

use crate::{ChannelNumber, Channels};

/// CHANNEL-NUMBER (`0x000C`): channel number (2 bytes) then 2 reserved bytes.
pub const CHANNEL_NUMBER: AttributeType = AttributeType(0x000C);

/// LIFETIME (`0x000D`): seconds until the allocation expires, 32-bit.
pub const LIFETIME: AttributeType = AttributeType(0x000D);

/// XOR-PEER-ADDRESS (`0x0012`): a peer's address, as seen by the server.
pub const XOR_PEER_ADDRESS: AttributeType = AttributeType(0x0012);

/// DATA (`0x0013`): the application payload in Send and Data indications.
pub const DATA: AttributeType = AttributeType(0x0013);

/// XOR-RELAYED-ADDRESS (`0x0016`): the relayed address the server
/// allocated, sent in the Allocate success response.
pub const XOR_RELAYED_ADDRESS: AttributeType = AttributeType(0x0016);

/// REQUESTED-ADDRESS-FAMILY (`0x0017`): IPv4 or IPv6 relayed address.
pub const REQUESTED_ADDRESS_FAMILY: AttributeType = AttributeType(0x0017);

/// EVEN-PORT (`0x0018`): ask for an even relayed port (for RTP/RTCP pairs).
pub const EVEN_PORT: AttributeType = AttributeType(0x0018);

/// REQUESTED-TRANSPORT (`0x0019`): the relay protocol; only UDP (17) is
/// defined.
pub const REQUESTED_TRANSPORT: AttributeType = AttributeType(0x0019);

/// DONT-FRAGMENT (`0x001A`): set the DF bit on packets sent to the peer.
pub const DONT_FRAGMENT: AttributeType = AttributeType(0x001A);

/// RESERVATION-TOKEN (`0x0022`): claims a port reserved by EVEN-PORT.
pub const RESERVATION_TOKEN: AttributeType = AttributeType(0x0022);

/// ADDITIONAL-ADDRESS-FAMILY (`0x8000`): ask for an IPv6 relayed address
/// in addition to the IPv4 one.
pub const ADDITIONAL_ADDRESS_FAMILY: AttributeType = AttributeType(0x8000);

/// ADDRESS-ERROR-CODE (`0x8001`): why the additional address family
/// could not be allocated.
pub const ADDRESS_ERROR_CODE: AttributeType = AttributeType(0x8001);

/// ICMP (`0x8004`): an ICMP error from a peer, in a Data indication.
pub const ICMP: AttributeType = AttributeType(0x8004);

/// IP protocol number for UDP, the only REQUESTED-TRANSPORT value
/// RFC 8656 allows.
pub const PROTOCOL_UDP: u8 = 17;

/// Reads a LIFETIME value: seconds, big-endian.
///
/// # Errors
///
/// Returns [`TurnAttributeError::WrongLength`] if the value is not 4 bytes.
pub fn decode_lifetime(value: &[u8]) -> Result<u32, TurnAttributeError> {
    let bytes = fixed::<4>(LIFETIME, value)?;
    Ok(u32::from_be_bytes(*bytes))
}

/// The 4-byte LIFETIME value for `seconds`.
#[must_use]
pub const fn lifetime(seconds: u32) -> [u8; 4] {
    seconds.to_be_bytes()
}

/// Reads a CHANNEL-NUMBER value: the number in the first 2 bytes. The
/// last 2 are reserved and ignored.
///
/// Returns `Ok(None)` if the number is outside `0x4000` to `0x4FFF`,
/// which a ChannelBind must reject with 400 (Bad Request).
///
/// # Errors
///
/// Returns [`TurnAttributeError::WrongLength`] if the value is not 4 bytes.
pub fn decode_channel_number(value: &[u8]) -> Result<Option<ChannelNumber>, TurnAttributeError> {
    decode_channel_number_in(value, Channels::Rfc8656)
}

/// [`decode_channel_number`], accepting the channel numbers of
/// `channels`.
///
/// # Errors
///
/// As [`decode_channel_number`].
pub fn decode_channel_number_in(
    value: &[u8],
    channels: Channels,
) -> Result<Option<ChannelNumber>, TurnAttributeError> {
    let [high, low, ..] = fixed::<4>(CHANNEL_NUMBER, value)?;
    Ok(channels.number(u16::from_be_bytes([*high, *low])))
}

/// The 4-byte CHANNEL-NUMBER value for `channel`, reserved bytes zero.
#[must_use]
pub const fn channel_number(channel: ChannelNumber) -> [u8; 4] {
    let [high, low] = channel.value().to_be_bytes();
    [high, low, 0, 0]
}

/// Reads a REQUESTED-TRANSPORT value: the protocol number in the first
/// byte. The other 3 bytes are reserved and ignored.
///
/// # Errors
///
/// Returns [`TurnAttributeError::WrongLength`] if the value is not 4 bytes.
pub fn decode_requested_transport(value: &[u8]) -> Result<u8, TurnAttributeError> {
    let [protocol, ..] = fixed::<4>(REQUESTED_TRANSPORT, value)?;
    Ok(*protocol)
}

/// The 4-byte REQUESTED-TRANSPORT value for `protocol`, reserved bytes zero.
#[must_use]
pub const fn requested_transport(protocol: u8) -> [u8; 4] {
    [protocol, 0, 0, 0]
}

/// REQUESTED-ADDRESS-FAMILY value for IPv4 (RFC 8656, section 18.8).
pub const FAMILY_IPV4: u8 = 0x01;

/// REQUESTED-ADDRESS-FAMILY value for IPv6.
pub const FAMILY_IPV6: u8 = 0x02;

/// Reads a REQUESTED-ADDRESS-FAMILY value: the family in the first byte
/// ([`FAMILY_IPV4`] or [`FAMILY_IPV6`], though any byte is returned). The
/// other 3 bytes are reserved and ignored.
///
/// # Errors
///
/// Returns [`TurnAttributeError::WrongLength`] if the value is not 4 bytes.
pub fn decode_requested_address_family(value: &[u8]) -> Result<u8, TurnAttributeError> {
    let [family, ..] = fixed::<4>(REQUESTED_ADDRESS_FAMILY, value)?;
    Ok(*family)
}

/// The 4-byte REQUESTED-ADDRESS-FAMILY value for `family`, reserved bytes
/// zero.
#[must_use]
pub const fn requested_address_family(family: u8) -> [u8; 4] {
    [family, 0, 0, 0]
}

/// Checks that `value` is exactly `N` bytes.
fn fixed<const N: usize>(
    attr_type: AttributeType,
    value: &[u8],
) -> Result<&[u8; N], TurnAttributeError> {
    value
        .try_into()
        .map_err(|_| TurnAttributeError::WrongLength {
            attr_type,
            expected: N,
            actual: value.len(),
        })
}

/// Why a TURN attribute value could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnAttributeError {
    /// A fixed-size attribute has the wrong length.
    WrongLength {
        /// The attribute's type.
        attr_type: AttributeType,
        /// The length its definition requires.
        expected: usize,
        /// The length it had.
        actual: usize,
    },
}

impl fmt::Display for TurnAttributeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength {
                attr_type,
                expected,
                actual,
            } => write!(
                f,
                "attribute {:#06x} must be {expected} bytes, got {actual}",
                attr_type.0
            ),
        }
    }
}

impl std::error::Error for TurnAttributeError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetime_round_trips() {
        assert_eq!(lifetime(600), [0x00, 0x00, 0x02, 0x58]);
        assert_eq!(decode_lifetime(&lifetime(600)), Ok(600));
        assert_eq!(decode_lifetime(&lifetime(u32::MAX)), Ok(u32::MAX));
    }

    #[test]
    fn requested_transport_round_trips_and_ignores_reserved_bytes() {
        assert_eq!(requested_transport(PROTOCOL_UDP), [17, 0, 0, 0]);
        assert_eq!(decode_requested_transport(&[17, 0, 0, 0]), Ok(17));
        // Reserved bytes must be ignored on reception.
        assert_eq!(decode_requested_transport(&[17, 0xFF, 0xFF, 0xFF]), Ok(17));
    }

    #[test]
    fn requested_address_family_round_trips_and_ignores_reserved_bytes() {
        assert_eq!(requested_address_family(FAMILY_IPV4), [1, 0, 0, 0]);
        assert_eq!(requested_address_family(FAMILY_IPV6), [2, 0, 0, 0]);
        assert_eq!(
            decode_requested_address_family(&[2, 0xFF, 0xFF, 0xFF]),
            Ok(FAMILY_IPV6)
        );
        assert!(decode_requested_address_family(&[1, 0]).is_err());
    }

    #[test]
    fn channel_number_round_trips_and_checks_the_range() {
        let channel = ChannelNumber::new(0x4001).unwrap();
        assert_eq!(channel_number(channel), [0x40, 0x01, 0, 0]);
        assert_eq!(
            decode_channel_number(&[0x40, 0x01, 0xFF, 0xFF]),
            Ok(Some(channel))
        );
        assert_eq!(decode_channel_number(&[0x7F, 0xFF, 0, 0]), Ok(None));
        assert!(decode_channel_number(&[0x40, 0x01]).is_err());
    }

    #[test]
    fn fixed_size_attributes_reject_other_lengths() {
        assert_eq!(
            decode_lifetime(&[0, 0, 2]),
            Err(TurnAttributeError::WrongLength {
                attr_type: LIFETIME,
                expected: 4,
                actual: 3,
            })
        );
        assert!(decode_requested_transport(&[17, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn comprehension_bits_match_the_rfc() {
        // Everything below 0x8000 must be understood; the 0x8000 ones are optional.
        for t in [
            CHANNEL_NUMBER,
            LIFETIME,
            XOR_PEER_ADDRESS,
            DATA,
            XOR_RELAYED_ADDRESS,
            REQUESTED_ADDRESS_FAMILY,
            EVEN_PORT,
            REQUESTED_TRANSPORT,
            DONT_FRAGMENT,
            RESERVATION_TOKEN,
        ] {
            assert!(t.is_comprehension_required(), "{:#06x}", t.0);
        }
        for t in [ADDITIONAL_ADDRESS_FAMILY, ADDRESS_ERROR_CODE, ICMP] {
            assert!(!t.is_comprehension_required(), "{:#06x}", t.0);
        }
    }
}
