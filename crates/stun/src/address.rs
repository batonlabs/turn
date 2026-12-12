//! XOR-MAPPED-ADDRESS (RFC 8489, section 14.2).
//!
//! A Binding response tells the client which IP address and port the
//! server saw its request come from. The value looks like this:
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |0 0 0 0 0 0 0 0|    Family     |         X-Port                |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                X-Address (32 bits or 128 bits)                |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! The port and address are XOR-ed with the magic cookie (and, for
//! IPv6, the transaction ID) before they are sent. Some NATs rewrite any
//! 4 bytes in a packet that match their public IP address; the XOR
//! hides the address from them so it arrives unchanged.
//!
//! TURN's XOR-PEER-ADDRESS and XOR-RELAYED-ADDRESS use the same format.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{MAGIC_COOKIE, TRANSACTION_ID_LEN};

/// Family value for IPv4.
const FAMILY_IPV4: u8 = 0x01;
/// Family value for IPv6.
const FAMILY_IPV6: u8 = 0x02;
/// Bytes before the address: reserved (1), family (1), port (2).
const ADDRESS_HEADER_LEN: usize = 4;

/// Applies (or removes) the XOR that STUN puts on an address.
///
/// XOR undoes itself: `xor_address(xor_address(a, id), id) == a`. So
/// the same function turns a real address into the value on the wire,
/// and the value on the wire back into the real address.
///
/// - Port: XOR-ed with the top 16 bits of the magic cookie, `0x2112`.
/// - IPv4: XOR-ed with the magic cookie.
/// - IPv6: XOR-ed with the magic cookie followed by the transaction ID.
#[must_use]
pub fn xor_address(addr: SocketAddr, transaction_id: &[u8; TRANSACTION_ID_LEN]) -> SocketAddr {
    let cookie = MAGIC_COOKIE.to_be_bytes();
    let port = addr.port() ^ u16::from_be_bytes([cookie[0], cookie[1]]);

    let ip = match addr.ip() {
        IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(u32::from(ip) ^ MAGIC_COOKIE)),
        IpAddr::V6(ip) => {
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&cookie);
            key[4..].copy_from_slice(transaction_id);
            IpAddr::V6(Ipv6Addr::from(u128::from(ip) ^ u128::from_be_bytes(key)))
        }
    };

    SocketAddr::new(ip, port)
}

/// Reads an XOR-MAPPED-ADDRESS value and returns the real address.
///
/// `value` is the attribute's value (from
/// [`RawAttribute::value`](crate::RawAttribute::value)) and
/// `transaction_id` comes from the same message's header.
///
/// # Errors
///
/// Returns an [`AddressError`] if the family is not IPv4 or IPv6, or
/// the value's length does not match its family.
pub fn decode_xor_address(
    value: &[u8],
    transaction_id: &[u8; TRANSACTION_ID_LEN],
) -> Result<SocketAddr, AddressError> {
    let Some((&[_reserved, family, port_hi, port_lo], address)) =
        value.split_first_chunk::<ADDRESS_HEADER_LEN>()
    else {
        return Err(AddressError::TooShort { len: value.len() });
    };

    // RFC 8489 says the reserved byte must be ignored by receivers.
    let ip = match family {
        FAMILY_IPV4 => {
            let octets: [u8; 4] = address.try_into().map_err(|_| AddressError::WrongLength {
                family,
                len: value.len(),
            })?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        FAMILY_IPV6 => {
            let octets: [u8; 16] = address.try_into().map_err(|_| AddressError::WrongLength {
                family,
                len: value.len(),
            })?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        other => return Err(AddressError::UnknownFamily(other)),
    };

    let on_the_wire = SocketAddr::new(ip, u16::from_be_bytes([port_hi, port_lo]));
    Ok(xor_address(on_the_wire, transaction_id))
}

/// Why an address attribute could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressError {
    /// The value is shorter than the 4 bytes before the address.
    TooShort {
        /// Length of the value.
        len: usize,
    },
    /// The family is neither IPv4 (`0x01`) nor IPv6 (`0x02`).
    UnknownFamily(u8),
    /// The value's length does not fit its family: IPv4 needs 8 bytes,
    /// IPv6 needs 20.
    WrongLength {
        /// The family byte.
        family: u8,
        /// Length of the value.
        len: usize,
    },
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => write!(
                f,
                "address value is {len} bytes, needs at least {ADDRESS_HEADER_LEN}"
            ),
            Self::UnknownFamily(family) => write!(f, "unknown address family {family:#04x}"),
            Self::WrongLength { family, len } => {
                write!(
                    f,
                    "address value is {len} bytes, wrong for family {family:#04x}"
                )
            }
        }
    }
}

impl std::error::Error for AddressError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Transaction ID used by the RFC 5769 sample messages.
    const TRANSACTION_ID: [u8; 12] = [
        0xB7, 0xE7, 0xA7, 0x01, 0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE,
    ];

    #[test]
    fn decodes_ipv4() {
        // 192.0.2.1:32853, as in RFC 5769 section 2.2.
        // Port 0x8055 ^ 0x2112 = 0xA147. Address c0.00.02.01 ^ 21.12.a4.42 = e1.12.a6.43.
        let value = [0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43];
        assert_eq!(
            decode_xor_address(&value, &TRANSACTION_ID),
            Ok("192.0.2.1:32853".parse().unwrap())
        );
    }

    #[test]
    fn decodes_ipv6() {
        // [2001:db8:1234:5678:11:2233:4455:6677]:32853, as in RFC 5769 section 2.3.
        // The address is XOR-ed with the cookie followed by the transaction ID.
        let value = [
            0x00, 0x02, 0xA1, 0x47, // reserved, family, X-Port
            0x01, 0x13, 0xA9, 0xFA, 0xA5, 0xD3, 0xF1, 0x79, // X-Address
            0xBC, 0x25, 0xF4, 0xB5, 0xBE, 0xD2, 0xB9, 0xD9,
        ];
        assert_eq!(
            decode_xor_address(&value, &TRANSACTION_ID),
            Ok("[2001:db8:1234:5678:11:2233:4455:6677]:32853"
                .parse()
                .unwrap())
        );
    }

    #[test]
    fn xor_undoes_itself() {
        for addr in ["203.0.113.7:3478", "[2001:db8::1]:49152"] {
            let addr: SocketAddr = addr.parse().unwrap();
            let on_the_wire = xor_address(addr, &TRANSACTION_ID);
            assert_ne!(on_the_wire, addr);
            assert_eq!(xor_address(on_the_wire, &TRANSACTION_ID), addr);
        }
    }

    #[test]
    fn ignores_the_reserved_byte() {
        let value = [0xFF, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43];
        assert_eq!(
            decode_xor_address(&value, &TRANSACTION_ID),
            Ok("192.0.2.1:32853".parse().unwrap())
        );
    }

    #[test]
    fn rejects_a_short_value() {
        assert_eq!(
            decode_xor_address(&[0x00, 0x01, 0xA1], &TRANSACTION_ID),
            Err(AddressError::TooShort { len: 3 })
        );
    }

    #[test]
    fn rejects_an_unknown_family() {
        let value = [0x00, 0x03, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43];
        assert_eq!(
            decode_xor_address(&value, &TRANSACTION_ID),
            Err(AddressError::UnknownFamily(0x03))
        );
    }

    #[test]
    fn rejects_a_length_that_does_not_match_the_family() {
        // Family says IPv4 but there are 16 address bytes.
        let mut value = vec![0x00, 0x01, 0xA1, 0x47];
        value.extend_from_slice(&[0; 16]);
        assert_eq!(
            decode_xor_address(&value, &TRANSACTION_ID),
            Err(AddressError::WrongLength {
                family: 0x01,
                len: 20
            })
        );
    }
}
