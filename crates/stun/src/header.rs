//! The 20-byte header that starts every STUN message (RFC 8489, section 5).
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |0 0|     STUN Message Type     |         Message Length        |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                         Magic Cookie                          |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                                                               |
//! |                     Transaction ID (96 bits)                  |
//! |                                                               |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! All fields are big-endian (network byte order).

use core::fmt;

use crate::MessageType;

/// Size of the STUN header in bytes.
pub const HEADER_LEN: usize = 20;

/// Fixed value in bytes 4..8 of every STUN message (RFC 8489, section 5).
///
/// It lets a receiver tell STUN apart from other protocols sharing the
/// same port, and it is mixed into XOR-MAPPED-ADDRESS.
pub const MAGIC_COOKIE: u32 = 0x2112_A442;

/// Size of the transaction ID in bytes (96 bits).
pub const TRANSACTION_ID_LEN: usize = 12;

/// A read-only view of a STUN header, borrowed from the input buffer.
///
/// Creating one with [`Header::parse`] checks everything that can be
/// checked from these 20 bytes alone. It does not check that the
/// buffer holds the full message body; that happens when the whole
/// message is parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    bytes: &'a [u8; HEADER_LEN],
}

impl<'a> Header<'a> {
    /// Reads and validates the header at the start of `buf`.
    ///
    /// Bytes after the first 20 are ignored.
    ///
    /// # Errors
    ///
    /// Returns a [`HeaderError`] if `buf` is shorter than 20 bytes, the
    /// two most significant bits are not zero, the magic cookie is
    /// wrong, or the message length is not a multiple of 4.
    pub fn parse(buf: &'a [u8]) -> Result<Self, HeaderError> {
        let Some(bytes) = buf.first_chunk::<HEADER_LEN>() else {
            return Err(HeaderError::TooShort { len: buf.len() });
        };

        // The first two bits of a STUN message are always 0. RTP, RTCP and
        // DTLS records start with different bits, which is how a server
        // separates them on one port (RFC 7983).
        if bytes[0] & 0b1100_0000 != 0 {
            return Err(HeaderError::NotStun);
        }

        let cookie = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if cookie != MAGIC_COOKIE {
            return Err(HeaderError::BadMagicCookie(cookie));
        }

        // Every attribute is padded to a 4-byte boundary, so the body
        // length is always a multiple of 4.
        let length = u16::from_be_bytes([bytes[2], bytes[3]]);
        if length % 4 != 0 {
            return Err(HeaderError::LengthNotAligned(length));
        }

        Ok(Self { bytes })
    }

    /// The message type: which method, and which class.
    #[must_use]
    pub fn message_type(&self) -> MessageType {
        MessageType::from_bits(u16::from_be_bytes([self.bytes[0], self.bytes[1]]))
    }

    /// Length of the message body in bytes, excluding this 20-byte header.
    #[must_use]
    pub fn message_length(&self) -> u16 {
        u16::from_be_bytes([self.bytes[2], self.bytes[3]])
    }

    /// The 96-bit transaction ID that pairs a response with its request.
    #[must_use]
    pub fn transaction_id(&self) -> &'a [u8; TRANSACTION_ID_LEN] {
        // Skip type (2), length (2) and cookie (4); the remaining 12 bytes
        // are the transaction ID. The array pattern makes the size a
        // compile-time fact, so this cannot panic.
        let [_, _, _, _, _, _, _, _, transaction_id @ ..] = self.bytes;
        transaction_id
    }
}

/// Why a buffer does not start with a valid STUN header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    /// The buffer is shorter than the 20-byte header.
    TooShort {
        /// Length of the buffer that was given.
        len: usize,
    },
    /// The two most significant bits are not zero, so this is not STUN.
    NotStun,
    /// Bytes 4..8 are not the magic cookie `0x2112A442`.
    BadMagicCookie(u32),
    /// The message length is not a multiple of 4.
    LengthNotAligned(u16),
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => {
                write!(f, "buffer is {len} bytes, a STUN header needs {HEADER_LEN}")
            }
            Self::NotStun => f.write_str("the first two bits are not zero, not a STUN message"),
            Self::BadMagicCookie(cookie) => {
                write!(
                    f,
                    "magic cookie is {cookie:#010x}, expected {MAGIC_COOKIE:#010x}"
                )
            }
            Self::LengthNotAligned(length) => {
                write!(f, "message length {length} is not a multiple of 4")
            }
        }
    }
}

impl std::error::Error for HeaderError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Class, Method};

    /// A Binding request header with an empty body.
    const BINDING_REQUEST: [u8; HEADER_LEN] = [
        0x00, 0x01, // message type: Binding request
        0x00, 0x00, // message length: 0
        0x21, 0x12, 0xA4, 0x42, // magic cookie
        // transaction ID
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
    ];

    #[test]
    fn parses_a_valid_header() {
        let header = Header::parse(&BINDING_REQUEST).unwrap();
        assert_eq!(
            header.message_type(),
            MessageType::new(Method::BINDING, Class::Request)
        );
        assert_eq!(header.message_length(), 0);
        assert_eq!(
            header.transaction_id(),
            &[
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C
            ]
        );
    }

    #[test]
    fn ignores_bytes_after_the_header() {
        let mut buf = BINDING_REQUEST.to_vec();
        buf[3] = 8; // body length 8
        buf.extend_from_slice(&[0; 8]);
        let header = Header::parse(&buf).unwrap();
        assert_eq!(header.message_length(), 8);
    }

    #[test]
    fn rejects_a_short_buffer() {
        assert_eq!(
            Header::parse(&BINDING_REQUEST[..19]),
            Err(HeaderError::TooShort { len: 19 })
        );
        assert_eq!(Header::parse(&[]), Err(HeaderError::TooShort { len: 0 }));
    }

    #[test]
    fn rejects_non_zero_leading_bits() {
        // 0x80 is how an RTP packet (version 2) starts.
        for first in [0x40, 0x80, 0xC0] {
            let mut buf = BINDING_REQUEST;
            buf[0] = first;
            assert_eq!(Header::parse(&buf), Err(HeaderError::NotStun));
        }
    }

    #[test]
    fn rejects_a_wrong_magic_cookie() {
        let mut buf = BINDING_REQUEST;
        buf[7] = 0x43;
        assert_eq!(
            Header::parse(&buf),
            Err(HeaderError::BadMagicCookie(0x2112_A443))
        );
    }

    #[test]
    fn rejects_an_unaligned_length() {
        let mut buf = BINDING_REQUEST;
        buf[3] = 6;
        assert_eq!(Header::parse(&buf), Err(HeaderError::LengthNotAligned(6)));
    }
}
