//! Walking the attributes in a STUN message body (RFC 8489, section 14).
//!
//! The body is a sequence of type-length-value (TLV) attributes:
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |         Type                  |            Length             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                         Value (variable)                ....
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! `Length` counts only the value bytes. The value is then padded with
//! 0 to 3 bytes so the next attribute starts on a 4-byte boundary. The
//! padding is not counted in `Length` but is counted in the message
//! length in the header. Receivers must ignore the padding's contents.

use core::fmt;
use core::iter::FusedIterator;

/// Size of an attribute's type and length fields, before the value.
const ATTRIBUTE_HEADER_LEN: usize = 4;

/// A 16-bit attribute type, such as XOR-MAPPED-ADDRESS.
///
/// Like [`Method`](crate::Method), this is an open set: constants for
/// known types are added as each attribute is implemented.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttributeType(pub u16);

impl AttributeType {
    /// USERNAME (`0x0006`): who is sending the request (UTF-8).
    pub const USERNAME: Self = Self(0x0006);

    /// UNKNOWN-ATTRIBUTES (`0x000A`): in a 420 error response, the
    /// comprehension-required types the server did not understand. See
    /// [`decode_unknown_attributes`](crate::decode_unknown_attributes).
    pub const UNKNOWN_ATTRIBUTES: Self = Self(0x000A);

    /// ERROR-CODE (`0x0009`): code and reason in an error response. See
    /// [`decode_error_code`](crate::decode_error_code).
    pub const ERROR_CODE: Self = Self(0x0009);

    /// REALM (`0x0014`): the server's credential domain, sent in a 401
    /// challenge and echoed back by the client (UTF-8).
    pub const REALM: Self = Self(0x0014);

    /// NONCE (`0x0015`): a server-chosen value the client must echo back,
    /// so old requests cannot be replayed.
    pub const NONCE: Self = Self(0x0015);

    /// XOR-MAPPED-ADDRESS (`0x0020`): the client's address as the server
    /// saw it. See [`decode_xor_address`](crate::decode_xor_address).
    pub const XOR_MAPPED_ADDRESS: Self = Self(0x0020);

    /// MESSAGE-INTEGRITY (`0x0008`): HMAC-SHA1 of the message, keyed by
    /// the password. See [`Message::verify_integrity`](crate::Message::verify_integrity).
    pub const MESSAGE_INTEGRITY: Self = Self(0x0008);

    /// SOFTWARE (`0x8022`): UTF-8 name and version of the sending agent.
    pub const SOFTWARE: Self = Self(0x8022);

    /// FINGERPRINT (`0x8028`): CRC-32 checksum, always the last attribute.
    /// See [`verify_fingerprint`](crate::verify_fingerprint).
    pub const FINGERPRINT: Self = Self(0x8028);

    /// Whether a receiver must understand this attribute.
    ///
    /// Types `0x0000..=0x7FFF` are comprehension-required: a request that
    /// carries one the receiver does not know must be rejected with a
    /// 420 (Unknown Attribute) error. Types `0x8000..=0xFFFF` are
    /// comprehension-optional and can be ignored.
    #[must_use]
    pub const fn is_comprehension_required(self) -> bool {
        self.0 < 0x8000
    }
}

/// One attribute, borrowed from the message body without copying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawAttribute<'a> {
    attr_type: AttributeType,
    value: &'a [u8],
    offset: usize,
}

impl<'a> RawAttribute<'a> {
    /// The attribute's type.
    #[must_use]
    pub fn attr_type(&self) -> AttributeType {
        self.attr_type
    }

    /// The value bytes, without padding.
    #[must_use]
    pub fn value(&self) -> &'a [u8] {
        self.value
    }

    /// Where this attribute starts (its type field), counted in bytes
    /// from the start of the message body.
    ///
    /// MESSAGE-INTEGRITY needs it: the HMAC covers every byte before
    /// the attribute.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }
}

/// Iterator over the attributes in a message body.
///
/// Each item is a [`RawAttribute`] or, if the bytes are malformed, an
/// [`AttributeError`]. After an error the iterator stops: once one
/// length is wrong, nothing after it can be trusted.
#[derive(Clone, Debug)]
pub struct Attributes<'a> {
    /// The bytes not yet read.
    rest: &'a [u8],
    /// How many bytes of the body have been read so far.
    offset: usize,
}

impl<'a> Attributes<'a> {
    /// Iterates over the attributes in `body`, the bytes after the
    /// 20-byte header.
    #[must_use]
    pub fn new(body: &'a [u8]) -> Self {
        Self {
            rest: body,
            offset: 0,
        }
    }

    fn read_next(&mut self) -> Result<RawAttribute<'a>, AttributeError> {
        let remaining = self.rest.len();

        let Some((header, after_header)) = self.rest.split_first_chunk::<ATTRIBUTE_HEADER_LEN>()
        else {
            return Err(AttributeError::TruncatedHeader { remaining });
        };
        let attr_type = AttributeType(u16::from_be_bytes([header[0], header[1]]));
        let length = u16::from_be_bytes([header[2], header[3]]);

        // Round the length up to the next multiple of 4 to include padding.
        let padded_len = (usize::from(length) + 3) & !3;

        let Some((value_and_padding, rest)) = after_header.split_at_checked(padded_len) else {
            return Err(AttributeError::TruncatedValue {
                attr_type,
                length,
                remaining,
            });
        };

        let offset = self.offset;
        self.offset += ATTRIBUTE_HEADER_LEN + padded_len;
        self.rest = rest;
        Ok(RawAttribute {
            attr_type,
            value: &value_and_padding[..usize::from(length)],
            offset,
        })
    }
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Result<RawAttribute<'a>, AttributeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let item = self.read_next();
        if item.is_err() {
            // Stop here: the next attribute's position depends on this one's
            // length, which we now know is wrong.
            self.rest = &[];
        }
        Some(item)
    }
}

impl FusedIterator for Attributes<'_> {}

/// Why the attributes in a message body could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttributeError {
    /// Fewer than 4 bytes were left, not enough for a type and length.
    TruncatedHeader {
        /// Bytes left in the body.
        remaining: usize,
    },
    /// The attribute's length, with padding, runs past the end of the body.
    TruncatedValue {
        /// The attribute's type.
        attr_type: AttributeType,
        /// The length it claims, without padding.
        length: u16,
        /// Bytes left in the body, including this attribute's type and length.
        remaining: usize,
    },
}

impl fmt::Display for AttributeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { remaining } => write!(
                f,
                "{remaining} bytes left, an attribute needs at least {ATTRIBUTE_HEADER_LEN}"
            ),
            Self::TruncatedValue {
                attr_type,
                length,
                remaining,
            } => write!(
                f,
                "attribute {:#06x} claims {length} bytes plus padding, only {remaining} bytes left",
                attr_type.0
            ),
        }
    }
}

impl std::error::Error for AttributeError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(body: &[u8]) -> Vec<Result<(u16, Vec<u8>), AttributeError>> {
        Attributes::new(body)
            .map(|item| item.map(|attr| (attr.attr_type().0, attr.value().to_vec())))
            .collect()
    }

    #[test]
    fn empty_body_has_no_attributes() {
        assert!(collect(&[]).is_empty());
    }

    #[test]
    fn reads_an_attribute_without_padding() {
        let body = [0x80, 0x22, 0x00, 0x04, b'a', b'b', b'c', b'd'];
        assert_eq!(collect(&body), vec![Ok((0x8022, b"abcd".to_vec()))]);
    }

    #[test]
    fn skips_padding() {
        // Length 5: one value byte spills into a second 4-byte word,
        // followed by 3 padding bytes. Then a second, zero-length attribute.
        let body = [
            0x80, 0x22, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0xFF, 0xFF, 0xFF, // padding
            0x00, 0x25, 0x00, 0x00,
        ];
        assert_eq!(
            collect(&body),
            vec![Ok((0x8022, b"hello".to_vec())), Ok((0x0025, vec![]))]
        );
    }

    #[test]
    fn records_each_attributes_offset() {
        let body = [
            0x80, 0x22, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0, 0, 0, // 12 bytes
            0x00, 0x25, 0x00, 0x00, // starts at 12
            0x00, 0x26, 0x00, 0x00, // starts at 16
        ];
        let offsets: Vec<usize> = Attributes::new(&body)
            .map(|attr| attr.unwrap().offset())
            .collect();
        assert_eq!(offsets, [0, 12, 16]);
    }

    #[test]
    fn rejects_a_truncated_header() {
        let body = [0x80, 0x22, 0x00];
        assert_eq!(
            collect(&body),
            vec![Err(AttributeError::TruncatedHeader { remaining: 3 })]
        );
    }

    #[test]
    fn rejects_a_value_longer_than_the_body() {
        let body = [0x80, 0x22, 0x00, 0x08, b'a', b'b', b'c', b'd'];
        assert_eq!(
            collect(&body),
            vec![Err(AttributeError::TruncatedValue {
                attr_type: AttributeType(0x8022),
                length: 8,
                remaining: 8,
            })]
        );
    }

    #[test]
    fn rejects_missing_padding() {
        // The value fits, but the 3 padding bytes after it are missing.
        let body = [0x80, 0x22, 0x00, 0x01, b'a'];
        assert_eq!(
            collect(&body),
            vec![Err(AttributeError::TruncatedValue {
                attr_type: AttributeType(0x8022),
                length: 1,
                remaining: 5,
            })]
        );
    }

    #[test]
    fn stops_after_an_error() {
        let mut attrs = Attributes::new(&[0x80, 0x22, 0x00, 0x40, 0, 0, 0, 0]);
        assert!(matches!(attrs.next(), Some(Err(_))));
        assert_eq!(attrs.next(), None);
        assert_eq!(attrs.next(), None);
    }

    #[test]
    fn comprehension_required_is_the_lower_half() {
        assert!(AttributeType(0x0001).is_comprehension_required());
        assert!(AttributeType(0x7FFF).is_comprehension_required());
        assert!(!AttributeType(0x8000).is_comprehension_required());
        assert!(!AttributeType(0x8028).is_comprehension_required());
    }
}
