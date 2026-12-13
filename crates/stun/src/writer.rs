//! Writing a STUN message into a buffer the caller owns.
//!
//! [`MessageWriter`] writes the 20-byte header first, then appends
//! attributes one at a time. After each attribute it updates the
//! message length in the header, so the bytes written so far are always
//! a complete, valid message. Nothing is allocated.

use core::fmt;
use core::net::{IpAddr, SocketAddr};

use crate::{
    AttributeType, ErrorCode, HEADER_LEN, MAGIC_COOKIE, MessageType, TRANSACTION_ID_LEN,
    error_code::{ERROR_CODE_HEADER_LEN, MAX_REASON_LEN},
    fingerprint,
    integrity::message_integrity,
    xor_address,
};

/// Size of an attribute's type and length fields.
const ATTRIBUTE_HEADER_LEN: usize = 4;

/// Builds a STUN message in a caller-provided buffer.
///
/// ```
/// use stun::{AttributeType, Class, MessageType, MessageWriter, Method};
///
/// let mut buf = [0u8; 64];
/// let transaction_id = [7u8; 12];
/// let binding_success = MessageType::new(Method::BINDING, Class::SuccessResponse);
///
/// let mut writer = MessageWriter::new(&mut buf, binding_success, &transaction_id)?;
/// writer.add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, "192.0.2.1:32853".parse()?)?;
/// let message: &[u8] = writer.finish();
/// assert_eq!(message.len(), 20 + 12);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct MessageWriter<'a> {
    buf: &'a mut [u8],
    /// Bytes written so far, header included.
    len: usize,
    transaction_id: [u8; TRANSACTION_ID_LEN],
    /// Set once MESSAGE-INTEGRITY is added; only FINGERPRINT may follow.
    has_integrity: bool,
    /// Set once FINGERPRINT is added; it must be the last attribute.
    has_fingerprint: bool,
}

impl<'a> MessageWriter<'a> {
    /// Writes the header for a message with an empty body.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::BufferTooSmall`] if `buf` is shorter than
    /// the 20-byte header.
    pub fn new(
        buf: &'a mut [u8],
        message_type: MessageType,
        transaction_id: &[u8; TRANSACTION_ID_LEN],
    ) -> Result<Self, EncodeError> {
        let available = buf.len();
        let Some(header) = buf.first_chunk_mut::<HEADER_LEN>() else {
            return Err(EncodeError::BufferTooSmall {
                needed: HEADER_LEN,
                available,
            });
        };

        header[0..2].copy_from_slice(&message_type.to_bits().to_be_bytes());
        header[2..4].copy_from_slice(&0u16.to_be_bytes()); // body length, updated as attributes are added
        header[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        header[8..20].copy_from_slice(transaction_id);

        Ok(Self {
            buf,
            len: HEADER_LEN,
            transaction_id: *transaction_id,
            has_integrity: false,
            has_fingerprint: false,
        })
    }

    /// Appends an attribute with the given value, plus zero padding up
    /// to a 4-byte boundary.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if the value is longer than 65535
    /// bytes, the message would grow past the 65535-byte body limit, or
    /// the buffer has no room. On error nothing is written.
    pub fn add_attribute(
        &mut self,
        attr_type: AttributeType,
        value: &[u8],
    ) -> Result<(), EncodeError> {
        let length = u16::try_from(value.len())
            .map_err(|_| EncodeError::ValueTooLong { len: value.len() })?;
        let slot = self.reserve(attr_type, length)?;
        slot[..value.len()].copy_from_slice(value);
        Ok(())
    }

    /// Appends an address attribute such as XOR-MAPPED-ADDRESS, applying
    /// the XOR with this message's transaction ID.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::BufferTooSmall`] if the buffer has no room.
    /// On error nothing is written.
    pub fn add_xor_address(
        &mut self,
        attr_type: AttributeType,
        addr: SocketAddr,
    ) -> Result<(), EncodeError> {
        let on_the_wire = xor_address(addr, &self.transaction_id);
        let (family, length): (u8, u16) = match on_the_wire.ip() {
            IpAddr::V4(_) => (0x01, 8),
            IpAddr::V6(_) => (0x02, 20),
        };

        let slot = self.reserve(attr_type, length)?;
        slot[0] = 0; // reserved
        slot[1] = family;
        slot[2..4].copy_from_slice(&on_the_wire.port().to_be_bytes());
        match on_the_wire.ip() {
            IpAddr::V4(ip) => slot[4..8].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => slot[4..20].copy_from_slice(&ip.octets()),
        }
        Ok(())
    }

    /// Appends ERROR-CODE with a code and a reason phrase, such as
    /// 401 "Unauthorized".
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if the reason is longer than 763 bytes
    /// or the buffer has no room. On error nothing is written.
    pub fn add_error_code(&mut self, code: ErrorCode, reason: &str) -> Result<(), EncodeError> {
        if reason.len() > MAX_REASON_LEN {
            return Err(EncodeError::ValueTooLong {
                len: ERROR_CODE_HEADER_LEN + reason.len(),
            });
        }
        // At most 4 + 763 bytes, which fits in a u16.
        let length = u16::try_from(ERROR_CODE_HEADER_LEN + reason.len()).unwrap_or(u16::MAX);
        let slot = self.reserve(AttributeType::ERROR_CODE, length)?;
        slot[..ERROR_CODE_HEADER_LEN].copy_from_slice(&code.to_bytes());
        slot[ERROR_CODE_HEADER_LEN..].copy_from_slice(reason.as_bytes());
        Ok(())
    }

    /// Appends UNKNOWN-ATTRIBUTES: each type as 2 bytes, big-endian,
    /// padded with zeros to a 4-byte boundary like any other value.
    ///
    /// Takes an iterator it can walk twice (once to count, once to
    /// write), so nothing needs to be collected first, for example
    /// [`Message::unknown_attributes`](crate::Message::unknown_attributes).
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if there are more than 32767 types or
    /// the buffer has no room. On error nothing is written.
    pub fn add_unknown_attributes<I>(&mut self, types: I) -> Result<(), EncodeError>
    where
        I: IntoIterator<Item = AttributeType>,
        I::IntoIter: Clone,
    {
        let types = types.into_iter();
        let len = types.clone().count() * 2;
        let length = u16::try_from(len).map_err(|_| EncodeError::ValueTooLong { len })?;
        let slot = self.reserve(AttributeType::UNKNOWN_ATTRIBUTES, length)?;
        for (chunk, attr_type) in slot.chunks_exact_mut(2).zip(types) {
            chunk.copy_from_slice(&attr_type.0.to_be_bytes());
        }
        Ok(())
    }

    /// Appends MESSAGE-INTEGRITY, an HMAC-SHA1 of everything written so
    /// far, keyed with `key`. Only FINGERPRINT may be added after it.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if the buffer has no room, or if
    /// MESSAGE-INTEGRITY or FINGERPRINT was already added. On error
    /// nothing is written.
    pub fn add_message_integrity(&mut self, key: &[u8]) -> Result<(), EncodeError> {
        let start = self.len;
        // `reserve` updates the header length first, so the HMAC covers a
        // header that counts the MESSAGE-INTEGRITY attribute.
        self.reserve(AttributeType::MESSAGE_INTEGRITY, 20)?;
        let value = message_integrity(key, &self.buf[..start], self.len);
        self.buf[start + ATTRIBUTE_HEADER_LEN..self.len].copy_from_slice(&value);
        self.has_integrity = true;
        Ok(())
    }

    /// Appends FINGERPRINT. It must be the last attribute: any later
    /// add returns [`EncodeError::AttributeAfterFingerprint`].
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if the buffer has no room, or if
    /// FINGERPRINT was already added. On error nothing is written.
    pub fn add_fingerprint(&mut self) -> Result<(), EncodeError> {
        let start = self.len;
        // `reserve` updates the header length first, so the CRC below
        // covers a header that already counts the FINGERPRINT attribute.
        self.reserve(AttributeType::FINGERPRINT, 4)?;
        let value = fingerprint(&self.buf[..start]);
        self.buf[start + ATTRIBUTE_HEADER_LEN..self.len].copy_from_slice(&value.to_be_bytes());
        self.has_fingerprint = true;
        Ok(())
    }

    /// The finished message: the header and every attribute added.
    #[must_use]
    pub fn finish(self) -> &'a [u8] {
        let Self { buf, len, .. } = self;
        &buf[..len]
    }

    /// Writes an attribute's type and length, zeroes its value and padding,
    /// updates the message length, and returns the value bytes to fill in.
    fn reserve(&mut self, attr_type: AttributeType, length: u16) -> Result<&mut [u8], EncodeError> {
        let padded = usize::from(length).next_multiple_of(4);
        let start = self.len;
        let end = start + ATTRIBUTE_HEADER_LEN + padded;

        // Check everything before writing anything.
        if self.has_fingerprint {
            return Err(EncodeError::AttributeAfterFingerprint);
        }
        if self.has_integrity && attr_type != AttributeType::FINGERPRINT {
            return Err(EncodeError::AttributeAfterIntegrity);
        }
        let body_len = u16::try_from(end - HEADER_LEN).map_err(|_| EncodeError::MessageTooLong)?;
        let available = self.buf.len();
        let Some(attr) = self.buf.get_mut(start..end) else {
            return Err(EncodeError::BufferTooSmall {
                needed: end,
                available,
            });
        };

        attr[0..2].copy_from_slice(&attr_type.0.to_be_bytes());
        attr[2..4].copy_from_slice(&length.to_be_bytes());
        attr[ATTRIBUTE_HEADER_LEN..].fill(0); // value and padding; padding must stay zero
        self.buf[2..4].copy_from_slice(&body_len.to_be_bytes());
        self.len = end;

        Ok(&mut self.buf
            [start + ATTRIBUTE_HEADER_LEN..start + ATTRIBUTE_HEADER_LEN + usize::from(length)])
    }
}

/// Why a message could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// The buffer is too small for what is being written.
    BufferTooSmall {
        /// Bytes the message would need.
        needed: usize,
        /// Size of the buffer.
        available: usize,
    },
    /// An attribute value is longer than its 16-bit length field allows.
    ValueTooLong {
        /// Length of the value.
        len: usize,
    },
    /// The body would be longer than the header's 16-bit length allows.
    MessageTooLong,
    /// MESSAGE-INTEGRITY has been added; only FINGERPRINT may follow it.
    AttributeAfterIntegrity,
    /// FINGERPRINT has been added, and nothing may follow it.
    AttributeAfterFingerprint,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed, available } => {
                write!(f, "message needs {needed} bytes, buffer has {available}")
            }
            Self::ValueTooLong { len } => {
                write!(f, "attribute value is {len} bytes, the limit is 65535")
            }
            Self::MessageTooLong => f.write_str("message body would exceed 65535 bytes"),
            Self::AttributeAfterIntegrity => {
                f.write_str("only FINGERPRINT may follow MESSAGE-INTEGRITY")
            }
            Self::AttributeAfterFingerprint => {
                f.write_str("FINGERPRINT must be the last attribute")
            }
        }
    }
}

impl std::error::Error for EncodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Attributes, Class, Header, Method, decode_xor_address};

    const TRANSACTION_ID: [u8; 12] = [
        0xB7, 0xE7, 0xA7, 0x01, 0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE,
    ];
    const BINDING_SUCCESS: MessageType = MessageType::new(Method::BINDING, Class::SuccessResponse);

    #[test]
    fn writes_a_header_with_an_empty_body() {
        let mut buf = [0xAA; 20];
        let writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        assert_eq!(
            writer.finish(),
            [
                0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, // type, length 0, cookie
                0xB7, 0xE7, 0xA7, 0x01, 0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE,
            ]
        );
    }

    #[test]
    fn writes_a_binding_success_byte_for_byte() {
        let mut buf = [0u8; 64];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        writer
            .add_xor_address(
                AttributeType::XOR_MAPPED_ADDRESS,
                "192.0.2.1:32853".parse().unwrap(),
            )
            .unwrap();
        assert_eq!(
            writer.finish(),
            [
                0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42, // type, length 12, cookie
                0xB7, 0xE7, 0xA7, 0x01, 0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE, 0x00, 0x20,
                0x00, 0x08, // XOR-MAPPED-ADDRESS, length 8
                0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43, // IPv4, X-Port, X-Address
            ]
        );
    }

    #[test]
    fn writes_unknown_attributes_byte_for_byte() {
        let mut buf = [0xFF; 64];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        writer
            .add_unknown_attributes([AttributeType(0x0031), AttributeType(0x7ABC)])
            .unwrap();
        writer
            .add_unknown_attributes([AttributeType(0x0042)])
            .unwrap();
        assert_eq!(
            &writer.finish()[20..],
            [
                0x00, 0x0A, 0x00, 0x04, 0x00, 0x31, 0x7A, 0xBC, // two types, no padding
                0x00, 0x0A, 0x00, 0x02, 0x00, 0x42, 0x00, 0x00, // one type, 2 bytes padding
            ]
        );
    }

    #[test]
    fn pads_values_with_zeros() {
        let mut buf = [0xFF; 64];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        writer
            .add_attribute(AttributeType(0x8022), b"hello")
            .unwrap();
        let message = writer.finish();
        assert_eq!(message.len(), 20 + 4 + 8);
        assert_eq!(&message[2..4], &[0x00, 0x0C]); // body length includes padding
        assert_eq!(&message[22..24], &[0x00, 0x05]); // attribute length does not
        assert_eq!(&message[24..32], b"hello\0\0\0");
    }

    #[test]
    fn output_parses_back() {
        let addresses: [SocketAddr; 2] = [
            "203.0.113.7:3478".parse().unwrap(),
            "[2001:db8::1]:49152".parse().unwrap(),
        ];
        let mut buf = [0u8; 128];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        for addr in addresses {
            writer
                .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, addr)
                .unwrap();
        }
        let message = writer.finish();

        let header = Header::parse(message).unwrap();
        assert_eq!(header.message_type(), BINDING_SUCCESS);
        assert_eq!(usize::from(header.message_length()), message.len() - 20);

        let decoded: Vec<SocketAddr> = Attributes::new(&message[20..])
            .map(|attr| decode_xor_address(attr.unwrap().value(), header.transaction_id()).unwrap())
            .collect();
        assert_eq!(decoded, addresses);
    }

    #[test]
    fn writes_an_error_code() {
        let mut buf = [0u8; 64];
        let error = MessageType::new(Method::BINDING, Class::ErrorResponse);
        let mut writer = MessageWriter::new(&mut buf, error, &TRANSACTION_ID).unwrap();
        writer
            .add_error_code(ErrorCode::UNAUTHORIZED, "Unauthorized")
            .unwrap();
        let message = writer.finish();
        assert_eq!(&message[20..24], &[0x00, 0x09, 0x00, 0x10]); // type, length 4 + 12
        assert_eq!(&message[24..28], &[0x00, 0x00, 0x04, 0x01]); // class 4, number 1
        assert_eq!(&message[28..40], b"Unauthorized");

        let parsed = crate::Message::parse(message).unwrap();
        let attr = parsed.attribute(AttributeType::ERROR_CODE).unwrap();
        assert_eq!(
            crate::decode_error_code(attr.value()).unwrap(),
            crate::ErrorCodeAttribute {
                code: ErrorCode::UNAUTHORIZED,
                reason: "Unauthorized"
            }
        );
    }

    #[test]
    fn rejects_a_reason_over_763_bytes() {
        let mut buf = [0u8; 1024];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        let reason = "x".repeat(764);
        assert_eq!(
            writer.add_error_code(ErrorCode::BAD_REQUEST, &reason),
            Err(EncodeError::ValueTooLong { len: 768 })
        );
        assert!(
            writer
                .add_error_code(ErrorCode::BAD_REQUEST, &reason[..763])
                .is_ok()
        );
    }

    #[test]
    fn integrity_and_fingerprint_both_verify() {
        let mut buf = [0u8; 128];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        writer
            .add_xor_address(
                AttributeType::XOR_MAPPED_ADDRESS,
                "192.0.2.1:32853".parse().unwrap(),
            )
            .unwrap();
        writer.add_message_integrity(b"secret").unwrap();
        writer.add_fingerprint().unwrap();
        let message = crate::Message::parse(writer.finish()).unwrap();

        assert_eq!(message.verify_integrity(b"secret"), Ok(()));
        assert_eq!(
            message.verify_integrity(b"wrong"),
            Err(crate::IntegrityError::Mismatch)
        );
        assert_eq!(message.verify_fingerprint(), Ok(()));
    }

    #[test]
    fn only_fingerprint_may_follow_integrity() {
        let mut buf = [0u8; 128];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        writer.add_message_integrity(b"secret").unwrap();
        assert_eq!(
            writer.add_attribute(AttributeType(0x8022), b"late"),
            Err(EncodeError::AttributeAfterIntegrity)
        );
        assert_eq!(
            writer.add_message_integrity(b"secret"),
            Err(EncodeError::AttributeAfterIntegrity)
        );
        assert_eq!(writer.add_fingerprint(), Ok(()));
        assert_eq!(
            writer.add_message_integrity(b"secret"),
            Err(EncodeError::AttributeAfterFingerprint)
        );
    }

    #[test]
    fn nothing_may_follow_fingerprint() {
        let mut buf = [0u8; 64];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        writer.add_fingerprint().unwrap();
        assert_eq!(
            writer.add_attribute(AttributeType(0x8022), b"late"),
            Err(EncodeError::AttributeAfterFingerprint)
        );
        assert_eq!(
            writer.add_fingerprint(),
            Err(EncodeError::AttributeAfterFingerprint)
        );
        assert_eq!(writer.finish().len(), 20 + 8);
    }

    #[test]
    fn rejects_a_buffer_smaller_than_the_header() {
        let mut buf = [0u8; 19];
        assert_eq!(
            MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap_err(),
            EncodeError::BufferTooSmall {
                needed: 20,
                available: 19
            }
        );
    }

    #[test]
    fn writes_nothing_when_an_attribute_does_not_fit() {
        let mut buf = [0u8; 30];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        assert_eq!(
            writer.add_attribute(AttributeType(0x8022), b"too long"),
            Err(EncodeError::BufferTooSmall {
                needed: 32,
                available: 30
            })
        );
        let message = writer.finish();
        assert_eq!(message.len(), 20);
        assert_eq!(&message[2..4], &[0x00, 0x00]);
    }

    #[test]
    fn rejects_a_value_longer_than_65535_bytes() {
        let mut buf = vec![0u8; 70_000];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        assert_eq!(
            writer.add_attribute(AttributeType(0x8022), &vec![0; 65_536]),
            Err(EncodeError::ValueTooLong { len: 65_536 })
        );
    }

    #[test]
    fn rejects_a_body_longer_than_65535_bytes() {
        let mut buf = vec![0u8; 70_000];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        // 4 + 65532 = 65536 bytes of body: one too many.
        assert_eq!(
            writer.add_attribute(AttributeType(0x8022), &vec![0; 65_532]),
            Err(EncodeError::MessageTooLong)
        );
    }
}
