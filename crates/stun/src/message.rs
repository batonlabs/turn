//! A whole STUN message: header plus attributes, checked together.

use core::fmt;

use hmac::Mac;

use crate::integrity::{INTEGRITY_ATTRIBUTE_LEN, INTEGRITY_LEN, hmac_over};
use crate::{
    AttributeError, AttributeType, Attributes, FingerprintError, HEADER_LEN, Header, HeaderError,
    IntegrityError, MessageType, RawAttribute, TRANSACTION_ID_LEN, verify_fingerprint,
};

/// A parsed STUN message, borrowed from the input buffer.
///
/// [`Message::parse`] checks the header, that the buffer holds exactly
/// one message, and that every attribute's length is consistent. After
/// that, reading attributes cannot fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    header: Header<'a>,
    /// The whole message, header included.
    bytes: &'a [u8],
}

impl<'a> Message<'a> {
    /// Parses a buffer that holds exactly one STUN message, such as a
    /// UDP datagram.
    ///
    /// # Errors
    ///
    /// Returns a [`MessageError`] if the header is invalid, the buffer's
    /// size does not match the length in the header, or an attribute's
    /// length runs past the end of the message.
    pub fn parse(buf: &'a [u8]) -> Result<Self, MessageError> {
        let header = Header::parse(buf)?;

        let expected = HEADER_LEN + usize::from(header.message_length());
        if buf.len() != expected {
            return Err(MessageError::LengthMismatch {
                expected,
                actual: buf.len(),
            });
        }

        // Walk the attributes once now, so later reads never fail.
        for attribute in Attributes::new(&buf[HEADER_LEN..]) {
            attribute?;
        }

        Ok(Self { header, bytes: buf })
    }

    /// The message type: method and class.
    #[must_use]
    pub fn message_type(&self) -> MessageType {
        self.header.message_type()
    }

    /// The 96-bit transaction ID.
    #[must_use]
    pub fn transaction_id(&self) -> &'a [u8; TRANSACTION_ID_LEN] {
        self.header.transaction_id()
    }

    /// All attributes, in the order they appear.
    pub fn attributes(&self) -> impl Iterator<Item = RawAttribute<'a>> + Clone + use<'a> {
        // `parse` already walked every attribute without error, so
        // `ok()` never drops anything here.
        Attributes::new(&self.bytes[HEADER_LEN..]).filter_map(Result::ok)
    }

    /// The first attribute of the given type, if any.
    ///
    /// If a type appears more than once, only the first one counts
    /// (RFC 8489, section 14).
    #[must_use]
    pub fn attribute(&self, attr_type: AttributeType) -> Option<RawAttribute<'a>> {
        self.attributes().find(|attr| attr.attr_type() == attr_type)
    }

    /// The comprehension-required attributes (types below `0x8000`) whose
    /// type is not in `known`, in the order they appear.
    ///
    /// A request with any of these must be rejected with 420 (Unknown
    /// Attribute), listing them in UNKNOWN-ATTRIBUTES (RFC 8489, section
    /// 6.3.1). Comprehension-optional attributes are never returned: they
    /// may always be ignored.
    ///
    /// The iterator is `Clone`, so it can be passed straight to
    /// [`MessageWriter::add_unknown_attributes`](crate::MessageWriter::add_unknown_attributes).
    pub fn unknown_attributes<'k>(
        &self,
        known: &'k [AttributeType],
    ) -> impl Iterator<Item = AttributeType> + Clone + use<'a, 'k> {
        self.attributes()
            .map(|attr| attr.attr_type())
            .filter(move |t| t.is_comprehension_required() && !known.contains(t))
    }

    /// Checks the FINGERPRINT attribute, which must be the last one.
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError::Missing`] if the last attribute is not
    /// FINGERPRINT, or [`FingerprintError::Mismatch`] if it is wrong.
    pub fn verify_fingerprint(&self) -> Result<(), FingerprintError> {
        match self.attributes().last() {
            Some(last) if last.attr_type() == AttributeType::FINGERPRINT => {
                verify_fingerprint(self.bytes)
            }
            _ => Err(FingerprintError::Missing),
        }
    }

    /// Checks MESSAGE-INTEGRITY with the given key.
    ///
    /// For short-term credentials (ICE) the key is the password itself.
    /// The comparison takes the same time whether or not the values
    /// match, so timing does not leak how many bytes were right.
    ///
    /// # Errors
    ///
    /// Returns an [`IntegrityError`] if there is no MESSAGE-INTEGRITY
    /// attribute, its value is not 20 bytes, or the HMAC does not match.
    pub fn verify_integrity(&self, key: &[u8]) -> Result<(), IntegrityError> {
        let attr = self
            .attribute(AttributeType::MESSAGE_INTEGRITY)
            .ok_or(IntegrityError::Missing)?;
        if attr.value().len() != INTEGRITY_LEN {
            return Err(IntegrityError::WrongLength(attr.value().len()));
        }
        let start = HEADER_LEN + attr.offset();
        let end = start + INTEGRITY_ATTRIBUTE_LEN;
        hmac_over(key, &self.bytes[..start], end)
            .verify_slice(attr.value())
            .map_err(|_| IntegrityError::Mismatch)
    }

    /// The whole message, header included.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// Why a buffer is not a valid STUN message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageError {
    /// The 20-byte header is invalid.
    Header(HeaderError),
    /// The buffer is not exactly as long as the header says.
    LengthMismatch {
        /// Header plus the body length from the header.
        expected: usize,
        /// Size of the buffer.
        actual: usize,
    },
    /// An attribute's length runs past the end of the message.
    Attribute(AttributeError),
}

impl From<HeaderError> for MessageError {
    fn from(err: HeaderError) -> Self {
        Self::Header(err)
    }
}

impl From<AttributeError> for MessageError {
    fn from(err: AttributeError) -> Self {
        Self::Attribute(err)
    }
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(_) => f.write_str("invalid STUN header"),
            Self::LengthMismatch { expected, actual } => write!(
                f,
                "header says the message is {expected} bytes, buffer is {actual}"
            ),
            Self::Attribute(_) => f.write_str("invalid STUN attribute"),
        }
    }
}

impl std::error::Error for MessageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Header(err) => Some(err),
            Self::Attribute(err) => Some(err),
            Self::LengthMismatch { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Class, MessageWriter, Method, decode_xor_address};
    use core::net::SocketAddr;

    const TRANSACTION_ID: [u8; 12] = [
        0xB7, 0xE7, 0xA7, 0x01, 0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE,
    ];
    const BINDING_SUCCESS: MessageType = MessageType::new(Method::BINDING, Class::SuccessResponse);
    const SOFTWARE: AttributeType = AttributeType(0x8022);

    /// Binding success: SOFTWARE, XOR-MAPPED-ADDRESS, FINGERPRINT.
    fn binding_success(buf: &mut [u8], addr: SocketAddr) -> &[u8] {
        let mut writer = MessageWriter::new(buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        writer.add_attribute(SOFTWARE, b"batonlabs").unwrap();
        writer
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, addr)
            .unwrap();
        writer.add_fingerprint().unwrap();
        writer.finish()
    }

    #[test]
    fn parses_writer_output() {
        let addr: SocketAddr = "192.0.2.1:32853".parse().unwrap();
        let mut buf = [0u8; 128];
        let bytes = binding_success(&mut buf, addr);

        let message = Message::parse(bytes).unwrap();
        assert_eq!(message.message_type(), BINDING_SUCCESS);
        assert_eq!(message.transaction_id(), &TRANSACTION_ID);
        assert_eq!(message.as_bytes(), bytes);

        let types: Vec<AttributeType> = message.attributes().map(|a| a.attr_type()).collect();
        assert_eq!(
            types,
            [
                SOFTWARE,
                AttributeType::XOR_MAPPED_ADDRESS,
                AttributeType::FINGERPRINT
            ]
        );

        let mapped = message
            .attribute(AttributeType::XOR_MAPPED_ADDRESS)
            .unwrap();
        assert_eq!(
            decode_xor_address(mapped.value(), message.transaction_id()),
            Ok(addr)
        );
        assert_eq!(message.verify_fingerprint(), Ok(()));
    }

    #[test]
    fn rejects_extra_bytes_after_the_message() {
        let mut buf = [0u8; 128];
        let len = binding_success(&mut buf, "192.0.2.1:1".parse().unwrap()).len();
        assert_eq!(
            Message::parse(&buf[..len + 4]),
            Err(MessageError::LengthMismatch {
                expected: len,
                actual: len + 4
            })
        );
    }

    #[test]
    fn rejects_a_truncated_message() {
        let mut buf = [0u8; 128];
        let len = binding_success(&mut buf, "192.0.2.1:1".parse().unwrap()).len();
        assert_eq!(
            Message::parse(&buf[..len - 4]),
            Err(MessageError::LengthMismatch {
                expected: len,
                actual: len - 4
            })
        );
    }

    #[test]
    fn passes_header_errors_through() {
        assert_eq!(
            Message::parse(&[0x80; 20]),
            Err(MessageError::Header(HeaderError::NotStun))
        );
    }

    #[test]
    fn rejects_an_attribute_that_overruns_the_body() {
        // Body length 8, but the attribute claims a 12-byte value.
        let mut bytes = vec![0x00, 0x01, 0x00, 0x08, 0x21, 0x12, 0xA4, 0x42];
        bytes.extend_from_slice(&TRANSACTION_ID);
        bytes.extend_from_slice(&[0x80, 0x22, 0x00, 0x0C, 0, 0, 0, 0]);
        assert!(matches!(
            Message::parse(&bytes),
            Err(MessageError::Attribute(
                AttributeError::TruncatedValue { .. }
            ))
        ));
    }

    #[test]
    fn attribute_returns_the_first_of_duplicates() {
        let mut buf = [0u8; 64];
        let mut writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        writer.add_attribute(SOFTWARE, b"first").unwrap();
        writer.add_attribute(SOFTWARE, b"second").unwrap();
        let message = Message::parse(writer.finish()).unwrap();
        assert_eq!(message.attribute(SOFTWARE).unwrap().value(), b"first");
        assert_eq!(message.attribute(AttributeType(0x0001)), None);
    }

    #[test]
    fn reports_a_missing_fingerprint() {
        let mut buf = [0u8; 64];
        let writer = MessageWriter::new(&mut buf, BINDING_SUCCESS, &TRANSACTION_ID).unwrap();
        let message = Message::parse(writer.finish()).unwrap();
        assert_eq!(message.verify_fingerprint(), Err(FingerprintError::Missing));
    }
}
