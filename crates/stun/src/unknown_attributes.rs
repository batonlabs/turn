//! UNKNOWN-ATTRIBUTES (RFC 8489, section 14.9).
//!
//! Sent in a 420 (Unknown Attribute) error response to list the
//! comprehension-required attributes the server did not understand:
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |      Attribute 1 Type         |       Attribute 2 Type        |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |      Attribute 3 Type         |       Attribute 4 Type    ...
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! RFC 3489 padded an odd count by repeating the last type; RFC 8489
//! uses the normal padding rules, so the padding is ignored like any
//! other. Writing is [`MessageWriter::add_unknown_attributes`](crate::MessageWriter::add_unknown_attributes).

use core::fmt;

use crate::AttributeType;

/// Reads the types listed in an UNKNOWN-ATTRIBUTES value (without
/// padding).
///
/// # Errors
///
/// Returns [`UnknownAttributesError::OddLength`] if the value is not a
/// whole number of 2-byte types.
pub fn decode_unknown_attributes(
    value: &[u8],
) -> Result<impl Iterator<Item = AttributeType> + '_, UnknownAttributesError> {
    if !value.len().is_multiple_of(2) {
        return Err(UnknownAttributesError::OddLength { len: value.len() });
    }
    Ok(value
        .chunks_exact(2)
        .map(|pair| AttributeType(u16::from_be_bytes([pair[0], pair[1]]))))
}

/// Why an UNKNOWN-ATTRIBUTES value could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownAttributesError {
    /// The value length is odd, so it cannot be a list of 2-byte types.
    OddLength {
        /// Length of the value.
        len: usize,
    },
}

impl fmt::Display for UnknownAttributesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OddLength { len } => {
                write!(f, "UNKNOWN-ATTRIBUTES is {len} bytes, not a multiple of 2")
            }
        }
    }
}

impl std::error::Error for UnknownAttributesError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Class, Message, MessageType, MessageWriter, Method};

    const REQUEST: MessageType = MessageType::new(Method::BINDING, Class::Request);
    const KNOWN: &[AttributeType] = &[AttributeType::USERNAME];

    fn decode(value: &[u8]) -> Vec<u16> {
        decode_unknown_attributes(value)
            .unwrap()
            .map(|t| t.0)
            .collect()
    }

    #[test]
    fn decodes_a_list_of_types() {
        assert_eq!(decode(&[0x00, 0x31, 0x7A, 0xBC]), [0x0031, 0x7ABC]);
        assert_eq!(decode(&[]), Vec::<u16>::new());
    }

    #[test]
    fn rejects_an_odd_length() {
        assert_eq!(
            decode_unknown_attributes(&[0x00, 0x31, 0x00]).err(),
            Some(UnknownAttributesError::OddLength { len: 3 })
        );
    }

    #[test]
    fn finds_only_unknown_comprehension_required_attributes() {
        let mut buf = [0u8; 128];
        let mut writer = MessageWriter::new(&mut buf, REQUEST, &[1; 12]).unwrap();
        writer
            .add_attribute(AttributeType::USERNAME, b"alice")
            .unwrap(); // known
        writer.add_attribute(AttributeType(0x0031), b"x").unwrap(); // unknown, required
        writer.add_attribute(AttributeType(0x8031), b"y").unwrap(); // unknown, optional
        writer.add_attribute(AttributeType(0x7FFF), b"").unwrap(); // unknown, required
        writer.add_fingerprint().unwrap(); // optional
        let message = Message::parse(writer.finish()).unwrap();

        let unknown: Vec<u16> = message.unknown_attributes(KNOWN).map(|t| t.0).collect();
        assert_eq!(unknown, [0x0031, 0x7FFF]);
    }

    #[test]
    fn round_trips_through_the_writer() {
        let mut buf = [0u8; 128];
        let mut writer = MessageWriter::new(&mut buf, REQUEST, &[1; 12]).unwrap();
        writer.add_attribute(AttributeType(0x0031), b"").unwrap();
        writer.add_attribute(AttributeType(0x0032), b"").unwrap();
        writer.add_attribute(AttributeType(0x0033), b"").unwrap();
        let request = Message::parse(writer.finish()).unwrap();

        let mut out = [0u8; 128];
        let mut writer = MessageWriter::new(&mut out, REQUEST, &[1; 12]).unwrap();
        writer
            .add_unknown_attributes(request.unknown_attributes(KNOWN))
            .unwrap();
        let reply = Message::parse(writer.finish()).unwrap();

        let listed = reply.attribute(AttributeType::UNKNOWN_ATTRIBUTES).unwrap();
        assert_eq!(listed.value().len(), 6); // three types, then 2 bytes padding
        assert_eq!(decode(listed.value()), [0x0031, 0x0032, 0x0033]);
    }
}
