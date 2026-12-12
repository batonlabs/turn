//! FINGERPRINT (RFC 8489, section 14.7).
//!
//! FINGERPRINT is a checksum over the whole message. It helps a server
//! that receives several protocols on one port (STUN, DTLS, RTP) confirm
//! that a packet really is STUN, beyond the header checks.
//!
//! Its value is the CRC-32 of every byte before the FINGERPRINT
//! attribute, XOR-ed with `0x5354554E` (the ASCII bytes "STUN"). The XOR
//! keeps it from matching a CRC-32 that some other protocol put in the
//! same place. It must be the last attribute in the message, and the
//! header's length must already include it when the CRC is computed.

use core::fmt;

use crate::{AttributeType, HEADER_LEN};

/// "STUN" in ASCII, XOR-ed into the CRC.
const FINGERPRINT_XOR: u32 = 0x5354_554E;

/// The whole FINGERPRINT attribute: type (2), length (2), value (4).
pub(crate) const FINGERPRINT_ATTRIBUTE_LEN: usize = 8;

/// Lookup table for CRC-32, built at compile time.
///
/// Entry `n` is the CRC remainder for the single byte `n`, so the main
/// loop handles a whole byte per step instead of one bit at a time.
static CRC32_TABLE: [u32; 256] = crc32_table();

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut n = 0u32;
    while n < 256 {
        let mut crc = n;
        let mut bit = 0;
        while bit < 8 {
            // 0xEDB88320 is the CRC-32 polynomial (ITU V.42, the same one
            // Ethernet and zlib use), written with its bits reversed
            // because this CRC processes the lowest bit of each byte first.
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[n as usize] = crc;
        n += 1;
    }
    table
}

/// CRC-32 (ITU V.42) of `data`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF;
    for &byte in data {
        let index = (crc ^ u32::from(byte)) & 0xFF;
        crc = CRC32_TABLE[index as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// The FINGERPRINT value for a message whose bytes before the
/// FINGERPRINT attribute are `message_before`.
#[must_use]
pub fn fingerprint(message_before: &[u8]) -> u32 {
    crc32(message_before) ^ FINGERPRINT_XOR
}

/// Checks the FINGERPRINT attribute at the end of `message`.
///
/// `message` is the whole message, header included. FINGERPRINT must be
/// its last attribute, so its 8 bytes are the last 8 of the message.
///
/// # Errors
///
/// Returns [`FingerprintError::Missing`] if the message does not end
/// with a FINGERPRINT attribute, or [`FingerprintError::Mismatch`] if
/// the checksum is wrong.
pub fn verify_fingerprint(message: &[u8]) -> Result<(), FingerprintError> {
    let Some((before, &[t0, t1, l0, l1, v0, v1, v2, v3])) =
        message.split_last_chunk::<FINGERPRINT_ATTRIBUTE_LEN>()
    else {
        return Err(FingerprintError::Missing);
    };
    let is_fingerprint = AttributeType(u16::from_be_bytes([t0, t1])) == AttributeType::FINGERPRINT
        && u16::from_be_bytes([l0, l1]) == 4;
    if before.len() < HEADER_LEN || !is_fingerprint {
        return Err(FingerprintError::Missing);
    }

    let expected = fingerprint(before);
    let actual = u32::from_be_bytes([v0, v1, v2, v3]);
    if actual == expected {
        Ok(())
    } else {
        Err(FingerprintError::Mismatch { expected, actual })
    }
}

/// Why a FINGERPRINT check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FingerprintError {
    /// The message does not end with a FINGERPRINT attribute.
    Missing,
    /// The FINGERPRINT value does not match the message.
    Mismatch {
        /// The value computed from the message.
        expected: u32,
        /// The value in the message.
        actual: u32,
    },
}

impl fmt::Display for FingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("message does not end with a FINGERPRINT attribute"),
            Self::Mismatch { expected, actual } => {
                write!(
                    f,
                    "FINGERPRINT is {actual:#010x}, expected {expected:#010x}"
                )
            }
        }
    }
}

impl std::error::Error for FingerprintError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Class, MessageType, MessageWriter, Method};

    const TRANSACTION_ID: [u8; 12] = [7; 12];
    const BINDING_REQUEST: MessageType = MessageType::new(Method::BINDING, Class::Request);

    #[test]
    fn crc32_matches_the_standard_check_value() {
        // Every CRC-32 implementation must give 0xCBF43926 for "123456789".
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    fn request_with_fingerprint(buf: &mut [u8]) -> &[u8] {
        let mut writer = MessageWriter::new(buf, BINDING_REQUEST, &TRANSACTION_ID).unwrap();
        writer
            .add_attribute(AttributeType(0x8022), b"test")
            .unwrap();
        writer.add_fingerprint().unwrap();
        writer.finish()
    }

    #[test]
    fn writer_output_verifies() {
        let mut buf = [0u8; 64];
        let message = request_with_fingerprint(&mut buf);
        assert_eq!(message.len(), 20 + 8 + 8);
        // The header length counts the FINGERPRINT attribute.
        assert_eq!(&message[2..4], &[0x00, 0x10]);
        assert_eq!(&message[28..32], &[0x80, 0x28, 0x00, 0x04]);
        assert_eq!(verify_fingerprint(message), Ok(()));
    }

    #[test]
    fn detects_a_changed_byte() {
        let mut buf = [0u8; 64];
        let len = request_with_fingerprint(&mut buf).len();
        buf[25] ^= 0x01; // flip one bit inside the "test" value
        assert!(matches!(
            verify_fingerprint(&buf[..len]),
            Err(FingerprintError::Mismatch { .. })
        ));
    }

    #[test]
    fn reports_a_missing_fingerprint() {
        let mut buf = [0u8; 64];
        let mut writer = MessageWriter::new(&mut buf, BINDING_REQUEST, &TRANSACTION_ID).unwrap();
        writer
            .add_attribute(AttributeType(0x8022), b"test")
            .unwrap();
        assert_eq!(
            verify_fingerprint(writer.finish()),
            Err(FingerprintError::Missing)
        );
        assert_eq!(verify_fingerprint(&[0; 7]), Err(FingerprintError::Missing));
    }
}
