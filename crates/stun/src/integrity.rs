//! MESSAGE-INTEGRITY (RFC 8489, section 14.5).
//!
//! MESSAGE-INTEGRITY proves the sender knows the password and that the
//! message was not changed on the way. Its 20-byte value is the
//! HMAC-SHA1 of every byte before the attribute, keyed with a key
//! derived from the password.
//!
//! As with FINGERPRINT, the length in the header must count the
//! MESSAGE-INTEGRITY attribute when the HMAC is computed, but not any
//! attribute after it. FINGERPRINT may follow MESSAGE-INTEGRITY, so a
//! receiver that checks the HMAC must use a header whose length stops
//! at the end of MESSAGE-INTEGRITY, not at the end of the message.

use core::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::HEADER_LEN;

/// Length of the HMAC-SHA1 value.
pub(crate) const INTEGRITY_LEN: usize = 20;

/// The whole attribute: type (2), length (2), value (20).
pub(crate) const INTEGRITY_ATTRIBUTE_LEN: usize = 4 + INTEGRITY_LEN;

type HmacSha1 = Hmac<Sha1>;

/// Starts an HMAC-SHA1 over a message whose MESSAGE-INTEGRITY attribute
/// ends `integrity_end` bytes into the message.
///
/// `before` is every byte before the attribute, header included. The
/// header is fed in with its length field changed to stop at the end of
/// MESSAGE-INTEGRITY, without copying or modifying `before`.
pub(crate) fn hmac_over(key: &[u8], before: &[u8], integrity_end: usize) -> HmacSha1 {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC accepts keys of any length");

    let (header, body) = before.split_at(HEADER_LEN);
    let body_len = u16::try_from(integrity_end - HEADER_LEN)
        .expect("a parsed or written message body fits in 16 bits");

    mac.update(&header[0..2]); // message type
    mac.update(&body_len.to_be_bytes()); // length, ending at MESSAGE-INTEGRITY
    mac.update(&header[4..HEADER_LEN]); // magic cookie and transaction ID
    mac.update(body); // attributes before MESSAGE-INTEGRITY
    mac
}

/// Computes the MESSAGE-INTEGRITY value. See [`hmac_over`].
pub(crate) fn message_integrity(
    key: &[u8],
    before: &[u8],
    integrity_end: usize,
) -> [u8; INTEGRITY_LEN] {
    hmac_over(key, before, integrity_end)
        .finalize()
        .into_bytes()
        .into()
}

/// Why a MESSAGE-INTEGRITY check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegrityError {
    /// The message has no MESSAGE-INTEGRITY attribute.
    Missing,
    /// The attribute's value is not 20 bytes long.
    WrongLength(usize),
    /// The HMAC does not match: wrong key, or the message was changed.
    Mismatch,
}

impl fmt::Display for IntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("message has no MESSAGE-INTEGRITY attribute"),
            Self::WrongLength(len) => write!(
                f,
                "MESSAGE-INTEGRITY is {len} bytes, expected {INTEGRITY_LEN}"
            ),
            Self::Mismatch => f.write_str("MESSAGE-INTEGRITY does not match"),
        }
    }
}

impl std::error::Error for IntegrityError {}
