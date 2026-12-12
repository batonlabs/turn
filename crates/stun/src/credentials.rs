//! Long-term credentials (RFC 8489, section 9.2).
//!
//! TURN uses long-term credentials: a username and password that last
//! across many requests. The MESSAGE-INTEGRITY key is not the password
//! itself but an MD5 hash of the username, realm and password:
//!
//! ```text
//! key = MD5(username ":" realm ":" password)
//! ```
//!
//! A server can store this 16-byte key instead of the password. The
//! realm (for example a domain name) ties the key to one server or
//! service, so the same password gives a different key elsewhere.
//!
//! RFC 8489 asks for the realm and password to be normalised with the
//! `OpaqueString` profile (RFC 8265) first. That changes only unusual
//! Unicode input; this crate expects the caller to pass the final bytes.

use md5::{Digest, Md5};

/// Length of a long-term key in bytes (an MD5 digest).
pub const LONG_TERM_KEY_LEN: usize = 16;

/// The MESSAGE-INTEGRITY key for long-term credentials:
/// `MD5(username ":" realm ":" password)`.
///
/// Pass it to [`Message::verify_integrity`](crate::Message::verify_integrity)
/// or [`MessageWriter::add_message_integrity`](crate::MessageWriter::add_message_integrity).
#[must_use]
pub fn long_term_key(username: &[u8], realm: &[u8], password: &[u8]) -> [u8; LONG_TERM_KEY_LEN] {
    let mut md5 = Md5::new();
    md5.update(username);
    md5.update(b":");
    md5.update(realm);
    md5.update(b":");
    md5.update(password);
    md5.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_username_realm_and_password() {
        // The same construction as HTTP Digest's HA1; this is the example
        // from RFC 2617, section 3.5.
        let key = long_term_key(b"Mufasa", b"testrealm@host.com", b"Circle Of Life");
        assert_eq!(
            key,
            [
                0x93, 0x9e, 0x75, 0x78, 0xed, 0x9e, 0x3c, 0x51, 0x8a, 0x45, 0x2a, 0xce, 0xe7, 0x63,
                0xbc, 0xe9
            ]
        );
    }

    #[test]
    fn each_part_changes_the_key() {
        let key = long_term_key(b"user", b"realm", b"pass");
        assert_ne!(key, long_term_key(b"user2", b"realm", b"pass"));
        assert_ne!(key, long_term_key(b"user", b"realm2", b"pass"));
        assert_ne!(key, long_term_key(b"user", b"realm", b"pass2"));
    }
}
