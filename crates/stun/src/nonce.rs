//! Stateless nonces for the long-term credential mechanism.
//!
//! A server challenges a client with a NONCE and later checks that the
//! client echoed back a nonce the server issued, for the same client,
//! that has not expired (RFC 8489, section 9.2).
//!
//! Instead of remembering every nonce it handed out, the server packs
//! the expiry time into the nonce and signs it:
//!
//! ```text
//! nonce = hex(expiry) || hex(first 16 bytes of HMAC-SHA1(secret, expiry || client IP || client port))
//!         16 chars       32 chars                                                 = 48 characters
//! ```
//!
//! To check a nonce the server recomputes the HMAC. Only the server
//! knows the secret, so a client cannot forge one or extend its expiry.
//! Including the client's address means a nonce is only valid from the
//! address it was issued to, as RFC 8489 requires.
//!
//! Time is passed in as Unix seconds; this crate never reads the clock.

use core::net::{IpAddr, SocketAddr};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

/// Length of a nonce in bytes (ASCII hex characters).
pub const NONCE_LEN: usize = 48;

/// Bytes of the HMAC kept in the nonce. 128 bits is far more than an
/// attacker could guess before the nonce expires.
const TAG_LEN: usize = 16;

/// Issues and checks nonces with a server secret.
#[derive(Clone)]
pub struct Nonces {
    /// HMAC already keyed with the secret; cloned for each nonce.
    mac: HmacSha1,
    /// How long a nonce stays valid, in seconds.
    lifetime_secs: u64,
}

impl Nonces {
    /// Creates a nonce issuer.
    ///
    /// `secret` should be random and kept private, for example 32 bytes
    /// from the operating system's random number generator. All servers
    /// that share it accept each other's nonces. `lifetime_secs` is how
    /// long a nonce stays valid; RFC 8489 suggests about an hour.
    ///
    /// # Panics
    ///
    /// Never: HMAC accepts a key of any length, so keying it cannot fail.
    #[must_use]
    pub fn new(secret: &[u8], lifetime_secs: u64) -> Self {
        Self {
            mac: HmacSha1::new_from_slice(secret).expect("HMAC accepts keys of any length"),
            lifetime_secs,
        }
    }

    /// Issues a nonce for `client`, valid until `now + lifetime`.
    #[must_use]
    pub fn issue(&self, client: SocketAddr, now: u64) -> Nonce {
        let expiry = now.saturating_add(self.lifetime_secs);
        let tag = self.tag(expiry, client).finalize().into_bytes();

        let mut bytes = [0u8; NONCE_LEN];
        write_hex(&expiry.to_be_bytes(), &mut bytes[..16]);
        write_hex(&tag[..TAG_LEN], &mut bytes[16..]);
        Nonce { bytes }
    }

    /// Whether `nonce` was issued by this server for `client` and has not
    /// expired at `now`.
    ///
    /// The tag is compared in constant time.
    #[must_use]
    pub fn is_valid(&self, nonce: &[u8], client: SocketAddr, now: u64) -> bool {
        let Some((expiry_hex, tag_hex)) = nonce
            .split_at_checked(16)
            .filter(|(_, tag_hex)| tag_hex.len() == 2 * TAG_LEN)
        else {
            return false;
        };
        let (Some(expiry), Some(tag)) =
            (decode_hex::<8>(expiry_hex), decode_hex::<TAG_LEN>(tag_hex))
        else {
            return false;
        };
        let expiry = u64::from_be_bytes(expiry);

        now <= expiry && self.tag(expiry, client).verify_truncated_left(&tag).is_ok()
    }

    /// HMAC over the expiry and the client's address.
    fn tag(&self, expiry: u64, client: SocketAddr) -> HmacSha1 {
        let mut mac = self.mac.clone();
        mac.update(&expiry.to_be_bytes());
        match client.ip() {
            IpAddr::V4(ip) => mac.update(&ip.octets()),
            IpAddr::V6(ip) => mac.update(&ip.octets()),
        }
        mac.update(&client.port().to_be_bytes());
        mac
    }
}

/// A nonce issued by [`Nonces::issue`]: 48 ASCII hex characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nonce {
    bytes: [u8; NONCE_LEN],
}

impl Nonce {
    /// The nonce as bytes, ready for a NONCE attribute.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.bytes
    }
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Writes `input` as lowercase hex into `out`, two characters per byte.
fn write_hex(input: &[u8], out: &mut [u8]) {
    for (byte, pair) in input.iter().zip(out.chunks_exact_mut(2)) {
        pair[0] = HEX_DIGITS[usize::from(byte >> 4)];
        pair[1] = HEX_DIGITS[usize::from(byte & 0x0F)];
    }
}

/// Reads exactly `N` bytes of lowercase hex.
fn decode_hex<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    fn digit(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    if text.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(text.chunks_exact(2)) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn nonces() -> Nonces {
        Nonces::new(b"server secret", 3600)
    }

    fn client() -> SocketAddr {
        "203.0.113.7:54321".parse().unwrap()
    }

    #[test]
    fn a_nonce_is_48_hex_characters_starting_with_the_expiry() {
        let nonce = nonces().issue(client(), NOW);
        assert_eq!(nonce.as_bytes().len(), NONCE_LEN);
        assert!(nonce.as_bytes().iter().all(u8::is_ascii_hexdigit));
        // NOW + 3600 = 1_800_003_600 = 0x6B49_E010.
        assert_eq!(&nonce.as_bytes()[..16], b"000000006b49e010");
    }

    #[test]
    fn valid_until_it_expires() {
        let nonces = nonces();
        let nonce = nonces.issue(client(), NOW);
        assert!(nonces.is_valid(nonce.as_bytes(), client(), NOW));
        assert!(nonces.is_valid(nonce.as_bytes(), client(), NOW + 3600));
        assert!(!nonces.is_valid(nonce.as_bytes(), client(), NOW + 3601));
    }

    #[test]
    fn only_valid_for_the_client_it_was_issued_to() {
        let nonces = nonces();
        let nonce = nonces.issue(client(), NOW);
        let other_port: SocketAddr = "203.0.113.7:54322".parse().unwrap();
        let other_ip: SocketAddr = "203.0.113.8:54321".parse().unwrap();
        assert!(!nonces.is_valid(nonce.as_bytes(), other_port, NOW));
        assert!(!nonces.is_valid(nonce.as_bytes(), other_ip, NOW));
    }

    #[test]
    fn cannot_be_forged_or_extended() {
        let nonces = nonces();
        let mut nonce = *nonces.issue(client(), NOW).as_bytes();
        // Push the expiry forward by changing its last hex digit: the tag no
        // longer matches.
        nonce[15] = b'f';
        assert!(!nonces.is_valid(&nonce, client(), NOW));

        // A different secret does not accept it.
        let issued = nonces.issue(client(), NOW);
        assert!(!Nonces::new(b"other secret", 3600).is_valid(issued.as_bytes(), client(), NOW));
    }

    #[test]
    fn rejects_malformed_nonces() {
        let nonces = nonces();
        let nonce = nonces.issue(client(), NOW);
        assert!(!nonces.is_valid(&nonce.as_bytes()[..47], client(), NOW));
        assert!(!nonces.is_valid(b"", client(), NOW));
        let mut upper = *nonce.as_bytes();
        upper.make_ascii_uppercase();
        assert!(!nonces.is_valid(&upper, client(), NOW));
    }

    #[test]
    fn hex_round_trips() {
        let mut text = [0u8; 8];
        write_hex(&[0x00, 0x7F, 0xA5, 0xFF], &mut text);
        assert_eq!(&text, b"007fa5ff");
        assert_eq!(decode_hex::<4>(&text), Some([0x00, 0x7F, 0xA5, 0xFF]));
        assert_eq!(decode_hex::<4>(b"007fa5fg"), None);
    }
}
