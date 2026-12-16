//! TURN REST credentials (draft-uberti-behave-turn-rest).
//!
//! Most TURN deployments do not keep a list of users. Instead, the
//! application's backend and the TURN server share a secret, and the
//! backend hands each client short-lived credentials made from it:
//!
//! ```text
//! username = "<expiry, Unix seconds>:<user id>"     e.g. "1800003600:alice"
//! password = base64(HMAC-SHA1(shared secret, username))
//! ```
//!
//! The TURN server needs no database: given a username it recomputes the
//! password from the secret, and the expiry inside the username tells it
//! whether the credentials are still valid. The client uses them as
//! ordinary long-term credentials, so the MESSAGE-INTEGRITY key is still
//! `MD5(username:realm:password)`.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::{LONG_TERM_KEY_LEN, long_term_key};

type HmacSha1 = Hmac<Sha1>;

/// Length of a TURN REST password: base64 of a 20-byte HMAC-SHA1.
pub const REST_PASSWORD_LEN: usize = 28;

/// Issues and checks TURN REST credentials with a shared secret.
#[derive(Clone)]
pub struct RestCredentials {
    /// HMAC already keyed with the shared secret.
    mac: HmacSha1,
}

impl RestCredentials {
    /// Creates a credential checker from the secret shared with the
    /// application's backend.
    ///
    /// # Panics
    ///
    /// Never: HMAC accepts a key of any length, so keying it cannot fail.
    #[must_use]
    pub fn new(shared_secret: &[u8]) -> Self {
        Self {
            mac: HmacSha1::new_from_slice(shared_secret).expect("HMAC accepts keys of any length"),
        }
    }

    /// The password for `username`: base64 of HMAC-SHA1(secret, username).
    #[must_use]
    pub fn password(&self, username: &[u8]) -> [u8; REST_PASSWORD_LEN] {
        let mut mac = self.mac.clone();
        mac.update(username);
        let tag: [u8; 20] = mac.finalize().into_bytes().into();
        base64_20(&tag)
    }

    /// Issues credentials for `user` that expire at `expiry` (Unix
    /// seconds). Returns the username and password to give the client.
    #[must_use]
    pub fn issue(&self, user: &str, expiry: u64) -> (String, String) {
        let username = format!("{expiry}:{user}");
        let password = self.password(username.as_bytes());
        // Base64 output is always ASCII.
        let password = String::from_utf8_lossy(&password).into_owned();
        (username, password)
    }

    /// The long-term key for `username`, or `None` if the username has no
    /// expiry or has expired at `now`.
    ///
    /// Use it as the `key_for` lookup in
    /// [`Authenticator::authenticate`](crate::Authenticator::authenticate).
    /// A wrong password is not detected here: it shows up as a
    /// MESSAGE-INTEGRITY mismatch, because the client keyed its HMAC with
    /// a different password than the one computed here.
    #[must_use]
    pub fn key_for(
        &self,
        username: &[u8],
        realm: &[u8],
        now: u64,
    ) -> Option<[u8; LONG_TERM_KEY_LEN]> {
        let expiry = parse_expiry(username)?;
        if now > expiry {
            return None;
        }
        Some(long_term_key(username, realm, &self.password(username)))
    }

    /// When `username` expires, in Unix seconds: the decimal digits
    /// before its first `:`, or the whole username if it has none.
    /// `None` if they are missing or not a number.
    #[must_use]
    pub fn expiry(username: &[u8]) -> Option<u64> {
        parse_expiry(username)
    }
}

/// Reads the expiry at the start of a username: the decimal digits
/// before the first `:`, or the whole username if there is no `:`.
fn parse_expiry(username: &[u8]) -> Option<u64> {
    let digits = username.split(|&b| b == b':').next()?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    digits.iter().try_fold(0u64, |value, &digit| {
        value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    })
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 (RFC 4648) of a 20-byte value: 28 characters.
fn base64_20(input: &[u8; 20]) -> [u8; REST_PASSWORD_LEN] {
    let mut out = [0u8; REST_PASSWORD_LEN];
    base64_encode(input, &mut out);
    out
}

/// Writes standard base64 (RFC 4648, with `=` padding) of `input` into
/// `out`, which must hold `4 * ceil(input.len() / 3)` bytes.
///
/// Every 3 input bytes (24 bits) become 4 characters of 6 bits each. A
/// final group of 1 or 2 bytes is padded with `=`.
fn base64_encode(input: &[u8], out: &mut [u8]) {
    for (group, chars) in input.chunks(3).zip(out.chunks_exact_mut(4)) {
        let b0 = group[0];
        let b1 = group.get(1).copied().unwrap_or(0);
        let b2 = group.get(2).copied().unwrap_or(0);
        let bits = u32::from(b0) << 16 | u32::from(b1) << 8 | u32::from(b2);

        for (i, char) in chars.iter_mut().enumerate() {
            let sextet = (bits >> (18 - 6 * i)) & 0b11_1111;
            *char = BASE64_ALPHABET[sextet as usize];
        }
        // 1 byte fills 2 characters, 2 bytes fill 3; the rest is padding.
        for char in &mut chars[group.len() + 1..] {
            *char = b'=';
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: &[u8] = b"example.org";
    const USERNAME: &[u8] = b"1800003600:alice";

    fn rest() -> RestCredentials {
        RestCredentials::new(b"shared secret")
    }

    #[test]
    fn base64_matches_rfc_4648() {
        // Test vectors from RFC 4648, section 10.
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            let mut out = vec![0u8; expected.len()];
            base64_encode(input.as_bytes(), &mut out);
            assert_eq!(out, expected.as_bytes(), "base64({input:?})");
        }
    }

    #[test]
    fn reads_the_expiry_from_the_username() {
        assert_eq!(RestCredentials::expiry(USERNAME), Some(1_800_003_600));
        assert_eq!(RestCredentials::expiry(b"1800003600"), Some(1_800_003_600));
        assert_eq!(RestCredentials::expiry(b"alice:1800003600"), None);
        assert_eq!(RestCredentials::expiry(b""), None);
    }

    #[test]
    fn password_is_base64_of_hmac_sha1() {
        // Computed independently with Python's hmac and base64 modules.
        assert_eq!(&rest().password(USERNAME), b"C9Eeuqz1VIMKYu2Y0DMC+Wd/3GI=");
    }

    #[test]
    fn issue_builds_username_and_password() {
        let (username, password) = rest().issue("alice", 1_800_003_600);
        assert_eq!(username, "1800003600:alice");
        assert_eq!(password, "C9Eeuqz1VIMKYu2Y0DMC+Wd/3GI=");
    }

    #[test]
    fn key_is_the_long_term_key_of_the_rest_password() {
        let key = rest().key_for(USERNAME, REALM, 1_800_000_000).unwrap();
        assert_eq!(
            key,
            long_term_key(USERNAME, REALM, b"C9Eeuqz1VIMKYu2Y0DMC+Wd/3GI=")
        );
    }

    #[test]
    fn expired_or_malformed_usernames_have_no_key() {
        let rest = rest();
        assert!(rest.key_for(USERNAME, REALM, 1_800_003_600).is_some());
        assert_eq!(rest.key_for(USERNAME, REALM, 1_800_003_601), None);
        assert_eq!(rest.key_for(b"alice", REALM, 0), None);
        assert_eq!(rest.key_for(b":alice", REALM, 0), None);
        assert_eq!(rest.key_for(b"99999999999999999999999:x", REALM, 0), None);
        // An expiry with no user part is accepted.
        assert!(rest.key_for(b"1800003600", REALM, 0).is_some());
    }

    #[test]
    fn a_different_secret_gives_a_different_password() {
        assert_ne!(
            rest().password(USERNAME),
            RestCredentials::new(b"other secret").password(USERNAME)
        );
    }
}
