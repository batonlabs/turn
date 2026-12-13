//! Server side of the long-term credential mechanism (RFC 8489,
//! section 9.2.4).
//!
//! The exchange, as TURN uses it:
//!
//! 1. The client sends a request with no credentials.
//! 2. The server rejects it with 401, a REALM and a fresh NONCE.
//! 3. The client retries with USERNAME, REALM, NONCE and
//!    MESSAGE-INTEGRITY keyed with `MD5(username:realm:password)`.
//! 4. The server checks it and either accepts it or rejects it again.
//!
//! [`Authenticator::authenticate`] runs the checks in the order the RFC
//! gives, and [`Authenticator::write_rejection`] adds the attributes the
//! matching error response needs.

use core::net::SocketAddr;

use crate::{
    AttributeType, EncodeError, ErrorCode, LONG_TERM_KEY_LEN, Message, MessageWriter, Nonces,
};

/// Checks requests against long-term credentials for one realm.
#[derive(Clone)]
pub struct Authenticator {
    realm: String,
    nonces: Nonces,
}

/// The result of [`Authenticator::authenticate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authentication<'a> {
    /// Every check passed.
    Authenticated {
        /// The USERNAME the client sent.
        username: &'a [u8],
        /// The long-term key for that user. Responses to this request
        /// should carry MESSAGE-INTEGRITY computed with it.
        key: [u8; LONG_TERM_KEY_LEN],
    },
    /// The request must be answered with an error response.
    Rejected(Rejection),
}

/// Why a request was rejected, which decides the error response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// 400: MESSAGE-INTEGRITY without USERNAME, REALM or NONCE.
    BadRequest,
    /// 401: no credentials, unknown user, or wrong password. The
    /// response carries REALM and a new NONCE so the client can retry.
    Unauthorized,
    /// 438: right password, but the NONCE expired or was not issued to
    /// this client. The response carries a new NONCE.
    StaleNonce,
}

impl Rejection {
    /// The error code for this rejection.
    #[must_use]
    pub fn code(self) -> ErrorCode {
        match self {
            Self::BadRequest => ErrorCode::BAD_REQUEST,
            Self::Unauthorized => ErrorCode::UNAUTHORIZED,
            Self::StaleNonce => ErrorCode::STALE_NONCE,
        }
    }

    /// The reason phrase used in the error response.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::BadRequest => "Bad Request",
            Self::Unauthorized => "Unauthenticated",
            Self::StaleNonce => "Stale Nonce",
        }
    }
}

impl Authenticator {
    /// Creates an authenticator for `realm`, issuing nonces with `nonces`.
    ///
    /// RFC 8489 recommends the provider's domain name as the realm.
    #[must_use]
    pub fn new(realm: &str, nonces: Nonces) -> Self {
        Self {
            realm: realm.to_owned(),
            nonces,
        }
    }

    /// The realm sent in challenges.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// Checks a request's credentials, in the order RFC 8489 section
    /// 9.2.4 gives.
    ///
    /// `client` is the address the request came from and `now` is the
    /// time in Unix seconds. `key_for` looks up the long-term key for a
    /// username, usually [`long_term_key`](crate::long_term_key) with
    /// this realm and the user's password, or `None` if there is no
    /// such user.
    pub fn authenticate<'a>(
        &self,
        request: &Message<'a>,
        client: SocketAddr,
        now: u64,
        key_for: impl FnOnce(&[u8]) -> Option<[u8; LONG_TERM_KEY_LEN]>,
    ) -> Authentication<'a> {
        use Authentication::{Authenticated, Rejected};

        // 1. No credentials at all: challenge.
        if request
            .attribute(AttributeType::MESSAGE_INTEGRITY)
            .is_none()
        {
            return Rejected(Rejection::Unauthorized);
        }

        // 2. Credentials, but incomplete.
        let (Some(username), Some(_realm), Some(nonce)) = (
            request.attribute(AttributeType::USERNAME),
            request.attribute(AttributeType::REALM),
            request.attribute(AttributeType::NONCE),
        ) else {
            return Rejected(Rejection::BadRequest);
        };
        let username = username.value();

        // 3. Unknown user.
        let Some(key) = key_for(username) else {
            return Rejected(Rejection::Unauthorized);
        };

        // 4. Wrong password, or the message was changed.
        if request.verify_integrity(&key).is_err() {
            return Rejected(Rejection::Unauthorized);
        }

        // 5. Right password, but an expired or foreign nonce. Checked last,
        //    so only a client that proved its password learns this.
        if !self.nonces.is_valid(nonce.value(), client, now) {
            return Rejected(Rejection::StaleNonce);
        }

        Authenticated { username, key }
    }

    /// Adds the attributes for an error response to `rejection`:
    /// ERROR-CODE, plus REALM and a new NONCE for 401 and 438.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if the buffer has no room.
    pub fn write_rejection(
        &self,
        writer: &mut MessageWriter<'_>,
        rejection: Rejection,
        client: SocketAddr,
        now: u64,
    ) -> Result<(), EncodeError> {
        writer.add_error_code(rejection.code(), rejection.reason())?;
        // A 400 means the client did not send what is needed to retry
        // usefully, so it gets no challenge (RFC 8489 section 9.2.4).
        if rejection != Rejection::BadRequest {
            writer.add_attribute(AttributeType::REALM, self.realm.as_bytes())?;
            let nonce = self.nonces.issue(client, now);
            writer.add_attribute(AttributeType::NONCE, nonce.as_bytes())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Class, MessageType, Method, decode_error_code, long_term_key};

    const REALM: &str = "example.org";
    const NOW: u64 = 1_800_000_000;
    const TRANSACTION_ID: [u8; 12] = [3; 12];
    const REQUEST: MessageType = MessageType::new(Method::BINDING, Class::Request);
    const ERROR: MessageType = MessageType::new(Method::BINDING, Class::ErrorResponse);

    fn authenticator() -> Authenticator {
        Authenticator::new(REALM, Nonces::new(b"server secret", 3600))
    }

    fn client() -> SocketAddr {
        "203.0.113.7:54321".parse().unwrap()
    }

    /// The only user: "alice" with password "secret".
    fn key_for(username: &[u8]) -> Option<[u8; 16]> {
        (username == b"alice").then(|| long_term_key(b"alice", REALM.as_bytes(), b"secret"))
    }

    /// Builds a request with whichever credential attributes are given.
    fn request(
        buf: &mut [u8],
        username: Option<&[u8]>,
        nonce: Option<&[u8]>,
        password: Option<&[u8]>,
    ) -> usize {
        let mut writer = MessageWriter::new(buf, REQUEST, &TRANSACTION_ID).unwrap();
        if let Some(username) = username {
            writer
                .add_attribute(AttributeType::USERNAME, username)
                .unwrap();
            writer
                .add_attribute(AttributeType::REALM, REALM.as_bytes())
                .unwrap();
        }
        if let Some(nonce) = nonce {
            writer.add_attribute(AttributeType::NONCE, nonce).unwrap();
        }
        if let Some(password) = password {
            let key = long_term_key(username.unwrap_or_default(), REALM.as_bytes(), password);
            writer.add_message_integrity(&key).unwrap();
        }
        writer.finish().len()
    }

    fn check(buf: &[u8], client: SocketAddr, now: u64) -> Authentication<'_> {
        authenticator().authenticate(&Message::parse(buf).unwrap(), client, now, key_for)
    }

    fn fresh_nonce() -> [u8; 48] {
        *Nonces::new(b"server secret", 3600)
            .issue(client(), NOW)
            .as_bytes()
    }

    #[test]
    fn no_credentials_gets_a_401() {
        let mut buf = [0u8; 256];
        let len = request(&mut buf, None, None, None);
        assert_eq!(
            check(&buf[..len], client(), NOW),
            Authentication::Rejected(Rejection::Unauthorized)
        );
    }

    #[test]
    fn integrity_without_nonce_gets_a_400() {
        let mut buf = [0u8; 256];
        let len = request(&mut buf, Some(b"alice"), None, Some(b"secret"));
        assert_eq!(
            check(&buf[..len], client(), NOW),
            Authentication::Rejected(Rejection::BadRequest)
        );
    }

    #[test]
    fn unknown_user_or_wrong_password_gets_a_401() {
        let nonce = fresh_nonce();
        let mut buf = [0u8; 256];
        let len = request(&mut buf, Some(b"mallory"), Some(&nonce), Some(b"secret"));
        assert_eq!(
            check(&buf[..len], client(), NOW),
            Authentication::Rejected(Rejection::Unauthorized)
        );
        let len = request(&mut buf, Some(b"alice"), Some(&nonce), Some(b"guess"));
        assert_eq!(
            check(&buf[..len], client(), NOW),
            Authentication::Rejected(Rejection::Unauthorized)
        );
    }

    #[test]
    fn expired_or_foreign_nonce_gets_a_438() {
        let nonce = fresh_nonce();
        let mut buf = [0u8; 256];
        let len = request(&mut buf, Some(b"alice"), Some(&nonce), Some(b"secret"));
        assert_eq!(
            check(&buf[..len], client(), NOW + 3601),
            Authentication::Rejected(Rejection::StaleNonce)
        );
        let other_client: SocketAddr = "203.0.113.7:1".parse().unwrap();
        assert_eq!(
            check(&buf[..len], other_client, NOW),
            Authentication::Rejected(Rejection::StaleNonce)
        );
    }

    #[test]
    fn right_credentials_are_accepted() {
        let nonce = fresh_nonce();
        let mut buf = [0u8; 256];
        let len = request(&mut buf, Some(b"alice"), Some(&nonce), Some(b"secret"));
        assert_eq!(
            check(&buf[..len], client(), NOW),
            Authentication::Authenticated {
                username: b"alice",
                key: long_term_key(b"alice", REALM.as_bytes(), b"secret"),
            }
        );
    }

    #[test]
    fn a_400_has_no_challenge() {
        let mut buf = [0u8; 256];
        let mut writer = MessageWriter::new(&mut buf, ERROR, &TRANSACTION_ID).unwrap();
        authenticator()
            .write_rejection(&mut writer, Rejection::BadRequest, client(), NOW)
            .unwrap();
        let response = Message::parse(writer.finish()).unwrap();
        let code = decode_error_code(
            response
                .attribute(AttributeType::ERROR_CODE)
                .unwrap()
                .value(),
        );
        assert_eq!(code.unwrap().code, ErrorCode::BAD_REQUEST);
        assert_eq!(response.attribute(AttributeType::REALM), None);
        assert_eq!(response.attribute(AttributeType::NONCE), None);
    }

    #[test]
    fn full_challenge_and_retry() {
        let server = authenticator();

        // 1. Request without credentials.
        let mut buf = [0u8; 256];
        let len = request(&mut buf, None, None, None);
        let first = Message::parse(&buf[..len]).unwrap();
        let Authentication::Rejected(rejection) =
            server.authenticate(&first, client(), NOW, key_for)
        else {
            panic!("expected a rejection");
        };

        // 2. The server's 401 with REALM and NONCE.
        let mut response_buf = [0u8; 256];
        let mut writer = MessageWriter::new(&mut response_buf, ERROR, &TRANSACTION_ID).unwrap();
        server
            .write_rejection(&mut writer, rejection, client(), NOW)
            .unwrap();
        let challenge = Message::parse(writer.finish()).unwrap();
        let code = decode_error_code(
            challenge
                .attribute(AttributeType::ERROR_CODE)
                .unwrap()
                .value(),
        );
        assert_eq!(code.unwrap().code, ErrorCode::UNAUTHORIZED);
        assert_eq!(
            challenge.attribute(AttributeType::REALM).unwrap().value(),
            REALM.as_bytes()
        );
        let nonce = challenge.attribute(AttributeType::NONCE).unwrap().value();

        // 3. The client retries with the nonce and its password, a minute later.
        let mut retry_buf = [0u8; 256];
        let len = request(&mut retry_buf, Some(b"alice"), Some(nonce), Some(b"secret"));
        let retry = Message::parse(&retry_buf[..len]).unwrap();
        assert!(matches!(
            server.authenticate(&retry, client(), NOW + 60, key_for),
            Authentication::Authenticated {
                username: b"alice",
                ..
            }
        ));
    }
}
