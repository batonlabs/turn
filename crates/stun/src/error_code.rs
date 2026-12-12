//! ERROR-CODE (RFC 8489, section 14.8).
//!
//! Error responses carry a numeric code (300 to 699, like HTTP) and a
//! human-readable reason phrase:
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |           Reserved, should be 0         |Class|     Number    |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |      Reason Phrase (variable)                                ..
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! The code is split in two: `Class` is the hundreds digit (3 bits,
//! 3 to 6) and `Number` is the rest (0 to 99). So 401 is class 4,
//! number 1, and the four bytes are `00 00 04 01`.

use core::fmt;

/// Bytes before the reason phrase: reserved (2), class (1), number (1).
pub(crate) const ERROR_CODE_HEADER_LEN: usize = 4;

/// Longest reason phrase allowed, in bytes (RFC 8489: under 128
/// characters, at most 763 bytes of UTF-8).
pub(crate) const MAX_REASON_LEN: usize = 763;

/// A STUN error code, 300 to 699.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ErrorCode(u16);

impl ErrorCode {
    /// 300 Try Alternate: use the server named in ALTERNATE-SERVER.
    pub const TRY_ALTERNATE: Self = Self(300);
    /// 400 Bad Request: the request was malformed.
    pub const BAD_REQUEST: Self = Self(400);
    /// 401 Unauthorized: credentials are missing or wrong. The response
    /// carries REALM and NONCE so the client can retry.
    pub const UNAUTHORIZED: Self = Self(401);
    /// 420 Unknown Attribute: the request had a comprehension-required
    /// attribute the server does not understand.
    pub const UNKNOWN_ATTRIBUTE: Self = Self(420);
    /// 438 Stale Nonce: the NONCE has expired; retry with the new one.
    pub const STALE_NONCE: Self = Self(438);
    /// 500 Server Error: a temporary failure on the server.
    pub const SERVER_ERROR: Self = Self(500);

    /// Returns the error code, or `None` if it is outside 300 to 699.
    #[must_use]
    pub const fn new(code: u16) -> Option<Self> {
        if code >= 300 && code <= 699 {
            Some(Self(code))
        } else {
            None
        }
    }

    /// The numeric code, such as 401.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// The four bytes that start the attribute value.
    pub(crate) fn to_bytes(self) -> [u8; ERROR_CODE_HEADER_LEN] {
        // 300..=699 / 100 is 3..=6 and % 100 is 0..=99, so both fit in a u8.
        let class = u8::try_from(self.0 / 100).unwrap_or(0);
        let number = u8::try_from(self.0 % 100).unwrap_or(0);
        [0, 0, class, number]
    }
}

/// A decoded ERROR-CODE attribute, borrowed from the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorCodeAttribute<'a> {
    /// The error code, such as 401.
    pub code: ErrorCode,
    /// The reason phrase, such as "Unauthorized".
    pub reason: &'a str,
}

/// Reads an ERROR-CODE attribute value.
///
/// # Errors
///
/// Returns an [`ErrorCodeError`] if the value is shorter than 4 bytes,
/// the class or number is out of range, or the reason is not UTF-8.
pub fn decode_error_code(value: &[u8]) -> Result<ErrorCodeAttribute<'_>, ErrorCodeError> {
    let Some((&[_, _, class_byte, number], reason)) =
        value.split_first_chunk::<ERROR_CODE_HEADER_LEN>()
    else {
        return Err(ErrorCodeError::TooShort { len: value.len() });
    };

    // The class is the low 3 bits; the 5 bits above it are reserved.
    let class = class_byte & 0b111;
    if !(3..=6).contains(&class) || number > 99 {
        return Err(ErrorCodeError::InvalidCode { class, number });
    }
    let code = ErrorCode(u16::from(class) * 100 + u16::from(number));

    let reason = core::str::from_utf8(reason).map_err(|_| ErrorCodeError::ReasonNotUtf8)?;
    Ok(ErrorCodeAttribute { code, reason })
}

/// Why an ERROR-CODE attribute could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCodeError {
    /// The value is shorter than the 4 bytes before the reason.
    TooShort {
        /// Length of the value.
        len: usize,
    },
    /// The class is not 3 to 6, or the number is over 99.
    InvalidCode {
        /// The class (hundreds digit).
        class: u8,
        /// The number (last two digits).
        number: u8,
    },
    /// The reason phrase is not valid UTF-8.
    ReasonNotUtf8,
}

impl fmt::Display for ErrorCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => write!(
                f,
                "ERROR-CODE value is {len} bytes, needs at least {ERROR_CODE_HEADER_LEN}"
            ),
            Self::InvalidCode { class, number } => {
                write!(f, "invalid error code: class {class}, number {number}")
            }
            Self::ReasonNotUtf8 => f.write_str("ERROR-CODE reason phrase is not UTF-8"),
        }
    }
}

impl std::error::Error for ErrorCodeError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_the_code_into_class_and_number() {
        assert_eq!(ErrorCode::UNAUTHORIZED.to_bytes(), [0, 0, 4, 1]);
        assert_eq!(ErrorCode::UNKNOWN_ATTRIBUTE.to_bytes(), [0, 0, 4, 20]);
        assert_eq!(ErrorCode::new(699).unwrap().to_bytes(), [0, 0, 6, 99]);
    }

    #[test]
    fn only_300_to_699_are_valid() {
        assert_eq!(ErrorCode::new(299), None);
        assert_eq!(ErrorCode::new(300), Some(ErrorCode::TRY_ALTERNATE));
        assert_eq!(ErrorCode::new(699).map(ErrorCode::value), Some(699));
        assert_eq!(ErrorCode::new(700), None);
    }

    #[test]
    fn decodes_code_and_reason() {
        let value = [0x00, 0x00, 0x04, 0x01, b'U', b'n', b'a', b'u', b't', b'h'];
        assert_eq!(
            decode_error_code(&value),
            Ok(ErrorCodeAttribute {
                code: ErrorCode::UNAUTHORIZED,
                reason: "Unauth",
            })
        );
    }

    #[test]
    fn allows_an_empty_reason_and_ignores_reserved_bits() {
        let value = [0xFF, 0xFF, 0xF8 | 0x04, 38];
        assert_eq!(
            decode_error_code(&value),
            Ok(ErrorCodeAttribute {
                code: ErrorCode::STALE_NONCE,
                reason: "",
            })
        );
    }

    #[test]
    fn rejects_bad_values() {
        assert_eq!(
            decode_error_code(&[0, 0, 4]),
            Err(ErrorCodeError::TooShort { len: 3 })
        );
        assert_eq!(
            decode_error_code(&[0, 0, 7, 0]),
            Err(ErrorCodeError::InvalidCode {
                class: 7,
                number: 0
            })
        );
        assert_eq!(
            decode_error_code(&[0, 0, 4, 100]),
            Err(ErrorCodeError::InvalidCode {
                class: 4,
                number: 100
            })
        );
        assert_eq!(
            decode_error_code(&[0, 0, 4, 0, 0xFF]),
            Err(ErrorCodeError::ReasonNotUtf8)
        );
    }
}
