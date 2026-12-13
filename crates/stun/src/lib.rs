//! STUN message parsing and encoding (RFC 8489).
//!
//! This crate does no I/O: it reads and writes STUN messages in byte
//! buffers that the caller owns. Parsing borrows from the input buffer
//! and never allocates.

mod address;
mod attribute;
mod auth;
mod credentials;
mod error_code;
mod fingerprint;
mod header;
mod integrity;
mod message;
mod message_type;
mod nonce;
mod rest;
mod unknown_attributes;
mod writer;

pub use address::{AddressError, decode_xor_address, xor_address};
pub use attribute::{AttributeError, AttributeType, Attributes, RawAttribute};
pub use auth::{Authentication, Authenticator, Rejection};
pub use credentials::{LONG_TERM_KEY_LEN, long_term_key};
pub use error_code::{ErrorCode, ErrorCodeAttribute, ErrorCodeError, decode_error_code};
pub use fingerprint::{FingerprintError, crc32, fingerprint, verify_fingerprint};
pub use header::{HEADER_LEN, Header, HeaderError, MAGIC_COOKIE, TRANSACTION_ID_LEN};
pub use integrity::IntegrityError;
pub use message::{Message, MessageError};
pub use message_type::{Class, MessageType, Method};
pub use nonce::{NONCE_LEN, Nonce, Nonces};
pub use rest::{REST_PASSWORD_LEN, RestCredentials};
pub use unknown_attributes::{UnknownAttributesError, decode_unknown_attributes};
pub use writer::{EncodeError, MessageWriter};
