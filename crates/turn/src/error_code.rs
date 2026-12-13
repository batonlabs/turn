//! TURN error codes (RFC 8656, section 19).

use stun::ErrorCode;

/// 403 Forbidden: valid, but not allowed by policy (for example, a peer
/// address the server refuses to relay to).
pub const FORBIDDEN: ErrorCode = code(403);

/// 437 Allocation Mismatch: the request needs an allocation and there is
/// none, or it needs none and there is one.
pub const ALLOCATION_MISMATCH: ErrorCode = code(437);

/// 440 Address Family not Supported: the server does not support the
/// requested address family (IPv4 or IPv6).
pub const ADDRESS_FAMILY_NOT_SUPPORTED: ErrorCode = code(440);

/// 441 Wrong Credentials: a request on an allocation used different
/// credentials from the ones that created it.
pub const WRONG_CREDENTIALS: ErrorCode = code(441);

/// 442 Unsupported Transport Protocol: REQUESTED-TRANSPORT asked for a
/// protocol other than UDP.
pub const UNSUPPORTED_TRANSPORT_PROTOCOL: ErrorCode = code(442);

/// 443 Peer Address Family Mismatch: the peer address is IPv4 and the
/// relayed address IPv6, or the other way round.
pub const PEER_ADDRESS_FAMILY_MISMATCH: ErrorCode = code(443);

/// 486 Allocation Quota Reached: this username has too many allocations.
pub const ALLOCATION_QUOTA_REACHED: ErrorCode = code(486);

/// 508 Insufficient Capacity: the server has no relayed address to give,
/// for example because it is out of ports.
pub const INSUFFICIENT_CAPACITY: ErrorCode = code(508);

/// Builds an error code constant; a value outside 300 to 699 fails to
/// compile.
const fn code(value: u16) -> ErrorCode {
    match ErrorCode::new(value) {
        Some(code) => code,
        None => panic!("error code outside 300 to 699"),
    }
}
