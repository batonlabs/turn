//! TURN: Traversal Using Relays around NAT (RFC 8656).
//!
//! TURN is an extension of STUN: it reuses the STUN message format and
//! adds methods, attributes and error codes for asking a server to relay
//! traffic. This crate defines those additions on top of the `stun`
//! crate. Like `stun`, it does no I/O.

pub mod allocation;
pub mod attribute;
pub mod error_code;
pub mod method;

pub use allocation::{
    Allocation, AllocationError, Allocations, FiveTuple, Lifetimes, PERMISSION_LIFETIME, Refreshed,
    Transport,
};
