//! TURN: Traversal Using Relays around NAT (RFC 8656).
//!
//! TURN is an extension of STUN: it reuses the STUN message format and
//! adds methods, attributes and error codes for asking a server to relay
//! traffic. This crate defines those additions on top of the `stun`
//! crate. Like `stun`, it does no I/O.

mod allocation;
pub mod attribute;
mod channel;
pub mod error_code;
pub mod method;
pub mod stream;

pub use allocation::{
    Allocation, AllocationError, Allocations, CHANNEL_LIFETIME, FiveTuple, Lifetimes,
    PERMISSION_LIFETIME, Refreshed, Transport,
};
pub use channel::{
    CHANNEL_DATA_HEADER_LEN, ChannelData, ChannelDataError, ChannelNumber, Channels,
    channel_data_header, is_channel_data,
};
