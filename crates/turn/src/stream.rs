//! Framing TURN messages on a byte stream: TURN over TCP and TLS.
//!
//! Over UDP each datagram holds one message. Over TCP the bytes arrive as
//! a stream, so the receiver must find where each message ends. Both
//! kinds of message carry their own length:
//!
//! ```text
//! STUN:        [type: 2][length: 2][cookie + transaction ID: 16][attributes: length]
//!              total 20 + length, always a multiple of 4
//! ChannelData: [channel: 2][length: 2][data: length][padding]
//!              total 4 + length, padded to a multiple of 4 over TCP
//! ```
//!
//! The first byte tells them apart, as over UDP (RFC 7983): 0 to 3 is
//! STUN, 64 to 79 is ChannelData (to 127 with [`Channels::Rfc5766`]). Anything else means the stream is not
//! carrying TURN (a TLS handshake starts with 22, for example) or has
//! lost its place, and should be closed.
//!
//! ChannelData must be padded over TCP and TLS (RFC 8656, section 12.5),
//! so every frame starts on a 4-byte boundary.

use core::fmt;

use crate::Channels;

/// Bytes needed to read any frame's length: both headers start with a
/// 2-byte type and a 2-byte length.
const LENGTH_FIELD_END: usize = 4;

/// Size of a STUN header.
const STUN_HEADER_LEN: usize = 20;

/// The largest frame: a STUN message with the largest body.
pub const MAX_FRAME_LEN: usize = STUN_HEADER_LEN + u16::MAX as usize;

/// The length of the frame at the start of `buf`, padding included, or
/// `Ok(None)` if `buf` is too short to tell yet.
///
/// The frame is complete once `buf` holds at least that many bytes.
///
/// # Errors
///
/// Returns [`FrameError`] if the first byte starts neither STUN nor
/// ChannelData, or a STUN length is not a multiple of 4. Either way the
/// stream cannot be read further.
pub fn frame_len(buf: &[u8]) -> Result<Option<usize>, FrameError> {
    frame_len_in(buf, Channels::Rfc8656)
}

/// [`frame_len`], taking ChannelData to start with the first bytes of
/// the channel numbers of `channels`.
///
/// # Errors
///
/// As [`frame_len`].
pub fn frame_len_in(buf: &[u8], channels: Channels) -> Result<Option<usize>, FrameError> {
    // Even one byte is enough to reject garbage early.
    let Some(&first_byte) = buf.first() else {
        return Ok(None);
    };
    let is_stun = first_byte <= 3;
    if !is_stun && !channels.is_channel_data(first_byte) {
        return Err(FrameError::NotTurn { first_byte });
    }
    let Some(header) = buf.first_chunk::<LENGTH_FIELD_END>() else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if !is_stun {
        // ChannelData: header, data, then padding to a multiple of 4.
        return Ok(Some((LENGTH_FIELD_END + length).next_multiple_of(4)));
    }
    if length.is_multiple_of(4) {
        Ok(Some(STUN_HEADER_LEN + length))
    } else {
        Err(FrameError::UnalignedStun { length })
    }
}

/// The bytes of a ChannelData frame as sent over TCP or TLS: `frame`
/// (header and data) followed by zeros to a multiple of 4.
#[must_use]
pub fn stream_padding(frame_len: usize) -> usize {
    frame_len.next_multiple_of(4) - frame_len
}

/// Why a stream cannot be framed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The first byte is neither STUN (0 to 3) nor ChannelData (64 to 79).
    NotTurn {
        /// The offending byte.
        first_byte: u8,
    },
    /// A STUN header claims a length that is not a multiple of 4.
    UnalignedStun {
        /// The claimed length.
        length: usize,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTurn { first_byte } => {
                write!(
                    f,
                    "first byte {first_byte:#04x} starts neither STUN nor ChannelData"
                )
            }
            Self::UnalignedStun { length } => {
                write!(f, "STUN length {length} is not a multiple of 4")
            }
        }
    }
}

impl std::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_four_bytes_to_tell() {
        assert_eq!(frame_len(&[]), Ok(None));
        assert_eq!(frame_len(&[0x00, 0x01, 0x00]), Ok(None));
        assert_eq!(frame_len(&[0x40]), Ok(None));
    }

    #[test]
    fn stun_frames_are_the_header_plus_the_body() {
        // Binding request with an empty body, then one with 8 bytes.
        assert_eq!(frame_len(&[0x00, 0x01, 0x00, 0x00]), Ok(Some(20)));
        assert_eq!(frame_len(&[0x01, 0x01, 0x00, 0x08]), Ok(Some(28)));
        assert_eq!(frame_len(&[0x00, 0x01, 0xFF, 0xFC]), Ok(Some(20 + 0xFFFC)));
    }

    #[test]
    fn channel_data_frames_are_padded_to_four() {
        assert_eq!(frame_len(&[0x40, 0x00, 0x00, 0x00]), Ok(Some(4)));
        assert_eq!(frame_len(&[0x40, 0x00, 0x00, 0x01]), Ok(Some(8)));
        assert_eq!(frame_len(&[0x4F, 0xFF, 0x00, 0x04]), Ok(Some(8)));
        assert_eq!(frame_len(&[0x40, 0x01, 0x00, 0x05]), Ok(Some(12)));
        assert_eq!(stream_padding(4 + 5), 3);
        assert_eq!(stream_padding(8), 0);
    }

    #[test]
    fn rejects_bytes_that_are_not_turn_from_the_first_byte() {
        // A TLS ClientHello sent to the plain TCP port starts with 0x16.
        assert_eq!(
            frame_len(&[0x16]),
            Err(FrameError::NotTurn { first_byte: 0x16 })
        );
        // RTP, and the channel numbers RFC 8656 reserves.
        assert_eq!(
            frame_len(&[0x80]),
            Err(FrameError::NotTurn { first_byte: 0x80 })
        );
        assert_eq!(
            frame_len(&[0x50]),
            Err(FrameError::NotTurn { first_byte: 0x50 })
        );
        assert_eq!(
            frame_len(&[0x00, 0x01, 0x00, 0x05]),
            Err(FrameError::UnalignedStun { length: 5 })
        );
    }

    #[test]
    fn largest_frames_fit_the_limit() {
        // The largest STUN body that is a multiple of 4.
        assert_eq!(frame_len(&[0x00, 0x01, 0xFF, 0xFC]), Ok(Some(20 + 65532)));
        assert_eq!(frame_len(&[0x40, 0x00, 0xFF, 0xFF]), Ok(Some(65540)));
        const { assert!(20 + 65532 <= MAX_FRAME_LEN && 65540 <= MAX_FRAME_LEN) };
    }
}
