//! Channel numbers and the ChannelData frame (RFC 8656, section 12).
//!
//! Once a channel is bound to a peer, data to and from that peer can
//! travel in a ChannelData frame instead of a Send or Data indication:
//! a 4-byte header instead of 36 bytes of STUN.
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |         Channel Number        |            Length             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                       Application Data                        |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! STUN and ChannelData share the client's 5-tuple, so the server tells
//! them apart by the first byte (RFC 7983): 0 to 3 is STUN, 64 to 79
//! (`0x40` to `0x4F`) is ChannelData. That byte range is exactly the
//! high byte of the valid channel numbers, `0x4000` to `0x4FFF`.

use core::fmt;

/// Size of the ChannelData header: channel number and length.
pub const CHANNEL_DATA_HEADER_LEN: usize = 4;

/// A channel number, `0x4000` to `0x4FFF`, or to `0x7FFF` with
/// [`Channels::Rfc5766`].
///
/// RFC 5766 allowed up to `0x7FFF`; RFC 8656 reserves `0x5000` and above
/// so the first byte cannot collide with other protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChannelNumber(u16);

impl ChannelNumber {
    /// The lowest channel number.
    pub const MIN: u16 = 0x4000;
    /// The highest channel number.
    pub const MAX: u16 = 0x4FFF;

    /// Returns the channel number, or `None` if `value` is outside
    /// `0x4000` to `0x4FFF`.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        if value >= Self::MIN && value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The 16-bit value.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }
}

/// Which channel numbers a server accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Channels {
    /// `0x4000` to `0x4FFF`, as RFC 8656 says.
    #[default]
    Rfc8656,
    /// `0x4000` to `0x7FFF`, as RFC 5766 allowed, for clients that still
    /// pick channels above `0x4FFF`. The extra first bytes, 80 to 127,
    /// are ones RFC 9443 gives to QUIC, which a TURN server's client
    /// port does not carry.
    Rfc5766,
}

impl Channels {
    /// The highest channel number accepted.
    #[must_use]
    pub const fn max(self) -> u16 {
        match self {
            Self::Rfc8656 => ChannelNumber::MAX,
            Self::Rfc5766 => 0x7FFF,
        }
    }

    /// The channel number, or `None` if `value` is outside the range.
    #[must_use]
    pub const fn number(self, value: u16) -> Option<ChannelNumber> {
        if value >= ChannelNumber::MIN && value <= self.max() {
            Some(ChannelNumber(value))
        } else {
            None
        }
    }

    /// Whether a packet's first byte marks it as ChannelData: the high
    /// byte of an accepted channel number.
    #[must_use]
    pub const fn is_channel_data(self, first_byte: u8) -> bool {
        first_byte >= 0x40 && first_byte <= self.max().to_be_bytes()[0]
    }
}

/// Whether a packet's first byte marks it as ChannelData (64 to 79).
///
/// Use this to route each packet arriving from a client: STUN starts
/// with 0 to 3, so the two never overlap.
#[must_use]
pub const fn is_channel_data(first_byte: u8) -> bool {
    matches!(first_byte, 0x40..=0x4F)
}

/// A ChannelData frame, borrowed from the buffer it was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelData<'a> {
    channel: ChannelNumber,
    data: &'a [u8],
}

impl<'a> ChannelData<'a> {
    /// Parses a ChannelData frame from the start of `buf`.
    ///
    /// Bytes after the data are ignored: over UDP they are optional
    /// padding. Over TCP the caller frames the stream and must skip the
    /// padding to the next 4-byte boundary itself, see [`Self::wire_len`].
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelDataError`] if `buf` is shorter than the
    /// header, the channel number is outside `0x4000` to `0x4FFF`, or
    /// the length runs past the end of `buf`. The RFC says to drop such
    /// packets silently.
    pub fn parse(buf: &'a [u8]) -> Result<Self, ChannelDataError> {
        Self::parse_in(buf, Channels::Rfc8656)
    }

    /// [`Self::parse`], accepting the channel numbers of `channels`.
    ///
    /// # Errors
    ///
    /// As [`Self::parse`].
    pub fn parse_in(buf: &'a [u8], channels: Channels) -> Result<Self, ChannelDataError> {
        let Some((header, rest)) = buf.split_first_chunk::<CHANNEL_DATA_HEADER_LEN>() else {
            return Err(ChannelDataError::TooShort { len: buf.len() });
        };
        let number = u16::from_be_bytes([header[0], header[1]]);
        let length = u16::from_be_bytes([header[2], header[3]]);
        let channel = channels
            .number(number)
            .ok_or(ChannelDataError::InvalidChannel { number })?;
        let data = rest
            .get(..usize::from(length))
            .ok_or(ChannelDataError::Truncated {
                length,
                available: rest.len(),
            })?;
        Ok(Self { channel, data })
    }

    /// The channel the data travels on.
    #[must_use]
    pub fn channel(&self) -> ChannelNumber {
        self.channel
    }

    /// The application data, without header or padding.
    #[must_use]
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The frame's size on a TCP stream: header plus data, padded to a
    /// multiple of 4. Over UDP no padding is needed.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        (CHANNEL_DATA_HEADER_LEN + self.data.len()).next_multiple_of(4)
    }
}

/// The 4-byte ChannelData header for `len` bytes of data on `channel`.
///
/// Write it in front of the data to frame it. The server can receive a
/// peer's datagram 4 bytes into its buffer and put the header in the
/// gap, so the data is never copied.
#[must_use]
pub const fn channel_data_header(
    channel: ChannelNumber,
    len: u16,
) -> [u8; CHANNEL_DATA_HEADER_LEN] {
    let [c0, c1] = channel.0.to_be_bytes();
    let [l0, l1] = len.to_be_bytes();
    [c0, c1, l0, l1]
}

/// Why a ChannelData frame could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelDataError {
    /// Fewer than 4 bytes: no room for the header.
    TooShort {
        /// Bytes available.
        len: usize,
    },
    /// The channel number is outside `0x4000` to `0x4FFF`.
    InvalidChannel {
        /// The number in the header.
        number: u16,
    },
    /// The length field claims more data than there is.
    Truncated {
        /// The length in the header.
        length: u16,
        /// Bytes after the header.
        available: usize,
    },
}

impl fmt::Display for ChannelDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => write!(
                f,
                "{len} bytes, ChannelData needs at least {CHANNEL_DATA_HEADER_LEN}"
            ),
            Self::InvalidChannel { number } => {
                write!(f, "channel {number:#06x} is outside the accepted range")
            }
            Self::Truncated { length, available } => write!(
                f,
                "ChannelData claims {length} bytes of data, only {available} present"
            ),
        }
    }
}

impl std::error::Error for ChannelDataError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(value: u16) -> ChannelNumber {
        ChannelNumber::new(value).unwrap()
    }

    #[test]
    fn rfc5766_accepts_channels_up_to_0x7fff() {
        let (strict, wide) = (Channels::Rfc8656, Channels::Rfc5766);
        assert_eq!(strict.number(0x5000), None);
        assert_eq!(wide.number(0x5000).map(ChannelNumber::value), Some(0x5000));
        assert_eq!(wide.number(0x7FFF).map(ChannelNumber::value), Some(0x7FFF));
        assert_eq!(wide.number(0x8000), None);
        assert_eq!(wide.number(0x3FFF), None);

        assert!(strict.is_channel_data(0x4F) && !strict.is_channel_data(0x50));
        assert!(wide.is_channel_data(0x50) && wide.is_channel_data(0x7F));
        assert!(!wide.is_channel_data(0x80) && !wide.is_channel_data(0x3F));
        for byte in 0..=255 {
            assert_eq!(strict.is_channel_data(byte), is_channel_data(byte));
        }

        let frame = [0x60, 0x01, 0, 2, b'h', b'i'];
        assert!(ChannelData::parse(&frame).is_err());
        let parsed = ChannelData::parse_in(&frame, wide).unwrap();
        assert_eq!(
            (parsed.channel().value(), parsed.data()),
            (0x6001, &b"hi"[..])
        );
        assert_eq!(
            crate::attribute::decode_channel_number_in(&[0x60, 0x01, 0, 0], wide),
            Ok(wide.number(0x6001))
        );
    }

    #[test]
    fn channel_numbers_are_0x4000_to_0x4fff() {
        assert_eq!(ChannelNumber::new(0x3FFF), None);
        assert_eq!(
            ChannelNumber::new(0x4000).map(ChannelNumber::value),
            Some(0x4000)
        );
        assert_eq!(
            ChannelNumber::new(0x4FFF).map(ChannelNumber::value),
            Some(0x4FFF)
        );
        assert_eq!(ChannelNumber::new(0x5000), None); // allowed by RFC 5766, not RFC 8656
    }

    #[test]
    fn first_byte_separates_channel_data_from_stun() {
        for byte in 0..=3 {
            assert!(!is_channel_data(byte)); // STUN
        }
        for byte in 0x40..=0x4F {
            assert!(is_channel_data(byte));
        }
        assert!(!is_channel_data(0x50));
        assert!(!is_channel_data(0x80)); // RTP
        assert!(!is_channel_data(20)); // DTLS
    }

    #[test]
    fn parses_a_frame_byte_for_byte() {
        let frame = [0x40, 0x01, 0x00, 0x03, b'a', b'b', b'c'];
        let parsed = ChannelData::parse(&frame).unwrap();
        assert_eq!(parsed.channel(), channel(0x4001));
        assert_eq!(parsed.data(), b"abc");
        assert_eq!(parsed.wire_len(), 8); // 4 + 3, padded to 8 on TCP
    }

    #[test]
    fn ignores_trailing_padding_and_accepts_empty_data() {
        let padded = [0x40, 0x00, 0x00, 0x01, b'x', 0, 0, 0];
        assert_eq!(ChannelData::parse(&padded).unwrap().data(), b"x");

        let empty = [0x4F, 0xFF, 0x00, 0x00];
        let parsed = ChannelData::parse(&empty).unwrap();
        assert_eq!(parsed.channel(), channel(0x4FFF));
        assert!(parsed.data().is_empty());
    }

    #[test]
    fn rejects_bad_frames() {
        assert_eq!(
            ChannelData::parse(&[0x40, 0x00, 0x00]),
            Err(ChannelDataError::TooShort { len: 3 })
        );
        assert_eq!(
            ChannelData::parse(&[0x50, 0x00, 0x00, 0x00]),
            Err(ChannelDataError::InvalidChannel { number: 0x5000 })
        );
        assert_eq!(
            ChannelData::parse(&[0x40, 0x00, 0x00, 0x05, b'a', b'b']),
            Err(ChannelDataError::Truncated {
                length: 5,
                available: 2
            })
        );
    }

    #[test]
    fn header_round_trips_through_parse() {
        let mut frame = [0u8; 4 + 5];
        frame[4..].copy_from_slice(b"hello");
        frame[..4].copy_from_slice(&channel_data_header(channel(0x4ABC), 5));
        assert_eq!(&frame[..4], &[0x4A, 0xBC, 0x00, 0x05]);

        let parsed = ChannelData::parse(&frame).unwrap();
        assert_eq!(parsed.channel(), channel(0x4ABC));
        assert_eq!(parsed.data(), b"hello");
    }
}
