//! The 14-bit STUN message type: a method and a class (RFC 8489, section 5).
//!
//! The method (12 bits) and class (2 bits) are not stored side by side.
//! The two class bits are wedged in between the method bits:
//!
//! ```text
//!  13 12 11 10  9  8  7  6  5  4  3  2  1  0    (bit position)
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |M |M |M |M |M |C |M |M |M |C |M |M |M |M |
//! |11|10|9 |8 |7 |1 |6 |5 |4 |0 |3 |2 |1 |0 |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! ```
//!
//! The odd layout is historical: it kept the original RFC 3489 message
//! type values valid when classes were introduced.

/// What kind of message this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// Asks for a response (class bits `0b00`).
    Request,
    /// One-way message, no response expected (class bits `0b01`).
    Indication,
    /// Successful response to a request (class bits `0b10`).
    SuccessResponse,
    /// Error response to a request (class bits `0b11`).
    ErrorResponse,
}

impl Class {
    /// The class as its 2-bit value, `C1 C0`.
    const fn bits(self) -> u16 {
        match self {
            Self::Request => 0b00,
            Self::Indication => 0b01,
            Self::SuccessResponse => 0b10,
            Self::ErrorResponse => 0b11,
        }
    }

    /// The class for a 2-bit value. Only the low 2 bits of `bits` are used.
    const fn from_bits(bits: u16) -> Self {
        match bits & 0b11 {
            0b00 => Self::Request,
            0b01 => Self::Indication,
            0b10 => Self::SuccessResponse,
            _ => Self::ErrorResponse,
        }
    }
}

/// A 12-bit STUN method, such as Binding.
///
/// TURN adds its own methods (Allocate, Refresh, and so on); those are
/// defined in the TURN crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Method(u16);

impl Method {
    /// Binding (`0x001`): asks the server for the client's public address.
    pub const BINDING: Self = Self(0x001);

    /// The largest value a 12-bit method can hold.
    pub const MAX: u16 = 0xFFF;

    /// Returns the method with this value, or `None` if it does not fit
    /// in 12 bits.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        if value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The method's 12-bit value.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }
}

/// A STUN message type: which method, and which class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MessageType {
    /// The method, such as Binding.
    pub method: Method,
    /// Request, indication, success or error.
    pub class: Class,
}

impl MessageType {
    /// Creates a message type from a method and a class.
    #[must_use]
    pub const fn new(method: Method, class: Class) -> Self {
        Self { method, class }
    }

    /// Splits the 14-bit type field into method and class.
    ///
    /// The two most significant bits of `bits` are ignored. In a valid
    /// message they are always 0, which [`Header::parse`](crate::Header::parse)
    /// already checks.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        // Pull the three runs of method bits out and close the gaps:
        // M0..M3 stay at bits 0..3, M4..M6 move down from 5..7 to 4..6,
        // M7..M11 move down from 9..13 to 7..11.
        let method = (bits & 0x000F) | ((bits >> 1) & 0x0070) | ((bits >> 2) & 0x0F80);
        // C0 sits at bit 4 and C1 at bit 8.
        let class = ((bits >> 4) & 0b01) | ((bits >> 7) & 0b10);
        Self {
            method: Method(method),
            class: Class::from_bits(class),
        }
    }

    /// Packs method and class into the 14-bit type field.
    #[must_use]
    pub const fn to_bits(self) -> u16 {
        let m = self.method.0;
        let c = self.class.bits();
        // The reverse of `from_bits`: M0..M3 stay at bits 0..3, M4..M6
        // move up to 5..7, M7..M11 move up to 9..13, C0 goes to bit 4 and
        // C1 to bit 8.
        let method_bits = (m & 0x000F) | ((m & 0x0070) << 1) | ((m & 0x0F80) << 2);
        let class_bits = ((c & 0b01) << 4) | ((c & 0b10) << 7);
        method_bits | class_bits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_values_match_the_rfc() {
        let binding = |class| MessageType::new(Method::BINDING, class).to_bits();
        assert_eq!(binding(Class::Request), 0x0001);
        assert_eq!(binding(Class::Indication), 0x0011);
        assert_eq!(binding(Class::SuccessResponse), 0x0101);
        assert_eq!(binding(Class::ErrorResponse), 0x0111);
    }

    #[test]
    fn decodes_binding_success() {
        assert_eq!(
            MessageType::from_bits(0x0101),
            MessageType::new(Method::BINDING, Class::SuccessResponse)
        );
    }

    #[test]
    fn every_bit_lands_in_the_right_place() {
        // All 12 method bits set, class 0: the class positions (4 and 8) stay 0.
        let all_method = MessageType::new(Method::new(0xFFF).unwrap(), Class::Request);
        assert_eq!(all_method.to_bits(), 0b11_1110_1110_1111);
        // Method 0, class 0b11: only bits 4 and 8 are set.
        let all_class = MessageType::new(Method::new(0).unwrap(), Class::ErrorResponse);
        assert_eq!(all_class.to_bits(), 0b00_0001_0001_0000);
    }

    #[test]
    fn round_trips_every_14_bit_value() {
        for bits in 0..=0x3FFF_u16 {
            assert_eq!(
                MessageType::from_bits(bits).to_bits(),
                bits,
                "bits {bits:#06x}"
            );
        }
    }

    #[test]
    fn ignores_the_two_leading_bits() {
        assert_eq!(
            MessageType::from_bits(0xC101),
            MessageType::from_bits(0x0101)
        );
    }

    #[test]
    fn method_must_fit_in_12_bits() {
        assert_eq!(Method::new(0xFFF).map(Method::value), Some(0xFFF));
        assert_eq!(Method::new(0x1000), None);
    }
}
