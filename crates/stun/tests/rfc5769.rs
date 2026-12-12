//! The sample messages from RFC 5769, "Test Vectors for STUN".
//!
//! These bytes were written by the RFC's authors, not by us, so they
//! catch mistakes that tests built with our own writer would repeat.
//! The hex is copied from the RFC, four bytes per line as printed there.
//!
//! Sections 2.1 to 2.3 use short-term credentials, where the
//! MESSAGE-INTEGRITY key is the password itself. Section 2.4 uses
//! long-term credentials, where the key is MD5(username:realm:password).

use stun::{
    AttributeType, Class, FingerprintError, IntegrityError, Message, MessageType, Method,
    decode_xor_address, long_term_key,
};

const SOFTWARE: AttributeType = AttributeType(0x8022);
const USERNAME: AttributeType = AttributeType(0x0006);
const MESSAGE_INTEGRITY: AttributeType = AttributeType(0x0008);
const REALM: AttributeType = AttributeType(0x0014);
const NONCE: AttributeType = AttributeType(0x0015);
const PRIORITY: AttributeType = AttributeType(0x0024);
const ICE_CONTROLLED: AttributeType = AttributeType(0x8029);

/// Section 2.1: Binding request from an ICE agent.
const SAMPLE_REQUEST: &str = "
    00 01 00 58  21 12 a4 42  b7 e7 a7 01  bc 34 d6 86  fa 87 df ae
    80 22 00 10  53 54 55 4e  20 74 65 73  74 20 63 6c  69 65 6e 74
    00 24 00 04  6e 00 01 ff
    80 29 00 08  93 2f f9 b1  51 26 3b 36
    00 06 00 09  65 76 74 6a  3a 68 36 76  59 20 20 20
    00 08 00 14  9a ea a7 0c  bf d8 cb 56  78 1e f2 b5  b2 d3 f2 49  c1 b5 71 a2
    80 28 00 04  e5 7a 3b cf
";

/// Section 2.2: Binding success with an IPv4 address.
const SAMPLE_IPV4_RESPONSE: &str = "
    01 01 00 3c  21 12 a4 42  b7 e7 a7 01  bc 34 d6 86  fa 87 df ae
    80 22 00 0b  74 65 73 74  20 76 65 63  74 6f 72 20
    00 20 00 08  00 01 a1 47  e1 12 a6 43
    00 08 00 14  2b 91 f5 99  fd 9e 90 c3  8c 74 89 f9  2a f9 ba 53  f0 6b e7 d7
    80 28 00 04  c0 7d 4c 96
";

/// Section 2.3: Binding success with an IPv6 address.
const SAMPLE_IPV6_RESPONSE: &str = "
    01 01 00 48  21 12 a4 42  b7 e7 a7 01  bc 34 d6 86  fa 87 df ae
    80 22 00 0b  74 65 73 74  20 76 65 63  74 6f 72 20
    00 20 00 14  00 02 a1 47  01 13 a9 fa  a5 d3 f1 79  bc 25 f4 b5  be d2 b9 d9
    00 08 00 14  a3 82 95 4e  4b e6 7b f1  17 84 c9 7c  82 92 c2 75  bf e3 ed 41
    80 28 00 04  c8 fb 0b 4c
";

/// Section 2.4: Binding request with long-term credentials (no FINGERPRINT).
const SAMPLE_LONG_TERM_REQUEST: &str = "
    00 01 00 60  21 12 a4 42  78 ad 34 33  c6 ad 72 c0  29 da 41 2e
    00 06 00 12  e3 83 9e e3  83 88 e3 83  aa e3 83 83  e3 82 af e3  82 b9 00 00
    00 15 00 1c  66 2f 2f 34  39 39 6b 39  35 34 64 36  4f 4c 33 34  6f 4c 39 46
                 53 54 76 79  36 34 73 41
    00 14 00 0b  65 78 61 6d  70 6c 65 2e  6f 72 67 00
    00 08 00 14  f6 70 24 65  6d d6 4a 3e  02 b8 e0 71  2e 85 c9 a2  8c a8 96 66
";

/// Password for sections 2.1 to 2.3; with short-term credentials it is
/// also the MESSAGE-INTEGRITY key.
const PASSWORD: &[u8] = b"VOkJxbRl1RmTxUk/WvJxBt";

/// The transaction ID shared by sections 2.1 to 2.3.
const TRANSACTION_ID: [u8; 12] = [
    0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
];

/// Turns whitespace-separated hex bytes into a byte vector.
fn hex(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect()
}

fn attribute_types(message: &Message<'_>) -> Vec<AttributeType> {
    message.attributes().map(|attr| attr.attr_type()).collect()
}

#[test]
fn sample_request() {
    let bytes = hex(SAMPLE_REQUEST);
    assert_eq!(bytes.len(), 108);
    let message = Message::parse(&bytes).unwrap();

    assert_eq!(
        message.message_type(),
        MessageType::new(Method::BINDING, Class::Request)
    );
    assert_eq!(message.transaction_id(), &TRANSACTION_ID);
    assert_eq!(
        attribute_types(&message),
        [
            SOFTWARE,
            PRIORITY,
            ICE_CONTROLLED,
            USERNAME,
            MESSAGE_INTEGRITY,
            AttributeType::FINGERPRINT,
        ]
    );
    assert_eq!(
        message.attribute(SOFTWARE).unwrap().value(),
        b"STUN test client"
    );
    // 9 bytes of value; the 3 padding bytes are spaces (0x20), not zeros,
    // and must be ignored.
    assert_eq!(message.attribute(USERNAME).unwrap().value(), b"evtj:h6vY");
    assert_eq!(message.verify_fingerprint(), Ok(()));
}

#[test]
fn sample_ipv4_response() {
    let bytes = hex(SAMPLE_IPV4_RESPONSE);
    assert_eq!(bytes.len(), 80);
    let message = Message::parse(&bytes).unwrap();

    assert_eq!(
        message.message_type(),
        MessageType::new(Method::BINDING, Class::SuccessResponse)
    );
    assert_eq!(message.transaction_id(), &TRANSACTION_ID);
    // 11 bytes of value; the padding byte is a space.
    assert_eq!(message.attribute(SOFTWARE).unwrap().value(), b"test vector");

    let mapped = message
        .attribute(AttributeType::XOR_MAPPED_ADDRESS)
        .unwrap();
    assert_eq!(
        decode_xor_address(mapped.value(), message.transaction_id()),
        Ok("192.0.2.1:32853".parse().unwrap())
    );
    assert_eq!(message.verify_fingerprint(), Ok(()));
}

#[test]
fn sample_ipv6_response() {
    let bytes = hex(SAMPLE_IPV6_RESPONSE);
    assert_eq!(bytes.len(), 92);
    let message = Message::parse(&bytes).unwrap();

    let mapped = message
        .attribute(AttributeType::XOR_MAPPED_ADDRESS)
        .unwrap();
    assert_eq!(
        decode_xor_address(mapped.value(), message.transaction_id()),
        Ok("[2001:db8:1234:5678:11:2233:4455:6677]:32853"
            .parse()
            .unwrap())
    );
    assert_eq!(message.verify_fingerprint(), Ok(()));
}

#[test]
fn sample_request_with_long_term_authentication() {
    let bytes = hex(SAMPLE_LONG_TERM_REQUEST);
    assert_eq!(bytes.len(), 116);
    let message = Message::parse(&bytes).unwrap();

    assert_eq!(
        message.transaction_id(),
        &[
            0x78, 0xad, 0x34, 0x33, 0xc6, 0xad, 0x72, 0xc0, 0x29, 0xda, 0x41, 0x2e
        ]
    );
    assert_eq!(
        attribute_types(&message),
        [USERNAME, NONCE, REALM, MESSAGE_INTEGRITY]
    );
    // The username is Japanese katakana for "matrix", 18 bytes of UTF-8.
    assert_eq!(
        message.attribute(USERNAME).unwrap().value(),
        "マトリックス".as_bytes()
    );
    assert_eq!(
        message.attribute(NONCE).unwrap().value(),
        b"f//499k954d6OL34oL9FSTvy64sA"
    );
    assert_eq!(message.attribute(REALM).unwrap().value(), b"example.org");
    assert_eq!(message.verify_fingerprint(), Err(FingerprintError::Missing));
}

#[test]
fn message_integrity_verifies_with_the_password() {
    // In 2.1 FINGERPRINT follows MESSAGE-INTEGRITY, so this only passes if
    // the HMAC uses a header length that stops at MESSAGE-INTEGRITY.
    for sample in [SAMPLE_REQUEST, SAMPLE_IPV4_RESPONSE, SAMPLE_IPV6_RESPONSE] {
        let bytes = hex(sample);
        let message = Message::parse(&bytes).unwrap();
        assert_eq!(message.verify_integrity(PASSWORD), Ok(()));
        assert_eq!(
            message.verify_integrity(b"wrong password"),
            Err(IntegrityError::Mismatch)
        );
    }
}

#[test]
fn long_term_message_integrity_verifies() {
    let bytes = hex(SAMPLE_LONG_TERM_REQUEST);
    let message = Message::parse(&bytes).unwrap();
    // The RFC gives the password before and after SASLprep; the key uses
    // the processed form, "TheMatrIX".
    let key = long_term_key("マトリックス".as_bytes(), b"example.org", b"TheMatrIX");
    assert_eq!(message.verify_integrity(&key), Ok(()));
    // The raw password is not the key with long-term credentials.
    assert_eq!(
        message.verify_integrity(b"TheMatrIX"),
        Err(IntegrityError::Mismatch)
    );
}

#[test]
fn a_changed_byte_breaks_message_integrity() {
    let mut bytes = hex(SAMPLE_IPV4_RESPONSE);
    bytes[24] ^= 0x01; // inside the SOFTWARE value
    let message = Message::parse(&bytes).unwrap();
    assert_eq!(
        message.verify_integrity(PASSWORD),
        Err(IntegrityError::Mismatch)
    );
}

#[test]
fn a_changed_byte_breaks_the_fingerprint() {
    let mut bytes = hex(SAMPLE_IPV4_RESPONSE);
    bytes[24] ^= 0x01; // inside the SOFTWARE value
    let message = Message::parse(&bytes).unwrap();
    assert!(matches!(
        message.verify_fingerprint(),
        Err(FingerprintError::Mismatch { .. })
    ));
}
