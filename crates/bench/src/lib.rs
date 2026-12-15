//! Load generators for TURN servers: the client side of a benchmark.
//!
//! [`Client`] is a minimal TURN client over UDP: it allocates with TURN
//! REST credentials, binds a channel to a peer, and deletes the
//! allocation when done. The `single` and `multi` binaries use it to
//! drive one or many allocations at a steady rate; see the crate README
//! for how to run them and how to read the results.
//!
//! These are test tools: on unexpected answers they panic with a
//! message rather than recover.

#![allow(clippy::missing_panics_doc)]

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use socket2::SockRef;
use stun::{
    AttributeType, Class, Message, MessageType, MessageWriter, Method, RestCredentials,
    TRANSACTION_ID_LEN, decode_xor_address, long_term_key,
};
use turn::attribute::{
    CHANNEL_NUMBER, LIFETIME, PROTOCOL_UDP, REQUESTED_TRANSPORT, XOR_PEER_ADDRESS,
    XOR_RELAYED_ADDRESS, channel_number, lifetime, requested_transport,
};
use turn::{ChannelNumber, method};

/// The channel every benchmark client binds to its peer.
pub const CHANNEL: u16 = 0x4000;

/// Receive and send buffer asked for on every benchmark socket, so the
/// load generator does not drop what the server sends it. The kernel
/// caps it at `net.core.rmem_max` / `wmem_max`.
pub const SOCKET_BUFFER: usize = 8 * 1024 * 1024;

/// A TURN client with one allocation.
pub struct Client {
    /// Connected to the server.
    pub socket: UdpSocket,
    /// The relayed address the server allocated.
    pub relayed: SocketAddr,
    username: String,
    key: [u8; 16],
    realm: Vec<u8>,
    nonce: Vec<u8>,
}

impl Client {
    /// Allocates on `server` as `user`, with TURN REST credentials made
    /// from `secret`: an unauthenticated Allocate for the REALM and
    /// NONCE, then the authenticated one.
    #[must_use]
    pub fn allocate(server: SocketAddr, secret: &[u8], user: &str) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        socket.connect(server).expect("connect to server");
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .expect("set timeout");
        set_buffers(&socket);

        let challenge = transact(&socket, &request(method::ALLOCATE, allocate_attributes));
        let challenge = Message::parse(&challenge).expect("parse challenge");
        let realm = attribute(&challenge, AttributeType::REALM);
        let nonce = attribute(&challenge, AttributeType::NONCE);
        // Some servers expect more in the username than the user, such as
        // a project ID: BENCH_USER_PREFIX goes in front of it.
        let prefix = std::env::var("BENCH_USER_PREFIX").unwrap_or_default();
        let (username, password) =
            RestCredentials::new(secret).issue(&format!("{prefix}{user}"), unix_now() + 3600);
        let key = long_term_key(username.as_bytes(), &realm, password.as_bytes());
        let mut client = Self {
            socket,
            relayed: SocketAddr::from(([0, 0, 0, 0], 0)),
            username,
            key,
            realm,
            nonce,
        };

        let response = client.request(method::ALLOCATE, allocate_attributes);
        let message = Message::parse(&response).expect("parse allocate response");
        let relayed = message
            .attribute(XOR_RELAYED_ADDRESS)
            .expect("XOR-RELAYED-ADDRESS");
        client.relayed = decode_xor_address(relayed.value(), message.transaction_id())
            .expect("decode relayed address");
        client
    }

    /// Binds [`CHANNEL`] to `peer`.
    pub fn bind_channel(&self, peer: SocketAddr) {
        let channel = ChannelNumber::new(CHANNEL).expect("valid channel");
        self.request(method::CHANNEL_BIND, |w| {
            w.add_attribute(CHANNEL_NUMBER, &channel_number(channel))?;
            w.add_xor_address(XOR_PEER_ADDRESS, peer)
        });
    }

    /// Deletes the allocation, as a real client does when it is done, so
    /// a later run reusing this port does not get 437.
    pub fn delete(&self) {
        // Drop whatever relayed data is still queued for us first.
        let _ = self.socket.set_nonblocking(true);
        let mut buf = [0u8; 4096];
        while self.socket.recv(&mut buf).is_ok() {}
        let _ = self.socket.set_nonblocking(false);
        self.request(method::REFRESH, |w| w.add_attribute(LIFETIME, &lifetime(0)));
    }

    /// Sends an authenticated request and returns the success response.
    fn request(
        &self,
        m: Method,
        extra: impl FnOnce(&mut MessageWriter<'_>) -> Result<(), stun::EncodeError>,
    ) -> Vec<u8> {
        let message = request(m, |w| {
            extra(w)?;
            w.add_attribute(AttributeType::USERNAME, self.username.as_bytes())?;
            w.add_attribute(AttributeType::REALM, &self.realm)?;
            w.add_attribute(AttributeType::NONCE, &self.nonce)?;
            w.add_message_integrity(&self.key)
        });
        let response = transact(&self.socket, &message);
        let class = Message::parse(&response)
            .expect("parse response")
            .message_type()
            .class;
        assert_eq!(class, Class::SuccessResponse, "{m:?} request failed");
        response
    }
}

/// A plain UDP socket on loopback with large buffers: a peer, or a
/// prober.
#[must_use]
pub fn udp_socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind socket");
    set_buffers(&socket);
    socket
}

/// A STUN request of method `m` with a fresh transaction ID and the
/// attributes `body` adds, ending in FINGERPRINT.
#[must_use]
pub fn request(
    m: Method,
    body: impl FnOnce(&mut MessageWriter<'_>) -> Result<(), stun::EncodeError>,
) -> Vec<u8> {
    let mut out = [0u8; 1024];
    let mut writer = MessageWriter::new(&mut out, MessageType::new(m, Class::Request), &new_id())
        .expect("write header");
    body(&mut writer).expect("write attributes");
    writer.add_fingerprint().expect("write fingerprint");
    writer.finish().to_vec()
}

/// Sends `request` on a connected socket until the response with the
/// same transaction ID arrives. Responses to earlier requests, late after
/// a retry, are skipped.
#[must_use]
pub fn transact(socket: &UdpSocket, request: &[u8]) -> Vec<u8> {
    let id = &request[8..8 + TRANSACTION_ID_LEN];
    let mut buf = [0u8; 2048];
    for _ in 0..8 {
        socket.send(request).expect("send request");
        while let Ok(len) = socket.recv(&mut buf) {
            if len >= 20 && &buf[8..8 + TRANSACTION_ID_LEN] == id {
                return buf[..len].to_vec();
            }
        }
    }
    panic!("no response from the server");
}

/// Waits until `due`: sleeps while it is far off, then spins, so sends
/// are paced evenly instead of in bursts after an oversleep.
pub fn pace(due: Instant) {
    let spin = Duration::from_micros(200);
    loop {
        let now = Instant::now();
        if now >= due {
            return;
        }
        let left = due - now;
        if left > spin {
            std::thread::sleep(left.saturating_sub(spin / 2));
        } else {
            std::hint::spin_loop();
        }
    }
}

/// Percentile `p` (0 to 1) of sorted `values`, or 0 if there are none.
#[must_use]
pub fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let index = ((sorted.len() - 1) as f64 * p) as usize;
    sorted[index]
}

/// Seconds since the Unix epoch.
#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn allocate_attributes(w: &mut MessageWriter<'_>) -> Result<(), stun::EncodeError> {
    w.add_attribute(REQUESTED_TRANSPORT, &requested_transport(PROTOCOL_UDP))
}

fn attribute(message: &Message<'_>, attr_type: AttributeType) -> Vec<u8> {
    message
        .attribute(attr_type)
        .unwrap_or_else(|| panic!("missing attribute {:#06x}", attr_type.0))
        .value()
        .to_vec()
}

/// A transaction ID unique in this process: the process ID, then a
/// counter.
fn new_id() -> [u8; TRANSACTION_ID_LEN] {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut id = [0u8; TRANSACTION_ID_LEN];
    id[..4].copy_from_slice(&std::process::id().to_be_bytes());
    id[4..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    id
}

fn set_buffers(socket: &UdpSocket) {
    let socket = SockRef::from(socket);
    let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
}

/// Parses command-line argument `index`, or exits with `usage`.
#[must_use]
pub fn arg<T: std::str::FromStr>(args: &[String], index: usize, usage: &str) -> T {
    args.get(index)
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| {
            eprintln!("usage: {usage}");
            std::process::exit(2);
        })
}
