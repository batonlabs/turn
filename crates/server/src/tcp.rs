//! TURN over TCP: the listening socket and every client connection.
//!
//! The peer side of an allocation is always UDP; only the client side is
//! a TCP connection (RFC 8656, section 3.1). Each connection is one
//! 5-tuple, so it can hold at most one allocation, which is deleted when
//! the connection closes: nothing could reach it any more.
//!
//! Messages are framed on the byte stream by their own lengths (see
//! [`turn::stream`]). Each connection has an inbox of bytes received but
//! not yet framed, and an outbox of bytes waiting for the kernel to take
//! them. A client that reads slower than its peers send would make the
//! outbox grow without bound, so past [`OUTBOX_CAP`] media for it is
//! dropped, a whole frame at a time, as UDP would drop it; STUN responses
//! are always kept.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::SocketAddr;

use mio::net::{TcpListener, TcpStream};
use mio::{Interest, Registry, Token};
use turn::stream::{FrameError, frame_len, stream_padding};
use turn::{FiveTuple, Transport, is_channel_data};

use crate::server::Server;
use crate::stats::Sent;

/// Token of the TCP listening socket. Connections take the odd tokens
/// from 3 (see `relay::token` for the whole layout).
pub const TCP_LISTENER: Token = Token(1);

/// Bytes read from a connection per turn, so a busy connection cannot
/// hold the event loop.
const READ_CHUNK: usize = 16 * 1024;

/// Connections accepted per turn of the listener.
const ACCEPTS_PER_TURN: usize = 64;

/// Most bytes queued for one client before media for it is dropped.
pub const OUTBOX_CAP: usize = 256 * 1024;

/// The connection index behind `token`, if it is a connection's.
pub fn connection(token: Token) -> Option<usize> {
    (token.0 >= 3 && token.0 % 2 == 1).then(|| (token.0 - 3) / 2)
}

fn token_of(index: usize) -> Token {
    Token(3 + 2 * index)
}

/// One client connection.
struct Connection {
    stream: TcpStream,
    tuple: FiveTuple,
    /// Received bytes; `inbox[start..end]` is not yet framed.
    inbox: Vec<u8>,
    start: usize,
    end: usize,
    /// Bytes to send; `outbox[sent..]` has not been taken yet.
    outbox: Vec<u8>,
    sent: usize,
}

impl Connection {
    /// Bytes queued and not yet sent.
    fn pending(&self) -> usize {
        self.outbox.len() - self.sent
    }

    /// Queues `frame`, padded to a multiple of 4 as streams require.
    fn queue(&mut self, frame: &[u8]) {
        self.outbox.extend_from_slice(frame);
        self.outbox
            .resize(self.outbox.len() + stream_padding(frame.len()), 0);
    }

    /// Writes as much of the outbox as the kernel takes. An error means
    /// the connection is broken.
    fn flush(&mut self) -> io::Result<()> {
        while self.sent < self.outbox.len() {
            match self.stream.write(&self.outbox[self.sent..]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => self.sent += n,
                // The rest goes when the socket is writable again: it is
                // registered for that, and its turn comes then.
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
        if self.sent == self.outbox.len() {
            self.outbox.clear();
            self.sent = 0;
        }
        Ok(())
    }

    /// Reads up to [`READ_CHUNK`] bytes into the inbox. Returns how many,
    /// 0 meaning nothing was waiting, or an error if the connection is
    /// closed or broken.
    fn read(&mut self) -> io::Result<usize> {
        // Move what is left to the front once it is out of the way.
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        } else if self.start > READ_CHUNK {
            self.inbox.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        if self.inbox.len() < self.end + READ_CHUNK {
            self.inbox.resize(self.end + READ_CHUNK, 0);
        }
        loop {
            return match self
                .stream
                .read(&mut self.inbox[self.end..self.end + READ_CHUNK])
            {
                Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    self.end += n;
                    Ok(n)
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(0),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => Err(err),
            };
        }
    }

    /// The next complete frame in the inbox, taken out of it.
    fn next_frame(&mut self) -> Result<Option<(usize, usize)>, FrameError> {
        let Some(len) = frame_len(&self.inbox[self.start..self.end])? else {
            return Ok(None);
        };
        if self.end - self.start < len {
            return Ok(None);
        }
        let frame = (self.start, self.start + len);
        self.start += len;
        Ok(Some(frame))
    }
}

/// The TCP listener and its connections, for one worker.
pub struct Tcp {
    listener: TcpListener,
    local: SocketAddr,
    registry: Registry,
    connections: Vec<Option<Connection>>,
    free: Vec<usize>,
    /// Client address to connection, to deliver data from peers.
    by_client: HashMap<SocketAddr, usize>,
    /// Connections with newly queued bytes, to flush after a relay turn.
    dirty: Vec<usize>,
}

impl Tcp {
    /// Registers `listener` with `registry` under [`TCP_LISTENER`].
    pub fn new(mut listener: TcpListener, registry: Registry) -> io::Result<Self> {
        let local = listener.local_addr()?;
        registry.register(&mut listener, TCP_LISTENER, Interest::READABLE)?;
        Ok(Self {
            listener,
            local,
            registry,
            connections: Vec::new(),
            free: Vec::new(),
            by_client: HashMap::new(),
            dirty: Vec::new(),
        })
    }

    /// Accepts waiting connections, up to [`ACCEPTS_PER_TURN`]. Returns
    /// whether more may be waiting.
    pub fn accept(&mut self) -> bool {
        for _ in 0..ACCEPTS_PER_TURN {
            let (mut stream, client) = match self.listener.accept() {
                Ok(accepted) => accepted,
                Err(err) if err.kind() == ErrorKind::WouldBlock => return false,
                Err(err) => {
                    // Out of file descriptors, say: try again next pass.
                    eprintln!("tcp accept failed: {err}");
                    return true;
                }
            };
            // Media must not wait for Nagle's algorithm to fill a segment.
            let _ = stream.set_nodelay(true);
            let index = self.free.pop().unwrap_or(self.connections.len());
            // Readable and writable from the start: readiness is
            // edge-triggered, so writable is only reported again after a
            // write would have blocked.
            if let Err(err) = self.registry.register(
                &mut stream,
                token_of(index),
                Interest::READABLE | Interest::WRITABLE,
            ) {
                eprintln!("tcp register failed: {err}");
                self.free.push(index);
                continue;
            }
            let connection = Connection {
                stream,
                tuple: FiveTuple {
                    client,
                    server: self.local,
                    transport: Transport::Tcp,
                },
                inbox: Vec::new(),
                start: 0,
                end: 0,
                outbox: Vec::new(),
                sent: 0,
            };
            if index == self.connections.len() {
                self.connections.push(Some(connection));
            } else {
                self.connections[index] = Some(connection);
            }
            self.by_client.insert(client, index);
        }
        true
    }

    /// Gives connection `index` one turn: sends what it has queued, reads
    /// one chunk, and handles every complete frame. Returns whether more
    /// may be waiting. A closed or broken connection is removed, with its
    /// allocation.
    pub fn turn(&mut self, index: usize, server: &mut Server, now: u64, out: &mut [u8]) -> bool {
        let Some(Some(connection)) = self.connections.get_mut(index) else {
            return false; // closed since it was queued
        };
        let read = connection.flush().and_then(|()| connection.read());
        let Ok(n) = read else {
            self.close(index, server);
            return false;
        };
        let more = n == READ_CHUNK;

        let tuple = connection.tuple;
        loop {
            let (from, to) = match connection.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                // Not TURN, or out of step: nothing more can be read.
                Err(_) => {
                    server.flush_to_peers();
                    self.close(index, server);
                    return false;
                }
            };
            let frame = &connection.inbox[from..to];
            if is_channel_data(frame[0]) {
                server.channel_data(frame, &tuple, now);
            } else if let Some(reply) = server.handle(frame, tuple, now, out) {
                connection.queue(reply);
            }
        }
        // Data for peers goes out now; replies for the client too.
        server.flush_to_peers();
        if connection.flush().is_err() {
            self.close(index, server);
            return false;
        }
        more
    }

    /// Queues data from a peer for `client`. Returns whether it was
    /// queued: media is dropped while the client has [`OUTBOX_CAP`]
    /// bytes waiting.
    pub fn queue_to_client(&mut self, client: SocketAddr, packet: &[u8]) -> bool {
        let Some(&index) = self.by_client.get(&client) else {
            return false;
        };
        let Some(Some(connection)) = self.connections.get_mut(index) else {
            return false;
        };
        if connection.pending() >= OUTBOX_CAP {
            return false;
        }
        if connection.pending() == 0 {
            self.dirty.push(index);
        }
        connection.queue(packet);
        true
    }

    /// Sends what [`Self::queue_to_client`] queued, closing connections
    /// that turn out to be broken.
    pub fn flush_queued(&mut self, server: &mut Server) {
        while let Some(index) = self.dirty.pop() {
            if let Some(Some(connection)) = self.connections.get_mut(index)
                && connection.flush().is_err()
            {
                self.close(index, server);
            }
        }
    }

    /// Closes connection `index` and deletes its allocation.
    fn close(&mut self, index: usize, server: &mut Server) {
        let Some(mut connection) = self.connections[index].take() else {
            return;
        };
        let _ = self.registry.deregister(&mut connection.stream);
        self.by_client.remove(&connection.tuple.client);
        self.free.push(index);
        server.close_client(&connection.tuple);
    }
}

/// What queueing to a client's connection did, for the stats.
pub fn sent_outcome(queued: bool) -> Sent {
    if queued {
        Sent {
            ok: 1,
            ..Sent::default()
        }
    } else {
        Sent {
            full: 1,
            ..Sent::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{IpAddr, SocketAddr, UdpSocket};
    use std::time::Duration;

    use stun::{
        AttributeType, Class, Message, MessageType, MessageWriter, Method, RestCredentials,
        decode_xor_address, long_term_key,
    };
    use turn::attribute::{
        CHANNEL_NUMBER, PROTOCOL_UDP, REQUESTED_TRANSPORT, XOR_PEER_ADDRESS, XOR_RELAYED_ADDRESS,
        channel_number, requested_transport,
    };
    use turn::{ChannelNumber, Lifetimes, method};

    use crate::server::Config;

    const SECRET: &[u8] = b"shared secret";
    const REALM: &str = "batonlabs";

    /// Starts a worker with UDP and TCP on 127.0.0.1 and returns their
    /// address. The worker runs until the test process ends.
    fn start_worker() -> SocketAddr {
        let udp = mio::net::UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = mio::net::TcpListener::bind(addr).unwrap();
        std::thread::spawn(move || {
            let ip = IpAddr::from([127, 0, 0, 1]);
            let config = Config {
                realm: REALM.to_owned(),
                secret: SECRET.to_vec(),
                relay_ip: ip,
                external_ip: ip,
                lifetimes: Lifetimes::RFC,
            };
            crate::worker::run(udp, Some(tcp), &config, b"nonce secret", 64 * 1024, None)
        });
        addr
    }

    fn connect(addr: SocketAddr) -> std::net::TcpStream {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
    }

    /// Reads one frame from the stream: header first, then the rest.
    fn read_frame(stream: &mut std::net::TcpStream) -> Vec<u8> {
        let mut frame = vec![0u8; 4];
        stream.read_exact(&mut frame).unwrap();
        let len = super::frame_len(&frame).unwrap().unwrap();
        frame.resize(len, 0);
        stream.read_exact(&mut frame[4..]).unwrap();
        frame
    }

    fn request(m: Method, body: impl FnOnce(&mut MessageWriter<'_>)) -> Vec<u8> {
        let mut buf = [0u8; 512];
        let mut w =
            MessageWriter::new(&mut buf, MessageType::new(m, Class::Request), &[3; 12]).unwrap();
        body(&mut w);
        w.finish().to_vec()
    }

    /// Allocates over `stream` and binds channel 0x4000 to `peer`;
    /// returns the relayed address.
    fn allocate(stream: &mut std::net::TcpStream, peer: SocketAddr) -> SocketAddr {
        let transport = |w: &mut MessageWriter<'_>| {
            w.add_attribute(REQUESTED_TRANSPORT, &requested_transport(PROTOCOL_UDP))
                .unwrap();
        };
        stream
            .write_all(&request(method::ALLOCATE, transport))
            .unwrap();
        let challenge = read_frame(stream);
        let challenge = Message::parse(&challenge).unwrap();
        let nonce = challenge
            .attribute(AttributeType::NONCE)
            .unwrap()
            .value()
            .to_vec();
        let (username, password) = RestCredentials::new(SECRET).issue("alice", 4_000_000_000);
        let key = long_term_key(username.as_bytes(), REALM.as_bytes(), password.as_bytes());
        let authed = |m: Method, extra: &dyn Fn(&mut MessageWriter<'_>)| {
            request(m, |w| {
                extra(w);
                w.add_attribute(AttributeType::USERNAME, username.as_bytes())
                    .unwrap();
                w.add_attribute(AttributeType::REALM, REALM.as_bytes())
                    .unwrap();
                w.add_attribute(AttributeType::NONCE, &nonce).unwrap();
                w.add_message_integrity(&key).unwrap();
            })
        };

        stream
            .write_all(&authed(method::ALLOCATE, &transport))
            .unwrap();
        let response = read_frame(stream);
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.message_type().class, Class::SuccessResponse);
        let relayed = response.attribute(XOR_RELAYED_ADDRESS).unwrap();
        let relayed = decode_xor_address(relayed.value(), response.transaction_id()).unwrap();

        let bind = |w: &mut MessageWriter<'_>| {
            let channel = ChannelNumber::new(0x4000).unwrap();
            w.add_attribute(CHANNEL_NUMBER, &channel_number(channel))
                .unwrap();
            w.add_xor_address(XOR_PEER_ADDRESS, peer).unwrap();
        };
        stream
            .write_all(&authed(method::CHANNEL_BIND, &bind))
            .unwrap();
        let response = read_frame(stream);
        let class = Message::parse(&response).unwrap().message_type().class;
        assert_eq!(class, Class::SuccessResponse);
        relayed
    }

    #[test]
    fn answers_a_binding_request_split_across_writes() {
        let mut stream = connect(start_worker());
        let binding = request(Method::BINDING, |_| {});
        stream.write_all(&binding[..7]).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        stream.write_all(&binding[7..]).unwrap();

        let response = read_frame(&mut stream);
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.message_type().class, Class::SuccessResponse);
        let mapped = response
            .attribute(AttributeType::XOR_MAPPED_ADDRESS)
            .unwrap();
        assert_eq!(
            decode_xor_address(mapped.value(), response.transaction_id()),
            Ok(stream.local_addr().unwrap())
        );
    }

    #[test]
    fn closes_a_connection_that_is_not_turn() {
        let mut stream = connect(start_worker());
        // The start of a TLS handshake, sent to the plain TCP port.
        stream.write_all(&[0x16, 0x03, 0x01, 0x00, 0x2a]).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(stream.read(&mut buf).unwrap(), 0, "the server closes it");
    }

    #[test]
    fn relays_both_ways_with_padded_channel_data() {
        let addr = start_worker();
        let mut stream = connect(addr);
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let relayed = allocate(&mut stream, peer.local_addr().unwrap());

        // Client to peer: 5 bytes of data, padded with 3 on the stream.
        stream
            .write_all(&[
                0x40, 0x00, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0, 0, 0,
            ])
            .unwrap();
        let mut buf = [0u8; 64];
        let (len, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hello");
        assert_eq!(from, relayed);

        // Peer to client: arrives as ChannelData, padded to 8 bytes.
        peer.send_to(b"hey", relayed).unwrap();
        assert_eq!(
            read_frame(&mut stream),
            [0x40, 0x00, 0x00, 0x03, b'h', b'e', b'y', 0]
        );
    }

    #[test]
    fn closing_the_connection_deletes_the_allocation() {
        let addr = start_worker();
        let mut stream = connect(addr);
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let relayed = allocate(&mut stream, peer.local_addr().unwrap());
        drop(stream);
        std::thread::sleep(Duration::from_millis(100));

        // The relay socket is closed: nothing sent to it is relayed, and
        // the port is free to bind again.
        assert!(UdpSocket::bind(relayed).is_ok(), "relay socket still open");
    }
}
