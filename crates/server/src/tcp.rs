//! TURN over TCP and TLS: the listening sockets and every client
//! connection.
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
//!
//! Over TLS the same happens inside the encryption. rustls does no I/O of
//! its own: ciphertext read from the socket goes in, plaintext comes out
//! into the inbox; plaintext from the outbox goes in, ciphertext comes
//! out to the socket. So framing, the outbox cap and padding all work on
//! plaintext, as for plain TCP.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use mio::net::{TcpListener, TcpStream};
use mio::{Interest, Registry, Token};
use rustls::{ServerConfig, ServerConnection};
use turn::Channels;
use turn::stream::{FrameError, frame_len_in, stream_padding};
use turn::{FiveTuple, Transport};

use crate::server::Server;
use crate::stats::Sent;

/// Token of the TCP listening socket. Connections take the odd tokens
/// from 5 (see `relay::token` for the whole layout).
pub const TCP_LISTENER: Token = Token(1);

/// Token of the TLS listening socket.
pub const TLS_LISTENER: Token = Token(2);

/// Bytes read from a connection per turn, so a busy connection cannot
/// hold the event loop.
const READ_CHUNK: usize = 16 * 1024;

/// Connections accepted per turn of the listener.
const ACCEPTS_PER_TURN: usize = 64;

/// Seconds a connection may go without an allocation before it is
/// closed: one that never authenticates, or stalls in the TLS handshake,
/// or whose allocation ended, would otherwise hold its socket for good.
pub const IDLE_TIMEOUT: u64 = 30;

/// Most bytes queued for one client before media for it is dropped.
pub const OUTBOX_CAP: usize = 256 * 1024;

/// The connection index behind `token`, if it is a connection's.
pub fn connection(token: Token) -> Option<usize> {
    (token.0 >= 5 && token.0 % 2 == 1).then(|| (token.0 - 5) / 2)
}

fn token_of(index: usize) -> Token {
    Token(5 + 2 * index)
}

/// One client connection.
struct Connection {
    stream: TcpStream,
    /// The TLS session, for connections accepted on the TLS listener.
    tls: Option<Box<ServerConnection>>,
    tuple: FiveTuple,
    /// Received bytes; `inbox[start..end]` is not yet framed.
    inbox: Vec<u8>,
    start: usize,
    end: usize,
    /// Bytes to send; `outbox[sent..]` has not been taken yet.
    outbox: Vec<u8>,
    sent: usize,
    /// When it was last seen with an allocation, or accepted.
    idle_since: u64,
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
        if self.tls.is_some() {
            return self.flush_tls();
        }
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

    /// Hands the outbox to the TLS session to encrypt, and writes its
    /// ciphertext to the socket, as much as each will take.
    fn flush_tls(&mut self) -> io::Result<()> {
        let Some(tls) = self.tls.as_mut() else {
            return Ok(());
        };
        loop {
            // rustls holds a bounded amount of plaintext; the rest stays
            // in the outbox, where the cap applies.
            if self.sent < self.outbox.len() {
                self.sent += tls.writer().write(&self.outbox[self.sent..])?;
            }
            if !tls.wants_write() {
                break;
            }
            match tls.write_tls(&mut self.stream) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(_) => {}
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

    /// Makes room for at least [`READ_CHUNK`] more bytes in the inbox,
    /// moving what is left to the front once it is out of the way.
    fn make_room(&mut self) {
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
    }

    /// Reads one chunk into the inbox. Returns whether more may be
    /// waiting, or an error if the connection is closed or broken.
    fn read(&mut self) -> io::Result<bool> {
        if self.tls.is_some() {
            return self.read_tls();
        }
        self.make_room();
        loop {
            return match self
                .stream
                .read(&mut self.inbox[self.end..self.end + READ_CHUNK])
            {
                Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    self.end += n;
                    Ok(n == READ_CHUNK)
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(false),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => Err(err),
            };
        }
    }

    /// Reads one chunk of ciphertext, decrypts it, and moves the plaintext
    /// into the inbox. Handshake replies wait in the session until the
    /// next flush.
    fn read_tls(&mut self) -> io::Result<bool> {
        let Some(tls) = self.tls.as_mut() else {
            return Ok(false);
        };
        let got = match tls.read_tls(&mut self.stream) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(err)
                if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::Interrupted =>
            {
                0
            }
            Err(err) => return Err(err),
        };
        // A bad record or a failed handshake ends the connection.
        tls.process_new_packets()
            .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?;
        loop {
            self.make_room();
            let Some(tls) = self.tls.as_mut() else {
                return Ok(false);
            };
            match tls.reader().read(&mut self.inbox[self.end..]) {
                // The client closed the session cleanly.
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.end += n,
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        Ok(got > 0)
    }

    /// The next complete frame in the inbox, taken out of it.
    fn next_frame(&mut self, channels: Channels) -> Result<Option<(usize, usize)>, FrameError> {
        let Some(len) = frame_len_in(&self.inbox[self.start..self.end], channels)? else {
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

/// A listening socket: plain TCP, or TLS with its configuration.
struct Listener {
    socket: TcpListener,
    local: SocketAddr,
    tls: Option<Arc<ServerConfig>>,
    /// Accepting failed, out of file descriptors, say: retried once a
    /// second (see [`Tcp::paused_listeners`]) rather than every pass.
    paused: bool,
}

/// The TCP and TLS listeners and their connections, for one worker.
pub struct Tcp {
    /// Plain TCP, under [`TCP_LISTENER`].
    plain: Option<Listener>,
    /// TLS, under [`TLS_LISTENER`].
    tls: Option<Listener>,
    registry: Registry,
    connections: Vec<Option<Connection>>,
    free: Vec<usize>,
    /// Client address to connection, to deliver data from peers.
    by_client: HashMap<SocketAddr, usize>,
    /// Connections with newly queued bytes, to flush after a relay turn.
    dirty: Vec<usize>,
    /// Most connections open at once; past it, new ones are closed.
    max_connections: usize,
    /// Set while at `max_connections`, so that is logged once.
    full: bool,
    /// Connections open now: plain TCP, then TLS.
    open: [usize; 2],
}

impl Tcp {
    /// Registers the listeners with `registry`: `plain` under
    /// [`TCP_LISTENER`], `tls` under [`TLS_LISTENER`]. At most
    /// `max_connections` are kept open at once.
    pub fn new(
        plain: Option<TcpListener>,
        tls: Option<(TcpListener, Arc<ServerConfig>)>,
        registry: Registry,
        max_connections: usize,
    ) -> io::Result<Self> {
        let listen = |mut socket: TcpListener, token, tls| -> io::Result<Listener> {
            registry.register(&mut socket, token, Interest::READABLE)?;
            Ok(Listener {
                local: socket.local_addr()?,
                socket,
                tls,
                paused: false,
            })
        };
        let plain = plain
            .map(|socket| listen(socket, TCP_LISTENER, None))
            .transpose()?;
        let tls = tls
            .map(|(socket, config)| listen(socket, TLS_LISTENER, Some(config)))
            .transpose()?;
        Ok(Self {
            plain,
            tls,
            registry,
            connections: Vec::new(),
            free: Vec::new(),
            by_client: HashMap::new(),
            dirty: Vec::new(),
            max_connections,
            full: false,
            open: [0; 2],
        })
    }

    /// Accepts connections waiting on the listener behind `token`
    /// ([`TCP_LISTENER`] or [`TLS_LISTENER`]), up to [`ACCEPTS_PER_TURN`],
    /// at `now` in Unix seconds. Returns whether more may be waiting.
    pub fn accept(&mut self, token: Token, now: u64) -> bool {
        let listener = if token == TLS_LISTENER {
            self.tls.as_mut()
        } else {
            self.plain.as_mut()
        };
        let Some(listener) = listener else {
            return false;
        };
        for _ in 0..ACCEPTS_PER_TURN {
            let (mut stream, client) = match listener.socket.accept() {
                Ok(accepted) => accepted,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    listener.paused = false;
                    return false;
                }
                Err(err) => {
                    // Out of file descriptors, say. Retrying every pass
                    // would spin and fill the log: wait for the next tick.
                    if !listener.paused {
                        eprintln!("tcp accept failed, retrying once a second: {err}");
                        listener.paused = true;
                    }
                    return false;
                }
            };
            if listener.paused {
                eprintln!("tcp accepting again");
                listener.paused = false;
            }
            // Full: close it at once, so the client can go elsewhere
            // rather than wait in the kernel's queue.
            let open = self.connections.len() - self.free.len();
            if open >= self.max_connections {
                if !self.full {
                    eprintln!("tcp connections at the limit ({open}): closing new ones");
                    self.full = true;
                }
                continue;
            }
            self.full = false;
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
            let tls = match &listener.tls {
                Some(config) => match ServerConnection::new(Arc::clone(config)) {
                    Ok(session) => Some(Box::new(session)),
                    Err(err) => {
                        eprintln!("tls session failed: {err}");
                        let _ = self.registry.deregister(&mut stream);
                        self.free.push(index);
                        continue;
                    }
                },
                None => None,
            };
            let connection = Connection {
                stream,
                tls,
                tuple: FiveTuple {
                    client,
                    server: listener.local,
                    // TLS runs over TCP: to TURN it is the same transport.
                    transport: Transport::Tcp,
                },
                inbox: Vec::new(),
                start: 0,
                end: 0,
                outbox: Vec::new(),
                sent: 0,
                idle_since: now,
            };
            self.open[usize::from(connection.tls.is_some())] += 1;
            if index == self.connections.len() {
                self.connections.push(Some(connection));
            } else {
                self.connections[index] = Some(connection);
            }
            self.by_client.insert(client, index);
        }
        true
    }

    /// Uses `config` for TLS connections accepted from now on; open ones
    /// keep theirs.
    pub fn set_tls_config(&mut self, config: Arc<ServerConfig>) {
        if let Some(listener) = &mut self.tls {
            listener.tls = Some(config);
        }
    }

    /// The listeners whose accepting failed, to give another turn once a
    /// second. Readiness is edge-triggered, so connections left waiting
    /// would not be reported again.
    pub fn paused_listeners(&self) -> impl Iterator<Item = Token> {
        [(TCP_LISTENER, &self.plain), (TLS_LISTENER, &self.tls)]
            .into_iter()
            .filter(|(_, listener)| listener.as_ref().is_some_and(|l| l.paused))
            .map(|(token, _)| token)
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
        let Ok(more) = read else {
            self.close(index, server, now);
            return false;
        };

        let tuple = connection.tuple;
        loop {
            let (from, to) = match connection.next_frame(server.channels()) {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                // Not TURN, or out of step: nothing more can be read.
                Err(_) => {
                    server.flush_to_peers();
                    self.close(index, server, now);
                    return false;
                }
            };
            let frame = &connection.inbox[from..to];
            if server.is_channel_data(frame[0]) {
                server.channel_data(frame, &tuple, now);
            } else if let Some(reply) = server.handle(frame, tuple, now, out) {
                connection.queue(reply);
            }
        }
        // Data for peers goes out now; replies for the client too.
        server.flush_to_peers();
        if connection.flush().is_err() {
            self.close(index, server, now);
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
    pub fn flush_queued(&mut self, server: &mut Server, now: u64) {
        while let Some(index) = self.dirty.pop() {
            if let Some(Some(connection)) = self.connections.get_mut(index)
                && connection.flush().is_err()
            {
                self.close(index, server, now);
            }
        }
    }

    /// Closes connections that have gone [`IDLE_TIMEOUT`] seconds
    /// without an allocation. Call it about once a second.
    pub fn close_idle(&mut self, server: &mut Server, now: u64) {
        for index in 0..self.connections.len() {
            let Some(connection) = &mut self.connections[index] else {
                continue;
            };
            if server.has_allocation(&connection.tuple) {
                connection.idle_since = now;
            } else if now.saturating_sub(connection.idle_since) >= IDLE_TIMEOUT {
                self.close(index, server, now);
            }
        }
    }

    /// Connections open now: plain TCP, then TLS.
    pub fn open(&self) -> [usize; 2] {
        self.open
    }

    /// The TLS listener's address, if there is one.
    pub fn tls_addr(&self) -> Option<SocketAddr> {
        self.tls.as_ref().map(|listener| listener.local)
    }

    /// Closes connection `index` and deletes its allocation.
    fn close(&mut self, index: usize, server: &mut Server, now: u64) {
        let Some(mut connection) = self.connections[index].take() else {
            return;
        };
        self.open[usize::from(connection.tls.is_some())] -= 1;
        let _ = self.registry.deregister(&mut connection.stream);
        self.by_client.remove(&connection.tuple.client);
        self.free.push(index);
        server.close_client(&connection.tuple, now);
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
        requested_transport,
    };
    use turn::{Lifetimes, method};

    use crate::server::Config;

    const SECRET: &[u8] = b"shared secret";
    const REALM: &str = "batonlabs";

    /// Starts a worker with UDP and TCP on 127.0.0.1 and returns their
    /// address. The worker runs until the test process ends.
    fn start_worker() -> SocketAddr {
        start_worker_with_tls().0
    }

    /// Like `start_worker`, with TLS too; returns the TLS address second.
    fn start_worker_with_tls() -> (SocketAddr, SocketAddr) {
        start_worker_accepting(turn::Channels::default())
    }

    /// Like `start_worker_with_tls`, accepting the channel numbers of
    /// `channels`.
    fn start_worker_accepting(channels: turn::Channels) -> (SocketAddr, SocketAddr) {
        let udp = mio::net::UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = mio::net::TcpListener::bind(addr).unwrap();
        let tls = mio::net::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let tls_addr = tls.local_addr().unwrap();
        let tls_config = crate::tls_config(
            concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/localhost-cert.pem"),
            concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/localhost-key.pem"),
        )
        .unwrap();
        std::thread::spawn(move || {
            let ip = IpAddr::from([127, 0, 0, 1]);
            let config = Config {
                realm: REALM.to_owned(),
                relay_ip: ip,
                external_ip: ip,
                lifetimes: Lifetimes::RFC,
                relay_buffer: 64 * 1024,
                relay_ports: crate::relay::DEFAULT_PORTS,
                limits: crate::server::Limits::default(),
                channels,
            };
            let sockets = crate::worker::Sockets {
                udp,
                tcp: Some(tcp),
                tls: Some((tls, tls_config)),
            };
            crate::worker::run(
                sockets,
                &config,
                b"nonce secret",
                std::sync::Arc::new(crate::hooks::RestHooks::new(SECRET)),
                &crate::control::Control::default(),
                None,
            )
        });
        (addr, tls_addr)
    }

    /// A TLS client trusting only the test CA.
    fn connect_tls(
        addr: SocketAddr,
    ) -> rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
        use rustls_pki_types::CertificateDer;
        use rustls_pki_types::pem::PemObject;

        let ca = CertificateDer::from_pem_file(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/ca-cert.pem"
        ))
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = "localhost".try_into().unwrap();
        let session = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
        rustls::StreamOwned::new(session, connect(addr))
    }

    fn connect(addr: SocketAddr) -> std::net::TcpStream {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
    }

    /// Reads one frame from the stream: header first, then the rest.
    fn read_frame(stream: &mut impl Read) -> Vec<u8> {
        let mut frame = vec![0u8; 4];
        stream.read_exact(&mut frame).unwrap();
        let len = super::frame_len_in(&frame, super::Channels::Rfc5766)
            .unwrap()
            .unwrap();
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
    fn allocate(stream: &mut (impl Read + Write), peer: SocketAddr) -> SocketAddr {
        allocate_with_channel(stream, peer, 0x4000)
    }

    /// Like `allocate`, binding `channel` instead.
    fn allocate_with_channel(
        stream: &mut (impl Read + Write),
        peer: SocketAddr,
        channel: u16,
    ) -> SocketAddr {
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
            let [high, low] = channel.to_be_bytes();
            w.add_attribute(CHANNEL_NUMBER, &[high, low, 0, 0]).unwrap();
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
    fn closes_connections_left_without_an_allocation() {
        let mut poll = mio::Poll::new().unwrap();
        let listener = mio::net::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = || poll.registry().try_clone().unwrap();
        let mut tcp = super::Tcp::new(Some(listener), None, registry(), 10).unwrap();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let config = Config {
            realm: REALM.to_owned(),
            relay_ip: ip,
            external_ip: ip,
            lifetimes: Lifetimes::RFC,
            relay_buffer: 64 * 1024,
            relay_ports: crate::relay::DEFAULT_PORTS,
            limits: crate::server::Limits::default(),
            channels: turn::Channels::default(),
        };
        let relays =
            crate::relay::Relays::new(ip, registry(), 64 * 1024, config.relay_ports.clone());
        let hooks = std::sync::Arc::new(crate::hooks::RestHooks::new(SECRET));
        let mut server = crate::server::Server::new(&config, b"nonce secret", relays, hooks);

        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let mut events = mio::Events::with_capacity(8);
        poll.poll(&mut events, Some(Duration::from_secs(2)))
            .unwrap();
        let now = 1_800_000_000;
        tcp.accept(super::TCP_LISTENER, now);
        assert_eq!(tcp.open(), [1, 0]);

        tcp.close_idle(&mut server, now + super::IDLE_TIMEOUT - 1);
        assert_eq!(tcp.open(), [1, 0]);
        tcp.close_idle(&mut server, now + super::IDLE_TIMEOUT);
        assert_eq!(tcp.open(), [0, 0]);
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
    }

    #[test]
    fn closes_new_connections_past_the_limit() {
        let mut poll = mio::Poll::new().unwrap();
        let listener = mio::net::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = poll.registry().try_clone().unwrap();
        let mut tcp = super::Tcp::new(Some(listener), None, registry, 1).unwrap();

        let first = std::net::TcpStream::connect(addr).unwrap();
        let mut second = std::net::TcpStream::connect(addr).unwrap();
        let mut events = mio::Events::with_capacity(8);
        poll.poll(&mut events, Some(Duration::from_secs(2)))
            .unwrap();
        tcp.accept(super::TCP_LISTENER, 0);
        assert_eq!(tcp.open(), [1, 0]);
        second
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(matches!(second.read(&mut [0; 1]), Ok(0) | Err(_)));
        drop(first);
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
        relays_both_ways(&mut connect(start_worker()));
    }

    #[test]
    fn relays_both_ways_over_tls() {
        let (_, tls) = start_worker_with_tls();
        relays_both_ways(&mut connect_tls(tls));
    }

    #[test]
    fn answers_binding_over_tls() {
        let (_, tls) = start_worker_with_tls();
        let mut stream = connect_tls(tls);
        stream.write_all(&request(Method::BINDING, |_| {})).unwrap();
        let response = read_frame(&mut stream);
        let response = Message::parse(&response).unwrap();
        let mapped = response
            .attribute(AttributeType::XOR_MAPPED_ADDRESS)
            .unwrap();
        assert_eq!(
            decode_xor_address(mapped.value(), response.transaction_id()),
            Ok(stream.get_ref().local_addr().unwrap())
        );
    }

    #[test]
    fn closes_plain_turn_sent_to_the_tls_port() {
        let (_, tls) = start_worker_with_tls();
        let mut stream = connect(tls);
        stream.write_all(&request(Method::BINDING, |_| {})).unwrap();
        let mut buf = [0u8; 64];
        // The server cannot read it as TLS: it closes the connection,
        // perhaps after a TLS alert (0x15), but never answers in STUN.
        let n = stream.read(&mut buf).unwrap_or(0);
        assert!(
            n == 0 || buf[0] == 0x15,
            "expected close or alert, got {:?}",
            &buf[..n]
        );
    }

    /// Allocates over `stream`, then sends data each way through the relay.
    fn relays_both_ways(stream: &mut (impl Read + Write)) {
        relays_both_ways_on(stream, 0x4000);
    }

    /// Like `relays_both_ways`, on `channel`.
    fn relays_both_ways_on(stream: &mut (impl Read + Write), channel: u16) {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let relayed = allocate_with_channel(stream, peer.local_addr().unwrap(), channel);
        let [high, low] = channel.to_be_bytes();

        // Client to peer: 5 bytes of data, padded with 3 on the stream.
        stream
            .write_all(&[high, low, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0, 0, 0])
            .unwrap();
        let mut buf = [0u8; 64];
        let (len, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hello");
        assert_eq!(from, relayed);

        // Peer to client: arrives as ChannelData, padded to 8 bytes.
        peer.send_to(b"hey", relayed).unwrap();
        assert_eq!(
            read_frame(stream),
            [high, low, 0x00, 0x03, b'h', b'e', b'y', 0]
        );
    }

    #[test]
    fn rfc5766_channels_work_over_tcp_and_tls_when_asked() {
        let (tcp, tls) = start_worker_accepting(turn::Channels::Rfc5766);
        relays_both_ways_on(&mut connect(tcp), 0x6000);
        relays_both_ways_on(&mut connect_tls(tls), 0x7FFF);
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
