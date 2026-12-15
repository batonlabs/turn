//! Batched datagram I/O: many datagrams per system call.
//!
//! At full load the server's cost per datagram is mostly system calls:
//! one to receive it, one to send it on. On Linux, `recvmmsg` and
//! `sendmmsg` move up to [`BATCH`] datagrams per call instead. Elsewhere
//! the same types fall back to one datagram per call, so the server
//! still builds and runs on macOS.
//!
//! Received datagrams start [`HEADROOM`] bytes into their buffer, leaving
//! room to write a ChannelData header in front without copying the data.

use std::io;
use std::net::SocketAddr;

use mio::net::UdpSocket;

use crate::stats::Sent;

/// Most datagrams moved per system call.
pub const BATCH: usize = 32;

/// Space left in front of each received datagram, for a ChannelData
/// header.
pub const HEADROOM: usize = turn::CHANNEL_DATA_HEADER_LEN;

/// Largest datagram handled. Browsers send at most about 1200 bytes.
pub const MAX_DATAGRAM: usize = 2048;

/// Bytes in one buffer: headroom plus the largest datagram.
const SLOT: usize = HEADROOM + MAX_DATAGRAM;

/// Datagrams received by one call, in reusable buffers.
pub struct RecvBatch {
    bufs: Box<[[u8; SLOT]]>,
    /// Length and sender of each datagram received.
    meta: [(usize, SocketAddr); BATCH],
    count: usize,
    #[cfg(target_os = "linux")]
    headers: nix::sys::socket::MultiHeaders<nix::sys::socket::SockaddrStorage>,
}

impl RecvBatch {
    pub fn new() -> Self {
        Self {
            bufs: vec![[0; SLOT]; BATCH].into_boxed_slice(),
            meta: [(0, SocketAddr::from(([0, 0, 0, 0], 0))); BATCH],
            count: 0,
            #[cfg(target_os = "linux")]
            headers: nix::sys::socket::MultiHeaders::preallocate(BATCH, None),
        }
    }

    /// Receives up to [`BATCH`] datagrams waiting on `socket` and
    /// returns how many. `Ok(0)` means none were waiting.
    #[cfg(target_os = "linux")]
    pub fn recv(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        use nix::sys::socket::{MsgFlags, recvmmsg};
        use std::io::IoSliceMut;
        use std::os::fd::AsRawFd;

        let mut bufs = self.bufs.iter_mut();
        let mut slices: [[IoSliceMut<'_>; 1]; BATCH] = std::array::from_fn(|_| {
            let buf = bufs.next().expect("BATCH buffers");
            [IoSliceMut::new(&mut buf[HEADROOM..])]
        });
        let results = match recvmmsg(
            socket.as_raw_fd(),
            &mut self.headers,
            slices.iter_mut(),
            MsgFlags::MSG_DONTWAIT,
            None,
        ) {
            Ok(results) => results,
            Err(nix::errno::Errno::EAGAIN) => return Ok(0),
            Err(err) => return Err(err.into()),
        };
        self.count = 0;
        for message in results {
            let from = message.address.and_then(|addr| to_socket_addr(&addr));
            if let Some(from) = from {
                self.meta[self.count] = (message.bytes, from);
                self.count += 1;
            }
        }
        Ok(self.count)
    }

    /// Receives one datagram: no batching outside Linux.
    #[cfg(not(target_os = "linux"))]
    pub fn recv(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        match socket.recv_from(&mut self.bufs[0][HEADROOM..]) {
            Ok((len, from)) => {
                self.meta[0] = (len, from);
                self.count = 1;
                Ok(1)
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(0),
            Err(err) => Err(err),
        }
    }

    /// Datagram `i` from the last `recv`: its whole buffer (headroom,
    /// then data), the data's length, and who sent it.
    pub fn get_mut(&mut self, i: usize) -> (&mut [u8], usize, SocketAddr) {
        let (len, from) = self.meta[i];
        (&mut self.bufs[i][..HEADROOM + len], len, from)
    }
}

/// Datagrams waiting to go out of one socket, sent together by `flush`.
pub struct SendBatch {
    bufs: Box<[[u8; SLOT]]>,
    lens: [usize; BATCH],
    dests: [SocketAddr; BATCH],
    count: usize,
    #[cfg(target_os = "linux")]
    headers: nix::sys::socket::MultiHeaders<nix::sys::socket::SockaddrStorage>,
    /// Destinations in the form `sendmmsg` takes, filled only for the
    /// datagrams being sent, and reused between calls.
    #[cfg(target_os = "linux")]
    addrs: Box<[Option<nix::sys::socket::SockaddrStorage>]>,
}

impl SendBatch {
    pub fn new() -> Self {
        Self {
            bufs: vec![[0; SLOT]; BATCH].into_boxed_slice(),
            lens: [0; BATCH],
            dests: [SocketAddr::from(([0, 0, 0, 0], 0)); BATCH],
            count: 0,
            #[cfg(target_os = "linux")]
            headers: nix::sys::socket::MultiHeaders::preallocate(BATCH, None),
            #[cfg(target_os = "linux")]
            addrs: vec![None; BATCH].into_boxed_slice(),
        }
    }

    /// Whether no datagrams are waiting.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Drops every waiting datagram.
    pub fn clear(&mut self) {
        self.count = 0;
    }

    /// Whether the batch has no room for another datagram.
    pub fn is_full(&self) -> bool {
        self.count == BATCH
    }

    /// Adds a datagram for `to`. Copies `data`, so the caller's buffer
    /// can be reused at once. Call only when not [`Self::is_full`];
    /// datagrams longer than [`SLOT`] are dropped.
    pub fn push(&mut self, data: &[u8], to: SocketAddr) {
        if self.count == BATCH || data.len() > SLOT {
            return;
        }
        self.bufs[self.count][..data.len()].copy_from_slice(data);
        self.lens[self.count] = data.len();
        self.dests[self.count] = to;
        self.count += 1;
    }

    /// Sends every waiting datagram from `socket` and empties the batch.
    ///
    /// A full send buffer (`WouldBlock`) drops what is left, as UDP
    /// allows, without logging; other errors are logged. Returns how
    /// many went and how many were dropped, and why.
    pub fn flush(&mut self, socket: &UdpSocket) -> Sent {
        let mut sent = 0;
        let mut outcome = Sent::default();
        while sent < self.count {
            match self.send_from(socket, sent) {
                Ok(n) => sent += n.max(1),
                Err(err) => {
                    let dropped = (self.count - sent) as u64;
                    if err.kind() == io::ErrorKind::WouldBlock {
                        outcome.full = dropped;
                    } else {
                        eprintln!("send to {} failed: {err}", self.dests[sent]);
                        outcome.failed = dropped;
                    }
                    break;
                }
            }
        }
        outcome.ok = sent as u64;
        self.count = 0;
        outcome
    }

    /// Sends datagrams from index `start` on; returns how many went.
    #[cfg(target_os = "linux")]
    fn send_from(&mut self, socket: &UdpSocket, start: usize) -> io::Result<usize> {
        use nix::sys::socket::{MsgFlags, SockaddrStorage, sendmmsg};
        use std::io::IoSlice;
        use std::os::fd::AsRawFd;

        let pending = self.count - start;
        // One datagram: a plain send is cheaper than setting up sendmmsg.
        // This is the common case with many allocations, where each relay
        // socket gets one datagram per batch from clients.
        if pending == 1 {
            return socket
                .send_to(&self.bufs[start][..self.lens[start]], self.dests[start])
                .map(|_| 1);
        }
        for i in 0..pending {
            self.addrs[i] = Some(SockaddrStorage::from(self.dests[start + i]));
        }
        let slices: [[IoSlice<'_>; 1]; BATCH] = std::array::from_fn(|i| {
            let data = if i < pending {
                &self.bufs[start + i][..self.lens[start + i]]
            } else {
                &[][..]
            };
            [IoSlice::new(data)]
        });
        let results = sendmmsg(
            socket.as_raw_fd(),
            &mut self.headers,
            &slices[..pending],
            &self.addrs[..pending],
            [],
            MsgFlags::MSG_DONTWAIT,
        )
        .map_err(io::Error::from)?;
        Ok(results.count())
    }

    /// Sends one datagram: no batching outside Linux.
    #[cfg(not(target_os = "linux"))]
    fn send_from(&mut self, socket: &UdpSocket, start: usize) -> io::Result<usize> {
        socket
            .send_to(&self.bufs[start][..self.lens[start]], self.dests[start])
            .map(|_| 1)
    }
}

/// A nix socket address as a std one, if it is IPv4 or IPv6.
#[cfg(target_os = "linux")]
fn to_socket_addr(addr: &nix::sys::socket::SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = addr.as_sockaddr_in() {
        return Some(SocketAddr::V4((*v4).into()));
    }
    addr.as_sockaddr_in6()
        .map(|v6| SocketAddr::V6((*v6).into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_and_receives_a_batch() {
        let a = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let b = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let to = b.local_addr().unwrap();

        let mut out = SendBatch::new();
        for i in 0..5u8 {
            out.push(&[i; 3], to);
        }
        out.flush(&a);
        assert!(out.is_empty());

        // Collect all five, however many calls that takes.
        let mut batch = RecvBatch::new();
        let mut got = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < 5 && std::time::Instant::now() < deadline {
            let n = batch.recv(&b).unwrap();
            for i in 0..n {
                let (buf, len, from) = batch.get_mut(i);
                assert_eq!(from, a.local_addr().unwrap());
                assert_eq!(len, 3);
                got.push(buf[HEADROOM]);
            }
        }
        assert_eq!(got, [0, 1, 2, 3, 4]);
    }
}
