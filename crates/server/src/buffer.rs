//! Socket buffer sizes.
//!
//! The kernel queues datagrams in a socket's receive buffer until we read
//! them. When a burst arrives faster than we drain, a full buffer means
//! the kernel drops the rest before we ever see it. Linux defaults to
//! about 208 KB, which holds only about 90 datagrams of 1200 bytes, since
//! each one is charged its bookkeeping overhead too.
//!
//! The size is a limit, not a reservation: memory is used only by
//! datagrams actually waiting. The kernel caps requests at
//! `net.core.rmem_max` / `wmem_max` on Linux and `kern.ipc.maxsockbuf` on
//! macOS; see DEPLOYMENT.md for raising them.

use socket2::SockRef;
use std::os::fd::AsFd;

/// The smallest size worth asking for when the kernel refuses larger ones.
const FLOOR: usize = 64 * 1024;

/// Asks for receive and send buffers of `bytes` each and returns the
/// smaller of the two sizes the kernel granted.
///
/// Linux silently caps a request at its limit; macOS refuses it with an
/// error instead, so on error this retries at half the size, down to
/// 64 KiB. If even that fails, the socket keeps its default sizes.
///
/// Linux reports twice the size requested, the extra being room for its
/// own bookkeeping, so a granted size at least `bytes` means not capped.
pub fn set_buffers(socket: &impl AsFd, bytes: usize) -> usize {
    let socket = SockRef::from(socket);
    let mut want = bytes;
    while want > FLOOR && socket.set_recv_buffer_size(want).is_err() {
        want /= 2;
    }
    let mut want_send = bytes;
    while want_send > FLOOR && socket.set_send_buffer_size(want_send).is_err() {
        want_send /= 2;
    }
    let recv = socket.recv_buffer_size().unwrap_or(0);
    let send = socket.send_buffer_size().unwrap_or(0);
    recv.min(send)
}

/// Parses a size such as `8388608`, `512K` or `8M` (powers of 1024).
pub fn parse_size(text: &str) -> Option<usize> {
    let (digits, unit) = match text.as_bytes().last()? {
        b'K' | b'k' => (&text[..text.len() - 1], 1024),
        b'M' | b'm' => (&text[..text.len() - 1], 1024 * 1024),
        _ => (text, 1),
    };
    digits.parse::<usize>().ok()?.checked_mul(unit)
}

/// Bytes as a short human-readable size, in KiB below 1 MiB.
pub fn human(bytes: usize) -> String {
    if bytes >= 1024 * 1024 && bytes.is_multiple_of(1024 * 1024) {
        format!("{} MiB", bytes / (1024 * 1024))
    } else {
        format!("{} KiB", bytes / 1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sizes_with_units() {
        assert_eq!(parse_size("1000"), Some(1000));
        assert_eq!(parse_size("512K"), Some(512 * 1024));
        assert_eq!(parse_size("8m"), Some(8 * 1024 * 1024));
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("M"), None);
        assert_eq!(parse_size("8G"), None);
        assert_eq!(parse_size("99999999999999999999M"), None);
    }

    #[test]
    fn grows_a_buffer_or_falls_back() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let granted = set_buffers(&socket, 256 * 1024);
        // Granted, or capped by this machine's limit, but never nothing.
        assert!(granted >= FLOOR, "granted {granted}");
    }
}
