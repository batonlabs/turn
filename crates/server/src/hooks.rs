//! What a program that embeds the server decides, and what it is told.
//!
//! The server keeps the protocol; [`Hooks`] keep the policy: whose
//! credentials are valid, which allocations to accept, and what to do
//! with the [`Event`]s the server reports, such as usage for metering.
//! The `turn-server` binary runs with [`RestHooks`], TURN REST
//! credentials with one shared secret. A program with its own
//! credentials, quotas or billing implements [`Hooks`] and passes them to
//! [`run`](crate::run).
//!
//! An allocation's life, as the hooks see it:
//!
//! ```text
//! Allocate --> key() -- None --> 401
//!                | Some
//!         integrity, 437, 442 checked; relay socket opened
//!                |
//!            allocate() -- Err --> socket closed; 486, 403 or 508
//!                | Ok                (no events follow)
//!            Event::Allocated
//!            Event::Usage            about once a minute
//!            Event::Ended            exactly once
//! ```
//!
//! Refresh, CreatePermission and ChannelBind only go through `key()`.

use std::net::SocketAddr;
use std::sync::Arc;

use stun::{LONG_TERM_KEY_LEN, RestCredentials};

/// Decisions the server leaves to the program that embeds it.
///
/// Called from the worker threads, so every method must return quickly
/// and never block: do slow work (HTTP, disk) on a thread of your own,
/// and keep what the methods need in memory.
pub trait Hooks: Send + Sync + 'static {
    /// The long-term key for this request's USERNAME, and which secret it
    /// came from; `None` answers 401.
    ///
    /// Called for every authenticated request, before its
    /// MESSAGE-INTEGRITY is checked, so it decides credentials only. If
    /// more than one key could be right, try each with
    /// [`KeyRequest::verify`] and return the one that matches.
    fn key(&self, request: &KeyRequest<'_>) -> Option<Credential>;

    /// Accepts or refuses an allocation. Called for an Allocate that
    /// passed every check, once its relay socket is open.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] closes the socket and answers with its error code.
    ///
    /// Accepting is followed by [`Event::Allocated`] and, in time, exactly
    /// one [`Event::Ended`], so counting allocations here or on those
    /// events cannot leak.
    fn allocate(&self, allocation: &Allocation) -> Result<(), Refusal> {
        let _ = allocation;
        Ok(())
    }

    /// Something happened. Push the event to a channel and handle it on a
    /// thread of your own; this runs on a worker thread.
    fn event(&self, event: Event) {
        let _ = event;
    }
}

/// Why [`Hooks::allocate`] refused an allocation, which decides the
/// error code the client gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 486 Allocation Quota Reached: the user, or whoever it belongs to,
    /// has as many allocations as allowed.
    QuotaReached,
    /// 403 Forbidden: this user may not allocate.
    Forbidden,
    /// 508 Insufficient Capacity: the server is full.
    InsufficientCapacity,
}

/// One allocation, as the hooks see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allocation {
    /// The USERNAME it was created with. Shared, so events cost no copy.
    pub username: Arc<str>,
    /// Which secret the credentials came from; see [`Credential`].
    pub secret_id: u64,
    /// The client's address, as the server sees it.
    pub client: SocketAddr,
    /// How the client reaches the server; TLS counts as TCP.
    pub transport: crate::Transport,
    /// The relayed transport address, on this machine: unique while the
    /// allocation lives.
    pub relayed: SocketAddr,
}

/// What the server reports. More kinds may be added, so a `match` needs
/// a `_` arm.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// [`Hooks::allocate`] accepted an allocation.
    Allocated {
        /// The allocation.
        allocation: Allocation,
    },
    /// Totals so far, about once a minute while the allocation lives.
    Usage {
        /// The allocation.
        allocation: Allocation,
        /// Its totals since it was created.
        usage: Usage,
    },
    /// The allocation ended. Sent exactly once, with the final totals.
    Ended {
        /// The allocation.
        allocation: Allocation,
        /// Its totals since it was created.
        usage: Usage,
        /// Why it ended.
        reason: EndReason,
    },
}

/// Why an allocation ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// Its lifetime ran out without a Refresh.
    Expired,
    /// The credentials it was made or last refreshed with expired (see
    /// [`Credential::expires_at`]).
    CredentialExpired,
    /// The client deleted it with a Refresh of lifetime 0.
    Deleted,
    /// Its client's TCP or TLS connection closed.
    ConnectionClosed,
    /// The server is stopping, on SIGTERM or SIGINT.
    Shutdown,
}

/// An allocation's relayed traffic since it was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// When it was created, in Unix seconds.
    pub started_at: u64,
    /// From the client, relayed to peers.
    pub to_peers: Counts,
    /// From peers, relayed to the client.
    pub to_client: Counts,
}

/// Packets and bytes of application data, without TURN framing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Datagrams.
    pub packets: u64,
    /// Bytes in them.
    pub bytes: u64,
}

impl Counts {
    /// Counts one more datagram of `bytes` bytes.
    pub(crate) fn add(&mut self, bytes: usize) {
        self.packets += 1;
        self.bytes += bytes as u64;
    }
}

/// An authenticated request, as [`Hooks::key`] sees it.
pub struct KeyRequest<'a> {
    /// The USERNAME the client sent.
    pub username: &'a str,
    /// The server's realm, part of every long-term key.
    pub realm: &'a str,
    /// The client's address, as the server sees it.
    pub client: SocketAddr,
    /// The time, in Unix seconds.
    pub now: u64,
    verify: &'a dyn Fn(&[u8; LONG_TERM_KEY_LEN]) -> bool,
}

impl<'a> KeyRequest<'a> {
    /// A request whose MESSAGE-INTEGRITY `verify` checks. The server
    /// makes these; it is public so hooks can be tested on their own.
    #[must_use]
    pub fn new(
        username: &'a str,
        realm: &'a str,
        client: SocketAddr,
        now: u64,
        verify: &'a dyn Fn(&[u8; LONG_TERM_KEY_LEN]) -> bool,
    ) -> Self {
        Self {
            username,
            realm,
            client,
            now,
            verify,
        }
    }

    /// Whether `key` verifies this request's MESSAGE-INTEGRITY: one
    /// HMAC-SHA1 over the message per call.
    ///
    /// For when the username does not say which secret issued it, so
    /// each candidate must be tried. Not needed otherwise: the server
    /// checks the key returned anyway.
    #[must_use]
    pub fn verify(&self, key: &[u8; LONG_TERM_KEY_LEN]) -> bool {
        (self.verify)(key)
    }
}

/// A long-term key, from [`Hooks::key`].
///
/// Not `Debug`: the key is as good as the password.
#[derive(Clone, Copy)]
pub struct Credential {
    /// `MD5(username:realm:password)`; see [`long_term_key`](crate::long_term_key).
    pub key: [u8; LONG_TERM_KEY_LEN],
    /// Which secret the key came from, numbered by the hooks.
    pub secret_id: u64,
    /// When the credentials stop being valid, in Unix seconds, or `None`
    /// if they don't expire. An allocation made or refreshed with them
    /// ends then, whatever lifetime it asked for, with
    /// [`EndReason::CredentialExpired`]. Credentials already expired are
    /// refused.
    pub expires_at: Option<u64>,
}

/// TURN REST credentials with one shared secret: a username is
/// `expiry:user`, its password `base64(HMAC-SHA1(secret, username))`.
///
/// What `turn-server` runs with. Its one secret has `secret_id` 0; it
/// accepts every allocation and ignores events.
pub struct RestHooks {
    rest: RestCredentials,
}

impl RestHooks {
    /// Hooks that accept credentials issued with `secret`.
    #[must_use]
    pub fn new(secret: &[u8]) -> Self {
        Self {
            rest: RestCredentials::new(secret),
        }
    }
}

impl Hooks for RestHooks {
    fn key(&self, request: &KeyRequest<'_>) -> Option<Credential> {
        let key = self.rest.key_for(
            request.username.as_bytes(),
            request.realm.as_bytes(),
            request.now,
        )?;
        Some(Credential {
            key,
            secret_id: 0,
            expires_at: RestCredentials::expiry(request.username.as_bytes()),
        })
    }
}
