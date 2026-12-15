//! What a program that embeds the server decides: whose credentials are
//! valid.
//!
//! The server keeps the protocol; [`Hooks`] keeps the policy. The
//! `turn-server` binary runs with [`RestHooks`], TURN REST credentials
//! with one shared secret. A program with its own credentials (several
//! secrets, a database of users) implements [`Hooks`] and passes it to
//! [`run`](crate::run).

use std::net::SocketAddr;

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
    /// A request whose MESSAGE-INTEGRITY `verify` checks.
    pub(crate) fn new(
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
}

/// TURN REST credentials with one shared secret: a username is
/// `expiry:user`, its password `base64(HMAC-SHA1(secret, username))`.
///
/// What `turn-server` runs with. Its one secret has `secret_id` 0.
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
        Some(Credential { key, secret_id: 0 })
    }
}
