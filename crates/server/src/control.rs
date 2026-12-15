//! What the main thread tells the workers: a new TLS configuration, or
//! to stop.
//!
//! Workers look once a second, on their tick, so nothing is added to the
//! data path and no worker has to be woken: a reload or a stop takes
//! effect within a second.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rustls::ServerConfig;

/// Shared by the main thread and every worker.
#[derive(Default)]
pub struct Control {
    stop: AtomicBool,
    /// Bumped with each new TLS configuration, so a worker can tell
    /// whether it has the latest without taking the lock.
    tls_version: AtomicU64,
    tls: Mutex<Option<Arc<ServerConfig>>>,
}

impl Control {
    /// Asks every worker to stop.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// Whether the workers should stop.
    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Hands every worker a new TLS configuration, for new connections.
    pub fn set_tls(&self, config: Arc<ServerConfig>) {
        *self.tls.lock().unwrap_or_else(PoisonError::into_inner) = Some(config);
        self.tls_version.fetch_add(1, Ordering::Release);
    }

    /// The TLS configuration set since version `seen`, if any; `seen`
    /// becomes the version returned.
    pub fn tls_since(&self, seen: &mut u64) -> Option<Arc<ServerConfig>> {
        let version = self.tls_version.load(Ordering::Acquire);
        if version == *seen {
            return None;
        }
        *seen = version;
        self.tls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}
