//! The run queue: sockets that may still have datagrams waiting.
//!
//! Draining a socket until it is empty is unfair under load: a socket
//! that refills as fast as it is read keeps the loop to itself, and
//! every other socket, the listener included, waits. Instead each socket
//! gets one turn of one batch, and goes to the back of this queue if it
//! may have more. Each pass of the event loop gives every queued socket
//! one turn, so a pass stays short however busy the sockets are.
//!
//! Readiness from the OS is edge-triggered: it is reported once, when
//! data arrives, not again while data is left. So a socket whose turn
//! ended with data still waiting must be remembered here, or it would
//! not be read again until more data arrived.

use std::collections::VecDeque;

use mio::Token;

/// Sockets waiting for a turn, each at most once, in arrival order.
#[derive(Debug, Default)]
pub struct ReadyQueue {
    order: VecDeque<Token>,
    /// Whether each token is in `order`, indexed by token number.
    queued: Vec<bool>,
}

impl ReadyQueue {
    /// Adds `token` at the back, unless it is already waiting.
    pub fn push(&mut self, token: Token) {
        if self.queued.len() <= token.0 {
            self.queued.resize(token.0 + 1, false);
        }
        if !self.queued[token.0] {
            self.queued[token.0] = true;
            self.order.push_back(token);
        }
    }

    /// Takes the token at the front.
    pub fn pop(&mut self) -> Option<Token> {
        let token = self.order.pop_front()?;
        self.queued[token.0] = false;
        Some(token)
    }

    /// How many tokens are waiting.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Whether no token is waiting.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_in_order_without_duplicates() {
        let mut queue = ReadyQueue::default();
        queue.push(Token(3));
        queue.push(Token(0));
        queue.push(Token(3)); // already waiting: ignored
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.pop(), Some(Token(3)));
        // Once taken, it can be queued again, at the back.
        queue.push(Token(3));
        assert_eq!(queue.pop(), Some(Token(0)));
        assert_eq!(queue.pop(), Some(Token(3)));
        assert_eq!(queue.pop(), None);
        assert!(queue.is_empty());
    }
}
