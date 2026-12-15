# Vision

## What we are building

A TURN server, written from scratch in Rust, that aims to be the fastest
and simplest TURN server to run in production.

TURN (RFC 8656) relays media for WebRTC calls when two peers cannot
reach each other directly, for example behind strict NATs or corporate
firewalls. When a call needs a relay, the TURN server carries every
packet of it, so its speed, reliability and cost decide whether those
calls work and what they cost to run.

## Why another TURN server

The servers in use today work, but none of them is built around
performance as its main goal, with the evidence to show it. We want a
server where:

- **every claim is measured.** Performance numbers come with the
  benchmark that produced them, against other servers, on the same
  hardware, so anyone can rerun them.
- **one machine does more.** Fewer CPU cycles per relayed packet means
  fewer machines for the same traffic, and steadier latency under load.
- **running it is boring.** One binary, few settings, sensible defaults,
  and metrics out of the box.

## Principles

1. **Correct first.** Follow the RFCs exactly. Test against the RFCs'
   own sample messages, not only against our own code. Never panic on
   input from the network; fuzz everything that parses packets.
2. **Fast by design, proven by measurement.** No copies and no
   allocation on the packet path. Optimise only what a profiler or
   benchmark points to, and publish the method with the result.
3. **Protocol separate from I/O.** The protocol crates do no networking
   and never read the clock. The I/O layer can change (batched system
   calls, `io_uring`, kernel offload) without touching protocol code,
   and the protocol code can be tested without sockets.
4. **Small, reviewable steps.** The code is built in small commits, each
   explaining the bytes and the RFC section behind it, so the history
   doubles as a guide to how STUN and TURN work.

## How it is organised

| Crate | Role |
|---|---|
| `crates/stun` | STUN messages and authentication (RFC 8489). No I/O. |
| `crates/turn` | TURN allocations, permissions and channels (RFC 8656). No I/O. |
| `crates/bench` | Load generators for benchmarking TURN servers. |
| `crates/server` | The `turn-server` binary: sockets, timers, configuration. |

## Roadmap

| Stage | Scope | Status |
|---|---|---|
| 1. STUN | Message format, attributes, FINGERPRINT, Binding server, RFC 5769 vectors | Done |
| 2. Authentication | MESSAGE-INTEGRITY, long-term credentials, nonces, 401/438 flow, TURN REST credentials | Done |
| 3. TURN over UDP | Allocate, Refresh, permissions, Send/Data, ChannelBind/ChannelData; a real browser call through the relay | Done |
| 4. TCP and TLS | TURN over TCP and TLS on port 443, for networks that block UDP | Planned |
| 5. Performance | Benchmark harness against other TURN servers; batched I/O, thread per core; later kernel offload | In progress: harness, batched I/O and a fair event loop done; thread per core next |
| 6. Production | Metrics, usage accounting, limits, configuration | Planned |
| 7. High availability | Calls that survive a relay failure, by replicating allocation state to a standby | Exploring |

## Not in scope

This is a TURN server, not a WebRTC stack. It will not be an SFU, an ICE
agent or a client library.

## Who is behind it

batonlabs also runs [Baton](https://getbaton.io), a managed TURN
service. Baton will run this server, and we want it to be the best open
source option for everyone who runs their own.
