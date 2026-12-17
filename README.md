# turn

[![CI](https://github.com/batonlabs/turn/actions/workflows/ci.yml/badge.svg)](https://github.com/batonlabs/turn/actions/workflows/ci.yml)
[![Interop](https://github.com/batonlabs/turn/actions/workflows/interop.yml/badge.svg)](https://github.com/batonlabs/turn/actions/workflows/interop.yml)

A TURN server written from scratch in Rust, built for performance.

[v0.1.0](https://github.com/batonlabs/turn/releases) is out and ready to use: TURN over UDP, TCP and TLS, with limits, metrics and hooks for credentials and usage. See [VISION.md](VISION.md) for what we are building, why, and the roadmap.

## Performance

Each server on one core, 1200-byte packets (Apple M5, Docker's Linux VM,
December 2026):

| | Baton | coturn | Pion | turn-rs |
|---|---|---|---|---|
| Client to peer, flat out | **1.20M pps** | 720k | 446k | n/a |
| Peer to client, flat out | **1.05M pps** | 633k | 490k | n/a |
| Two clients of the server, flat out | **629k pps** | 114k | 7.9k | 280–295k |
| 1000 allocations, 200k pps: CPU | **82–88%** | 98% | 98% | not measured |
| Binding p99 under 3x overload | **2–5 ms** | 90 ms | 452 ms | not measured |

turn-rs only relays between its own clients. With more cores Baton
scales roughly linearly: four workers relay 1.2M pps across 1000
allocations, the most the load generator can send. Method, more results
and caveats: [`crates/bench`](crates/bench).

## Interop

Every push is checked against other implementations' clients: coturn's
`turnutils_uclient`, Pion's TURN client, and Chrome through relay-only
ICE, over UDP and TCP. What each check does and its known gaps:
[`interop`](interop).

## Layout

| Crate | What it does |
|---|---|
| [`crates/stun`](crates/stun) | STUN messages (RFC 8489): parsing and encoding, no I/O |
| [`crates/turn`](crates/turn) | TURN (RFC 8656): methods, attributes, error codes, built on `stun`. No I/O |
| [`crates/bench`](crates/bench) | Load generators and scripts for benchmarking TURN servers; method and results in its README |
| [`crates/server`](crates/server) | The server, as a library and the `turn-server` binary: STUN Binding and TURN relaying, clients over UDP, TCP or TLS |

## Running

Linux binaries for x86_64 and aarch64 are on the
[releases page](https://github.com/batonlabs/turn/releases): the glibc
build for speed, or the static musl build for any distribution (see
[RELEASING.md](RELEASING.md#what-a-release-contains)). Or build from
source:

```sh
# Local: relay sockets bind on the listen address.
TURN_SECRET=change-me cargo run --release -p batonlabs-turn-server -- --listen 127.0.0.1:3478

# Public: listening on all interfaces needs the address to advertise.
TURN_SECRET=change-me cargo run --release -p batonlabs-turn-server -- --relay-ip 203.0.113.10
```

Settings can also come from a TOML file with coturn's key names, which
flags override: `turn-server --config turn-server.toml`. See
[`turn-server.example.toml`](turn-server.example.toml).

| Setting | Default | Meaning |
|---|---|---|
| `TURN_SECRET` (env) | required | Shared secret for [TURN REST credentials](https://datatracker.ietf.org/doc/html/draft-uberti-behave-turn-rest-00). Kept out of argv so `ps` cannot show it |
| `--listen` | `0.0.0.0:3478` | UDP address for STUN/TURN requests |
| `--relay-ip` | the listen IP | Address relay sockets bind on |
| `--min-port`, `--max-port` | `49152`, `65535` | Range relay ports are chosen from |
| `--external-ip` | the relay IP | Address clients are told, for hosts behind 1:1 NAT (AWS, GCP, Oracle) |
| `--realm` | `batonlabs` | REALM sent in authentication challenges |
| `--listener-buffer` | `8M` | Receive and send buffer of the listening socket |
| `--relay-buffer` | `512K` | Receive and send buffer of each relay socket |
| `--threads` | one per core on Linux, 1 elsewhere | Worker threads, each with its own listening socket (`SO_REUSEPORT`) |
| `--no-tcp` | TCP on | Don't listen for TURN over TCP (on the same address as UDP) |
| `--tls-listen`, `--cert`, `--key` | off | TURN over TLS on this address (usually `0.0.0.0:443`), with this certificate chain and private key (PEM) |
| `--max-connections` | `20000` | Open TCP and TLS connections; past it, new ones are closed at once. A connection with no allocation for 30 s is closed anyway |
| `--max-allocations` | no limit but the port range | Allocations; past it, Allocate gets 508 |
| `--max-permissions` | `1000` | Live permissions per allocation; past it, CreatePermission and ChannelBind get 508 |
| `--rfc5766-channels` | off | Accept channel numbers up to `0x7FFF`, as RFC 5766 did, for clients that pick channels above RFC 8656's `0x4FFF` |
| `--metrics` | off | Serve Prometheus metrics on this address (say `127.0.0.1:9641`) at `/metrics`; `/` answers `ok` for health checks |
| `--stats` | off | Print counters once a second: datagrams each way, and drops by reason |

`SIGHUP` reloads the TLS certificate. `SIGTERM` or `SIGINT` stops the
server within a second, ending every allocation first, so hooks get each
one's final usage.

For production hosts (kernel limits, file descriptors, checking for drops), see [DEPLOYMENT.md](DEPLOYMENT.md).

## Docker

Each release is also an image, `batonlabs/turn` on Docker Hub and
`ghcr.io/batonlabs/turn`, for x86_64 and aarch64: the static binary and
nothing else, running as `nobody`. That is the musl build, about 20%
slower per core flat out than the glibc one in the release archives. Tags: the version (`0.2.0`), the
minor version (`0.2`) and `latest`.

Every allocation opens its own UDP port, so use host networking rather
than publishing ports:

```sh
docker run -d --network host -e TURN_SECRET=change-me batonlabs/turn --relay-ip 203.0.113.10
```

Or with Compose, reading a config file:

```yaml
services:
  turn:
    image: batonlabs/turn:latest
    network_mode: host
    restart: unless-stopped
    environment:
      TURN_SECRET: change-me
    volumes:
      - ./turn-server.toml:/etc/turn-server.toml:ro
    command: ["--config", "/etc/turn-server.toml"]
```

The server runs as `nobody`, which cannot bind ports below 1024 on the
host's network. TLS on a high port such as 5349 works as is, with the
certificate and key mounted into the container and readable by
`nobody`. TLS on 443 needs root: add `--user 0` (Compose: `user: "0"`).
That gives up the protection of running unprivileged, for a server
that reads untrusted packets from the internet.

## Embedding

The server is also a library, for a program with its own credentials,
quotas or metering. It calls `run(options, hooks)` with `Hooks` of its own:

```rust
use batonlabs_turn_server::{Credential, Event, Hooks, KeyRequest, Refusal};

struct MyHooks { /* secrets, quotas, a channel for events */ }

impl Hooks for MyHooks {
    /// The long-term key for a USERNAME, or None for 401. With several
    /// candidates, try each with request.verify(&key).
    fn key(&self, request: &KeyRequest<'_>) -> Option<Credential> { todo!() }

    /// Accept an allocation, or refuse it: 486, 403 or 508.
    fn allocate(&self, allocation: &batonlabs_turn_server::Allocation) -> Result<(), Refusal> {
        Ok(())
    }

    /// Allocated, Usage (about once a minute) and Ended (exactly once,
    /// with the final totals). Hand events to a thread of your own.
    fn event(&self, event: Event) {}
}
```

Hooks run on the worker threads, so they must never block. `turn-server`
itself runs with `RestHooks`: one shared secret, every allocation
accepted, events ignored.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
