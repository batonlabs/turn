# turn

[![CI](https://github.com/batonlabs/turn/actions/workflows/ci.yml/badge.svg)](https://github.com/batonlabs/turn/actions/workflows/ci.yml)

A TURN server written from scratch in Rust, built for performance.

Work in progress. Nothing here is ready to use yet. See [VISION.md](VISION.md) for what we are building, why, and the roadmap.

## Layout

| Crate | What it does |
|---|---|
| [`crates/stun`](crates/stun) | STUN messages (RFC 8489): parsing and encoding, no I/O |
| [`crates/turn`](crates/turn) | TURN (RFC 8656): methods, attributes, error codes, built on `stun`. No I/O |
| [`crates/bench`](crates/bench) | Load generators and scripts for benchmarking TURN servers; method and results in its README |
| [`crates/server`](crates/server) | The server binary, `turn-server`: STUN Binding and TURN relaying, clients over UDP, TCP or TLS |

## Running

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
| `--stats` | off | Print counters once a second: datagrams each way, and drops by reason |

For production hosts (kernel limits, file descriptors, checking for drops), see [DEPLOYMENT.md](DEPLOYMENT.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
