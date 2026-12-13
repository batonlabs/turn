# turn

A TURN server written from scratch in Rust, built for performance.

Work in progress. Nothing here is ready to use yet. See [VISION.md](VISION.md) for what we are building, why, and the roadmap.

## Layout

| Crate | What it does |
|---|---|
| [`crates/stun`](crates/stun) | STUN messages (RFC 8489): parsing and encoding, no I/O |
| [`crates/turn`](crates/turn) | TURN (RFC 8656): methods, attributes, error codes, built on `stun`. No I/O |
| [`crates/server`](crates/server) | The server binary, `turn-server`. Answers STUN Binding requests for now |

## Running

```sh
cargo run --release -p batonlabs-turn-server            # listens on 0.0.0.0:3478
cargo run --release -p batonlabs-turn-server -- 127.0.0.1:3478
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
