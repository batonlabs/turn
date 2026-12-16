# batonlabs-turn

TURN ([RFC 8656](https://www.rfc-editor.org/rfc/rfc8656)) on top of
[`batonlabs-stun`](https://crates.io/crates/batonlabs-stun), with no I/O:
TURN's methods, attributes and error codes, ChannelData framing, and
allocations with their permissions, channels and lifetimes. A server
decides what to do; this crate keeps the state and the rules.

The library is imported as `turn`:

```toml
[dependencies]
turn = { package = "batonlabs-turn", version = "0.1" }
```

Part of [batonlabs/turn](https://github.com/batonlabs/turn), a TURN server
built for performance. Licensed under MIT or Apache-2.0, at your option.
