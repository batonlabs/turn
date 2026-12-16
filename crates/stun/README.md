# batonlabs-stun

STUN message parsing and encoding ([RFC 8489](https://www.rfc-editor.org/rfc/rfc8489)),
with no I/O: it reads and writes messages in byte buffers you own.
Parsing borrows from the input and never allocates.

It covers the message header and attributes, XOR addresses,
MESSAGE-INTEGRITY (HMAC-SHA1), FINGERPRINT, ERROR-CODE, long-term
credentials with nonces bound to the client, and TURN REST credentials.
It is tested against the RFC 5769 vectors.

The library is imported as `stun`:

```toml
[dependencies]
stun = { package = "batonlabs-stun", version = "0.1" }
```

Part of [batonlabs/turn](https://github.com/batonlabs/turn), a TURN server
built for performance. Licensed under MIT or Apache-2.0, at your option.
