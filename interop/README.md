# Interop

Checks that `turn-server` works with other implementations' clients, not
only its own. [`.github/workflows/interop.yml`](../.github/workflows/interop.yml)
runs them on every push and pull request.

| Check | Client | What passes |
|---|---|---|
| [`coturn.sh`](coturn.sh) | coturn 4.19's `turnutils_uclient` | UDP and TCP; channels and Send indications; to a peer and between two clients. 100 of 100 messages back in each, none lost |
| [`pion`](pion) | [Pion](https://github.com/pion/turn)'s TURN client | Binding, then 50 datagrams to a UDP echo peer and back, over UDP and over TCP |
| [`browser`](browser) | Chrome (Playwright's Chromium) | Two peer connections with `iceTransportPolicy: "relay"` exchange 50 data channel messages over a TURN URL with `transport=udp` and with `transport=tcp`; the selected candidate pair must be relay on both ends |

Each check exits non-zero if its traffic did not come back through the
server; with the wrong secret, all three fail.

## Known gaps

- EVEN-PORT and RESERVATION-TOKEN are not supported yet, so coturn's
  client runs with `-c --no-even-port`. Without them it sends EVEN-PORT,
  and gets 420.
- TLS is not covered here yet.

## Running locally

Start a server with a secret, then run any check against it:

```sh
TURN_SECRET=interop cargo run --release -p batonlabs-turn-server -- --listen 127.0.0.1:3478

# Pion
cd interop/pion && go run . -secret interop [-tcp]

# Chrome
cd interop/browser && npm ci && npx playwright install chromium
TURN_SECRET=interop node check.mjs "turn:127.0.0.1:3478?transport=udp"

# coturn: needs turnutils_uclient 4.19+, or its image. --network host
# only reaches the host's 127.0.0.1 on Linux.
docker run --rm --network host -e TURN_SECRET=interop -v "$PWD/interop:/interop:ro" \
  --entrypoint sh coturn/coturn:4.19.2 /interop/coturn.sh 127.0.0.1
```
