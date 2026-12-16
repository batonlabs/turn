# Deploying Baton

What a Linux host needs to run Baton (the `turn-server` binary) well, and how to check it is
getting what it asked for.

## Ports

| Port | Protocol | Purpose |
|---|---|---|
| 3478 | UDP | STUN and TURN requests, and ChannelData from clients |
| 3478 | TCP | The same over TCP, for networks that block UDP (`--no-tcp` turns it off) |
| 443 | TCP | TURN over TLS with `--tls-listen`, for networks that only let HTTPS through |
| 49152–65535 | UDP | Relay sockets, one per allocation, where peers send |

Open both in the firewall. Relay ports are picked at random from the range;
if one is already taken, the server tries another.

## Running

```sh
TURN_SECRET=change-me turn-server --listen 0.0.0.0:3478 --relay-ip 203.0.113.10
```

- `TURN_SECRET` is the TURN REST shared secret, the same one your backend
  uses to issue credentials. It is read from the environment so it does not
  show up in `ps`.
- `--relay-ip` is the address relay sockets bind to, and the address
  clients and peers are told to send to. On a host with a public or
  floating IP on its interface (Hetzner, bare metal), that is all it needs.

### Behind 1:1 NAT (AWS, GCP, Oracle, Azure)

There the machine only has a private address, and the provider maps a
public one to it. Bind to the private address and tell clients the public
one:

```sh
TURN_SECRET=change-me turn-server --listen 0.0.0.0:3478 \
  --relay-ip 10.0.0.5 --external-ip 203.0.113.10
```

Clients only ever see the external address. When two clients of the same
server relay to each other, each names the other by that external
address; the server recognizes it and delivers locally instead of sending
out through the provider's NAT and back, which many providers do not
support.

The same settings can live in a file, `--config /etc/turn-server/turn-server.toml`;
see `turn-server.example.toml`. Its keys follow coturn's `turnserver.conf`
names, so a coturn setup carries over, and flags override the file.

A systemd unit:

```ini
[Service]
ExecStart=/usr/local/bin/turn-server --listen 0.0.0.0:3478 --relay-ip 203.0.113.10
EnvironmentFile=/etc/turn-server/env      # TURN_SECRET=...
LimitNOFILE=1048576
Restart=always
```

### TLS on 443

Some networks only let HTTPS through. TURN over TLS on port 443 gets
through those, at the cost of a TCP connection and encryption:

```sh
TURN_SECRET=change-me turn-server --listen 0.0.0.0:3478 --relay-ip 203.0.113.10 \
  --tls-listen 0.0.0.0:443 --cert /etc/turn-server/fullchain.pem --key /etc/turn-server/privkey.pem
```

The certificate must be valid for the name clients use in their
`turns:` URL, from a CA browsers trust; Let's Encrypt works. `--cert` is
the full chain, leaf first. TLS 1.2 and 1.3 are offered, with the
hybrid post-quantum key exchange browsers now use. Binding port 443
needs root or `CAP_NET_BIND_SERVICE` (`AmbientCapabilities=CAP_NET_BIND_SERVICE`
in the systemd unit).

After renewing the certificate, send the server `SIGHUP`: it reads
`--cert` and `--key` again and uses them for new connections, without
dropping any allocation. If the new files are bad, it logs why and keeps
the old certificate. With certbot, a deploy hook does it:

```sh
certbot renew --deploy-hook "systemctl reload turn-server"
```

with `ExecReload=/bin/kill -HUP $MAINPID` in the systemd unit.

## Kernel settings

Put these in `/etc/sysctl.d/90-turn-server.conf` and apply with
`sysctl --system`.

```ini
# Let sockets have buffers up to 8 MiB.
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
```

### Socket buffers

The kernel queues incoming datagrams in each socket's receive buffer until
the server reads them. When a burst arrives faster than that, a full buffer
means the kernel drops the rest, before the server ever sees them, and with
the CPU otherwise idle.

Linux gives a socket about 208 KB unless the program asks for more. Each
datagram is charged its bookkeeping overhead as well as its data, so that
holds only about 90 packets of 1200 bytes. Video sends each frame as a quick
train of packets, and every client's traffic arrives on the one listening
socket, so the default overflows easily. In load tests the default dropped
6% of packets at 20k packets/s and over half at 300k, while the server used
about half a core or less.

So the server asks for more:

| Socket | Default request | Flag |
|---|---|---|
| Listener | 8 MiB | `--listener-buffer` |
| Each relay socket | 512 KiB | `--relay-buffer` |

The listener absorbs every client's bursts, so it gets the most. A relay
socket carries one allocation's peer traffic, so much less is enough, and
there can be thousands of them.

These are limits, not reservations: memory is used only by datagrams
actually waiting to be read. An idle socket costs next to nothing whatever
its limit.

The kernel silently caps every request at `net.core.rmem_max` (receive) and
`net.core.wmem_max` (send). The settings above raise those caps; without
them the server gets about 416 KiB. The server logs what it was granted at
startup and warns when it was capped:

```text
listening on udp 0.0.0.0:3478 (buffer 16 MiB), relaying on 203.0.113.10, realm "batonlabs"
listener buffer capped at 416 KiB (asked 8 MiB): raise the kernel limit, see DEPLOYMENT.md
```

Linux reports twice the size requested, the extra being room for its own
bookkeeping, so an 8 MiB request shows as 16 MiB when it was not capped.

There is no need to raise `net.core.rmem_default`: that changes the buffer of
every socket on the machine, while the server sets its own.

### Total UDP memory

`net.ipv4.udp_mem` is the kernel's ceiling on memory used by all UDP buffers
together, in pages of 4 KiB: three numbers for the low mark, the pressure
mark and the hard limit. Linux sizes it from the machine's RAM at boot. It is
what keeps many full relay buffers from exhausting memory: past the limit
the kernel drops datagrams instead. The default is usually fine; check it
with `cat /proc/sys/net/ipv4/udp_mem`.

## File descriptors

Every allocation holds one socket, and so one file descriptor, as does
every TCP or TLS connection. Allow many: `LimitNOFILE=1048576` in the
systemd unit, or `ulimit -n 1048576` in the shell that starts the server.

The limit should be well above `max-connections` plus the number of relay
ports (16,384 for the default range): those are what clients can make the
server hold. If descriptors run out anyway, the server stops accepting
connections and retries once a second, logging it once.

## Metrics

`--metrics 127.0.0.1:9641` (`metrics-listen` in the file) serves Prometheus
metrics at `/metrics`, and `ok` at `/` for health checks. Bind it to a
private address or keep the port closed in the firewall: it has no
authentication. A scrape config:

```yaml
scrape_configs:
  - job_name: turn
    static_configs:
      - targets: ["10.0.0.5:9641"]
```

| Metric | What it tells you |
|---|---|
| `turn_datagrams_total{direction}`, `turn_relayed_bytes_total{direction}` | Traffic: datagrams from and to clients and peers, and application bytes relayed each way |
| `turn_dropped_total{reason}` | Datagrams the server dropped: no allocation, channel or permission, malformed, or a full or failing send. The kernel's own drops are below |
| `turn_responses_total{method,code}` | Responses by method and code, 200 for success |
| `turn_auth_failures_total{cause}` | Refused credentials: `no_key` (unknown or expired username), `wrong_key`, `stale_nonce`, `bad_request`. The usual 401 challenge is not counted |
| `turn_allocations{transport,family}` | Allocations open, by how the client came (`udp`, `tcp`, `tls`) and relayed family |
| `turn_allocations_created_total`, `turn_allocations_ended_total{reason}` | Allocations the hooks accepted, and how they ended: `expired`, `credential_expired`, `deleted`, `connection_closed`, `shutdown` |
| `turn_allocation_duration_seconds` | How long ended allocations lasted, 10 s to 8 h |
| `turn_connections{transport}` | TCP and TLS connections open |
| `turn_longest_pass_seconds` | The longest event-loop pass since the last scrape. Under a millisecond or two is healthy; tens of milliseconds means a worker is saturated |
| `turn_build_info{version}` | The version running |

Counters are at most a second behind: each worker publishes its own once
a second, and a scrape adds them up.

## Checking for drops

The kernel counts datagrams it dropped because a receive buffer was full.
The total since boot, as `RcvbufErrors` in the second `Udp:` line:

```sh
grep Udp: /proc/net/snmp
```

Per socket, as the `d` value in `skmem:(...)`, with the owning process:

```sh
ss -uampn | grep -A1 turn-server
```

If the listener's count grows, raise `--listener-buffer` and the kernel caps.
If relay sockets drop under real traffic, raise `--relay-buffer`.
