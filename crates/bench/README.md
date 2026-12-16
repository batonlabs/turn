# batonlabs-turn-bench

Load generators for benchmarking TURN servers over UDP, and the scripts
that run them. They drive any TURN server that accepts TURN REST
(shared-secret) credentials, not just Baton.

| Tool | Measures |
|---|---|
| `single` | One allocation, one stream, paced or flat out |
| `multi` | Many allocations at a steady rate each, plus how fast the server answers STUN requests meanwhile |

Every test sends ChannelData, the path media takes once a channel is bound.
`single` has three shapes:

```text
out:  client ──ChannelData──► server ──► peer
in:   peer ──► server ──ChannelData──► client
pair: client A ──ChannelData──► server ──ChannelData──► client B
```

`out` and `in` relay to an ordinary UDP peer, the way a browser reaches an
SFU or a peer with a direct candidate. In `pair` the peer is another TURN
client of the same server.

## Quick start

The scripts need Linux: they pin the server and the load to different
cores with `taskset` and read CPU time and drop counters from `/proc`. On a
Mac, Docker's Linux VM works:

```sh
docker run -d --name turnbench --privileged --network host \
  -v "$PWD":/src -w /src -e CARGO_TARGET_DIR=/target rust:slim sleep infinity
docker exec turnbench sh -c 'apt-get update && apt-get install -y procps iproute2 linux-perf'
docker exec turnbench sh -c 'echo 8388608 > /proc/sys/net/core/rmem_max; echo 8388608 > /proc/sys/net/core/wmem_max'
docker exec turnbench cargo build --release -p batonlabs-turn-server -p batonlabs-turn-bench
```

Then run the scripts with the binaries' location:

```sh
B="-e SERVER_BIN=/target/release/turn-server -e BIN_DIR=/target/release"

# One allocation at 300k pps, then flat out, client to peer.
docker exec $B turnbench crates/bench/scripts/single.sh out 1200 300000 0

# 1000 allocations at 200 and 1200 pps each, peers to clients.
docker exec $B turnbench crates/bench/scripts/multi.sh in 1000 1200 200 1200

# Where the server's time goes, with perf.
docker exec $B turnbench crates/bench/scripts/profile.sh in 1000 800
```

The privileged container on the VM's own network is what allows raising
`rmem_max`: the server asks for 8 MiB socket buffers and gets far less
without it.

## Benchmarking other servers

`SERVER_CMD` replaces Baton with any command that serves TURN over
UDP on `127.0.0.1:3478`, started on the same pinned core. `SECRET` sets the
shared secret the load generator signs credentials with (default
`bench-secret`), and `BENCH_USER_PREFIX` goes in front of each username for
servers that expect more in it.

`SERVER_CORES` and `LOAD_CORES` choose the cores for the server and the
load generator (default `0` and `2-9`), and `SERVER_ARGS` passes extra flags
to Baton, such as `--threads 4`.

| Server | Setup | `SERVER_CMD` |
|---|---|---|
| coturn | `apt-get install coturn` | `turnserver -c crates/bench/servers/coturn.conf` |
| Pion | build `servers/pion/main.go` (instructions inside) | `pion-bench-rest -public-ip 127.0.0.1 -authSecret bench-secret -realm batonlabs` |
| turn-rs | build with `--no-default-features --features udp` | `turn-server --config crates/bench/servers/turn-rs.toml` |

Each is configured like Baton: plain UDP only, shared-secret
credentials, relaying on loopback, logging off.

## Reading the output

Each script starts a fresh server pinned to core 0 and runs the load on
cores 2–9. For every rate it prints:

| Field | Meaning |
|---|---|
| server CPU | Over 5 steady seconds; 100% is one full core |
| offered / delivered | Datagrams per second the load generator sent and received, after a second of warm-up |
| kernel drops | Datagrams the kernel dropped because a receive buffer was full, anywhere on the machine |
| Binding answered in (`multi`) | Round trip of a Binding request sent every 10 ms. Binding is handled where every client request is, so this shows whether the server keeps answering clients under load |
| server `--stats` (`multi`, Baton only) | The server's own counts each way, drops by reason, and its longest event-loop pass |

When "delivered" and Baton's own `peers->clients` count disagree,
believe the server: past about 400k pps the load generator's receivers fall
behind and drop datagrams themselves.

## Pitfalls this setup avoids

| Pitfall | What the tools do |
|---|---|
| **Loopback wake-ups.** On loopback the kernel delivers a datagram inside the sender's system call, and waking a receiver asleep in `epoll` is billed to the sender: the server. Profiling showed it taking 46% of the server's time with 1000 allocations. A real network card takes that off the server. | `multi`'s receivers busy-poll instead of sleeping (`BUSY=0` turns that off). |
| **Bursty pacing.** Sleeping between sends oversleeps, then catches up in bursts that overflow socket buffers. | Sleep for most of each wait, spin for the last stretch. |
| **The harness's own drops.** | Every load-generator socket asks for 8 MiB buffers. |
| **Stale allocations.** A later run reusing a port would get 437, correctly. | Clients delete their allocations at the end. |

## Results

**Setup:** Apple M5 (10 cores), Docker Desktop's Linux VM (kernel 6.12),
each server pinned to one core, 1200-byte payloads. Baton measured
16 December 2026; the other servers earlier the same month, same setup.

Docker's VM distorts absolute numbers, so compare runs on the same setup
rather than against other machines. Every server here except Baton
is multi-threaded and would normally use every core: these numbers compare
**efficiency per core**, not a machine's total capacity.

### Baton

| Shape | Result |
|---|---|
| One allocation, flat out | 1.05–1.20M pps (10–11.5 Gbit/s) at 100% CPU |
| One allocation, 300k pps | no loss, about 63% CPU |
| 1000 allocations, 200k pps total | no loss, 82–88% CPU; Binding answered in p50 0.04 ms |
| 1000 allocations, 1.2M pps offered (3x overload) | relays 480–670k pps by its own count; Binding answered in p50 0.4–0.6 ms, p99 2–5 ms (once 13 ms) |

Across cores (1000 allocations, 1.2M pps offered, counted by the server):

| Workers | Peers to clients | Clients to peers | CPU |
|---|---|---|---|
| 1 | 480–670k pps | 510–530k pps | 100% |
| 2 | 1.0–1.19M pps | ~930k pps | 199–200% |
| 4 | 1.08–1.21M pps | 1.16–1.21M pps | 366–379% |

With four workers the load generator, left with six cores, is the limit.

What each optimization did:

| Change | Before | After |
|---|---|---|
| Socket buffers (8 MiB listener) | listener dropped 6–54% at 20k–300k pps | no drops |
| Batching with `recvmmsg` / `sendmmsg` | one allocation flat out: 750k pps | 1.18M pps |
| One batch per socket per turn | 3x overload: Binding answered in about 1 s, relayed 400k pps | under 1 ms, 700k pps |

### Compared with other servers

Versions: coturn 4.6.1 (Debian's package), Pion `pion/turn` at 86c9ff5,
turn-rs at 3397d0b (5.0.0-alpha.1).

**Client and an outside peer** (`single out` / `single in`):

| | Baton | coturn | Pion | turn-rs |
|---|---|---|---|---|
| Flat out, client to peer | **1.20M pps** | 720k | 446k | not supported |
| Flat out, peer to client | **1.05M pps** | 633k | 490k | not supported |
| 300k pps client to peer: CPU, loss | **63%**, 0% | 65%, 0% | 83%, 3.0% | not supported |

**Two clients of the same server** (`single pair`), where every packet
takes both relay legs on one server:

| | Baton | coturn | Pion | turn-rs |
|---|---|---|---|---|
| Flat out | **629k pps** | 114k | 7.9k | 280–295k |
| 300k pps: CPU, loss | 96%, **0.3%** | 100%, 2.2% | 99%, 1.8% | 90%, 10.5% (2.0% with larger kernel buffers) |

**Many allocations** (`multi in`, 1000 allocations):

| | Baton | coturn | Pion |
|---|---|---|---|
| 200k pps total: CPU | **82–88%** | 98% | 98% |
| Binding answered at that load, p50 / p99 | **0.04** / 1–6 ms | 0.10 / 2.1 ms | 2.1 / 17.8 ms |
| Binding answered under 3x overload, p50 / p99 | **0.4–0.6 / 2–5 ms** | 60 / 90 ms | 375 / 452 ms |

Notes:

- **turn-rs relays are virtual.** It opens no relay sockets, and only
  connects TURN clients of the same instance to each other (its README:
  "relays are virtual and connect TURN clients of this server to each
  other"). It cannot reach an ordinary peer, such as an SFU, a browser using
  a direct candidate, or a client of another TURN server, so it only takes
  part in `pair`. There it also does less work per datagram: one hop inside
  the server, where the others relay through two sockets.
- **Under overload, coturn and Pion collapse in `pair`:** at flat out they
  deliver 114k and 7.9k pps, against several hundred thousand at lower
  rates.
- **turn-rs keeps the kernel's default socket buffers.** With the system
  default raised to 8 MB its kernel drops at 300k pps went to zero, but 2%
  were still lost inside the server.
- Throughput under overload is left out of the `multi` table: past about
  400k pps the load generator's receivers drop datagrams themselves, and
  only Baton reports its own count.
