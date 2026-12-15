# batonlabs-turn-bench

Load generators for benchmarking a TURN server over UDP, and the scripts
that run them. They work with any TURN server that accepts TURN REST
credentials, not just this one.

| Tool | What it measures |
|---|---|
| `single` | One allocation, one stream, paced or flat out: how fast a single allocation can go |
| `multi` | Many allocations at a steady rate each, the shape of real traffic, plus how fast the server answers STUN requests meanwhile |

Both send ChannelData, the path that carries media once a channel is bound.

```text
out: client --ChannelData--> listener --> relay socket --> peer
in:  peer --> relay socket --> listener --ChannelData--> client
```

## Running

The scripts need Linux: they pin the server and the load to separate
cores with `taskset`, and read CPU time and drop counters from `/proc`.
On a Mac, Docker's Linux VM works:

```sh
# A privileged container on the VM's own network, so the kernel limits
# below can be raised.
docker run -d --name turnbench --privileged --network host \
  -v "$PWD":/src -w /src -e CARGO_TARGET_DIR=/target rust:slim sleep infinity
docker exec turnbench sh -c 'apt-get update && apt-get install -y procps iproute2 linux-perf'
docker exec turnbench sh -c 'echo 8388608 > /proc/sys/net/core/rmem_max; echo 8388608 > /proc/sys/net/core/wmem_max'
docker exec turnbench cargo build --release -p batonlabs-turn-server -p batonlabs-turn-bench

# Single allocation at 300k pps, then flat out.
docker exec -e SERVER_BIN=/target/release/turn-server -e BIN_DIR=/target/release \
  turnbench crates/bench/scripts/single.sh out 1200 300000 0

# 1000 allocations at 200 and 1200 pps each, peers to clients.
docker exec -e SERVER_BIN=/target/release/turn-server -e BIN_DIR=/target/release \
  turnbench crates/bench/scripts/multi.sh in 1000 1200 200 1200
```

`scripts/profile.sh` runs `multi` under `perf` and prints where the
server's time goes.

### Other TURN servers

`SERVER_CMD` replaces turn-server with any command that serves TURN over
UDP on `127.0.0.1:3478`. It runs pinned to the same core. For coturn,
with the config in `servers/` that sets it up the same way (UDP only,
shared secret `bench-secret`, relaying on loopback):

```sh
docker exec turnbench sh -c 'apt-get install -y coturn'
docker exec -e SERVER_CMD="turnserver -c /src/crates/bench/servers/coturn.conf" \
  -e BIN_DIR=/target/release turnbench crates/bench/scripts/single.sh out 1200 300000 0
```

`SECRET` sets the shared secret the load generator signs credentials
with (default `bench-secret`). `BENCH_USER_PREFIX` is put in front of
each username, for servers that expect more in it than a user name.

## Reading the results

Each script starts a fresh server pinned to core 0 and runs the load on
cores 2–9. For every rate it prints:

- **server CPU**: of its one core, measured over 5 steady seconds;
- **offered / delivered**: what the load generator sent and received,
  averaged per second after a second of warm-up;
- **Binding answered in** (`multi`): a prober sends a Binding request
  every 10 ms. Binding is handled on the listening socket like every
  client request, so this shows whether the server keeps answering
  clients while relaying the load;
- **server `--stats`** (`multi`): the server's own count of datagrams
  each way, its drops by reason, and its longest event-loop pass.

When "delivered" and the server's own `peers->clients` count disagree,
believe the server: past a few hundred thousand pps the load generator's
receivers are the bottleneck, not the server.

## Pitfalls this setup avoids

- **Loopback wake-ups.** On loopback, the kernel delivers a datagram
  inside the sender's system call, and waking a receiver that is asleep
  in `epoll` is billed to the sender, the server. Profiling showed that
  take 46% of the server's time with 1000 allocations. A real network
  card takes that cost off the server, so `multi`'s receivers busy-poll
  instead of sleeping (`BUSY=0` turns that off).
- **Bursty pacing.** Sleeping between sends oversleeps and then catches up
  in bursts, which overflows socket buffers. The tools sleep for most of
  the wait and spin for the last stretch, so offered load is smooth.
- **The load generator's own buffers.** Its sockets ask for 8 MiB buffers,
  so drops are the server's, not the harness's.
- **Stale allocations.** Clients delete their allocations at the end. A
  later run that reuses a port would otherwise get 437, correctly.

## Results so far

Apple M5 (10 cores), Docker Desktop's Linux VM (kernel 6.12), server on
one core, 1200-byte payloads, December 2026. Docker's VM distorts
absolute numbers; compare runs on the same setup rather than against
other machines.

| Shape | Result |
|---|---|
| One allocation, flat out | about 1.13–1.18M pps (11 Gbit/s) at 100% CPU |
| One allocation, 300k pps | no loss, about 62% CPU |
| 1000 allocations, 200k pps total | no loss; Binding answered in p50 0.04 ms |
| 1000 allocations, 1.2M pps offered (3x overload) | the server relays 700–740k pps; Binding still answered in p50 0.4 ms, p99 under 3 ms |

How each change moved these:

| Change | Effect |
|---|---|
| Socket buffers (8 MiB listener) | the listener dropped 6–54% of datagrams at 20k–300k pps; now none |
| Batching with `recvmmsg`/`sendmmsg` | single allocation flat out: 750k → 1.18M pps |
| One batch per socket per turn | under 3x overload, Binding answered in about 1 s → under 1 ms; relayed 400k → 700k pps |

### Compared with coturn

Same rig and load, each server held to one core. coturn 4.6.1 (Debian's
package), configured by `servers/coturn.conf`.

| | turn-server | coturn |
|---|---|---|
| One allocation, flat out, client to peer | 1.08M pps | 720k pps |
| One allocation, flat out, peer to client | 1.04M pps | 633k pps |
| One allocation at 300k pps: CPU | 62–65% | 65% |
| 1000 allocations, 200k pps total: CPU | 80% | 98% |
| Binding answered at that load, p50 / p99 | 0.04 / 1.4 ms | 0.10 / 2.1 ms |
| Binding answered under 3x overload, p50 / p99 | 0.40 / 2.2 ms | 60 / 90 ms |

Read this as per-core efficiency, not capacity: coturn is multi-threaded
and normally uses every core, while turn-server runs on one thread so
far. Throughput under overload is left out: past about 400k pps the load
generator's own sockets drop datagrams, so what it counts as delivered
undercounts the server.
