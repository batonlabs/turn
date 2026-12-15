#!/bin/sh
# Multi-allocation sweep, Linux only.
#
#   crates/bench/scripts/multi.sh <out|in> <allocations> <size> <pps per allocation>...
#
# For each rate, starts a fresh server pinned to core 0 with --stats and
# runs the load generator on cores 2-9. Prints the server's CPU over 5
# steady seconds, what the load generator measured (including how fast
# Binding requests were answered), and the server's own stats lines.
#
# SERVER_BIN and BIN_DIR override where the binaries are found. BUSY=0
# lets the load generator's receivers sleep (see src/bin/multi.rs).
set -e
DIR=$1; COUNT=$2; SIZE=$3; shift 3
SERVER_BIN=${SERVER_BIN:-target/release/turn-server}
BIN_DIR=${BIN_DIR:-target/release}
LISTEN=127.0.0.1:3478
ulimit -n 65536

for rate in "$@"; do
  pkill -f "listen $LISTEN" 2>/dev/null || true; sleep 0.3
  TURN_SECRET=bench-secret taskset -c 0 "$SERVER_BIN" --listen $LISTEN --stats 2>/tmp/bench-server.log &
  PID=$!; sleep 0.5
  HZ=$(getconf CLK_TCK)
  taskset -c 2-9 "$BIN_DIR/multi" $LISTEN bench-secret $DIR $COUNT $rate $SIZE 8 2>/tmp/bench-multi.err >/tmp/bench-multi.out &
  BENCH=$!
  while ! grep -q ready /tmp/bench-multi.err 2>/dev/null; do sleep 0.1; done
  sleep 3; a=$(awk '{print $14+$15}' /proc/$PID/stat); sleep 5; b=$(awk '{print $14+$15}' /proc/$PID/stat)
  wait $BENCH
  kill $PID; sleep 0.2
  echo "== $COUNT allocations x $rate pps, $DIR: server CPU $(( (b-a) * 100 / (5*HZ) ))%"
  sed 's/^/   /' /tmp/bench-multi.out
  echo "   server --stats, steady seconds:"
  grep '^stats' /tmp/bench-server.log | sed -n '4,6p' | sed 's/^/     /'
done
