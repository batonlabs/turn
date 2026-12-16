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
# SERVER_BIN and BIN_DIR override where the binaries are found. To
# benchmark another TURN server, set SERVER_CMD to the command that runs
# it on 127.0.0.1:3478 with shared secret bench-secret (see ../servers/). BUSY=0
# lets the load generator's receivers sleep (see src/bin/multi.rs).
set -e
DIR=$1; COUNT=$2; SIZE=$3; shift 3
SERVER_BIN=${SERVER_BIN:-target/release/turn-server}
BIN_DIR=${BIN_DIR:-target/release}
LISTEN=127.0.0.1:3478
# The TURN REST shared secret the load generator uses.
SECRET=${SECRET:-bench-secret}
# Cores for the server and for the load generator, and extra flags for
# Baton's server, such as --threads 4.
SERVER_CORES=${SERVER_CORES:-0}
LOAD_CORES=${LOAD_CORES:-2-9}
SERVER_ARGS=${SERVER_ARGS:-}
running() {
  pgrep -f "listen $LISTEN" >/dev/null || { [ -n "$SERVER_CMD" ] && pgrep -f "$SERVER_CMD" >/dev/null; }
}
# Stops any server on $LISTEN and waits for it to exit: ours ends every
# allocation first, and a server still holding the port with
# SO_REUSEPORT would take some of the next run's clients. Killed after
# 10 seconds.
stop_servers() {
  pkill -f "listen $LISTEN" 2>/dev/null || true
  [ -n "$SERVER_CMD" ] && pkill -f "$SERVER_CMD" 2>/dev/null || true
  i=0
  while running; do
    i=$((i + 1))
    if [ $i -eq 100 ]; then
      pkill -9 -f "listen $LISTEN" 2>/dev/null || true
      [ -n "$SERVER_CMD" ] && pkill -9 -f "$SERVER_CMD" 2>/dev/null || true
    fi
    sleep 0.1
  done
}
# Starts the server under test on core 0, with extra flags for ours.
start_server() {
  if [ -n "$SERVER_CMD" ]; then
    taskset -c $SERVER_CORES sh -c "exec $SERVER_CMD" >/dev/null 2>&1 &
  else
    TURN_SECRET="$SECRET" taskset -c $SERVER_CORES "$SERVER_BIN" --listen $LISTEN $SERVER_ARGS "$@" &
  fi
  PID=$!; sleep 0.5
}
ulimit -n 65536

for rate in "$@"; do
  stop_servers
  : > /tmp/bench-server.log
  start_server --stats 2>/tmp/bench-server.log
  HZ=$(getconf CLK_TCK)
  taskset -c $LOAD_CORES "$BIN_DIR/multi" $LISTEN "$SECRET" $DIR $COUNT $rate $SIZE 8 2>/tmp/bench-multi.err >/tmp/bench-multi.out &
  BENCH=$!
  # Wait until every allocation is made, or stop if the load generator
  # failed before that.
  while ! grep -q ready /tmp/bench-multi.err 2>/dev/null; do
    if ! kill -0 $BENCH 2>/dev/null; then
      echo "load generator failed:" >&2; cat /tmp/bench-multi.err >&2
      stop_servers; exit 1
    fi
    sleep 0.1
  done
  sleep 3; a=$(awk '{print $14+$15}' /proc/$PID/stat); sleep 5; b=$(awk '{print $14+$15}' /proc/$PID/stat)
  wait $BENCH
  kill $PID; sleep 0.2
  echo "== $COUNT allocations x $rate pps, $DIR: server CPU $(( (b-a) * 100 / (5*HZ) ))%"
  sed 's/^/   /' /tmp/bench-multi.out
  echo "   server --stats, steady seconds:"
  grep '^stats' /tmp/bench-server.log | sed -n '4,6p' | sed 's/^/     /'
done
