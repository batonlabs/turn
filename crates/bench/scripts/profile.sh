#!/bin/sh
# Profiles the server under multi-allocation load, Linux only, with perf.
#
#   crates/bench/scripts/profile.sh <out|in> <allocations> <pps per allocation>
#
# Build the server with symbols and frame pointers first:
#   CARGO_PROFILE_RELEASE_DEBUG=true RUSTFLAGS="-C force-frame-pointers=yes" \
#     cargo build --release -p batonlabs-turn-server
set -e
DIR=$1; COUNT=$2; RATE=$3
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

stop_servers
start_server >/dev/null 2>&1
taskset -c $LOAD_CORES "$BIN_DIR/multi" $LISTEN "$SECRET" $DIR $COUNT $RATE 1200 9 2>/tmp/bench-multi.err >/tmp/bench-multi.out &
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
sleep 2
perf record -q -g --call-graph fp -F 2000 -p $PID -o /tmp/bench-perf.data -- sleep 5 2>/dev/null
wait $BENCH; kill $PID
cat /tmp/bench-multi.out
echo "--- time by binary:"
perf report -i /tmp/bench-perf.data --no-children --sort dso --stdio -q -g none 2>/dev/null | grep "%" | head -5
echo "--- hottest functions:"
perf report -i /tmp/bench-perf.data --no-children --sort sym --stdio -q -g none 2>/dev/null | grep "%" | head -20
