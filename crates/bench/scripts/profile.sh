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
ulimit -n 65536

pkill -f "listen $LISTEN" 2>/dev/null || true; sleep 0.3
TURN_SECRET=bench-secret taskset -c 0 "$SERVER_BIN" --listen $LISTEN >/dev/null 2>&1 &
PID=$!; sleep 0.5
taskset -c 2-9 "$BIN_DIR/multi" $LISTEN bench-secret $DIR $COUNT $RATE 1200 9 2>/tmp/bench-multi.err >/tmp/bench-multi.out &
BENCH=$!
while ! grep -q ready /tmp/bench-multi.err 2>/dev/null; do sleep 0.1; done
sleep 2
perf record -q -g --call-graph fp -F 2000 -p $PID -o /tmp/bench-perf.data -- sleep 5 2>/dev/null
wait $BENCH; kill $PID
cat /tmp/bench-multi.out
echo "--- time by binary:"
perf report -i /tmp/bench-perf.data --no-children --sort dso --stdio -q -g none 2>/dev/null | grep "%" | head -5
echo "--- hottest functions:"
perf report -i /tmp/bench-perf.data --no-children --sort sym --stdio -q -g none 2>/dev/null | grep "%" | head -20
