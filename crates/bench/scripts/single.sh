#!/bin/sh
# Single-allocation sweep, Linux only.
#
#   crates/bench/scripts/single.sh <out|in> <size> <pps>...    (pps 0 = flat out)
#
# Starts a fresh server pinned to core 0 and runs the load generator on
# cores 2-9, so the server is the only thing on its core. For each rate
# prints the server's CPU over 5 steady seconds, the kernel's
# receive-buffer drops, and what the load generator measured.
#
# SERVER_BIN and BIN_DIR override where the binaries are found.
set -e
DIR=$1; SIZE=$2; shift 2
SERVER_BIN=${SERVER_BIN:-target/release/turn-server}
BIN_DIR=${BIN_DIR:-target/release}
LISTEN=127.0.0.1:3478

pkill -f "listen $LISTEN" 2>/dev/null || true; sleep 0.3
TURN_SECRET=bench-secret taskset -c 0 "$SERVER_BIN" --listen $LISTEN >/dev/null 2>&1 &
PID=$!; sleep 0.5
HZ=$(getconf CLK_TCK)
ticks() { awk '{print $14+$15}' /proc/$PID/stat; }
drops() { awk '/^Udp:/{n++} n==2{print $6; exit}' /proc/net/snmp; }
for rate in "$@"; do
  d0=$(drops)
  ( sleep 2; a=$(ticks); sleep 5; b=$(ticks); echo "$(( (b-a) * 100 / (5*HZ) ))" > /tmp/bench-cpu ) &
  SAMPLER=$!
  line=$(taskset -c 2-9 "$BIN_DIR/single" $LISTEN bench-secret $DIR $SIZE 8 $rate 2>/dev/null)
  wait $SAMPLER
  printf "rate %-7s server CPU %3s%%  kernel drops %-8s %s\n" "$rate" "$(cat /tmp/bench-cpu)" "$(( $(drops) - d0 ))" "$line"
  sleep 1
done
kill $PID
