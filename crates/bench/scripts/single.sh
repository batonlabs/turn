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
# SERVER_BIN and BIN_DIR override where the binaries are found. To
# benchmark another TURN server, set SERVER_CMD to the command that runs
# it on 127.0.0.1:3478 with shared secret bench-secret (see ../servers/).
set -e
DIR=$1; SIZE=$2; shift 2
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

stop_servers
start_server >/dev/null 2>&1
HZ=$(getconf CLK_TCK)
ticks() { awk '{print $14+$15}' /proc/$PID/stat; }
drops() { awk '/^Udp:/{n++} n==2{print $6; exit}' /proc/net/snmp; }
for rate in "$@"; do
  d0=$(drops)
  ( sleep 2; a=$(ticks); sleep 5; b=$(ticks); echo "$(( (b-a) * 100 / (5*HZ) ))" > /tmp/bench-cpu ) &
  SAMPLER=$!
  line=$(taskset -c $LOAD_CORES "$BIN_DIR/single" $LISTEN "$SECRET" $DIR $SIZE 8 $rate 2>/dev/null)
  wait $SAMPLER
  printf "rate %-7s server CPU %3s%%  kernel drops %-8s %s\n" "$rate" "$(cat /tmp/bench-cpu)" "$(( $(drops) - d0 ))" "$line"
  sleep 1
done
kill $PID
