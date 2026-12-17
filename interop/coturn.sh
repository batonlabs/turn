#!/bin/sh
# Checks a TURN server against coturn's test client, turnutils_uclient,
# in six modes: over UDP and TCP, relaying with channels and with Send
# indications, to a peer (turnutils_peer) and between two clients of the
# server. Each mode runs 2 clients sending 50 messages each, and passes
# only if all 100 come back with none lost.
#
# Needs coturn 4.19 or later for --no-even-port: the server does not
# support EVEN-PORT yet. -c (no RTCP allocations) for the same reason.
#
#   TURN_SECRET=change-me ./coturn.sh [server-ip]
set -u

server=${1:-127.0.0.1}
: "${TURN_SECRET:?TURN_SECRET is required}"

turnutils_peer -L 127.0.0.1 -p 3480 >/dev/null 2>&1 &
peer=$!
trap 'kill $peer 2>/dev/null' EXIT
sleep 0.5

failed=0
for mode in "" "-s" "-t" "-t -s" "-y" "-t -y"; do
    case $mode in
        "") name="UDP, channels" ;;
        "-s") name="UDP, Send indications" ;;
        "-t") name="TCP, channels" ;;
        "-t -s") name="TCP, Send indications" ;;
        "-y") name="UDP, client to client" ;;
        "-t -y") name="TCP, client to client" ;;
    esac
    # shellcheck disable=SC2086 # $mode is a list of flags.
    out=$(turnutils_uclient -c --no-even-port $mode -W "$TURN_SECRET" -u interop \
        -e 127.0.0.1 -r 3480 -n 50 -m 2 "$server" 2>&1)
    if echo "$out" | grep -q "tot_send_msgs=100, tot_recv_msgs=100\$" &&
        echo "$out" | grep -q "Total lost packets 0 "; then
        echo "PASS: $name"
    else
        echo "FAIL: $name"
        echo "$out" | tail -20
        failed=1
    fi
done
exit $failed
