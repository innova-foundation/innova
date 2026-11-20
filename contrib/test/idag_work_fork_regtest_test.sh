#!/usr/bin/env bash
# Work-weighted fork choice across F with anchor records: node 0 runs throughout, node 1
# is restarted and prunes at different times. Two partitions mine competing branches wider
# than k, one across a prune boundary and one across F; both nodes must accept every block,
# converge, and report the same blue work for every block from F - 16 up.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init idag_work_fork_regtest_test
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-dagwork.XXXXXX")"
P2P_BASE="$(iv5_port 0 29100)"
RPC_BASE="$(iv5_port 16 29120)"
IDNS_BASE="$(iv5_port 32 8990)"
MERGESET=311
F=1100
PRUNE_DEPTH=400       # prunes at the 911 and 1211 epoch crossings
BURST=25              # each partition mines this many blocks, wider than k = 18

rpc() { local n="$1"; shift; "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -rpcport="$((RPC_BASE+n))" "$@"; }
field() { python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"; }
height() { rpc "$1" getblockcount; }
best() { rpc "$1" getbestblockhash | tr -d '"[:space:]'; }
start() {
    local n="$1"; shift
    "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -daemon "$@" >/dev/null
    for ((j=0; j<300; j++)); do rpc "$n" getinfo >/dev/null 2>&1 && return; sleep 1; done
    echo "node$n did not start" >&2; return 1
}
stop() {
    local n="$1"
    rpc "$n" stop >/dev/null 2>&1 || true
    for ((j=0; j<120; j++)); do
        if ! rpc "$n" getinfo >/dev/null 2>&1 &&
           ! pgrep -f -- "-datadir=$TEST_DIR/node$n -daemon" >/dev/null; then return; fi
        sleep 1
    done
    return 1
}
cleanup() {
    for n in 0 1; do stop "$n" || true; done
    if [ "${KEEP_DIR:-0}" = 1 ]; then echo "Kept $TEST_DIR"; else rm -rf "$TEST_DIR"; fi
}
trap cleanup EXIT
mine_to() {
    local n="$1" target="$2" h
    for ((k=0; k<2400; k++)); do
        h="$(height "$n")"
        if [ "$h" -ge "$target" ]; then rpc "$n" setgenerate false 0 >/dev/null; return; fi
        if (( k % 20 == 0 )); then rpc "$n" setgenerate true "$((target-h))" >/dev/null; fi
        sleep 1
    done
    echo "node$n failed to reach $target" >&2; return 1
}
connect() { rpc "$1" addnode "127.0.0.1:$((P2P_BASE+$2))" onetry >/dev/null; }
sync_pair() {
    connect "$1" "$2"
    for ((k=0; k<600; k++)); do
        if [ "$(best "$1")" = "$(best "$2")" ]; then return; fi
        sleep 1
    done
    echo "nodes $1/$2 failed to converge" >&2; return 1
}
# Both nodes mine BURST blocks on the same tip while apart, then meet.
partition_burst() {
    local base="$1"
    stop 1
    start 1
    mine_to 0 $((base + BURST))
    mine_to 1 $((base + BURST))
    sync_pair 1 0
    # The next blocks merge the losing branch.
    mine_to 0 $(( $(height 0) + 4 ))
    sync_pair 1 0
}
compare_bluework() {
    local from="$1" to="$2" h a b
    for ((h=from; h<=to; h++)); do
        a="$(rpc 0 getblock "$(rpc 0 getblockhash "$h" | tr -d '"[:space:]')" | field bluework)"
        b="$(rpc 1 getblock "$(rpc 1 getblockhash "$h" | tr -d '"[:space:]')" | field bluework)"
        if [ "$a" != "$b" ]; then
            echo "FAIL: bluework differs at height $h ($a vs $b)" >&2; return 1
        fi
        if [ "$h" -ge "$F" ] && [ -z "$a" ]; then
            echo "FAIL: no bluework at post-fork height $h" >&2; return 1
        fi
    done
}

test -x "$INNOVAD"
for n in 0 1; do
    mkdir -p "$TEST_DIR/node$n"
    cat > "$TEST_DIR/node$n/innova.conf" <<EOF
regtest=1
server=1
rpcuser=dagwork
rpcpassword=dagworktest
rpcport=$((RPC_BASE+n))
port=$((P2P_BASE+n))
idnsport=$((IDNS_BASE+n))
bind=127.0.0.1
listen=1
connect=0
dnsseed=0
nobootstrap=1
nosmsg=1
upnp=0
listenonion=0
staking=0
stakingmode=0
nofinalityvoting=1
regtestboundaryb=311
regtestiv5rehearsal=1
regtestmergeset=$MERGESET
regtestdagwork=$F
regtestdagprunedepth=$PRUNE_DEPTH
EOF
done

start 0
start 1
mine_to 0 880
sync_pair 1 0

# Burst across the 911 prune crossing; node 1 restarts afterwards and loads from records.
partition_burst 890
stop 1
start 1
sync_pair 1 0
mine_to 0 $((F - 30))
sync_pair 1 0

# Burst across F.
partition_burst $((F - 10))
mine_to 0 $((F + 60))
sync_pair 1 0
stop 1
start 1
sync_pair 1 0

# Past the 1211 crossing: node 0 prunes there online, node 1 after its own restart.
mine_to 0 1240
sync_pair 1 0
stop 1
start 1
sync_pair 1 0

test "$(best 0)" = "$(best 1)"
compare_bluework $((F - 16)) "$(height 0)"
test -n "$(rpc 0 getblock "$(best 0)" | field bluework)"
echo "PASS: both nodes agree on every block and on blue work across the prune and F"
