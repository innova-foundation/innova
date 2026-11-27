#!/usr/bin/env bash
# A node that holds a heavier tip it did not connect (here refused by -maxreorgdepth) must
# switch to it once the refusal is lifted: at startup and without mining.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init held_heavier_tip_regtest_test || exit 1
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-heldtip.XXXXXX")"
P2P_BASE="$(iv5_port 0 29280)"
RPC_BASE="$(iv5_port 16 29300)"
IDNS_BASE="$(iv5_port 32 9010)"
MERGESET=311
F="${HELDTIP_F:-2000}"
WAIT="${HELDTIP_WAIT:-120}"
PASSED=0
FAILED=0

success() { echo "  PASS: $*"; PASSED=$((PASSED + 1)); }
fail() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
rpc() { local n="$1"; shift; "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -rpcport="$((RPC_BASE+n))" "$@"; }
jget() { python3 -c 'import json,sys
try: v=json.loads(sys.argv[1]).get(sys.argv[2], "")
except Exception: v=""
print(str(v).lower() if isinstance(v,bool) else v)' "$1" "$2"; }
height() { rpc "$1" getblockcount; }
best() { rpc "$1" getbestblockhash | tr -d '"[:space:]'; }
has_block() { rpc "$1" getblock "$2" >/dev/null 2>&1; }
start() {
    local n="$1"
    "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -daemon >/dev/null
    for ((j=0; j<300; j++)); do rpc "$n" getinfo >/dev/null 2>&1 && return; sleep 1; done
    echo "node$n did not start" >&2; exit 1
}
stop() {
    local n="$1"
    rpc "$n" stop >/dev/null 2>&1 || true
    for ((j=0; j<120; j++)); do
        if ! rpc "$n" getinfo >/dev/null 2>&1 &&
           ! pgrep -f -- "-datadir=$TEST_DIR/node$n -daemon" >/dev/null; then return; fi
        sleep 1
    done
}
cleanup() {
    for n in 0 1; do stop "$n"; done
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
    echo "node$n failed to reach $target" >&2; exit 1
}
link() { rpc "$1" addnode "127.0.0.1:$((P2P_BASE+$2))" onetry >/dev/null 2>&1; }
wait_same() {
    for ((k=0; k<"${3:-300}"; k++)); do
        [ "$(best "$1")" = "$(best "$2")" ] && return 0
        sleep 1
    done
    return 1
}

test -x "$INNOVAD" || { echo "missing $INNOVAD" >&2; exit 1; }
for n in 0 1; do
    mkdir -p "$TEST_DIR/node$n"
    cat > "$TEST_DIR/node$n/innova.conf" <<EOF
regtest=1
server=1
rpcuser=heldtip
rpcpassword=heldtiptest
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
EOF
done
echo "maxreorgdepth=2" >> "$TEST_DIR/node0/innova.conf"

for n in 0 1; do start "$n"; done
link 1 0
sleep 3
mine_to 0 $((MERGESET + 15))
wait_same 0 1 || { echo "node1 did not sync" >&2; exit 1; }

echo "== Node0 holds a heavier branch it refuses to connect"
stop 1; start 1
H="$(height 0)"
mine_to 0 $((H + 3))
mine_to 1 $((H + 6))
OWN="$(best 0)"; HEAVY="$(best 1)"
link 0 1
for ((k=0; k<120; k++)); do has_block 0 "$HEAVY" && break; sleep 1; done
sleep 3
has_block 0 "$HEAVY" && [ "$(best 0)" = "$OWN" ] && success "node0 holds $HEAVY and stays on $OWN" ||
    fail "setup: node0 tip $(best 0), heavy held: $(has_block 0 "$HEAVY" && echo yes || echo no)"
stop 1

echo "== Node0 restarts without the refusal, isolated and not mining"
stop 0
sed -i.bak '/maxreorgdepth/d' "$TEST_DIR/node0/innova.conf"
start 0
GOT=0
for ((k=0; k<WAIT; k++)); do
    if [ "$(best 0)" = "$HEAVY" ]; then GOT=1; break; fi
    sleep 1
done
[ "$GOT" = 1 ] && success "node0 switched to the heavier tip after ${k}s" ||
    fail "node0 still on $(best 0) after ${WAIT}s, heavier $HEAVY"
# getblocktemplate refuses an isolated node; regtestminedagblock runs the same CreateNewBlock.
N="$(rpc 0 regtestminedagblock "$(best 0)")"
[ "$(jget "$N" accepted)" = "true" ] && [ "$(jget "$N" primary)" = "$HEAVY" ] &&
    success "node0 builds and connects a valid block on the heavier tip" ||
    fail "block on the heavier tip: $N"

echo "Passed: $PASSED"
echo "Failed: $FAILED"
[ "$FAILED" -eq 0 ]
