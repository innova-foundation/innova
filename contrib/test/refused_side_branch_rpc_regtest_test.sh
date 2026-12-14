#!/usr/bin/env bash
# A node holding a long heavier side branch it refuses (-maxreorgdepth) must keep its tip
# and answer RPC promptly while RetryHeavierTip re-walks the branch.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init refused_side_branch_rpc_regtest_test || exit 1
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-refusedbranch.XXXXXX")"
P2P_BASE="$(iv5_port 0 31180)"
RPC_BASE="$(iv5_port 16 31200)"
IDNS_BASE="$(iv5_port 32 9130)"
MERGESET=311
F="${REFUSED_F:-2000}"
# Side branch length; header lag must stay within MAX_REORG_DEPTH or regtest exempts it.
BRANCH="${REFUSED_BRANCH:-1200}"
# Seconds of RPC probing; RetryHeavierTip re-runs at least every 60 s.
PROBE="${REFUSED_PROBE:-150}"
MAX_MS="${REFUSED_MAX_MS:-2000}"
PASSED=0
FAILED=0

success() { echo "  PASS: $*"; PASSED=$((PASSED + 1)); }
fail() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
rpc() { local n="$1"; shift; "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -rpcport="$((RPC_BASE+n))" "$@"; }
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
    for ((k=0; k<7200; k++)); do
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
now_ms() { date +%s%3N; }

test -x "$INNOVAD" || { echo "missing $INNOVAD" >&2; exit 1; }
for n in 0 1; do
    mkdir -p "$TEST_DIR/node$n"
    cat > "$TEST_DIR/node$n/innova.conf" <<EOF
regtest=1
server=1
rpcuser=refusedbranch
rpcpassword=refusedbranchtest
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

echo "== Node0 receives a $BRANCH-block heavier branch it refuses"
stop 1; start 1
H="$(height 0)"
mine_to 0 $((H + 3))
mine_to 1 $((H + BRANCH))
OWN="$(best 0)"; HEAVY="$(best 1)"
link 0 1
for ((k=0; k<1200; k++)); do has_block 0 "$HEAVY" && break; sleep 1; done
has_block 0 "$HEAVY" && [ "$(best 0)" = "$OWN" ] && success "node0 holds $HEAVY and stays on $OWN" ||
    fail "setup: node0 tip $(best 0), heavy held: $(has_block 0 "$HEAVY" && echo yes || echo no)"
stop 1

echo "== RPC latency on node0 over ${PROBE}s"
WORST=0; SLOW=0; CALLS=0
END=$(( $(date +%s) + PROBE ))
while [ "$(date +%s)" -lt "$END" ]; do
    T0="$(now_ms)"
    timeout 30 "$INNOVAD" -regtest -datadir="$TEST_DIR/node0" -rpcport="$RPC_BASE" getblockcount >/dev/null 2>&1 || SLOW=$((SLOW + 1))
    DT=$(( $(now_ms) - T0 ))
    CALLS=$((CALLS + 1))
    [ "$DT" -gt "$WORST" ] && WORST="$DT"
    [ "$DT" -gt "$MAX_MS" ] && SLOW=$((SLOW + 1))
    sleep 0.5
done
echo "  calls=$CALLS worst=${WORST}ms over ${MAX_MS}ms=$SLOW"
[ "$SLOW" -eq 0 ] && success "every getblockcount answered within ${MAX_MS}ms (worst ${WORST}ms)" ||
    fail "$SLOW of $CALLS getblockcount calls over ${MAX_MS}ms (worst ${WORST}ms)"
[ "$(best 0)" = "$OWN" ] && success "node0 still on $OWN" || fail "node0 moved to $(best 0)"
REFUSALS="$(grep -c 'Reorg depth policy: refused' "$TEST_DIR/node0/regtest/debug.log" 2>/dev/null || echo 0)"
echo "  refusal lines logged: $REFUSALS"

echo "Passed: $PASSED"
echo "Failed: $FAILED"
[ "$FAILED" -eq 0 ]
