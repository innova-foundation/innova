#!/usr/bin/env bash
# Below the work fork a restart reloads each block's chain trust to its arrival value, so a
# node with merged side blocks and a competing branch never switches tips on startup.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init restart_trust_regtest_test || exit 1
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-rtrust.XXXXXX")"
P2P_BASE="$(iv5_port 0 29480)"
RPC_BASE="$(iv5_port 16 29500)"
IDNS_BASE="$(iv5_port 32 9210)"
MERGESET=311
PASSED=0
FAILED=0

success() { echo "  PASS: $*"; PASSED=$((PASSED + 1)); }
fail() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
rpc() { local n="$1"; shift; "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -rpcport="$((RPC_BASE+n))" "$@"; }
height() { rpc "$1" getblockcount; }
best() { rpc "$1" getbestblockhash | tr -d '"[:space:]'; }
has_block() { rpc "$1" getblock "$2" >/dev/null 2>&1; }
trust() { python3 -c 'import json,sys; print(json.loads(sys.argv[1])["chaintrust"])' "$(rpc "$1" getblock "$2")"; }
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
# "hash trust" for node0's chain from the mergeset height, then every side block.
snapshot() {
    local n="$1" h t b
    t="$(height "$n")"
    for ((h=MERGESET; h<=t; h++)); do
        b="$(rpc "$n" getblockhash "$h" | tr -d '"[:space:]')"
        echo "$b $(trust "$n" "$b")"
    done
    for b in $SIDE; do echo "$b $(trust "$n" "$b")"; done
}

test -x "$INNOVAD" || { echo "missing $INNOVAD" >&2; exit 1; }
for n in 0 1; do
    mkdir -p "$TEST_DIR/node$n"
    cat > "$TEST_DIR/node$n/innova.conf" <<EOF
regtest=1
server=1
rpcuser=rtrust
rpcpassword=rtrusttest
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
EOF
done

for n in 0 1; do start "$n"; done
link 1 0
sleep 3
mine_to 0 $((MERGESET + 15))
wait_same 0 1 || { echo "node1 did not sync" >&2; exit 1; }

echo "== Siblings merged, then a competing branch node0 holds"
SIDE=""
for r in 1 2 3; do
    stop 1; start 1
    H="$(height 0)"
    mine_to 0 $((H + 1))
    mine_to 1 $((H + 1))
    SIDE="$SIDE $(best 1)"
    link 0 1; link 1 0
    wait_same 0 1 60 || true
    mine_to 0 $((H + 3))
    wait_same 0 1 120 || { echo "round $r did not converge" >&2; exit 1; }
done
stop 1; start 1
H="$(height 0)"
mine_to 0 $((H + 4))
mine_to 1 $((H + 3))
COMP="$(best 1)"
SIDE="$SIDE $COMP"
link 0 1
OWN="$(best 0)"
for ((k=0; k<120; k++)); do has_block 0 "$COMP" && break; sleep 1; done
sleep 3
[ "$(best 0)" = "$OWN" ] && has_block 0 "$COMP" && success "node0 holds the competing branch and keeps $OWN" ||
    fail "setup: node0 tip $(best 0), own $OWN"
stop 1
MERGED=0
for b in $SIDE; do
    [ "$b" = "$COMP" ] && continue
    [ "$(rpc 0 getblock "$b" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("nextblockhash",""))')" = "" ] && MERGED=$((MERGED + 1))
done
[ "$MERGED" -gt 0 ] && success "$MERGED side blocks off node0's chain" || fail "no side blocks off node0's chain"

BEFORE="$(snapshot 0)"
echo "== Node0 restarts"
stop 0
LOG="$TEST_DIR/node0/regtest/debug.log"
MARK="$(wc -l < "$LOG")"
start 0
sleep 5
AFTER="$(snapshot 0)"
[ "$BEFORE" = "$AFTER" ] && success "every block reloads to its arrival trust ($(echo "$BEFORE" | wc -l) blocks)" ||
    { fail "trust differs after reload"; diff <(echo "$BEFORE") <(echo "$AFTER") | head -20; }
[ "$(best 0)" = "$OWN" ] && success "node0 still on $OWN" || fail "node0 on $(best 0), expected $OWN"
NEWBEST="$(tail -n +"$((MARK + 1))" "$LOG" | grep "SetBestChain: new best=" | grep -vc "${OWN:0:20}" || true)"
[ "$NEWBEST" -eq 0 ] && success "no transient tip switch on startup" ||
    fail "$NEWBEST transient best-chain switches on startup"

echo "Passed: $PASSED"
echo "Failed: $FAILED"
[ "$FAILED" -eq 0 ]
