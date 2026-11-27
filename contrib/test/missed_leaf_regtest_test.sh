#!/usr/bin/env bash
# A node offline while a competing sibling is relayed must still fetch that leaf once it
# rejoins: header sync only walks the peer's chain, and the sibling is announced once.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init missed_leaf_regtest_test || exit 1
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-missedleaf.XXXXXX")"
P2P_BASE="$(iv5_port 0 29240)"
RPC_BASE="$(iv5_port 16 29260)"
IDNS_BASE="$(iv5_port 32 8990)"
MERGESET=311
F="${MISSEDLEAF_F:-2000}"
WAIT="${MISSEDLEAF_WAIT:-120}"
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
    for n in 0 1 2; do stop "$n"; done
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
for n in 0 1 2; do
    mkdir -p "$TEST_DIR/node$n"
    cat > "$TEST_DIR/node$n/innova.conf" <<EOF
regtest=1
server=1
rpcuser=missedleaf
rpcpassword=missedleaftest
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

for n in 0 1 2; do start "$n"; done
mine_to 0 $((MERGESET + 15))
link 1 0; link 2 0
wait_same 0 1 || { echo "node1 did not sync" >&2; exit 1; }
wait_same 0 2 || { echo "node2 did not sync" >&2; exit 1; }

echo "== Node2 is offline while two siblings are relayed"
stop 2
rpc 0 setgenerate false 0 >/dev/null; rpc 1 setgenerate false 0 >/dev/null; sleep 5
TIP="$(best 0)"
held() { local r; for ((j=0; j<10; j++)); do r="$(rpc 0 regtestminedagblock "$TIP" hold 2>/dev/null)" &&
    [ -n "$(jget "$r" hash)" ] && { echo "$r"; return; }; sleep 2; done; }
A="$(held)"
sleep 1
B="$(held)"
AH="$(jget "$A" hash)"; BH="$(jget "$B" hash)"
echo "  siblings $AH / $BH"
rpc 0 submitblock "$(jget "$A" hex)" >/dev/null 2>&1
rpc 0 submitblock "$(jget "$B" hex)" >/dev/null 2>&1
W="$(best 0)"
if [ "$W" = "$AH" ]; then L="$BH"; else L="$AH"; fi
for ((k=0; k<60; k++)); do has_block 1 "$AH" && has_block 1 "$BH" && break; sleep 1; done
has_block 1 "$AH" && has_block 1 "$BH" && success "node1 holds both siblings" ||
    fail "node1 is missing a sibling"

echo "== Node2 rejoins with no new blocks mined"
start 2
link 2 0
wait_same 0 2 120 && success "node2 synced to the tip $W" || fail "node2 tip $(best 2), want $W"
GOT=0
for ((k=0; k<WAIT; k++)); do
    if has_block 2 "$L"; then GOT=1; break; fi
    sleep 1
done
[ "$GOT" = 1 ] && success "node2 fetched the sibling leaf $L after ${k}s" ||
    fail "node2 never fetched the sibling leaf $L in ${WAIT}s"

echo "Passed: $PASSED"
echo "Failed: $FAILED"
[ "$FAILED" -eq 0 ]
