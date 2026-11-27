#!/usr/bin/env bash
# Equal-work sibling tips: before the work fork each node keeps the first-seen sibling;
# from the fork every node takes the lower hash in either arrival order, partitioned
# miners converge on reconnect, and the next block builds on the winner.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init equal_work_tiebreak_regtest_test || exit 1
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-tiebreak.XXXXXX")"
P2P_BASE="$(iv5_port 0 29200)"
RPC_BASE="$(iv5_port 16 29220)"
IDNS_BASE="$(iv5_port 32 8970)"
MERGESET=311
F=340
ROUNDS="${ROUNDS:-4}"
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
lower() { if [[ "$1" < "$2" ]]; then echo "$1"; else echo "$2"; fi; }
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
reconnect() {
    rpc 0 addnode "127.0.0.1:$((P2P_BASE+1))" onetry >/dev/null 2>&1
    rpc 1 addnode "127.0.0.1:$((P2P_BASE+0))" onetry >/dev/null 2>&1
}
# Restarting node 1 drops the only link; connect=0 keeps it down.
partition() { stop 1; start 1; }
wait_tip() {
    local want="$1"
    for ((k=0; k<"${2:-60}"; k++)); do
        [ "$(best 0)" = "$want" ] && [ "$(best 1)" = "$want" ] && return 0
        sleep 1
    done
    return 1
}
sync_nodes() {
    reconnect
    for ((k=0; k<300; k++)); do
        [ "$(best 0)" = "$(best 1)" ] && return 0
        sleep 1
    done
    echo "nodes failed to converge" >&2; exit 1
}
# Two held siblings on node 0's tip; prints "hashX hexX hashY hexY".
held_pair() {
    local tip a b
    tip="$(best 0)"
    a="$(rpc 0 regtestminedagblock "$tip" hold)"
    sleep 1
    b="$(rpc 0 regtestminedagblock "$tip" hold)"
    echo "$(jget "$a" hash) $(jget "$a" hex) $(jget "$b" hash) $(jget "$b" hex)"
}
trust() { jget "$(rpc "$1" getblock "$2")" chaintrust; }
template_prev() { jget "$(rpc "$1" getblocktemplate 2>&1)" previousblockhash; }

test -x "$INNOVAD" || { echo "missing $INNOVAD" >&2; exit 1; }
for n in 0 1; do
    mkdir -p "$TEST_DIR/node$n"
    cat > "$TEST_DIR/node$n/innova.conf" <<EOF
regtest=1
server=1
rpcuser=tiebreak
rpcpassword=tiebreaktest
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

start 0
start 1
mine_to 0 $((F - 12))
sync_nodes

echo "== 1. Before the fork: legacy trust decides, arrival order does not"
partition
read -r X XHEX Y YHEX <<< "$(held_pair)"
rpc 0 submitblock "$XHEX" >/dev/null 2>&1; rpc 0 submitblock "$YHEX" >/dev/null 2>&1
rpc 1 submitblock "$YHEX" >/dev/null 2>&1; rpc 1 submitblock "$XHEX" >/dev/null 2>&1
TX="$(trust 0 "$X")"; TY="$(trust 0 "$Y")"
if [ "$TX" = "$TY" ]; then
    [ "$(best 0)" = "$X" ] && [ "$(best 1)" = "$Y" ] &&
        success "equal pre-fork trust keeps each node's first-seen sibling" ||
        fail "equal pre-fork trust: tips $(best 0) / $(best 1)"
else
    WT="$X"; [ "$(python3 -c "print(int('$TY',16) > int('$TX',16))")" = True ] && WT="$Y"
    [ "$(best 0)" = "$WT" ] && [ "$(best 1)" = "$WT" ] &&
        success "pre-fork siblings differ in entropy trust; both orders take the higher" ||
        fail "pre-fork tips $(best 0) / $(best 1), higher trust $WT"
fi
reconnect
mine_to 0 $(( $(height 0) + 1 ))
sync_nodes
success "a heavier block rejoins the nodes at height $(height 0)"

mine_to 0 $((F + 4))
sync_nodes

echo "== 2. From the fork: lower hash wins in either arrival order"
for ((r=0; r<2; r++)); do
    partition
    read -r X XHEX Y YHEX <<< "$(held_pair)"
    W="$(lower "$X" "$Y")"
    rpc 0 submitblock "$XHEX" >/dev/null 2>&1; rpc 0 submitblock "$YHEX" >/dev/null 2>&1
    rpc 1 submitblock "$YHEX" >/dev/null 2>&1; rpc 1 submitblock "$XHEX" >/dev/null 2>&1
    [ "$(trust 0 "$X")" = "$(trust 0 "$Y")" ] && success "round $r: siblings carry equal work" ||
        fail "round $r: sibling work differs"
    if [ "$(best 0)" = "$W" ] && [ "$(best 1)" = "$W" ]; then
        success "round $r: both orders end on the lower hash $W"
    else
        fail "round $r: tips $(best 0) / $(best 1), lower $W"
    fi
    reconnect
    sleep 3
    for n in 0 1; do
        [ "$(template_prev "$n")" = "$W" ] && success "node$n template builds on $W" ||
            fail "node$n template: $(rpc "$n" getblocktemplate 2>&1 | head -2)"
    done
    N="$(rpc 1 regtestminedagblock "$W")"
    if [ "$(jget "$N" accepted)" = "true" ] && [ "$(jget "$N" best)" = "true" ]; then
        success "a block on $W is accepted as node1's tip"
    else
        fail "block on $W: $N"
    fi
    sync_nodes
    [ "$(rpc 0 getblock "$(best 0)" | python3 -c 'import json,sys; print(json.load(sys.stdin)["previousblockhash"])')" = "$W" ] &&
        success "node0 follows the block built on $W" || fail "node0 tip parent differs"
done

echo "== 3. From the fork: partitioned miners converge on reconnect"
for ((r=0; r<ROUNDS; r++)); do
    partition
    A="$(jget "$(rpc 0 regtestminedagblock "$(best 0)")" hash)"
    B="$(jget "$(rpc 1 regtestminedagblock "$(best 1)")" hash)"
    W="$(lower "$A" "$B")"
    [ "$W" = "$A" ] && WHO=node0 || WHO=node1
    reconnect
    if wait_tip "$W" 60; then
        success "round $r: both nodes on the lower hash ($WHO's block)"
    else
        fail "round $r: tips $(best 0) / $(best 1), lower $W"
        sync_nodes
        continue
    fi
    mine_to 0 $(( $(height 0) + 1 ))
    sync_nodes
    P="$(rpc 1 getblock "$(best 1)" | python3 -c 'import json,sys; print(json.load(sys.stdin)["previousblockhash"])')"
    [ "$P" = "$W" ] && success "round $r: next block builds on the winner" ||
        fail "round $r: next block parent $P, winner $W"
done

echo "Passed: $PASSED"
echo "Failed: $FAILED"
[ "$FAILED" -eq 0 ]
