#!/bin/bash
# Copyright (c) 2026 The Innova developers
# Mergeset templates follow the best tip. A heavier branch the node holds but does not connect
# (here refused by -maxreorgdepth) must not stop it building templates, and sibling tips at one
# height must not either.
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init mergeset_sibling_tip_regtest_test || exit 1
INNOVA_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$INNOVA_ROOT/src/innovad}"

TEST_DIR="${SIBTIP_TEST_DIR:-/tmp/innova_sibtip_$$}"
NUM_NODES=3
BASE_PORT="$(iv5_port 0 28900)"
BASE_RPC="$(iv5_port 16 28960)"
BASE_IDNS="$(iv5_port 32 8980)"
RPCUSER="sibtip"
RPCPASS="sibtippass"
BOUNDARY_B=311
MERGESET_HEIGHT=311
START_HEIGHT=330
ROUNDS="${SIBTIP_ROUNDS:-3}"

PASSED=0
FAILED=0

log()     { echo -e "${BLUE}[TEST]${NC} $*"; }
success() { echo -e "${GREEN}[PASS]${NC} $*"; PASSED=$((PASSED + 1)); }
fail()    { echo -e "${RED}[FAIL]${NC} $*"; FAILED=$((FAILED + 1)); }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
header()  { echo -e "\n${CYAN}========================================${NC}"; echo -e "${CYAN}  $*${NC}"; echo -e "${CYAN}========================================${NC}"; }

node_dir()  { echo "$TEST_DIR/node$1"; }
node_port() { echo $((BASE_PORT + $1)); }
node_rpc()  { echo $((BASE_RPC + $1)); }
node_idns() { echo $((BASE_IDNS + $1)); }

rpc() {
    local node="$1"; shift
    "$INNOVAD" -datadir="$(node_dir "$node")" -regtest -rpcuser="$RPCUSER" \
        -rpcpassword="$RPCPASS" -rpcport="$(node_rpc "$node")" "$@" 2>&1
}

is_int() { echo "$1" | grep -qE '^-?[0-9]+$'; }

# Field of a flat JSON object; booleans print lowercase, absent prints empty.
jget() {
    FIELD="$2" python3 -c '
import json, os, sys
try:
    v = json.load(sys.stdin).get(os.environ["FIELD"], None)
    if isinstance(v, bool): print(str(v).lower())
    elif v is None: print("")
    else: print(v)
except Exception:
    pass
' <<< "$1" 2>/dev/null
}

height()     { rpc "$1" getblockcount 2>/dev/null | tr -d '"[:space:]'; }
block_hash() { rpc "$1" getblockhash "$2" 2>/dev/null | tr -d '"[:space:]'; }
best_hash()  { rpc "$1" getbestblockhash 2>/dev/null | tr -d '"[:space:]'; }

peer_count() {
    rpc "$1" getpeerinfo 2>/dev/null | python3 -c '
import json, sys
try:
    p = json.load(sys.stdin)
    print(len(p) if isinstance(p, list) else 0)
except Exception:
    print(0)
'
}

wait_rpc() {
    for _ in $(seq 1 120); do
        rpc "$1" getinfo >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

# The daemon's exact argv. A bare datadir match also catches this harness's own
# short-lived rpc client processes, so the node never looks stopped.
wait_rpc_down() {
    for _ in $(seq 1 180); do
        pgrep -f -- "-datadir=$(node_dir "$1") -regtest -daemon" >/dev/null 2>&1 || return 0
        sleep 1
    done
    return 1
}

start_node() {
    "$INNOVAD" -datadir="$(node_dir "$1")" -regtest -daemon >/dev/null 2>&1
    wait_rpc "$1"
}

stop_node() {
    rpc "$1" stop >/dev/null 2>&1 || true
    wait_rpc_down "$1"
}

write_config() {
    local node="$1" dir
    dir="$(node_dir "$node")"
    mkdir -p "$dir"
    {
        echo "regtest=1"
        echo "server=1"
        echo "rpcuser=$RPCUSER"
        echo "rpcpassword=$RPCPASS"
        echo "rpcport=$(node_rpc "$node")"
        echo "port=$(node_port "$node")"
        echo "bind=127.0.0.1"
        echo "listen=1"
        echo "dnsseed=0"
        echo "nobootstrap=1"
        echo "nosmsg=1"
        echo "upnp=0"
        echo "listenonion=0"
        echo "idnsport=$(node_idns "$node")"
        echo "maxconnections=32"
        echo "staking=0"
        echo "stakingmode=0"
        echo "nofinalityvoting=1"
        echo "regtestboundaryb=$BOUNDARY_B"
        echo "regtestiv5rehearsal=1"
        echo "regtestmergeset=$MERGESET_HEIGHT"
        [ "$node" = "0" ] && echo "maxreorgdepth=2"
    } > "$dir/innova.conf"
}

connect_nodes() {
    local a b
    for ((a=0; a<NUM_NODES; a++)); do rpc "$a" setban "127.0.0.1" remove >/dev/null 2>&1 || true; done
    for ((a=0; a<NUM_NODES; a++)); do
        for ((b=0; b<NUM_NODES; b++)); do
            [ "$a" = "$b" ] || rpc "$a" addnode "127.0.0.1:$(node_port "$b")" onetry >/dev/null 2>&1 || true
        done
    done
}

# Connect only nodes $1 and $2; every other node stays banned out.
connect_pair() {
    rpc "$1" setban "127.0.0.1" remove >/dev/null 2>&1 || true
    rpc "$2" setban "127.0.0.1" remove >/dev/null 2>&1 || true
    rpc "$1" addnode "127.0.0.1:$(node_port "$2")" onetry >/dev/null 2>&1 || true
    rpc "$2" addnode "127.0.0.1:$(node_port "$1")" onetry >/dev/null 2>&1 || true
    for _ in $(seq 1 60); do
        [ "$(peer_count "$1")" -ge 1 ] 2>/dev/null && [ "$(peer_count "$2")" -ge 1 ] 2>/dev/null && return 0
        sleep 1
    done
    return 1
}

wait_peers() {
    for _ in $(seq 1 60); do
        local c0 c1 c2
        c0="$(peer_count 0)"; c1="$(peer_count 1)"; c2="$(peer_count 2)"
        if is_int "$c0" && is_int "$c1" && is_int "$c2" &&
           [ "$c0" -ge 2 ] && [ "$c1" -ge 2 ] && [ "$c2" -ge 2 ]; then
            return 0
        fi
        connect_nodes
        sleep 2
    done
    return 1
}

# A hard partition: the ban list is consulted for both inbound accepts and
# outbound dials, so the two nodes cannot find each other again by gossip.
partition_nodes() {
    local a b
    for ((a=0; a<NUM_NODES; a++)); do
        rpc "$a" setban "127.0.0.1" add 3600 >/dev/null 2>&1 || true
        for ((b=0; b<NUM_NODES; b++)); do
            [ "$a" = "$b" ] || rpc "$a" disconnectnode "127.0.0.1:$(node_port "$b")" >/dev/null 2>&1 || true
        done
    done
    for _ in $(seq 1 30); do
        local c0 c1 c2
        c0="$(peer_count 0)"; c1="$(peer_count 1)"; c2="$(peer_count 2)"
        if [ "${c0:-1}" = "0" ] && [ "${c1:-1}" = "0" ] && [ "${c2:-1}" = "0" ]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# Re-dial every ordered pair to re-trigger a missed block request. Idempotent for
# connected peers and refused by bans, so it cannot rejoin a partition.
redial_nodes() {
    local a b
    for ((a=0; a<NUM_NODES; a++)); do
        for ((b=0; b<NUM_NODES; b++)); do
            [ "$a" = "$b" ] && continue
            rpc "$a" addnode "127.0.0.1:$(node_port "$b")" onetry >/dev/null 2>&1 || true
        done
    done
}

wait_sync() {
    local target="$1" max="${2:-1200}" n h
    for ((i=0; i<max; i++)); do
        local ok=1
        for ((n=0; n<NUM_NODES; n++)); do
            h="$(height "$n")"
            if ! is_int "$h" || [ "$h" -lt "$target" ]; then ok=0; break; fi
        done
        [ "$ok" -eq 1 ] && return 0
        # Mining at regtest speed outruns block announcement often enough that a
        # node arrives here stalled a few blocks short with its peers still up.
        [ $((i % 30)) -eq 29 ] && redial_nodes
        sleep 1
    done
    return 1
}

wait_same_tip() {
    local i
    for ((i=0; i<180; i++)); do
        local a b c
        a="$(best_hash 0)"; b="$(best_hash 1)"; c="$(best_hash 2)"
        if [ ${#a} -eq 64 ] && [ "$a" = "$b" ] && [ "$a" = "$c" ]; then return 0; fi
        [ $((i % 30)) -eq 29 ] && redial_nodes
        sleep 1
    done
    return 1
}

# Mine on NODE until TARGET. setgenerate takes a block count and a template that
# loses a race consumes one, so re-arm whenever the height stalls.
mine_to() {
    local node="$1" target="$2" h last stall=0
    h="$(height "$node")"
    is_int "$h" || return 1
    [ "$h" -ge "$target" ] && return 0
    last="$h"
    rpc "$node" setgenerate true $((target - h)) >/dev/null 2>&1
    for ((i=0; i<3000; i++)); do
        h="$(height "$node")"
        if is_int "$h" && [ "$h" -ge "$target" ]; then
            rpc "$node" setgenerate false 0 >/dev/null 2>&1
            return 0
        fi
        if [ "$h" = "$last" ]; then
            stall=$((stall + 1))
        else
            stall=0
            last="$h"
            [ $((h % 100)) -eq 0 ] && log "  ...node$node height $h/$target"
        fi
        if [ "$stall" -ge 20 ]; then
            rpc "$node" setgenerate true $((target - h)) >/dev/null 2>&1
            stall=0
        fi
        sleep 1
    done
    rpc "$node" setgenerate false 0 >/dev/null 2>&1
    return 1
}

mine_one() {
    local node="$1" before
    before="$(height "$node")"
    is_int "$before" || return 1
    mine_to "$node" $((before + 1))
}

wait_block_known() {
    local node="$1" hash="$2"
    for _ in $(seq 1 90); do
        [ "$(jget "$(rpc "$node" getblock "$hash" 2>/dev/null)" hash)" = "$hash" ] && return 0
        sleep 1
    done
    return 1
}

cleanup() {
    local n
    for ((n=0; n<NUM_NODES; n++)); do stop_node "$n" >/dev/null 2>&1 || true; done
    [ "${SIBTIP_KEEP_DIR:-0}" = "1" ] || rm -rf "$TEST_DIR"
}
trap cleanup EXIT

# getblocktemplate succeeds and builds on the node's best tip.
template_ok() {
    local out prev
    out="$(rpc "$1" getblocktemplate 2>&1)"
    prev="$(jget "$out" previousblockhash)"
    [ "$prev" = "$(best_hash "$1")" ] && return 0
    echo "$out" | head -3
    return 1
}

header "Mergeset sibling-tip regtest (fork at $MERGESET_HEIGHT)"
rm -rf "$TEST_DIR"
for ((n=0; n<NUM_NODES; n++)); do write_config "$n"; done
start_node 0 || { fail "node0 did not start"; exit 1; }
mine_to 0 "$START_HEIGHT" || { fail "node0 could not mine to $START_HEIGHT"; exit 1; }
start_node 1 || { fail "node1 did not start"; exit 1; }
start_node 2 || { fail "node2 did not start"; exit 1; }
connect_nodes
wait_peers || { fail "the nodes never peered"; exit 1; }
wait_sync "$START_HEIGHT" || { fail "the nodes did not sync"; exit 1; }
success "three nodes at $START_HEIGHT, past the mergeset fork"

header "1. A heavier branch held unconnected"
H="$(height 0)"
partition_nodes || { fail "could not partition"; exit 1; }
mine_to 0 $((H + 3)) || { fail "node0 could not mine its branch"; exit 1; }
mine_to 1 $((H + 6)) || { fail "node1 could not mine the heavier branch"; exit 1; }
OWN="$(best_hash 0)"; HEAVY="$(best_hash 1)"
connect_pair 0 1 || { fail "nodes 0 and 1 did not peer"; exit 1; }
wait_block_known 0 "$HEAVY" || { fail "node0 never got the heavier branch"; exit 1; }
sleep 3
if [ "$(best_hash 0)" = "$OWN" ]; then
    success "node0 keeps its own branch; the deeper heavier one is held as a side branch"
else
    fail "node0 switched branches; the depth policy did not hold"
fi
if template_ok 0; then
    success "node0 builds a template on its best tip while the heavier branch is held"
else
    fail "node0 cannot build a template while a heavier branch is held"
fi
if mine_one 0; then
    success "node0 mines on its own branch to height $(height 0)"
else
    fail "node0 could not mine while a heavier branch is held"
fi
partition_nodes || { fail "could not partition"; exit 1; }
for n in 0 1 2; do stop_node "$n"; done
rm -rf "$TEST_DIR"
for ((n=0; n<NUM_NODES; n++)); do write_config "$n"; done
sed -i.bak '/maxreorgdepth/d' "$(node_dir 0)/innova.conf"
start_node 0 && mine_to 0 "$START_HEIGHT" && start_node 1 && start_node 2 || { fail "restart failed"; exit 1; }
connect_nodes
wait_peers || { fail "the nodes never peered"; exit 1; }
wait_sync "$START_HEIGHT" || { fail "the nodes did not sync"; exit 1; }

for ((r=1; r<=ROUNDS; r++)); do
    header "2.$r Siblings at one height, one carrying an extra merged block"
    H="$(height 0)"
    partition_nodes || { fail "could not partition"; exit 1; }
    # Two siblings at H+1 meet on nodes 1 and 2 only: W is best there, L is a side tip.
    mine_one 1 || { fail "node1 could not mine"; exit 1; }
    mine_one 2 || { fail "node2 could not mine"; exit 1; }
    X1="$(block_hash 1 $((H + 1)))"; X2="$(block_hash 2 $((H + 1)))"
    connect_pair 1 2 || { fail "nodes 1 and 2 did not peer"; exit 1; }
    wait_block_known 1 "$X2" && wait_block_known 2 "$X1" || { fail "the H+1 siblings did not cross"; exit 1; }
    sleep 2
    W="$(best_hash 1)"
    # node0 takes W without ever seeing L.
    partition_nodes || { fail "could not partition"; exit 1; }
    connect_pair 0 2 || { fail "nodes 0 and 2 did not peer"; exit 1; }
    wait_block_known 0 "$W" || { fail "node0 never got the best H+1 block"; exit 1; }
    partition_nodes || { fail "could not partition"; exit 1; }
    # A on W alone (node0), B on W merging L (node1).
    mine_one 0 || { fail "node0 could not mine A"; exit 1; }
    mine_one 1 || { fail "node1 could not mine B"; exit 1; }
    A="$(block_hash 0 $((H + 2)))"; B="$(block_hash 1 $((H + 2)))"
    connect_nodes
    wait_peers || { fail "no re-peer"; exit 1; }
    for n in 0 1 2; do
        wait_block_known "$n" "$A" && wait_block_known "$n" "$B" || fail "node$n is missing a sibling"
    done
    sleep 2
    for n in 0 1 2; do
        if template_ok "$n"; then
            success "node$n builds a template on its best tip"
        else
            fail "node$n cannot build a template"
        fi
    done
    mine_one 0 || fail "node0 could not mine past the siblings"
    wait_same_tip && success "the nodes converge at height $(height 0)" || fail "no convergence"
done

header "3. A template outrun by the tip"
# A block solved on a template the tip has since outrun: a side block or a soft BIP22 reason,
# never an RPC error a pool counts against the coin.
TIP0="$(best_hash 0)"
HELD="$(rpc 0 regtestminedagblock "$TIP0" hold 2>&1)"
HEX="$(jget "$HELD" hex)"
mine_one 0 || fail "node0 could not move its tip"
if [ -n "$HEX" ]; then
    RES="$(rpc 0 submitblock "$HEX" 2>&1)"
    case "$RES" in
        ""|null|stale-prevblk|stale-template|inconclusive)
            success "a block on the previous tip gets a soft answer (${RES:-null})" ;;
        *) fail "a block on the previous tip got: $RES" ;;
    esac
else
    fail "could not build a block on the tip: $(echo "$HELD" | head -2)"
fi
if template_ok 0; then
    success "the next template builds on the new tip"
else
    fail "no template after the tip moved"
fi
NEXT="$(rpc 0 regtestminedagblock "$(best_hash 0)" 2>&1)"
if [ "$(jget "$NEXT" accepted)" = "true" ] && [ "$(jget "$NEXT" best)" = "true" ]; then
    success "a block on the fresh template is accepted as the tip"
else
    fail "block on the fresh template: $(echo "$NEXT" | head -3)"
fi

header "4. Post-DAG proof-of-stake across sibling tips"
# After the DAG fork stakers only vote; no proof-of-stake block may appear on any branch.
POS=0
for n in 0 1 2; do
    TOP="$(height "$n")"
    for ((h=START_HEIGHT; h<=TOP; h++)); do
        BH="$(block_hash "$n" "$h")"
        FL="$(jget "$(rpc "$n" getblock "$BH" 2>/dev/null)" flags)"
        echo "$FL" | grep -q "proof-of-stake" && POS=$((POS + 1))
    done
done
[ "$POS" -eq 0 ] && success "no proof-of-stake block on any node past the DAG fork" ||
    fail "$POS proof-of-stake blocks past the DAG fork"
F0="$(jget "$(rpc 0 getfinalityinfo 2>/dev/null)" finalized_height)"
F1="$(jget "$(rpc 1 getfinalityinfo 2>/dev/null)" finalized_height)"
F2="$(jget "$(rpc 2 getfinalityinfo 2>/dev/null)" finalized_height)"
if [ "$F0" = "$F1" ] && [ "$F1" = "$F2" ]; then
    success "finalized height agrees on all nodes after the sibling reorgs (${F0:-none})"
else
    fail "finalized height differs: $F0 / $F1 / $F2"
fi

header "Results"
echo "Passed: $PASSED"
echo "Failed: $FAILED"
[ "$FAILED" -eq 0 ]
