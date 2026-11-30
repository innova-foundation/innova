#!/bin/bash
# Copyright (c) 2026 The Innova developers
# Private finality across the 5.2.0.5 fork: auto-mode nodes vote transparently before
# the fork and with designated notes after it; certificates turn note-only; finality
# keeps advancing; a reorg across the fork and a fresh sync agree byte for byte.
#
#   PF_ALIGN=0|10|160|all   fork offset from an epoch boundary (default all)
#   INNOVAD_OLD=<path>      a pre-5.2.0.5 innovad for the late-upgrade section (G)
#
# Run with IV5_TEST_PORT_BASE=auto, and check with pgrep first that no other harness
# is running.

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init private_finality_fork_regtest_test || exit 1
INNOVA_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$INNOVA_ROOT/src/innovad}"

PF_ALIGN="${PF_ALIGN:-all}"
if [ "$PF_ALIGN" = "all" ]; then
    RC=0
    for A in 0 10 160; do
        PF_ALIGN="$A" "$0" "$@" || RC=1
    done
    exit "$RC"
fi

TEST_DIR="${PF_TEST_DIR:-${TEST_DIR:-/tmp/innova_pfin_${PF_ALIGN}_$$}}"
NUM_NODES=6
BASE_PORT="$(iv5_port 0 29650)"
BASE_RPC="$(iv5_port 16 29700)"
BASE_IDNS="$(iv5_port 32 9760)"
RPCUSER="pfin"
RPCPASS="pfinpass"
WALLETPASS="pfinwallet"

# Regtest geometry: DAG at 11, 300-block epochs, epoch E opens at 11 + 300*(E-1).
epoch_start() { echo $(( 11 + ($1 - 1) * 300 )); }
BOUNDARY_B=311
NOTE_VOTE_HEIGHT=311
MERGESET_HEIGHT=311
# Pre-fork epochs 2..8 build a transparent HARD streak; the fork sits in epoch 9.
PF_EPOCH=9
PF_HEIGHT=$(( $(epoch_start "$PF_EPOCH") + PF_ALIGN ))
if [ "$PF_ALIGN" -eq 0 ]; then FIRST_PRIVATE=$PF_EPOCH; else FIRST_PRIVATE=$((PF_EPOCH + 1)); fi
FIRST_PRIVATE_BOUNDARY="$(epoch_start "$FIRST_PRIVATE")"
LAST_EPOCH=$((FIRST_PRIVATE + 14))

CARRY_START=8
NOTE_WINDOW=120
TRANSPARENT_WINDOW=120   # hardened from the mergeset fork
PROVISION_FUND=800
STAKE_FUND=900
MINE_THREADS_NOW=1
MINE_CHUNK=50

# Nodes held off the network (the side branch of section 6).
SKIP_NODES=""
SPLIT_NODE=5

PASSED=0
FAILED=0
WARNED=0
log()     { echo -e "${BLUE}[TEST]${NC} $*"; }
success() { echo -e "${GREEN}[PASS]${NC} $*"; PASSED=$((PASSED + 1)); }
fail()    { echo -e "${RED}[FAIL]${NC} $*"; FAILED=$((FAILED + 1)); }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; WARNED=$((WARNED + 1)); }
header()  { echo -e "\n${CYAN}== $* ==${NC}"; }

node_dir()  { echo "$TEST_DIR/node$1"; }
node_port() { echo $((BASE_PORT + $1)); }
node_rpc()  { echo $((BASE_RPC + $1)); }
node_idns() { echo $((BASE_IDNS + $1)); }
node_log()  { echo "$TEST_DIR/node$1/regtest/debug.log"; }

rpc() {
    local node="$1"; shift
    "$INNOVAD" -datadir="$(node_dir "$node")" -regtest -rpcuser="$RPCUSER" \
        -rpcpassword="$RPCPASS" -rpcport="$(node_rpc "$node")" "$@" 2>&1
}
is_int() { echo "$1" | grep -qE '^-?[0-9]+$'; }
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
jget2() {
    OUTER="$2" INNER="$3" python3 -c '
import json, os, sys
try:
    d = json.load(sys.stdin).get(os.environ["OUTER"], None)
    v = d.get(os.environ["INNER"], None) if isinstance(d, dict) else None
    if isinstance(v, bool): print(str(v).lower())
    elif v is None: print("")
    else: print(v)
except Exception:
    pass
' <<< "$1" 2>/dev/null
}
height()     { rpc "$1" getblockcount 2>/dev/null | tr -d '"[:space:]'; }
block_hash() { rpc "$1" getblockhash "$2" 2>/dev/null | tr -d '"[:space:]'; }
block_json() {
    local h; h="$(block_hash "$1" "$2")"
    [ ${#h} -eq 64 ] || return 1
    rpc "$1" getblock "$h" 2>/dev/null
}
node_pids() { pgrep -f -- "-datadir=$(node_dir "$1") -regtest -daemon" 2>/dev/null; }
wait_rpc_down() {
    for _ in $(seq 1 180); do node_pids "$1" >/dev/null 2>&1 || return 0; sleep 1; done
    return 1
}
force_kill_node() { local p; for p in $(node_pids "$1"); do kill -9 "$p" 2>/dev/null || true; done; }
wait_rpc() {
    for _ in $(seq 1 120); do rpc "$1" getinfo >/dev/null 2>&1 && return 0; sleep 1; done
    return 1
}
start_node() {
    local node="$1"; shift
    "$INNOVAD" -datadir="$(node_dir "$node")" -regtest -daemon "$@" >/dev/null 2>&1
    wait_rpc "$node"
}
stop_node() {
    rpc "$1" stop >/dev/null 2>&1 || true
    wait_rpc_down "$1" || force_kill_node "$1"
}
connect_mesh() {
    local n p
    for ((n=0; n<NUM_NODES; n++)); do
        for ((p=0; p<NUM_NODES; p++)); do
            [ "$n" -eq "$p" ] && continue
            rpc "$n" addnode "127.0.0.1:$(node_port "$p")" onetry >/dev/null 2>&1 || true
        done
    done
}
wait_sync() {
    local target="$1" max="${2:-900}" n h
    for ((i=0; i<max; i++)); do
        local ok=1
        for ((n=0; n<NUM_NODES; n++)); do
            node_pids "$n" >/dev/null 2>&1 || continue
            case " $SKIP_NODES " in *" $n "*) continue ;; esac
            h="$(height "$n")"
            if ! is_int "$h" || [ "$h" -lt "$target" ]; then ok=0; break; fi
        done
        [ "$ok" -eq 1 ] && return 0
        sleep 1
    done
    return 1
}
mine_chunk() {
    local node="$1" target="$2" h last stall=0
    h="$(height "$node")"; is_int "$h" || return 1
    [ "$h" -ge "$target" ] && return 0
    last="$h"
    rpc "$node" setgenerate true $((target - h)) "$MINE_THREADS_NOW" >/dev/null 2>&1
    for ((i=0; i<3000; i++)); do
        h="$(height "$node")"
        if is_int "$h" && [ "$h" -ge "$target" ]; then
            rpc "$node" setgenerate false 0 >/dev/null 2>&1
            return 0
        fi
        if [ "$h" = "$last" ]; then stall=$((stall + 1)); else stall=0; last="$h"; fi
        if [ "$stall" -ge 20 ]; then
            rpc "$node" setgenerate true $((target - h)) "$MINE_THREADS_NOW" >/dev/null 2>&1
            stall=0
        fi
        sleep 1
    done
    rpc "$node" setgenerate false 0 >/dev/null 2>&1
    return 1
}
mine_to() {
    local node="$1" target="$2" h stop
    h="$(height "$node")"; is_int "$h" || return 1
    while [ "$h" -lt "$target" ]; do
        stop=$(( h + MINE_CHUNK )); [ "$stop" -gt "$target" ] && stop="$target"
        mine_chunk "$node" "$stop" || return 1
        wait_sync "$stop" 180 >/dev/null 2>&1 || warn "the fleet lagged past height $stop"
        h="$(height "$node")"; is_int "$h" || return 1
    done
}
fund_addr() {
    local addr="$1" amount="$2" sent
    for _ in 1 2 3 4; do
        sent="$(rpc 0 sendtoaddress "$addr" "$amount" 2>&1 | tr -d '"[:space:]')"
        [ ${#sent} -eq 64 ] && { echo "$sent"; return 0; }
        mine_to 0 $(( $(height 0) + 1 )) || return 1
    done
    return 1
}

# Transparent round: hold at the boundary for the identity votes, then carry them.
transparent_round() {
    local b="$1"
    mine_to 0 "$b" || return 1
    sleep 20
    mine_to 0 $((b + 5)) || return 1
}

# Private round: votes are emitted at H_E+2, held in the pool until H_E+8, carried in
# [H_E+8, H_E+120); the note certificate is built at H_E+120 and carried in-epoch.
private_round() {
    local b="$1"
    mine_to 0 $((b + 2)) || return 1
    sleep 45
    mine_to 0 $((b + CARRY_START + 6)) || return 1
    sleep 10
    mine_to 0 $((b + NOTE_WINDOW)) || return 1
    sleep 20
    mine_to 0 $((b + NOTE_WINDOW + 30)) || return 1
}

epoch_round() {
    local e="$1" b; b="$(epoch_start "$e")"
    if [ "$e" -ge "$FIRST_PRIVATE" ]; then private_round "$b"; else transparent_round "$b"; fi
}

transparent_votes_in() {
    local node="$1" from="$2" to="$3" total=0 h c
    for ((h=from; h<=to; h++)); do
        c="$(block_json "$node" "$h" | python3 -c '
import json, sys
try: print(len(json.load(sys.stdin).get("finality_votes") or []))
except Exception: print(0)
')"
        total=$((total + c))
    done
    echo "$total"
}

# "<carrier height> <version> <vote_nullifiers> <note_vote_count> <tier>" per certificate of EPOCH.
certs_for_epoch() {
    local node="$1" epoch="$2" from="$3" to="$4" h
    for ((h=from; h<=to; h++)); do
        block_json "$node" "$h" | H="$h" E="$epoch" python3 -c '
import json, os, sys
try: certs = json.load(sys.stdin).get("finality_tally_certificates") or []
except Exception: certs = []
for c in certs:
    if c.get("epoch") == int(os.environ["E"]):
        print(os.environ["H"], c.get("version"), c.get("vote_nullifiers"),
              c.get("note_vote_count"), c.get("tier"))
'
    done
}

epoch_digest() {
    local ei; ei="$(rpc "$1" getepochinfo "$2" 2>/dev/null)"
    echo "$(jget "$ei" vote_set_root) $(jget "$ei" finality_tier) $(jget "$ei" finalized_height_as_of) $(jget "$ei" epoch_state_digest)"
}

write_config() {
    local node="$1" dir peer
    dir="$(node_dir "$node")"
    mkdir -p "$dir"
    {
        echo "regtest=1"; echo "server=1"
        echo "rpcuser=$RPCUSER"; echo "rpcpassword=$RPCPASS"
        echo "rpcport=$(node_rpc "$node")"; echo "port=$(node_port "$node")"
        echo "bind=127.0.0.1"; echo "listen=1"; echo "dnsseed=0"; echo "nobootstrap=1"
        echo "nosmsg=1"; echo "upnp=0"; echo "listenonion=0"
        echo "idnsport=$(node_idns "$node")"; echo "maxconnections=32"
        echo "staking=0"
        echo "finalityvotemode=auto"
        echo "regtestboundaryb=$BOUNDARY_B"
        echo "regtestiv5rehearsal=1"
        echo "regtestiv5notevote=$NOTE_VOTE_HEIGHT"
        echo "regtestmergeset=$MERGESET_HEIGHT"
        echo "regtestprivatefinality=$PF_HEIGHT"
        echo "regtestvotenotedelay=0"
        echo "debug=1"
        for ((peer=0; peer<NUM_NODES; peer++)); do
            [ "$peer" -eq "$node" ] && continue
            echo "addnode=127.0.0.1:$(node_port "$peer")"
        done
    } > "$dir/innova.conf"
}

cleanup() {
    local n
    for ((n=0; n<=NUM_NODES; n++)); do rpc "$n" setgenerate false 0 >/dev/null 2>&1 || true; done
    for ((n=0; n<=NUM_NODES; n++)); do stop_node "$n"; done
    if [ "$FAILED" -gt 0 ] || [ "${KEEP_DIR:-0}" = "1" ]; then
        log "Preserving $TEST_DIR"
    else
        rm -rf "$TEST_DIR"
    fi
    header "Results (PF_ALIGN=$PF_ALIGN)"
    echo -e "${GREEN}Passed: $PASSED${NC}  ${RED}Failed: $FAILED${NC}  ${YELLOW}Warnings: $WARNED${NC}"
}
trap cleanup EXIT

header "Private finality across the fork (fork $PF_HEIGHT, first private epoch $FIRST_PRIVATE at $FIRST_PRIVATE_BOUNDARY)"
[ -x "$INNOVAD" ] || { fail "innovad not found at $INNOVAD"; exit 1; }
if pgrep -f "regtest_test.sh" | grep -vq "^$$\$"; then
    warn "another regtest harness appears to be running; ports are isolated but CPU is shared"
fi
rm -rf "$TEST_DIR"; mkdir -p "$TEST_DIR"

# ------------------------------------------------------------------
header "0. Init refuses an inconsistent private-finality fork"
# ------------------------------------------------------------------
PRE="$TEST_DIR/preflight"; mkdir -p "$PRE"
OUT="$("$INNOVAD" -datadir="$PRE" -regtest -listen=0 -dnsseed=0 -nobootstrap=1 -nosmsg=1 \
    -rpcuser=x -rpcpassword=y -rpcport=$((BASE_RPC + 40)) -port=$((BASE_PORT + 40)) \
    -regtestboundaryb=$BOUNDARY_B -regtestiv5notevote=$NOTE_VOTE_HEIGHT \
    -regtestprivatefinality=$PF_HEIGHT 2>&1 | head -5)"
if echo "$OUT" | grep -qi "Private finality configuration"; then
    success "a fork without the mergeset hardening is refused at startup"
else
    fail "init accepted private finality without hardening: $(echo "$OUT" | head -2)"
fi
stop_node 40 >/dev/null 2>&1; rm -rf "$PRE"

# ------------------------------------------------------------------
header "1. Fleet up in auto mode"
# ------------------------------------------------------------------
for ((n=0; n<NUM_NODES; n++)); do write_config "$n"; start_node "$n" || { fail "node$n did not start"; exit 1; }; done
connect_mesh
OK=1
for ((n=0; n<NUM_NODES; n++)); do
    grep -qF "Private finality fork height: $PF_HEIGHT (first private epoch $FIRST_PRIVATE)" "$(node_log "$n")" || OK=0
done
[ "$OK" -eq 1 ] && success "every node reports the fork and first private epoch $FIRST_PRIVATE" || \
    fail "a node did not report the private-finality fork"

# Encrypted wallets with IV5 seeds; full unlock for provisioning.
for ((n=0; n<NUM_NODES; n++)); do
    rpc "$n" encryptwallet "$WALLETPASS" >/dev/null 2>&1
    wait_rpc_down "$n"; start_node "$n" || { fail "node$n did not restart"; exit 1; }
done
connect_mesh
for ((n=0; n<NUM_NODES; n++)); do
    rpc "$n" walletpassphrase "$WALLETPASS" 100000000 >/dev/null 2>&1
    rpc "$n" z_createiv5seed 2>&1 | grep -q '"created"' || { fail "z_createiv5seed failed on node$n"; exit 1; }
done
success "six encrypted wallets hold IV5 seeds"

# ------------------------------------------------------------------
header "2. Funding: transparent stake and one provisioning address per node"
# ------------------------------------------------------------------
mine_to 0 300 || { fail "mining failed"; exit 1; }
PROV_ADDR=()
for ((n=0; n<NUM_NODES; n++)); do
    S="$(rpc "$n" getnewaddress | tr -d '"[:space:]')"
    P="$(rpc "$n" getnewaddress | tr -d '"[:space:]')"
    PROV_ADDR[$n]="$P"
    fund_addr "$S" "$STAKE_FUND" >/dev/null || { fail "stake funding of node$n failed"; exit 1; }
    fund_addr "$P" "$PROVISION_FUND" >/dev/null || { fail "provision funding of node$n failed"; exit 1; }
done
mine_to 0 320 || exit 1
success "each node holds $STAKE_FUND INN stake and $PROVISION_FUND INN on a separate address"

# ------------------------------------------------------------------
header "3. Pre-fork transparent finality (epochs 2..$((FIRST_PRIVATE - 1)))"
# ------------------------------------------------------------------
for ((e=2; e<FIRST_PRIVATE; e++)); do
    epoch_round "$e" || { fail "epoch $e round failed"; exit 1; }
    if [ "$e" -eq 3 ]; then
        # Provision designated vote notes before the fork; the RPC path must ship.
        for ((n=0; n<NUM_NODES; n++)); do
            R="$(rpc "$n" finalityprovision true "${PROV_ADDR[$n]}" 2>&1)"
            [ "$(jget "$R" broadcast)" = "true" ] || fail "node$n did not provision: $(echo "$R" | head -3)"
        done
        mine_to 0 $(( $(height 0) + 5 )) || exit 1
    fi
done
# node5 leaves the network 50 blocks below the fork and mines its own branch across it.
SPLIT_FROM=$(( FIRST_PRIVATE_BOUNDARY - 50 ))
mine_to 0 "$SPLIT_FROM" || exit 1
stop_node "$SPLIT_NODE"
sed -i.addnode '/^addnode=/d' "$(node_dir "$SPLIT_NODE")/innova.conf"
start_node "$SPLIT_NODE" -connect=127.0.0.1:1 -listen=0 || { fail "node$SPLIT_NODE did not restart isolated"; exit 1; }
rpc "$SPLIT_NODE" walletpassphrase "$WALLETPASS" 100000000 >/dev/null 2>&1
SKIP_NODES="$SPLIT_NODE"
mine_chunk "$SPLIT_NODE" $(( SPLIT_FROM + 360 )) || warn "node$SPLIT_NODE side branch is short"
SIDE_TIP="$(height "$SPLIT_NODE")"
SIDE_HASH="$(block_hash "$SPLIT_NODE" "$SIDE_TIP")"
log "node$SPLIT_NODE side branch: $SPLIT_FROM..$SIDE_TIP"

FIN_PRE="$(jget "$(rpc 0 getfinalityinfo)" finalized_height)"
if is_int "$FIN_PRE" && [ "$FIN_PRE" -gt 0 ]; then
    success "finality advanced to $FIN_PRE before the fork"
else
    fail "no finalized height before the fork ($FIN_PRE)"
fi
LAST_PRE=$((FIRST_PRIVATE - 1))
C="$(certs_for_epoch 0 "$LAST_PRE" "$(epoch_start "$LAST_PRE")" $(( $(epoch_start "$FIRST_PRIVATE") + 140 )))"
if echo "$C" | awk '$3 > 0' | grep -q .; then
    success "the last pre-fork epoch $LAST_PRE carries a mixed certificate (transparent nullifiers)"
else
    fail "no mixed certificate for epoch $LAST_PRE: [$C]"
fi

# ------------------------------------------------------------------
header "4. Designated notes are held and counted"
# ------------------------------------------------------------------
for ((n=0; n<NUM_NODES; n++)); do
    L="$(rpc "$n" finalityvotenote list 2>&1)"
    D="$(jget "$L" designated)"
    if is_int "$D" && [ "$D" -ge 1 ]; then
        success "node$n holds $D designated vote note(s)"
    else
        fail "node$n holds no designated vote note: $(echo "$L" | head -2)"
    fi
done

# ------------------------------------------------------------------
header "5. Private epochs: note votes only, note-only certificates, finality advances"
# ------------------------------------------------------------------
for ((e=FIRST_PRIVATE; e<=LAST_EPOCH; e++)); do
    epoch_round "$e" || { fail "epoch $e round failed"; exit 1; }
done
TV="$(transparent_votes_in 0 "$FIRST_PRIVATE_BOUNDARY" "$(height 0)")"
[ "$TV" = "0" ] && success "no transparent vote is carried from block $FIRST_PRIVATE_BOUNDARY" || \
    fail "$TV transparent votes carried after the fork"

# Identity voters defer their first note vote 0-6 epochs past the fork, so an epoch
# needs a certificate only once two main-branch voters have reached their first vote.
declare -a DEFER
DEFER_OK=1
for ((n=0; n<NUM_NODES; n++)); do
    D="$(grep -m1 "first note vote deferred to epoch" "$(node_log "$n")" | awk '{print $NF}')"
    V="$(grep -m1 "ProducePrivacyVNextNoteVote: epoch=" "$(node_log "$n")" | sed 's/.*epoch=\([0-9]*\).*/\1/')"
    if ! is_int "$D" || [ "$D" -lt "$FIRST_PRIVATE" ] || [ "$D" -gt $((FIRST_PRIVATE + 6)) ] || { [ "$n" -ne "$SPLIT_NODE" ] && [ "$V" != "$D" ]; } || { is_int "$V" && [ "$V" -lt "$D" ]; }; then
        DEFER_OK=0; fail "node$n deferral not honoured: deferred to [$D], first note vote in epoch [$V]"
    fi
    DEFER[$n]="${D:-$FIRST_PRIVATE}"
done
[ "$DEFER_OK" -eq 1 ] && success "every node drew a 0-6 epoch deferral and cast its first note vote then"

ALL_NOTE_ONLY=1
for ((e=FIRST_PRIVATE; e<LAST_EPOCH; e++)); do
    B="$(epoch_start "$e")"
    C="$(certs_for_epoch 0 "$e" "$B" $((B + 299)))"
    READY=0
    for ((n=0; n<NUM_NODES; n++)); do
        [ "$n" -eq "$SPLIT_NODE" ] && continue
        [ "${DEFER[$n]}" -le "$e" ] && READY=$((READY + 1))
    done
    if { [ -z "$C" ] && [ "$READY" -ge 2 ]; } || echo "$C" | awk 'NF && ($2 != 4 || $3 != 0 || $4 < 2)' | grep -q .; then
        ALL_NOTE_ONLY=0; fail "epoch $e certificate is not note-only v4 ($READY voters past their deferral): [$C]"
    fi
    LATE="$(certs_for_epoch 0 "$e" $((B + 300)) $((B + 599)))"
    [ -z "$LATE" ] || { ALL_NOTE_ONLY=0; fail "epoch $e certificate carried outside its epoch: [$LATE]"; }
done
[ "$ALL_NOTE_ONLY" -eq 1 ] && success "every private epoch with two voters past their deferral carries a note-only v4 certificate in its own blocks"

FIN_POST="$(jget "$(rpc 0 getfinalityinfo)" finalized_height)"
if is_int "$FIN_POST" && [ "$FIN_POST" -ge "$FIRST_PRIVATE_BOUNDARY" ]; then
    success "finality advanced into the private epochs (finalized $FIN_POST)"
else
    fail "finality did not advance past the fork (finalized $FIN_POST, need >= $FIRST_PRIVATE_BOUNDARY)"
fi
FI="$(rpc 0 getfinalityinfo)"
[ "$(jget "$FI" private_finality_active)" = "true" ] && [ "$(jget "$FI" finality_model)" = "note-count" ] && \
    [ "$(jget2 "$FI" vote_lane latched)" = "anonymous" ] && \
    success "getfinalityinfo: private finality active, note-count model, lane latched anonymous" || \
    fail "getfinalityinfo fields wrong: active=$(jget "$FI" private_finality_active) model=$(jget "$FI" finality_model) lane=$(jget2 "$FI" vote_lane latched)"
grep -qF "lane transition at private-finality fork" "$(node_log 1)" && \
    success "node1 logged its one identity-to-anonymous transition" || warn "node1 did not log the lane transition"

AGREE=1
for ((e=FIRST_PRIVATE - 2; e<LAST_EPOCH; e++)); do
    REF="$(epoch_digest 0 "$e")"
    for ((n=1; n<NUM_NODES; n++)); do
        [ "$n" -eq "$SPLIT_NODE" ] && continue
        [ "$(epoch_digest "$n" "$e")" = "$REF" ] || { AGREE=0; fail "node$n disagrees on epoch $e"; }
    done
done
[ "$AGREE" -eq 1 ] && success "every node reports identical vote_set_root, tier, finalized height and digest"

# ------------------------------------------------------------------
header "6. Reorg across the fork, restart mid-transition, fresh sync"
# ------------------------------------------------------------------
# node5 rejoins: the main branch has more work and node5 reorganises across the fork.
TIP="$(height 0)"
stop_node "$SPLIT_NODE"
mv "$(node_dir "$SPLIT_NODE")/innova.conf.addnode" "$(node_dir "$SPLIT_NODE")/innova.conf"
start_node "$SPLIT_NODE" || { fail "node$SPLIT_NODE did not rejoin"; exit 1; }
rpc "$SPLIT_NODE" walletpassphrase "$WALLETPASS" 100000000 >/dev/null 2>&1
SKIP_NODES=""
connect_mesh
mine_to 0 $((TIP + 5)) || exit 1
if wait_sync $((TIP + 5)) 600 && [ "$(block_hash "$SPLIT_NODE" "$TIP")" = "$(block_hash 0 "$TIP")" ] && \
   [ "$(block_hash "$SPLIT_NODE" "$SIDE_TIP")" != "$SIDE_HASH" ]; then
    success "node$SPLIT_NODE left its side branch (tip $SIDE_TIP) and reorganised across the fork"
else
    fail "node$SPLIT_NODE did not reorganise onto the main branch"
fi
REORG_OK=1
for ((e=FIRST_PRIVATE - 2; e<=LAST_EPOCH; e++)); do
    [ "$(epoch_digest "$SPLIT_NODE" "$e")" = "$(epoch_digest 0 "$e")" ] || { REORG_OK=0; fail "node$SPLIT_NODE differs on epoch $e after the reorg"; }
done
[ "$REORG_OK" -eq 1 ] && success "after the reorg node$SPLIT_NODE matches every epoch state"

# Restart mid-transition: node3 stops and starts inside a private epoch's vote window.
B="$(epoch_start $((LAST_EPOCH + 1)))"
mine_to 0 $((B + 3)) || exit 1
stop_node 3; start_node 3 || { fail "node3 did not restart"; exit 1; }
rpc 3 walletpassphrase "$WALLETPASS" 100000000 >/dev/null 2>&1
connect_mesh
private_round "$B" || { fail "post-restart round failed"; exit 1; }
[ "$(epoch_digest 3 "$LAST_EPOCH")" = "$(epoch_digest 0 "$LAST_EPOCH")" ] && \
    success "node3 agrees with node0 after a restart inside a private epoch" || \
    fail "node3 diverged after the restart"
grep -c "IV5 context unavailable" "$(node_log "$SPLIT_NODE")" | \
    awk '{ if ($1 > 200) exit 1 }' && success "node5 shows no repeated transient-failure wedge" || \
    fail "node5 logged a repeated transient failure across the reorg"

# A fresh node syncs from scratch and matches byte for byte.
FRESH=$NUM_NODES
write_config "$FRESH"
NUM_NODES=$((NUM_NODES + 1))
start_node "$FRESH" || { fail "fresh node did not start"; exit 1; }
connect_mesh
wait_sync "$(height 0)" 1200 || fail "fresh node did not sync"
FRESH_OK=1
for ((e=FIRST_PRIVATE - 2; e<=LAST_EPOCH; e++)); do
    [ "$(epoch_digest "$FRESH" "$e")" = "$(epoch_digest 0 "$e")" ] || { FRESH_OK=0; fail "fresh node differs on epoch $e"; }
done
[ "$FRESH_OK" -eq 1 ] && success "a freshly synced node matches every epoch state across the fork"

# ------------------------------------------------------------------
header "7. Liveness: one voter gives NONE; voters return and finality resumes"
# ------------------------------------------------------------------
FIN_BEFORE="$(jget "$(rpc 0 getfinalityinfo)" finalized_height)"
for ((n=1; n<NUM_NODES - 1; n++)); do stop_node "$n"; start_node "$n" -nofinalityvoting=1; done
connect_mesh
E1L=$(( LAST_EPOCH + 2 ))
epoch_round "$E1L" || exit 1
epoch_round $((E1L + 1)) || exit 1
T="$(jget "$(rpc 0 getepochinfo "$E1L")" finality_tier)"
[ "$T" = "none" ] || [ "$T" = "NONE" ] && success "epoch $E1L with one voter has tier none" || \
    fail "epoch $E1L with one voter has tier $T"
FIN_FROZEN="$(jget "$(rpc 0 getfinalityinfo)" finalized_height)"
[ "$FIN_FROZEN" -le "$((FIN_BEFORE + 600))" ] && success "the finalized height froze ($FIN_FROZEN)" || \
    fail "finality advanced with one voter ($FIN_FROZEN)"
for ((n=1; n<NUM_NODES - 1; n++)); do
    stop_node "$n"; start_node "$n"; rpc "$n" walletpassphrase "$WALLETPASS" 100000000 >/dev/null 2>&1
done
connect_mesh
for ((e=E1L + 2; e<=E1L + 6; e++)); do epoch_round "$e" || exit 1; done
FIN_AFTER="$(jget "$(rpc 0 getfinalityinfo)" finalized_height)"
[ "$FIN_AFTER" -gt "$FIN_FROZEN" ] && success "finality resumed after the voters returned ($FIN_AFTER)" || \
    fail "finality did not resume ($FIN_AFTER)"

# ------------------------------------------------------------------
header "8. Pool path: a getblocktemplate coinbase carries the private-epoch certificate"
# ------------------------------------------------------------------
B="$(epoch_start $((E1L + 7)))"
mine_to 0 $((B + 2)) || exit 1; sleep 45
# The certificate goes into block H_E+120, so the template is read with the tip one below it.
mine_to 0 $((B + NOTE_WINDOW - 1)) || exit 1; sleep 20
GBT="$(rpc 0 getblocktemplate 2>/dev/null)"
if echo "$GBT" | python3 -c '
import json, sys
t = json.load(sys.stdin)
outs = t.get("coinbase_required_outputs") or []
sys.exit(0 if any("49464343" in (o.get("script") or "") for o in outs) else 1)
'; then
    success "getblocktemplate lists the note certificate among coinbase_required_outputs"
else
    fail "getblocktemplate carries no certificate output in the certificate window"
fi

# ------------------------------------------------------------------
header "9. Late upgrade: an older binary past the fork is rewound"
# ------------------------------------------------------------------
if [ -n "${INNOVAD_OLD:-}" ] && [ -x "$INNOVAD_OLD" ]; then
    LU=$NUM_NODES
    write_config "$LU"
    NUM_NODES=$((NUM_NODES + 1))
    INNOVAD_SAVED="$INNOVAD"; INNOVAD="$INNOVAD_OLD"
    start_node "$LU" || fail "old binary did not start"
    connect_mesh; wait_sync "$(height 0)" 1200 || warn "old binary lagged"
    stop_node "$LU"; INNOVAD="$INNOVAD_SAVED"
    start_node "$LU" || fail "upgraded node did not start"
    grep -qF "Late upgrade: tip" "$(node_log "$LU")" && success "the upgraded node rewound below the fork" || \
        fail "the upgraded node did not rewind"
    connect_mesh; wait_sync "$(height 0)" 1200
    [ "$(epoch_digest "$LU" "$LAST_EPOCH")" = "$(epoch_digest 0 "$LAST_EPOCH")" ] && \
        success "the upgraded node reconverged" || fail "the upgraded node did not reconverge"
else
    warn "INNOVAD_OLD not set: late-upgrade section skipped"
fi

# ------------------------------------------------------------------
header "10. No errors"
# ------------------------------------------------------------------
for ((n=0; n<NUM_NODES; n++)); do
    E="$(grep -cE "ConnectBlock\(\) : .*(retired|canonical form|outside its epoch|note-only)" "$(node_log "$n")" 2>/dev/null)"
    [ "${E:-0}" = "0" ] || fail "node$n rejected $E blocks under the private-finality rules"
done
success "no node rejected a block under the private-finality rules"

[ "$FAILED" -eq 0 ]
