#!/bin/bash
# Copyright (c) 2026 The Innova developers
# Pool value audit: value is shielded into the IV5 pool and released from it on a
# finalizing three-node chain, and z_poolaudit recomputes the recorded balances from
# the chain across a reorg and restarts. A regtest-only offset on the recorded IV5
# balance exercises the mismatch report.

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init iv5_pool_audit_regtest_test || exit 1
INNOVA_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$INNOVA_ROOT/src/innovad}"

TEST_DIR="$(iv5_test_dir /tmp/innova_iv5_poolaudit_test)"
NUM_NODES=3
BASE_PORT="$(iv5_port 0 29480)"
BASE_RPC="$(iv5_port 16 29500)"
BASE_IDNS="$(iv5_port 32 29520)"
RPCUSER="iv5pa"
RPCPASS="iv5papass"
WALLETPASS="iv5pawallet"

BOUNDARY_B=311
FUND_AMOUNT=100
FUND_HEIGHT=20
FUND_CONFIRM_HEIGHT=25
SHIELD_HEIGHT=330
SPEND_HEIGHT=1245
FEE_NOTE=1400
TEST_OFFSET=12345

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

height() { rpc "$1" getblockcount 2>/dev/null | tr -d '"[:space:]'; }

feq() { [ "$(python3 -c "print(1 if abs($1 - $2) < 1e-8 else 0)" 2>/dev/null)" = "1" ]; }
gt0() { [ "$(python3 -c "print(1 if float('${1:-0}') > 0 else 0)" 2>/dev/null)" = "1" ]; }

# A dotted path into a JSON document, e.g. privacy_vnext.status.
jpath() {
    P="$2" python3 -c '
import json, os, sys
try:
    v = json.load(sys.stdin)
    for k in os.environ["P"].split("."):
        v = v[k]
    print("" if v is None else v)
except Exception:
    print("")
' <<< "$1" 2>/dev/null
}

debug_log() { echo "$(node_dir 0)/regtest/debug.log"; }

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
    for _ in $(seq 1 90); do
        rpc "$1" getinfo >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

wait_rpc_down() {
    for _ in $(seq 1 180); do
        pgrep -f -- "-datadir=$(node_dir "$1") -regtest -daemon" >/dev/null 2>&1 || return 0
        sleep 1
    done
    return 1
}

start_node() {
    local node="$1"; shift
    "$INNOVAD" -datadir="$(node_dir "$node")" -regtest -daemon "$@" >/dev/null 2>&1
    wait_rpc "$node"
}

stop_node() {
    rpc "$1" stop >/dev/null 2>&1 || true
    wait_rpc_down "$1"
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

wait_peers() {
    for _ in $(seq 1 60); do
        local ok=1 n c
        for ((n=0; n<NUM_NODES; n++)); do
            c="$(peer_count "$n")"
            if ! is_int "$c" || [ "$c" -lt 2 ]; then ok=0; break; fi
        done
        [ "$ok" -eq 1 ] && return 0
        connect_mesh
        sleep 2
    done
    return 1
}

wait_sync() {
    local target="$1" max="${2:-900}" n h
    for ((i=0; i<max; i++)); do
        local ok=1
        for ((n=0; n<NUM_NODES; n++)); do
            h="$(height "$n")"
            if ! is_int "$h" || [ "$h" -lt "$target" ]; then ok=0; break; fi
        done
        [ "$ok" -eq 1 ] && return 0
        sleep 1
    done
    return 1
}

mine_to() {
    local node="$1" target="$2" h last stall=0
    h="$(height "$node")"
    is_int "$h" || return 1
    [ "$h" -ge "$target" ] && return 0
    last="$h"
    rpc "$node" setgenerate true $((target - h)) >/dev/null 2>&1
    for ((i=0; i<2400; i++)); do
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
            [ $((h % 100)) -eq 0 ] && log "  ...height $h/$target"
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

mine_sync() { mine_to 0 "$1" && wait_sync "$1"; }

# Transparent finality votes for the epoch starting at BOUNDARY; mining pauses at
# the boundary so every vote lands inside the inclusion window.
vote_round() {
    local boundary="$1"
    mine_sync "$boundary" || return 1
    sleep 18
    mine_sync $((boundary + 3))
}

# Coin selection can pick the tip coinbase, which ConnectInputs still refuses.
fund_peer() {
    local addr="$1" amount="$2" sent
    for _ in 1 2 3 4; do
        sent="$(rpc 0 sendtoaddress "$addr" "$amount" 2>&1 | tr -d '"[:space:]')"
        if [ ${#sent} -eq 64 ]; then
            echo "$sent"
            return 0
        fi
        mine_to 0 $(( $(height 0) + 1 )) || return 1
    done
    return 1
}

write_config() {
    local node="$1" dir peer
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
        echo "nofinalityvoting=0"
        echo "finalityvotemode=transparent"
        echo "regtestboundaryb=$BOUNDARY_B"
        echo "regtestiv5rehearsal=1"
        echo "regtestiv5feenote=$FEE_NOTE"
        for ((peer=0; peer<NUM_NODES; peer++)); do
            [ "$peer" -eq "$node" ] && continue
            echo "addnode=127.0.0.1:$(node_port "$peer")"
        done
    } > "$dir/innova.conf"
}

# Runs z_poolaudit on node0 and checks both pools agree with their records.
audit_ok() {
    local label="$1" out st sst vst
    out="$(rpc 0 z_poolaudit)"
    st="$(jpath "$out" status)"
    sst="$(jpath "$out" shielded.status)"
    vst="$(jpath "$out" privacy_vnext.status)"
    AUDIT="$out"
    if [ "$st" = "ok" ] && [ "$sst" = "ok" ] && [ "$vst" = "ok" ] && \
       [ "$(jpath "$out" height)" = "$(height 0)" ]; then
        success "$label: audit ok at $(jpath "$out" height) (iv5 recorded $(jpath "$out" privacy_vnext.recorded), deposits $(jpath "$out" privacy_vnext.deposits), releases $(jpath "$out" privacy_vnext.releases))"
    else
        fail "$label: audit status=$st shielded=$sst iv5=$vst: $(echo "$out" | head -30)"
    fi
}

wait_startup_audit() {
    for _ in $(seq 1 90); do grep -q "pool audit: \(ok\|MISMATCH\)" "$(debug_log)" && return 0; sleep 1; done
    return 1
}

cleanup() {
    local n
    for ((n=0; n<NUM_NODES; n++)); do rpc "$n" stop >/dev/null 2>&1 || true; done
    for ((n=0; n<NUM_NODES; n++)); do wait_rpc_down "$n" >/dev/null 2>&1 || true; done
    iv5_kill_daemons "datadir=$TEST_DIR" TERM 2>/dev/null || true
    if [ "${IV5_POOLAUDIT_KEEP_DIR:-0}" = "1" ]; then log "Preserving $TEST_DIR"; else rm -rf "$TEST_DIR"; fi
}
trap cleanup EXIT

header "Pool value audit"

[ -x "$INNOVAD" ] || { fail "innovad not found at $INNOVAD"; exit 1; }
rm -rf "$TEST_DIR"; mkdir -p "$TEST_DIR"
for ((n=0; n<NUM_NODES; n++)); do write_config "$n"; done
for ((n=0; n<NUM_NODES; n++)); do
    start_node "$n" || { fail "node$n did not start"; exit 1; }
done
wait_peers || { fail "fleet did not mesh"; exit 1; }
success "$NUM_NODES-node fleet up and meshed"

# ============================================================
header "1. Before Boundary B: the IV5 pool has no record"
# ============================================================
rpc 0 encryptwallet "$WALLETPASS" >/dev/null 2>&1
wait_rpc_down 0 || { fail "node0 did not stop after encrypting the wallet"; exit 1; }
start_node 0 || { fail "node0 did not restart after encrypting the wallet"; exit 1; }
connect_mesh
wait_peers || { fail "node0 did not rejoin the mesh"; exit 1; }
rpc 0 walletpassphrase "$WALLETPASS" 100000 >/dev/null 2>&1
SEED="$(rpc 0 z_createiv5seed)"
echo "$SEED" | grep -q '"created"' || { fail "z_createiv5seed failed: $(echo "$SEED" | head -2)"; exit 1; }

vote_round 11 || { fail "epoch 1 vote round failed"; exit 1; }
audit_ok "pre-IV5"
if [ "$(jpath "$AUDIT" privacy_vnext.active)" = "False" ] && [ -z "$(jpath "$AUDIT" privacy_vnext.recorded)" ]; then
    success "IV5 pool inactive with no record"
else
    fail "unexpected IV5 pool state before Boundary B: $(jpath "$AUDIT" privacy_vnext)"
fi

mine_sync "$FUND_HEIGHT" || { fail "could not mine to $FUND_HEIGHT"; exit 1; }
for ((n=1; n<NUM_NODES; n++)); do
    ADDR="$(rpc "$n" getnewaddress 2>/dev/null | tr -d '"[:space:]')"
    SENT="$(fund_peer "$ADDR" "$FUND_AMOUNT")"
    [ ${#SENT} -eq 64 ] || { fail "funding node$n failed"; exit 1; }
done
mine_sync "$FUND_CONFIRM_HEIGHT" || { fail "could not confirm the funding"; exit 1; }

# ============================================================
header "2. Shielding deposits into the IV5 pool"
# ============================================================
vote_round "$BOUNDARY_B" || { fail "epoch 2 vote round failed"; exit 1; }
mine_sync "$SHIELD_HEIGHT" || { fail "could not mine to $SHIELD_HEIGHT"; exit 1; }
SHIELDS=0
for _ in 1 2 3 4; do
    SH_TXID="$(jget "$(rpc 0 z_shieldall)" txid)"
    [ ${#SH_TXID} -eq 64 ] || break
    SHIELDS=$((SHIELDS + 1))
    mine_sync $(( $(height 0) + 2 )) || break
done
[ "$SHIELDS" -ge 1 ] || { fail "no shield confirmed"; exit 1; }
audit_ok "after $SHIELDS shield(s)"
gt0 "$(jpath "$AUDIT" privacy_vnext.deposits)" && success "the shields are counted as deposits" \
    || fail "no deposit recomputed after a confirmed shield"

# ============================================================
header "3. A spend releases value from the IV5 pool"
# ============================================================
vote_round 611 || { fail "epoch 3 vote round failed"; exit 1; }
vote_round 911 || { fail "epoch 4 vote round failed"; exit 1; }
vote_round 1211 || { fail "epoch 5 vote round failed"; exit 1; }
mine_sync "$SPEND_HEIGHT" || { fail "could not mine to $SPEND_HEIGHT"; exit 1; }

Z_ADDR="$(jget "$(rpc 0 z_getnewiv5address)" address)"
XF="$(rpc 0 z_iv5transfer "$Z_ADDR" 1)"
XF_TXID="$(jget "$XF" txid)"
if [ ${#XF_TXID} -eq 64 ]; then
    success "transfer ${XF_TXID:0:16} accepted"
else
    fail "z_iv5transfer failed: $(echo "$XF" | head -3)"
    exit 1
fi
mine_sync $(( $(height 0) + 2 )) || { fail "could not mine the transfer"; exit 1; }
[ "$(jget "$(rpc 0 gettransaction "$XF_TXID")" confirmations)" -ge 1 ] 2>/dev/null \
    || { fail "the transfer did not confirm"; exit 1; }
audit_ok "after the transfer"
if gt0 "$(jpath "$AUDIT" privacy_vnext.releases)"; then
    success "releases recomputed: $(jpath "$AUDIT" privacy_vnext.releases)"
else
    fail "a confirmed transfer released no value from the pool"
fi

# ============================================================
header "4. Past the fee-note fork"
# ============================================================
mine_sync $(( FEE_NOTE + 2 )) || { fail "could not mine past $FEE_NOTE"; exit 1; }
XF2_TXID="$(jget "$(rpc 0 z_iv5transfer "$Z_ADDR" 1)" txid)"
if [ ${#XF2_TXID} -eq 64 ]; then
    mine_sync $(( $(height 0) + 2 )) || fail "could not mine the post-fork transfer"
else
    fail "post-fork transfer failed"
fi
audit_ok "after the fee-note fork"

# ============================================================
header "5. A reorg across the post-fork transfer"
# ============================================================
TIP_H="$(height 0)"
XF_BLOCK="$(jget "$(rpc 0 gettransaction "$XF2_TXID")" blockhash)"
XF_H="$(jget "$(rpc 0 getblock "$XF_BLOCK")" height)"
for ((n=0; n<NUM_NODES; n++)); do rpc "$n" invalidateblock "$XF_BLOCK" >/dev/null 2>&1; done
for _ in $(seq 1 30); do [ "$(height 0)" = "$(( XF_H - 1 ))" ] && break; sleep 1; done
audit_ok "after disconnecting to $(( XF_H - 1 ))"
for ((n=0; n<NUM_NODES; n++)); do rpc "$n" reconsiderblock "$XF_BLOCK" >/dev/null 2>&1; done
for _ in $(seq 1 60); do [ "$(height 0)" -ge "$TIP_H" ] && break; sleep 1; done
audit_ok "after reconnecting to $(height 0)"

# ============================================================
header "5b. Resume from the stored checkpoint"
# ============================================================
H1="$(jpath "$AUDIT" height)"
mine_sync $(( $(height 0) + 3 )) || fail "could not mine past the checkpoint"
audit_ok "after three more blocks"
if [ "$(jpath "$AUDIT" resumed_from)" = "$H1" ] && [ "$(jpath "$AUDIT" blocks)" -le 3 ]; then
    success "audit resumed after $H1 and walked $(jpath "$AUDIT" blocks) blocks"
else
    fail "audit did not resume from $H1: resumed_from=$(jpath "$AUDIT" resumed_from) blocks=$(jpath "$AUDIT" blocks)"
fi
RESUMED="$AUDIT"
FULL="$(rpc 0 z_poolaudit true)"
if [ "$(jpath "$FULL" resumed_from)" = "-1" ] && [ "$(jpath "$FULL" status)" = "ok" ] && \
   [ "$(jpath "$FULL" privacy_vnext.deposits)" = "$(jpath "$RESUMED" privacy_vnext.deposits)" ] && \
   [ "$(jpath "$FULL" privacy_vnext.releases)" = "$(jpath "$RESUMED" privacy_vnext.releases)" ] && \
   [ "$(jpath "$FULL" shielded.recomputed)" = "$(jpath "$RESUMED" shielded.recomputed)" ]; then
    success "a full walk of $(jpath "$FULL" blocks) blocks agrees with the resumed tallies"
else
    fail "full walk disagrees with the resumed one: $(echo "$FULL" | head -30)"
fi

# ============================================================
header "6. The startup audit"
# ============================================================
stop_node 0 || { fail "node0 did not stop"; exit 1; }
: > "$(debug_log)"
start_node 0 || { fail "node0 did not restart"; exit 1; }
wait_startup_audit
if grep -q "pool audit: ok at height" "$(debug_log)"; then
    success "startup audit: $(grep -h 'pool audit: ok' "$(debug_log)" | tail -1)"
else
    fail "startup audit did not report ok: $(grep -h 'pool audit' "$(debug_log)" | tail -3)"
fi
WARN="$(jpath "$(rpc 0 getinfo)" errors)"
if echo "$WARN" | grep -qi "pool"; then fail "a warning is raised on a matching pool: $WARN"; else success "no pool warning raised"; fi

stop_node 0 || { fail "node0 did not stop"; exit 1; }
: > "$(debug_log)"
start_node 0 -poolaudit=0 || { fail "node0 did not restart with -poolaudit=0"; exit 1; }
sleep 10
if grep -q "pool audit:" "$(debug_log)"; then
    fail "-poolaudit=0 still ran the startup audit"
else
    success "-poolaudit=0 skips the startup audit"
fi
audit_ok "RPC with the startup audit off"

# ============================================================
header "7. A recorded balance that disagrees with the chain"
# ============================================================
stop_node 0 || { fail "node0 did not stop"; exit 1; }
: > "$(debug_log)"
start_node 0 -poolaudittestoffset=$TEST_OFFSET || { fail "node0 did not restart with the test offset"; exit 1; }
wait_startup_audit
if grep -q "pool audit: MISMATCH at height" "$(debug_log)" && \
   grep -q "pool audit: iv5 .* MISMATCH" "$(debug_log)"; then
    success "startup audit: $(grep -h 'pool audit: MISMATCH' "$(debug_log)" | tail -1)"
else
    fail "startup audit did not report the mismatch: $(grep -h 'pool audit' "$(debug_log)" | tail -3)"
fi
WARN="$(jpath "$(rpc 0 getinfo)" errors)"
if echo "$WARN" | grep -q "shielded pool balance does not match the chain"; then
    success "getinfo errors carries the warning: $WARN"
else
    fail "getinfo errors lacks the pool warning: '$WARN'"
fi
OUT="$(rpc 0 z_poolaudit)"
DIFF="$(jpath "$OUT" privacy_vnext.difference)"
if [ "$(jpath "$OUT" status)" = "mismatch" ] && [ "$(jpath "$OUT" privacy_vnext.status)" = "mismatch" ] && \
   [ "$(jpath "$OUT" shielded.status)" = "ok" ] && feq "${DIFF:-0}" "0.00012345"; then
    success "z_poolaudit reports mismatch with difference $DIFF"
else
    fail "z_poolaudit did not report the mismatch: $(echo "$OUT" | head -30)"
fi

stop_node 0 || { fail "node0 did not stop"; exit 1; }
start_node 0 || { fail "node0 did not restart"; exit 1; }
audit_ok "after removing the offset"

header "Results"
echo "Passed: $PASSED  Failed: $FAILED"
[ "$FAILED" -eq 0 ]
