#!/bin/bash
# Copyright (c) 2026 The Innova developers
# Distributed under the MIT/X11 software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# A syncing node with batched index commits is sent SIGTERM repeatedly mid-sync. Each stop must
# run the shutdown steps in order and exit in bounded time; each restart must open at or above
# the height it stopped at with every block readable, no repair and no reindex.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init shutdown_term_sync_test || exit 1

INNOVA_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$INNOVA_ROOT/src/innovad}"
TEST_DIR="$(iv5_test_dir "${TERM_SYNC_TEST_DIR:-/tmp/innova_term_sync_$$}")"
BASE_PORT="$(iv5_port 0 27950)"
BASE_RPC="$(iv5_port 16 27970)"
BASE_IDNS="$(iv5_port 32 27990)"
RPCUSER=termsync
RPCPASS=termsyncpass
NUM_NODES=2
HEIGHT="${TERM_SYNC_HEIGHT:-3000}"
STOPS="${TERM_SYNC_COUNT:-8}"
BATCH="${TERM_SYNC_BATCH:-200}"
MAX_WAIT="${TERM_SYNC_MAX_WAIT:-0.5}"
STOP_TIMEOUT="${TERM_SYNC_STOP_TIMEOUT:-120}"
CONVERGE_TIMEOUT="${TERM_SYNC_TIMEOUT:-900}"

RED='\033[0;31m'; GREEN='\033[0;32m'; BLUE='\033[0;34m'; CYAN='\033[0;36m'; NC='\033[0m'
PASSED=0; FAILED=0
log()     { echo -e "${BLUE}[TEST]${NC} $*"; }
success() { echo -e "${GREEN}[PASS]${NC} $*"; PASSED=$((PASSED + 1)); }
fail()    { echo -e "${RED}[FAIL]${NC} $*"; FAILED=$((FAILED + 1)); }
header()  { echo -e "\n${CYAN}== $* ==${NC}"; }

node_dir()  { echo "$TEST_DIR/node$1"; }
node_port() { echo $((BASE_PORT + $1)); }
node_rpc()  { echo $((BASE_RPC + $1)); }
node_idns() { echo $((BASE_IDNS + $1)); }
node_argv() { echo "-datadir=$(node_dir "$1") -regtest -daemon"; }

rpc() {
    local node="$1"; shift
    "$INNOVAD" -datadir="$(node_dir "$node")" -regtest -rpcuser="$RPCUSER" \
        -rpcpassword="$RPCPASS" -rpcport="$(node_rpc "$node")" "$@" 2>/dev/null
}
is_int()    { echo "$1" | grep -qE '^-?[0-9]+$'; }
height()    { rpc "$1" getblockcount | tr -d '"[:space:]'; }
best_hash() { rpc "$1" getbestblockhash | tr -d '"[:space:]'; }
peer_count() {
    rpc "$1" getpeerinfo | python3 -c 'import json,sys
try: print(len(json.load(sys.stdin)))
except Exception: print(-1)'
}
orphans() {
    rpc "$1" getinfo | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("orphanblocks", -1))
except Exception: print(-1)'
}
debug_log() { find "$(node_dir "$1")" -name debug.log 2>/dev/null | head -1; }
log_lines() { local f; f="$(debug_log "$1")"; if [ -n "$f" ]; then wc -l < "$f" | tr -d ' '; else echo 0; fi; }
# Lines matching a pattern in node's debug.log after line FROM.
count_since() {
    local f; f="$(debug_log "$1")"
    [ -n "$f" ] || { echo 0; return; }
    tail -n +"$(( $2 + 1 ))" "$f" | grep -c -- "$3"
}

# write_conf <node> <listen 0|1> [connect-target-node]
write_conf() {
    local node="$1" listen="$2" target="${3:-}" dir; dir="$(node_dir "$node")"
    mkdir -p "$dir"
    {
        echo "regtest=1"
        echo "server=1"
        echo "rpcuser=$RPCUSER"
        echo "rpcpassword=$RPCPASS"
        echo "rpcport=$(node_rpc "$node")"
        echo "port=$(node_port "$node")"
        echo "bind=127.0.0.1"
        echo "listen=$listen"
        echo "dnsseed=0"
        echo "nobootstrap=1"
        echo "nosmsg=1"
        echo "upnp=0"
        echo "listenonion=0"
        echo "idnsport=$(node_idns "$node")"
        echo "staking=0"
        echo "stakingmode=0"
        echo "nofinalityvoting=1"
        echo "debug=1"
        [ "$node" = "0" ] && { echo "ibdbatchalways=1"; echo "ibdbatchsize=$BATCH"; }
        if [ -n "$target" ]; then
            echo "connect=127.0.0.1:$(node_port "$target")"
        else
            # A -connect target nothing listens on: the node dials nowhere.
            echo "connect=127.0.0.1:$(node_port 3)"
        fi
    } > "$dir/innova.conf"
}

start_node() {
    # shellcheck disable=SC2046
    "$INNOVAD" $(node_argv "$1") >/dev/null 2>&1
    for _ in $(seq 1 300); do
        rpc "$1" getblockcount >/dev/null && return 0
        sleep 1
    done
    return 1
}

stop_node() {
    rpc "$1" setgenerate false 0 >/dev/null || true
    rpc "$1" stop >/dev/null || true
    local pid; pid="$(cat "$(node_dir "$1")/regtest/innovad.pid" 2>/dev/null)"
    [ -n "$pid" ] || return 0
    for _ in $(seq 1 120); do
        kill -0 "$pid" 2>/dev/null || return 0
        sleep 1
    done
    return 1
}

cleanup() {
    local n
    for ((n=0; n<NUM_NODES; n++)); do stop_node "$n" >/dev/null 2>&1; done
    echo
    echo "passed: $PASSED  failed: $FAILED"
    if [ "$FAILED" -eq 0 ] && [ "${KEEP_DIR:-0}" != "1" ]; then
        rm -rf "$TEST_DIR"
    else
        echo "kept $TEST_DIR"
    fi
    iv5_ports_release
}
trap cleanup EXIT

# Mine on NODE until TARGET, re-arming the generator if it stops short.
mine_to() {
    local node="$1" target="$2" h last stall=0
    h="$(height "$node")"; is_int "$h" || return 1
    [ "$h" -ge "$target" ] && return 0
    last="$h"
    rpc "$node" setgenerate true $((target - h)) >/dev/null
    while :; do
        sleep 1
        h="$(height "$node")"
        if is_int "$h" && [ "$h" -ge "$target" ]; then
            rpc "$node" setgenerate false 0 >/dev/null
            return 0
        fi
        if [ "$h" = "$last" ]; then
            stall=$((stall + 1))
            [ "$stall" -ge 60 ] && { rpc "$node" setgenerate false 0 >/dev/null; return 1; }
            [ $((stall % 10)) -eq 0 ] && is_int "$h" && rpc "$node" setgenerate true $((target - h)) >/dev/null
        else
            stall=0; last="$h"
        fi
    done
}

supply() {
    rpc "$1" getinfo | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("moneysupply", -1))
except Exception: print(-1)'
}

# Line number of the first match after line FROM, or 0.
line_since() {
    local f n; f="$(debug_log "$1")"
    [ -n "$f" ] || { echo 0; return; }
    n="$(tail -n +"$(( $2 + 1 ))" "$f" | grep -n -m1 -- "$3" | cut -d: -f1)"
    echo "${n:-0}"
}

header "SIGTERM mid-sync stops cleanly ($STOPS stops, batch $BATCH, $HEIGHT blocks)"
[ -x "$INNOVAD" ] || { fail "innovad not found at $INNOVAD"; exit 1; }
iv5_require_free_ports "$(node_port 0)" "$(node_port 1)" "$(node_port 3)" \
    "$(node_rpc 0)" "$(node_rpc 1)" "$(node_idns 0)" "$(node_idns 1)" || exit 1
rm -rf "$TEST_DIR"; mkdir -p "$TEST_DIR"

write_conf 1 1
# A pre-mined regtest chain saves the mining time: its regtest/ directory becomes node1's.
if [ -n "${TERM_SYNC_SOURCE:-}" ]; then
    cp -a "$TERM_SYNC_SOURCE/regtest" "$(node_dir 1)/" || { fail "cannot copy $TERM_SYNC_SOURCE"; exit 1; }
    rm -f "$(node_dir 1)/regtest/innovad.pid" "$(node_dir 1)/regtest/peers.dat"
fi
start_node 1 || { fail "node1 did not start"; exit 1; }
mine_to 1 "$HEIGHT" || { fail "node1 could not mine $HEIGHT blocks"; exit 1; }
TIP="$(best_hash 1)"; SUPPLY="$(supply 1)"
success "node1 mined to $(height 1)"

write_conf 0 0 1
T0=$(date +%s)
start_node 0 || { fail "node0 did not start"; exit 1; }
K=0; MIDSYNC=0; SLOWEST=0
BAD_EXIT=0; BAD_STEPS=0; BAD_ORDER=0; BAD_THREADS=0; BAD_PID=0; BAD_HEIGHT=0; BAD_TIP=0
while [ "$K" -lt "$STOPS" ]; do
    sleep "$(python3 -c "import random; print(round(random.uniform(0.05, $MAX_WAIT), 2))")"
    H="$(height 0)"
    [ "$(best_hash 0)" = "$TIP" ] && break
    PIDFILE="$(node_dir 0)/regtest/innovad.pid"
    PID="$(cat "$PIDFILE" 2>/dev/null)"
    FROM="$(log_lines 0)"
    T1="$(python3 -c 'import time; print(time.time())')"
    [ -n "$PID" ] && kill -TERM "$PID" 2>/dev/null || { fail "no live node0 to stop at height $H"; exit 1; }
    EXITED=0
    for _ in $(seq 1 $((STOP_TIMEOUT * 5))); do kill -0 "$PID" 2>/dev/null || { EXITED=1; break; }; sleep 0.2; done
    MS="$(python3 -c "import time; print(int((time.time() - $T1) * 1000))")"
    [ "$MS" -gt "$SLOWEST" ] && SLOWEST="$MS"
    K=$((K + 1))
    log "stop $K at height $H took $MS ms"
    if [ "$EXITED" -ne 1 ]; then
        BAD_EXIT=$((BAD_EXIT + 1))
        kill -9 "$PID" 2>/dev/null; sleep 1
    else
        L_NET="$(line_since 0 "$FROM" "Shutdown : network threads ")"
        L_VAL="$(line_since 0 "$FROM" "Shutdown : validation ")"
        L_BLK="$(line_since 0 "$FROM" "Shutdown : block files ")"
        L_IDX="$(line_since 0 "$FROM" "Shutdown : block index ")"
        L_WAL="$(line_since 0 "$FROM" "Shutdown : wallet and databases ")"
        L_END="$(line_since 0 "$FROM" "Shutdown : complete in ")"
        if [ "$L_NET" -eq 0 ] || [ "$L_VAL" -eq 0 ] || [ "$L_BLK" -eq 0 ] || [ "$L_IDX" -eq 0 ] ||
           [ "$L_WAL" -eq 0 ] || [ "$L_END" -eq 0 ]; then
            BAD_STEPS=$((BAD_STEPS + 1))
        elif ! { [ "$L_NET" -lt "$L_VAL" ] && [ "$L_VAL" -lt "$L_BLK" ] && [ "$L_BLK" -lt "$L_IDX" ] &&
                 [ "$L_IDX" -lt "$L_WAL" ] && [ "$L_WAL" -lt "$L_END" ]; }; then
            BAD_ORDER=$((BAD_ORDER + 1))
        fi
        [ "$(count_since 0 "$FROM" "StopNode() : not exited after")" -eq 0 ] || BAD_THREADS=$((BAD_THREADS + 1))
        [ "$(count_since 0 "$FROM" "could not be synced")" -eq 0 ] || BAD_STEPS=$((BAD_STEPS + 1))
        [ ! -e "$PIDFILE" ] || BAD_PID=$((BAD_PID + 1))
    fi
    start_node 0 || { fail "node0 did not restart after stop $K"; exit 1; }
    H2="$(height 0)"
    if is_int "$H" && is_int "$H2" && [ "$H2" -lt "$HEIGHT" ]; then MIDSYNC=$((MIDSYNC + 1)); fi
    # A clean stop loses nothing: the restart opens at or above the last height seen.
    if ! is_int "$H" || ! is_int "$H2" || [ "$H2" -lt "$H" ]; then
        BAD_HEIGHT=$((BAD_HEIGHT + 1)); log "restart after stop $K opened at $H2, below $H"
    fi
    BH="$(best_hash 0)"
    OUT="$("$INNOVAD" -datadir="$(node_dir 0)" -regtest getblock "$BH" 2>&1)"
    if ! echo "$OUT" | grep -q "\"height\""; then
        BAD_TIP=$((BAD_TIP + 1)); log "restart after stop $K: getblock '$BH' returned: ${OUT:0:300}"
    fi
done
log "$K stops, $MIDSYNC with the restart still below $HEIGHT"

[ "$MIDSYNC" -ge 1 ] && success "$MIDSYNC of $K stops landed mid-sync" \
    || fail "no stop landed mid-sync; lower TERM_SYNC_MAX_WAIT or raise TERM_SYNC_HEIGHT"
[ "$BAD_EXIT" -eq 0 ] && success "every stop exited within ${STOP_TIMEOUT}s (slowest $SLOWEST ms)" \
    || fail "$BAD_EXIT stops did not exit within ${STOP_TIMEOUT}s"
[ "$BAD_STEPS" -eq 0 ] && success "every stop logged each shutdown step" \
    || fail "$BAD_STEPS stops missed a step line or reported a failed sync"
[ "$BAD_ORDER" -eq 0 ] && success "steps ran network, validation, block files, index, wallet" \
    || fail "$BAD_ORDER stops ran the steps out of order"
[ "$BAD_THREADS" -eq 0 ] && success "no stop left a thread running" \
    || fail "$BAD_THREADS stops left threads: $(grep -h "StopNode() : not exited after" "$(debug_log 0)" | head -3)"
[ "$BAD_PID" -eq 0 ] && success "every stop removed its pid file" || fail "$BAD_PID stops left a pid file"
[ "$BAD_HEIGHT" -eq 0 ] && success "every restart opened at or above the height it stopped at" \
    || fail "$BAD_HEIGHT restarts opened below the height they stopped at"
[ "$BAD_TIP" -eq 0 ] && success "the tip block was readable after every restart" \
    || fail "$BAD_TIP restarts could not read their tip block"

CONVERGED=0
for ((i=0; i<CONVERGE_TIMEOUT; i++)); do
    [ "$(best_hash 0)" = "$TIP" ] && { CONVERGED=1; break; }
    sleep 1
done
echo "METRIC stops=$K midsync=$MIDSYNC slowest_stop_ms=$SLOWEST converged=$CONVERGED seconds=$(( $(date +%s) - T0 )) node0=$(height 0) node1=$(height 1)"
[ "$CONVERGED" -eq 1 ] && success "node0 on node1's tip after $K stops" \
    || fail "node0 at $(height 0), node1 at $(height 1)"
[ "$(supply 0)" = "$SUPPLY" ] && success "money supply matches ($SUPPLY)" \
    || fail "money supply $(supply 0) vs $SUPPLY"
REPAIR="$(grep -c -- "has no data on disk\|Block data repair mode" "$(debug_log 0)")"
[ "$REPAIR" -eq 0 ] && success "no restart found block data missing" \
    || fail "$REPAIR log lines report missing block data"
REINDEX="$(grep -c -- "-reindex\|reindex required\|Corrupted block database" "$(debug_log 0)")"
[ "$REINDEX" -eq 0 ] && success "no restart asked for a reindex" \
    || fail "$REINDEX log lines ask for a reindex"

exit $(( FAILED > 0 ? 1 : 0 ))
