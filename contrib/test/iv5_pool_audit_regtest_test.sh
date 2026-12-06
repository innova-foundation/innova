#!/bin/bash
# Copyright (c) 2026 The Innova developers
# Pool value audit: value is shielded and moved inside the IV5 pool, and z_poolaudit
# recomputes the recorded balances from the chain, across a reorg and a restart.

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
NODE_DIR="$TEST_DIR/node0"
PORT="$(iv5_port 0 29480)"
RPC="$(iv5_port 1 29481)"
IDNS="$(iv5_port 2 29482)"
RPCUSER="iv5pa"
RPCPASS="iv5papass"
WALLETPASS="iv5pawallet"

BOUNDARY_B=311
FEE_NOTE=340
SEED_HEIGHT=250

PASSED=0
FAILED=0

log()     { echo -e "${BLUE}[TEST]${NC} $*"; }
success() { echo -e "${GREEN}[PASS]${NC} $*"; PASSED=$((PASSED + 1)); }
fail()    { echo -e "${RED}[FAIL]${NC} $*"; FAILED=$((FAILED + 1)); }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
header()  { echo -e "\n${CYAN}========================================${NC}"; echo -e "${CYAN}  $*${NC}"; echo -e "${CYAN}========================================${NC}"; }

rpc() { "$INNOVAD" -datadir="$NODE_DIR" -regtest -rpcuser=$RPCUSER \
        -rpcpassword=$RPCPASS -rpcport=$RPC "$@" 2>&1; }

height() { rpc getblockcount 2>/dev/null | tr -d '"[:space:]'; }
is_int() { echo "$1" | grep -qE '^[0-9]+$'; }
jstr()   { echo "$1" | sed -n "s/.*\"$2\" *: *\"\([^\"]*\)\".*/\1/p" | head -1; }
block_hash() { rpc getblockhash "$1" 2>/dev/null | tr -d '"[:space:]'; }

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

gt0() { [ "$(python3 -c "print(1 if float('${1:-0}') > 0 else 0)" 2>/dev/null)" = "1" ]; }

debug_log() { echo "$NODE_DIR/regtest/debug.log"; }

start_node() {
    "$INNOVAD" -datadir="$NODE_DIR" -regtest -daemon "$@" >/dev/null 2>&1
    for _ in $(seq 1 90); do
        rpc getinfo >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

stop_node() {
    rpc stop >/dev/null 2>&1 || true
    for _ in $(seq 1 180); do
        pgrep -f -- "-datadir=$NODE_DIR -regtest -daemon" >/dev/null 2>&1 || return 0
        sleep 1
    done
    return 1
}

mine_to_exact() {
    local target="$1" h last=-1 idle=0
    h="$(height)"
    is_int "$h" || return 1
    [ "$h" -eq "$target" ] && return 0
    [ "$h" -gt "$target" ] && return 1
    rpc setgenerate true $(( target - h )) >/dev/null 2>&1
    for _ in $(seq 1 300); do
        sleep 2
        h="$(height)"
        is_int "$h" || continue
        [ "$h" -ge "$target" ] && break
        if [ "$h" = "$last" ]; then
            idle=$(( idle + 1 ))
            [ "$idle" -ge 5 ] && { rpc setgenerate true $(( target - h )) >/dev/null 2>&1; idle=0; }
        else
            idle=0; last="$h"
        fi
    done
    [ "$(height)" -eq "$target" ]
}

# Runs z_poolaudit and checks both pools agree with their records.
audit_ok() {
    local label="$1" out st sst vst
    out="$(rpc z_poolaudit)"
    st="$(jpath "$out" status)"
    sst="$(jpath "$out" shielded.status)"
    vst="$(jpath "$out" privacy_vnext.status)"
    AUDIT="$out"
    if [ "$st" = "ok" ] && [ "$sst" = "ok" ] && [ "$vst" = "ok" ] && \
       [ "$(jpath "$out" height)" = "$(height)" ]; then
        success "$label: audit ok at $(jpath "$out" height) (iv5 recorded $(jpath "$out" privacy_vnext.recorded), deposits $(jpath "$out" privacy_vnext.deposits), releases $(jpath "$out" privacy_vnext.releases))"
    else
        fail "$label: audit status=$st shielded=$sst iv5=$vst: $(echo "$out" | head -30)"
    fi
}

cleanup() {
    stop_node || true
    rm -rf "$TEST_DIR"
}
trap cleanup EXIT

header "Pool value audit"

rm -rf "$TEST_DIR"; mkdir -p "$NODE_DIR"
cat > "$NODE_DIR/innova.conf" <<CONF
regtest=1
server=1
rpcuser=$RPCUSER
rpcpassword=$RPCPASS
rpcport=$RPC
port=$PORT
listen=1
idnsport=$IDNS
dnsseed=0
stakingmode=0
nofinalityvoting=1
maxconnections=125
regtestboundaryb=$BOUNDARY_B
regtestiv5rehearsal=1
regtestiv5feenote=$FEE_NOTE
CONF

start_node || { fail "node did not start"; exit 1; }

# ============================================================
header "1. Before Boundary B: the IV5 pool has no record"
# ============================================================
mine_to_exact 20 || { fail "could not mine to 20"; exit 1; }
audit_ok "pre-IV5"
if [ "$(jpath "$AUDIT" privacy_vnext.active)" = "False" ] && [ -z "$(jpath "$AUDIT" privacy_vnext.recorded)" ]; then
    success "IV5 pool inactive with no record"
else
    fail "unexpected IV5 pool state before Boundary B: $(jpath "$AUDIT" privacy_vnext)"
fi

# ============================================================
header "2. Shielding deposits into the IV5 pool"
# ============================================================
mine_to_exact "$SEED_HEIGHT" || { fail "could not mine to $SEED_HEIGHT"; exit 1; }
rpc encryptwallet "$WALLETPASS" >/dev/null 2>&1
for _ in $(seq 1 60); do
    pgrep -f -- "-datadir=$NODE_DIR -regtest -daemon" >/dev/null 2>&1 || break
    sleep 1
done
start_node || { fail "node did not restart after encrypting the wallet"; exit 1; }
rpc walletpassphrase "$WALLETPASS" 3600 >/dev/null 2>&1
SEED="$(rpc z_createiv5seed)"
echo "$SEED" | grep -q '"created"' || { fail "z_createiv5seed failed: $(echo "$SEED" | head -2)"; exit 1; }

mine_to_exact "$BOUNDARY_B" || { fail "could not mine to $BOUNDARY_B"; exit 1; }
SH="$(rpc z_shieldall)"
SH_TXID="$(jstr "$SH" txid)"
[ ${#SH_TXID} -eq 64 ] || { fail "z_shieldall failed: $(echo "$SH" | head -3)"; exit 1; }
mine_to_exact $(( BOUNDARY_B + 1 )) || { fail "could not mine the shield"; exit 1; }
audit_ok "after the first shield"
gt0 "$(jpath "$AUDIT" privacy_vnext.deposits)" && success "the shield is counted as a deposit" \
    || fail "no deposit recomputed after a confirmed shield"

# ============================================================
header "3. Past the fee-note fork: fee notes and a transfer"
# ============================================================
mine_to_exact $(( FEE_NOTE + 2 )) || { fail "could not mine past $FEE_NOTE"; exit 1; }
SH2_TXID="$(jstr "$(rpc z_shieldall)" txid)"
[ ${#SH2_TXID} -eq 64 ] || warn "no second shield (no mature transparent coins)"
mine_to_exact $(( $(height) + 1 ))

Z_ADDR="$(jstr "$(rpc z_getnewiv5address)" address)"
[ ${#Z_ADDR} -lt 20 ] && Z_ADDR="$(rpc z_getnewiv5address 2>/dev/null | tr -d '"[:space:]')"
XF="$(rpc z_iv5transfer "$Z_ADDR" 1)"
XF_TXID="$(jstr "$XF" txid)"
if [ ${#XF_TXID} -eq 64 ]; then
    mine_to_exact $(( $(height) + 1 ))
    log "transfer ${XF_TXID:0:16} confirmed"
else
    warn "transfer not built on a single node: $(echo "$XF" | head -1)"
fi
mine_to_exact $(( $(height) + 2 ))
audit_ok "after fee notes"
if gt0 "$(jpath "$AUDIT" privacy_vnext.releases)"; then
    success "releases recomputed: $(jpath "$AUDIT" privacy_vnext.releases)"
elif [ ${#XF_TXID} -eq 64 ]; then
    fail "a confirmed transfer released no value from the pool"
else
    warn "no release on this chain"
fi

# ============================================================
header "4. A reorg across the shield"
# ============================================================
TIP_H="$(height)"
R_HASH="$(block_hash $(( BOUNDARY_B + 1 )))"
rpc invalidateblock "$R_HASH" >/dev/null 2>&1
for _ in $(seq 1 30); do [ "$(height)" = "$BOUNDARY_B" ] && break; sleep 1; done
audit_ok "after disconnecting to $BOUNDARY_B"
rpc reconsiderblock "$R_HASH" >/dev/null 2>&1
for _ in $(seq 1 60); do [ "$(height)" -ge "$TIP_H" ] && break; sleep 1; done
audit_ok "after reconnecting to $(height)"

# ============================================================
header "5. The startup audit"
# ============================================================
stop_node || { fail "node did not stop"; exit 1; }
: > "$(debug_log)"
start_node || { fail "node did not restart"; exit 1; }
for _ in $(seq 1 60); do grep -q "pool audit: \(ok\|MISMATCH\)" "$(debug_log)" && break; sleep 1; done
if grep -q "pool audit: ok at height" "$(debug_log)"; then
    success "startup audit: $(grep -h 'pool audit: ok' "$(debug_log)" | tail -1)"
else
    fail "startup audit did not report ok: $(grep -h 'pool audit' "$(debug_log)" | tail -3)"
fi
WARN="$(jpath "$(rpc getinfo)" errors)"
if echo "$WARN" | grep -qi "pool"; then fail "a warning is raised on a matching pool: $WARN"; else success "no pool warning raised"; fi

stop_node || { fail "node did not stop"; exit 1; }
: > "$(debug_log)"
start_node -poolaudit=0 || { fail "node did not restart with -poolaudit=0"; exit 1; }
sleep 10
if grep -q "pool audit:" "$(debug_log)"; then
    fail "-poolaudit=0 still ran the startup audit"
else
    success "-poolaudit=0 skips the startup audit"
fi
audit_ok "RPC with the startup audit off"

header "Results"
echo "Passed: $PASSED  Failed: $FAILED"
[ "$FAILED" -eq 0 ]
