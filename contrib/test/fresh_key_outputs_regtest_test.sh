#!/usr/bin/env bash
# Mined and sent outputs pay key hashes: every coinbase output is pubkeyhash, no
# proof-of-stake block appears past the DAG fork, receive addresses are fresh, and
# change never pays an input address.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
IV5_TEST_PORT_BASE="${IV5_TEST_PORT_BASE:-auto}"
export IV5_TEST_PORT_BASE
iv5_ports_init fresh_key_outputs_regtest_test
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-freshkey.XXXXXX")"
NODE_DIR="$TEST_DIR/node0"
PORT="$(iv5_port 0 29600)"
RPC="$(iv5_port 1 29601)"
IDNS="$(iv5_port 2 29602)"
DAG_FORK=11
TARGET=40

PASSED=0
FAILED=0
pass() { echo "[PASS] $*"; PASSED=$((PASSED + 1)); }
fail() { echo "[FAIL] $*"; FAILED=$((FAILED + 1)); }

rpc() { "$INNOVAD" -datadir="$NODE_DIR" -regtest -rpcuser=fk -rpcpassword=fkpass -rpcport="$RPC" "$@" 2>&1; }
height() { rpc getblockcount 2>/dev/null | tr -d '"[:space:]'; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

NODE_PID=""
cleanup() {
    rpc stop >/dev/null 2>&1 || true
    if [ -n "$NODE_PID" ]; then
        for _ in $(seq 1 120); do kill -0 "$NODE_PID" 2>/dev/null || break; sleep 1; done
    fi
    [ "${FK_KEEP_DIR:-0}" = "1" ] || rm -rf "$TEST_DIR"
}
trap cleanup EXIT

[ -x "$INNOVAD" ] || { fail "innovad not found at $INNOVAD"; exit 1; }
mkdir -p "$NODE_DIR"
cat > "$NODE_DIR/innova.conf" <<EOF
regtest=1
server=1
rpcuser=fk
rpcpassword=fkpass
rpcport=$RPC
port=$PORT
listen=0
idnsport=$IDNS
dnsseed=0
nofinalityvoting=1
EOF

"$INNOVAD" -datadir="$NODE_DIR" -regtest -daemon >/dev/null 2>&1
for _ in $(seq 1 90); do rpc getinfo >/dev/null 2>&1 && break; sleep 1; done
NODE_PID="$(cat "$NODE_DIR/regtest/innovad.pid" 2>/dev/null || cat "$NODE_DIR/innovad.pid" 2>/dev/null || true)"
rpc getinfo >/dev/null 2>&1 || { fail "node did not start"; exit 1; }
pass "node started"

rpc setgenerate true "$TARGET" >/dev/null 2>&1
for _ in $(seq 1 300); do
    h="$(height)"
    [ "${h:-0}" -ge "$TARGET" ] 2>/dev/null && break
    sleep 1
done
h="$(height)"
[ "${h:-0}" -ge "$TARGET" ] 2>/dev/null && pass "mined to $h" || { fail "stuck at height '$h'"; exit 1; }

BAD_TYPE=0; POS_POST_DAG=0; CB_ADDRS=""
for i in $(seq 1 "$TARGET"); do
    bh="$(rpc getblockhash "$i" | tr -d '"[:space:]')"
    blk="$(rpc getblock "$bh")"
    flags="$(echo "$blk" | json 'd.get("flags","")')"
    if [ "$i" -ge "$DAG_FORK" ] && echo "$flags" | grep -q "proof-of-stake"; then
        POS_POST_DAG=$((POS_POST_DAG + 1))
    fi
    cb="$(echo "$blk" | json 'd["tx"][0]')"
    types="$(rpc getrawtransaction "$cb" 1 | json '" ".join(o["scriptPubKey"]["type"] for o in d["vout"] if o["value"] > 0)')"
    for t in $types; do [ "$t" = "pubkeyhash" ] || BAD_TYPE=$((BAD_TYPE + 1)); done
    CB_ADDRS="$CB_ADDRS $(rpc getrawtransaction "$cb" 1 | json '" ".join(a for o in d["vout"] if o["value"] > 0 for a in o["scriptPubKey"].get("addresses",[]))')"
done
[ "$BAD_TYPE" -eq 0 ] && pass "every paying coinbase output is pubkeyhash" || fail "$BAD_TYPE coinbase outputs are not pubkeyhash"
[ "$POS_POST_DAG" -eq 0 ] && pass "no proof-of-stake block at or past the DAG fork" || fail "$POS_POST_DAG proof-of-stake blocks past the DAG fork"
NCB="$(echo $CB_ADDRS | wc -w)"; NCBU="$(echo $CB_ADDRS | tr ' ' '\n' | sort -u | wc -l)"
[ "$NCB" -eq "$NCBU" ] && pass "each coinbase pays a distinct key ($NCB)" || fail "coinbase key reuse: $NCBU unique of $NCB"

A1="$(rpc getnewaddress | tr -d '"[:space:]')"
A2="$(rpc getnewaddress | tr -d '"[:space:]')"
[ -n "$A1" ] && [ "$A1" != "$A2" ] && pass "getnewaddress returns fresh addresses" || fail "getnewaddress repeated '$A1'"

check_change() {
    local txid="$1" dest="$2" label="$3" raw in_addrs out
    raw="$(rpc getrawtransaction "$txid" 1)"
    in_addrs=""
    for pair in $(echo "$raw" | json '" ".join("%s:%d" % (i["txid"], i["vout"]) for i in d["vin"])'); do
        in_addrs="$in_addrs $(rpc getrawtransaction "${pair%%:*}" 1 | json "' '.join(d['vout'][${pair##*:}]['scriptPubKey'].get('addresses',[]))")"
    done
    out="$(echo "$raw" | json '" ".join("%s:%s" % (o["scriptPubKey"]["type"], ",".join(o["scriptPubKey"].get("addresses",[]))) for o in d["vout"] if o["value"] > 0)')"
    local nchange=0 bad=0
    for o in $out; do
        local t="${o%%:*}" a="${o#*:}"
        [ "$a" = "$dest" ] && continue
        nchange=$((nchange + 1))
        [ "$t" = "pubkeyhash" ] || bad=$((bad + 1))
        for ia in $in_addrs; do [ "$ia" = "$a" ] && bad=$((bad + 1)); done
    done
    if [ "$nchange" -ge 1 ] && [ "$bad" -eq 0 ]; then pass "$label: change is a fresh pubkeyhash address"
    else fail "$label: change outputs=$nchange bad=$bad (inputs:$in_addrs outputs:$out)"; fi
}

TX1="$(rpc sendtoaddress "$A1" 1.5 | tr -d '"[:space:]')"
[ ${#TX1} -eq 64 ] && check_change "$TX1" "$A1" "sendtoaddress" || fail "sendtoaddress failed: $TX1"

rpc setgenerate true 2 >/dev/null 2>&1
sleep 3
CONF="$(rpc gettransaction "$TX1" | json 'd.get("confirmations",0)')"
[ "${CONF:-0}" -ge 1 ] && pass "send confirmed and the chain validated it" || fail "send unconfirmed ($CONF)"

echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
