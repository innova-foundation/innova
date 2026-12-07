#!/usr/bin/env bash
# Mined and sent outputs pay key hashes: every coinbase output is pubkeyhash, no
# proof-of-stake block appears past the DAG fork, an HD wallet pays every coinbase to a
# fresh derived key, receive addresses are fresh, change never pays an input address, and
# a wallet restored from the phrase alone finds and spends every coinbase.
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
TARGET=160
GAP=50
PASS="fkwalletpass"

PASSED=0
FAILED=0
pass() { echo "[PASS] $*"; PASSED=$((PASSED + 1)); }
fail() { echo "[FAIL] $*"; FAILED=$((FAILED + 1)); }

rpc() { "$INNOVAD" -datadir="$NODE_DIR" -regtest -rpcuser=fk -rpcpassword=fkpass -rpcport="$RPC" "$@" 2>&1; }
height() { rpc getblockcount 2>/dev/null | tr -d '"[:space:]'; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

NODE_PID=""
start_node() {
    "$INNOVAD" -datadir="$NODE_DIR" -regtest -daemon "$@" >/dev/null 2>&1
    for _ in $(seq 1 120); do rpc getinfo >/dev/null 2>&1 && break; sleep 1; done
    NODE_PID="$(cat "$NODE_DIR/regtest/innovad.pid" 2>/dev/null || cat "$NODE_DIR/innovad.pid" 2>/dev/null || true)"
    rpc getinfo >/dev/null 2>&1
}
stop_node() {
    rpc stop >/dev/null 2>&1
    if [ -n "$NODE_PID" ]; then
        for _ in $(seq 1 120); do kill -0 "$NODE_PID" 2>/dev/null || break; sleep 1; done
    fi
    sleep 1
}
unlock() { rpc walletpassphrase "$PASS" 36000 >/dev/null 2>&1; }
encrypt_and_restart() {
    rpc encryptwallet "$PASS" >/dev/null 2>&1
    for _ in $(seq 1 120); do [ -n "$NODE_PID" ] && kill -0 "$NODE_PID" 2>/dev/null || break; sleep 1; done
    sleep 1
    start_node && unlock
}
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

start_node || { fail "node did not start"; exit 1; }
pass "node started"
encrypt_and_restart || { fail "node did not restart after encryptwallet"; exit 1; }
rpc z_createiv5seed >/dev/null 2>&1
ADOPT="$(rpc z_adoptphrase)"
PHRASE="$(rpc z_exportphrase | json 'd["phrase"]')"
[ "$(echo $PHRASE | wc -w | tr -d ' ')" -eq 24 ] && echo "$ADOPT" | grep -q phrase_covers_new_addresses \
    && pass "HD wallet with a 24-word phrase" || { fail "no phrase: $ADOPT"; exit 1; }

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
NCB="$(echo $CB_ADDRS | wc -w | tr -d ' ')"; NCBU="$(echo $CB_ADDRS | tr ' ' '\n' | sort -u | wc -l | tr -d ' ')"
[ "$NCB" -ge "$TARGET" ] && [ "$NCBU" -eq "$NCB" ] && pass "every coinbase pays a distinct key ($NCBU of $NCB)" || fail "coinbase keys: $NCBU unique of $NCB"
NHD=0
for a in $(echo $CB_ADDRS | tr ' ' '\n' | sort -u); do
    rpc validateaddress "$a" | grep -q '"ismine" *: *true' && NHD=$((NHD + 1))
done
[ "$NHD" -eq "$NCBU" ] && pass "every coinbase key is the wallet's" || fail "only $NHD of $NCBU coinbase keys are mine"
NBOOK="$(rpc getaddressesbyaccount "" | json 'len(d)')"
[ "${NBOOK:-999}" -lt 10 ] && pass "address book did not grow per block ($NBOOK)" || fail "address book holds $NBOOK entries"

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

rpc setgenerate true 20 >/dev/null 2>&1
for _ in $(seq 1 120); do [ "$(height)" -ge $((TARGET + 22)) ] 2>/dev/null && break; sleep 1; done
coinbases() { rpc listtransactions "*" 100000 | json '" ".join(sorted(set(t["txid"] for t in d if t.get("category") in ("generate","immature"))))'; }
utxos() { rpc listunspent 1 9999999 | json '" ".join(sorted("%s:%d" % (u["txid"], u["vout"]) for u in d))'; }
CB_BEFORE="$(coinbases)"; UTXO_BEFORE="$(utxos)"; BAL_BEFORE="$(rpc getbalance | tr -d '[:space:]')"
NCB_BEFORE="$(echo $CB_BEFORE | wc -w | tr -d ' ')"
H_BEFORE="$(height)"
stop_node

# Lose the wallet; keep the chain and the phrase.
rm -f "$NODE_DIR"/regtest/wallet.dat "$NODE_DIR"/wallet.dat "$NODE_DIR"/regtest/database/log.* "$NODE_DIR"/database/log.*
echo "transparentgaplimit=$GAP" >> "$NODE_DIR/innova.conf"
start_node || { fail "node did not start on a fresh wallet"; exit 1; }
[ "$(utxos)" = "" ] && pass "fresh wallet holds nothing" || fail "fresh wallet not empty"
encrypt_and_restart || { fail "no restart after encrypting the fresh wallet"; exit 1; }
IMP="$(rpc z_importphrase "$PHRASE" 0 false)"
LOOK="$(echo "$IMP" | json 'd.get("transparent_lookahead",0)')"
[ "${LOOK:-0}" -ge "$GAP" ] && pass "phrase import derives a look-ahead of $LOOK keys" || fail "import: $IMP"
# Restart with -rescan: the wallet starts locked, so the look-ahead cannot extend.
stop_node
start_node -rescan || { fail "no restart with -rescan"; exit 1; }
TGAP="$(rpc z_getshieldedinfo | json 'd.get("transparent_scan_gap_height",-1)')"
NCB_LOCKED="$(echo $(coinbases) | wc -w | tr -d ' ')"
[ "${TGAP:--1}" -ge 0 ] && pass "locked -rescan records a transparent scan gap at $TGAP ($NCB_LOCKED coinbases so far)" \
    || fail "locked -rescan recorded no transparent scan gap ($TGAP, $NCB_LOCKED coinbases)"
unlock
for _ in $(seq 1 300); do
    [ "$(rpc z_getshieldedinfo | json 'd.get("transparent_scan_gap_height",-1)')" = "-1" ] && break
    sleep 1
done
TGAP="$(rpc z_getshieldedinfo | json 'd.get("transparent_scan_gap_height",-1)')"
[ "$TGAP" = "-1" ] && pass "unlock rescans from the gap and closes it" || fail "gap still open after unlock ($TGAP)"
CB_AFTER="$(coinbases)"; UTXO_AFTER="$(utxos)"; BAL_AFTER="$(rpc getbalance | tr -d '[:space:]')"
NCB_AFTER="$(echo $CB_AFTER | wc -w | tr -d ' ')"
[ "$NCB_BEFORE" -ge "$TARGET" ] && [ "$CB_AFTER" = "$CB_BEFORE" ] \
    && pass "phrase restore finds every coinbase after unlock ($NCB_AFTER of $NCB_BEFORE, gap limit $GAP)" \
    || fail "phrase restore found $NCB_AFTER of $NCB_BEFORE coinbases"
[ -n "$UTXO_BEFORE" ] && [ "$UTXO_AFTER" = "$UTXO_BEFORE" ] && [ "$BAL_AFTER" = "$BAL_BEFORE" ] \
    && pass "restored unspent set and balance match ($BAL_AFTER)" \
    || fail "restored balance $BAL_AFTER vs $BAL_BEFORE, utxos $(echo $UTXO_AFTER | wc -w) vs $(echo $UTXO_BEFORE | wc -w)"

NOTMINE=0
for u in $(rpc listunspent 1 9999999 | json '" ".join(str(u.get("spendable", True)) for u in d)'); do
    [ "$u" = "True" ] || NOTMINE=$((NOTMINE + 1))
done
[ "$NOTMINE" -eq 0 ] && pass "every restored output is spendable" || fail "$NOTMINE restored outputs not spendable"
SWEEP_TO="$(rpc getnewaddress | tr -d '"[:space:]')"
echo "$CB_ADDRS $A1" | tr ' ' '\n' | grep -qx "$SWEEP_TO" && fail "restored wallet issued a used key as a new address" \
    || pass "restored wallet issues a never-used address"
SPEND="$(python3 -c "print('%.8f' % (float('$BAL_AFTER') - 10))")"
TX2="$(rpc sendtoaddress "$SWEEP_TO" "$SPEND" | tr -d '"[:space:]')"
rpc setgenerate true 2 >/dev/null 2>&1
for _ in $(seq 1 60); do [ "$(height)" -ge $((H_BEFORE + 2)) ] 2>/dev/null && break; sleep 1; done
NIN="$(rpc getrawtransaction "$TX2" 1 2>/dev/null | json 'len(d["vin"])' 2>/dev/null)"
CONF2="$(rpc gettransaction "$TX2" 2>/dev/null | json 'd.get("confirmations",0)' 2>/dev/null)"
[ ${#TX2} -eq 64 ] && [ "${CONF2:-0}" -ge 1 ] && pass "restored wallet spent $SPEND from $NIN restored inputs and it confirmed" \
    || fail "restored spend failed: $TX2 (conf ${CONF2:-0})"

echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
