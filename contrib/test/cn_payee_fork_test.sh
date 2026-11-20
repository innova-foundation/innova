#!/usr/bin/env bash
# Visible and shielded CN payees across activation, restart and chain replay.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init cn_payee_fork_test
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_INNOVA="${TEST_INNOVA:-$ROOT/src/test_innova}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-cn-payee.XXXXXX")"
P2P_BASE="$(iv5_port 0 28900)"
RPC_BASE="$(iv5_port 16 28920)"
IDNS_BASE="$(iv5_port 32 8890)"
FORK=6000
WALLETPASS=cn-shielded-test

rpc() { local n="$1"; shift; "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -rpcport="$((RPC_BASE+n))" "$@"; }
field() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
height() { rpc "$1" getblockcount; }
best() { rpc "$1" getbestblockhash | tr -d '"[:space:]'; }
hash_at() { rpc "$1" getblockhash "$2" | tr -d '"[:space:]'; }
start() {
    local n="$1"; shift
    "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -daemon "$@" >/dev/null
    for ((j=0; j<120; j++)); do rpc "$n" getinfo >/dev/null 2>&1 && return; sleep 1; done
    echo "node$n did not start" >&2; return 1
}
stop() {
    local n="$1"
    rpc "$n" stop >/dev/null 2>&1 || true
    for ((j=0; j<120; j++)); do
        if ! rpc "$n" getinfo >/dev/null 2>&1; then
            # The RPC listener closes before the database does.
            if ! pgrep -f -- "-datadir=$TEST_DIR/node$n -daemon" >/dev/null; then return; fi
        fi
        sleep 1
    done
    return 1
}
cleanup() {
    for n in 0 1 2; do stop "$n" || true; done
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
    echo "node$n failed to reach $target" >&2; return 1
}
connect() { rpc "$1" addnode "127.0.0.1:$((P2P_BASE+$2))" onetry >/dev/null; }
sync_pair() {
    connect "$1" "$2"
    for ((k=0; k<600; k++)); do
        if [ "$(best "$1")" = "$(best "$2")" ]; then return; fi
        sleep 1
    done
    echo "nodes $1/$2 failed to converge" >&2; return 1
}
template() { rpc "$1" getblocktemplate; }
assert_amount() { test "$(template "$1" | field payee_amount)" = "$2"; }

state_hash() { rpc "$1" collateralnode statusshielded | field state_hash; }
assert_states() {
    sync_pair 1 0
    sync_pair 2 0
    test "$(state_hash 0)" = "$(state_hash 1)"
    test "$(state_hash 0)" = "$(state_hash 2)"
}
unlock() { rpc "$1" walletpassphrase "$WALLETPASS" 1000000 >/dev/null; }
live() {
    rpc "$1" collateralnode statusshielded "$SHIELDED_K" | python3 -c '
import json,sys
r=json.load(sys.stdin)["registrations"]
print(any(x["live"] for x in r))'
}
assert_merged_attestation() {
    local block="$1" actual
    actual="$(rpc 0 collateralnode statusshielded "$SHIELDED_K" | python3 -c '
import json,sys
r=json.load(sys.stdin)["registrations"]
assert len(r)==1 and r[0]["key_image"]==sys.argv[1] and r[0]["live"]
assert r[0]["chain"]["attested"]
print(r[0]["chain"]["attestation_txid"])
' "$SHIELDED_K")"
    rpc 0 getblock "$block" | python3 -c '
import json,sys
assert sys.argv[1] in json.load(sys.stdin)["mergesetacceptedtx"]
' "$actual"
}
assert_unattested() {
    rpc "$1" collateralnode statusshielded "$SHIELDED_K" | python3 -c '
import json,sys
for r in json.load(sys.stdin)["registrations"]:
    assert r["key_image"]==sys.argv[1]
    assert not r["live"] and not r["chain"]["attested"] and not r["chain"]["spent"]
' "$SHIELDED_K"
}
conflict_fixture() {
    CN_CONFLICT_BLOCK_INPUT="$1" CN_CONFLICT_SPEND_INPUT="$2" CN_CONFLICT_BLOCK_OUTPUT="$3" \
        "$TEST_INNOVA" --run_test=cn_payee_tests/cn_conflict_block_fixture --log_level=error
}
roundtrip() {
    local block="$1" before
    before="$(state_hash 0)"
    for n in 0 1 2; do rpc "$n" invalidateblock "$block" >/dev/null; done
    assert_states
    test "$(live 0)" = "$2"
    for n in 0 1 2; do rpc "$n" reconsiderblock "$block" >/dev/null; done
    assert_states
    test "$(state_hash 0)" = "$before"
}

test -x "$INNOVAD"
test -x "$TEST_INNOVA"
for n in 0 1 2; do
    mkdir -p "$TEST_DIR/node$n"
    cat > "$TEST_DIR/node$n/innova.conf" <<EOF
regtest=1
server=1
rpcuser=cnpayee
rpcpassword=cnpayeetest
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
dandelion=1
nofinalityvoting=1
regtestboundaryb=311
regtestiv5rehearsal=1
regtestmergeset=311
regtestcnpayee=$FORK
EOF
done

start 0
mine_to 0 310
if rpc 0 collateralnode registershielded > "$TEST_DIR/early-result" 2>&1; then exit 1; fi
grep -q 'shielded CN registration has not activated' "$TEST_DIR/early-result"
test "$(rpc 0 getforkinfo | field mergeset_active)" = False
mine_to 0 311
test "$(rpc 0 getforkinfo | field mergeset_active)" = True
rpc 0 encryptwallet "$WALLETPASS" >/dev/null
stop 0
start 0
unlock 0
rpc 0 z_createiv5seed >/dev/null
SEED="$(rpc 0 z_exportiv5seed | field seed)"
ZADDR="$(rpc 0 z_getnewiv5address | field address)"
mine_to 0 2000
POOL_ADDR="$(rpc 0 getnewaddress | tr -d '\"[:space:]')"
rpc 0 sendtoaddress "$POOL_ADDR" 60001 >/dev/null
mine_to 0 2002
rpc 0 z_shieldall "$POOL_ADDR" >/dev/null
mine_to 0 3000
# The shield is inside a deep anchor by now. Hold the carved output at creation.
rpc 0 z_iv5transfer "$ZADDR" 25000 7 true >/dev/null
mine_to 0 "$((FORK-250))"
assert_amount 0 0
start 1
sync_pair 1 0
PRE_ADDRESS="$(rpc 1 getnewaddress | tr -d '\"[:space:]')"
PRE_TXID="$(rpc 0 sendtoaddress "$PRE_ADDRESS" 25000 | tr -d '\"[:space:]')"
BAD_FUND_ADDRESS="$(rpc 0 getnewaddress | tr -d '\"[:space:]')"
BAD_FUND_TXID="$(rpc 0 sendtoaddress "$BAD_FUND_ADDRESS" 1 | tr -d '\"[:space:]')"
mine_to 0 "$((FORK-230))"
sync_pair 1 0
PRE_VOUT="$(rpc 0 getrawtransaction "$PRE_TXID" 1 | python3 -c 'import json,sys; print(next(o["n"] for o in json.load(sys.stdin)["vout"] if o["value"] == 25000))')"
PRE_KEY="$(rpc 1 collateralnode genkey | tr -d '\"[:space:]')"
stop 1
printf 'early 127.0.0.1:14539 %s %s %s\n' "$PRE_KEY" "$PRE_TXID" "$PRE_VOUT" > "$TEST_DIR/node1/collateralnode.conf"
start 1
sync_pair 1 0
STATUS="$(rpc 1 collateralnode registration-status early)"
test "$(printf '%s' "$STATUS" | field registered)" = False
test "$(printf '%s' "$STATUS" | field confirmations)" = 0
test "$(printf '%s' "$STATUS" | field eligible_from_height)" = -1
test -n "$(printf '%s' "$STATUS" | field not_eligible_reason)"
# This wallet owns only the collateral: registration must not use it for fees.
FAILED="$(rpc 1 collateralnode start-alias early)"
test "$(printf '%s' "$FAILED" | field result)" = failed
printf '%s' "$FAILED" | field errorMessage | grep -q 'non-collateral wallet funds'
rpc 1 gettxout "$PRE_TXID" "$PRE_VOUT" | python3 -c 'import json,sys; assert json.load(sys.stdin)["value"] == 25000'
rpc 1 encryptwallet cn-registration-test >/dev/null
stop 1
start 1
sync_pair 1 0
if rpc 1 collateralnode start-alias early > "$TEST_DIR/locked-result" 2>&1; then
    echo "locked wallet start was accepted" >&2; exit 1
fi
grep -q 'wallet is locked' "$TEST_DIR/locked-result"
test "$(rpc 1 collateralnode registration-status early | field registered)" = False
rpc 1 walletpassphrase cn-registration-test 600 true >/dev/null
FAILED="$(rpc 1 collateralnode start-alias early)"
test "$(printf '%s' "$FAILED" | field result)" = failed
printf '%s' "$FAILED" | field errorMessage | grep -q 'fully unlocked'
# Fund fees separately, then use the existing start command's passphrase option.
rpc 0 sendtoaddress "$PRE_ADDRESS" 1 >/dev/null
mine_to 0 "$((FORK-229))"
sync_pair 1 0
test "$(rpc 1 collateralnode start-alias early cn-registration-test | field result)" = successful
STATUS="$(rpc 1 collateralnode registration-status early)"
test "$(printf '%s' "$STATUS" | field registered)" = False
test "$(printf '%s' "$STATUS" | field pending)" = True
PRE_REGTX="$(printf '%s' "$STATUS" | field pending_txid)"
test -n "$PRE_REGTX"
rpc 1 getrawtransaction "$PRE_REGTX" 1 | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert all(i["txid"] != sys.argv[1] or i["vout"] != int(sys.argv[2]) for i in r["vin"])
' "$PRE_TXID" "$PRE_VOUT"
# Repeated starts must not relay a registration already in the mempool.
rpc 1 getrawmempool | python3 -c 'import json,sys; assert sys.argv[1] in json.load(sys.stdin)' "$PRE_REGTX"
RELAY_LOG="$TEST_DIR/node1/regtest/debug.log"
RELAY_PATTERN="Relaying wtx ${PRE_REGTX:0:10}"
RELAY_COUNT="$(grep -c "$RELAY_PATTERN" "$RELAY_LOG")"
test "$RELAY_COUNT" -gt 0
test "$(rpc 1 collateralnode start-alias early cn-registration-test | field result)" = successful
test "$(rpc 1 collateralnode registration-status early | field pending_txid)" = "$PRE_REGTX"
rpc 1 collateralnode start-many cn-registration-test | field overall | grep -q 'failed to start 0'
test "$(rpc 1 collateralnode registration-status early | field pending_txid)" = "$PRE_REGTX"
test "$(grep -c "$RELAY_PATTERN" "$RELAY_LOG")" = "$RELAY_COUNT"
# Restart with an unconfirmed registration and repeat start without another fee.
stop 1
start 1
sync_pair 1 0
test "$(rpc 1 collateralnode start-alias early cn-registration-test | field result)" = successful
test "$(rpc 1 collateralnode registration-status early | field pending_txid)" = "$PRE_REGTX"
for ((k=0; k<120; k++)); do
    rpc 0 getrawtransaction "$PRE_REGTX" >/dev/null 2>&1 && break
    sleep 1
done
mine_to 0 "$((FORK-228))"
sync_pair 1 0
STATUS="$(rpc 1 collateralnode registration-status early)"
test "$(printf '%s' "$STATUS" | field registered)" = True
test "$(printf '%s' "$STATUS" | field confirmations)" = 1
test "$(printf '%s' "$STATUS" | field registration_height)" = "$((FORK-228))"
test "$(printf '%s' "$STATUS" | field eligible_from_height)" = "$FORK"
test "$(printf '%s' "$STATUS" | field eligible)" = False
test "$(printf '%s' "$STATUS" | field not_eligible_reason)" = 'CN payee fork has not activated'
POOL_BEFORE="$(rpc 1 getrawmempool)"
test "$(rpc 1 collateralnode start-alias early cn-registration-test | field result)" = successful
rpc 1 collateralnode start-many cn-registration-test | field overall | grep -q 'failed to start 0'
test "$(rpc 1 getrawmempool)" = "$POOL_BEFORE"
test "$(rpc 1 collateralnode registration-status early | field registration_height)" = "$((FORK-228))"
rpc 1 gettxout "$PRE_TXID" "$PRE_VOUT" | python3 -c 'import json,sys; assert json.load(sys.stdin)["value"] == 25000'
# Old consensus accepts a well-formed data output with an invalid registration.
# Give a copied record new fee inputs and a higher sequence without authorizing it.
BAD_FUND_VOUT="$(rpc 0 getrawtransaction "$BAD_FUND_TXID" 1 | python3 -c 'import json,sys; print(next(o["n"] for o in json.load(sys.stdin)["vout"] if o["value"] == 1))')"
PRE_RAW="$(rpc 1 getrawtransaction "$PRE_REGTX" | tr -d '\"[:space:]')"
BAD_RAW="$(rpc 1 getrawtransaction "$PRE_REGTX" 1 | python3 -c '
import json,sys
r=json.load(sys.stdin)
raw=bytes.fromhex(sys.argv[1])
assert len(r["vin"])==1
i=r["vin"][0]
old=bytes.fromhex(i["txid"])[::-1]+int(i["vout"]).to_bytes(4,"little")
new=bytes.fromhex(sys.argv[2])[::-1]+int(sys.argv[3]).to_bytes(4,"little")
assert raw.count(old)==1
raw=raw.replace(old,new)
script=bytes.fromhex(next(o["scriptPubKey"]["hex"] for o in r["vout"] if "49434e52" in o["scriptPubKey"]["hex"]))
assert raw.count(script)==1 and script[-66]==65
offset=len(script)-74
bad=script[:offset]+(2).to_bytes(8,"little")+script[offset+8:]
print(raw.replace(script,bad).hex())
' "$PRE_RAW" "$BAD_FUND_TXID" "$BAD_FUND_VOUT")"
BAD_SIGNED="$(rpc 0 signrawtransaction "$BAD_RAW")"
test "$(printf '%s' "$BAD_SIGNED" | field complete)" = True
BAD_TXID="$(rpc 0 sendrawtransaction "$(printf '%s' "$BAD_SIGNED" | field hex)" | tr -d '\"[:space:]')"
mine_to 0 "$((FORK-227))"
sync_pair 1 0
test "$(rpc 0 getrawtransaction "$BAD_TXID" 1 | field confirmations)" = 1
test "$(rpc 1 collateralnode registration-status early | field registration_height)" = "$((FORK-228))"
echo "PASS: pre-fork automatic registration, separate fees, wallet errors and repeat starts"

mine_to 0 "$((FORK-2))"
if rpc 0 collateralnode registershielded > "$TEST_DIR/early-result" 2>&1; then exit 1; fi
grep -q 'shielded CN registration has not activated' "$TEST_DIR/early-result"
mine_to 0 "$((FORK-1))"
test "$(rpc 0 getforkinfo | field cn_payee_active)" = False
sync_pair 1 0
stop 1
start 1 -regtestcnpayeedropundo=1 -regtestcnpayeedropstate=1
sync_pair 1 0
rpc 1 collateralnode registration-status | python3 -c '
import json,sys
rows=json.load(sys.stdin)
assert len(rows)==1 and rows[0]["registered"] and rows[0]["eligible"]
assert rows[0]["eligible_from_height"]==int(sys.argv[1])
assert rows[0]["confirmations"]==228 and rows[0]["not_eligible_reason"]==""
' "$FORK"
test "$(rpc 0 collateralnode registration-status "$PRE_TXID" "$PRE_VOUT" | field eligible)" = True
test "$(template 0 | field payee)" = "$PRE_ADDRESS"
test "$(template 1 | field payee)" = "$PRE_ADDRESS"
# The first ICNS attestation is built at F-1 and confirms at F.
stop 1
CHOSEN="$(rpc 0 collateralnode registershielded | python3 -c 'import json,sys; print(json.load(sys.stdin)["chosen_note"]["note"])')"
rpc 0 backupwallet "$TEST_DIR/pre-spend-wallet.dat" >/dev/null
rpc 0 z_holdiv5note "${CHOSEN%:*}" "${CHOSEN##*:}" false >/dev/null
OWN_SPEND="$(rpc 0 z_iv5transfer "$ZADDR" 50000 | field txid)"
rpc 0 getrawtransaction "$OWN_SPEND" | tr -d '\"[:space:]' > "$TEST_DIR/own-spend.hex"
stop 0
cp "$TEST_DIR/pre-spend-wallet.dat" "$TEST_DIR/node0/regtest/wallet.dat"
rm -f "$TEST_DIR/node0/regtest/database/"*
start 0
unlock 0
start 1
sync_pair 1 0
for n in 0 1; do rpc "$n" setban 127.0.0.1 add 3600 >/dev/null; done
REGISTRATION="$(rpc 0 collateralnode registershielded confirm)"
SHIELDED_K="$(printf '%s' "$REGISTRATION" | field key_image)"
SHIELDED_PAYEE="$(printf '%s' "$REGISTRATION" | field payout)"
mine_to 0 "$FORK"
SIDE_ATTEST="$(best 0)"
test "$(rpc 0 getforkinfo | field cn_payee_active)" = True
test "$(rpc 0 getforkinfo | field cn_payee_fork_height)" = "$FORK"
test "$(live 0)" = True
test "$(template 0 | field payee)" = "$PRE_ADDRESS"
rpc 0 collateralnode statusshielded "$SHIELDED_K" | python3 -c '
import json,sys
r=json.load(sys.stdin)["registrations"]
assert len(r)==1 and r[0]["chain"]["attestation_height"]==int(sys.argv[1])
assert r[0]["eligible_from"]==int(sys.argv[1])+101
' "$FORK"
echo "PASS: visible eligibility and shielded registration cross F together"

# Both same-block orders must reach a deterministic ConnectBlock refusal.
rpc 0 getblock "$SIDE_ATTEST" false | tr -d '\"[:space:]' > "$TEST_DIR/own-attest.hex"
rpc 0 invalidateblock "$SIDE_ATTEST" >/dev/null
conflict_fixture "$TEST_DIR/own-attest.hex" "$TEST_DIR/own-spend.hex" "$TEST_DIR/same-block.hex"
rpc 0 submitblock "$(cat "$TEST_DIR/same-block.hex")" >/dev/null
test "$(height 0)" = "$((FORK-1))"
grep -q 'ConnectBlock() : IV5 attestation and spend in the same block' "$TEST_DIR/node0/regtest/debug.log"
CN_CONFLICT_SPEND_FIRST=1 conflict_fixture "$TEST_DIR/own-attest.hex" "$TEST_DIR/own-spend.hex" "$TEST_DIR/spend-first.hex"
rpc 0 submitblock "$(cat "$TEST_DIR/spend-first.hex")" >/dev/null
test "$(height 0)" = "$((FORK-1))"
grep -q 'ConnectBlock() : IV5 attestation and spend in the same block' "$TEST_DIR/node0/regtest/debug.log"
assert_unattested 0
rpc 0 reconsiderblock "$SIDE_ATTEST" >/dev/null
test "$(live 0)" = True

# A longer competing branch disconnects the own spend and its own attestation.
rpc 0 sendrawtransaction "$(cat "$TEST_DIR/own-spend.hex")" >/dev/null
mine_to 0 "$((FORK+1))"
test "$(live 0)" = False
mine_to 1 "$((FORK+4))"
for n in 0 1; do rpc "$n" setban 127.0.0.1 remove >/dev/null; done
sync_pair 0 1
assert_unattested 0
assert_unattested 1
test "$(state_hash 0)" = "$(state_hash 1)"
echo "PASS: competing-branch reorg undoes own attestation and own spend"
stop 1

# Merged attestation applies before the conflicting own spend.
mine_to 0 "$((FORK+5))"
MERGER="$(best 0)"
assert_merged_attestation "$MERGER"
rpc 0 getblock "$MERGER" false | tr -d '\"[:space:]' > "$TEST_DIR/merger.hex"
rpc 0 invalidateblock "$MERGER" >/dev/null
conflict_fixture "$TEST_DIR/merger.hex" "$TEST_DIR/own-spend.hex" "$TEST_DIR/conflict.hex"
rpc 0 submitblock "$(cat "$TEST_DIR/conflict.hex")" >/dev/null
ATTEST_BLOCK="$(best 0)"
test "$(height 0)" = "$((FORK+5))"
assert_merged_attestation "$ATTEST_BLOCK"
rpc 0 getblock "$ATTEST_BLOCK" | python3 -c '
import json,sys
b=json.load(sys.stdin)
assert sys.argv[1] in b["dagskippedtx"]
' "$OWN_SPEND"
start 1
sync_pair 1 0
echo "PASS: ConnectBlock applies merged ICNS before skipping the own spend"

# Retire the visible fixture before the shielded one becomes eligible.
PRE_DEST="$(rpc 0 getnewaddress | tr -d '\"[:space:]')"
RAW="$(rpc 1 createrawtransaction "[{\"txid\":\"$PRE_TXID\",\"vout\":$PRE_VOUT}]" "{\"$PRE_DEST\":24999}" | tr -d '\"[:space:]')"
rpc 1 walletpassphrase cn-registration-test 600 false >/dev/null
SIGNED="$(rpc 1 signrawtransaction "$RAW" | field hex)"
rpc 1 sendrawtransaction "$SIGNED" >/dev/null
rpc 1 walletlock >/dev/null
mine_to 0 "$((FORK+104))"
sync_pair 1 0
assert_amount 0 0
mine_to 0 "$((FORK+105))"
sync_pair 1 0
test "$(template 0 | field payee)" = "$SHIELDED_PAYEE"
test "$(rpc 0 collateralnode current | field shielded)" = True
mine_to 0 "$((FORK+106))"
PAID_BLOCK="$(best 0)"
COINBASE="$(rpc 0 getblock "$PAID_BLOCK" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tx"][0])')"
rpc 0 getrawtransaction "$COINBASE" 1 | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert any(sys.argv[1] in o["scriptPubKey"].get("addresses", []) and o["value"] > 0 for o in r["vout"])
' "$SHIELDED_PAYEE"
start 2
assert_states
roundtrip "$ATTEST_BLOCK" False
roundtrip "$(hash_at 0 "$FORK")" False
echo "PASS: shielded maturity, payment and reorg state agree across nodes"

# Restore the seed without a local collateral record.
rpc 2 encryptwallet "$WALLETPASS" >/dev/null
stop 2
start 2
unlock 2
rpc 2 z_importiv5seed "$SEED" 1 true >/dev/null
rpc 2 collateralnode statusshielded "$SHIELDED_K" | python3 -c '
import json,sys
r=json.load(sys.stdin)["registrations"]
assert len(r)==1 and r[0]["owned"] and r[0]["locked"]'
# The other note remains below 50000; spending that amount would require K.
if rpc 2 z_iv5transfer "$ZADDR" 50000 > "$TEST_DIR/restored-transfer" 2>&1; then exit 1; fi
grep -q 'insufficient spendable shielded balance' "$TEST_DIR/restored-transfer"

# Carry an exit on a side branch, then accept that spend through a mergeset.
H="$(height 0)"
for n in 0 1 2; do rpc "$n" setban 127.0.0.1 add 3600 >/dev/null; done
rpc 0 backupwallet "$TEST_DIR/pre-exit-wallet.dat" >/dev/null
EXIT="$(rpc 0 collateralnode retireshielded "$SHIELDED_K")"
test "$(printf '%s' "$EXIT" | field inputs)" = 1
EXIT_TX="$(printf '%s' "$EXIT" | field txid)"
rpc 0 getrawtransaction "$EXIT_TX" | tr -d '\"[:space:]' > "$TEST_DIR/exit.hex"
rpc 0 getrawtransaction "$EXIT_TX" 1 | python3 -c 'import json,sys; r=json.load(sys.stdin); assert not r["vin"] and not r["vout"]'
rpc 1 sendrawtransaction "$(cat "$TEST_DIR/exit.hex")" >/dev/null
mine_to 1 "$((H+1))"
SIDE_SPEND="$(best 1)"
# Remove node0's pending copy while retaining its pre-spend chain.
stop 0
cp "$TEST_DIR/pre-exit-wallet.dat" "$TEST_DIR/node0/regtest/wallet.dat"
rm -f "$TEST_DIR/node0/regtest/database/"*
start 0
unlock 0
mine_to 0 "$((H+3))"
for n in 0 1; do rpc "$n" setban 127.0.0.1 remove >/dev/null; done
sync_pair 1 0
stop 1
mine_to 0 "$((H+4))"
MERGED_SPEND="$(best 0)"
rpc 0 getblock "$MERGED_SPEND" | python3 -c 'import json,sys; assert sys.argv[1] in json.load(sys.stdin)["mergesetacceptedtx"]' "$EXIT_TX"
test "$(live 0)" = False
SPENT_STATE="$(state_hash 0)"

# The competitor starts below the attestation and outgrows both transitions.
rpc 2 invalidateblock "$ATTEST_BLOCK" >/dev/null
rpc 2 invalidateblock "$SIDE_ATTEST" >/dev/null
assert_unattested 2
stop 2
start 2 -blockmaxsize=1000
unlock 2
mine_to 2 "$((H+12))"
COMPETING_FIRST="$(hash_at 2 "$((FORK+5))")"
for n in 0 2; do rpc "$n" setban 127.0.0.1 remove >/dev/null; done
sync_pair 0 2
assert_unattested 0
assert_unattested 2
start 1
sync_pair 1 0
test "$(state_hash 0)" = "$(state_hash 1)"
test "$(state_hash 0)" = "$(state_hash 2)"
echo "PASS: competing-branch reorg undoes attestation and merged spend together"

# Reconnect the original branch and exercise the spend's exact undo again.
for n in 0 1 2; do
    rpc "$n" reconsiderblock "$SIDE_ATTEST" >/dev/null
    rpc "$n" reconsiderblock "$ATTEST_BLOCK" >/dev/null
    rpc "$n" invalidateblock "$COMPETING_FIRST" >/dev/null
done
assert_states
test "$(state_hash 0)" = "$SPENT_STATE"
roundtrip "$MERGED_SPEND" True
assert_amount 0 0
echo "PASS: atomic retirement and merged spend reconnect restore the same state"

VISIBLE_BASE="$(height 0)"
ADDRESS="$(rpc 0 getnewaddress | tr -d '"[:space:]')"
TXID="$(rpc 0 sendtoaddress "$ADDRESS" 25000 | tr -d '"[:space:]')"
mine_to 0 "$((VISIBLE_BASE+1))"
sync_pair 1 0
assert_amount 0 0
mine_to 0 "$((VISIBLE_BASE+102))"
sync_pair 1 0
test "$(rpc 1 collateralnode registration-status early | field collateral_unspent)" = False
assert_amount 0 0
assert_amount 1 0
echo "PASS: mature unregistered 25000 INN output is not eligible"

VOUT="$(rpc 0 getrawtransaction "$TXID" 1 | python3 -c 'import json,sys; print(next(o["n"] for o in json.load(sys.stdin)["vout"] if o["value"] == 25000))')"
CNKEY="$(rpc 0 collateralnode genkey | tr -d '"[:space:]')"
stop 0
printf 'registered 127.0.0.1:14539 %s %s %s\n' "$CNKEY" "$TXID" "$VOUT" > "$TEST_DIR/node0/collateralnode.conf"
start 0
unlock 0
sync_pair 0 1
test "$(rpc 0 collateralnode start-alias registered | field result)" = successful
REGTX=""
for id in $(rpc 0 getrawmempool | python3 -c 'import json,sys; print(" ".join(json.load(sys.stdin)))'); do
    decoded="$(rpc 0 getrawtransaction "$id" 1)"
    if printf '%s' "$decoded" | python3 -c 'import json,sys; sys.exit(not any(o["scriptPubKey"]["hex"].startswith("6a4c") and "49434e52" in o["scriptPubKey"]["hex"] for o in json.load(sys.stdin)["vout"]))'; then
        REGTX="$id"
        break
    fi
done
test -n "$REGTX"
rpc 0 getrawtransaction "$REGTX" 1 | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert all(i["txid"] != sys.argv[1] or i["vout"] != int(sys.argv[2]) for i in r["vin"])
' "$TXID" "$VOUT"
# Re-sign the fee inputs after corrupting the collateral signature.
RAW="$(rpc 0 getrawtransaction "$REGTX" | tr -d '"[:space:]')"
REGSCRIPT="$(rpc 0 getrawtransaction "$REGTX" 1 | python3 -c 'import json,sys; print(next(o["scriptPubKey"]["hex"] for o in json.load(sys.stdin)["vout"] if "49434e52" in o["scriptPubKey"]["hex"]))')"
FORGED="$(python3 -c 'import sys; raw,script=sys.argv[1:]; bad=script[:-2]+format(int(script[-2:],16)^1,"02x"); assert raw.count(script)==1; print(raw.replace(script,bad))' "$RAW" "$REGSCRIPT")"
SIGNED_FORGED="$(rpc 0 signrawtransaction "$FORGED")"
test "$(printf '%s' "$SIGNED_FORGED" | field complete)" = True
FORGED="$(printf '%s' "$SIGNED_FORGED" | field hex)"
if rpc 0 sendrawtransaction "$FORGED" > "$TEST_DIR/forged-result" 2>&1; then
    echo "forged CN registration was accepted" >&2
    exit 1
fi
grep -q 'CTxMemPool::accept() : invalid CN registration' "$TEST_DIR/node0/regtest/debug.log"
# The valid registration still confirms and must age independently of its collateral.
mine_to 0 "$((VISIBLE_BASE+103))"
sync_pair 1 0
assert_amount 0 0
mine_to 0 "$((VISIBLE_BASE+202))"
sync_pair 1 0
assert_amount 0 0
mine_to 0 "$((VISIBLE_BASE+203))"
sync_pair 1 0
PAYEE0="$(template 0 | field payee_script)"
PAYEE1="$(template 1 | field payee_script)"
test -n "$PAYEE0" && test "$PAYEE0" = "$PAYEE1"
test "$(template 0 | field payee)" = "$ADDRESS"
echo "PASS: registration required, forged signature refused, independent payees agree"
stop 1
start 1
sync_pair 1 0
test "$(template 1 | field payee)" = "$ADDRESS"
echo "PASS: registered payee survives restart"
stop 2
start 2
sync_pair 2 0
test "$(template 2 | field payee)" = "$ADDRESS"
echo "PASS: fresh chain replay recovers the registered payee"

# An upgraded node lacks undo for blocks it connected before the upgrade; it must
# still reorganize through them, restoring a collateral spent on the dropped branch.
VOUT="$(rpc 0 getrawtransaction "$TXID" 1 | python3 -c 'import json,sys; print(next(o["n"] for o in json.load(sys.stdin)["vout"] if o["value"] == 25000))')"
DEST="$(rpc 0 getnewaddress | tr -d '"[:space:]')"
RAW="$(rpc 0 createrawtransaction "[{\"txid\":\"$TXID\",\"vout\":$VOUT}]" "{\"$DEST\":24999}" | tr -d '"[:space:]')"
SIGNED="$(rpc 0 signrawtransaction "$RAW" | field hex)"
H="$(height 0)"
stop 1
rpc 0 sendrawtransaction "$SIGNED" >/dev/null
mine_to 0 "$((H+3))"
for ((k=0; k<120; k++)); do [ "$(best 2)" = "$(best 0)" ] && break; sleep 1; done
test "$(best 2)" = "$(best 0)"
assert_amount 2 0
stop 2
start 2 -regtestcnpayeedropundo=10
start 1
mine_to 1 "$((H+6))"
sync_pair 2 1
test "$(height 2)" = "$((H+6))"
grep -q 'UndoCNPayeeState() : no undo for' "$TEST_DIR/node2/regtest/debug.log"
test "$(template 2 | field payee)" = "$ADDRESS"
test "$(template 2 | field payee_script)" = "$(template 1 | field payee_script)"
stop 2
start 2
sync_pair 2 1
test "$(template 2 | field payee)" = "$ADDRESS"
sync_pair 0 1
test "$(best 0)" = "$(best 1)"
echo "PASS: upgraded node reorganizes through blocks without payee undo"

# The spend left the chain in the reorganization; confirm it now.
rpc 0 sendrawtransaction "$SIGNED" >/dev/null 2>&1 || true
mine_to 0 "$(($(height 0)+1))"
sync_pair 1 0
assert_amount 0 0
echo "PASS: spent collateral is skipped and the no-CN fallback resumes"

sync_pair 2 0
assert_amount 2 0
echo "PASS: all nodes drop spent registered collateral"
