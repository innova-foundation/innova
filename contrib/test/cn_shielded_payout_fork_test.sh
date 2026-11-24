#!/usr/bin/env bash
# Shielded CN payouts: capsule publication, registration, coinbase payment, wallet
# credit, reorgs, restart, reindex and seed restore across the shared CN payee fork.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
IV5_TEST_PORT_BASE="${IV5_TEST_PORT_BASE:-auto}"
export IV5_TEST_PORT_BASE
iv5_ports_init cn_shielded_payout_fork_test
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-cn-shpay.XXXXXX")"
P2P_BASE="$(iv5_port 0 29100)"
RPC_BASE="$(iv5_port 16 29120)"
IDNS_BASE="$(iv5_port 32 8990)"
FORK=4000
WALLETPASS=cn-shpay-test

rpc() { local n="$1"; shift; "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -rpcport="$((RPC_BASE+n))" "$@"; }
field() { python3 -c 'import json,sys; v=json.load(sys.stdin)[sys.argv[1]]; print(json.dumps(v) if isinstance(v,(dict,list)) else v)' "$1"; }
height() { rpc "$1" getblockcount; }
best() { rpc "$1" getbestblockhash | tr -d '"[:space:]'; }
hash_at() { rpc "$1" getblockhash "$2" | tr -d '"[:space:]'; }
start() {
    local n="$1"; shift
    "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -daemon "$@" >/dev/null
    for ((j=0; j<180; j++)); do rpc "$n" getinfo >/dev/null 2>&1 && return; sleep 1; done
    echo "node$n did not start" >&2; return 1
}
stop() {
    local n="$1"
    rpc "$n" stop >/dev/null 2>&1 || true
    for ((j=0; j<120; j++)); do
        if ! rpc "$n" getinfo >/dev/null 2>&1; then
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
miner_field() { rpc "$1" getmininginfo | field "$2"; }
# Starts the miner once; restarts only if it stopped short (a reorg can eat counted blocks).
mine_to() {
    local n="$1" target="$2" h live k
    for ((k=0; k<14400; k++)); do
        h="$(height "$n")"
        if [ "$h" -ge "$target" ]; then rpc "$n" setgenerate false >/dev/null; return; fi
        if [ "$(miner_field "$n" cpumining)" != True ]; then
            rpc "$n" setgenerate true "$((target-h))" >/dev/null
        fi
        live="$(miner_field "$n" cpuminerlive)"
        if [ "$live" -gt 1 ]; then echo "node$n runs $live miner threads" >&2; return 1; fi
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
unlock() { rpc "$1" walletpassphrase "$WALLETPASS" 1000000 >/dev/null; }
status() { rpc "$1" collateralnode statusshielded; }
state_hash() { status "$1" | field state_hash; }
assert_states() {
    for n in "$@"; do test "$(state_hash 0)" = "$(state_hash "$n")"; done
}
live() {
    rpc "$1" collateralnode statusshielded "$K" | python3 -c '
import json,sys
print(any(x["live"] for x in json.load(sys.stdin)["registrations"]))'
}
rewards() { status "$1" | field unspent_rewards; }
reward_notes() { status "$1" | field reward_notes; }
pool() { rpc "$1" getinfo | python3 -c 'import json,sys; print(json.load(sys.stdin).get("moneysupply", 0))'; }
# The coinbase of a block pays the capsule from its IV5 payload, never transparently.
assert_capsule_coinbase() {
    local block="$1" cb
    cb="$(rpc 0 getblock "$block" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tx"][0])')"
    rpc 0 getrawtransaction "$cb" 1 | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["version"]==2008, r["version"]
' 
}

test -x "$INNOVAD"
for n in 0 1 2; do
    mkdir -p "$TEST_DIR/node$n"
    cat > "$TEST_DIR/node$n/innova.conf" <<CONF
regtest=1
server=1
rpcuser=cnshpay
rpcpassword=cnshpaytest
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
regtestiv5feenote=311
regtestcnpayee=$FORK
CONF
done

start 0
mine_to 0 311
rpc 0 encryptwallet "$WALLETPASS" >/dev/null
stop 0
start 0
unlock 0
rpc 0 z_createiv5seed >/dev/null
SEED="$(rpc 0 z_exportiv5seed | field seed)"
ZADDR="$(rpc 0 z_getnewiv5address | field address)"
# Post-DAG regtest pays about 7.9 INN a block: fund the 25000 INN collateral by 2100.
mine_to 0 2100
POOL_ADDR="$(rpc 0 getnewaddress | tr -d '"[:space:]')"
rpc 0 sendtoaddress "$POOL_ADDR" 26000 >/dev/null
mine_to 0 2102
rpc 0 z_shieldall "$POOL_ADDR" >/dev/null
mine_to 0 2900
# Carve and hold the 25000 INN collateral note.
rpc 0 z_iv5transfer "$ZADDR" 25000 7 true >/dev/null
mine_to 0 "$((FORK-2))"
if rpc 0 collateralnode registershielded confirm > "$TEST_DIR/early" 2>&1; then exit 1; fi
grep -q 'shielded CN registration has not activated' "$TEST_DIR/early"
start 1
start 2
sync_pair 1 0
sync_pair 2 0
echo "PASS: registration refused before F; old and new nodes agree below F"

mine_to 0 "$((FORK-1))"
REG="$(rpc 0 collateralnode registershielded confirm)"
K="$(printf '%s' "$REG" | field key_image)"
D="$(printf '%s' "$REG" | field descriptor)"
EARLIEST="$(printf '%s' "$REG" | field earliest_attestation_height)"
# No receiving address or transparent payout appears in the registration.
printf '%s' "$REG" | python3 -c 'import json,sys; r=json.load(sys.stdin); assert "payout" not in r'
test -n "$K" && test -n "$D"

# Publish, wait for the publication depth and the migration delay, then attest.
attested() {
    rpc 0 collateralnode statusshielded "$K" | python3 -c '
import json,sys
r=json.load(sys.stdin)["registrations"]
print(bool(r) and r[0]["live"])'
}
for ((round=0; round<40; round++)); do
    rpc 0 collateralnode advanceshielded "$K" >/dev/null 2>&1 || true
    [ "$(attested)" = True ] && break
    mine_to 0 "$(( $(height 0) + 50 ))"
done
test "$(attested)" = True
test "$(status 0 | field publications)" -ge 1
status 0 | python3 -c '
import json,sys
s=json.load(sys.stdin)
assert any(c["descriptor"]==sys.argv[1] and c["indexed"] for c in s["capsules"])
' "$D"
ATTEST_HEIGHT="$(rpc 0 collateralnode statusshielded "$K" | python3 -c 'import json,sys; print(json.load(sys.stdin)["registrations"][0]["chain"]["attestation_height"])')"
test "$ATTEST_HEIGHT" -ge "$EARLIEST"
sync_pair 1 0
sync_pair 2 0
assert_states 1 2
echo "PASS: capsule published in a paid stamp and bound by the K attestation"

# Eligible after the registration depth; the sole CN wins every block.
mine_to 0 "$((ATTEST_HEIGHT + 100))"
test "$(rpc 0 collateralnode current | field payout)" = capsule
test "$(rpc 0 collateralnode current | field key_image)" = "$K"
TEMPLATE="$(rpc 0 getblocktemplate)"
printf '%s' "$TEMPLATE" | python3 -c '
import json,sys
t=json.load(sys.stdin)
assert t["payee"]=="" and t["payee_amount"]==0
assert "coinbasetxn" in t and t["coinbasetxn"]["data"]
'
BEFORE="$(rewards 0)"
mine_to 0 "$((ATTEST_HEIGHT + 103))"
PAID="$(best 0)"
assert_capsule_coinbase "$PAID"
sync_pair 1 0
sync_pair 2 0
assert_states 1 2
test "$(reward_notes 0)" -ge 3
python3 -c 'import sys; assert float(sys.argv[1]) > float(sys.argv[2])' "$(rewards 0)" "$BEFORE"
echo "PASS: deterministic shielded payout in the coinbase payload, credited to the capsule wallet"

# Shallow reorg across a payout: the reward leaves with its block and returns with it.
NOTES="$(reward_notes 0)"
for n in 0 1 2; do rpc "$n" invalidateblock "$PAID" >/dev/null; done
assert_states 1 2
test "$(reward_notes 0)" -lt "$NOTES"
for n in 0 1 2; do rpc "$n" reconsiderblock "$PAID" >/dev/null; done
sync_pair 1 0
sync_pair 2 0
assert_states 1 2
test "$(reward_notes 0)" = "$NOTES"
echo "PASS: payout reorg removes and restores the reward exactly"

# A competing branch from before the attestation outgrows the registration.
for n in 0 1 2; do rpc "$n" setban 127.0.0.1 add 3600 >/dev/null; done
FORK_POINT="$(hash_at 1 "$ATTEST_HEIGHT")"
rpc 1 invalidateblock "$FORK_POINT" >/dev/null
TOP="$(height 0)"
mine_to 1 "$((TOP + 3))"
for n in 0 1 2; do rpc "$n" setban 127.0.0.1 remove >/dev/null; done
sync_pair 0 1
sync_pair 2 1
test "$(live 0)" = False
assert_states 1 2
test "$(reward_notes 0)" = 0
echo "PASS: deep reorg undoes the registration and every reward on all nodes"
# Back to the paying branch: set the competing branch aside until the paying one outgrows it.
COMPETING="$(hash_at 1 "$ATTEST_HEIGHT")"
for n in 0 1 2; do
    rpc "$n" reconsiderblock "$FORK_POINT" >/dev/null
    rpc "$n" invalidateblock "$COMPETING" >/dev/null
done
mine_to 0 "$((TOP + 6))"
sync_pair 1 0
sync_pair 2 0
for n in 0 1 2; do rpc "$n" reconsiderblock "$COMPETING" >/dev/null; done
test "$(best 1)" = "$(best 0)" && test "$(best 2)" = "$(best 0)"
assert_states 1 2
test "$(live 0)" = True
NOTES="$(reward_notes 0)"
test "$NOTES" -ge 3

# Restart and reindex reproduce the same CN state; the wallet keeps its rewards.
STATE="$(state_hash 0)"
stop 1
start 1 -reindex
sync_pair 1 0
test "$(state_hash 1)" = "$STATE"
stop 0
start 0
unlock 0
test "$(state_hash 0)" = "$STATE"
test "$(reward_notes 0)" = "$NOTES"
echo "PASS: restart and reindex agree on CN state and wallet rewards"

# Seed-only restore finds the capsule from its publication and every reward.
rpc 2 encryptwallet "$WALLETPASS" >/dev/null
stop 2
start 2
unlock 2
rpc 2 z_importiv5seed "$SEED" 4 true >/dev/null
for ((k=0; k<300; k++)); do
    [ "$(reward_notes 2)" = "$NOTES" ] && break
    sleep 1
done
test "$(reward_notes 2)" = "$NOTES"
test "$(rewards 2)" = "$(rewards 0)"
status 2 | python3 -c '
import json,sys
assert any(c["descriptor"]==sys.argv[1] for c in json.load(sys.stdin)["capsules"])
' "$D"
echo "PASS: seed restore recovers the capsule and its rewards"

# Rewards spend privately once the spend anchor covers them; collateral stays held.
spendable_rewards() { status "$1" | field spendable_rewards; }
for ((w=0; w<40; w++)); do
    python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) > 2 else 1)' "$(spendable_rewards 0)" && break
    mine_to 0 "$(( $(height 0) + 60 ))"
done
python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) > 2 else 1)' "$(spendable_rewards 0)"
OTHER="$(rpc 0 z_gettotalbalance | python3 -c '
import json,sys
b=json.load(sys.stdin)["shielded"]; print(b - float(sys.argv[1]))' "$(spendable_rewards 0)")"
echo "spendable rewards $(spendable_rewards 0), other spendable $OTHER at height $(height 0)"
SPEND="$(rpc 0 z_iv5transfer "$ZADDR" "$(python3 -c 'import sys; print(round(float(sys.argv[1]) + 1, 8))' "$OTHER")" | field txid)"
test -n "$SPEND"
mine_to 0 "$(( $(height 0) + 2 ))"
sync_pair 1 0
assert_states 1
test "$(live 0)" = True
echo "PASS: a CN reward is spendable through the ordinary private path"
