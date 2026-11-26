#!/usr/bin/env bash
# IDNS across its own commit/reveal activation height (-regtestidnscommit): legacy names, isolated funding, front-run, owner,
# short-name premium, sealed records, and a second node indexing the same state.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init idns_commit_reveal_regtest_test
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-idns-cr.XXXXXX")"
P2P_BASE="$(iv5_port 0 29300)"
RPC_BASE="$(iv5_port 16 29320)"
IDNS_BASE="$(iv5_port 32 8990)"
FORK=260
PASS=0
WALLETPASS=idns-commit-test

rpc() { local n="$1"; shift; "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -rpcport="$((RPC_BASE+n))" "$@"; }
field() { python3 -c 'import json,sys; v=json.load(sys.stdin)[sys.argv[1]]; print(v if not isinstance(v,bool) else str(v).lower())' "$1"; }
height() { rpc "$1" getblockcount; }
best() { rpc "$1" getbestblockhash | tr -d '"[:space:]'; }
ok() { PASS=$((PASS+1)); echo "PASS $PASS: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
start() {
    local n="$1"; shift
    "$INNOVAD" -regtest -datadir="$TEST_DIR/node$n" -daemon "$@" >/dev/null
    for ((j=0; j<120; j++)); do rpc "$n" getinfo >/dev/null 2>&1 && return; sleep 1; done
    fail "node$n did not start"
}
stop() {
    local n="$1"
    rpc "$n" stop >/dev/null 2>&1 || true
    for ((j=0; j<120; j++)); do
        if ! rpc "$n" getinfo >/dev/null 2>&1 && ! pgrep -f -- "-datadir=$TEST_DIR/node$n -daemon" >/dev/null; then return; fi
        sleep 1
    done
}
cleanup() {
    for n in 0 1; do stop "$n" || true; done
    if [ "${KEEP_DIR:-0}" = 1 ]; then echo "Kept $TEST_DIR"; else rm -rf "$TEST_DIR"; fi
}
trap cleanup EXIT
mine() {
    local n="$1" k="$2" target h
    target=$(( $(height "$n") + k ))
    rpc "$n" setgenerate true "$k" >/dev/null
    for ((j=0; j<600; j++)); do
        h="$(height "$n")"
        if [ "$h" -ge "$target" ]; then rpc "$n" setgenerate false 0 >/dev/null; return; fi
        sleep 1
    done
    fail "node$n did not reach $target"
}
mine_to() { local n="$1" t="$2" h; h="$(height "$n")"; if [ "$h" -lt "$t" ]; then mine "$n" $((t-h)); fi; }
sync_pair() {
    for ((k=0; k<300; k++)); do
        if [ "$(best "$1")" = "$(best "$2")" ]; then return; fi
        sleep 1
    done
    fail "nodes $1/$2 did not converge"
}
expect_err() {
    local pattern="$1"; shift
    local out
    if out="$("$@" 2>&1)"; then fail "expected failure ($pattern): $out"; fi
    echo "$out" | grep -q "$pattern" || fail "wrong error, wanted '$pattern': $out"
}
txfee() { rpc "$1" gettransaction "$2" | python3 -c 'import json,sys; print(-json.load(sys.stdin)["fee"])'; }
# Inputs of a tx as "txid:n" lines.
inputs() { rpc "$1" getrawtransaction "$2" 1 | python3 -c '
import json,sys
for i in json.load(sys.stdin)["vin"]: print("%s:%d" % (i["txid"], i["vout"]))'; }

test -x "$INNOVAD"
for n in 0 1; do
    mkdir -p "$TEST_DIR/node$n"
    cat > "$TEST_DIR/node$n/innova.conf" <<EOF
regtest=1
server=1
rpcuser=idnscr
rpcpassword=idnscrtest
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
regtestidnscommit=$FORK
EOF
done

start 0
start 1
rpc 1 addnode "127.0.0.1:$P2P_BASE" onetry >/dev/null
mine_to 0 220
sync_pair 0 1
ADDR1="$(rpc 1 getnewaddress | tr -d '"[:space:]')"
rpc 0 sendtoaddress "$ADDR1" 2000 >/dev/null
mine 0 2
sync_pair 0 1

# Before F: a plain name_new registers, funded from an isolated output.
OLD_TX="$(rpc 0 name_new dns:legacy.inn A=198.51.100.1 30 | tr -d '"[:space:]')"
mine 0 2
test "$(rpc 0 name_show dns:legacy.inn | field value)" = "A=198.51.100.1" || fail "legacy name"
ok "pre-fork name_new registers"
IN="$(inputs 0 "$OLD_TX")"
test "$(echo "$IN" | wc -l | tr -d ' ')" = 1 || fail "name_new spent more than its funding output: $IN"
FUND="${IN%%:*}"
test "$(rpc 0 getrawtransaction "$FUND" 1 | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["vout"]))')" -le 2 || fail "funding tx shape"
ok "name_new spends one isolated funding output"

expect_err "not active" rpc 0 name_commit dns:early.inn false
expect_err "not active" rpc 0 name_reveal dns:early.inn A=198.51.100.9 30
ok "commit and reveal refused before activation"

mine_to 0 "$FORK"
sync_pair 0 1
expect_err "commit/reveal" rpc 0 name_new dns:late.inn A=198.51.100.2 30
ok "plain name_new refused from F"

# The owner key comes from the IV5 seed, which needs an encrypted wallet.
rpc 0 encryptwallet "$WALLETPASS" >/dev/null || true
stop 0
start 0
rpc 1 addnode "127.0.0.1:$P2P_BASE" onetry >/dev/null
rpc 0 walletpassphrase "$WALLETPASS" 1000000 >/dev/null
rpc 0 z_createiv5seed >/dev/null
C1="$(rpc 0 name_commit dns:target.inn)"
OWNER0="$(echo "$C1" | field owner)"
test "$(echo "$C1" | field shielded_owner)" = true || fail "owner mode"
# The same seed derives the same owner again.
test "$(rpc 0 name_commit dns:target2.inn | field owner)" != "$OWNER0" || fail "owner per name"
ok "commit dns:target.inn owned by an IV5-derived key"

expect_err "confirmations" rpc 0 name_reveal dns:target.inn A=198.51.100.3 30
ok "reveal before maturity refused"

mine 0 1
sync_pair 0 1
# Front-run: node1 sees the name only now; its own commit cannot mature first.
rpc 1 name_commit dns:target.inn false >/dev/null
mine 0 3
sync_pair 0 1
R1="$(rpc 0 name_reveal dns:target.inn A=198.51.100.3 30)"
R1TX="$(echo "$R1" | field txid)"
for _ in $(seq 1 60); do rpc 1 getrawmempool | grep -q "$R1TX" && break; sleep 1; done
rpc 1 getrawmempool | grep -q "$R1TX" || fail "reveal did not reach node1"
expect_err "confirmations\|pending\|unexpired" rpc 1 name_reveal dns:target.inn A=203.0.113.9 30
mine 0 2
sync_pair 0 1
test "$(rpc 1 name_show dns:target.inn | field address)" = "$OWNER0" || fail "target owner"
test "$(rpc 1 name_show dns:target.inn | field value)" = "A=198.51.100.3" || fail "target value"
expect_err "unexpired" rpc 1 name_reveal dns:target.inn A=203.0.113.9 30
ok "front-run fails; name goes to the committed owner"

expect_err "not in your wallet\|not yours" rpc 1 name_update dns:target.inn A=203.0.113.9 1
ok "wrong owner cannot update"

# Short-name premium: 3-byte label pays 100 INN on top of the rate.
rpc 0 name_commit dns:abc false >/dev/null
mine 0 4
RS="$(rpc 0 name_reveal dns:abc A=198.51.100.4 1)"
test "$(echo "$RS" | field premium)" = "100.0" -o "$(echo "$RS" | field premium)" = "100" || fail "premium field"
FEE="$(txfee 0 "$(echo "$RS" | field txid)")"
python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) >= 100 else 1)' "$FEE" || fail "short-name fee $FEE"
mine 0 2
test "$(rpc 0 name_show dns:abc | field value)" = "A=198.51.100.4" || fail "short name"
ok "short-name premium paid ($FEE INN)"

# Sealed under the name: anyone who knows it opens it.
SEALED="$(rpc 0 name_seal dns:sealed.inn A=198.51.100.5 | field value)"
rpc 0 name_commit dns:sealed.inn false >/dev/null
mine 0 4
rpc 0 name_reveal dns:sealed.inn "$SEALED" 30 >/dev/null
mine 0 2
sync_pair 0 1
test "$(rpc 1 name_show dns:sealed.inn | field value)" = "$SEALED" || fail "sealed stored"
test "$(rpc 1 name_resolve dns:sealed.inn | field value)" = "A=198.51.100.5" || fail "sealed open"
ok "name-sealed record round-trips on another node"

# Sealed to a recipient: only node1 opens it.
RK="$(rpc 1 name_recipientkey "$ADDR1" | tr -d '"[:space:]')"
RVAL="$(rpc 0 name_seal dns:club.inn A=198.51.100.6 "[\"$RK\"]" | field value)"
rpc 0 name_commit dns:club.inn false >/dev/null
mine 0 4
rpc 0 name_reveal dns:club.inn "$RVAL" 30 >/dev/null
mine 0 2
sync_pair 0 1
test "$(rpc 1 name_resolve dns:club.inn | field value)" = "A=198.51.100.6" || fail "recipient open"
test "$(rpc 0 name_resolve dns:club.inn | field opened)" = false || fail "non-recipient opened"
ok "recipient-sealed record opens only for the recipient"

# Service record with an IPFS CID.
SV="$(rpc 0 name_service_encode "" 0 QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG | field value)"
expect_err "malformed\|invalid\|unknown" rpc 0 name_update dns:legacy.inn "idnsrv2:ipfs=bogus" 1
rpc 0 name_update dns:legacy.inn "$SV" 1 >/dev/null
mine 0 2
sync_pair 0 1
test "$(rpc 1 name_resolve dns:legacy.inn | field ipfs)" = QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG || fail "ipfs record"
ok "pre-fork name updates after F with no commit; IPFS record resolves"

# Both nodes indexed every name the same way, and a restart rebuilds the same state.
for nm in dns:legacy.inn dns:target.inn dns:abc dns:sealed.inn dns:club.inn; do
    test "$(rpc 0 name_show "$nm" | field value)" = "$(rpc 1 name_show "$nm" | field value)" || fail "index differs: $nm"
done
stop 1
start 1 -reindex
rpc 1 addnode "127.0.0.1:$P2P_BASE" onetry >/dev/null
sync_pair 0 1
for nm in dns:legacy.inn dns:target.inn dns:abc dns:sealed.inn dns:club.inn; do
    test "$(rpc 0 name_show "$nm" | field value)" = "$(rpc 1 name_show "$nm" | field value)" || fail "reindex differs: $nm"
done
ok "both nodes and a reindexed node agree on every name"

echo "idns_commit_reveal_regtest_test: $PASS checks passed"
