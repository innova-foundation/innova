#!/usr/bin/env bash
# Copyright (c) 2026 The Innova developers
# Regtest: sweepexposed moves P2PK and spent-key P2PKH outputs to fresh, never-used P2PKH addresses.
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init sweep_exposed
INNOVAD=${INNOVAD:-$SCRIPT_DIR/../../src/innovad}
D=${SWX_DATADIR:-$HOME/innova-local-test/sweep-exposed}/node
P=$(iv5_port 0 39420)
rm -rf "$D"; mkdir -p "$D"
cat > "$D/innova.conf" <<C
regtest=1
server=1
rpcuser=u
rpcpassword=p
rpcport=$P
port=$(iv5_port 1 39421)
idnsport=$(iv5_port 2 39422)
listen=0
dnsseed=0
stakingmode=0
nofinalityvoting=1
regtestboundaryb=311
regtestiv5rehearsal=1
C
rpc() { "$INNOVAD" -datadir="$D" -regtest -rpcuser=u -rpcpassword=p -rpcport=$P "$@" 2>&1; }
h() { rpc getblockcount | tr -d '"[:space:]'; }
mine_to() { for _ in $(seq 1 200); do c=$(h); [ "$c" -ge "$1" ] 2>/dev/null && return 0; rpc setgenerate true $(( $1 - ${c:-0} )) >/dev/null; sleep 2; done; return 1; }
start() { "$INNOVAD" -datadir="$D" -regtest -daemon >/dev/null 2>&1; for _ in $(seq 1 90); do rpc getinfo >/dev/null && return 0; sleep 1; done; return 1; }
fail() { echo "FAIL: $*"; exit 1; }
js() { python3 -c "import json,sys; d=json.load(sys.stdin); $1"; }
trap 'rpc stop >/dev/null; iv5_wait_daemons_gone "-datadir=$D" 30 >/dev/null 2>&1' EXIT

start || fail "daemon start"
mine_to 340 || fail "mine"

for _ in $(seq 1 20); do
    python3 -c "import sys; sys.exit(0 if float('$(rpc getbalance | tr -d '"[:space:]')')>25100 else 1)" && break
    mine_to $(( $(h) + 60 )) || fail "mine for collateral"
done
BAL=$(rpc getbalance | tr -d '"[:space:]')
COLL=0
if python3 -c "import sys; sys.exit(0 if float('$BAL')>25100 else 1)"; then
    # A collateral-sized output on a key that has signed.
    E=$(rpc getnewaddress | tr -d '"[:space:]')
    F=$(rpc getnewaddress | tr -d '"[:space:]')
    for x in 5000 5000 5000 5000 5000.02; do rpc sendtoaddress "$F" $x | grep -qi error && fail "fund F"; done
    mine_to $(( $(h) + 2 )) || fail "mine"
    IN=$(rpc listunspent 1 9999999 "[\"$F\"]" | js 'import json; print(json.dumps([{"txid":u["txid"],"vout":u["vout"]} for u in d]))')
    RAW=$(rpc createrawtransaction "$IN" "{\"$E\":25000}" | tr -d '"[:space:]')
    SIG=$(rpc signrawtransaction "$RAW" | js 'print(d["hex"] if d["complete"] else "")')
    [ -n "$SIG" ] || fail "sign collateral"
    CTXID=$(rpc sendrawtransaction "$SIG" | tr -d '"[:space:]')
    [ ${#CTXID} = 64 ] || fail "send collateral: $CTXID"
    rpc sendtoaddress "$E" 2 >/dev/null || fail "fund E"
    mine_to $(( $(h) + 2 )) || fail "mine"
    read -r ETX EV EAMT < <(rpc listunspent 1 9999999 "[\"$E\"]" | js 'u=sorted(d,key=lambda x:x["amount"])[0]; print(u["txid"],u["vout"],u["amount"])')
    D2=$(rpc getnewaddress | tr -d '"[:space:]')
    RAW=$(rpc createrawtransaction "[{\"txid\":\"$ETX\",\"vout\":$EV}]" "{\"$D2\":$(python3 -c "print(round($EAMT-0.01,6))")}" | tr -d '"[:space:]')
    SIG=$(rpc signrawtransaction "$RAW" | js 'print(d["hex"] if d["complete"] else "")')
    [ -n "$SIG" ] || fail "sign E spend"
    rpc sendrawtransaction "$SIG" | grep -qi error && fail "send E spend"
    mine_to $(( $(h) + 2 )) || fail "mine"
    COLL=1
fi
A=$(rpc getnewaddress | tr -d '"[:space:]')
B=$(rpc getnewaddress | tr -d '"[:space:]')
C=$(rpc getnewaddress | tr -d '"[:space:]')
for x in 5 7; do rpc sendtoaddress "$A" $x >/dev/null || fail "fund A"; done
rpc sendtoaddress "$B" 3 >/dev/null || fail "fund B"
rpc sendtoaddress "$C" 9 >/dev/null || fail "fund C"
mine_to $(( $(h) + 2 )) || fail "mine"

# Spend one of A's outputs by hand so A's key signs while its other output stays unspent.
UA=$(rpc listunspent 1 9999999 "[\"$A\"]")
read -r ATX AV AAMT < <(echo "$UA" | js 'u=sorted(d,key=lambda x:x["amount"])[0]; print(u["txid"],u["vout"],u["amount"])')
D1=$(rpc getnewaddress | tr -d '"[:space:]')
RAW=$(rpc createrawtransaction "[{\"txid\":\"$ATX\",\"vout\":$AV}]" "{\"$D1\":$(python3 -c "print(round($AAMT-0.01,6))")}" | tr -d '"[:space:]')
SIG=$(rpc signrawtransaction "$RAW" | js 'print(d["hex"] if d["complete"] else "")')
[ -n "$SIG" ] || fail "sign A spend"
rpc sendrawtransaction "$SIG" | grep -qi error && fail "send A spend"


# Pay C's own key as P2PK.
UC=$(rpc listunspent 1 9999999 "[\"$C\"]")
read -r CTX CV CAMT < <(echo "$UC" | js 'u=d[0]; print(u["txid"],u["vout"],u["amount"])')
PKC=$(rpc validateaddress "$C" | js 'print(d["pubkey"])')
RAW=$(rpc createrawtransaction "[{\"txid\":\"$CTX\",\"vout\":$CV}]" "{\"$C\":$(python3 -c "print(round($CAMT-0.01,6))")}" | tr -d '"[:space:]')
RAW=$(python3 -c "import sys; s=sys.argv[1]; i=s.index('1976a914'); assert s[i+48:i+52]=='88ac'; print(s[:i]+'2321'+sys.argv[2]+'ac'+s[i+52:])" "$RAW" "$PKC")
echo "$RAW" | grep -q "21${PKC}ac" || fail "P2PK rewrite"
SIG=$(rpc signrawtransaction "$RAW" | js 'print(d["hex"] if d["complete"] else "")')
[ -n "$SIG" ] || fail "sign P2PK pay"
PTX=$(rpc sendrawtransaction "$SIG" | tr -d '"[:space:]')
mine_to $(( $(h) + 2 )) || fail "mine"

SEEN=$(rpc listtransactions "*" 10000 | js 'print(" ".join(sorted({t.get("address","") for t in d})))')
DRY=$(rpc sweepexposed)
echo "$DRY" | js 'print("dryrun count", d["count"], "total", d["total"])'
echo "$DRY" | js "
ex={(e['address'],e['exposure']) for e in d['exposed']}
assert d['dryrun'] is True
assert ('$A','p2pkh-spent') in ex, ex
assert ('$C','p2pk') in ex, ex
assert any(e['txid']=='$PTX' and e['exposure']=='p2pk' for e in d['exposed']), d['exposed']
assert not any(a=='$B' for a,_ in ex), ex
assert not any(a=='$D1' for a,_ in ex), ex
" || fail "dryrun classification"
if [ $COLL = 1 ]; then
    echo "$DRY" | js "
assert any(c['txid']=='$CTXID' and c['amount']==25000 for c in d['collateral']), d['collateral']
assert not any(e['txid']=='$CTXID' and e['amount']==25000 for e in d['exposed']), d['exposed']
" || fail "collateral not held back"
    echo "collateral output $CTXID listed, not swept"
else
    echo "SKIP collateral check: balance $BAL"
fi

R=$(rpc sweepexposed false 1 50)
echo "$R" | js 'print("swept", len(d["swept"]), "skipped", len(d["skipped"]), "keyspassed", d["keyspassed"])'
TXS=$(echo "$R" | js 'print(" ".join(s["txid"] for s in d["swept"]))')
ADDRS=$(echo "$R" | js 'print(" ".join(s["address"] for s in d["swept"]))')
[ -n "$TXS" ] || fail "nothing swept: $R"
[ "$(echo $ADDRS | tr ' ' '\n' | sort -u | wc -l)" -eq "$(echo $ADDRS | wc -w)" ] || fail "address reused across batches"
for a in $ADDRS; do
    case " $SEEN $A $B $C $D1 " in *" $a "*) fail "sweep paid a previously used address $a";; esac
done
mine_to $(( $(h) + 2 )) || fail "mine"
for t in $TXS; do
    rpc getrawtransaction "$t" 1 | js '
vo=d["vout"]; assert len(vo)==1, vo
s=vo[0]["scriptPubKey"]; assert s["type"]=="pubkeyhash", s
print("new output", s["addresses"][0], vo[0]["value"])' || fail "swept output not single P2PKH"
done
for a in $ADDRS; do
    rpc validateaddress "$a" | js 'assert d["ismine"]' || fail "$a not ours"
done
PVOUT=$(rpc getrawtransaction "$PTX" 1 | js 'print([o["n"] for o in d["vout"] if o["scriptPubKey"]["type"]=="pubkey"][0])')
[ -n "$PVOUT" ] || fail "P2PK output not found in $PTX"
for t in $TXS; do rpc getrawtransaction "$t" 1; done | python3 -c "
import json,sys
dec=json.JSONDecoder(); s=sys.stdin.read(); i=0; ins=set()
while i<len(s):
    s2=s[i:].lstrip()
    if not s2: break
    o,n=dec.raw_decode(s2); i=len(s)-len(s2)+n
    ins|={(v['txid'],v['vout']) for v in o['vin']}
assert ('$PTX',$PVOUT) in ins, ins
" || fail "P2PK output $PTX:$PVOUT not swept"
rpc gettxout "$PTX" "$PVOUT" | grep -q '"value"' && fail "P2PK output still unspent"
echo "P2PK output $PTX:$PVOUT swept"
if [ $COLL = 1 ]; then
    rpc listunspent 1 9999999 "[\"$E\"]" | js "assert any(u['txid']=='$CTXID' and u['amount']==25000 for u in d)" || fail "collateral was spent"
    echo "collateral output still unspent"
fi
AFTER=$(rpc sweepexposed)
BEFORE=$(echo "$DRY" | js 'print(" ".join("%s:%d" % (e["txid"], e["vout"]) for e in d["exposed"]))')
echo "$AFTER" | js "
left=[e for e in d['exposed'] if '%s:%d' % (e['txid'], e['vout']) in '$BEFORE'.split()]
assert not left, left
assert len(d['collateral'])==$COLL, d['collateral']
" || fail "after sweep: $AFTER"
echo "PASS"
