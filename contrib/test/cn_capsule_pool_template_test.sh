#!/usr/bin/env bash
# A pool building from getblocktemplate with a capsule CN payee: coinbasetxn.data submitted
# with only the scriptSig extended is accepted; a coinbase rebuilt from coinbasevalue is refused.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
IV5_TEST_PORT_BASE="${IV5_TEST_PORT_BASE:-auto}"
export IV5_TEST_PORT_BASE
iv5_ports_init cn_capsule_pool_template_test
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INNOVAD="${INNOVAD:-$ROOT/src/innovad}"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/innova-cn-pooltmpl.XXXXXX")"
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
    for n in 1 0; do stop "$n" || true; done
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
unlock() { rpc "$1" walletpassphrase "$WALLETPASS" 1000000 >/dev/null; }

test -x "$INNOVAD"
GRIND="$TEST_DIR/tribus_grind"
cc -O2 -I"$ROOT/src" -o "$GRIND" "$SCRIPT_DIR/lib/tribus_grind.c" \
    "$ROOT/src/jh.c" "$ROOT/src/keccak.c" "$ROOT/src/echo.c"
# getblocktemplate needs a peer; node1 only relays.
for n in 0 1; do
mkdir -p "$TEST_DIR/node$n"
if [ "$n" = 0 ]; then PEER="connect=0"; else PEER="connect=127.0.0.1:$P2P_BASE"; fi
cat > "$TEST_DIR/node$n/innova.conf" <<CONF
regtest=1
server=1
rpcuser=cnpooltmpl
rpcpassword=cnpooltmpltest
rpcport=$((RPC_BASE+n))
port=$((P2P_BASE+n))
idnsport=$((IDNS_BASE+n))
bind=127.0.0.1
listen=1
$PEER
dnsseed=0
nobootstrap=1
nosmsg=1
upnp=0
listenonion=0
staking=0
stakingmode=0
nofinalityvoting=1
regtestboundaryb=311
regtestiv5rehearsal=1
regtestmergeset=311
regtestiv5feenote=311
regtestcnpayee=$FORK
CONF
done

start 0
start 1
mine_to 0 311
rpc 0 encryptwallet "$WALLETPASS" >/dev/null
stop 0
start 0
unlock 0
rpc 0 z_createiv5seed >/dev/null
ZADDR="$(rpc 0 z_getnewiv5address | field address)"
mine_to 0 2100
POOL_ADDR="$(rpc 0 getnewaddress | tr -d '"[:space:]')"
rpc 0 sendtoaddress "$POOL_ADDR" 26000 >/dev/null
mine_to 0 2102
rpc 0 z_shieldall "$POOL_ADDR" >/dev/null
mine_to 0 2900
rpc 0 z_iv5transfer "$ZADDR" 25000 7 true >/dev/null
mine_to 0 "$((FORK-1))"
REG="$(rpc 0 collateralnode registershielded confirm)"
K="$(printf '%s' "$REG" | field key_image)"
test -n "$K"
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
ATTEST_HEIGHT="$(rpc 0 collateralnode statusshielded "$K" | python3 -c 'import json,sys; print(json.load(sys.stdin)["registrations"][0]["chain"]["attestation_height"])')"
mine_to 0 "$((ATTEST_HEIGHT + 100))"
test "$(rpc 0 collateralnode current | field payout)" = capsule
echo "PASS: the sole CN is a capsule payee"

# Builds a block from a template: mode "template" keeps coinbasetxn.data and appends to the
# scriptSig; mode "rebuilt" builds a transparent coinbase from coinbasevalue and the hints.
build_block() {
    python3 - "$1" "$2" "$GRIND" <<'PY'
import hashlib, json, struct, subprocess, sys
t = json.loads(sys.argv[1]); mode = sys.argv[2]; grind = sys.argv[3]
def dsha(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b'\xfd' + struct.pack('<H', n)
    return b'\xfe' + struct.pack('<I', n)
def rdvar(b, p):
    c = b[p]
    if c < 0xfd: return c, p + 1
    if c == 0xfd: return struct.unpack_from('<H', b, p + 1)[0], p + 3
    return struct.unpack_from('<I', b, p + 1)[0], p + 5
assert t["coinbasetxn"]["required"] is True, t["coinbasetxn"]
assert "coinbase/append" in t["mutable"], t["mutable"]
cb = bytes.fromhex(t["coinbasetxn"]["data"])
p = 8
nvin, p = rdvar(cb, p); assert nvin == 1
p += 36
slen, q = rdvar(cb, p)
script = cb[q:q + slen]
rest = cb[q + slen:]
extra = b'\x04' + b'pool'
if mode == "template":
    newscript = script + extra
    coinbase = cb[:p] + varint(len(newscript)) + newscript + rest
else:
    seq = rest[:4]
    r = 4
    nout, r = rdvar(rest, r)
    r += 8
    l0, r2 = rdvar(rest, r)
    payout_script = rest[r2:r2 + l0]
    req = t["coinbase_required_outputs"]
    outs = [(t["coinbasevalue"] - sum(o["value"] for o in req), payout_script)]
    outs += [(o["value"], bytes.fromhex(o["script"])) for o in req]
    newscript = script + extra
    coinbase = struct.pack('<iI', 1, t["curtime"]) + varint(1) + b'\x00' * 32 + b'\xff' * 4
    coinbase += varint(len(newscript)) + newscript + seq + varint(len(outs))
    for v, s in outs:
        coinbase += struct.pack('<q', v) + varint(len(s)) + s
    coinbase += struct.pack('<I', 0)
txs = [coinbase] + [bytes.fromhex(x["data"]) for x in t["transactions"]]
layer = [dsha(x) for x in txs]
while len(layer) > 1:
    if len(layer) % 2: layer.append(layer[-1])
    layer = [dsha(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
hdr = struct.pack('<i', t["version"]) + bytes.fromhex(t["previousblockhash"])[::-1] + layer[0]
hdr += struct.pack('<II', t["curtime"], int(t["bits"], 16)) + b'\x00' * 4
solved = bytes.fromhex(subprocess.check_output([grind, hdr.hex(), t["target"]]).decode().strip())
block = solved + varint(len(txs)) + b''.join(txs) + varint(0)
print(block.hex())
PY
}

for ((j=0; j<60; j++)); do [ "$(rpc 0 getconnectioncount)" -ge 1 ] && break; sleep 1; done
TIP="$(best 0)"
TEMPLATE="$(rpc 0 getblocktemplate)"
REBUILT="$(build_block "$TEMPLATE" rebuilt)"
REASON="$(rpc 0 submitblock "$REBUILT" 2>&1 | tr -d '"[:space:]')"
test "$REASON" = bad-cb-cn-capsule-missing
test "$(best 0)" = "$TIP"
echo "PASS: a coinbase rebuilt from coinbasevalue is refused with $REASON"

BLOCK="$(build_block "$TEMPLATE" template)"
OUT="$(rpc 0 submitblock "$BLOCK" 2>&1 | tr -d '"[:space:]')"
test -z "$OUT" || test "$OUT" = null
test "$(best 0)" != "$TIP"
CB="$(rpc 0 getblock "$(best 0)" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tx"][0])')"
rpc 0 getrawtransaction "$CB" 1 | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["version"]==2008, r["version"]
assert r["vin"][0]["coinbase"].endswith("04706f6f6c"), r["vin"][0]["coinbase"]'
echo "PASS: coinbasetxn.data with an appended scriptSig is accepted and pays the capsule"
