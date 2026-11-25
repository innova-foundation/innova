#!/usr/bin/env python3
# Copyright (c) 2026 The Innova developers
# Distributed under the MIT/X11 software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# Driver for competing_block_relay_regtest_test.sh.
import base64, json, os, subprocess, sys, time, urllib.error, urllib.request

RUN = os.environ["CR_RUN"]
BIN = os.environ["CR_BIN"]
P = [int(x) for x in os.environ["CR_P2P"].split(",")]
R = [int(x) for x in os.environ["CR_RPC"].split(",")]
I = [int(x) for x in os.environ["CR_IDNS"].split(",")]
MERGESET = 311
START = 330
T0 = time.time()
results = []


def log(*a):
    print("[%6.1f]" % (time.time() - T0), *a, flush=True)


def rpc(i, method, *params):
    req = urllib.request.Request("http://127.0.0.1:%d/" % R[i], json.dumps({"id": 1, "method": method, "params": list(params)}).encode())
    req.add_header("Authorization", "Basic " + base64.b64encode(b"cr:crpass").decode())
    try:
        with urllib.request.urlopen(req, timeout=600) as f:
            r = json.loads(f.read())
    except urllib.error.HTTPError as e:
        r = json.loads(e.read())
    if r.get("error") and "Rate limit" in str(r["error"]):
        time.sleep(1.5)
        return rpc(i, method, *params)
    if r.get("error"):
        raise RuntimeError("%s: %s" % (method, r["error"]))
    return r["result"]


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    log("CHECK", "PASS" if ok else "FAIL", name, detail)


def datadir(i):
    return os.path.join(RUN, "n%d" % i)


def configure(i, connect):
    d = datadir(i)
    os.makedirs(d)
    open(os.path.join(d, "innova.conf"), "w").write(
        "regtest=1\nserver=1\ndaemon=1\nrpcuser=cr\nrpcpassword=crpass\nrpcport=%d\nport=%d\nbind=127.0.0.1\n"
        "listen=1\ndnsseed=0\nnobootstrap=1\nnosmsg=1\nupnp=0\nlistenonion=0\nidnsport=%d\nstaking=0\n"
        "stakingmode=0\nnofinalityvoting=1\nregtestboundaryb=%d\nregtestiv5rehearsal=1\nregtestmergeset=%d\n%s"
        % (R[i], P[i], I[i], MERGESET, MERGESET, "".join("connect=127.0.0.1:%d\n" % P[j] for j in connect) or "connect=127.0.0.1:9\n"))


def start(i):
    subprocess.run([BIN, "-datadir=" + datadir(i), "-regtest", "-daemon"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
        try:
            rpc(i, "getinfo")
            return
        except Exception:
            time.sleep(1)
    raise RuntimeError("node %d did not start" % i)


def stop(i):
    try:
        rpc(i, "stop")
    except Exception:
        pass
    for _ in range(120):
        if subprocess.run(["pgrep", "-f", "datadir=" + datadir(i) + " "], stdout=subprocess.DEVNULL).returncode != 0:
            return
        time.sleep(0.5)


def mine(i, parents, mode="local"):
    return rpc(i, "regtestminedagblock", ",".join(parents), mode)


def knows(i, h):
    try:
        return rpc(i, "getblock", h)["hash"] == h
    except Exception:
        return False


def wait_known(i, h, secs=30):
    t = time.time()
    while time.time() - t < secs:
        if knows(i, h):
            return True
        time.sleep(1)
    return False


def peers(i):
    return [p.get("addr") for p in rpc(i, "getpeerinfo")]


def main():
    os.makedirs(RUN, exist_ok=True)
    configure(0, [1]); configure(1, []); configure(2, [1])
    start(0)
    rpc(0, "setgenerate", True, START)
    t = time.time()
    while rpc(0, "getblockcount") < START and time.time() - t < 900:
        time.sleep(2)
        if rpc(0, "getblockcount") < START and int(time.time() - t) % 30 < 2:
            rpc(0, "setgenerate", True, START - rpc(0, "getblockcount"))
    rpc(0, "setgenerate", False, 0)
    log("n0 at", rpc(0, "getblockcount"))
    start(1); start(2)
    t = time.time()
    while time.time() - t < 300 and min(rpc(i, "getblockcount") for i in range(3)) < START:
        time.sleep(2)
    hs = [rpc(i, "getblockcount") for i in range(3)]
    check("setup: three nodes past the mergeset fork", min(hs) >= START, str(hs))
    check("setup: line topology (n0 and n2 one peer each, n1 two)",
          len(peers(0)) == 1 and len(peers(2)) == 1 and len(peers(1)) == 2,
          "%s %s %s" % (peers(0), peers(1), peers(2)))

    # 1. competing siblings mined on the two ends
    T = rpc(0, "getbestblockhash")
    A = mine(0, [T])
    B = mine(2, [T])
    log("A", A["hash"][:16], "best on n0", A.get("best"), "| B", B["hash"][:16], "best on n2", B.get("best"))
    check("siblings: both accepted locally", A.get("indexed") and B.get("indexed"))
    check("siblings: n1 receives both", wait_known(1, A["hash"]) and wait_known(1, B["hash"]))
    check("siblings: n0 receives B over two hops", wait_known(0, B["hash"]))
    check("siblings: n2 receives A over two hops", wait_known(2, A["hash"]))

    # 2. the far miner merges both, the merge reaches everyone
    tips = [x["hash"] for x in rpc(0, "getdagtips")]
    M = mine(0, [A["hash"], B["hash"]], "auto")
    check("merge: n0 block merging both siblings accepted", M.get("accepted") and M.get("parents") == 2,
          "tips %d %s" % (len(tips), json.dumps({k: M.get(k) for k in ("accepted", "parents", "best")})))
    ok = all(wait_known(i, M["hash"]) for i in (1, 2))
    t = time.time()
    while ok and time.time() - t < 30 and len({rpc(i, "getbestblockhash") for i in range(3)}) != 1:
        time.sleep(1)
    best = [rpc(i, "getbestblockhash") for i in range(3)]
    check("merge: three nodes on the merging block", ok and best == [M["hash"]] * 3, str([b[:12] for b in best]))

    # 3. n2 isolated mines side blocks; submitted to n1, relayed to n0 only within DAG_MERGE_DEPTH
    stop(2)
    conf = os.path.join(datadir(2), "innova.conf")
    c = open(conf).read().replace("listen=1\n", "listen=0\n").replace("connect=127.0.0.1:%d\n" % P[1], "connect=127.0.0.1:9\n")
    open(conf, "w").write(c)
    start(2)
    check("depth: n2 isolated", len(peers(2)) == 0, str(peers(2)))
    S = mine(2, [rpc(2, "getbestblockhash")])
    h = rpc(2, "getblockcount")

    def extend(target):
        rpc(0, "setgenerate", True, target - rpc(0, "getblockcount"))
        t = time.time()
        while min(rpc(i, "getblockcount") for i in (0, 1)) < target and time.time() - t < 600:
            time.sleep(1)
        rpc(0, "setgenerate", False, 0)
        time.sleep(3)
        return [rpc(i, "getblockcount") for i in (0, 1)]

    hs = extend(h + 59)
    rpc(1, "submitblock", S["hex"])
    log("shallow S at %d, n0/n1 at %s" % (h, hs))
    check("depth: shallow side block indexed on n1", wait_known(1, S["hash"]))
    check("depth: shallow side block (%d deep) relayed to n0" % (hs[1] - h), wait_known(0, S["hash"]))
    D = mine(2, [S["hash"]])
    hs = extend(h + 70)
    rpc(1, "submitblock", D["hex"])
    log("deep D at %d, n0/n1 at %s" % (h + 1, hs))
    check("depth: deep side block indexed on n1", wait_known(1, D["hash"]))
    time.sleep(10)
    check("depth: block %d deep not relayed to n0" % (hs[1] - h - 1), not knows(0, D["hash"]))

    for i in range(3):
        stop(i)
    npass = sum(1 for r in results if r[1])
    log("SUMMARY %d/%d checks passed" % (npass, len(results)))
    for r in results:
        print("  %s %s %s" % ("PASS" if r[1] else "FAIL", r[0], r[2][:160]))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    rc = 1
    try:
        rc = main()
    finally:
        for i in range(3):
            subprocess.run(["pkill", "-f", "datadir=" + datadir(i) + " "])
    sys.exit(rc)
