#!/usr/bin/env python3
# Copyright (c) 2026 The Innova developers
# Distributed under the MIT/X11 software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# Driver for dagknight_consensus_regtest_test.sh: 3 nodes across G (honest dual mining, a primary
# parent below the zone, invalid shapes, a high-W merge, stale leaves, restart), then a 4th node fed
# the same DAG by submitblock in a scrambled order must reach the same tip and selections.
import base64, json, os, random, re, shutil, subprocess, sys, time, urllib.error, urllib.request

RUN = os.environ["DK_RUN"]
BIN = os.environ["DK_BIN"]
DATA = os.environ["DK_DATA"]
G = int(os.environ.get("DK_G", "120"))
P = [int(x) for x in os.environ["DK_P2P"].split(",")]
R = [int(x) for x in os.environ["DK_RPC"].split(",")]
NN = 3
T0 = time.time()
results = []


def log(*a):
    print("[%6.1f]" % (time.time() - T0), *a, flush=True)


def rpc(i, method, *params, timeout=600):
    req = urllib.request.Request("http://127.0.0.1:%d/" % R[i], json.dumps({"id": 1, "method": method, "params": list(params)}).encode())
    req.add_header("Authorization", "Basic " + base64.b64encode(b"dk:dkpass").decode())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as f:
            r = json.loads(f.read())
    except urllib.error.HTTPError as e:
        r = json.loads(e.read())
    if r.get("error") and "Rate limit" in str(r["error"]):
        time.sleep(1.5)
        return rpc(i, method, *params, timeout=timeout)
    if r.get("error"):
        raise RuntimeError("%s %s: %s" % (method, str(params)[:80], r["error"]))
    return r["result"]


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    log("CHECK", "PASS" if ok else "FAIL", name, detail)


def datadir(i):
    return os.path.join(RUN, "n%d" % i)


def configure(i, peers):
    d = datadir(i)
    os.makedirs(d)
    add = "".join("addnode=127.0.0.1:%d\n" % P[j] for j in peers)
    open(os.path.join(d, "innova.conf"), "w").write(
        "regtest=1\nserver=1\ndaemon=1\nrpcuser=dk\nrpcpassword=dkpass\nrpcport=%d\nport=%d\nlisten=%d\ndnsseed=0\n"
        "idns=0\nlistenonion=0\nstaking=0\nsmsg=0\nprinttoconsole=0\nregtestdagknightshadowheight=1\n"
        "regtestdagknightconsensus=%d\ndagknightlog=1\n%s" % (R[i], P[i], 1 if peers else 0, G, add))


def start(i):
    subprocess.run([BIN, "-datadir=" + datadir(i), "-regtest", "-daemon"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
        try:
            rpc(i, "getinfo")
            return
        except Exception:
            time.sleep(1)
    raise RuntimeError("node %d did not start" % i)


def running(i):
    return subprocess.run(["pgrep", "-f", "datadir=" + datadir(i) + "( |$)"], stdout=subprocess.DEVNULL).returncode == 0


def stop(i):
    t = time.time()
    try:
        rpc(i, "stop")
    except Exception:
        pass
    while time.time() - t < 120:
        if not running(i):
            return time.time() - t
        time.sleep(0.5)
    return -1


def mine(i, parents, mode="local"):
    return rpc(i, "regtestminedagblock", ",".join(parents), mode)


def heights(n=NN):
    return [rpc(i, "getblockcount") for i in range(n)]


def settle(nodes=(0, 1, 2), secs=90):
    t = time.time()
    b = []
    while time.time() - t < secs:
        b = [rpc(i, "getbestblockhash") for i in nodes]
        if len(set(b)) == 1:
            return True, b[0]
        time.sleep(2)
    return False, b


def dkinfo(i):
    return rpc(i, "getdagknightinfo")


def reconnect():
    for i in range(NN):
        try:
            rpc(i, "clearbanned")
        except Exception:
            pass
    for i in range(NN):
        for j in range(NN):
            if i != j:
                try:
                    rpc(i, "addnode", "127.0.0.1:%d" % P[j], "onetry")
                except Exception:
                    pass
    time.sleep(5)


def debuglog(i):
    return open(os.path.join(datadir(i), "regtest", "debug.log"), errors="replace").read()


def read_dag(path):
    t = open(path).read().split()
    nb = int(t[4]); k = 5; par = [[]]
    for b in range(1, nb):
        n = int(t[k]); par.append(list(map(int, t[k + 1:k + 1 + n]))); k += 3 + n
    tips_ = list(map(int, t[k + 2:k + 2 + int(t[k + 1])]))
    return par, tips_


def replay(i, path, root, final_mode, max_parents=32):
    """Mine a dk-spec shape over block root; the final block merges its tips."""
    par, tps = read_dag(path)
    h = {0: root}
    for b in range(1, len(par)):
        h[b] = mine(i, [h[p] for p in par[b]], "auto" if len(par[b]) > 1 else "both")["hash"]
    tp = [h[t] for t in tps][:max_parents]
    time.sleep(8)
    if final_mode == "relay":
        # primary = highest tip, so the height rule passes and the DK check decides
        hgt = {x: rpc(i, "getblock", x)["height"] for x in tp}
        tp.sort(key=lambda x: -hgt[x])
    return mine(i, tp, final_mode), len(par) - 1, len(tp)


def all_blocks(i):
    """Every indexed block reachable from node i's DAG tips, by height then hash."""
    seen = {}
    work = [t["hash"] for t in rpc(i, "getdagtips")] + [rpc(i, "getbestblockhash")]
    while work:
        h = work.pop()
        if h in seen:
            continue
        b = rpc(i, "getblock", h)
        seen[h] = b["height"]
        work.extend(b.get("dagparents") or ([b["previousblockhash"]] if b.get("previousblockhash") else []))
    return sorted(seen, key=lambda h: (seen[h], h)), seen


def step_root_shape():
    """Siblings g, p; x on p merging g; z1, z2 on g; y1 on z1's side merging x; then a block merging y1 and z2."""
    T = rpc(2, "getbestblockhash")
    a = mine(2, [T], "both")["hash"]
    b = mine(2, [T], "both")["hash"]
    time.sleep(2)
    x = mine(2, [a, b], "auto")
    p = x["primary"]; g = b if p == a else a
    z1 = mine(2, [g], "both")["hash"]
    z1b = mine(2, [z1], "both")["hash"]
    z2 = mine(2, [g], "both")["hash"]
    time.sleep(2)
    y1 = mine(2, [z1b, x["hash"]], "auto")
    check("root shape: y1 on the g side merging x", y1.get("accepted") and y1["primary"] == z1b, json.dumps(y1)[:200])
    time.sleep(2)
    B = mine(2, [y1["hash"], z2], "auto")
    check("root shape: block merging y1 and z2 accepted on n2", B.get("accepted") and B.get("indexed"), json.dumps(B)[:200])
    time.sleep(5)
    for i in (0, 1):
        try:
            sel = rpc(i, "getdagknightselection", B["hash"])
            check("root shape: n%d indexed it and agrees" % i, sel.get("agrees"), json.dumps(sel)[:200])
        except Exception as e:
            check("root shape: n%d indexed it" % i, False, str(e)[:200])
    check("root shape: no 'selected parent not a parent' on any node",
          not any("selected parent not a parent" in debuglog(i) for i in range(NN)), "")


def step_scrambled(n_peer):
    """A 4th node with no peers receives n0's whole DAG by submitblock: heights in windows of 6,
    shuffled inside each window, retried until nothing more is accepted."""
    i = 3
    configure(i, [])
    start(i)
    order, hmap = all_blocks(0)
    gen = rpc(i, "getblockhash", 0)
    order = [h for h in order if h != gen]
    rnd = random.Random(5205)
    win = {}
    for h in order:
        win.setdefault(hmap[h] // 6, []).append(h)
    scrambled = []
    for k in sorted(win):
        w = win[k][:]
        rnd.shuffle(w)
        scrambled.extend(w)
    hexes = {h: rpc(0, "getblock", h, 0) for h in order}
    log("scrambled: %d blocks from n0" % len(order))
    pending = scrambled
    for rnd_i in range(40):
        for h in pending:
            try:
                rpc(i, "submitblock", hexes[h])
            except Exception:
                pass
        left = []
        for h in pending:
            try:
                rpc(i, "getblockheader", h)
            except Exception:
                left.append(h)
        log("scrambled pass %d: %d not indexed" % (rnd_i, len(left)))
        if not left or len(left) == len(pending):
            pending = left
            break
        pending = left
    check("scrambled: n3 indexed every block", not pending, "%d missing" % len(pending))
    b0 = rpc(0, "getbestblockhash")
    check("scrambled: n3 tip equals n0's", rpc(i, "getbestblockhash") == b0, "")
    check("scrambled: n3 tip is the virtual", dkinfo(i).get("tip_is_virtual"), "")
    diff = 0; n = 0
    for h in order:
        if hmap[h] < G:
            continue
        a = rpc(0, "getdagknightselection", h)
        if a.get("parents", 1) < 2:
            continue
        n += 1
        b = rpc(i, "getdagknightselection", h)
        if (a.get("selected_parent"), a.get("w"), a.get("verdict")) != (b.get("selected_parent"), b.get("w"), b.get("verdict")):
            diff += 1
    check("scrambled: same selected parent and W on %d merge blocks" % n, diff == 0 and n > 0, "%d differ" % diff)
    log("STOP n3 exit after %.1fs" % stop(i))


def main():
    for p in P + R:
        if subprocess.run("ss -ltn 2>/dev/null | grep -q ':%d '" % p, shell=True).returncode == 0:
            log("PORT_BUSY", p); sys.exit(2)
    shutil.rmtree(RUN, ignore_errors=True)
    for i in range(NN):
        configure(i, [j for j in range(NN) if j != i])
        start(i)
    time.sleep(5)
    log("conns", [rpc(i, "getconnectioncount") for i in range(NN)])

    # 1. honest dual mining across G
    for i in (0, 1):
        rpc(i, "setgenerate", True, 0, 1)
    target = G + 60
    while min(heights()[:2]) < target and time.time() - T0 < 2400:
        time.sleep(3)
    for i in (0, 1):
        rpc(i, "setgenerate", False, 0)
    ok, best = settle()
    hs = heights()
    check("honest: three nodes on one tip across G", ok and hs[0] >= target, "heights %s G %d" % (hs, G))
    for i in range(NN):
        di = dkinfo(i)
        check("honest: n%d tip is the virtual" % i, di.get("tip_is_virtual"), json.dumps(di.get("consensus_virtual_last")))

    # 2. a zone block whose primary parent is below the zone
    step_root_shape()
    ok, _ = settle(secs=60)

    # 3. primary parent not the selected parent, relayed by n2 without local processing
    best = rpc(2, "getbestblockhash"); hb = rpc(2, "getblockcount")
    y = mine(2, [rpc(2, "getblockhash", hb - 1)], "both")
    time.sleep(3)
    mine(2, [y["hash"], best], "wrong")
    time.sleep(5)
    lg0 = debuglog(0)
    check("reject: primary parent not the selected parent (n0)", "is not the selected parent" in lg0)
    check("reject: primary parent not the selected parent (n1)", "is not the selected parent" in debuglog(1))
    check("reject: sender scored DoS 100 on n0", "misbehaving (delta: 100)" in lg0)
    reconnect()

    # 4. over-W_MAX block, then the same block delivered again: refused without a second check
    root = rpc(2, "getbestblockhash")
    r, n, ntp = replay(2, os.path.join(DATA, "dagknight_regtest_over_budget.dag"), root, "relay")
    log("over-budget: %d blocks, final with %d parents" % (n, ntp))
    time.sleep(8)
    lg0 = debuglog(0)
    nOver = lg0.count("work over budget")
    check("reject: over-W_MAX block (n0)", nOver > 0)
    check("reject: over-W_MAX block (n1)", "work over budget" in debuglog(1))
    for _ in range(3):
        try:
            rpc(0, "submitblock", r["hex"])
        except Exception:
            pass
    time.sleep(1)
    lg0 = debuglog(0)
    check("repeat: re-delivered rejected block not checked again", lg0.count("work over budget") == nOver,
          "%d -> %d" % (nOver, lg0.count("work over budget")))
    check("repeat: refused from memory", "was refused by the DAGKnight check" in lg0)
    reconnect()

    # 5. high-W valid merge (capped at 32 parents)
    settle(secs=60)
    root = rpc(2, "getbestblockhash")
    r, n, ntp = replay(2, os.path.join(DATA, "dagknight_w_innova_worst_virt_256_rand_21_m2.dag"), root, "auto")
    time.sleep(8)
    sel = rpc(0, "getdagknightselection", r["hash"]) if r.get("indexed") else {}
    check("high W merge (%d parents) accepted, W %s" % (ntp, sel.get("w")), r.get("accepted") and sel.get("agrees"), json.dumps(sel)[:200])
    ok, _ = settle(secs=90)
    check("high W: nodes converge", ok)

    # 6. merge attacker: private 30-block side from depth 15, then merged
    hb = rpc(2, "getblockcount"); side = rpc(2, "getblockhash", hb - 15)
    for _ in range(30):
        side = mine(2, [side], "both")["hash"]
    time.sleep(5)
    mine(2, [rpc(0, "getbestblockhash"), side], "auto")
    ok, _ = settle(secs=90)
    check("merge attacker: nodes converge on one tip", ok)
    for i in range(NN):
        check("merge attacker: n%d tip is the virtual" % i, dkinfo(i).get("tip_is_virtual"))

    # 7. bridge on the losing leaf, mined locally
    hb = rpc(2, "getblockcount"); a = rpc(2, "getblockhash", hb - 2)
    loser = mine(2, [a], "both")["hash"]
    r = mine(2, [loser, rpc(2, "getbestblockhash")], "local")
    check("bridge with the losing primary rejected locally", not r.get("indexed"), json.dumps(r)[:200])

    # 8. stale leaves inside the merge depth (2..62 down), then honest arrivals
    settle(secs=60)
    hb = rpc(2, "getblockcount")
    for k in range(150):
        mine(2, [rpc(2, "getblockhash", hb - (2 + (k * 37) % 61))], "both")
    time.sleep(10)
    for i in (0, 1):
        rpc(i, "setgenerate", True, 10, 1)
    time.sleep(30)
    for i in (0, 1):
        rpc(i, "setgenerate", False, 0)
    ok, _ = settle(secs=120)
    di = dkinfo(0)
    check("stale leaves: nodes converge", ok, json.dumps(di.get("consensus_virtual_last")))
    check("stale leaves: tip is the virtual", di.get("tip_is_virtual"))
    runs = [int(m.group(1)) for m in re.finditer(r"dagknight virtual: .* runs (\d+) deep", debuglog(0))]
    check("fork choice: engine runs per call <= 8", runs and max(runs) <= 8, "max %s" % (max(runs) if runs else None))

    # 9. restart
    st = stop(1)
    log("n1 stopped in %.1fs" % st)
    start(1)
    time.sleep(5)
    rpc(1, "addnode", "127.0.0.1:%d" % P[0], "onetry")
    ok, _ = settle(secs=90)
    check("restart: n1 back on the common tip, which is its virtual", ok and dkinfo(1).get("tip_is_virtual"))

    # 10. dual mining again
    for i in (0, 1):
        rpc(i, "setgenerate", True, 0, 1)
    time.sleep(60)
    for i in (0, 1):
        rpc(i, "setgenerate", False, 0)
    ok, _ = settle(secs=120)
    check("final: three nodes on one tip", ok, "heights %s" % heights())
    for i in range(NN):
        check("final: n%d tip is the virtual" % i, dkinfo(i).get("tip_is_virtual"))

    # 11. scrambled delivery to a fresh node
    step_scrambled(0)

    for i in range(NN):
        lg = debuglog(i)
        vals = [(float(m.group(2)), m.group(3), int(m.group(1))) for m in
                re.finditer(r"dagknight check: height \d+ parents \d+ window \d+ W (\d+) ([\d.]+) ms (\S+)", lg)]
        va = [v for v in vals if v[1] == "valid"]; rj = [v for v in vals if v[1] != "valid"]
        nv = sum(1 for v in vals if v[1] == "no-verdict")
        vt = [float(m.group(1)) for m in re.finditer(r"dagknight virtual: .* ([\d.]+) ms", lg)]
        log("TIMING n%d: checks %d valid-worst %s reject-worst %s no-verdict %d virtual calls %d worst %.2f ms" % (
            i, len(vals), max(va) if va else "-", max(rj) if rj else "-", nv, len(vt), max(vt) if vt else 0))
    for i in range(NN):
        log("STOP n%d exit after %.1fs" % (i, stop(i)))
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
        for i in range(4):
            subprocess.run(["pkill", "-f", "datadir=" + datadir(i) + "( |$)"])
    sys.exit(rc)
