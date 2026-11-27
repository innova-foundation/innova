#!/usr/bin/env python3
# Copyright (c) 2026 The Innova developers
# Distributed under the MIT/X11 software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# Driver for dagknight_fleet_regtest_test.sh: a 10-node regtest across the 5.2.0.5 fork F and
# DAGKnight height G. Three honest miners in two groups joined by direct and delayed links,
# partitions, an attacker releasing withheld side chains, stale leaves, restarts, a shielded CN
# earning and spending rewards. Every cycle ends in a checkpoint: one tip, tip is the virtual,
# DK selections and CN state equal on every node.
import base64, collections, json, os, random, re, shutil, socket, subprocess, sys, threading, time
import urllib.error, urllib.request

RUN = os.environ["FL_RUN"]
BIN = os.environ["FL_BIN"]
BASE = int(os.environ["FL_PORT_BASE"])
F = int(os.environ.get("FL_F", "4000"))
G = int(os.environ.get("FL_G", "4600"))
DUR = int(os.environ.get("FL_DUR", "9000"))
CN = os.environ.get("FL_CN", "1") == "1"
NN = 10
P = [BASE + i for i in range(NN)]
R = [BASE + 16 + i for i in range(NN)]
IDNS = [BASE + 32 + i for i in range(NN)]
PROXY_BASE = BASE + 48
MINERS = (0, 3, 6)
ATT = 9
TIMED = (2, 5, 8)
PASS = "fleet-pass"
# (from, to, delay ms range or None). Group A 0-4, group B 5-8, attacker 9 joins only to release.
LINKS = [(0, 1, None), (1, 2, None), (2, 3, None), (3, 4, (50, 150)), (0, 4, None), (0, 2, None),
         (5, 6, None), (6, 7, None), (7, 8, None), (5, 8, None), (5, 7, (40, 120)),
         (2, 5, None), (4, 7, (200, 500)), (1, 8, (100, 300))]
BRIDGES = [(2, 5), (4, 7), (1, 8)]
ATT_LINKS = [(9, 0), (9, 6)]
rng = random.Random(int(os.environ.get("FL_SEED", "5205")))
T0 = time.time()
results = []
stats = collections.defaultdict(list)


def log(*a):
    print("[%7.1f]" % (time.time() - T0), *a, flush=True)


def rpc(i, method, *params, timeout=600):
    req = urllib.request.Request("http://127.0.0.1:%d/" % R[i], json.dumps({"id": 1, "method": method, "params": list(params)}).encode())
    req.add_header("Authorization", "Basic " + base64.b64encode(b"fl:flpass").decode())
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
    if not ok:
        log("CHECK FAIL", name, detail)


def datadir(i):
    return os.path.join(RUN, "n%d" % i)


def configure(i):
    d = datadir(i)
    os.makedirs(d)
    open(os.path.join(d, "innova.conf"), "w").write(
        "regtest=1\nserver=1\nrpcuser=fl\nrpcpassword=flpass\nrpcport=%d\nport=%d\nidnsport=%d\nbind=127.0.0.1\n"
        "listen=1\nconnect=0\ndnsseed=0\nnobootstrap=1\nnosmsg=1\nupnp=0\nlistenonion=0\nstaking=0\nstakingmode=0\n"
        "nofinalityvoting=1\nregtestboundaryb=311\nregtestiv5rehearsal=1\nregtestmergeset=311\nregtestiv5feenote=311\n"
        "regtestcnpayee=%d\nregtestdagwork=%d\nregtestdagknightshadowheight=1\nregtestdagknightconsensus=%d\n"
        "dagknightlog=1\nprinttemplatetime=1\nlogtimestamps=1\n%s" % (R[i], P[i], IDNS[i], F, F, G,
                                                 "debug=1\nshowtimers=1\n" if i in TIMED else ""))


def start(i):
    subprocess.run([BIN, "-datadir=" + datadir(i), "-regtest", "-daemon"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(300):
        try:
            rpc(i, "getinfo")
            return
        except Exception:
            time.sleep(1)
    raise RuntimeError("node %d did not start" % i)


def pid(i):
    r = subprocess.run(["pgrep", "-f", "datadir=" + datadir(i) + "( |$)"], capture_output=True, text=True)
    p = r.stdout.split()
    return int(p[0]) if p else None


def stop(i):
    t = time.time()
    try:
        rpc(i, "stop")
    except Exception:
        pass
    while time.time() - t < 300:
        if pid(i) is None:
            return time.time() - t
        time.sleep(0.5)
    return -1


def mem(i):
    p = pid(i)
    if not p:
        return None
    try:
        s = open("/proc/%d/status" % p).read()
        return {k: int(re.search(k + r":\s+(\d+)", s).group(1)) for k in ("VmRSS", "VmHWM")}
    except Exception:
        return None


# ---- delayed links: a TCP relay that holds every chunk for its link's delay, order kept ----
class Delay:
    def __init__(self, port, target, lo, hi):
        self.port, self.target, self.lo, self.hi = port, target, lo, hi
        self.srv = socket.socket(); self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port)); self.srv.listen(16)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, _ = self.srv.accept()
                u = socket.create_connection(("127.0.0.1", self.target))
            except Exception:
                continue
            for a, b in ((c, u), (u, c)):
                q = collections.deque(); cv = threading.Condition()
                threading.Thread(target=self.reader, args=(a, b, q, cv), daemon=True).start()
                threading.Thread(target=self.writer, args=(a, b, q, cv), daemon=True).start()

    def reader(self, a, b, q, cv):
        last = 0.0
        while True:
            try:
                d = a.recv(65536)
            except Exception:
                d = b""
            last = max(last, time.time() + rng.uniform(self.lo, self.hi) / 1000.0)
            with cv:
                q.append((last, d)); cv.notify()
            if not d:
                return

    def writer(self, a, b, q, cv):
        while True:
            with cv:
                while not q:
                    cv.wait()
                t, d = q.popleft()
            w = t - time.time()
            if w > 0:
                time.sleep(w)
            try:
                if not d:
                    b.shutdown(socket.SHUT_WR); a.close(); b.close(); return
                b.sendall(d)
            except Exception:
                try:
                    a.close(); b.close()
                except Exception:
                    pass
                return


PORT_OF = {}  # (from, to) -> port dialled by "from"


def link_up(a, b):
    try:
        rpc(a, "addnode", "127.0.0.1:%d" % PORT_OF[(a, b)], "onetry")
    except Exception as e:
        log("addnode %d->%d: %s" % (a, b, e))


def link_down(a, b):
    try:
        rpc(a, "disconnectnode", "127.0.0.1:%d" % PORT_OF[(a, b)])
    except Exception:
        pass


def peers_of(i):
    try:
        return set(p["addr"] for p in rpc(i, "getpeerinfo"))
    except Exception:
        return set()


def ensure_links(links):
    for a, b in links:
        if "127.0.0.1:%d" % PORT_OF[(a, b)] not in peers_of(a):
            link_up(a, b)


def height(i):
    return rpc(i, "getblockcount")


def best(i):
    return rpc(i, "getbestblockhash")


def set_mining(on, nodes=MINERS):
    for i in nodes:
        try:
            if on:
                rpc(i, "setgenerate", True, 0, 1)
            else:
                rpc(i, "setgenerate", False, 0)
        except Exception as e:
            log("setgenerate n%d: %s" % (i, e))


def mine_to(i, target):
    """Single miner up to target (restarted if it stops short)."""
    while True:
        h = height(i)
        if h >= target:
            rpc(i, "setgenerate", False, 0)
            return
        mi = rpc(i, "getmininginfo")
        if not mi.get("cpumining"):
            rpc(i, "setgenerate", True, target - h, 1)
        time.sleep(1)


def settle(nodes, secs):
    t = time.time(); b = []
    while time.time() - t < secs:
        try:
            b = [best(i) for i in nodes]
        except Exception:
            b = []
        if b and len(set(b)) == 1:
            return True, time.time() - t, b[0]
        time.sleep(2)
    return False, time.time() - t, b


def honest_nodes():
    return list(range(NN - 1))


def drop_att(hold=0):
    """Takes the attacker links down, after hold seconds for a release to propagate."""
    if hold:
        time.sleep(hold)
    for a, b in ATT_LINKS:
        link_down(a, b)
    for _ in range(10):
        if not any("127.0.0.1:%d" % PORT_OF[(a, b)] in peers_of(a) for a, b in ATT_LINKS):
            return True
        time.sleep(1)
    return False


GROUP_A, GROUP_B = (0, 1, 2, 3, 4), (5, 6, 7, 8)


def live_window(tag, secs):
    """Mining on: samples every node's height and n0's msghand CPU; returns per-node max lag."""
    lag = collections.defaultdict(int); spread = []; p0 = pid(0); cpu0 = thread_cpu(p0, "msghand"); t0 = time.time()
    while time.time() - t0 < secs:
        hs = {}
        for i in range(NN):
            try:
                hs[i] = height(i)
            except Exception:
                pass
        if hs:
            top = max(hs.values())
            spread.append(top - min(hs[i] for i in honest_nodes() if i in hs))
            for i in honest_nodes():
                if i in hs:
                    lag[i] = max(lag[i], top - hs[i])
        time.sleep(3)
    cpu = (thread_cpu(p0, "msghand") - cpu0) / max(time.time() - t0, 1)
    stats["live_lag"].append((tag, dict(lag)))
    stats["live_spread_max"].append(max(spread or [0]))
    stats["n0_msghand_cpu"].append(round(cpu, 2))
    final = spread[-1] if spread else None
    stats["live_final_spread"].append(final)
    log("LIVE %s max lag %s final spread %s n0 msghand %.2f" % (tag, dict(lag), final, cpu))
    return lag, final


def thread_cpu(p, name):
    t = 0
    if not p:
        return 0
    try:
        for tid in os.listdir("/proc/%d/task" % p):
            st = open("/proc/%d/task/%s/stat" % (p, tid)).read()
            if name in st[st.index("(") + 1:st.rindex(")")]:
                f = st[st.rindex(")") + 2:].split()
                t += (int(f[11]) + int(f[12])) / 100.0
    except Exception:
        pass
    return t


# ---- CN ----
K = None
ZADDR = None


def cn_status(i):
    return rpc(i, "collateralnode", "statusshielded")


def cn_setup_prefork():
    global ZADDR
    rpc(0, "encryptwallet", PASS)
    for _ in range(120):
        if pid(0) is None:
            break
        time.sleep(1)
    start(0)
    ensure_links(BASE_LINKS)
    rpc(0, "walletpassphrase", PASS, 100000000)
    rpc(0, "z_createiv5seed")
    ZADDR = rpc(0, "z_getnewiv5address")["address"]
    mine_to(0, 2100)
    a = rpc(0, "getnewaddress")
    rpc(0, "sendtoaddress", a, 26000)
    mine_to(0, 2102)
    rpc(0, "z_shieldall", a)
    mine_to(0, 2900)
    rpc(0, "z_iv5transfer", ZADDR, 25000, 7, True)


def cn_register():
    global K
    r = rpc(0, "collateralnode", "registershielded", "confirm")
    K = r["key_image"]
    log("CN registered", K[:16], "earliest attestation", r.get("earliest_attestation_height"))


def cn_live():
    if not K:
        return False
    regs = rpc(0, "collateralnode", "statusshielded", K)["registrations"]
    return bool(regs) and regs[0]["live"]


# ---- events ----
def mine_dag(i, parents, mode):
    """regtestminedagblock, retried while the tip moves under the template."""
    for k in range(30):
        try:
            return rpc(i, "regtestminedagblock", parents, mode)
        except RuntimeError as e:
            if "CreateNewBlock failed" not in str(e) or k == 29:
                raise
            time.sleep(0.5)


def ev_partition():
    secs = rng.randint(60, 180)
    for a, b in BRIDGES:
        link_down(a, b)
    check("partition: attacker links down", drop_att())
    log("EVENT partition A|B for %ds" % secs)
    time.sleep(secs)
    ha, hb = height(0), height(6)
    ta, tb = best(0), best(6)
    # neither side may hold the other's tip before the heal
    leak = 0
    for i, t in ((6, ta), (0, tb)):
        try:
            rpc(i, "getblock", t); leak += 1
        except Exception:
            pass
    check("partition: groups isolated", leak == 0 or ta == tb, "tips %s %s" % (ta[:16], tb[:16]))
    ensure_links(BASE_LINKS)
    stats["partition"].append((secs, ha, hb, leak))


def ev_attacker_mine():
    """n9 syncs, goes dark, mines its own chain with the ordinary miner, then releases."""
    ensure_links(ATT_LINKS)
    settle([0, ATT], 60)
    for a, b in ATT_LINKS:
        link_down(a, b)
    secs = rng.randint(60, 240)
    h0 = height(ATT)
    rpc(ATT, "setgenerate", True, 0, 1)
    time.sleep(secs)
    rpc(ATT, "setgenerate", False, 0)
    n = height(ATT) - h0
    log("EVENT attacker withheld %d blocks over %ds, releasing" % (n, secs))
    stats["withheld_miner"].append(n)
    ensure_links(ATT_LINKS)
    drop_att(30)


def ev_side(i, d, k):
    """Node i goes dark, rewinds d blocks with invalidateblock, mines k blocks, announces the side
    chain while the rewind still holds, then reconsiders. Withheld chains for i=9, stale leaves else."""
    links = ATT_LINKS if i == ATT else [l for l in BASE_LINKS if i in l]
    ensure_links(links)
    settle([0, i], 60)
    for a, b in links:
        if a == i:
            link_down(a, b)
        else:
            link_down(a, b)
    h = height(i)
    cut = rpc(i, "getblockhash", h - d + 1)
    rpc(i, "invalidateblock", cut)
    h0 = height(i)
    rpc(i, "setgenerate", True, k, 1)
    t = time.time()
    while height(i) < h0 + k and time.time() - t < 300:
        time.sleep(1)
    rpc(i, "setgenerate", False, 0)
    side_tip, n = best(i), height(i) - h0
    ensure_links(links)
    time.sleep(15)
    rpc(i, "reconsiderblock", cut)
    seen = 0
    for j in (0, 6):
        try:
            rpc(j, "getblock", side_tip); seen += 1
        except Exception:
            pass
    if i == ATT:
        drop_att(15)
    log("EVENT n%d side chain from depth %d, %d blocks, tip seen by %d/2 honest probes" % (i, d, n, seen))
    stats["side"].append((i, d, n, seen))


def ev_attacker_side():
    ev_side(ATT, rng.choice([5, 15, 40, 100]), rng.choice([10, 30, 60]))


def ev_stale_leaves():
    for _ in range(3):
        ev_side(rng.choice([1, 7]), rng.randint(2, 60), rng.randint(1, 3))


def ev_restart():
    i = rng.choice([1, 2, 4, 5, 7, 8])
    t = stop(i)
    start(i)
    ensure_links(BASE_LINKS)
    log("EVENT restart n%d (stop %.1fs)" % (i, t))
    stats["restart"].append((i, t))


EVENTS = [ev_partition, ev_attacker_mine, ev_attacker_side, ev_stale_leaves, ev_partition, ev_restart]


# ---- checkpoint ----
def checkpoint(tag, all_nodes=True, live=True):
    if live:
        lag, final = live_window(tag, 60)
        check("%s: under mining, honest nodes within 30 blocks" % tag, final is not None and final <= 30,
              "lag %s" % dict(lag))
    set_mining(False)
    set_mining(False, (ATT,))
    nodes = list(range(NN)) if all_nodes else honest_nodes()
    ensure_links(BASE_LINKS + (ATT_LINKS if all_nodes else []))
    ok, secs, b = settle(nodes, 300)
    hs = []
    for i in nodes:
        try:
            hs.append(height(i))
        except Exception:
            hs.append(None)
    check("%s: all nodes on one tip" % tag, ok, "heights %s" % hs)
    stats["settle_s"].append(secs)
    for i in range(NN):
        check("%s: n%d running" % (tag, i), pid(i) is not None)
    h = hs[0] or 0
    if h >= G:
        for i in nodes:
            di = rpc(i, "getdagknightinfo")
            check("%s: n%d tip is the virtual" % (tag, i), di.get("tip_is_virtual"), json.dumps(di.get("consensus_virtual_last"))[:160])
        # same selection on every node for recent chain blocks and all of n0's DAG tips
        sample = [rpc(0, "getblockhash", x) for x in range(max(G, h - 15), h + 1)]
        sample += [t["hash"] for t in rpc(0, "getdagtips")][:16]
        nd = 0
        for bh in set(sample):
            sels = []
            for i in nodes:
                try:
                    s = rpc(i, "getdagknightselection", bh)
                    sels.append((s.get("selected_parent"), s.get("w"), s.get("verdict")))
                except Exception as e:
                    sels.append(("err", str(e)[-80:], None))
            known = [x for x in sels if x[0] != "err"]
            if len(known) < len(sels):
                stats["sel_unknown"].append((tag, bh[:16], len(sels) - len(known), [x[1] for x in sels if x[0] == "err"][:1]))
            if len(set(known)) > 1:
                nd += 1
                groups = collections.defaultdict(list)
                for i, x in zip(nodes, sels):
                    if x[0] == "err":
                        continue
                    groups["%s/%s/%s" % (str(x[0])[:16], x[1], x[2])].append(i)
                stats["sel_disagree"].append((tag, bh[:16], dict(groups)))
            else:
                stats["w"].append(sels[0][1])
        stats["sel_checked"].append(len(set(sample)))
        check("%s: DK selection identical on all nodes (%d blocks)" % (tag, len(set(sample))), nd == 0, "%d disagree" % nd)
    if K and cn_live():
        # Compare only nodes whose tip did not move around the read; an attacker reorg may
        # keep some nodes off the common tip, which is reported as not sampled.
        deadline, tries = time.time() + 180, 0
        while True:
            tries += 1
            pre = [rpc(i, "getbestblockhash") for i in nodes]
            hts = [rpc(i, "getblockcount") for i in nodes]
            st = [rpc(i, "collateralnode", "statusshielded")["state_hash"] for i in nodes]
            post = [rpc(i, "getbestblockhash") for i in nodes]
            agree = pre == post and len(set(post)) == 1
            if agree or time.time() > deadline:
                break
            time.sleep(2)
        groups = collections.defaultdict(set)
        for b0, b1, s in zip(pre, post, st):
            if b0 == b1:
                groups[b1].add(s)
        bad = [t[:16] for t, ss in groups.items() if len(ss) > 1]
        rows = ["n%d h=%d tip=%s cn=%s%s" % (i, ht, b1[:16], s[:16], "" if b0 == b1 else " moved")
                for i, ht, b0, b1, s in zip(nodes, hts, pre, post, st)]
        log("CNHASH %s %s tries=%d %s" % (tag, "sampled" if agree else "not-sampled", tries, " | ".join(rows)))
        check("%s: CN state hash equal on all nodes sharing a tip" % tag, not bad,
              "mismatch on tips %s; %s" % (bad, "; ".join(rows)))
        s0 = cn_status(0)
        stats["cn"].append((h, s0.get("reward_notes"), s0.get("unspent_rewards"), s0.get("spendable_rewards")))
    for i in MINERS:
        t = time.time()
        try:
            rpc(i, "getblocktemplate")
            stats["gbt_ms"].append((time.time() - t) * 1000)
        except Exception as e:
            stats["gbt_err"].append(str(e)[:100])
    for i in range(NN):
        m = mem(i)
        if m:
            stats["rss_kb"].append(m["VmRSS"])
    if all_nodes:
        drop_att()
    log("CHECKPOINT %s ok=%s settle=%.0fs height=%s" % (tag, ok, secs, hs[0]))
    return ok


BASE_LINKS = [(a, b) for a, b, _ in LINKS]


def analyze():
    out = {}
    for i in range(NN):
        lg = open(os.path.join(datadir(i), "regtest", "debug.log"), errors="replace").read()
        reorg = [int(m.group(1)) for m in re.finditer(r"REORGANIZE: Disconnect (\d+) blocks", lg)]
        chk = [(float(m.group(2)), m.group(3), m.group(4)) for m in
               re.finditer(r"dagknight check: height (\d+) parents \d+ window \d+ W \d+ ([\d.]+) ms (\S+) ?(.*)", lg)]
        bad = collections.Counter(c[2][:90] for c in chk if c[1] != "valid")
        virt = [float(m.group(1)) for m in re.finditer(r"dagknight virtual: .* ([\d.]+) ms", lg)]
        runs = [int(m.group(1)) for m in re.finditer(r"dagknight virtual: .* runs (\d+) deep", lg)]
        pb = [int(m.group(1)) for m in re.finditer(r"ProcessBlock: ACCEPTED total=(\d+)ms", lg)]
        cnb = [float(m.group(1)) for m in re.finditer(r"CreateNewBlock: height \d+ ([\d.]+)ms", lg)]
        errs = collections.Counter(re.sub(r"[0-9a-f]{16,}", "<h>", m.group(0))[:140] for m in
                                   re.finditer(r"ERROR: [^\n]*", lg))
        crash = [l for l in lg.splitlines() if re.search(r"Assertion|EXCEPTION|terminate called|Segmentation fault", l)]
        shadow = len(re.findall(r"dagknight-shadow: disagree", lg))
        out[i] = dict(reorgs=len(reorg), reorg_max=max(reorg) if reorg else 0,
                      reorg_hist=dict(collections.Counter(min(r, 50) for r in reorg)),
                      dk_checks=len(chk), dk_invalid=sum(1 for c in chk if c[1] == "invalid"),
                      dk_noverdict=sum(1 for c in chk if c[1] == "no-verdict"),
                      dk_check_worst_ms=max([c[0] for c in chk] or [0]), dk_reasons=dict(bad.most_common(8)),
                      virtual_calls=len(virt), virtual_worst_ms=max(virt or [0]), runs_max=max(runs or [0]),
                      processblock_n=len(pb), processblock_worst_ms=max(pb or [0]),
                      processblock_p99_ms=sorted(pb)[int(len(pb) * 0.99)] if pb else 0,
                      template_n=len(cnb), template_worst_ms=max(cnb or [0]),
                      errors=dict(errs.most_common(12)), crash_lines=crash[:5], shadow_disagree=shadow,
                      mem=mem(i))
    return out


def main():
    shutil.rmtree(RUN, ignore_errors=True)
    port = PROXY_BASE
    for a, b, dl in LINKS:
        if dl:
            Delay(port, P[b], dl[0], dl[1]); PORT_OF[(a, b)] = port; port += 1
        else:
            PORT_OF[(a, b)] = P[b]
    for a, b in ATT_LINKS:
        PORT_OF[(a, b)] = P[b]
    for i in range(NN):
        configure(i)
        start(i)
    ensure_links(BASE_LINKS)
    time.sleep(5)
    log("conns", [rpc(i, "getconnectioncount") for i in range(NN)])
    log("F %d G %d DUR %ds CN %s" % (F, G, DUR, CN))

    if CN:
        mine_to(0, 311)
        cn_setup_prefork()
        mine_to(0, F - 2)
        try:
            rpc(0, "collateralnode", "registershielded", "confirm")
            check("CN: registration refused before F", False)
        except Exception as e:
            check("CN: registration refused before F", "has not activated" in str(e), str(e)[:100])
        mine_to(0, F - 1)
        checkpoint("pre-F", live=False)
        cn_register()
    else:
        mine_to(0, F - 30)
        checkpoint("pre-F", live=False)

    # sustained mixed operation across F and G
    t_mixed = time.time(); cyc = 0; crossed_g = False
    spend_txid = None
    while time.time() - t_mixed < DUR:
        cyc += 1
        set_mining(True)
        ev = EVENTS[cyc % len(EVENTS)] if height(0) > F + 20 else (lambda: time.sleep(90))
        try:
            ev()
        except Exception as e:
            log("EVENT error", getattr(ev, "__name__", "?"), e)
            stats["event_err"].append(str(e)[:160])
        time.sleep(rng.randint(30, 90))
        if K and not cn_live():
            try:
                rpc(0, "collateralnode", "advanceshielded", K)
            except Exception:
                pass
        checkpoint("c%d" % cyc)
        h = height(0)
        if h >= G and not crossed_g:
            crossed_g = True
            log("crossed G at cycle %d" % cyc)
        if K and cn_live() and spend_txid is None:
            s = cn_status(0)
            if float(s.get("spendable_rewards", 0)) > 2:
                bal = rpc(0, "z_gettotalbalance")["shielded"]
                other = bal - float(s["spendable_rewards"])
                try:
                    spend_txid = rpc(0, "z_iv5transfer", ZADDR, round(other + 1, 8))["txid"]
                    log("CN reward spend", spend_txid, "at height", h)
                except Exception as e:
                    stats["spend_err"].append(str(e)[:400])
    final = checkpoint("final")
    if not crossed_g:
        set_mining(True, (0,))
        mine_to(0, G + 50)
        checkpoint("finalG", live=False)
    h = height(0)
    check("crossed F and G", h > G and h > F, "height %d" % h)
    if CN:
        check("CN: registration live", cn_live())
        cn = stats["cn"]
        check("CN: rewards credited", bool(cn) and (cn[-1][1] or 0) >= 3, str(cn[-1:] if cn else None))
        check("CN: reward spend sent", spend_txid is not None, str(stats["spend_err"][-1:]))
        if spend_txid:
            confs = []
            for i in honest_nodes():
                try:
                    confs.append(rpc(i, "getrawtransaction", spend_txid, 1).get("confirmations", 0))
                except Exception as e:
                    confs.append(str(e)[:40])
            check("CN: reward spend confirmed on all nodes", all(isinstance(c, int) and c > 0 for c in confs), str(confs))
    an = analyze()
    for i in range(NN):
        log("STOP n%d %.1fs" % (i, stop(i)))
    summary = {"height": h, "elapsed_s": round(time.time() - T0), "mixed_s": round(time.time() - t_mixed), "cycles": cyc,
               "settle_max_s": max(stats["settle_s"] or [0]),
               "live_spread_max": max(stats["live_spread_max"] or [0]), "live_final_spread": stats["live_final_spread"],
               "live_lag_n0_max": max([l.get(0, 0) for _, l in stats["live_lag"]] or [0]),
               "n0_msghand_cpu": stats["n0_msghand_cpu"], "gbt_ms_max": max(stats["gbt_ms"] or [0]),
               "rss_peak_kb_sampled": max(stats["rss_kb"] or [0]),
               "sel_blocks_checked": sum(stats["sel_checked"]), "sel_disagree": stats["sel_disagree"][:10],
               "sel_unknown_n": len(stats["sel_unknown"]), "sel_unknown": stats["sel_unknown"][:4],
               "w_max": max(stats["w"] or [0]), "partitions": stats["partition"], "withheld_miner": stats["withheld_miner"],
               "side": stats["side"], "restarts": stats["restart"], "cn": stats["cn"][-3:], "spend": spend_txid,
               "event_err": stats["event_err"][:10], "stale_err": stats["stale_err"][:5], "gbt_err": stats["gbt_err"][:5]}
    print("SUMMARY " + json.dumps(summary))
    for i in range(NN):
        print("NODE n%d %s" % (i, json.dumps(an[i])))
    npass = sum(1 for r in results if r[1])
    print("CHECKS %d/%d passed" % (npass, len(results)))
    for r in results:
        if not r[1]:
            print("  FAIL %s %s" % (r[0], r[2][:300]))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    rc = 1
    try:
        rc = main()
    finally:
        for i in range(NN):
            subprocess.run(["pkill", "-f", "datadir=" + datadir(i) + "( |$)"])
    sys.exit(rc)
