// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "dagknight_shadow.h"

#include "dag.h"
#include "main.h"
#include "util.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <pthread.h>
#include <set>
#if defined(__linux__)
#include <sys/resource.h>
#elif defined(__APPLE__)
#include <pthread/qos.h>
#elif defined(WIN32)
#include <windows.h>
#endif

int nRegtestDAGKnightShadowHeight = -1;

int GetDAGKnightShadowHeight()
{
    if (fRegTest)
        return nRegtestDAGKnightShadowHeight >= 0 ? nRegtestDAGKnightShadowHeight : GetForkHeightDAG();
    if (fTestNet)
        return GetForkHeightDAG();
    return MAINNET_FORK_5205_HEIGHT;
}

int nRegtestDAGKnightConsensusHeight = -1;

int GetDAGKnightConsensusHeight()
{
    if (fRegTest)
        return nRegtestDAGKnightConsensusHeight >= 0 ? nRegtestDAGKnightConsensusHeight : PRIVACY_VNEXT_HEIGHT_UNSET;
    if (fTestNet)
        return PRIVACY_VNEXT_HEIGHT_UNSET;
    return MAINNET_DAGKNIGHT_CONSENSUS_HEIGHT;
}

bool IsDAGKnightConsensusActiveAtHeight(int nHeight)
{
    return GetDAGKnightConsensusHeight() != PRIVACY_VNEXT_HEIGHT_UNSET && nHeight >= GetDAGKnightConsensusHeight();
}

namespace {

typedef std::chrono::steady_clock clk;

struct Item
{
    uint256 hash;
    int nHeight;
    std::vector<uint256> vParents;
    uint256 hashCurrent;     // the node's selected parent, read on the validation thread
    bool fAnchor;
    uint256 nScore;          // the node's selection score
};

struct Node
{
    int nHeight = 0;
    std::vector<uint256> vParents;
    uint256 hashDKParent;
    int64_t nPast = 0;
    uint256 nScore;
    bool fSeed = true;
    int nChildren = 0;
};

class Samples
{
    std::vector<double> v;
    size_t pos = 0;
public:
    double dMax = 0;
    void Add(double d)
    {
        dMax = std::max(dMax, d);
        if (v.size() < 4096) v.push_back(d);
        else { v[pos] = d; pos = (pos + 1) % v.size(); }
    }
    double Pct(double p) const
    {
        if (v.empty()) return 0;
        std::vector<double> c(v);
        size_t i = std::min(c.size() - 1, (size_t)(p * c.size()));
        std::nth_element(c.begin(), c.begin() + i, c.end());
        return c[i];
    }
};

std::string Short(const uint256& h) { return h.GetHex().substr(0, 16); }

class Shadow
{
public:
    std::mutex mtx;
    std::condition_variable cv, cvIdle;
    std::deque<Item> queue;
    bool fStop = false, fRunning = false, fBusy = false, fVirtualDirty = false;
    std::atomic<bool> fAbort{false};
    pthread_t thread;
    std::unique_ptr<dagknight::IRule> rule;
    dagknight::Limits limits;
    CDKShadowStats stats;
    Samples blockMs, virtualMs;
    double dEnqueueTotalUs = 0;
    std::map<uint256, CDKShadowBlockResult> results;
    std::deque<uint256> resultOrder;

    // worker-only
    std::map<uint256, Node> store;
    std::map<uint256, int> pendingChildren;
    int nTop = 0;
    uint64_t nInserts = 0;
    uint256 hashLastLogged, hashLastLoggedCur;
    uint256 hashBest;  // mtx; published by the validation thread
    uint64_t nBestSeq = 0, nBestComparedSeq = 0, nQueuedAtBest = 0, nPopped = 0;  // mtx

    void Insert(const Item& it)
    {
        Node& n = store[it.hash];
        n.nHeight = it.nHeight;
        n.vParents = it.vParents;
        n.nScore = it.nScore;
        nTop = std::max(nTop, it.nHeight);
        for (const uint256& p : it.vParents)
        {
            auto pi = store.find(p);
            if (pi != store.end()) pi->second.nChildren++;
            else pendingChildren[p]++;
        }
        auto pc = pendingChildren.find(it.hash);
        if (pc != pendingChildren.end()) { n.nChildren += pc->second; pendingChildren.erase(pc); }
        if (++nInserts % 1024 == 0) Prune();
    }

    void Prune()
    {
        const int nFloor = nTop - 4 * DK_SHADOW_WINDOW_DEPTH;
        for (auto it = store.begin(); it != store.end();)
            if (it->second.nHeight < nFloor) it = store.erase(it); else ++it;
        if (pendingChildren.size() > 4096) pendingChildren.clear();
    }

    // Window: in-store ancestors of vStart within DK_SHADOW_WINDOW_DEPTH heights, topologically ordered.
    // vBlocks[0] is the root standing for everything outside. False on overflow.
    bool BuildWindow(const std::vector<uint256>& vStart, std::vector<uint256>& vOrder,
                     std::map<uint256, int>& mapIdx, std::vector<dagknight::Block>& vBlocks, bool& fExact)
    {
        const int nFloor = nTop - DK_SHADOW_WINDOW_DEPTH;
        std::set<uint256> seen;
        std::vector<uint256> stack;
        for (const uint256& h : vStart) stack.push_back(h);
        std::vector<uint256> members;
        while (!stack.empty())
        {
            uint256 h = stack.back();
            stack.pop_back();
            if (seen.count(h)) continue;
            seen.insert(h);
            auto it = store.find(h);
            if (it == store.end() || it->second.nHeight < nFloor) continue;
            members.push_back(h);
            if ((int)members.size() > DK_SHADOW_WINDOW_MAX) return false;
            for (const uint256& p : it->second.vParents) stack.push_back(p);
        }
        // Kahn over in-window parent links
        std::set<uint256> inWin(members.begin(), members.end());
        std::map<uint256, int> indeg;
        std::map<uint256, std::vector<uint256>> kids;
        for (const uint256& h : members)
        {
            int d = 0;
            for (const uint256& p : store[h].vParents)
                if (inWin.count(p)) { d++; kids[p].push_back(h); }
            indeg[h] = d;
        }
        std::set<uint256> ready;
        for (const uint256& h : members) if (indeg[h] == 0) ready.insert(h);
        vOrder.clear();
        while (!ready.empty())
        {
            uint256 h = *ready.begin();
            ready.erase(ready.begin());
            vOrder.push_back(h);
            for (const uint256& c : kids[h]) if (--indeg[c] == 0) ready.insert(c);
        }
        if (vOrder.size() != members.size()) return false;
        // equal |past| ranks by the node's score, then lower hash higher, as the node selects
        std::vector<uint256> sorted(vOrder);
        std::sort(sorted.begin(), sorted.end(), [&](const uint256& a, const uint256& b) {
            const uint256& sa = store[a].nScore; const uint256& sb = store[b].nScore;
            return sa != sb ? sa < sb : b < a;
        });
        std::map<uint256, uint64_t> mapKey;
        for (size_t i = 0; i < sorted.size(); i++) mapKey[sorted[i]] = (uint64_t)i + 1;
        mapIdx.clear();
        for (size_t i = 0; i < vOrder.size(); i++) mapIdx[vOrder[i]] = (int)i + 1;
        vBlocks.assign(vOrder.size() + 1, dagknight::Block());
        vBlocks[0].nPast = 0;
        fExact = true;
        int64_t nMinPast = INT64_MAX;
        for (const uint256& h : vOrder) nMinPast = std::min(nMinPast, store[h].nPast);
        for (size_t i = 0; i < vOrder.size(); i++)
        {
            const Node& n = store[vOrder[i]];
            dagknight::Block& b = vBlocks[i + 1];
            b.nKey = mapKey[vOrder[i]];
            b.nPast = n.nPast - nMinPast + 1;
            if (n.fSeed) fExact = false;
            int nBestPar = -1;
            for (const uint256& p : n.vParents)
            {
                auto mi = mapIdx.find(p);
                if (mi == mapIdx.end()) continue;
                b.vParents.push_back(mi->second);
                if (nBestPar < 0 || store[p].nPast > store[vOrder[nBestPar - 1]].nPast) nBestPar = mi->second;
            }
            if (b.vParents.empty()) { b.vParents.push_back(0); b.nSelectedParent = 0; continue; }
            auto si = mapIdx.find(n.hashDKParent);
            if (si != mapIdx.end() && std::find(b.vParents.begin(), b.vParents.end(), si->second) != b.vParents.end())
                b.nSelectedParent = si->second;
            else
            {
                b.nSelectedParent = nBestPar;
                fExact = false;
            }
        }
        return true;
    }

    // mtx held; true when the block disagrees
    bool Tally(const CDKShadowBlockResult& r)
    {
        if (r.nStatus != dagknight::OK || r.fOutOfWindow) return false;
        if (r.fAgree) { stats.nAgree++; return false; }
        stats.nDisagree++;
        return true;
    }

    void Count(const CDKShadowBlockResult& r)
    {
        const int nStatus = r.nStatus;
        if (r.fOutOfWindow) stats.nOutOfWindow++;
        else if (nStatus == dagknight::TIMEOUT) stats.nTimeout++;
        else if (nStatus == dagknight::MEMORY) stats.nMemory++;
        else if (nStatus != dagknight::OK) stats.nInvalid++;
    }

    void ProcessBlock(const Item& it)
    {
        if (store.count(it.hash)) return;
        Insert(it);
        Node& node = store[it.hash];
        CDKShadowBlockResult r;
        r.nParents = (int)it.vParents.size();
        bool fAllParents = true;
        for (const uint256& p : it.vParents) if (!store.count(p)) fAllParents = false;
        const clk::time_point t0 = clk::now();
        if (it.vParents.size() == 1)
        {
            r.nStatus = dagknight::OK;
            r.hashDKParent = it.vParents[0];
            r.nLevels = 0;
            r.nWindow = 1;
            auto pi = store.find(it.vParents[0]);
            r.fExact = pi != store.end() && !pi->second.fSeed;
            node.nPast = pi != store.end() ? pi->second.nPast + 1 : 0;
        }
        else
        {
            std::vector<uint256> vOrder;
            std::map<uint256, int> mapIdx;
            std::vector<dagknight::Block> vBlocks;
            bool fExact = false;
            if (!BuildWindow(it.vParents, vOrder, mapIdx, vBlocks, fExact))
            {
                r.nStatus = dagknight::INVALID;
                r.strError = "window";
            }
            else
            {
                dagknight::Block self;
                for (const uint256& p : it.vParents)
                {
                    auto mi = mapIdx.find(p);
                    if (mi != mapIdx.end()) self.vParents.push_back(mi->second);
                }
                if (self.vParents.size() != it.vParents.size())
                {
                    // a parent below the window floor or missing from the store: nothing to compare
                    r.fOutOfWindow = true;
                    r.strError = "out_of_window";
                }
                self.nKey = (uint64_t)vOrder.size() + 1;
                self.nPast = 0;
                vBlocks.push_back(self);
                const int nSelf = (int)vBlocks.size() - 1;
                r.nWindow = nSelf - 1;
                dagknight::Result res;
                if (!r.fOutOfWindow) res = rule->Run(vBlocks, std::vector<int>(1, nSelf), limits);
                r.nStatus = res.status;
                r.strError = res.strError;
                {
                    std::lock_guard<std::mutex> lk(mtx);
                    stats.nPeakBytes = std::max(stats.nPeakBytes, res.nPeakBytes);
                }
                if (res.status == dagknight::OK)
                {
                    const int sp = res.vSelectedParent[nSelf];
                    if (sp > 0) r.hashDKParent = vOrder[sp - 1];
                    r.nLevels = (int)res.vBlockTrace[nSelf].size();
                    for (const dagknight::Level& L : res.vBlockTrace[nSelf]) r.nTopRank = std::max(r.nTopRank, L.k);
                    r.fExact = fExact && fAllParents && sp > 0;
                    if (sp > 0)
                        node.nPast = store[r.hashDKParent].nPast + res.vPastCount[nSelf] - res.vPastCount[sp];
                }
            }
        }
        r.dMs = std::chrono::duration<double, std::milli>(clk::now() - t0).count();
        node.hashDKParent = r.hashDKParent;
        node.fSeed = !fAllParents || r.nStatus != dagknight::OK;
        r.nPast = node.nPast;
        r.hashCurrentParent = it.hashCurrent;
        r.strCurrentSource = it.fAnchor ? "anchor" : "primary_parent";
        r.fAgree = r.nStatus == dagknight::OK && r.hashDKParent == r.hashCurrentParent;
        if (r.nStatus != dagknight::OK && !r.fOutOfWindow && !fAbort.load())
            printf("dagknight-shadow: block %s height %d aborted: %s %s (%.2f ms)\n", Short(it.hash).c_str(),
                   it.nHeight, dagknight::StatusName((dagknight::Status)r.nStatus), r.strError.c_str(), r.dMs);

        bool fDisagree;
        {
        std::lock_guard<std::mutex> lk(mtx);
        stats.nProcessed++;
        stats.nStoreSize = (int)store.size();
        if (r.nParents == 1) stats.nSingleParent++;
        Count(r);
        if (r.nStatus == dagknight::OK)
            stats.nMaxTopRank = std::max(stats.nMaxTopRank, r.nTopRank);
        fDisagree = Tally(r);
        stats.nMaxWindow = std::max(stats.nMaxWindow, r.nWindow);
        if (r.nParents > 1) blockMs.Add(r.dMs);
        if (!results.count(it.hash)) resultOrder.push_back(it.hash);
        results[it.hash] = r;
        while ((int)resultOrder.size() > DK_SHADOW_RESULTS_MAX)
        {
            results.erase(resultOrder.front());
            resultOrder.pop_front();
        }
        }
        if (fDisagree)
            printf("dagknight-shadow: disagree block %s height %d rule %s current %s (%s) rank %d window %d %.2f ms\n",
                   Short(it.hash).c_str(), it.nHeight, Short(r.hashDKParent).c_str(), Short(r.hashCurrentParent).c_str(),
                   r.strCurrentSource.c_str(), r.nTopRank, r.nWindow, r.dMs);
    }

    void ProcessVirtual()
    {
        std::vector<uint256> tips;
        int64_t M = INT64_MIN;
        const int nFloor = nTop - DK_SHADOW_WINDOW_DEPTH;
        for (const auto& kv : store)
            if (kv.second.nChildren == 0 && kv.second.nHeight >= nFloor) M = std::max(M, kv.second.nPast);
        for (const auto& kv : store)
            if (kv.second.nChildren == 0 && kv.second.nHeight >= nFloor && kv.second.nPast >= M - DK_SHADOW_ZONE_MAX)
                tips.push_back(kv.first);
        if (tips.empty()) return;
        const clk::time_point t0 = clk::now();
        uint256 hashDK;
        int nStatus = dagknight::OK, nRank = -1, nLevels = 0;
        if (tips.size() == 1)
            hashDK = tips[0];
        else
        {
            std::vector<uint256> vOrder;
            std::map<uint256, int> mapIdx;
            std::vector<dagknight::Block> vBlocks;
            bool fExact = false;
            if (!BuildWindow(tips, vOrder, mapIdx, vBlocks, fExact))
                nStatus = dagknight::INVALID;
            else
            {
                std::vector<int> vTipIdx;
                for (const uint256& t : tips) vTipIdx.push_back(mapIdx[t]);
                dagknight::Result res = rule->Run(vBlocks, vTipIdx, limits);
                nStatus = res.status;
                if (res.status == dagknight::OK && res.nSelected > 0)
                {
                    hashDK = vOrder[res.nSelected - 1];
                    nLevels = (int)res.vTrace.size();
                    for (const dagknight::Level& L : res.vTrace) nRank = std::max(nRank, L.k);
                }
                std::lock_guard<std::mutex> lk(mtx);
                stats.nPeakBytes = std::max(stats.nPeakBytes, res.nPeakBytes);
            }
        }
        const double dMs = std::chrono::duration<double, std::milli>(clk::now() - t0).count();
        bool fLog = false;
        uint256 hashCur;
        {
        std::lock_guard<std::mutex> lk(mtx);
        stats.nVirtualRuns++;
        stats.nVirtualStatus = nStatus;
        stats.nVirtualCandidates = (int)tips.size();
        stats.nVirtualTopRank = nRank;
        stats.nVirtualLevels = nLevels;
        if (tips.size() > 1) virtualMs.Add(dMs);
        if (nStatus != dagknight::OK) { stats.nVirtualAborted++; return; }
        stats.hashVirtual = hashDK;
        // compare once per published tip, over exactly the blocks the node had when it published it
        if (hashBest == 0 || nBestSeq == nBestComparedSeq) return;
        if (nPopped + stats.nDropped != nQueuedAtBest) { stats.nVirtualSkipped++; nBestComparedSeq = nBestSeq; return; }
        nBestComparedSeq = nBestSeq;
        hashCur = hashBest;
        stats.hashVirtualCurrent = hashCur;
        stats.fVirtualAgree = hashCur == hashDK;
        if (stats.fVirtualAgree) stats.nVirtualAgree++;
        else
        {
            stats.nVirtualDisagree++;
            // a tip the node has not connected yet is not a disagreement worth a line
            if (store.count(hashCur) && (hashDK != hashLastLogged || hashCur != hashLastLoggedCur))
            {
                hashLastLogged = hashDK;
                hashLastLoggedCur = hashCur;
                fLog = true;
            }
        }
        }
        if (fLog)
            printf("dagknight-shadow: disagree virtual rule %s current %s candidates %d rank %d %.2f ms\n",
                   Short(hashDK).c_str(), Short(hashCur).c_str(), (int)tips.size(), nRank, dMs);
    }

    void Loop()
    {
        while (true)
        {
            Item it;
            bool fVirtual = false;
            {
                std::unique_lock<std::mutex> lk(mtx);
                fBusy = false;
                cvIdle.notify_all();
                cv.wait(lk, [&] { return fStop || !queue.empty() || fVirtualDirty; });
                if (fStop) return;
                fBusy = true;
                if (!queue.empty())
                {
                    it = std::move(queue.front());
                    queue.pop_front();
                    nPopped++;
                }
                else
                {
                    fVirtual = true;
                    fVirtualDirty = false;
                }
            }
            if (fVirtual) ProcessVirtual();
            else ProcessBlock(it);
        }
    }
};

std::atomic<Shadow*> g_shadow{NULL};

void* ShadowThread(void* p)
{
    RenameThread("innova-dkshadow");
    // lowest priority for this thread only; validation keeps the CPU
#if defined(__linux__)
    setpriority(PRIO_PROCESS, 0, 19);
#elif defined(__APPLE__)
    pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
#elif defined(WIN32)
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE);
#endif
    static_cast<Shadow*>(p)->Loop();
    return NULL;
}

} // namespace

bool StartDAGKnightShadow(std::string& strError)
{
    if (g_shadow) return true;
    if (!GetBoolArg("-dagknightshadow", true)) return true;
    const std::string strRule = GetArg("-dagknightshadowrule", "innova");
    std::unique_ptr<dagknight::IRule> rule = dagknight::MakeRule(strRule);
    if (!rule) { strError = "unknown -dagknightshadowrule " + strRule; return false; }
    const int64_t nTimeout = GetArg("-dagknightshadowtimeout", DK_SHADOW_DEFAULT_TIMEOUT_MS);
    const int64_t nMaxMB = GetArg("-dagknightshadowmaxmb", DK_SHADOW_DEFAULT_MAX_MB);
    if (nTimeout < 1 || nTimeout > 600000) { strError = "-dagknightshadowtimeout out of range"; return false; }
    if (nMaxMB < 16 || nMaxMB > 65536) { strError = "-dagknightshadowmaxmb out of range"; return false; }
    Shadow* s = new Shadow();
    s->rule = std::move(rule);
    s->limits.nTimeoutMs = nTimeout;
    s->limits.nMaxBytes = (size_t)nMaxMB << 20;
    s->limits.fOpt = true;
    s->limits.pfAbort = &s->fAbort;
    s->stats.fEnabled = true;
    s->stats.strRule = strRule;
    s->stats.nStartHeight = GetDAGKnightShadowHeight();
    s->stats.nTimeoutMs = nTimeout;
    s->stats.nMaxBytes = (int64_t)s->limits.nMaxBytes;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, (size_t)64 << 20);  // colouring recursion follows the selected chain
    const int rc = pthread_create(&s->thread, &attr, ShadowThread, s);
    pthread_attr_destroy(&attr);
    if (rc != 0)
    {
        delete s;
        printf("dagknight-shadow: cannot start the worker thread, shadow disabled\n");
        return true;
    }
    s->fRunning = true;
    s->stats.fRunning = true;
    g_shadow = s;
    printf("dagknight-shadow: rule %s from height %d, timeout %d ms, memory %d MB\n", strRule.c_str(),
              s->stats.nStartHeight, (int)nTimeout, (int)nMaxMB);

    // Replay the recent DAG so the first live blocks see a full window.
    std::vector<std::pair<uint256, std::pair<int, std::vector<uint256>>>> vReplay;
    {
        LOCK(cs_main);
        if (pindexBest && pindexBest->phashBlock)
        {
            std::lock_guard<std::mutex> lk(s->mtx);
            s->hashBest = pindexBest->GetBlockHash();
        }
        if (pindexBest && pindexBest->nHeight >= s->stats.nStartHeight)
        {
            const int nFrom = std::max(s->stats.nStartHeight, pindexBest->nHeight - 2 * DK_SHADOW_WINDOW_DEPTH);
            std::map<uint256, std::pair<int, std::vector<uint256>>> mapRec;
            for (const uint256& h : g_dagManager.GetVerticesAbove(nFrom - 1))
            {
                std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(h);
                CBlockDAGData data;
                if (mi != mapBlockIndex.end() && g_dagManager.GetDAGData(h, data) && !data.vDAGParents.empty())
                    mapRec[h] = std::make_pair(mi->second->nHeight, data.vDAGParents);
            }
            // parents first
            std::map<uint256, int> indeg;
            std::map<uint256, std::vector<uint256>> kids;
            std::set<std::pair<int, uint256>> ready;
            for (const auto& kv : mapRec)
            {
                int d = 0;
                for (const uint256& p : kv.second.second)
                    if (mapRec.count(p)) { d++; kids[p].push_back(kv.first); }
                indeg[kv.first] = d;
                if (d == 0) ready.insert(std::make_pair(kv.second.first, kv.first));
            }
            while (!ready.empty())
            {
                const uint256 h = ready.begin()->second;
                ready.erase(ready.begin());
                vReplay.push_back(std::make_pair(h, mapRec[h]));
                for (const uint256& c : kids[h])
                    if (--indeg[c] == 0) ready.insert(std::make_pair(mapRec[c].first, c));
            }
        }
    }
    for (const auto& r : vReplay)
        DAGKnightShadowOnBlock(r.first, r.second.first, r.second.second);
    if (!vReplay.empty())
        printf("dagknight-shadow: replayed %d recent blocks\n", (int)vReplay.size());
    return true;
}

void StopDAGKnightShadow()
{
    Shadow* s = g_shadow;
    if (!s) return;
    {
        std::lock_guard<std::mutex> lk(s->mtx);
        s->fStop = true;
        s->stats.fRunning = false;
    }
    s->fAbort = true;
    s->cv.notify_all();
    pthread_join(s->thread, NULL);
    // Retired, not freed: a validation or RPC thread may still hold the pointer. Callers see fStop.
    std::lock_guard<std::mutex> lk(s->mtx);
    s->queue.clear();
    s->results.clear();
    s->resultOrder.clear();
    s->store.clear();
    s->pendingChildren.clear();
    s->rule.reset();
    static std::vector<Shadow*> vRetired;
    vRetired.push_back(s);
    g_shadow = NULL;
}

void DAGKnightShadowOnBlock(const uint256& hash, int nHeight, const std::vector<uint256>& vParents)
{
    Shadow* s = g_shadow;
    if (!s || nHeight < s->stats.nStartHeight || vParents.empty()) return;
    const clk::time_point t0 = clk::now();
    uint256 hashCurrent;
    const bool fAnchor = g_dagManager.GetAnchorSelectedParent(hash, hashCurrent);
    if (!fAnchor) hashCurrent = vParents[0];
    uint256 nScore;
    CDAGAnchorRecord rec;
    CBlockDAGData data;
    if (g_dagManager.GetAnchorRecord(hash, rec) && rec.nScore != 0) nScore = rec.nScore;
    else if (g_dagManager.GetDAGData(hash, data) && data.nDAGScore != 0) nScore = data.nDAGScore;
    else
    {
        std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hash);
        if (mi != mapBlockIndex.end() && mi->second) nScore = mi->second->nChainTrust;
    }
    {
        std::lock_guard<std::mutex> lk(s->mtx);
        if (s->fStop) return;
        if ((int)s->queue.size() >= DK_SHADOW_QUEUE_MAX)
        {
            s->queue.pop_front();
            s->stats.nDropped++;
        }
        s->queue.push_back(Item{hash, nHeight, vParents, hashCurrent, fAnchor, nScore});
        s->fVirtualDirty = true;
        s->stats.nQueued++;
        const double us = std::chrono::duration<double, std::micro>(clk::now() - t0).count();
        s->dEnqueueTotalUs += us;
        s->stats.dEnqueueMaxUs = std::max(s->stats.dEnqueueMaxUs, us);
    }
    s->cv.notify_one();
}

void DAGKnightShadowOnBestTip(const uint256& hash)
{
    Shadow* s = g_shadow;
    if (!s) return;
    {
        std::lock_guard<std::mutex> lk(s->mtx);
        if (s->fStop || s->hashBest == hash) return;
        s->hashBest = hash;
        s->nBestSeq++;
        s->nQueuedAtBest = s->stats.nQueued;
        s->fVirtualDirty = true;
    }
    s->cv.notify_one();
}

bool GetDAGKnightShadowResult(const uint256& hash, CDKShadowBlockResult& out)
{
    Shadow* s = g_shadow;
    if (!s) return false;
    std::lock_guard<std::mutex> lk(s->mtx);
    auto it = s->results.find(hash);
    if (it == s->results.end()) return false;
    out = it->second;
    return true;
}

CDKShadowStats GetDAGKnightShadowStats()
{
    Shadow* s = g_shadow;
    if (!s)
    {
        CDKShadowStats st;
        st.nStartHeight = GetDAGKnightShadowHeight();
        return st;
    }
    std::lock_guard<std::mutex> lk(s->mtx);
    CDKShadowStats st = s->stats;
    st.nQueueDepth = (int)s->queue.size();
    st.nResults = (int)s->results.size();
    st.dBlockP50 = s->blockMs.Pct(0.5);
    st.dBlockP99 = s->blockMs.Pct(0.99);
    st.dBlockMax = s->blockMs.dMax;
    st.dVirtualP50 = s->virtualMs.Pct(0.5);
    st.dVirtualP99 = s->virtualMs.Pct(0.99);
    st.dVirtualMax = s->virtualMs.dMax;
    st.dEnqueueAvgUs = st.nQueued ? s->dEnqueueTotalUs / st.nQueued : 0;
    return st;
}

bool DAGKnightShadowWaitIdle(int64_t nTimeoutMs)
{
    Shadow* s = g_shadow;
    if (!s) return false;
    std::unique_lock<std::mutex> lk(s->mtx);
    return s->cvIdle.wait_for(lk, std::chrono::milliseconds(nTimeoutMs),
                              [&] { return s->queue.empty() && !s->fBusy && !s->fVirtualDirty; });
}
