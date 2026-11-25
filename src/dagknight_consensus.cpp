// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "dagknight_consensus.h"

#include "dag.h"
#include "dagknight.h"
#include "dagknight_shadow.h"
#include "main.h"
#include "util.h"

#include <algorithm>
#include <chrono>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <unordered_map>

namespace {

const dagknight::IRule& Rule()
{
    static std::unique_ptr<dagknight::IRule> rule = dagknight::MakeRule(DK_CONSENSUS_RULE);
    return *rule;
}

// No memory or time limit: neither may decide a verdict. The zone bound keeps a run small.
dagknight::Limits ConsensusLimits(uint64_t nWMax)
{
    dagknight::Limits lim;
    lim.nTimeoutMs = 0;
    lim.nMaxBytes = 0;
    lim.nWMax = nWMax;
    return lim;
}

CBlockIndex* Index(const uint256& hash)
{
    std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hash);
    return mi == mapBlockIndex.end() ? NULL : mi->second;
}

// DAG parents; false when a post-DAG PoW block has no DAG record (no verdict, never pprev).
bool Parents(const CBlockIndex* pindex, std::vector<uint256>& out)
{
    out.clear();
    if (pindex->nHeight < FORK_HEIGHT_DAG || pindex->IsProofOfStake())
    {
        if (pindex->pprev)
            out.push_back(pindex->pprev->GetBlockHash());
        return true;
    }
    CBlockDAGData data;
    if (!g_dagManager.GetDAGData(pindex->GetBlockHash(), data) || data.vDAGParents.empty())
        return false;
    out = data.vDAGParents;
    return true;
}

const CBlockIndex* Anc(const CBlockIndex* p, int nHeight)
{
    return const_cast<CBlockIndex*>(p)->GetAncestor(nHeight);
}

// Deepest common block of the primary-parent chains (from G the primary parent is the selected parent).
const CBlockIndex* Lcca(const std::vector<const CBlockIndex*>& v)
{
    const CBlockIndex* g = v[0];
    for (size_t i = 1; i < v.size() && g; i++)
    {
        const int h = std::min(g->nHeight, v[i]->nHeight);
        const CBlockIndex* a = Anc(g, h);
        const CBlockIndex* b = Anc(v[i], h);
        if (a == b) { g = a; continue; }
        int lo = 0, hi = h - 1;
        while (lo < hi)
        {
            const int mid = (lo + hi + 1) / 2;
            if (Anc(a, mid) == Anc(b, mid)) lo = mid; else hi = mid - 1;
        }
        g = Anc(a, lo);
    }
    return g;
}

enum GraphStatus { GRAPH_OK, GRAPH_ZONE, GRAPH_NO_RECORD };

// Graph of one run: vertex 0 = root, 1 = g, then every block of past(vStart) above g's height
// (heights rise along every DAG edge), in topological order. Fails with GRAPH_ZONE once it would
// hold more than nCap blocks besides the root. Keys: lower hash ranks higher; |past| inside the
// graph. Selected parent: the primary parent when in the graph, else the root.
struct Graph
{
    std::vector<const CBlockIndex*> vOrder;  // vOrder[i] is vertex i + 1
    std::map<const CBlockIndex*, int> mapIdx;
    std::vector<dagknight::Block> vBlocks;
};

GraphStatus BuildGraph(const std::vector<const CBlockIndex*>& vStart, const CBlockIndex* g, int nCap, Graph& out)
{
    std::set<const CBlockIndex*> seen;
    std::vector<const CBlockIndex*> stack(vStart.begin(), vStart.end());
    std::vector<const CBlockIndex*> members(1, g);
    std::map<const CBlockIndex*, std::vector<const CBlockIndex*>> par;
    std::vector<uint256> ps;
    seen.insert(g);
    while (!stack.empty())
    {
        const CBlockIndex* x = stack.back();
        stack.pop_back();
        if (x->nHeight <= g->nHeight || !seen.insert(x).second)
            continue;
        members.push_back(x);
        if ((int)members.size() > nCap)
            return GRAPH_ZONE;
        if (!Parents(x, ps))
            return GRAPH_NO_RECORD;
        std::vector<const CBlockIndex*>& v = par[x];
        for (const uint256& h : ps)
        {
            const CBlockIndex* p = Index(h);
            if (!p)
                return GRAPH_NO_RECORD;
            v.push_back(p);
            stack.push_back(p);
        }
    }
    std::sort(members.begin(), members.end(), [](const CBlockIndex* a, const CBlockIndex* b) {
        return a->nHeight != b->nHeight ? a->nHeight < b->nHeight : a->GetBlockHash() < b->GetBlockHash();
    });
    std::vector<const CBlockIndex*> byHash(members);
    std::sort(byHash.begin(), byHash.end(), [](const CBlockIndex* a, const CBlockIndex* b) {
        return b->GetBlockHash() < a->GetBlockHash();
    });
    std::map<const CBlockIndex*, uint64_t> key;
    for (size_t i = 0; i < byHash.size(); i++) key[byHash[i]] = (uint64_t)i + 1;
    out.vOrder = members;
    out.mapIdx.clear();
    for (size_t i = 0; i < members.size(); i++) out.mapIdx[members[i]] = (int)i + 1;
    out.vBlocks.assign(members.size() + 1, dagknight::Block());
    out.vBlocks[0].nPast = 0;
    for (size_t i = 0; i < members.size(); i++)
    {
        const CBlockIndex* x = members[i];
        dagknight::Block& b = out.vBlocks[i + 1];
        b.nKey = key[x];
        b.nSelectedParent = 0;
        if (x != g)
            for (const CBlockIndex* p : par[x])
            {
                std::map<const CBlockIndex*, int>::const_iterator mi = out.mapIdx.find(p);
                if (mi == out.mapIdx.end())
                    continue;
                b.vParents.push_back(mi->second);
                if (p == x->pprev)
                    b.nSelectedParent = mi->second;
            }
        if (b.nSelectedParent == 0 && std::find(b.vParents.begin(), b.vParents.end(), 0) == b.vParents.end())
            b.vParents.insert(b.vParents.begin(), 0);
    }
    return GRAPH_OK;
}

void TraceStats(const std::vector<dagknight::Level>& tr, CDKSelection& out)
{
    out.nLevels = (int)tr.size();
    for (const dagknight::Level& L : tr) out.nTopRank = std::max(out.nTopRank, L.k);
}

struct VirtualCache
{
    bool fValid = false;
    std::vector<uint256> vKey;
    uint256 hashVirtual;
};
VirtualCache g_virtual;
CDKVirtualStats g_virtualStats;

} // namespace

DKVerdict DAGKnightConsensusSelect(const std::vector<uint256>& vParents, uint64_t nWMax,
                                   CDKSelection& out, std::string& strError)
{
    const std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    out = CDKSelection();
    if (vParents.empty())
    {
        strError = "dagknight: no parents";
        return DK_INVALID;
    }
    if (vParents.size() == 1)
    {
        out.hashSelected = vParents[0];
        out.nWindow = 1;
        return DK_VALID;
    }
    std::vector<const CBlockIndex*> vP;
    int nMaxHeight = -1;
    for (const uint256& h : vParents)
    {
        const CBlockIndex* p = Index(h);
        if (!p)
        {
            strError = "dagknight: parent not indexed";
            return DK_NO_VERDICT;
        }
        vP.push_back(p);
        nMaxHeight = std::max(nMaxHeight, p->nHeight);
    }
    const CBlockIndex* g = Lcca(vP);
    if (!g || nMaxHeight - g->nHeight + 1 > DK_Z_MAX)
    {
        strError = strprintf("dagknight: zone rule, parents fork %d heights below the highest parent (Z_MAX %d)",
                             g ? nMaxHeight - g->nHeight : -1, DK_Z_MAX);
        return DK_INVALID;
    }
    Graph gr;
    const GraphStatus gs = BuildGraph(vP, g, DK_Z_MAX, gr);
    if (gs == GRAPH_ZONE)
    {
        strError = strprintf("dagknight: zone rule, more than %d blocks above the parents' common chain block", DK_Z_MAX);
        return DK_INVALID;
    }
    if (gs == GRAPH_NO_RECORD)
    {
        strError = "dagknight: a block in the zone has no DAG record";
        return DK_NO_VERDICT;
    }
    dagknight::Block self;
    for (const CBlockIndex* p : vP)
        self.vParents.push_back(gr.mapIdx[p]);
    self.nKey = 0;
    gr.vBlocks.push_back(self);
    const int nSelf = (int)gr.vBlocks.size() - 1;
    out.nWindow = nSelf - 1;
    const dagknight::Result res = Rule().Run(gr.vBlocks, std::vector<int>(1, nSelf), ConsensusLimits(nWMax));
    out.nW = res.nW;
    out.dMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    if (res.status == dagknight::BUDGET)
    {
        strError = strprintf("dagknight: work over budget (W > %llu)", (unsigned long long)nWMax);
        return DK_INVALID;
    }
    if (res.status != dagknight::OK)
    {
        strError = strprintf("dagknight: %s %s", dagknight::StatusName(res.status), res.strError.c_str());
        return DK_NO_VERDICT;
    }
    const int sp = res.vSelectedParent[nSelf];
    if (sp <= 0)
    {
        strError = "dagknight: no selected parent";
        return DK_NO_VERDICT;
    }
    out.hashSelected = gr.vOrder[sp - 1]->GetBlockHash();
    TraceStats(res.vBlockTrace[nSelf], out);
    return DK_VALID;
}

DKVerdict CheckDAGKnightConsensusParents(const std::vector<uint256>& vParents, int nHeight,
                                         std::string& strError)
{
    if (!IsDAGKnightConsensusActiveAtHeight(nHeight))
        return DK_VALID;
    CDKSelection sel;
    DKVerdict v = DAGKnightConsensusSelect(vParents, DK_W_MAX, sel, strError);
    if (v == DK_VALID && sel.hashSelected != vParents[0])
    {
        strError = strprintf("dagknight: primary parent %s is not the selected parent %s",
                             vParents[0].ToString().substr(0, 20).c_str(),
                             sel.hashSelected.ToString().substr(0, 20).c_str());
        v = DK_INVALID;
    }
    if (GetBoolArg("-dagknightlog", false))
        printf("dagknight check: height %d parents %d window %d W %llu %.2f ms %s %s\n", nHeight, (int)vParents.size(),
               sel.nWindow, (unsigned long long)sel.nW, sel.dMs,
               v == DK_VALID ? "valid" : v == DK_INVALID ? "invalid" : "no-verdict", v == DK_VALID ? "" : strError.c_str());
    return v;
}

bool DAGKnightForkChoiceActive(const CBlockIndex* pindex)
{
    if (GetDAGKnightConsensusHeight() == PRIVACY_VNEXT_HEIGHT_UNSET)
        return false;
    int nHeight = pindex ? pindex->nHeight : 0;
    if (pindexBest)
        nHeight = std::max(nHeight, pindexBest->nHeight);
    return IsDAGKnightConsensusActiveAtHeight(nHeight);
}

namespace {
std::set<uint256> g_setRejected;
std::deque<uint256> g_vRejectedOrder;
} // namespace

void DAGKnightNoteRejected(const uint256& hash)
{
    if (!g_setRejected.insert(hash).second)
        return;
    g_vRejectedOrder.push_back(hash);
    while (g_vRejectedOrder.size() > DK_REJECTED_MAX)
    {
        g_setRejected.erase(g_vRejectedOrder.front());
        g_vRejectedOrder.pop_front();
    }
}

bool DAGKnightIsRejected(const uint256& hash)
{
    return g_setRejected.count(hash) != 0;
}

size_t DAGKnightRejectedCount()
{
    return g_setRejected.size();
}

void DAGKnightVirtualInvalidate()
{
    g_virtual.fValid = false;
}

CDKVirtualStats GetDAGKnightVirtualStats()
{
    return g_virtualStats;
}

static_assert(DK_SIDE_WORK_K == DK_Z_MAX + DAG_MERGE_DEPTH - 1, "L24.7 bound");

namespace {
const size_t DK_SIDE_CACHE_MAX = 1 << 18;

struct HashKey
{
    size_t operator()(const uint256& h) const { return (size_t)h.Get64(0); }
};
struct PairKey
{
    size_t operator()(const std::pair<uint256, uint256>& p) const
    {
        return (size_t)(p.first.Get64(0) ^ (p.second.Get64(0) * 0x9e3779b97f4a7c15ULL));
    }
};

// One block from G: own work, step = own + recorded mergeset work, and per entry the height where the
// entry's chain leaves the block's (h(LCCA)). Entry x counts for level g iff that height > h(g).
struct StepRec
{
    uint256 nOwn;
    uint256 nStep;
    std::vector<std::pair<int, uint256> > vEntry;
};

int g_nSideCacheG = -1;
std::unordered_map<uint256, StepRec, HashKey> g_mapStep;
std::unordered_map<std::pair<uint256, uint256>, uint256, PairKey> g_mapSideBase; // D(g, c*) by (s, c*)

int SideWorkFloor()
{
    const int nG = GetDAGKnightConsensusHeight();
    return nG == PRIVACY_VNEXT_HEIGHT_UNSET ? 0 : nG;
}

template <class M>
void CacheTrim(M& m)
{
    if (m.size() >= DK_SIDE_CACHE_MAX)
        m.clear();
}

// Pure functions of the records and G; emptied on a G change (tests), each one when full, only between calls.
void SideCacheCheck(int nFloor)
{
    if (nFloor != g_nSideCacheG)
    {
        g_mapStep.clear();
        g_mapSideBase.clear();
        g_nSideCacheG = nFloor;
    }
    CacheTrim(g_mapStep);
    CacheTrim(g_mapSideBase);
}

const StepRec* Step(const CBlockIndex* y, int nFloor)
{
    std::unordered_map<uint256, StepRec, HashKey>::const_iterator it = g_mapStep.find(y->GetBlockHash());
    if (it != g_mapStep.end())
        return &it->second;
    std::vector<std::pair<uint256, bool> > v;
    std::string strErr;
    if (!g_dagManager.GetDAGMergeSet(y->GetBlockHash(), v, strErr))
        return NULL;
    StepRec r;
    if (y->nHeight >= nFloor) r.nOwn = y->GetDAGBlockWork();
    r.nStep = r.nOwn;
    for (const auto& e : v)
    {
        const CBlockIndex* x = Index(e.first);
        if (!x)
            return NULL;
        if (x->nHeight < nFloor)
            continue;
        const CBlockIndex* l = Lcca({x, y});
        const uint256 w = x->GetDAGBlockWork();
        r.nStep += w;
        r.vEntry.push_back(std::make_pair(l ? l->nHeight : -1, w));
    }
    return &(g_mapStep[y->GetBlockHash()] = r);
}

// D(g, c) by the walk of chain(c) down to g; cached under (s, c).
bool SideBase(const CBlockIndex* g, const CBlockIndex* c, int nFloor, uint256& out)
{
    const CBlockIndex* s = Anc(c, g->nHeight + 1);
    if (!s)
        return false;
    const std::pair<uint256, uint256> key(s->GetBlockHash(), c->GetBlockHash());
    std::unordered_map<std::pair<uint256, uint256>, uint256, PairKey>::const_iterator it = g_mapSideBase.find(key);
    if (it != g_mapSideBase.end()) { out = it->second; return true; }
    uint256 acc = 0;
    for (const CBlockIndex* y = c; y != g; y = y->pprev)
    {
        if (!y || y->nHeight <= g->nHeight)
            return false;
        const StepRec* r = Step(y, nFloor);
        if (!r)
            return false;
        acc += r->nOwn;
        for (const auto& e : r->vEntry)
            if (e.first > g->nHeight) acc += e.second;
    }
    g_mapSideBase[key] = acc;
    out = acc;
    return true;
}

const CBlockIndex* SideCut(const CBlockIndex* g, const CBlockIndex* t)
{
    return Anc(t, std::min(t->nHeight, g->nHeight + DK_SIDE_WORK_K));
}

} // namespace

bool DAGKnightSideWork(const CBlockIndex* g, const CBlockIndex* t, uint256& out)
{
    out = 0;
    if (!g || !t || t->nHeight <= g->nHeight || Anc(t, g->nHeight) != g)
        return false;
    const int nFloor = SideWorkFloor();
    SideCacheCheck(nFloor);
    const CBlockIndex* c = SideCut(g, t);
    uint256 acc;
    if (!SideBase(g, c, nFloor, acc))
        return false;
    for (const CBlockIndex* y = t; y != c; y = y->pprev)
    {
        const StepRec* r = Step(y, nFloor);
        if (!r)
            return false;
        acc += r->nStep;
    }
    out = acc;
    return true;
}

void DAGKnightSideWorkCacheClear()
{
    g_mapStep.clear();
    g_mapSideBase.clear();
}

size_t DAGKnightSideWorkCacheSize()
{
    return g_mapStep.size() + g_mapSideBase.size();
}

static bool UsableLeaf(const CBlockIndex* p)
{
    if (!p || p->IsInvalid())
        return false;
    if (p->nFile == 0 && p->nBlockPos == 0 && p != pindexGenesisBlock)
        return false;
    if (p->nHeight >= FORK_HEIGHT_DAG && p->IsProofOfStake())
        return false;
    return true;
}

// Spec §3.1 / §3.5 with the node's deviations (spec §19.10): candidates are the usable leaves at most
// DAG_MERGE_DEPTH heights below the highest one; a level whose zone exceeds DK_Z_MAX, or whose run
// exceeds DK_VIRTUAL_W_MAX, is a deep contest decided by the heaviest leaf of each side.
CBlockIndex* DAGKnightVirtualTip(const CBlockIndex* pExtra)
{
    const std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    std::set<const CBlockIndex*> setCand;
    std::vector<uint256> vWork = g_dagManager.GetDAGTips();
    if (pExtra && pExtra->phashBlock)
    {
        CBlockDAGData data;
        if (!g_dagManager.GetDAGData(pExtra->GetBlockHash(), data) || data.vDAGChildren.empty())
            vWork.push_back(pExtra->GetBlockHash());
    }
    std::set<uint256> seen;
    std::vector<uint256> vParents;
    int nMaxHeight = -1;
    const int nWalkFloor = pindexBest ? pindexBest->nHeight - DK_Z_MAX : 0;
    while (!vWork.empty())
    {
        const uint256 h = vWork.back();
        vWork.pop_back();
        if (!seen.insert(h).second)
            continue;
        const CBlockIndex* p = Index(h);
        if (!p)
            continue;
        if (UsableLeaf(p))
        {
            setCand.insert(p);
            nMaxHeight = std::max(nMaxHeight, p->nHeight);
            continue;
        }
        if (p->nHeight < nWalkFloor)
            continue;
        if (!Parents(p, vParents) && p->pprev)
            vParents.assign(1, p->pprev->GetBlockHash());
        for (const uint256& q : vParents) vWork.push_back(q);
    }
    if (setCand.empty())
        return NULL;
    std::vector<const CBlockIndex*> S;
    int nStale = 0;
    for (const CBlockIndex* p : setCand)
    {
        if (p->nHeight >= nMaxHeight - DAG_MERGE_DEPTH) S.push_back(p);
        else nStale++;
    }
    std::sort(S.begin(), S.end(), [](const CBlockIndex* a, const CBlockIndex* b) { return a->GetBlockHash() < b->GetBlockHash(); });
    std::vector<uint256> vKey;
    for (const CBlockIndex* p : S) vKey.push_back(p->GetBlockHash());
    if (g_virtual.fValid && g_virtual.vKey == vKey)
    {
        CBlockIndex* pv = Index(g_virtual.hashVirtual);
        if (pv)
            return pv;
    }
    CDKVirtualStats st;
    st.nLeaves = (int)S.size();
    st.nStaleDropped = nStale;
    const CBlockIndex* pVirtual = NULL;
    while (!pVirtual)
    {
        if (S.size() == 1) { pVirtual = S[0]; break; }
        const CBlockIndex* g = Lcca(S);
        // a candidate on another's primary chain is in its past
        std::vector<const CBlockIndex*> S2;
        for (const CBlockIndex* t : S) if (t != g) S2.push_back(t);
        if (S2.empty()) { pVirtual = g; break; }
        if (S2.size() != S.size()) { S.swap(S2); continue; }
        Graph gr;
        if (st.nRuns < DK_VIRTUAL_MAX_RUNS && BuildGraph(S, g, DK_Z_MAX, gr) == GRAPH_OK)
        {
            std::vector<char> vInPast(gr.vBlocks.size(), 0);
            std::set<const CBlockIndex*> setS(S.begin(), S.end());
            for (int i = (int)gr.vBlocks.size() - 1; i >= 1; i--)
                if (vInPast[i] || setS.count(gr.vOrder[i - 1]))
                    for (int q : gr.vBlocks[i].vParents) vInPast[q] = 1;
            std::vector<int> vIdx;
            for (const CBlockIndex* t : S)
                if (!vInPast[gr.mapIdx[t]]) vIdx.push_back(gr.mapIdx[t]);
            const dagknight::Result res = Rule().Run(gr.vBlocks, vIdx, ConsensusLimits(DK_VIRTUAL_W_MAX));
            st.nRuns++;
            st.nW += res.nW;
            if (res.status == dagknight::OK && res.nSelected >= 1)
            {
                pVirtual = gr.vOrder[res.nSelected - 1];
                break;
            }
        }
        // deep contest: keep the side whose heaviest leaf is heaviest (ties: lower hash of the side's first block)
        st.nDeepContests++;
        std::map<const CBlockIndex*, std::vector<const CBlockIndex*>> sides;
        for (const CBlockIndex* t : S) sides[Anc(t, g->nHeight + 1)].push_back(t);
        const CBlockIndex* pBestSide = NULL;
        const CBlockIndex* pBestLeaf = NULL;
        for (const auto& kv : sides)
        {
            const CBlockIndex* leaf = NULL;
            for (const CBlockIndex* t : kv.second)
                if (!leaf || t->nChainTrust > leaf->nChainTrust ||
                    (t->nChainTrust == leaf->nChainTrust && t->GetBlockHash() < leaf->GetBlockHash()))
                    leaf = t;
            if (!pBestLeaf || leaf->nChainTrust > pBestLeaf->nChainTrust ||
                (leaf->nChainTrust == pBestLeaf->nChainTrust && kv.first->GetBlockHash() < pBestSide->GetBlockHash()))
            {
                pBestLeaf = leaf;
                pBestSide = kv.first;
            }
        }
        S = sides[pBestSide];
    }
    st.dMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    g_virtualStats = st;
    if (GetBoolArg("-dagknightlog", false))
        printf("dagknight virtual: %s leaves %d stale %d runs %d deep %d W %llu %.2f ms\n",
               pVirtual->GetBlockHash().ToString().substr(0, 20).c_str(), st.nLeaves, st.nStaleDropped, st.nRuns,
               st.nDeepContests, (unsigned long long)st.nW, st.dMs);
    g_virtual.fValid = true;
    g_virtual.vKey = vKey;
    g_virtual.hashVirtual = pVirtual->GetBlockHash();
    return const_cast<CBlockIndex*>(pVirtual);
}
