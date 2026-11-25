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
#include <unordered_set>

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

void DAGKnightClearRejected()
{
    g_setRejected.clear();
    g_vRejectedOrder.clear();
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
static_assert(DK_CANDIDATE_DEPTH >= MAX_REORG_DEPTH, "spec §24.15 window");
static_assert(DK_CANDIDATE_DEPTH + DK_SIDE_WORK_K < DAG_PRUNE_DEPTH, "candidate records are never pruned");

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
std::unordered_map<std::pair<uint256, uint256>, uint256, PairKey> g_mapSeg;      // step work over (a, b] by (b, a)
std::unordered_map<uint256, std::pair<const CBlockIndex*, uint256>, HashKey> g_mapCut; // c -> (p, step work over (p, c])
// Per-call walk marks (epoch, tree node), kept to avoid reallocation; valid only for the current epoch.
std::unordered_map<const CBlockIndex*, std::pair<uint32_t, int> > g_mapMark;
uint32_t g_nMarkEpoch = 0;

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
        g_mapSeg.clear();
        g_mapCut.clear();
        g_nSideCacheG = nFloor;
    }
    CacheTrim(g_mapStep);
    CacheTrim(g_mapSideBase);
    CacheTrim(g_mapSeg);
    CacheTrim(g_mapCut);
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

// Spec §24.15 candidates: usable leaves whose chain meets the tallest leaf's chain at most X below it, and the
// leaves whose chain holds pBest. pFloor is a block on every candidate's chain.
struct Candidates
{
    std::vector<const CBlockIndex*> vCand;  // by hash
    const CBlockIndex* pFloor = NULL;
    int nLeaves = 0, nOutside = 0, nStale = 0;
};

bool CollectCandidates(const CBlockIndex* pExtra, const CBlockIndex* pBest, Candidates& out)
{
    std::set<const CBlockIndex*> setLeaf;
    std::vector<uint256> vWork = g_dagManager.GetDAGTips();
    if (pExtra && pExtra->phashBlock)
    {
        CBlockDAGData data;
        if (!g_dagManager.GetDAGData(pExtra->GetBlockHash(), data) || data.vDAGChildren.empty())
            vWork.push_back(pExtra->GetBlockHash());
    }
    std::set<uint256> seen;
    std::vector<uint256> vParents;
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
        if (DAGKnightUsableLeaf(p))
        {
            setLeaf.insert(p);
            continue;
        }
        if (p->nHeight < nWalkFloor)
            continue;
        if (!Parents(p, vParents) && p->pprev)
            vParents.assign(1, p->pprev->GetBlockHash());
        for (const uint256& q : vParents) vWork.push_back(q);
    }
    if (setLeaf.empty())
        return false;
    const CBlockIndex* pTop = NULL;
    for (const CBlockIndex* p : setLeaf)
        if (!pTop || p->nHeight > pTop->nHeight ||
            (p->nHeight == pTop->nHeight && p->GetBlockHash() < pTop->GetBlockHash()))
            pTop = p;
    const CBlockIndex* pA = Anc(pTop, std::max(0, pTop->nHeight - DK_CANDIDATE_DEPTH));
    if (!pA)
        for (pA = pTop; pA->pprev; pA = pA->pprev) {}
    const CBlockIndex* pB = NULL;
    out.pFloor = pA;
    if (pBest && Anc(pBest, pA->nHeight) != pA && Anc(pTop, pBest->nHeight) != pBest)
    {
        pB = pBest;
        out.pFloor = Lcca({pBest, pTop});
        if (!out.pFloor) { out.pFloor = pA; pB = NULL; }
    }
    out.nLeaves = (int)setLeaf.size();
    for (const CBlockIndex* p : setLeaf)
    {
        const bool fIn = p->nHeight >= pA->nHeight && Anc(p, pA->nHeight) == pA;
        if (!fIn && !(pB && p->nHeight >= pB->nHeight && Anc(p, pB->nHeight) == pB))
        {
            out.nOutside++;
            continue;
        }
        if (p->nHeight + DAG_MERGE_DEPTH < pTop->nHeight)
            out.nStale++;
        out.vCand.push_back(p);
    }
    std::sort(out.vCand.begin(), out.vCand.end(), [](const CBlockIndex* a, const CBlockIndex* b) { return a->GetBlockHash() < b->GetBlockHash(); });
    return true;
}

void NoteNoSideWork(const CBlockIndex* g)
{
    static uint256 hashLast;
    if (g->GetBlockHash() == hashLast)
        return;
    hashLast = g->GetBlockHash();
    printf("dagknight virtual: a record above %s is missing, deep contest by nChainTrust\n",
           g->GetBlockHash().ToString().substr(0, 20).c_str());
}

// A level that is not a span contest: the zone graph and, within the run budget, the engine's choice. Spec §24.15:
// the caller makes a level of Z_MAX or more candidates a zone level without a graph.
GraphStatus ZoneLevel(const std::vector<const CBlockIndex*>& S, const CBlockIndex* g, CDKVirtualStats& st,
                      const CBlockIndex*& pVirtual)
{
    pVirtual = NULL;
    Graph gr;
    const GraphStatus gs = BuildGraph(S, g, DK_Z_MAX, gr);
    if (st.nRuns < DK_VIRTUAL_MAX_RUNS && gs == GRAPH_OK)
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
            pVirtual = gr.vOrder[res.nSelected - 1];
    }
    return gs;
}

bool TrustBetter(const CBlockIndex* a, const CBlockIndex* b)
{
    if (a->nChainTrust != b->nChainTrust)
        return a->nChainTrust > b->nChainTrust;
    return a->GetBlockHash() < b->GetBlockHash();
}

// The hierarchy over the tree of candidate chains, compressed to branch blocks and candidates. A level's sides are
// the kids of a branch node; a side's best leaf comes from subtree maxima of Q, an upper bound of D, and an exact D
// for the few leaves that can reach the best, so a level costs O(sides), not O(candidates).
class TreeVirtual
{
public:
    struct Node
    {
        const CBlockIndex* b = NULL;
        int nParent = -1;
        std::vector<int> vKid;
        bool fCand = false;
        bool fQ = false;     // Q known: the root's subtree
        bool fBad = false;   // a record is missing on a chain of the subtree above the parent
        uint256 nQ;          // Q(b) = work of past*[b] \ past*[root], heights >= G
        int nCount = 0, nLo = 0, nHi = 0;
        int iQ = -1, iT = -1; // best candidate by (Q, trust, -hash) and by (trust, -hash)
    };

    TreeVirtual(int nFloorIn, CDKVirtualStats& stIn) : nFloor(nFloorIn), st(stIn) {}

    const CBlockIndex* Run(const std::vector<const CBlockIndex*>& S, const CBlockIndex* pFloor)
    {
        if (S.size() == 1)
            return S[0];
        if (!Build(S, pFloor))
            return NULL;
        int v = nRoot;
        bool fSelfOut = false;
        while (true)
        {
            const Node& n = vNode[v];
            const bool fSelf = n.fCand && !fSelfOut;
            int nCount = fSelf ? 1 : 0;
            for (int k : n.vKid) nCount += vNode[k].nCount;
            if (nCount == 1)
            {
                if (fSelf)
                    return n.b;
                for (int k : n.vKid)
                    if (vNode[k].nCount == 1) return vNode[vNode[k].iT].b;
            }
            // a candidate on another's primary chain is in its past
            if (fSelf) { fSelfOut = true; continue; }
            if (n.vKid.size() == 1) { v = n.vKid[0]; fSelfOut = false; continue; }
            const CBlockIndex* g = n.b;
            int nLo = vNode[n.vKid[0]].nLo, nHi = vNode[n.vKid[0]].nHi;
            for (int k : n.vKid) { nLo = std::min(nLo, vNode[k].nLo); nHi = std::max(nHi, vNode[k].nHi); }
            const bool fSpan = nHi - nLo > DAG_MERGE_DEPTH;
            GraphStatus gs = GRAPH_OK;
            if (!fSpan)
            {
                int nAll = 0;
                for (int k : n.vKid) nAll += vNode[k].nCount;
                if (nAll >= DK_Z_MAX)
                    gs = GRAPH_ZONE;
                else
                {
                    std::vector<const CBlockIndex*> vS;
                    for (int k : n.vKid) Collect(k, vS);
                    std::sort(vS.begin(), vS.end(), [](const CBlockIndex* a, const CBlockIndex* b) { return a->GetBlockHash() < b->GetBlockHash(); });
                    const CBlockIndex* pv = NULL;
                    gs = ZoneLevel(vS, g, st, pv);
                    if (pv)
                        return pv;
                }
            }
            st.nDeepContests++;
            bool fSideWork = fSpan || gs == GRAPH_ZONE;
            if (fSideWork)
                for (int k : n.vKid)
                    if (vNode[k].fBad) { fSideWork = false; NoteNoSideWork(g); break; }
            if (fSideWork) st.nSideWork++;
            const int w = fSideWork ? SideByWork(v) : SideByTrust(v);
            if (w < 0)
                return NULL;
            v = w;
            fSelfOut = false;
        }
    }

private:
    int nFloor;
    CDKVirtualStats& st;
    std::vector<Node> vNode;
    int nRoot = -1;

    int NodeIdx(const CBlockIndex* b)
    {
        std::unordered_map<const CBlockIndex*, std::pair<uint32_t, int> >::const_iterator it = g_mapMark.find(b);
        return it != g_mapMark.end() && it->second.first == g_nMarkEpoch ? it->second.second : -1;
    }

    int NodeOf(const CBlockIndex* b)
    {
        std::pair<uint32_t, int>& m = g_mapMark[b];
        if (m.first == g_nMarkEpoch && m.second >= 0)
            return m.second;
        m.first = g_nMarkEpoch;
        m.second = (int)vNode.size();
        vNode.push_back(Node());
        vNode.back().b = b;
        return m.second;
    }

    bool QBetter(int a, int b) const
    {
        if (vNode[a].nQ != vNode[b].nQ)
            return vNode[a].nQ > vNode[b].nQ;
        return TrustBetter(vNode[a].b, vNode[b].b);
    }

    bool Build(const std::vector<const CBlockIndex*>& S, const CBlockIndex* pFloor)
    {
        if (++g_nMarkEpoch == 0 || g_mapMark.size() >= 4 * DK_SIDE_CACHE_MAX)
        {
            g_mapMark.clear();
            g_nMarkEpoch = 1;
        }
        const int iFloor = NodeOf(pFloor);
        for (const CBlockIndex* t : S)
            vNode[NodeOf(t)].fCand = true;
        // each candidate's chain down to the first block already walked: the union is a tree
        for (const CBlockIndex* t : S)
        {
            const CBlockIndex* y = t;
            while (y && y != pFloor)
            {
                std::pair<uint32_t, int>& m = g_mapMark[y];
                if (m.first == g_nMarkEpoch && (m.second < 0 || y != t))
                    break;
                if (m.first != g_nMarkEpoch) { m.first = g_nMarkEpoch; m.second = -1; }
                y = y->pprev;
            }
            if (!y)
                return false;
            NodeOf(y);
        }
        for (int i = 0; i < (int)vNode.size(); i++)
        {
            if (i == iFloor)
                continue;
            const CBlockIndex* y = vNode[i].b->pprev;
            int p = -1;
            while (y && (p = NodeIdx(y)) < 0) y = y->pprev;
            if (!y)
                return false;
            vNode[i].nParent = p;
            vNode[p].vKid.push_back(i);
        }
        nRoot = iFloor;
        while (!vNode[nRoot].fCand && vNode[nRoot].vKid.size() == 1) nRoot = vNode[nRoot].vKid[0];
        std::vector<int> vOrder(1, nRoot);
        vNode[nRoot].fQ = true;
        for (size_t j = 0; j < vOrder.size(); j++)
        {
            const int i = vOrder[j];
            for (int k : vNode[i].vKid)
            {
                vOrder.push_back(k);
                uint256 seg;
                Node& c = vNode[k];
                c.fQ = true;
                if (Seg(c.b, vNode[i].b, seg))
                    c.nQ = vNode[i].nQ + seg;
                else
                    c.fBad = true;  // Q restarts at 0: differences above c stay exact
            }
        }
        for (size_t j = vOrder.size(); j-- > 0;)
        {
            const int i = vOrder[j];
            Node& n = vNode[i];
            if (n.fCand)
            {
                n.nCount = 1;
                n.nLo = n.nHi = n.b->nHeight;
                n.iQ = n.iT = i;
            }
            for (int k : n.vKid)
            {
                const Node& c = vNode[k];
                n.nLo = n.nCount ? std::min(n.nLo, c.nLo) : c.nLo;
                n.nHi = n.nCount ? std::max(n.nHi, c.nHi) : c.nHi;
                n.nCount += c.nCount;
                n.fBad = n.fBad || c.fBad;
                if (n.iQ < 0 || QBetter(c.iQ, n.iQ)) n.iQ = c.iQ;
                if (n.iT < 0 || TrustBetter(vNode[c.iT].b, vNode[n.iT].b)) n.iT = c.iT;
            }
        }
        return true;
    }

    // Step work over (a, b], a an ancestor of b; cached by (b, a) and extended from (pprev(b), a).
    bool Seg(const CBlockIndex* b, const CBlockIndex* a, uint256& out)
    {
        out = 0;
        if (b == a)
            return true;
        const std::pair<uint256, uint256> key(b->GetBlockHash(), a->GetBlockHash());
        std::unordered_map<std::pair<uint256, uint256>, uint256, PairKey>::const_iterator it = g_mapSeg.find(key);
        if (it != g_mapSeg.end()) { out = it->second; return true; }
        std::vector<const CBlockIndex*> v;
        const CBlockIndex* y = b;
        for (; y != a; y = y->pprev)
        {
            if (!y || y->nHeight <= a->nHeight)
                return false;
            if (y != b && v.size() < 16)
            {
                it = g_mapSeg.find(std::make_pair(y->GetBlockHash(), key.second));
                if (it != g_mapSeg.end()) { out = it->second; break; }
            }
            v.push_back(y);
        }
        for (size_t i = v.size(); i-- > 0;)
        {
            const StepRec* r = Step(v[i], nFloor);
            if (!r)
                return false;
            out += r->nStep;
        }
        g_mapSeg[key] = out;
        return true;
    }

    // Q of a block on a node's chain within K above level root g: from the node below it.
    bool QAt(const CBlockIndex* g, const CBlockIndex* c, uint256& out)
    {
        const int i = NodeIdx(c);
        if (i >= 0 && vNode[i].fQ) { out = vNode[i].nQ; return true; }
        std::unordered_map<uint256, std::pair<const CBlockIndex*, uint256>, HashKey>::const_iterator it = g_mapCut.find(c->GetBlockHash());
        if (it != g_mapCut.end())
        {
            const int p = NodeIdx(it->second.first);
            if (p >= 0 && vNode[p].fQ) { out = vNode[p].nQ + it->second.second; return true; }
        }
        const CBlockIndex* y = c->pprev;
        int p = -1;
        while (y && y->nHeight >= g->nHeight && ((p = NodeIdx(y)) < 0 || !vNode[p].fQ)) y = y->pprev;
        uint256 seg;
        if (p < 0 || !Seg(c, y, seg))
            return false;
        g_mapCut[c->GetBlockHash()] = std::make_pair(y, seg);
        out = vNode[p].nQ + seg;
        return true;
    }

    void Collect(int i, std::vector<const CBlockIndex*>& out)
    {
        std::vector<int> stack(1, i);
        while (!stack.empty())
        {
            const Node& n = vNode[stack.back()];
            stack.pop_back();
            if (n.fCand) out.push_back(n.b);
            for (int k : n.vKid) stack.push_back(k);
        }
    }

    const CBlockIndex* SideRoot(const CBlockIndex* g, int k) { return Anc(vNode[k].b, g->nHeight + 1); }

    int SideByTrust(int v)
    {
        const CBlockIndex* g = vNode[v].b;
        int iBest = -1;
        for (int k : vNode[v].vKid)
        {
            if (iBest < 0) { iBest = k; continue; }
            const CBlockIndex* a = vNode[vNode[k].iT].b;
            const CBlockIndex* b = vNode[vNode[iBest].iT].b;
            if (a->nChainTrust > b->nChainTrust ||
                (a->nChainTrust == b->nChainTrust && SideRoot(g, k)->GetBlockHash() < SideRoot(g, iBest)->GetBlockHash()))
                iBest = k;
        }
        return iBest;
    }

    // D(g, t) = D(g, c*) + Q(t) - Q(c*) (L24.7).
    bool D(const CBlockIndex* g, int i, uint256& out)
    {
        const CBlockIndex* t = vNode[i].b;
        const CBlockIndex* c = SideCut(g, t);
        if (!c || !SideBase(g, c, nFloor, out))
            return false;
        if (c == t)
            return true;
        uint256 qc;
        if (!QAt(g, c, qc))
            return false;
        out += vNode[i].nQ - qc;
        return true;
    }

    struct Best
    {
        int i = -1;
        uint256 d;
    };

    bool Better(int a, const uint256& da, const Best& b) const
    {
        if (b.i < 0) return true;
        if (da != b.d) return da > b.d;
        return TrustBetter(vNode[a].b, vNode[b.i].b);
    }

    bool Consider(const CBlockIndex* g, int i, Best& best)
    {
        uint256 d;
        if (!D(g, i, d))
            return false;
        if (Better(i, d, best)) { best.i = i; best.d = d; }
        return true;
    }

    // Best candidate of subtree k by (D(g, .), trust, -hash). D <= Q - Q(g), and candidates whose chains pass
    // the same block at h(g) + K differ in D exactly as in Q, so only the path of the Q-best candidate below
    // h(g) + K and the subtrees off it whose Q bound reaches the best D are examined. A candidate with candidates
    // above it never is the best (L24.8).
    bool BestIn(const CBlockIndex* g, int k, Best& best)
    {
        const int t0 = vNode[k].iQ;
        Best mine;
        if (!Consider(g, t0, mine))
            return false;
        const uint256& qg = vNode[NodeIdx(g)].nQ;
        if (vNode[t0].nQ - qg != mine.d)
        {
            for (int w = k; w >= 0 && vNode[w].b->nHeight < g->nHeight + DK_SIDE_WORK_K;)
            {
                const Node& n = vNode[w];
                int next = -1;
                for (int c : n.vKid)
                {
                    if (vNode[c].iQ == t0) { next = c; continue; }
                    if (vNode[vNode[c].iQ].nQ - qg >= mine.d && !BestIn(g, c, mine))
                        return false;
                }
                w = next;
            }
        }
        if (Better(mine.i, mine.d, best)) best = mine;
        return true;
    }

    int SideByWork(int v)
    {
        const CBlockIndex* g = vNode[v].b;
        const uint256& qg = vNode[v].nQ;
        std::vector<int> vKid(vNode[v].vKid);
        std::sort(vKid.begin(), vKid.end(), [&](int a, int b) { return QBetter(vNode[a].iQ, vNode[b].iQ); });
        int iBest = -1;
        Best best;
        for (int k : vKid)
        {
            if (iBest >= 0 && vNode[vNode[k].iQ].nQ - qg < best.d)
                break;
            Best side;
            if (!BestIn(g, k, side))
                return SideByTrust(v);
            bool fWin = iBest < 0;
            if (!fWin)
            {
                const CBlockIndex* a = vNode[side.i].b;
                const CBlockIndex* b = vNode[best.i].b;
                if (side.d != best.d)
                    fWin = side.d > best.d;
                else if (a->nChainTrust != b->nChainTrust)
                    fWin = a->nChainTrust > b->nChainTrust;
                else
                    fWin = SideRoot(g, k)->GetBlockHash() < SideRoot(g, iBest)->GetBlockHash();
            }
            if (fWin)
            {
                iBest = k;
                best = side;
            }
        }
        return iBest;
    }
};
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
    g_mapSeg.clear();
    g_mapCut.clear();
    g_mapMark.clear();
}

size_t DAGKnightSideWorkCacheSize()
{
    return g_mapStep.size() + g_mapSideBase.size() + g_mapSeg.size() + g_mapCut.size();
}

bool DAGKnightUsableLeaf(const CBlockIndex* p)
{
    if (!p || p->IsInvalid())
        return false;
    if (p->nFile == 0 && p->nBlockPos == 0 && p != pindexGenesisBlock)
        return false;
    if (p->nHeight >= FORK_HEIGHT_DAG && p->IsProofOfStake())
        return false;
    return true;
}

// Spec §3.1 / §3.5 with the node's deviations (spec §19.10, §24.15): the candidates of CollectCandidates enter
// the hierarchy; a level whose candidates span more than DAG_MERGE_DEPTH heights, whose zone exceeds DK_Z_MAX, or
// whose run exceeds DK_VIRTUAL_W_MAX is a deep contest decided by the best leaf of each side.
CBlockIndex* DAGKnightVirtualTip(const CBlockIndex* pExtra)
{
    const std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    Candidates cand;
    if (!CollectCandidates(pExtra, pindexBest, cand))
        return NULL;
    CDKVirtualStats st;
    st.nLeaves = cand.nLeaves;
    st.nOutside = cand.nOutside;
    st.nStaleDropped = cand.nStale;
    std::vector<uint256> vKey;
    for (const CBlockIndex* p : cand.vCand) vKey.push_back(p->GetBlockHash());
    if (g_virtual.fValid && g_virtual.vKey == vKey)
    {
        CBlockIndex* pv = Index(g_virtual.hashVirtual);
        if (pv)
            return pv;
    }
    const int nFloor = SideWorkFloor();
    SideCacheCheck(nFloor);
    const CBlockIndex* pVirtual = TreeVirtual(nFloor, st).Run(cand.vCand, cand.pFloor);
    if (!pVirtual)
        return NULL;
    st.dMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    g_virtualStats = st;
    if (GetBoolArg("-dagknightlog", false))
        printf("dagknight virtual: %s leaves %d outside %d stale %d runs %d deep %d sidework %d W %llu %.2f ms\n",
               pVirtual->GetBlockHash().ToString().substr(0, 20).c_str(), st.nLeaves, st.nOutside, st.nStaleDropped,
               st.nRuns, st.nDeepContests, st.nSideWork, (unsigned long long)st.nW, st.dMs);
    g_virtual.fValid = true;
    g_virtual.vKey = vKey;
    g_virtual.hashVirtual = pVirtual->GetBlockHash();
    return const_cast<CBlockIndex*>(pVirtual);
}

namespace {
// Full-walk D(g, t) with no cache (spec §24.3).
bool PlainD(const CBlockIndex* g, const CBlockIndex* t, int nFloor, uint256& out)
{
    out = 0;
    const CBlockIndex* s = Anc(t, g->nHeight + 1);
    for (const CBlockIndex* y = t; y != g; y = y->pprev)
    {
        if (!y)
            return false;
        std::vector<std::pair<uint256, bool> > v;
        std::string strErr;
        if (!g_dagManager.GetDAGMergeSet(y->GetBlockHash(), v, strErr))
            return false;
        if (y->nHeight >= nFloor) out += y->GetDAGBlockWork();
        for (const auto& e : v)
        {
            const CBlockIndex* x = Index(e.first);
            if (!x)
                return false;
            if (x->nHeight > g->nHeight && x->nHeight >= nFloor && Anc(x, g->nHeight + 1) == s)
                out += x->GetDAGBlockWork();
        }
    }
    return true;
}
} // namespace

// The same hierarchy level by level over explicit candidate sets, every side work by the full walk (tests).
CBlockIndex* DAGKnightVirtualTipPlain()
{
    Candidates cand;
    if (!CollectCandidates(NULL, pindexBest, cand))
        return NULL;
    CDKVirtualStats st;
    const int nFloor = SideWorkFloor();
    std::vector<const CBlockIndex*> S = cand.vCand;
    while (S.size() > 1)
    {
        const CBlockIndex* g = Lcca(S);
        std::vector<const CBlockIndex*> S2;
        for (const CBlockIndex* t : S) if (t != g) S2.push_back(t);
        if (S2.size() != S.size()) { S.swap(S2); continue; }
        int nLo = S[0]->nHeight, nHi = S[0]->nHeight;
        for (const CBlockIndex* t : S) { nLo = std::min(nLo, t->nHeight); nHi = std::max(nHi, t->nHeight); }
        const bool fSpan = nHi - nLo > DAG_MERGE_DEPTH;
        GraphStatus gs = GRAPH_OK;
        if (!fSpan && (int)S.size() >= DK_Z_MAX)
            gs = GRAPH_ZONE;
        else if (!fSpan)
        {
            const CBlockIndex* pv = NULL;
            gs = ZoneLevel(S, g, st, pv);
            if (pv)
                return const_cast<CBlockIndex*>(pv);
        }
        std::map<const CBlockIndex*, uint256> mapD;
        bool fSideWork = fSpan || gs == GRAPH_ZONE;
        if (fSideWork)
            for (const CBlockIndex* t : S)
                if (!PlainD(g, t, nFloor, mapD[t])) { fSideWork = false; break; }
        auto better = [&](const CBlockIndex* a, const CBlockIndex* b) {
            if (fSideWork && mapD[a] != mapD[b]) return mapD[a] > mapD[b];
            return a->nChainTrust > b->nChainTrust;
        };
        std::map<const CBlockIndex*, std::vector<const CBlockIndex*> > sides;
        for (const CBlockIndex* t : S) sides[Anc(t, g->nHeight + 1)].push_back(t);
        const CBlockIndex* pBestSide = NULL;
        const CBlockIndex* pBestLeaf = NULL;
        for (const auto& kv : sides)
        {
            const CBlockIndex* leaf = NULL;
            for (const CBlockIndex* t : kv.second)
                if (!leaf || better(t, leaf) || (!better(leaf, t) && t->GetBlockHash() < leaf->GetBlockHash()))
                    leaf = t;
            if (!pBestLeaf || better(leaf, pBestLeaf) ||
                (!better(pBestLeaf, leaf) && kv.first->GetBlockHash() < pBestSide->GetBlockHash()))
            {
                pBestLeaf = leaf;
                pBestSide = kv.first;
            }
        }
        S = sides[pBestSide];
    }
    return S.empty() ? NULL : const_cast<CBlockIndex*>(S[0]);
}
