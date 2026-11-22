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
#include <map>
#include <memory>
#include <set>

namespace {

const dagknight::IRule& Rule()
{
    static std::unique_ptr<dagknight::IRule> rule = dagknight::MakeRule(DK_CONSENSUS_RULE);
    return *rule;
}

dagknight::Limits ConsensusLimits(uint64_t nWMax)
{
    dagknight::Limits lim;
    lim.nTimeoutMs = 0;
    lim.nMaxBytes = (size_t)1 << 30;
    lim.nWMax = nWMax;
    return lim;
}

const CBlockIndex* Index(const uint256& hash)
{
    std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hash);
    return mi == mapBlockIndex.end() ? NULL : mi->second;
}

void Parents(const uint256& hash, const CBlockIndex* pindex, std::vector<uint256>& out)
{
    out.clear();
    CBlockDAGData data;
    if (g_dagManager.GetDAGData(hash, data) && !data.vDAGParents.empty())
        out = data.vDAGParents;
    else if (pindex && pindex->pprev)
        out.push_back(pindex->pprev->GetBlockHash());
}

// Ancestors of vStart at heights >= nFloor, topologically ordered (ties by hash). vBlocks[0] is
// the root standing for everything below. Keys: |past| inside the window, then the lower hash
// ranks higher. Each block's selected parent is its primary parent, else its highest in-window
// parent (ties: lower hash).
bool BuildWindow(const std::vector<uint256>& vStart, int nFloor, int nMax, std::vector<uint256>& vOrder,
                 std::map<uint256, int>& mapIdx, std::vector<dagknight::Block>& vBlocks,
                 std::map<uint256, std::vector<uint256>>& mapParents, std::string& strError)
{
    std::set<uint256> seen;
    std::vector<uint256> stack(vStart.begin(), vStart.end());
    std::map<uint256, int> mapHeight;
    while (!stack.empty())
    {
        const uint256 h = stack.back();
        stack.pop_back();
        if (!seen.insert(h).second)
            continue;
        const CBlockIndex* pindex = Index(h);
        if (!pindex)
        {
            strError = "dagknight window: unindexed block";
            return false;
        }
        if (pindex->nHeight < nFloor)
            continue;
        if ((int)mapHeight.size() >= nMax)
        {
            strError = "dagknight window too large";
            return false;
        }
        mapHeight[h] = pindex->nHeight;
        std::vector<uint256>& ps = mapParents[h];
        Parents(h, pindex, ps);
        for (const uint256& p : ps)
            stack.push_back(p);
    }
    std::map<uint256, int> indeg;
    std::map<uint256, std::vector<uint256>> kids;
    for (const auto& kv : mapHeight)
    {
        int d = 0;
        for (const uint256& p : mapParents[kv.first])
            if (mapHeight.count(p)) { d++; kids[p].push_back(kv.first); }
        indeg[kv.first] = d;
    }
    std::set<uint256> ready;
    for (const auto& kv : indeg)
        if (kv.second == 0) ready.insert(kv.first);
    vOrder.clear();
    while (!ready.empty())
    {
        const uint256 h = *ready.begin();
        ready.erase(ready.begin());
        vOrder.push_back(h);
        for (const uint256& c : kids[h])
            if (--indeg[c] == 0) ready.insert(c);
    }
    if (vOrder.size() != mapHeight.size())
    {
        strError = "dagknight window: cycle";
        return false;
    }
    std::vector<uint256> sorted(vOrder);
    std::sort(sorted.begin(), sorted.end(), [](const uint256& a, const uint256& b) { return b < a; });
    std::map<uint256, uint64_t> mapKey;
    for (size_t i = 0; i < sorted.size(); i++) mapKey[sorted[i]] = (uint64_t)i + 1;
    mapIdx.clear();
    for (size_t i = 0; i < vOrder.size(); i++) mapIdx[vOrder[i]] = (int)i + 1;
    vBlocks.assign(vOrder.size() + 1, dagknight::Block());
    vBlocks[0].nPast = 0;
    for (size_t i = 0; i < vOrder.size(); i++)
    {
        dagknight::Block& b = vBlocks[i + 1];
        b.nKey = mapKey[vOrder[i]];
        const std::vector<uint256>& ps = mapParents[vOrder[i]];
        int nBest = -1;
        for (size_t j = 0; j < ps.size(); j++)
        {
            std::map<uint256, int>::const_iterator mi = mapIdx.find(ps[j]);
            if (mi == mapIdx.end())
                continue;
            b.vParents.push_back(mi->second);
            if (nBest >= 0 && vOrder[nBest - 1] == ps[0])
                continue;
            const int hj = mapHeight[ps[j]];
            const int hb = nBest >= 0 ? mapHeight[vOrder[nBest - 1]] : -1;
            if (j == 0 || nBest < 0 || hj > hb || (hj == hb && ps[j] < vOrder[nBest - 1]))
                nBest = mi->second;
        }
        if (b.vParents.empty()) { b.vParents.push_back(0); b.nSelectedParent = 0; }
        else b.nSelectedParent = nBest;
    }
    return true;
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

} // namespace

bool DAGKnightConsensusSelect(const std::vector<uint256>& vParents, uint64_t nWMax,
                              CDKSelection& out, std::string& strError)
{
    const std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    out = CDKSelection();
    if (vParents.empty())
    {
        strError = "dagknight: no parents";
        return false;
    }
    if (vParents.size() == 1)
    {
        out.hashSelected = vParents[0];
        out.nWindow = 1;
        return true;
    }
    int nMaxHeight = -1;
    for (const uint256& p : vParents)
    {
        const CBlockIndex* pindex = Index(p);
        if (!pindex)
        {
            strError = "dagknight: parent not indexed";
            return false;
        }
        nMaxHeight = std::max(nMaxHeight, pindex->nHeight);
    }
    const int nFloor = nMaxHeight - DK_CONSENSUS_WINDOW_DEPTH;
    for (const uint256& p : vParents)
        if (Index(p)->nHeight < nFloor)
        {
            strError = strprintf("dagknight: parent %s below the window (%d heights)",
                                 p.ToString().substr(0, 20).c_str(), DK_CONSENSUS_WINDOW_DEPTH);
            return false;
        }
    std::vector<uint256> vOrder;
    std::map<uint256, int> mapIdx;
    std::vector<dagknight::Block> vBlocks;
    std::map<uint256, std::vector<uint256>> mapParents;
    if (!BuildWindow(vParents, nFloor, dagknight::MAX_GRAPH_BLOCKS - 2, vOrder, mapIdx, vBlocks, mapParents, strError))
        return false;
    dagknight::Block self;
    for (const uint256& p : vParents)
        self.vParents.push_back(mapIdx[p]);
    self.nKey = 0;
    vBlocks.push_back(self);
    const int nSelf = (int)vBlocks.size() - 1;
    out.nWindow = nSelf - 1;
    const dagknight::Result res = Rule().Run(vBlocks, std::vector<int>(1, nSelf), ConsensusLimits(nWMax));
    out.nW = res.nW;
    out.dMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    if (res.status != dagknight::OK)
    {
        strError = strprintf("dagknight: %s %s (W %llu)", dagknight::StatusName(res.status),
                             res.strError.c_str(), (unsigned long long)res.nW);
        return false;
    }
    const int sp = res.vSelectedParent[nSelf];
    if (sp <= 0)
    {
        strError = "dagknight: no selected parent";
        return false;
    }
    out.hashSelected = vOrder[sp - 1];
    TraceStats(res.vBlockTrace[nSelf], out);
    return true;
}

bool CheckDAGKnightConsensusParents(const std::vector<uint256>& vParents, int nHeight,
                                    std::string& strError)
{
    if (!IsDAGKnightConsensusActiveAtHeight(nHeight))
        return true;
    CDKSelection sel;
    if (!DAGKnightConsensusSelect(vParents, DK_W_MAX, sel, strError))
        return false;
    if (sel.hashSelected != vParents[0])
    {
        strError = strprintf("dagknight: primary parent %s is not the selected parent %s",
                             vParents[0].ToString().substr(0, 20).c_str(),
                             sel.hashSelected.ToString().substr(0, 20).c_str());
        return false;
    }
    return true;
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

void DAGKnightVirtualInvalidate()
{
    g_virtual.fValid = false;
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

CBlockIndex* DAGKnightVirtualTip(const CBlockIndex* pExtra)
{
    // Q-leaves: DAG tips, with an unusable tip replaced by its nearest usable ancestors.
    std::set<uint256> setCand;
    std::vector<uint256> vWork = g_dagManager.GetDAGTips();
    if (pExtra && pExtra->phashBlock)
    {
        CBlockDAGData data;
        if (!g_dagManager.GetDAGData(pExtra->GetBlockHash(), data) || data.vDAGChildren.empty())
            vWork.push_back(pExtra->GetBlockHash());
    }
    std::set<uint256> seen;
    int nMaxHeight = -1;
    std::vector<uint256> vParents;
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
            setCand.insert(h);
            nMaxHeight = std::max(nMaxHeight, p->nHeight);
            continue;
        }
        if (pindexBest && p->nHeight < pindexBest->nHeight - DK_CONSENSUS_WINDOW_DEPTH)
            continue;
        Parents(h, p, vParents);
        for (const uint256& q : vParents) vWork.push_back(q);
    }
    if (setCand.empty())
        return NULL;
    const int nFloor = nMaxHeight - DK_CONSENSUS_WINDOW_DEPTH;
    std::vector<uint256> vTips;
    for (const uint256& h : setCand)
        if (Index(h)->nHeight >= nFloor) vTips.push_back(h);
    if ((int)vTips.size() > DK_CONSENSUS_VIRTUAL_TIPS_MAX)
        return NULL;
    if (g_virtual.fValid && g_virtual.vKey == vTips)
        return mapBlockIndex[g_virtual.hashVirtual];
    uint256 hashVirtual;
    if (vTips.size() == 1)
        hashVirtual = vTips[0];
    else
    {
        std::vector<uint256> vOrder;
        std::map<uint256, int> mapIdx;
        std::vector<dagknight::Block> vBlocks;
        std::map<uint256, std::vector<uint256>> mapParents;
        std::string strError;
        if (!BuildWindow(vTips, nFloor, dagknight::MAX_GRAPH_BLOCKS - 1, vOrder, mapIdx, vBlocks, mapParents, strError))
        {
            printf("dagknight: virtual not resolved: %s\n", strError.c_str());
            return NULL;
        }
        // drop candidates in the past of another candidate
        std::vector<char> vInPast(vBlocks.size(), 0);
        for (int i = (int)vBlocks.size() - 1; i >= 1; i--)
        {
            const bool fCand = setCand.count(vOrder[i - 1]) && !vInPast[i];
            if (vInPast[i] || fCand)
                for (int q : vBlocks[i].vParents) vInPast[q] = 1;
        }
        std::vector<int> vIdx;
        for (const uint256& h : vTips)
            if (!vInPast[mapIdx[h]]) vIdx.push_back(mapIdx[h]);
        const dagknight::Result res = Rule().Run(vBlocks, vIdx, ConsensusLimits(0));
        if (res.status != dagknight::OK || res.nSelected <= 0)
        {
            printf("dagknight: virtual not resolved: %s %s\n", dagknight::StatusName(res.status), res.strError.c_str());
            return NULL;
        }
        hashVirtual = vOrder[res.nSelected - 1];
    }
    g_virtual.fValid = true;
    g_virtual.vKey = vTips;
    g_virtual.hashVirtual = hashVirtual;
    return mapBlockIndex[hashVirtual];
}
