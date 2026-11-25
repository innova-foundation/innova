// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// DAGKnight consensus: work budget W (spec §16.9), determinism, activation height.

#include <boost/preprocessor/stringize.hpp>
#include <boost/test/unit_test.hpp>

#include "../bignum.h"
#include "../dag.h"
#include "../dagknight.h"
#include "../dagknight_consensus.h"
#include "../dagknight_shadow.h"
#include "../main.h"

#include <algorithm>
#include <fstream>
#include <string>
#include <vector>

using namespace dagknight;

extern bool fRegTest;
extern bool fTestNet;

BOOST_AUTO_TEST_SUITE(dagknight_consensus_tests)

namespace {

struct VecDag
{
    long nId = 0;
    int nKMax = 0;
    std::vector<Block> vBlocks;
    std::vector<int> vTips;
};

std::vector<VecDag> ReadDags(const std::string& strName, size_t nMax)
{
    std::vector<VecDag> out;
    std::ifstream f((std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) + "/" + strName).c_str());
    BOOST_REQUIRE(f.good());
    std::string tok;
    while (out.size() < nMax && f >> tok)
    {
        VecDag d;
        int nMode, nb;
        f >> d.nId >> nMode >> d.nKMax >> nb;
        d.vBlocks.resize(nb);
        for (int i = 1; i < nb; i++)
        {
            int np;
            f >> np;
            d.vBlocks[i].vParents.resize(np);
            for (int& p : d.vBlocks[i].vParents) f >> p;
            unsigned long long h;
            int fsp;
            f >> h >> fsp;
            d.vBlocks[i].nKey = h;
            d.vBlocks[i].nSelectedParent = fsp;
        }
        int m;
        f >> tok >> m;
        d.vTips.resize(m);
        for (int& t : d.vTips) f >> t;
        out.push_back(d);
    }
    return out;
}

Limits Consensus(uint64_t nWMax, bool fOpt = true)
{
    Limits lim;
    lim.nTimeoutMs = 0;
    lim.nMaxBytes = (size_t)1 << 30;
    lim.nWMax = nWMax;
    lim.fOpt = fOpt;
    return lim;
}

// Every block's selected parent forced, so W counts the tips' run only.
VecDag Forced(const VecDag& d, const Result& r)
{
    VecDag f = d;
    for (size_t i = 1; i < f.vBlocks.size(); i++) f.vBlocks[i].nSelectedParent = r.vSelectedParent[i];
    return f;
}


// Post-DAG PoW blocks with DAG records, for runs through DAGKnightConsensusSelect.
struct NodeDag
{
    std::vector<uint256> vHashes;
    std::vector<CBlockIndex*> vBlocks;
    CBlockIndex* pOldBest;
    bool fOldRegTest, fOldTestNet;
    CBigNum bnOldLimit;
    int nOldG;

    NodeDag()
    {
        nOldG = nRegtestDAGKnightConsensusHeight;
        DAGKnightSideWorkCacheClear();
        fOldRegTest = fRegTest;
        fOldTestNet = fTestNet;
        bnOldLimit = bnProofOfWorkLimit;
        pOldBest = pindexBest;
        fRegTest = true;
        fTestNet = false;
        bnProofOfWorkLimit = CBigNum(~uint256(0) >> 1);
        pindexBest = NULL;
        DAGKnightVirtualInvalidate();
    }

    ~NodeDag()
    {
        for (size_t i = vHashes.size(); i-- > 0;)
        {
            g_dagManager.RemoveBlockDAGData(vHashes[i]);
            mapBlockIndex.erase(vHashes[i]);
            delete vBlocks[i];
        }
        DAGKnightVirtualInvalidate();
        DAGKnightSideWorkCacheClear();
        nRegtestDAGKnightConsensusHeight = nOldG;
        pindexBest = pOldBest;
        bnProofOfWorkLimit = bnOldLimit;
        fRegTest = fOldRegTest;
        fTestNet = fOldTestNet;
    }

    static int BaseHeight() { return std::max(FORK_HEIGHT_DAG, FORK_HEIGHT_DAGKNIGHT) + 4; }

    // Index only; the DAG record is added by Record so tests can vary arrival order.
    int Add(int nPrimary, unsigned int nSalt)
    {
        const size_t i = vBlocks.size();
        CBlockIndex* pprev = nPrimary >= 0 ? vBlocks[nPrimary] : NULL;
        CBlock block;
        block.nVersion = 1;
        block.hashPrevBlock = pprev ? pprev->GetBlockHash() : uint256(0);
        block.nTime = 1700000000 + (unsigned int)i;
        block.nBits = bnProofOfWorkLimit.GetCompact();
        block.nNonce = nSalt * 1000 + (unsigned int)i;
        block.hashMerkleRoot = uint256((unsigned int)(i + 1 + nSalt * 4096));
        while (!CheckProofOfWork(block.GetHash(), block.nBits))
            ++block.nNonce;
        const uint256 hash = block.GetHash();
        CBlockIndex* pindex = new CBlockIndex(0, 0, block);
        pindex->nHeight = pprev ? pprev->nHeight + 1 : BaseHeight();
        pindex->pprev = pprev;
        pindex->nBlockPos = 1;
        pindex->nChainTrust = pprev ? pprev->nChainTrust + 1 : 1;
        std::pair<std::map<uint256, CBlockIndex*>::iterator, bool> ins = mapBlockIndex.insert(std::make_pair(hash, pindex));
        BOOST_REQUIRE(ins.second);
        pindex->phashBlock = &ins.first->first;
        pindex->BuildSkip();
        vHashes.push_back(hash);
        vBlocks.push_back(pindex);
        return (int)i;
    }

    void Record(int i, const std::vector<int>& vMerge)
    {
        std::vector<uint256> v;
        if (vBlocks[i]->pprev)
            v.push_back(vBlocks[i]->pprev->GetBlockHash());
        for (int m : vMerge) v.push_back(vHashes[m]);
        BOOST_REQUIRE(g_dagManager.InitBlockDAGData(vBlocks[i], v));
    }
};

// Three blocks in conflict over two heights: siblings g and p; x on p merging g; z1, z2 on g; y1 on z1
// merging x. A block merging y1 and z2 has g as its common chain block and x's primary parent below it.
struct RootShape : NodeDag
{
    int a, g, p, x, z1, z2, y1;
    explicit RootShape(bool fReverse)
    {
        a = Add(-1, 1);
        g = Add(a, 2);
        p = Add(a, 3);
        x = Add(p, 4);
        z1 = Add(g, 5);
        z2 = Add(g, 6);
        y1 = Add(z1, 7);
        std::vector<std::pair<int, std::vector<int>>> rec = {
            {a, {}}, {g, {}}, {p, {}}, {x, {g}}, {z1, {}}, {z2, {}}, {y1, {x}}};
        if (fReverse)
            std::reverse(rec.begin(), rec.end());
        for (const auto& r : rec) Record(r.first, r.second);
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(work_budget_boundary)
{
    std::unique_ptr<IRule> rule = MakeRule(DK_CONSENSUS_RULE);
    BOOST_REQUIRE(rule);
    int nChecked = 0;
    for (const VecDag& d : ReadDags("dagknight_innova_n4b_wide.dag", 40))
    {
        if (d.vTips.size() < 2) continue;
        const Result r0 = rule->Run(d.vBlocks, d.vTips, Consensus(0));
        BOOST_REQUIRE_EQUAL(r0.status, OK);
        const VecDag f = Forced(d, r0);
        const Result r1 = rule->Run(f.vBlocks, f.vTips, Consensus(0));
        BOOST_REQUIRE_EQUAL(r1.status, OK);
        BOOST_CHECK_EQUAL(r1.nSelected, r0.nSelected);
        if (r1.nW == 0) continue;
        const Result rAt = rule->Run(f.vBlocks, f.vTips, Consensus(r1.nW));
        BOOST_CHECK_EQUAL(rAt.status, OK);
        BOOST_CHECK_EQUAL(rAt.nSelected, r0.nSelected);
        BOOST_CHECK_EQUAL(rAt.nW, r1.nW);
        const Result rOver = rule->Run(f.vBlocks, f.vTips, Consensus(r1.nW - 1));
        BOOST_CHECK_EQUAL(rOver.status, BUDGET);
        BOOST_CHECK_EQUAL(rOver.nSelected, -1);
        BOOST_CHECK(rOver.nW <= r1.nW - 1);
        nChecked++;
    }
    BOOST_CHECK(nChecked >= 10);
}

BOOST_AUTO_TEST_CASE(work_budget_independent_of_search)
{
    // W counts the accepting k of each level, so the k-skipping search and the plain linear
    // scan give the same W and the same winner.
    std::unique_ptr<IRule> rule = MakeRule(DK_CONSENSUS_RULE);
    for (const VecDag& d : ReadDags("dagknight_innova_n4b_wide.dag", 12))
    {
        if (d.vTips.size() < 2) continue;
        const Result r0 = rule->Run(d.vBlocks, d.vTips, Consensus(0));
        BOOST_REQUIRE_EQUAL(r0.status, OK);
        const VecDag f = Forced(d, r0);
        const Result a = rule->Run(f.vBlocks, f.vTips, Consensus(0, true));
        const Result b = rule->Run(f.vBlocks, f.vTips, Consensus(0, false));
        BOOST_REQUIRE_EQUAL(b.status, OK);
        BOOST_CHECK_EQUAL(a.nW, b.nW);
        BOOST_CHECK_EQUAL(a.nSelected, b.nSelected);
    }
}

BOOST_AUTO_TEST_CASE(consensus_runs_repeat_exactly)
{
    std::unique_ptr<IRule> rule = MakeRule(DK_CONSENSUS_RULE);
    for (const VecDag& d : ReadDags("dagknight_innova.dag", 30))
    {
        const Result a = rule->Run(d.vBlocks, d.vTips, Consensus(DK_W_MAX));
        const Result b = rule->Run(d.vBlocks, d.vTips, Consensus(DK_W_MAX));
        BOOST_CHECK_EQUAL(a.status, b.status);
        BOOST_CHECK_EQUAL(a.nSelected, b.nSelected);
        BOOST_CHECK_EQUAL(a.nW, b.nW);
        BOOST_CHECK(a.vSelectedParent == b.vSelectedParent);
    }
}

BOOST_AUTO_TEST_CASE(over_budget_never_times_out)
{
    // A consensus run has no time limit: the verdict is W alone.
    std::unique_ptr<IRule> rule = MakeRule(DK_CONSENSUS_RULE);
    for (const VecDag& d : ReadDags("dagknight_innova_n4b_wide.dag", 6))
    {
        const Result r = rule->Run(d.vBlocks, d.vTips, Consensus(1));
        BOOST_CHECK(r.status == OK || r.status == BUDGET);
    }
    BOOST_CHECK_EQUAL(std::string(StatusName(BUDGET)), "budget");
}

// dk-spec reference W vectors (proto/wvec.py): per block W of its own run with every earlier
// selected parent forced, the boundary W - 1 over budget and W within it, and W of the tips.
void CheckWVectors(const std::string& strRule, const std::string& strBase, int& nCompared, int& nPositive, const std::string& strDag = "")
{
    std::unique_ptr<IRule> rule = MakeRule(strRule);
    BOOST_REQUIRE(rule);
    std::ifstream fw((std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) + "/" + strBase + ".w").c_str());
    BOOST_REQUIRE(fw.good());
    for (const VecDag& d : ReadDags((strDag.empty() ? strBase : strDag) + ".dag", 1000000))
    {
        Limits lim = Consensus(0);
        lim.nKMax = d.nKMax;
        const Result r0 = rule->Run(d.vBlocks, d.vTips, lim);
        BOOST_REQUIRE_EQUAL(r0.status, OK);
        const VecDag f = Forced(d, r0);
        std::string tok;
        long nId;
        fw >> tok >> nId;
        BOOST_REQUIRE_EQUAL(tok, "R");
        BOOST_REQUIRE_EQUAL(nId, d.nId);
        for (size_t b = 1; b < d.vBlocks.size(); b++)
        {
            int bb;
            unsigned long long w;
            fw >> tok >> bb >> w;
            std::vector<Block> sub(f.vBlocks.begin(), f.vBlocks.begin() + b + 1);
            sub[b].nSelectedParent = -1;
            const Result r = rule->Run(sub, std::vector<int>(1, (int)b), lim);
            BOOST_CHECK_EQUAL(r.status, OK);
            BOOST_CHECK_EQUAL(r.nW, w);
            nCompared++;
            if (w > 1)
            {
                nPositive++;
                Limits l2 = lim;
                l2.nWMax = w - 1;
                BOOST_CHECK_EQUAL(rule->Run(sub, std::vector<int>(1, (int)b), l2).status, BUDGET);
                l2.nWMax = w;
                const Result ra = rule->Run(sub, std::vector<int>(1, (int)b), l2);
                BOOST_CHECK_EQUAL(ra.status, OK);
                BOOST_CHECK_EQUAL(ra.vSelectedParent[b], r.vSelectedParent[b]);
            }
        }
        unsigned long long wv;
        fw >> tok >> wv;
        BOOST_CHECK_EQUAL(rule->Run(f.vBlocks, f.vTips, lim).nW, wv);
        nCompared++;
    }
}

BOOST_AUTO_TEST_CASE(w_matches_reference_vectors)
{
    int nCompared = 0, nPositive = 0;
    CheckWVectors(DK_CONSENSUS_RULE, "dagknight_w_innova_14000000", nCompared, nPositive);
    BOOST_CHECK_EQUAL(nCompared, 3203);
    nCompared = nPositive = 0;
    CheckWVectors("innova_n4b", "dagknight_w_innova_n4b_14000000", nCompared, nPositive);
    BOOST_CHECK_EQUAL(nCompared, 3203);
    nCompared = nPositive = 0;
    CheckWVectors(DK_CONSENSUS_RULE, "dagknight_w_innova_worst_val_256_bal2_21_m2", nCompared, nPositive);
    CheckWVectors(DK_CONSENSUS_RULE, "dagknight_w_innova_worst_val_256_bal3_21_m2", nCompared, nPositive);
    CheckWVectors(DK_CONSENSUS_RULE, "dagknight_w_innova_worst_virt_256_rand_21_m2", nCompared, nPositive);
    BOOST_CHECK_EQUAL(nCompared, 3 * 256);
}

// W23 (spec §23.2) under innova_n23: the N23 vectors incl. the X views, 43 race views with C / X levels, worst
// shapes near and over W_MAX (V 26,915 / 29,161 / 34,119).
BOOST_AUTO_TEST_CASE(w23_matches_reference_vectors)
{
    int nCompared = 0, nPositive = 0;
    CheckWVectors("innova_n23", "dagknight_w_innova_n23", nCompared, nPositive, "dagknight_innova_n23");
    BOOST_CHECK_EQUAL(nCompared, 18504 - 408);
    nCompared = 0;
    CheckWVectors("innova_n23", "dagknight_w_n23_views", nCompared, nPositive);
    BOOST_CHECK_EQUAL(nCompared, 1923 - 43);
    nCompared = 0;
    CheckWVectors("innova_n23", "dagknight_w_n23_worst_val_256_bal2_21_m2", nCompared, nPositive, "dagknight_w_innova_worst_val_256_bal2_21_m2");
    CheckWVectors("innova_n23", "dagknight_w_n23_worst_val_256_bal3_21_m2", nCompared, nPositive, "dagknight_w_innova_worst_val_256_bal3_21_m2");
    CheckWVectors("innova_n23", "dagknight_w_n23_worst_virt_256_rand_21_m2", nCompared, nPositive, "dagknight_w_innova_worst_virt_256_rand_21_m2");
    BOOST_CHECK_EQUAL(nCompared, 3 * 256);
    BOOST_CHECK(nPositive > 0);
}

BOOST_AUTO_TEST_CASE(fast_path_matches_plain_on_worst_shapes)
{
    // the consensus run (fast path, single thread) gives the plain scan's selected parent and W
    std::unique_ptr<IRule> rule = MakeRule(DK_CONSENSUS_RULE);
    for (const char* name : {"dagknight_w_innova_worst_val_256_bal2_21_m2.dag", "dagknight_w_innova_worst_val_256_bal3_21_m2.dag",
                             "dagknight_w_innova_worst_virt_256_rand_21_m2.dag"})
    {
        const VecDag d = ReadDags(name, 1)[0];
        const Result r0 = rule->Run(d.vBlocks, d.vTips, Consensus(0));
        BOOST_REQUIRE_EQUAL(r0.status, OK);
        const VecDag f = Forced(d, r0);
        const Result a = rule->Run(f.vBlocks, f.vTips, Consensus(DK_W_MAX, true));
        const Result b = rule->Run(f.vBlocks, f.vTips, Consensus(DK_W_MAX, false));
        BOOST_CHECK_EQUAL(a.status, b.status);
        BOOST_CHECK_EQUAL(a.nSelected, b.nSelected);
        BOOST_CHECK(a.status != OK || a.nW == b.nW);
    }
}


// A block whose selected parent is the root lists the root among its parents.
BOOST_AUTO_TEST_CASE(root_selected_parent_is_a_parent)
{
    std::vector<Block> v(7);
    v[1].vParents = {0}; v[1].nSelectedParent = 0; v[1].nKey = 3;
    v[2].vParents = {1}; v[2].nSelectedParent = 1; v[2].nKey = 5;
    v[3].vParents = {1}; v[3].nSelectedParent = 1; v[3].nKey = 2;
    v[4].vParents = {1}; v[4].nSelectedParent = 0; v[4].nKey = 4;
    v[5].vParents = {2, 4}; v[5].nSelectedParent = 2; v[5].nKey = 1;
    v[6].vParents = {5, 3}; v[6].nKey = 0;
    std::unique_ptr<IRule> rule = MakeRule(DK_CONSENSUS_RULE);
    Result r = rule->Run(v, std::vector<int>(1, 6), Consensus(DK_W_MAX));
    BOOST_CHECK_EQUAL(r.status, INVALID);
    v[4].vParents = {0, 1};
    r = rule->Run(v, std::vector<int>(1, 6), Consensus(DK_W_MAX));
    BOOST_CHECK_EQUAL(r.status, OK);
    BOOST_CHECK_EQUAL(r.nW, 3u);
}

BOOST_AUTO_TEST_CASE(node_primary_parent_below_zone)
{
    uint256 hashSel[1];
    uint64_t nW[1] = {0};
    for (int nRev = 0; nRev < 2; nRev++)
    {
        RootShape d(nRev == 1);
        for (int nOrder = 0; nOrder < 2; nOrder++)
        {
            std::vector<uint256> vP = {d.vHashes[d.y1], d.vHashes[d.z2]};
            if (nOrder) std::swap(vP[0], vP[1]);
            CDKSelection sel;
            std::string strErr;
            BOOST_CHECK_MESSAGE(DAGKnightConsensusSelect(vP, DK_W_MAX, sel, strErr) == DK_VALID, strErr);
            BOOST_CHECK(sel.hashSelected == d.vHashes[d.y1] || sel.hashSelected == d.vHashes[d.z2]);
            if (nRev == 0 && nOrder == 0) { hashSel[0] = sel.hashSelected; nW[0] = sel.nW; }
            BOOST_CHECK(sel.hashSelected == hashSel[0] || (nRev == 0 && nOrder == 0));
            BOOST_CHECK_EQUAL(sel.nW, nW[0]);
        }
        // the block on the selected parent is valid; the one on the other parent is not
        const int nHeight = d.vBlocks[d.y1]->nHeight + 1;
        const bool fWas = fRegTest;
        const int nWas = nRegtestDAGKnightConsensusHeight;
        nRegtestDAGKnightConsensusHeight = d.vBlocks[d.a]->nHeight;
        const uint256 hOther = hashSel[0] == d.vHashes[d.y1] ? d.vHashes[d.z2] : d.vHashes[d.y1];
        std::string strErr;
        BOOST_CHECK(CheckDAGKnightConsensusParents({hashSel[0], hOther}, nHeight, strErr) == DK_VALID);
        BOOST_CHECK(CheckDAGKnightConsensusParents({hOther, hashSel[0]}, nHeight, strErr) == DK_INVALID);
        nRegtestDAGKnightConsensusHeight = nWas;
        fRegTest = fWas;
    }
}

// Every leaf of the shape is a candidate; the virtual is one of them and its engine runs are bounded.
BOOST_AUTO_TEST_CASE(node_virtual_over_root_shape)
{
    RootShape d(false);
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv);
    BOOST_CHECK(pv == d.vBlocks[d.y1] || pv == d.vBlocks[d.z2]);
    const CDKVirtualStats st = GetDAGKnightVirtualStats();
    BOOST_CHECK(st.nRuns <= DK_VIRTUAL_MAX_RUNS);
    BOOST_CHECK_EQUAL(st.nDeepContests, 0);
}

namespace {
// Side root g; an honest side of nLevels levels of nWidth blocks (each merges the previous level), closed by
// one leaf merging its top level; a private chain of nPrivate blocks on g, block j merging the honest block
// nMergeLag levels below it when nMergeLag > 0.
struct ContestShape : NodeDag
{
    int g, honestLeaf, privLeaf, privRoot, honestRoot;
    ContestShape(int nLevels, int nWidth, int nPrivate, int nMergeLag = 0)
    {
        nRegtestDAGKnightConsensusHeight = BaseHeight();
        const int a = Add(-1, 9);
        Record(a, {});
        g = Add(a, 9);
        Record(g, {});
        std::vector<std::vector<int>> lev(1, std::vector<int>(1, g));
        for (int i = 1; i <= nLevels; i++)
        {
            std::vector<int> cur;
            for (int w = 0; w < nWidth; w++)
            {
                const int b = Add(lev.back()[0], 9);
                Record(b, std::vector<int>(lev.back().begin() + 1, lev.back().end()));
                cur.push_back(b);
            }
            lev.push_back(cur);
        }
        honestRoot = lev[1][0];
        honestLeaf = Add(lev.back()[0], 9);
        Record(honestLeaf, std::vector<int>(lev.back().begin() + 1, lev.back().end()));
        int y = g;
        for (int j = 1; j <= nPrivate; j++)
        {
            const int b = Add(y, 9);
            std::vector<int> m;
            if (nMergeLag > 0 && j >= 2 && j - nMergeLag >= 1 && j - nMergeLag <= nLevels)
                m.push_back(lev[j - nMergeLag][0]);
            Record(b, m);
            if (j == 1) privRoot = b;
            y = b;
        }
        privLeaf = y;
    }
    uint256 W(int n) const
    {
        uint256 r = 0;
        for (int i = 0; i < n; i++) r += vBlocks[g]->GetDAGBlockWork();
        return r;
    }
};
} // namespace

// Spec §24.3 recorded past: a block reached only through an entry cut at h - 64 is not counted.
BOOST_AUTO_TEST_CASE(side_work_is_over_the_recorded_past)
{
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    std::vector<int> h(1, d.Add(-1, 11));
    d.Record(h[0], {});
    for (int i = 1; i <= 80; i++) { h.push_back(d.Add(h.back(), 11)); d.Record(h.back(), {}); }
    const int o = d.Add(h[5], 12);
    d.Record(o, {});
    std::vector<int> a(1, h[0]);
    for (int j = 1; j <= 20; j++)
    {
        a.push_back(d.Add(a.back(), 13));
        d.Record(a.back(), j == 8 ? std::vector<int>(1, o) : std::vector<int>());
    }
    const int t = d.Add(h[80], 14);
    d.Record(t, {a[20]});
    uint256 dt;
    BOOST_REQUIRE(DAGKnightSideWork(d.vBlocks[h[0]], d.vBlocks[t], dt));
    uint256 w = 0;
    for (int i = 0; i < 81; i++) w += d.vBlocks[t]->GetDAGBlockWork();
    BOOST_CHECK(dt == w);  // reference: 81 over the recorded past, 82 over the full past
}

// Spec §24.3: only blocks at or above G count.
BOOST_AUTO_TEST_CASE(side_work_counts_from_g)
{
    ContestShape e(100, 2, 166);
    nRegtestDAGKnightConsensusHeight = e.vBlocks[e.g]->nHeight + 11;
    uint256 dh, dp;
    BOOST_REQUIRE(DAGKnightSideWork(e.vBlocks[e.g], e.vBlocks[e.honestLeaf], dh));
    BOOST_REQUIRE(DAGKnightSideWork(e.vBlocks[e.g], e.vBlocks[e.privLeaf], dp));
    BOOST_CHECK(dh == e.W(181));
    BOOST_CHECK(dp == e.W(156));
}

namespace {
// A pruned node after a restart: anchor records of blocks at or below nHeight gone, every cached state dropped.
void PruneRecordsAtOrBelow(NodeDag& d, int nHeight)
{
    std::vector<std::pair<uint256, bool> > v;
    std::string e;
    for (size_t i = 0; i < d.vHashes.size(); i++) g_dagManager.GetDAGMergeSet(d.vHashes[i], v, e);
    for (size_t i = 0; i < d.vHashes.size(); i++)
        if (d.vBlocks[i]->nHeight <= nHeight) g_dagManager.TestEraseAnchorRecord(d.vHashes[i]);
    g_dagManager.TestClearAnchorCaches();
}
} // namespace

BOOST_AUTO_TEST_CASE(side_work_matches_reference_vectors)
{
    std::ifstream f((std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) + "/dagknight_side_work.vec").c_str());
    BOOST_REQUIRE(f.good());
    std::string tok;
    int nDags = 0, nQueries = 0;
    while (f >> tok)
    {
        BOOST_REQUIRE_EQUAL(tok, "D");
        long nId;
        int n, nG;
        f >> nId >> n >> nG;
        NodeDag d;
        nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight() + nG;
        for (int i = 0; i < n; i++)
        {
            int nm, sp;
            f >> nm >> sp;
            std::vector<int> m(nm);
            for (int& x : m) f >> x;
            BOOST_REQUIRE_EQUAL(d.Add(sp, 20 + (unsigned int)(nId % 7)), i);
            d.Record(i, m);
        }
        int q;
        f >> tok >> q;
        BOOST_REQUIRE_EQUAL(tok, "Q");
        std::vector<std::pair<std::pair<int, int>, uint256> > vQ;
        for (int i = 0; i < q; i++)
        {
            int g, t;
            long nD;
            f >> g >> t >> nD;
            uint256 w = 0;
            for (long k = 0; k < nD; k++) w += d.vBlocks[0]->GetDAGBlockWork();
            vQ.push_back(std::make_pair(std::make_pair(g, t), w));
        }
        // cold, then warm, then with every record at or below g removed (ascending g), warm and cold
        std::stable_sort(vQ.begin(), vQ.end(), [&](const std::pair<std::pair<int, int>, uint256>& a,
                                                   const std::pair<std::pair<int, int>, uint256>& b) {
            return d.vBlocks[a.first.first]->nHeight < d.vBlocks[b.first.first]->nHeight;
        });
        for (int pass = 0; pass < 4; pass++)
            for (const auto& e : vQ)
            {
                const CBlockIndex* g = d.vBlocks[e.first.first];
                if (pass >= 2)
                    PruneRecordsAtOrBelow(d, g->nHeight);
                if (pass != 1 && pass != 2)
                    DAGKnightSideWorkCacheClear();
                uint256 out;
                BOOST_REQUIRE_MESSAGE(DAGKnightSideWork(g, d.vBlocks[e.first.second], out),
                                      "dag " << nId << " pass " << pass);
                BOOST_CHECK_MESSAGE(out == e.second, "dag " << nId << " pass " << pass << " g " << e.first.first
                                                           << " t " << e.first.second);
                if (pass == 0) nQueries++;
            }
        nDags++;
    }
    BOOST_CHECK_EQUAL(nDags, 46);
    BOOST_CHECK_EQUAL(nQueries, 540);
}

namespace {
long Units(const NodeDag& d, const uint256& w)
{
    const uint256 u = d.vBlocks[0]->GetDAGBlockWork();
    long n = 0;
    uint256 acc = 0;
    while (acc < w && n < 1000000) { acc += u; n++; }
    return acc == w ? n : -1;
}
} // namespace

// The floor G: chain blocks and entries below G count nothing, also between c* and t.
BOOST_AUTO_TEST_CASE(side_work_floor_above_the_cut)
{
    NodeDag d;
    std::vector<int> c(1, d.Add(-1, 66));
    d.Record(c[0], {});
    for (int i = 1; i <= 900; i++) { c.push_back(d.Add(c.back(), 66)); d.Record(c.back(), {}); }
    const int x = d.Add(c[640], 67);
    d.Record(x, {});
    const int y = d.Add(c[641], 66);
    d.Record(y, {x});
    nRegtestDAGKnightConsensusHeight = d.vBlocks[c[700]]->nHeight;
    for (int g : {0, 10, 300})
    {
        DAGKnightSideWorkCacheClear();
        uint256 w;
        BOOST_REQUIRE(DAGKnightSideWork(d.vBlocks[c[g]], d.vBlocks[c[900]], w));
        BOOST_CHECK_EQUAL(Units(d, w), 201);
        BOOST_REQUIRE(DAGKnightSideWork(d.vBlocks[c[g]], d.vBlocks[y], w));
        BOOST_CHECK(w == 0);
    }
    nRegtestDAGKnightConsensusHeight = d.vBlocks[c[600]]->nHeight;
    DAGKnightSideWorkCacheClear();
    uint256 w;
    BOOST_REQUIRE(DAGKnightSideWork(d.vBlocks[c[0]], d.vBlocks[y], w));
    BOOST_CHECK_EQUAL(Units(d, w), 44);
}

BOOST_AUTO_TEST_CASE(rejected_memory_is_bounded)
{
    const uint256 first = uint256(0xdead0001);
    DAGKnightNoteRejected(first);
    DAGKnightNoteRejected(first);
    BOOST_CHECK(DAGKnightIsRejected(first));
    BOOST_CHECK(!DAGKnightIsRejected(uint256(0xdead0002)));
    for (size_t i = 0; i < DK_REJECTED_MAX; i++)
        DAGKnightNoteRejected(uint256((uint64_t)0xbeef00000000ULL + i));
    BOOST_CHECK_EQUAL(DAGKnightRejectedCount(), DK_REJECTED_MAX);
    BOOST_CHECK(!DAGKnightIsRejected(first));
    BOOST_CHECK(DAGKnightIsRejected(uint256((uint64_t)0xbeef00000000ULL + DK_REJECTED_MAX - 1)));
}

BOOST_AUTO_TEST_CASE(activation_height_placeholder)
{
    BOOST_CHECK_EQUAL(MAINNET_DAGKNIGHT_CONSENSUS_HEIGHT, PRIVACY_VNEXT_HEIGHT_UNSET);
    BOOST_CHECK_EQUAL(DK_W_MAX, 32768u);
    const bool fWasRegTest = fRegTest;
    const int nWas = nRegtestDAGKnightConsensusHeight;
    fRegTest = true;
    nRegtestDAGKnightConsensusHeight = -1;
    BOOST_CHECK(!IsDAGKnightConsensusActiveAtHeight(PRIVACY_VNEXT_HEIGHT_UNSET - 1));
    nRegtestDAGKnightConsensusHeight = 500;
    BOOST_CHECK(!IsDAGKnightConsensusActiveAtHeight(499));
    BOOST_CHECK(IsDAGKnightConsensusActiveAtHeight(500));
    nRegtestDAGKnightConsensusHeight = nWas;
    fRegTest = fWasRegTest;
}

// Rule N23 (spec §22.4) against the reference: G*, the seven X views, then a random batch.
// Per block selected parent and the virtual; "_innova.exp" is the same DAGs under innova.
int CheckSelections(const std::string& strRule, const std::string& strExp, bool fOpt, int& nDiffInnova)
{
    std::unique_ptr<IRule> rule = MakeRule(strRule);
    BOOST_REQUIRE(rule);
    std::ifstream fe((std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) + "/" + strExp).c_str());
    BOOST_REQUIRE(fe.good());
    std::ifstream fi((std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) + "/dagknight_innova_n23_innova.exp").c_str());
    BOOST_REQUIRE(fi.good());
    int nDags = 0;
    nDiffInnova = 0;
    for (const VecDag& d : ReadDags("dagknight_innova_n23.dag", 1000000))
    {
        Limits lim = Consensus(0, fOpt);
        lim.nKMax = d.nKMax;
        const Result r = rule->Run(d.vBlocks, d.vTips, lim);
        BOOST_REQUIRE_MESSAGE(r.status == OK, "dag " << d.nId << " " << r.strError);
        std::string tok, tokI;
        long nId, nIdI;
        fe >> tok >> nId;
        fi >> tokI >> nIdI;
        BOOST_REQUIRE_EQUAL(tok, "R");
        BOOST_REQUIRE_EQUAL(nId, d.nId);
        BOOST_REQUIRE_EQUAL(nIdI, d.nId);
        bool fDiff = false;
        for (size_t b = 1; b < d.vBlocks.size(); b++)
        {
            int bb, sp, bbI, spI;
            fe >> tok >> bb >> sp;
            fi >> tokI >> bbI >> spI;
            BOOST_CHECK_MESSAGE(r.vSelectedParent[b] == sp, "dag " << d.nId << " block " << b);
            fDiff = fDiff || sp != spI;
        }
        int v, vI;
        fe >> tok >> v;
        fi >> tokI >> vI;
        BOOST_REQUIRE_EQUAL(tok, "V");
        BOOST_CHECK_MESSAGE(r.nSelected == v, "dag " << d.nId << " virtual " << r.nSelected << " expected " << v);
        if (fDiff || v != vI) nDiffInnova++;
        nDags++;
    }
    return nDags;
}

BOOST_AUTO_TEST_CASE(n23_matches_reference_vectors)
{
    BOOST_CHECK(MakeRule("innova_n23"));
    BOOST_CHECK_EQUAL(std::string(MakeRule("innova_n23")->Name()), "innova_n23");
    for (bool fOpt : {false, true})
    {
        int nDiff = 0;
        BOOST_CHECK_EQUAL(CheckSelections("innova_n23", "dagknight_innova_n23.exp", fOpt, nDiff), 408);
        BOOST_CHECK_EQUAL(nDiff, 8);  // G* and the seven X views
        BOOST_CHECK_EQUAL(CheckSelections("innova", "dagknight_innova_n23_innova.exp", fOpt, nDiff), 408);
    }
}

BOOST_AUTO_TEST_SUITE_END()
