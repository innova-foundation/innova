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
#include "../txdb.h"

#include <algorithm>
#include <chrono>
#include <map>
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

// A leaf more than DAG_MERGE_DEPTH heights below a taller side stays a candidate; the deep contest decides.
BOOST_AUTO_TEST_CASE(virtual_lower_leaf_is_a_candidate)
{
    ContestShape e(100, 2, 166);
    BOOST_CHECK_EQUAL(e.vBlocks[e.privLeaf]->nHeight - e.vBlocks[e.honestLeaf]->nHeight, 65);
    e.vBlocks[e.honestLeaf]->nChainTrust = e.vBlocks[e.privLeaf]->nChainTrust + 1;
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv);
    BOOST_CHECK(pv == e.vBlocks[e.honestLeaf]);
    const CDKVirtualStats st = GetDAGKnightVirtualStats();
    BOOST_CHECK_EQUAL(st.nLeaves, 2);
    BOOST_CHECK_EQUAL(st.nStaleDropped, 1);
    BOOST_CHECK_EQUAL(st.nDeepContests, 1);
}

// Spec §24.12 T9: a private chain 65 heights above a wider honest side with more work does not win by height.
BOOST_AUTO_TEST_CASE(virtual_taller_side_does_not_win_by_height)
{
    ContestShape e(100, 2, 166);
    BOOST_CHECK_EQUAL(e.vBlocks[e.privLeaf]->nHeight - e.vBlocks[e.honestLeaf]->nHeight, 65);
    uint256 dh, dp;
    BOOST_REQUIRE(DAGKnightSideWork(e.vBlocks[e.g], e.vBlocks[e.honestLeaf], dh));
    BOOST_REQUIRE(DAGKnightSideWork(e.vBlocks[e.g], e.vBlocks[e.privLeaf], dp));
    BOOST_CHECK(dh == e.W(200));  // the level-1 sibling is not on the side root's chain
    BOOST_CHECK(dp == e.W(166));
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv);
    BOOST_CHECK(pv == e.vBlocks[e.honestLeaf]);
    const CDKVirtualStats st = GetDAGKnightVirtualStats();
    BOOST_CHECK_EQUAL(st.nLeaves, 2);
    BOOST_CHECK_EQUAL(st.nStaleDropped, 1);
    BOOST_CHECK_EQUAL(st.nDeepContests, 1);
    BOOST_CHECK_EQUAL(st.nSideWork, 1);
}

// The taller side wins when it also holds more work.
BOOST_AUTO_TEST_CASE(virtual_taller_side_with_more_work_wins)
{
    ContestShape d(60, 2, 200);
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv);
    BOOST_CHECK(pv == d.vBlocks[d.privLeaf]);
    const CDKVirtualStats st = GetDAGKnightVirtualStats();
    BOOST_CHECK_EQUAL(st.nDeepContests, 1);  // the 120-work lower side loses to 200 by side work
    BOOST_CHECK_EQUAL(st.nSideWork, 1);
}

// Spec §24.12 T3 (A-1 merge shape): a private chain of 100 merging the honest chain one level below scores
// its own 100 blocks, not 199; the 157-block honest side is kept.
BOOST_AUTO_TEST_CASE(side_work_gives_no_merge_credit)
{
    ContestShape d(157, 1, 100, 1);
    uint256 dh, dp;
    BOOST_REQUIRE(DAGKnightSideWork(d.vBlocks[d.g], d.vBlocks[d.honestLeaf], dh));
    BOOST_REQUIRE(DAGKnightSideWork(d.vBlocks[d.g], d.vBlocks[d.privLeaf], dp));
    BOOST_CHECK(dh == d.W(158));
    BOOST_CHECK(dp == d.W(100));
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv);
    BOOST_CHECK(pv == d.vBlocks[d.honestLeaf]);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nSideWork, 1);
}

// Inside the zone the deep contest is not reached and side work is not read.
BOOST_AUTO_TEST_CASE(side_work_not_read_inside_zone)
{
    ContestShape d(20, 2, 30);
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv);
    const CDKVirtualStats st = GetDAGKnightVirtualStats();
    BOOST_CHECK_EQUAL(st.nDeepContests, 0);
    BOOST_CHECK_EQUAL(st.nSideWork, 0);
}

// Span over DAG_MERGE_DEPTH with the graph inside the zone: a deep contest by side work, no engine run.
BOOST_AUTO_TEST_CASE(virtual_span_contest_inside_zone_uses_side_work)
{
    ContestShape e(30, 4, 100);
    BOOST_CHECK_EQUAL(e.vBlocks[e.privLeaf]->nHeight - e.vBlocks[e.honestLeaf]->nHeight, 69);
    uint256 dh, dp;
    BOOST_REQUIRE(DAGKnightSideWork(e.vBlocks[e.g], e.vBlocks[e.honestLeaf], dh));
    BOOST_REQUIRE(DAGKnightSideWork(e.vBlocks[e.g], e.vBlocks[e.privLeaf], dp));
    BOOST_CHECK(dh == e.W(118));
    BOOST_CHECK(dp == e.W(100));
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv);
    BOOST_CHECK(pv == e.vBlocks[e.honestLeaf]);
    const CDKVirtualStats st = GetDAGKnightVirtualStats();
    BOOST_CHECK_EQUAL(st.nStaleDropped, 1);
    BOOST_CHECK_EQUAL(st.nDeepContests, 1);
    BOOST_CHECK_EQUAL(st.nRuns, 0);
    BOOST_CHECK_EQUAL(st.nSideWork, 1);
}

// A lower leaf with less side work stays a candidate and loses the deep contest.
BOOST_AUTO_TEST_CASE(virtual_lower_loser_loses_the_contest)
{
    ContestShape e(20, 1, 90);
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv);
    BOOST_CHECK(pv == e.vBlocks[e.privLeaf]);
    const CDKVirtualStats st = GetDAGKnightVirtualStats();
    BOOST_CHECK_EQUAL(st.nLeaves, 2);
    BOOST_CHECK_EQUAL(st.nStaleDropped, 1);
    BOOST_CHECK_EQUAL(st.nDeepContests, 1);
    BOOST_CHECK_EQUAL(st.nSideWork, 1);
}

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

// Spec §24.12 T2: node D equals the reference D (recorded past, G floor, K = 320 shortcut) on random DAGs.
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
// A chain of nLen blocks from G with nStale one-block branches forked at spread heights.
struct StaleShape : NodeDag
{
    std::vector<int> vChain, vStale;
    StaleShape(int nLen, int nStale)
    {
        nRegtestDAGKnightConsensusHeight = BaseHeight();
        vChain.push_back(Add(-1, 31));
        Record(vChain[0], {});
        for (int i = 1; i < nLen; i++) { vChain.push_back(Add(vChain.back(), 31)); Record(vChain.back(), {}); }
        for (int j = 0; j < nStale; j++)
        {
            const int b = Add(vChain[(size_t)(nLen - 200) * (j + 1) / (nStale + 1)], 32);
            Record(b, {});
            vStale.push_back(b);
        }
    }
};
} // namespace

// Stale leaves on a long chain: those forked within DK_CANDIDATE_DEPTH of the tallest are candidates, each a bounded
// deep contest; the others are outside the window. No record at or below a level root is read.
BOOST_AUTO_TEST_CASE(virtual_many_stale_leaves_stay_bounded)
{
    StaleShape e(20000, 80);
    const CBlockIndex* pTop = e.vBlocks[e.vChain.back()];
    int nOutside = 0;
    for (int b : e.vStale)
        if (e.vBlocks[b]->pprev->nHeight + DK_CANDIDATE_DEPTH < pTop->nHeight) nOutside++;
    BOOST_CHECK(nOutside > 0 && nOutside < 80);
    for (int i = 0; i < 2; i++)
    {
        if (i == 1) { DAGKnightSideWorkCacheClear(); DAGKnightVirtualInvalidate(); }
        const CBlockIndex* pv = DAGKnightVirtualTip();
        BOOST_REQUIRE(pv == pTop);
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_CHECK_EQUAL(st.nLeaves, 81);
        BOOST_CHECK_EQUAL(st.nOutside, nOutside);
        BOOST_CHECK_EQUAL(st.nDeepContests, 80 - nOutside);
        BOOST_CHECK_EQUAL(st.nSideWork, 80 - nOutside);
        BOOST_TEST_MESSAGE("virtual over 80 stale leaves on 20000 blocks: " << st.dMs << " ms");
        BOOST_CHECK(st.dMs < 5000);
    }
    BOOST_CHECK(DAGKnightSideWorkCacheSize() < 4 * 20000);
}

// From G a tip is pruned only once it can never be a candidate; before G by nChainTrust as before.
BOOST_AUTO_TEST_CASE(stale_tip_pruning_keeps_candidates)
{
    ContestShape e(100, 2, 166);
    CBlockIndex* pWas = pindexBest;
    pindexBest = e.vBlocks[e.privLeaf];
    BOOST_CHECK(e.vBlocks[e.honestLeaf]->nChainTrust < e.vBlocks[e.privLeaf]->nChainTrust);
    BOOST_CHECK_EQUAL(g_dagManager.PruneStaleDAGTips(), 0);
    const std::vector<uint256> v = g_dagManager.GetDAGTips();
    BOOST_CHECK(std::find(v.begin(), v.end(), e.vHashes[e.honestLeaf]) != v.end());
    pindexBest = pWas;
}

BOOST_AUTO_TEST_CASE(stale_tip_pruning_drops_only_outside_the_window)
{
    StaleShape e(14000, 3);
    const int nTop = e.vBlocks[e.vChain.back()]->nHeight;
    BOOST_REQUIRE(e.vBlocks[e.vStale[0]]->nHeight + DK_CANDIDATE_DEPTH < nTop);
    BOOST_REQUIRE(e.vBlocks[e.vStale[1]]->nHeight + DK_CANDIDATE_DEPTH >= nTop);
    CBlockIndex* pWas = pindexBest;
    pindexBest = e.vBlocks[e.vStale[0]];
    BOOST_CHECK_EQUAL(g_dagManager.PruneStaleDAGTips(), 0);  // the best block is never dropped
    pindexBest = e.vBlocks[e.vChain.back()];
    const CBlockIndex* pv = DAGKnightVirtualTip();
    const CDKVirtualStats st = GetDAGKnightVirtualStats();
    BOOST_CHECK_EQUAL(g_dagManager.PruneStaleDAGTips(), 1);
    const std::vector<uint256> v = g_dagManager.GetDAGTips();
    BOOST_CHECK(std::find(v.begin(), v.end(), e.vHashes[e.vStale[0]]) == v.end());
    BOOST_CHECK(std::find(v.begin(), v.end(), e.vHashes[e.vStale[1]]) != v.end());
    // the virtual is the same with or without the pruned tip
    DAGKnightVirtualInvalidate();
    BOOST_CHECK(DAGKnightVirtualTip() == pv);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nLeaves, st.nLeaves - 1);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nDeepContests, st.nDeepContests);
    pindexBest = pWas;
}

BOOST_AUTO_TEST_CASE(stale_tip_pruning_before_g_unchanged)
{
    for (int fHeavier = 0; fHeavier < 2; fHeavier++)
    {
        ContestShape e(100, 2, 166);
        nRegtestDAGKnightConsensusHeight = -1;
        CBlockIndex* pWas = pindexBest;
        pindexBest = e.vBlocks[e.privLeaf];
        if (fHeavier) e.vBlocks[e.honestLeaf]->nChainTrust = pindexBest->nChainTrust + 1;
        const int nWasH = nBestHeight;
        const uint256 nWasT = nBestChainTrust;
        nBestHeight = pindexBest->nHeight;
        nBestChainTrust = pindexBest->nChainTrust;
        BOOST_CHECK_EQUAL(g_dagManager.PruneStaleDAGTips(), fHeavier ? 0 : 1);
        const std::vector<uint256> v = g_dagManager.GetDAGTips();
        BOOST_CHECK_EQUAL(std::find(v.begin(), v.end(), e.vHashes[e.honestLeaf]) != v.end(), fHeavier == 1);
        nBestHeight = nWasH;
        nBestChainTrust = nWasT;
        pindexBest = pWas;
    }
}

namespace {
void Prewarm(NodeDag& d, int i)
{
    std::vector<std::pair<uint256, bool> > v;
    std::string e;
    g_dagManager.GetDAGMergeSet(d.vHashes[i], v, e);
}
long Units(const NodeDag& d, const uint256& w)
{
    const uint256 u = d.vBlocks[0]->GetDAGBlockWork();
    long n = 0;
    uint256 acc = 0;
    while (acc < w && n < 1000000) { acc += u; n++; }
    return acc == w ? n : -1;
}
long DU(NodeDag& d, int g, int t)
{
    uint256 o;
    if (!DAGKnightSideWork(d.vBlocks[g], d.vBlocks[t], o)) return -999;
    return Units(d, o);
}
// g -> s; on s a thin chain T of nT (leaf top) and a wide sub-side of nLev levels x 3 whose main block at level i
// merges T[i-1] (leaf t); on g a rival side: chain of nR (nRW == 1) or nRW-wide levels (leaf r).
struct MixShape : NodeDag
{
    int a, g, s, top, t, r;
    std::vector<int> vR;
    std::vector<std::pair<int, std::vector<int> > > vRec;
    void Rec(int i, const std::vector<int>& m) { vRec.push_back(std::make_pair(i, m)); }
    MixShape(int nT, int nLev, int nR, int nRW, int nRecordR = -1, bool fReverse = false)
    {
        nRegtestDAGKnightConsensusHeight = BaseHeight();
        a = Add(-1, 41); Rec(a, {});
        g = Add(a, 41); Rec(g, {});
        s = Add(g, 41); Rec(s, {});
        std::vector<int> T(1, s);
        for (int j = 1; j <= nT; j++) { T.push_back(Add(T.back(), 42)); Rec(T.back(), {}); }
        top = T.back();
        std::vector<std::vector<int> > lev(1, std::vector<int>(1, s));
        for (int i = 1; i <= nLev; i++)
        {
            std::vector<int> cur;
            for (int w = 0; w < 3; w++)
            {
                const int b = Add(lev.back()[0], 43);
                std::vector<int> m(lev.back().begin() + 1, lev.back().end());
                if (w == 0 && i >= 2) m.push_back(T[i - 1]);
                Rec(b, m);
                cur.push_back(b);
            }
            lev.push_back(cur);
        }
        t = Add(lev.back()[0], 43);
        Rec(t, std::vector<int>(lev.back().begin() + 1, lev.back().end()));
        if (nRW == 1)
        {
            int y = g;
            for (int j = 1; j <= nR; j++) { y = Add(y, 44); vR.push_back(y); }
            r = y;
        }
        else
        {
            std::vector<std::vector<int> > rl(1, std::vector<int>(1, g));
            for (int i = 1; i <= nR; i++)
            {
                std::vector<int> cur;
                for (int w = 0; w < nRW; w++)
                {
                    const int b = Add(rl.back()[0], 44);
                    Rec(b, std::vector<int>(rl.back().begin() + 1, rl.back().end()));
                    cur.push_back(b);
                }
                rl.push_back(cur);
            }
            r = Add(rl.back()[0], 44);
            Rec(r, std::vector<int>(rl.back().begin() + 1, rl.back().end()));
        }
        if (fReverse) std::reverse(vRec.begin(), vRec.end());
        for (const auto& x : vRec) Record(x.first, x.second);
        if (nRecordR < 0) nRecordR = (int)vR.size();
        for (int j = 0; j < nRecordR; j++) Record(vR[j], {});
    }
    const char* Name(const CBlockIndex* p) const
    {
        return p == vBlocks[top] ? "top" : p == vBlocks[t] ? "t" : p == vBlocks[r] ? "r" : "other";
    }
};
} // namespace


// zv1: every candidate leaf is in the contest; the answer is the reference deep rule's (mix.py: top).
BOOST_AUTO_TEST_CASE(zv1_all_leaves_answer_matches_reference)
{
    for (int rev = 0; rev < 2; rev++)
    {
        MixShape e(100, 30, 27, 4, -1, rev == 1);
        BOOST_CHECK_EQUAL(DU(e, e.g, e.top), 101);
        BOOST_CHECK_EQUAL(DU(e, e.g, e.t), 121);
        BOOST_CHECK_EQUAL(DU(e, e.g, e.r), 106);
        BOOST_CHECK_EQUAL(DU(e, e.s, e.top), 100);
        BOOST_CHECK_EQUAL(DU(e, e.s, e.t), 89);
        DAGKnightVirtualInvalidate();
        const CBlockIndex* pv = DAGKnightVirtualTip();
        BOOST_CHECK_EQUAL(std::string(e.Name(pv)), "top");
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_CHECK_EQUAL(st.nLeaves, 3);
        BOOST_CHECK_EQUAL(st.nDeepContests, 2);
        BOOST_CHECK_EQUAL(st.nSideWork, 2);
    }
}

// zv2: pruning before or after the rival grows gives the same virtual.
BOOST_AUTO_TEST_CASE(zv2_prune_timing_does_not_change_the_virtual)
{
    std::string res[2];
    for (int node = 0; node < 2; node++)
    {
        MixShape e(150, 40, 155, 1, 100);
        CBlockIndex* pWas = pindexBest;
        pindexBest = e.vBlocks[e.top];
        int nErased = 0;
        if (node == 0) nErased += g_dagManager.PruneStaleDAGTips();
        for (size_t j = 100; j < e.vR.size(); j++) e.Record(e.vR[j], {});
        if (node == 1) nErased += g_dagManager.PruneStaleDAGTips();
        BOOST_CHECK_EQUAL(nErased, 0);
        BOOST_CHECK_EQUAL(DU(e, e.g, e.r), 155);
        DAGKnightVirtualInvalidate();
        res[node] = e.Name(DAGKnightVirtualTip());
        BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nLeaves, 3);
        pindexBest = pWas;
    }
    BOOST_CHECK_EQUAL(res[0], "top");
    BOOST_CHECK_EQUAL(res[1], "top");
}

// zv3: a pruned record below the level root with warm and cold caches: same side work, same virtual.
BOOST_AUTO_TEST_CASE(zv3_pruned_records_cold_cache)
{
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    std::vector<int> pre(1, d.Add(-1, 51));
    d.Record(pre[0], {});
    for (int i = 1; i < 50; i++) { pre.push_back(d.Add(pre.back(), 51)); d.Record(pre.back(), {}); }
    const int g = pre.back();
    std::vector<std::vector<int> > lev(1, std::vector<int>(1, g));
    for (int i = 1; i <= 400; i++)
    {
        std::vector<int> cur;
        for (int w = 0; w < 2; w++)
        {
            const int b = d.Add(lev.back()[0], 52);
            d.Record(b, std::vector<int>(lev.back().begin() + 1, lev.back().end()));
            cur.push_back(b);
        }
        lev.push_back(cur);
    }
    const int honest = d.Add(lev.back()[0], 52);
    d.Record(honest, std::vector<int>(lev.back().begin() + 1, lev.back().end()));
    int y = g;
    for (int j = 1; j <= 466; j++) { y = d.Add(y, 53); d.Record(y, {}); }
    const int priv = y;
    const int mid = lev[200][0];
    for (int state = 0; state < 4; state++)
    {
        if (state == 2)
            PruneRecordsAtOrBelow(d, d.vBlocks[g]->nHeight);
        if (state == 1 || state == 3)
            DAGKnightSideWorkCacheClear();
        DAGKnightVirtualInvalidate();
        const CBlockIndex* pv = DAGKnightVirtualTip();
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_CHECK_MESSAGE(pv == d.vBlocks[honest], "state " << state);
        BOOST_CHECK_EQUAL(st.nSideWork, 1);
        BOOST_CHECK_EQUAL(DU(d, g, honest), 800);
        BOOST_CHECK_EQUAL(DU(d, g, priv), 466);
        BOOST_CHECK_EQUAL(DU(d, mid, honest), 400);
    }
}

// zv4: cost over stale leaves.
BOOST_AUTO_TEST_CASE(zv4_cost_stale_leaves)
{
    for (int n : {1, 80, 1000})
    {
        StaleShape e(20000, n);
        const CBlockIndex* pv = DAGKnightVirtualTip();
        const double cold = GetDAGKnightVirtualStats().dMs;
        BOOST_CHECK(pv == e.vBlocks[e.vChain.back()]);
        const int nb = e.Add(e.vChain.back(), 31);
        e.Record(nb, {});
        BOOST_CHECK(DAGKnightVirtualTip() == e.vBlocks[nb]);
        BOOST_TEST_MESSAGE("zv4 stale " << n << " cold " << cold << " ms next block " << GetDAGKnightVirtualStats().dMs << " ms");
        BOOST_CHECK(cold < 10000);
    }
}

// zv5: the tallest leaf is a lighter side; stale leaves forked on the heavier side. Same answer warm and cold.
BOOST_AUTO_TEST_CASE(zv5_cost_tall_thin_side)
{
    for (int n : {20, 300})
    {
        NodeDag d;
        nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
        const int a = d.Add(-1, 71);
        d.Record(a, {});
        const int g = d.Add(a, 71);
        d.Record(g, {});
        const int L = 1500;
        std::vector<std::vector<int> > lev(1, std::vector<int>(1, g));
        for (int i = 1; i <= L; i++)
        {
            std::vector<int> cur;
            for (int w = 0; w < 3; w++)
            {
                const int b = d.Add(lev.back()[0], 72);
                d.Record(b, std::vector<int>(lev.back().begin() + 1, lev.back().end()));
                cur.push_back(b);
            }
            lev.push_back(cur);
        }
        int honest = d.Add(lev.back()[0], 72);
        d.Record(honest, std::vector<int>(lev.back().begin() + 1, lev.back().end()));
        int y = g;
        for (int j = 1; j <= L + 1 + 70; j++) { y = d.Add(y, 73); d.Record(y, {}); }
        for (int j = 0; j < n; j++)
        {
            const int b = d.Add(lev[700 + (int)((long)j * 700 / n)][0], 74);
            d.Record(b, {});
        }
        BOOST_CHECK_EQUAL(DU(d, g, honest), 4499);
        BOOST_CHECK_EQUAL(DU(d, g, y), 1571);
        double ms[3];
        for (int i = 0; i < 3; i++)
        {
            if (i == 0 || i == 2) DAGKnightSideWorkCacheClear();
            DAGKnightVirtualInvalidate();
            BOOST_CHECK(DAGKnightVirtualTip() == d.vBlocks[honest]);
            const CDKVirtualStats st = GetDAGKnightVirtualStats();
            BOOST_CHECK_EQUAL(st.nLeaves, n + 2);
            BOOST_CHECK_EQUAL(st.nDeepContests, n + 1);
            ms[i] = st.dMs;
        }
        double worst = 0;
        for (int i = 0; i < 3; i++)
        {
            honest = d.Add(honest, 72);
            d.Record(honest, {});
            y = d.Add(y, 73);
            d.Record(y, {});
            BOOST_CHECK(DAGKnightVirtualTip() == d.vBlocks[honest]);
            worst = std::max(worst, GetDAGKnightVirtualStats().dMs);
        }
        BOOST_TEST_MESSAGE("zv5 stale " << n << " cold " << ms[0] << " warm " << ms[1] << " cold again " << ms[2]
                                        << " per block worst " << worst << " ms");
        BOOST_CHECK(ms[0] < 5000);
    }
}

// zv6: span sweep across 64, merge shapes and ties.
BOOST_AUTO_TEST_CASE(zv6_span_merge_and_ties)
{
    for (int P = 121; P <= 140; P++)
    {
        ContestShape e(60, 2, P);
        BOOST_CHECK_MESSAGE(DAGKnightVirtualTip() == e.vBlocks[e.privLeaf], "P " << P);
        BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nDeepContests, P - 61 > DAG_MERGE_DEPTH ? 1 : 0);
    }
    for (int P = 90; P <= 100; P += 2)
    {
        ContestShape e(30, 4, P);
        BOOST_CHECK_MESSAGE(DAGKnightVirtualTip() == e.vBlocks[e.honestLeaf], "P " << P);
    }
    for (int k = 0; k < 2; k++)
    {
        ContestShape e(k ? 250 : 157, 1, k ? 128 : 100, 1);
        BOOST_CHECK_EQUAL(DU(e, e.g, e.honestLeaf), k ? 251 : 158);
        BOOST_CHECK_EQUAL(DU(e, e.g, e.privLeaf), k ? 128 : 100);
        BOOST_CHECK(DAGKnightVirtualTip() == e.vBlocks[e.honestLeaf]);
        BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nSideWork, 1);
    }
    // equal side work: nChainTrust, then the lower side-root hash
    for (int stale = 0; stale < 2; stale++)
        for (int mode = 0; mode < 3; mode++)
        {
            ContestShape e(stale ? 75 : 150, stale ? 2 : 1, stale ? 150 : 151);
            CBlockIndex* ph = e.vBlocks[e.honestLeaf];
            CBlockIndex* pp = e.vBlocks[e.privLeaf];
            BOOST_REQUIRE_EQUAL(DU(e, e.g, e.honestLeaf), DU(e, e.g, e.privLeaf));
            const CBlockIndex* want;
            if (mode == 0) { ph->nChainTrust = pp->nChainTrust + 1; want = ph; }
            else if (mode == 1) { pp->nChainTrust = ph->nChainTrust + 1; want = pp; }
            else { ph->nChainTrust = pp->nChainTrust; want = e.vHashes[e.honestRoot] < e.vHashes[e.privRoot] ? ph : pp; }
            const CBlockIndex* pv = DAGKnightVirtualTip();
            BOOST_CHECK_MESSAGE(pv == want, "stale " << stale << " mode " << mode);
            BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nDeepContests, 1);
            CBlockIndex* pWas = pindexBest;
            pindexBest = const_cast<CBlockIndex*>(pv);
            BOOST_CHECK_EQUAL(g_dagManager.PruneStaleDAGTips(), 0);
            pindexBest = pWas;
        }
}

// zv7: records below the window pruned, cold caches: the tip and the cost do not depend on the chain length.
BOOST_AUTO_TEST_CASE(zv7_cost_pruned_floor)
{
    for (int nLen : {50000, 200000})
    {
        StaleShape e(nLen, 80);
        DAGKnightVirtualTip();
        const CDKVirtualStats st0 = GetDAGKnightVirtualStats();
        const int nTop = e.vBlocks[e.vChain.back()]->nHeight;
        for (int b : e.vChain)
            if (e.vBlocks[b]->nHeight + DK_CANDIDATE_DEPTH < nTop) g_dagManager.RemoveBlockDAGData(e.vHashes[b]);
            else break;
        DAGKnightSideWorkCacheClear();
        DAGKnightVirtualInvalidate();
        const CBlockIndex* pv = DAGKnightVirtualTip();
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_CHECK(pv == e.vBlocks[e.vChain.back()]);
        BOOST_CHECK_EQUAL(st.nSideWork, st0.nSideWork);
        BOOST_CHECK_EQUAL(st.nDeepContests, st0.nDeepContests);
        BOOST_TEST_MESSAGE("zv7 chain " << nLen << " " << st0.dMs << " ms, records pruned, cold " << st.dMs << " ms");
        BOOST_CHECK(st.dMs < 5000);
    }
}

namespace {
struct ZRng
{
    uint64_t s;
    uint32_t Next() { s = s * 6364136223846793005ULL + 1442695040888963407ULL; return (uint32_t)(s >> 33); }
};
const CBlockIndex* BLcca(const CBlockIndex* a, const CBlockIndex* b)
{
    while (a != b)
    {
        if (a->nHeight > b->nHeight) a = a->pprev;
        else if (b->nHeight > a->nHeight) b = b->pprev;
        else { a = a->pprev; b = b->pprev; }
    }
    return a;
}
const CBlockIndex* BAnc(const CBlockIndex* p, int h)
{
    return p->nHeight < h ? NULL : const_cast<CBlockIndex*>(p)->GetAncestor(h);
}
int ZFloor() { return nRegtestDAGKnightConsensusHeight < 0 ? 0 : nRegtestDAGKnightConsensusHeight; }
// D(g, t) by the full walk of chain(t) down to g.
bool BruteD(const CBlockIndex* g, const CBlockIndex* t, uint256& out)
{
    out = 0;
    const int nFloor = ZFloor();
    const CBlockIndex* s = BAnc(t, g->nHeight + 1);
    for (const CBlockIndex* y = t; y != g; y = y->pprev)
    {
        std::vector<std::pair<uint256, bool> > v;
        std::string e;
        if (!g_dagManager.GetDAGMergeSet(y->GetBlockHash(), v, e)) return false;
        if (y->nHeight >= nFloor) out += y->GetDAGBlockWork();
        for (const auto& m : v)
        {
            const CBlockIndex* x = mapBlockIndex[m.first];
            if (x->nHeight > g->nHeight && x->nHeight >= nFloor && BAnc(x, g->nHeight + 1) == s) out += x->GetDAGBlockWork();
        }
    }
    return true;
}
std::vector<const CBlockIndex*> ZLeaves()
{
    std::vector<const CBlockIndex*> v;
    for (const uint256& h : g_dagManager.GetDAGTips()) v.push_back(mapBlockIndex[h]);
    return v;
}
// Spec §24.15 virtual with every level decided by the deep rule (no best block); fAllSpan false when a level is
// not a span contest.
const CBlockIndex* BruteVirtual(const std::vector<const CBlockIndex*>& leaves, bool& fAllSpan, int& nCand)
{
    fAllSpan = true;
    const CBlockIndex* top = NULL;
    for (const CBlockIndex* p : leaves)
        if (!top || p->nHeight > top->nHeight || (p->nHeight == top->nHeight && p->GetBlockHash() < top->GetBlockHash())) top = p;
    std::vector<const CBlockIndex*> S;
    for (const CBlockIndex* p : leaves)
        if (BLcca(p, top)->nHeight + DK_CANDIDATE_DEPTH >= top->nHeight) S.push_back(p);
    nCand = (int)S.size();
    while (S.size() > 1)
    {
        const CBlockIndex* g = S[0];
        for (const CBlockIndex* p : S) g = BLcca(g, p);
        std::vector<const CBlockIndex*> S2;
        for (const CBlockIndex* p : S) if (p != g) S2.push_back(p);
        if (S2.size() != S.size()) { S.swap(S2); continue; }
        int lo = S[0]->nHeight, hi = lo;
        for (const CBlockIndex* p : S) { lo = std::min(lo, p->nHeight); hi = std::max(hi, p->nHeight); }
        if (hi - lo <= DAG_MERGE_DEPTH) fAllSpan = false;
        std::map<const CBlockIndex*, std::vector<const CBlockIndex*> > sides;
        for (const CBlockIndex* p : S) sides[BAnc(p, g->nHeight + 1)].push_back(p);
        const CBlockIndex* bs = NULL;
        std::pair<uint256, uint256> bk;
        for (const auto& kv : sides)
        {
            std::pair<uint256, uint256> k(0, 0);
            for (const CBlockIndex* p : kv.second)
            {
                uint256 dd;
                if (!BruteD(g, p, dd)) { fAllSpan = false; return NULL; }
                k = std::max(k, std::make_pair(dd, p->nChainTrust));
            }
            if (!bs || k > bk || (k == bk && kv.first->GetBlockHash() < bs->GetBlockHash())) { bs = kv.first; bk = k; }
        }
        S = sides[bs];
    }
    return S[0];
}
void ZRestart(NodeDag& d)
{
    PruneRecordsAtOrBelow(d, -1);
    DAGKnightSideWorkCacheClear();
    DAGKnightVirtualInvalidate();
}
const CBlockIndex* ZCold()
{
    DAGKnightSideWorkCacheClear();
    DAGKnightVirtualInvalidate();
    return DAGKnightVirtualTip();
}
const CBlockIndex* ZWarm()
{
    DAGKnightVirtualInvalidate();
    return DAGKnightVirtualTip();
}
int ZPrune(const CBlockIndex* pBest)
{
    CBlockIndex* pWas = pindexBest;
    pindexBest = const_cast<CBlockIndex*>(pBest);
    const int n = g_dagManager.PruneStaleDAGTips();
    pindexBest = pWas;
    return n;
}
} // namespace

// Whole virtual against the reference (gen_v.py) on random DAGs, three arrival orders; warm == cold == the
// level-by-level form at every checked prefix; the all-deep oracle where it is defined; tip pruning, a restart
// and records pruned at or below the root change nothing.
BOOST_AUTO_TEST_CASE(virtual_matches_reference_any_arrival_order)
{
    std::ifstream f((std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) + "/dagknight_virtual.vec").c_str());
    BOOST_REQUIRE(f.good());
    std::string tok;
    int nDags = 0, nChecked = 0, nOracle = 0, nPrefix = 0, nBad = 0;
    while (f >> tok)
    {
        BOOST_REQUIRE_EQUAL(tok, "D");
        long nId;
        int n, nG;
        f >> nId >> n >> nG;
        std::vector<int> vSp(n);
        std::vector<std::vector<int> > vM(n);
        for (int i = 0; i < n; i++)
        {
            int nm;
            f >> nm >> vSp[i];
            vM[i].resize(nm);
            for (int& x : vM[i]) f >> x;
        }
        int nLeaves, nExp, fAllDeep, nLcca;
        f >> tok >> nLeaves >> nExp >> fAllDeep >> nLcca;
        BOOST_REQUIRE_EQUAL(tok, "V");
        for (int order = 0; order < 3; order++)
        {
            NodeDag d;
            nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight() + nG;
            for (int i = 0; i < n; i++) BOOST_REQUIRE_EQUAL(d.Add(vSp[i], 60 + (unsigned int)(nId % 5)), i);
            std::vector<int> vOrder;
            if (order == 0)
                for (int i = 0; i < n; i++) vOrder.push_back(i);
            else
            {
                ZRng r;
                r.s = (uint64_t)nId * 31 + order;
                std::vector<int> ready(1, 0), need(n, 0);
                std::vector<std::vector<int> > kids(n);
                for (int i = 1; i < n; i++)
                {
                    kids[vSp[i]].push_back(i);
                    need[i] = 1 + (int)vM[i].size();
                    for (int m : vM[i]) kids[m].push_back(i);
                }
                while (!ready.empty())
                {
                    const size_t k = r.Next() % ready.size();
                    const int b = ready[k];
                    ready[k] = ready.back();
                    ready.pop_back();
                    vOrder.push_back(b);
                    for (int c : kids[b]) if (--need[c] == 0) ready.push_back(c);
                }
                BOOST_REQUIRE_EQUAL((int)vOrder.size(), n);
            }
            const int stride = n <= 250 ? 3 : 17;
            const CBlockIndex* pw = NULL;
            for (int k = 0; k < n; k++)
            {
                d.Record(vOrder[k], vM[vOrder[k]]);
                pw = DAGKnightVirtualTip();
                if (k % 37 == 5) { ZPrune(pw); BOOST_REQUIRE(DAGKnightVirtualTip() == pw); }
                if (k % stride == 0 || k == n - 1)
                {
                    nPrefix++;
                    const CBlockIndex* pc = ZCold();
                    const int nRuns = GetDAGKnightVirtualStats().nRuns;
                    if (pc != pw) { nBad++; BOOST_ERROR("warm != cold dag " << nId << " order " << order << " step " << k); }
                    if (DAGKnightVirtualTipPlain() != pc) { nBad++; BOOST_ERROR("plain != node dag " << nId << " order " << order << " step " << k); }
                    bool fAll;
                    int nCand;
                    const CBlockIndex* po = BruteVirtual(ZLeaves(), fAll, nCand);
                    if (fAll && nRuns == 0)
                    {
                        nOracle++;
                        if (po != pc) { nBad++; BOOST_ERROR("oracle != node dag " << nId << " order " << order << " step " << k); }
                    }
                }
                BOOST_REQUIRE(nBad < 20);
            }
            BOOST_CHECK_EQUAL((int)ZLeaves().size(), nLeaves);
            if (nExp >= 0 && fAllDeep)
            {
                nChecked++;
                BOOST_CHECK_MESSAGE(pw == d.vBlocks[nExp], "reference != node dag " << nId << " order " << order);
                BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nRuns, 0);
                ZRestart(d);
                BOOST_CHECK_MESSAGE(DAGKnightVirtualTip() == d.vBlocks[nExp], "restart dag " << nId);
                PruneRecordsAtOrBelow(d, d.vBlocks[nLcca]->nHeight);
                BOOST_CHECK_MESSAGE(ZCold() == d.vBlocks[nExp], "records pruned dag " << nId);
                const CDKVirtualStats st = GetDAGKnightVirtualStats();
                BOOST_CHECK(st.nDeepContests == 0 || st.nSideWork == st.nDeepContests);
            }
            else
            {
                const CBlockIndex* p1 = pw;
                ZRestart(d);
                BOOST_CHECK(DAGKnightVirtualTip() == p1);
            }
        }
        nDags++;
    }
    BOOST_TEST_MESSAGE("virtual vectors: dags " << nDags << " reference-checked runs " << nChecked << " prefixes " << nPrefix
                                                << " oracle-checked prefixes " << nOracle);
    BOOST_CHECK_EQUAL(nDags, 150);
    BOOST_CHECK(nChecked >= 3 * 120 && nOracle > 1000);
}

namespace {
// Trunk of 5; fork f; heavy side: nLH levels of nW (level main merges the previous siblings) and a closing leaf;
// thin chain of nLT on f; nStub one-block stubs spread on the heavy main chain.
struct WinShape : NodeDag
{
    int f, heavy, thin;
    std::vector<int> vHeavyMain, vStub;
    WinShape(int nLH, int nW, int nLT, int nStub)
    {
        nRegtestDAGKnightConsensusHeight = BaseHeight();
        int y = Add(-1, 81);
        Record(y, {});
        for (int i = 0; i < 4; i++) { y = Add(y, 81); Record(y, {}); }
        f = y;
        std::vector<int> lev(1, f);
        vHeavyMain.push_back(f);
        for (int i = 1; i <= nLH; i++)
        {
            std::vector<int> cur;
            for (int w = 0; w < nW; w++)
            {
                const int b = Add(lev[0], 82);
                Record(b, std::vector<int>(lev.begin() + 1, lev.end()));
                cur.push_back(b);
            }
            lev = cur;
            vHeavyMain.push_back(lev[0]);
        }
        heavy = Add(lev[0], 82);
        Record(heavy, std::vector<int>(lev.begin() + 1, lev.end()));
        y = f;
        for (int j = 1; j <= nLT; j++) { y = Add(y, 83); Record(y, {}); }
        thin = y;
        for (int j = 0; j < nStub; j++)
        {
            const int b = Add(vHeavyMain[1 + (size_t)((long)j * (nLH - 2) / std::max(1, nStub))], 84);
            Record(b, {});
            vStub.push_back(b);
        }
    }
    void GrowThin() { thin = Add(thin, 83); Record(thin, {}); }
    void GrowHeavy() { heavy = Add(heavy, 82); Record(heavy, {}); }
};
} // namespace

// The window at X: the virtual equals the all-deep oracle on both sides of the boundary; tip pruning at every
// step or once at the end gives the same sequence of virtuals.
BOOST_AUTO_TEST_CASE(window_boundary_and_prune_timing)
{
    const int X = DK_CANDIDATE_DEPTH;
    std::vector<std::string> seq[2];
    for (int node = 0; node < 2; node++)
    {
        WinShape e(X - 150, 2, X - 3, 12);
        int nErased = 0;
        for (int step = 0; step < 12; step++)
        {
            const CBlockIndex* pv = DAGKnightVirtualTip();
            bool fAll;
            int nCand;
            const CBlockIndex* po = BruteVirtual(ZLeaves(), fAll, nCand);
            BOOST_CHECK(fAll);
            BOOST_CHECK_MESSAGE(pv == po, "node " << node << " step " << step);
            BOOST_CHECK(ZCold() == pv);
            seq[node].push_back(pv == e.vBlocks[e.heavy] ? "heavy" : pv == e.vBlocks[e.thin] ? "thin" : "other");
            if (node == 0) nErased += ZPrune(pv);
            if (step < 7) e.GrowThin();
            else for (int k = 0; k < 60; k++) e.GrowHeavy();
        }
        if (node == 1) nErased += ZPrune(DAGKnightVirtualTip());
        BOOST_CHECK(nErased > 0);
    }
    BOOST_CHECK(seq[0] == seq[1]);
    BOOST_CHECK(seq[0].front() == "heavy");
    BOOST_CHECK(std::count(seq[0].begin(), seq[0].end(), "thin") > 0);
}

// Past X: a leaf forked deeper than X below the tallest is a candidate only on the best block's chain; there the
// deep contest decides by side work.
BOOST_AUTO_TEST_CASE(window_best_chain_stays_a_candidate)
{
    const int X = DK_CANDIDATE_DEPTH;
    for (int over = 0; over < 2; over++)
        for (int best = 0; best < 3; best++)
        {
            WinShape e(X - 100, 3, X + over, 0);
            CBlockIndex* pWas = pindexBest;
            pindexBest = best == 0 ? NULL : best == 1 ? e.vBlocks[e.heavy] : e.vBlocks[e.vHeavyMain[X - 200]];
            const CBlockIndex* pv = ZCold();
            const CDKVirtualStats st = GetDAGKnightVirtualStats();
            uint256 dh, dt;
            BOOST_REQUIRE(BruteD(e.vBlocks[e.f], e.vBlocks[e.heavy], dh));
            BOOST_REQUIRE(BruteD(e.vBlocks[e.f], e.vBlocks[e.thin], dt));
            BOOST_REQUIRE(dh > dt);
            const bool fHeavy = !over || best != 0;
            BOOST_CHECK_MESSAGE(pv == e.vBlocks[fHeavy ? e.heavy : e.thin], "over " << over << " best " << best);
            BOOST_CHECK_EQUAL(st.nOutside, fHeavy ? 0 : 1);
            BOOST_CHECK(DAGKnightVirtualTipPlain() == pv);
            pindexBest = const_cast<CBlockIndex*>(pv);
            BOOST_CHECK_EQUAL(g_dagManager.PruneStaleDAGTips(), 0);
            pindexBest = pWas;
        }
}

// A best block on the tallest leaf's chain, below the window, adds no candidate.
BOOST_AUTO_TEST_CASE(window_best_below_on_top_chain_adds_nothing)
{
    const int X = DK_CANDIDATE_DEPTH;
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    std::vector<int> c(1, d.Add(-1, 58));
    d.Record(c[0], {});
    for (int i = 1; i <= X + 500; i++) { c.push_back(d.Add(c.back(), 58)); d.Record(c.back(), {}); }
    const int s = d.Add(c[100], 59);
    d.Record(s, {});
    CBlockIndex* pWas = pindexBest;
    for (int b : {-1, 50, X + 400})
    {
        pindexBest = b < 0 ? NULL : d.vBlocks[c[b]];
        BOOST_CHECK(ZCold() == d.vBlocks[c.back()]);
        BOOST_CHECK_MESSAGE(GetDAGKnightVirtualStats().nOutside == 1, "best " << b);
    }
    pindexBest = d.vBlocks[s];
    BOOST_CHECK(ZCold() == d.vBlocks[c.back()]);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nOutside, 0);
    pindexBest = pWas;
}

// The window boundary: forked exactly X below the tallest is a candidate, X + 1 is not; a leaf tall enough but
// forked deeper is not.
BOOST_AUTO_TEST_CASE(window_boundary_is_the_fork_height)
{
    const int X = DK_CANDIDATE_DEPTH;
    for (int nFork = X - 1; nFork <= X + 1; nFork++)
        for (int nUp = 1; nUp <= 40; nUp += 39)
        {
            NodeDag d;
            nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
            std::vector<int> c(1, d.Add(-1, 61));
            d.Record(c[0], {});
            for (int i = 1; i <= X + 10; i++) { c.push_back(d.Add(c.back(), 61)); d.Record(c.back(), {}); }
            const int nTop = d.vBlocks[c.back()]->nHeight;
            int y = c[c.size() - 1 - nFork];
            for (int j = 0; j < nUp; j++) { y = d.Add(y, 62); d.Record(y, {}); }
            BOOST_REQUIRE_EQUAL(nTop - BLcca(d.vBlocks[y], d.vBlocks[c.back()])->nHeight, nFork);
            BOOST_REQUIRE(d.vBlocks[y]->nHeight + DK_CANDIDATE_DEPTH >= nTop);
            BOOST_CHECK(DAGKnightVirtualTip() == d.vBlocks[c.back()]);
            BOOST_CHECK_MESSAGE(GetDAGKnightVirtualStats().nOutside == (nFork > X ? 1 : 0), "fork " << nFork << " up " << nUp);
            BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nDeepContests, nFork > X ? 0 : 1);
        }
}

// Equal tallest leaves: the lower hash is the window's reference, whatever the order the leaves are held in.
BOOST_AUTO_TEST_CASE(window_top_tie_is_the_lower_hash)
{
    const int X = DK_CANDIDATE_DEPTH;
    int nLowFirst = 0, nLowSecond = 0;
    for (int salt = 0; salt < 4; salt++)
    {
        NodeDag d;
        nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
        const int r = d.Add(-1, 63);
        d.Record(r, {});
        int a = r, b = r;
        std::vector<int> va, vb;
        for (int i = 0; i < X + 60; i++)
        {
            a = d.Add(a, 64 + 2 * salt); d.Record(a, {}); va.push_back(a);
            b = d.Add(b, 65 + 2 * salt); d.Record(b, {}); vb.push_back(b);
        }
        // a stub near each top: each side holds two leaves, the other side is outside the window
        const int sa = d.Add(va[va.size() - 30], 70); d.Record(sa, {});
        const int sb = d.Add(vb[vb.size() - 30], 71); d.Record(sb, {});
        const bool fLowA = d.vHashes[a] < d.vHashes[b];
        (fLowA == (d.vBlocks[a] < d.vBlocks[b]) ? nLowFirst : nLowSecond)++;
        const CBlockIndex* pv = DAGKnightVirtualTip();
        BOOST_CHECK(pv == d.vBlocks[fLowA ? a : b]);
        BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nOutside, 2);
    }
    BOOST_TEST_MESSAGE("top tie: lower hash held first " << nLowFirst << " second " << nLowSecond);
}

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

// Z_MAX or more candidates within 64 heights: a zone level decided by side work without building the graph, even
// when the graph would meet a block without a DAG record off the candidate chains (m, merged by l).
BOOST_AUTO_TEST_CASE(zone_level_by_candidate_count)
{
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    const int a = d.Add(-1, 56);
    d.Record(a, {});
    const int g = d.Add(a, 56);
    d.Record(g, {});
    const int m = d.Add(g, 57);
    d.Record(m, {});
    int p = -1, l = -1;
    for (unsigned int salt = 0; l < 0 || d.vHashes[l] < (~uint256(0) >> 2); salt++) { p = d.Add(g, 100 + salt); l = d.Add(p, 57); }
    d.Record(p, {});
    d.Record(l, {m});
    std::vector<int> v;
    while ((int)v.size() < DK_Z_MAX + 4)
    {
        const int x = d.Add(g, 58);
        if (d.vHashes[x] < d.vHashes[l]) { d.Record(x, {}); v.push_back(x); }
    }
    int c = v[0];
    for (int j = 0; j < 2; j++) { c = d.Add(c, 59); d.Record(c, {}); }
    d.vBlocks[v[1]]->nChainTrust = d.vBlocks[c]->nChainTrust + 5;
    BOOST_CHECK(ZCold() == d.vBlocks[c]);
    g_dagManager.RemoveBlockDAGData(d.vHashes[m]);
    const CBlockIndex* pv = ZWarm();
    const CDKVirtualStats st = GetDAGKnightVirtualStats();
    BOOST_CHECK(pv == d.vBlocks[c]);
    BOOST_CHECK_EQUAL(st.nRuns, 0);
    BOOST_CHECK_EQUAL(st.nDeepContests, 1);
    BOOST_CHECK_EQUAL(st.nSideWork, 1);
    BOOST_CHECK(DAGKnightVirtualTipPlain() == pv);
}

// Within a side the candidate with the largest Q is not always the one with the largest D: a chain that merges the
// rival side carries Q that D does not count. Side A = {t1: 200 blocks merging 200 of B, t2: 300 blocks}, B = 290.
BOOST_AUTO_TEST_CASE(side_best_is_by_side_work_not_q)
{
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    const int a = d.Add(-1, 54);
    d.Record(a, {});
    const int g = d.Add(a, 54);
    d.Record(g, {});
    std::vector<int> b(1, g);
    for (int j = 1; j <= 290; j++) { b.push_back(d.Add(b.back(), 55)); d.Record(b.back(), {}); }
    const int a1 = d.Add(g, 53);
    d.Record(a1, {});
    int t1 = a1, t2 = a1;
    for (int j = 1; j <= 200; j++) { t1 = d.Add(t1, 52); d.Record(t1, {b[j]}); }
    for (int j = 1; j <= 300; j++) { t2 = d.Add(t2, 51); d.Record(t2, {}); }
    BOOST_CHECK_EQUAL(DU(d, g, t1), 201);
    BOOST_CHECK_EQUAL(DU(d, g, t2), 301);
    BOOST_CHECK_EQUAL(DU(d, g, b.back()), 290);
    for (int i = 0; i < 2; i++)
    {
        const CBlockIndex* pv = i ? ZWarm() : ZCold();
        BOOST_CHECK(pv == d.vBlocks[t2]);
        BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nSideWork, 2);
    }
    BOOST_CHECK(DAGKnightVirtualTipPlain() == d.vBlocks[t2]);
}

// A candidate off the Q-best path whose bound equals the best side work is examined: equal side work, the larger
// nChainTrust is the side's key.
BOOST_AUTO_TEST_CASE(side_best_examines_equal_bounds)
{
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    const int a = d.Add(-1, 39);
    d.Record(a, {});
    const int g = d.Add(a, 39);
    d.Record(g, {});
    std::vector<int> b(1, g);
    for (int j = 1; j <= 201; j++) { b.push_back(d.Add(b.back(), 38)); d.Record(b.back(), {}); }
    const int a1 = d.Add(g, 37);
    d.Record(a1, {});
    int t1 = a1, t2 = a1;
    for (int j = 1; j <= 200; j++) { t1 = d.Add(t1, 36); d.Record(t1, {b[j]}); }
    for (int j = 1; j <= 200; j++) { t2 = d.Add(t2, 35); d.Record(t2, {}); }
    BOOST_CHECK_EQUAL(DU(d, g, t1), 201);
    BOOST_CHECK_EQUAL(DU(d, g, t2), 201);
    BOOST_CHECK_EQUAL(DU(d, g, b.back()), 201);
    d.vBlocks[b.back()]->nChainTrust = d.vBlocks[t1]->nChainTrust + 1;
    d.vBlocks[t2]->nChainTrust = d.vBlocks[t1]->nChainTrust + 2;
    BOOST_CHECK(ZCold() == d.vBlocks[t2]);
    BOOST_CHECK(DAGKnightVirtualTipPlain() == d.vBlocks[t2]);
}

// A side reached after the first because its Q bound reaches the best side work is decided by side work, not by
// nChainTrust: A = 200 blocks merging 200 of B (Q 401, D 201, larger trust), B = 290 blocks.
BOOST_AUTO_TEST_CASE(sides_compared_by_side_work_first)
{
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    const int a = d.Add(-1, 34);
    d.Record(a, {});
    const int g = d.Add(a, 34);
    d.Record(g, {});
    std::vector<int> b(1, g);
    for (int j = 1; j <= 290; j++) { b.push_back(d.Add(b.back(), 33)); d.Record(b.back(), {}); }
    int t1 = d.Add(g, 32);
    d.Record(t1, {});
    for (int j = 1; j <= 200; j++) { t1 = d.Add(t1, 32); d.Record(t1, {b[j]}); }
    BOOST_CHECK_EQUAL(DU(d, g, t1), 201);
    BOOST_CHECK_EQUAL(DU(d, g, b.back()), 290);
    d.vBlocks[t1]->nChainTrust = d.vBlocks[b.back()]->nChainTrust + 1;
    BOOST_CHECK(ZCold() == d.vBlocks[b.back()]);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nSideWork, 1);
    BOOST_CHECK(DAGKnightVirtualTipPlain() == d.vBlocks[b.back()]);
}

// The same with both leaves more than K above the root, warm: Q at the cut is read from the cache.
BOOST_AUTO_TEST_CASE(sides_compared_by_side_work_warm)
{
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    const int a = d.Add(-1, 31);
    d.Record(a, {});
    const int g = d.Add(a, 31);
    d.Record(g, {});
    std::vector<int> b(1, g);
    for (int j = 1; j <= 500; j++) { b.push_back(d.Add(b.back(), 30)); d.Record(b.back(), {}); }
    int t1 = g;
    for (int j = 1; j <= 400; j++) { t1 = d.Add(t1, 29); d.Record(t1, j <= 200 ? std::vector<int>(1, b[j]) : std::vector<int>()); }
    BOOST_CHECK_EQUAL(DU(d, g, t1), 400);
    BOOST_CHECK_EQUAL(DU(d, g, b.back()), 500);
    for (int i = 0; i < 3; i++)
    {
        const CBlockIndex* pv = i ? ZWarm() : ZCold();
        BOOST_CHECK_MESSAGE(pv == d.vBlocks[b.back()], "pass " << i);
    }
}

// Q at the cut c* comes from the nearest node below it, cold by a walk, warm from the cache: a tie on side work
// between sides whose cut has a different node below it is decided by nChainTrust in both.
BOOST_AUTO_TEST_CASE(side_work_tie_warm_and_cold)
{
    for (int fHonest = 0; fHonest < 2; fHonest++)
    {
        ContestShape e(400, 1, 401);
        const int s = e.Add(e.g + 100, 50);  // a stale leaf on the honest chain at h(g) + 100
        e.Record(s, {});
        BOOST_REQUIRE_EQUAL(DU(e, e.g, e.honestLeaf), DU(e, e.g, e.privLeaf));
        CBlockIndex* ph = e.vBlocks[e.honestLeaf];
        CBlockIndex* pp = e.vBlocks[e.privLeaf];
        if (fHonest) ph->nChainTrust = pp->nChainTrust + 1; else pp->nChainTrust = ph->nChainTrust + 1;
        for (int i = 0; i < 2; i++)
        {
            const CBlockIndex* pv = i ? ZWarm() : ZCold();
            BOOST_CHECK_MESSAGE(pv == (fHonest ? ph : pp), "honest " << fHonest << " pass " << i);
        }
        BOOST_CHECK(DAGKnightVirtualTipPlain() == (fHonest ? ph : pp));
    }
}

// The span of a level is over every candidate of its sides, also a low candidate held by a branch inside a side.
BOOST_AUTO_TEST_CASE(span_counts_every_candidate_of_a_side)
{
    for (int salt = 0; salt < 6; salt++)
    {
        NodeDag d;
        nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
        const int a = d.Add(-1, 47);
        d.Record(a, {});
        const int g = d.Add(a, 47);
        d.Record(g, {});
        int y = g;
        for (int j = 0; j < 72; j++) { y = d.Add(y, 46); d.Record(y, {}); }
        int b = g;
        for (int j = 0; j < 5; j++) { b = d.Add(b, 45); d.Record(b, {}); }
        const int low = d.Add(b, 44 + 8 * salt);
        d.Record(low, {});
        for (int k = 0; k < 3; k++)
        {
            int z = b;
            for (int j = 0; j < 67 - 22 * k; j++) { z = d.Add(z, 43 + 8 * salt + k); d.Record(z, {}); }
        }
        const CBlockIndex* pv = ZCold();
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_CHECK(DAGKnightVirtualTipPlain() == pv);
        BOOST_CHECK_MESSAGE(st.nRuns == 0 && st.nDeepContests >= 1, "salt " << salt << " runs " << st.nRuns);
    }
}

// A missing record above a deep level root: the level falls back to nChainTrust, counted as no side work.
BOOST_AUTO_TEST_CASE(virtual_missing_record_falls_back_to_trust)
{
    for (int fErase = 0; fErase < 2; fErase++)
    {
        ContestShape e(100, 2, 166);
        e.vBlocks[e.privLeaf]->nChainTrust = e.vBlocks[e.honestLeaf]->nChainTrust + 1;
        if (fErase)
            g_dagManager.RemoveBlockDAGData(e.vHashes[e.honestRoot]);
        const CBlockIndex* pv = ZCold();
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_CHECK(pv == e.vBlocks[fErase ? e.privLeaf : e.honestLeaf]);
        BOOST_CHECK_EQUAL(st.nDeepContests, 1);
        BOOST_CHECK_EQUAL(st.nSideWork, fErase ? 0 : 1);
        BOOST_CHECK(DAGKnightVirtualTipPlain() == pv);
        if (!fErase)
            continue;
        // equal nChainTrust: the lower side-root hash
        e.vBlocks[e.privLeaf]->nChainTrust = e.vBlocks[e.honestLeaf]->nChainTrust;
        const CBlockIndex* pt = ZCold();
        BOOST_CHECK(pt == e.vBlocks[e.vHashes[e.honestRoot] < e.vHashes[e.privRoot] ? e.honestLeaf : e.privLeaf]);
        BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nSideWork, 0);
        BOOST_CHECK(DAGKnightVirtualTipPlain() == pt);
    }
}

// Tip pruning measures from the tallest usable tip: a taller invalid tip does not move the window.
BOOST_AUTO_TEST_CASE(stale_tip_pruning_ignores_unusable_tips)
{
    const int X = DK_CANDIDATE_DEPTH;
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    std::vector<int> c(1, d.Add(-1, 68));
    d.Record(c[0], {});
    for (int i = 1; i < X + 500; i++) { c.push_back(d.Add(c.back(), 68)); d.Record(c.back(), {}); }
    const int s1 = d.Add(c[100], 69);
    d.Record(s1, {});
    const int s2 = d.Add(c[600], 69);
    d.Record(s2, {});
    int z = c[c.size() - 2];
    for (int i = 0; i < 300; i++) { z = d.Add(z, 69); d.Record(z, {}); d.vBlocks[z]->SetFailedValid(); }
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv == d.vBlocks[c.back()]);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nOutside, 1);
    BOOST_CHECK_EQUAL(ZPrune(pv), 1);
    const std::vector<uint256> v = g_dagManager.GetDAGTips();
    BOOST_CHECK(std::find(v.begin(), v.end(), d.vHashes[s1]) == v.end());
    BOOST_CHECK(std::find(v.begin(), v.end(), d.vHashes[s2]) != v.end());
    BOOST_CHECK(ZCold() == pv);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nOutside, 0);
    BOOST_CHECK(DAGKnightVirtualTipPlain() == pv);
}

// A usable leaf under an unusable tip that reaches more than DAG_MERGE_DEPTH below the best block is still
// found: the walk floor is DK_Z_MAX below the best block.
BOOST_AUTO_TEST_CASE(usable_leaf_behind_a_deep_unusable_tip)
{
    NodeDag d;
    nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
    std::vector<int> c(1, d.Add(-1, 70));
    d.Record(c[0], {});
    for (int i = 1; i < 400; i++) { c.push_back(d.Add(c.back(), 70)); d.Record(c.back(), {}); }
    const int nDepth = DAG_MERGE_DEPTH + 60;
    const int s = d.Add(c[c.size() - 1 - nDepth - 1], 71);
    d.Record(s, {});
    int z = s;
    for (int i = 0; i < 100; i++) { z = d.Add(z, 72); d.Record(z, {}); d.vBlocks[z]->SetFailedValid(); }
    BOOST_REQUIRE(d.vBlocks[c.back()]->nHeight - d.vBlocks[s]->nHeight == nDepth);
    BOOST_REQUIRE(d.vBlocks[c.back()]->nHeight - d.vBlocks[z]->nHeight < DAG_MERGE_DEPTH);
    pindexBest = d.vBlocks[c.back()];
    const CBlockIndex* pv = DAGKnightVirtualTip();
    BOOST_REQUIRE(pv == d.vBlocks[c.back()]);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nLeaves, 2);
}

// A tip on the best block's chain is never pruned, however deep its fork below the tallest tip.
BOOST_AUTO_TEST_CASE(stale_tip_pruning_keeps_the_best_chain)
{
    const int X = DK_CANDIDATE_DEPTH;
    WinShape e(1000, 12, X + 1060, 0);
    BOOST_REQUIRE(e.vBlocks[e.heavy]->nHeight + X < e.vBlocks[e.thin]->nHeight);
    CBlockIndex* pWas = pindexBest;
    pindexBest = NULL;
    BOOST_CHECK(ZCold() == e.vBlocks[e.thin]);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nOutside, 1);
    pindexBest = e.vBlocks[e.vHeavyMain[100]];
    BOOST_CHECK(ZCold() == e.vBlocks[e.heavy]);
    BOOST_CHECK_EQUAL(GetDAGKnightVirtualStats().nOutside, 0);
    BOOST_CHECK(DAGKnightVirtualTipPlain() == e.vBlocks[e.heavy]);
    BOOST_CHECK_EQUAL(g_dagManager.PruneStaleDAGTips(), 0);
    BOOST_CHECK(ZCold() == e.vBlocks[e.heavy]);
    pindexBest = pWas;
}

namespace {
static const double DK_COST_REF_MS = 27;
// Wall-clock bounds are set on a reference machine; a slower one gets proportionally more time.
double MachineScale()
{
    static double s = 0;
    if (s > 0)
        return s;
    double best = 1e18;
    for (int k = 0; k < 5; k++)
    {
        const auto t0 = std::chrono::steady_clock::now();
        std::map<uint64_t, uint64_t> m;
        uint64_t x = 88172645463325252ULL, acc = 0;
        for (int i = 0; i < 200000; i++)
        {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            m[x % 1000003] += i;
        }
        for (const auto& e : m) acc += e.second;
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        best = std::min(best, ms + (acc == 1 ? 1 : 0));
    }
    s = std::max(1.0, best / DK_COST_REF_MS);
    BOOST_TEST_MESSAGE("machine scale " << s << " (reference workload " << best << " ms)");
    return s;
}

struct CostRow
{
    double dCold = 0, dWarm = 0, dBlock = 0;
};
bool CostWithin(const CostRow& r)
{
#if defined(__SANITIZE_ADDRESS__)
    return true; // sanitizer builds do not keep the timing ratio MachineScale assumes
#endif
    const double k = MachineScale();
    return r.dBlock < 100 * k && r.dCold < 2000 * k;
}
std::string CostText(const CostRow& r)
{
    return strprintf("cold %.1f ms, per block %.1f ms, machine scale %.2f", r.dCold, r.dBlock, MachineScale());
}
// Cold (fork-choice caches empty), warm (virtual recomputed) and the worst of nGrow new blocks on the winner.
// A preempted call reads as cost, so a miss is measured again and the best round counts.
template <class F>
CostRow Cost(const CBlockIndex* pWant, F grow, int nGrow)
{
    CostRow r;
    BOOST_CHECK(ZCold() == pWant);  // builds the test records
    for (int nRound = 0; nRound < 5; nRound++)
    {
        CostRow c;
        BOOST_CHECK(ZCold() == pWant);
        c.dCold = GetDAGKnightVirtualStats().dMs;
        BOOST_CHECK(ZWarm() == pWant);
        c.dWarm = GetDAGKnightVirtualStats().dMs;
        for (int i = 0; i < nGrow; i++)
        {
            pWant = grow();
            BOOST_CHECK(DAGKnightVirtualTip() == pWant);
            c.dBlock = std::max(c.dBlock, GetDAGKnightVirtualStats().dMs);
        }
        r.dCold = nRound ? std::min(r.dCold, c.dCold) : c.dCold;
        r.dWarm = nRound ? std::min(r.dWarm, c.dWarm) : c.dWarm;
        r.dBlock = nRound ? std::min(r.dBlock, c.dBlock) : c.dBlock;
        if (CostWithin(r))
            break;
    }
    return r;
}
} // namespace

// Cost per block is bounded independently of the stale-leaf count: one-block stale leaves on the winning chain,
// spread over 9,500 heights inside the window.
BOOST_AUTO_TEST_CASE(cost_stale_leaves_on_the_winning_chain)
{
    for (int n : {1000, 3000, 6000})
    {
        StaleShape e(9500, n);
        int nb = e.vChain.back();
        const CostRow r = Cost(e.vBlocks[nb], [&]() { nb = e.Add(nb, 31); e.Record(nb, {}); return e.vBlocks[nb]; }, 4);
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_TEST_MESSAGE("cost stale-on-winner " << n << ": cold " << r.dCold << " warm " << r.dWarm << " per block " << r.dBlock
                           << " ms, deep " << st.nDeepContests << " leaves " << st.nLeaves);
        BOOST_CHECK_EQUAL(st.nLeaves, n + 1);
        BOOST_CHECK_MESSAGE(CostWithin(r), CostText(r));
    }
}

// The tallest leaf is a thin side; the stale leaves sit on the heavier, wide side (every level a contest whose best
// leaf is behind merges).
BOOST_AUTO_TEST_CASE(cost_stale_leaves_behind_a_thin_tall_side)
{
    for (int n : {1000, 3000, 6000})
    {
        NodeDag d;
        nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
        const int a = d.Add(-1, 71);
        d.Record(a, {});
        const int g = d.Add(a, 71);
        d.Record(g, {});
        const int L = 4000;
        std::vector<std::vector<int> > lev(1, std::vector<int>(1, g));
        for (int i = 1; i <= L; i++)
        {
            std::vector<int> cur;
            for (int w = 0; w < 3; w++)
            {
                const int b = d.Add(lev.back()[0], 72);
                d.Record(b, std::vector<int>(lev.back().begin() + 1, lev.back().end()));
                cur.push_back(b);
            }
            lev.push_back(cur);
        }
        int honest = d.Add(lev.back()[0], 72);
        d.Record(honest, std::vector<int>(lev.back().begin() + 1, lev.back().end()));
        int y = g;
        for (int j = 1; j <= L + 1 + 70; j++) { y = d.Add(y, 73); d.Record(y, {}); }
        for (int j = 0; j < n; j++) { const int b = d.Add(lev[300 + (int)((long)j * 3500 / n)][0], 74); d.Record(b, {}); }
        int k = 0;
        const CostRow r = Cost(d.vBlocks[honest], [&]() {
            if (k++ % 2) { y = d.Add(y, 73); d.Record(y, {}); }
            honest = d.Add(honest, 72);
            d.Record(honest, {});
            return d.vBlocks[honest];
        }, 4);
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_TEST_MESSAGE("cost thin-tall " << n << ": cold " << r.dCold << " warm " << r.dWarm << " per block " << r.dBlock
                           << " ms, deep " << st.nDeepContests << " side work " << st.nSideWork);
        BOOST_CHECK_MESSAGE(CostWithin(r), CostText(r));
    }
}

// Stale leaves on a heavy side whose fork is close to X below a taller thin side.
BOOST_AUTO_TEST_CASE(cost_stale_leaves_window_deep)
{
    const int X = DK_CANDIDATE_DEPTH;
    for (int n : {1000, 3000, 6000})
    {
        WinShape e(X - 150, 2, X - 20, n);
        int k = 0;
        const CostRow r = Cost(e.vBlocks[e.heavy], [&]() {
            if (k++ % 2) e.GrowThin();
            e.GrowHeavy();
            return e.vBlocks[e.heavy];
        }, 4);
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_TEST_MESSAGE("cost window-deep " << n << ": cold " << r.dCold << " warm " << r.dWarm << " per block " << r.dBlock
                           << " ms, deep " << st.nDeepContests << " cache " << DAGKnightSideWorkCacheSize());
        BOOST_CHECK_MESSAGE(CostWithin(r), CostText(r));
    }
}

// Many long sides: more blocks on candidate chains than one level reads.
BOOST_AUTO_TEST_CASE(cost_many_long_sides)
{
    for (int nSides : {8, 34})
    {
        NodeDag d;
        nRegtestDAGKnightConsensusHeight = NodeDag::BaseHeight();
        const int root = d.Add(-1, 91);
        d.Record(root, {});
        std::vector<int> tips;
        for (int s = 0; s < nSides; s++)
        {
            int y = root;
            for (int j = 0; j < 9900 - 70 * s; j++) { y = d.Add(y, 92 + s); d.Record(y, {}); }
            tips.push_back(y);
        }
        const CostRow r = Cost(d.vBlocks[tips[0]], [&]() { tips[0] = d.Add(tips[0], 92); d.Record(tips[0], {}); return d.vBlocks[tips[0]]; }, 4);
        BOOST_TEST_MESSAGE("cost long sides " << nSides << ": cold " << r.dCold << " warm " << r.dWarm << " per block " << r.dBlock
                           << " ms, cache " << DAGKnightSideWorkCacheSize());
        BOOST_CHECK_MESSAGE(CostWithin(r), CostText(r));
        BOOST_CHECK(DAGKnightSideWorkCacheSize() <= 2 * ((size_t)1 << 18));
    }
}

// A real PruneDAGData run: from G the prune depth never goes below X + K, also with a smaller regtest override.
BOOST_AUTO_TEST_CASE(prune_dag_data_keeps_candidate_records)
{
    const int X = DK_CANDIDATE_DEPTH;
    for (int nDepth : {X, X - 3000})
    {
        WinShape e(X - 150, 2, X, 40);
        const CBlockIndex* pv = DAGKnightVirtualTip();
        const CDKVirtualStats st0 = GetDAGKnightVirtualStats();
        BOOST_CHECK(pv == e.vBlocks[e.heavy]);
        const int nWasDepth = nRegtestDAGPruneDepth;
        const int nWasBelow = g_dagManager.GetPrunedBelowHeight();
        nRegtestDAGPruneDepth = nDepth;
        CBlockIndex* pWas = pindexBest;
        pindexBest = const_cast<CBlockIndex*>(pv);
        {
            CTxDB txdb;
            BOOST_REQUIRE(g_dagManager.PruneDAGData(txdb, e.vBlocks[e.thin]->nHeight));
        }
        pindexBest = pWas;
        nRegtestDAGPruneDepth = nWasDepth;
        g_dagManager.TestClearAnchorCaches();
        const CBlockIndex* pc = ZCold();
        const CDKVirtualStats st = GetDAGKnightVirtualStats();
        BOOST_CHECK_MESSAGE(pc == pv, "depth " << nDepth);
        BOOST_CHECK_EQUAL(st.nSideWork, st0.nSideWork);
        BOOST_CHECK_EQUAL(st.nSideWork, st.nDeepContests);
        g_dagManager.SetPrunedBelowHeight(nWasBelow);
    }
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
    BOOST_CHECK_EQUAL(MAINNET_DAGKNIGHT_CONSENSUS_HEIGHT, 9738000);
    BOOST_CHECK_GT(MAINNET_DAGKNIGHT_CONSENSUS_HEIGHT, MAINNET_FORK_5205_HEIGHT);
    BOOST_CHECK_EQUAL(MAINNET_DAGKNIGHT_CONSENSUS_HEIGHT % 60, 0);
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
