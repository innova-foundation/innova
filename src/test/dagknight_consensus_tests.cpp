// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// DAGKnight consensus: work budget W (spec §16.9), determinism, activation height.

#include <boost/preprocessor/stringize.hpp>
#include <boost/test/unit_test.hpp>

#include "../dagknight.h"
#include "../dagknight_consensus.h"
#include "../dagknight_shadow.h"
#include "../main.h"

#include <fstream>
#include <string>
#include <vector>

using namespace dagknight;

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
void CheckWVectors(const std::string& strRule, const std::string& strBase, int& nCompared, int& nPositive)
{
    std::unique_ptr<IRule> rule = MakeRule(strRule);
    BOOST_REQUIRE(rule);
    std::ifstream fw((std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) + "/" + strBase + ".w").c_str());
    BOOST_REQUIRE(fw.good());
    for (const VecDag& d : ReadDags(strBase + ".dag", 1000000))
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

BOOST_AUTO_TEST_SUITE_END()
