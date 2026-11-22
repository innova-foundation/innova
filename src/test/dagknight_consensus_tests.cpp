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
        long nId;
        int nMode, nKMax, nb;
        f >> nId >> nMode >> nKMax >> nb;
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
    for (const VecDag& d : ReadDags("dagknight_innova_wide.dag", 40))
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
    for (const VecDag& d : ReadDags("dagknight_innova_wide.dag", 12))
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
    for (const VecDag& d : ReadDags("dagknight_innova_wide.dag", 6))
    {
        const Result r = rule->Run(d.vBlocks, d.vTips, Consensus(1));
        BOOST_CHECK(r.status == OK || r.status == BUDGET);
    }
    BOOST_CHECK_EQUAL(std::string(StatusName(BUDGET)), "budget");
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
