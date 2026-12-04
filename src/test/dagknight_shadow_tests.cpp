// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// DAGKnight engine against the dk-spec reference vectors, abort limits, and the shadow service.

#include <boost/preprocessor/stringize.hpp>
#include <boost/test/unit_test.hpp>

#include "../dagknight.h"
#include "../dagknight_shadow.h"
#include "../main.h"
#include "../util.h"

#include <fstream>
#include <sstream>
#include <string>
#include <atomic>
#include <vector>

using namespace dagknight;

BOOST_AUTO_TEST_SUITE(dagknight_shadow_tests)

namespace {

struct VecDag
{
    long nId = 0;
    int nKMax = 0;
    std::vector<Block> vBlocks;
    std::vector<int> vTips;
};

std::string DataPath(const std::string& strName)
{
    return std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) + "/" + strName;
}

std::vector<VecDag> ReadDags(const std::string& strName)
{
    std::vector<VecDag> out;
    std::ifstream f(DataPath(strName).c_str());
    BOOST_REQUIRE_MESSAGE(f.good(), "missing " + strName);
    std::string tok;
    while (f >> tok)
    {
        BOOST_REQUIRE_EQUAL(tok, "DAG");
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

std::string Levels(const std::vector<Level>& v)
{
    std::ostringstream o;
    for (const Level& L : v) o << " " << L.g << "," << L.k << "," << L.nGroups << "," << L.nWinners;
    return o.str();
}

// Same line format as dk-spec proto/gen.py writes for the reference.
std::string Render(const VecDag& d, const Result& r)
{
    std::ostringstream o;
    o << "R " << d.nId << "\n";
    for (size_t i = 1; i < d.vBlocks.size(); i++)
        o << "B " << i << " " << r.vSelectedParent[i] << Levels(r.vBlockTrace[i]) << "\n";
    o << "V " << r.nSelected << Levels(r.vTrace) << "\n";
    for (const std::vector<int>& c : r.vLevelBlues)
    {
        o << "C";
        for (int b : c) o << " " << b;
        o << "\n";
    }
    return o.str();
}

void Differential(const std::string& strRule, const std::string& strBase, bool fOpt)
{
    std::vector<VecDag> dags = ReadDags(strBase + ".dag");
    std::ifstream fe(DataPath(strBase + ".exp").c_str());
    BOOST_REQUIRE(fe.good());
    std::stringstream ex;
    ex << fe.rdbuf();
    std::unique_ptr<IRule> rule = MakeRule(strRule);
    BOOST_REQUIRE(rule);
    std::string strGot;
    for (const VecDag& d : dags)
    {
        Limits lim;
        lim.nKMax = d.nKMax;
        lim.fOpt = fOpt;
        lim.fColourings = true;
        lim.nTimeoutMs = 120000;
        Result r = rule->Run(d.vBlocks, d.vTips, lim);
        BOOST_REQUIRE_MESSAGE(r.status == OK, "dag " << d.nId << " " << r.strError);
        strGot += Render(d, r);
    }
    std::istringstream a(strGot), b(ex.str());
    std::string la, lb;
    int nLines = 0, nDiff = 0;
    while (true)
    {
        const bool fa = (bool)std::getline(a, la), fb = (bool)std::getline(b, lb);
        if (!fa && !fb) break;
        nLines++;
        if (la != lb && ++nDiff <= 3) BOOST_ERROR("got '" << la << "' expected '" << lb << "'");
    }
    BOOST_CHECK_EQUAL(nDiff, 0);
    BOOST_CHECK(nLines > 1000);
}

} // namespace

BOOST_AUTO_TEST_CASE(innova_matches_reference_vectors)
{
    Differential("innova", "dagknight_innova", false);
    Differential("innova", "dagknight_innova", true);
}

BOOST_AUTO_TEST_CASE(innova_n4b_matches_reference_vectors)
{
    Differential("innova_n4b", "dagknight_innova_n4b", false);
    Differential("innova_n4b", "dagknight_innova_n4b", true);
}

BOOST_AUTO_TEST_CASE(innova_n4b_wide_dags_match_reference_vectors)
{
    Differential("innova_n4b", "dagknight_innova_n4b_wide", true);
}

BOOST_AUTO_TEST_CASE(innova_r5_matches_reference_vectors)
{
    Differential("innova_r5", "dagknight_innova_r5", false);
    Differential("innova_r5", "dagknight_innova_r5", true);
}

BOOST_AUTO_TEST_CASE(rule_names)
{
    BOOST_CHECK(MakeRule("innova"));
    BOOST_CHECK_EQUAL(std::string(MakeRule("innova")->Name()), "innova");
    BOOST_CHECK_EQUAL(std::string(MakeRule("innova_r5")->Name()), "innova_r5");
    BOOST_CHECK_EQUAL(std::string(MakeRule("innova_n4b")->Name()), "innova_n4b");
    BOOST_CHECK_EQUAL(std::string(MakeRule("innova_n10")->Name()), "innova");
    BOOST_CHECK(!MakeRule("paper"));
    BOOST_CHECK(!MakeRule(""));
}

BOOST_AUTO_TEST_CASE(time_and_memory_limits_abort)
{
    std::vector<VecDag> dags = ReadDags("dagknight_innova_slow.dag");
    BOOST_REQUIRE_EQUAL(dags.size(), 1U);
    std::unique_ptr<IRule> rule = MakeRule("innova");
    Limits lim;
    lim.nKMax = dags[0].nKMax;
    lim.nTimeoutMs = 1;
    Result r = rule->Run(dags[0].vBlocks, dags[0].vTips, lim);
    BOOST_CHECK_EQUAL(r.status, TIMEOUT);
    BOOST_CHECK_EQUAL(r.nSelected, -1);
    BOOST_CHECK(r.dMs < 1000);

    lim.nTimeoutMs = 120000;
    lim.nMaxBytes = 64 << 10;
    r = rule->Run(dags[0].vBlocks, dags[0].vTips, lim);
    BOOST_CHECK_EQUAL(r.status, MEMORY);
    BOOST_CHECK(r.nPeakBytes > (size_t)(64 << 10));

    std::atomic<bool> fAbort(true);
    lim.nMaxBytes = (size_t)256 << 20;
    lim.pfAbort = &fAbort;
    r = rule->Run(dags[0].vBlocks, dags[0].vTips, lim);
    BOOST_CHECK_EQUAL(r.status, TIMEOUT);
    BOOST_CHECK_EQUAL(r.strError, "stopped");
    BOOST_CHECK(r.dMs < 1000);
    lim.pfAbort = nullptr;

    lim.nMaxBytes = (size_t)256 << 20;
    r = rule->Run(dags[0].vBlocks, dags[0].vTips, lim);
    BOOST_CHECK_EQUAL(r.status, OK);
    BOOST_CHECK(r.nSelected > 0);
}

BOOST_AUTO_TEST_CASE(invalid_graphs_are_refused)
{
    std::unique_ptr<IRule> rule = MakeRule("innova");
    Limits lim;
    std::vector<Block> v(3);
    v[1].vParents = {2};  // forward reference
    v[2].vParents = {0};
    BOOST_CHECK_EQUAL(rule->Run(v, {1, 2}, lim).status, INVALID);
    v[1].vParents = {0};
    v[2].vParents = {0};
    v[2].nSelectedParent = 1;  // not a parent
    BOOST_CHECK_EQUAL(rule->Run(v, {1, 2}, lim).status, INVALID);
    v[2].nSelectedParent = -1;
    BOOST_CHECK_EQUAL(rule->Run(v, {1, 5}, lim).status, INVALID);
    BOOST_CHECK_EQUAL(rule->Run(std::vector<Block>(MAX_GRAPH_BLOCKS + 1), {1}, lim).status, INVALID);
    Result r = rule->Run(v, {1, 2}, lim);
    BOOST_CHECK_EQUAL(r.status, OK);
    BOOST_CHECK(r.nSelected == 1 || r.nSelected == 2);
}

// Uncapped k: the default kmax is the graph size, and a fan's rank stays inside its zone.
BOOST_AUTO_TEST_CASE(fan_rank_is_bounded_by_the_zone)
{
    std::unique_ptr<IRule> rule = MakeRule("innova");
    for (int n = 6; n <= 64; n += 13)
    {
        std::vector<Block> v(n + 2);
        v[1].vParents = {0};
        v[1].nKey = 1;
        std::vector<int> tips;
        for (int i = 0; i < n; i++)
        {
            v[2 + i].vParents = {1};
            v[2 + i].nKey = 1000 + 7919 * (uint64_t)i % 1009;
            tips.push_back(2 + i);
        }
        Result r = rule->Run(v, tips, Limits());
        BOOST_REQUIRE_EQUAL(r.status, OK);
        BOOST_REQUIRE(!r.vTrace.empty());
        BOOST_CHECK(r.vTrace[0].k <= n + 1);
    }
}

// The service reproduces the engine's selected parents on the same graphs.
BOOST_AUTO_TEST_CASE(shadow_service_matches_engine)
{
    std::map<std::string, std::string> saved = mapArgs;
    mapArgs.erase("-dagknightshadow");
    mapArgs["-dagknightshadowtimeout"] = "60000";
    std::string strError;
    StopDAGKnightShadow();
    BOOST_REQUIRE(StartDAGKnightShadow(strError));
    const int nBase = GetDAGKnightShadowHeight();
    BOOST_REQUIRE(nBase < PRIVACY_VNEXT_HEIGHT_UNSET - 1000000);

    std::vector<VecDag> dags = ReadDags("dagknight_innova.dag");
    std::unique_ptr<IRule> rule = MakeRule("innova");
    int nCompared = 0, nMulti = 0;
    for (size_t di = 0; di < 40; di++)
    {
        VecDag d = dags[di];
        for (Block& b : d.vBlocks) b.nSelectedParent = -1;
        Limits lim;
        lim.nTimeoutMs = 60000;
        Result want = rule->Run(d.vBlocks, d.vTips, lim);
        BOOST_REQUIRE_EQUAL(want.status, OK);

        const uint64_t nHi = (uint64_t)(di + 1) << 48;
        std::vector<uint256> hashes(d.vBlocks.size());
        std::vector<int> depth(d.vBlocks.size(), 0);
        // lower hash wins ties in the node, so a higher engine key maps to a lower hash
        for (size_t i = 0; i < d.vBlocks.size(); i++) hashes[i] = uint256(nHi | (0xfffffffffffeULL - d.vBlocks[i].nKey));
        const int nH0 = nBase + 1000 * (int)di;
        DAGKnightShadowOnBlock(hashes[0], nH0, std::vector<uint256>(1, uint256(nHi | 0xffffffffffffULL)));
        for (size_t i = 1; i < d.vBlocks.size(); i++)
        {
            std::vector<uint256> ps;
            for (int p : d.vBlocks[i].vParents)
            {
                ps.push_back(hashes[p]);
                depth[i] = std::max(depth[i], depth[p] + 1);
            }
            DAGKnightShadowOnBlock(hashes[i], nH0 + depth[i], ps);
        }
        BOOST_REQUIRE(DAGKnightShadowWaitIdle(120000));
        for (size_t i = 1; i < d.vBlocks.size(); i++)
        {
            CDKShadowBlockResult r;
            BOOST_REQUIRE(GetDAGKnightShadowResult(hashes[i], r));
            BOOST_REQUIRE_EQUAL(r.nStatus, OK);
            BOOST_CHECK_MESSAGE(r.hashDKParent == hashes[want.vSelectedParent[i]],
                                "dag " << d.nId << " block " << i);
            BOOST_CHECK_EQUAL(r.strCurrentSource, "primary_parent");
            BOOST_CHECK(r.hashCurrentParent == hashes[d.vBlocks[i].vParents[0]]);
            BOOST_CHECK_EQUAL(r.fAgree, r.hashDKParent == r.hashCurrentParent);
            nCompared++;
            if (r.nParents > 1) nMulti++;
        }
    }
    CDKShadowStats st = GetDAGKnightShadowStats();
    BOOST_CHECK(st.fRunning);
    BOOST_CHECK_EQUAL(st.strRule, "innova");
    BOOST_CHECK_EQUAL(st.nTimeout + st.nMemory + st.nInvalid + st.nDropped + st.nOutOfWindow, 0U);
    BOOST_CHECK_EQUAL(st.nAgree + st.nDisagree, st.nProcessed);
    BOOST_CHECK(st.nProcessed >= (uint64_t)nCompared);
    BOOST_CHECK(st.nVirtualRuns > 0);
    BOOST_CHECK(nMulti > 100);

    // parents outside the store are not compared
    const uint256 hashOrphan(uint256(0xabcdefULL) << 200);
    DAGKnightShadowOnBlock(hashOrphan, nBase + 90000, {uint256(0x1111ULL) << 200, uint256(0x2222ULL) << 200});
    BOOST_REQUIRE(DAGKnightShadowWaitIdle(120000));
    CDKShadowBlockResult ro;
    BOOST_REQUIRE(GetDAGKnightShadowResult(hashOrphan, ro));
    BOOST_CHECK(ro.fOutOfWindow);
    BOOST_CHECK(!ro.fAgree);
    CDKShadowStats st2 = GetDAGKnightShadowStats();
    BOOST_CHECK_EQUAL(st2.nOutOfWindow, 1U);
    BOOST_CHECK_EQUAL(st2.nDisagree, st.nDisagree);
    BOOST_CHECK_EQUAL(st2.nInvalid, 0U);
    st = st2;

    // below the start height nothing is queued
    const uint64_t nQueued = st.nQueued;
    DAGKnightShadowOnBlock(uint256(77), nBase - 1, std::vector<uint256>(1, uint256(78)));
    BOOST_CHECK_EQUAL(GetDAGKnightShadowStats().nQueued, nQueued);

    StopDAGKnightShadow();
    BOOST_CHECK(!GetDAGKnightShadowStats().fRunning);
    mapArgs["-dagknightshadowrule"] = "nosuchrule";
    BOOST_CHECK(!StartDAGKnightShadow(strError));
    mapArgs["-dagknightshadowrule"] = "innova";
    mapArgs["-dagknightshadow"] = "0";
    BOOST_CHECK(StartDAGKnightShadow(strError));
    BOOST_CHECK(!GetDAGKnightShadowStats().fEnabled);
    mapArgs = saved;
}

BOOST_AUTO_TEST_CASE(consensus_height_by_network)
{
    const bool fWasRegTest = fRegTest, fWasTestNet = fTestNet;
    const int nWas = nRegtestDAGKnightConsensusHeight;
    fRegTest = true;
    fTestNet = false;
    nRegtestDAGKnightConsensusHeight = -1;
    BOOST_CHECK_EQUAL(GetDAGKnightConsensusHeight(), PRIVACY_VNEXT_HEIGHT_UNSET);
    BOOST_CHECK(!IsDAGKnightConsensusActiveAtHeight(PRIVACY_VNEXT_HEIGHT_UNSET - 1));
    fRegTest = false;
    fTestNet = true;
    BOOST_CHECK_EQUAL(GetDAGKnightConsensusHeight(), PRIVACY_VNEXT_HEIGHT_UNSET);
    fTestNet = false;
    BOOST_CHECK_EQUAL(GetDAGKnightConsensusHeight(), MAINNET_DAGKNIGHT_CONSENSUS_HEIGHT);
    BOOST_CHECK(!IsDAGKnightConsensusActiveAtHeight(MAINNET_FORK_5205_HEIGHT));
    BOOST_CHECK(!IsDAGKnightConsensusActiveAtHeight(MAINNET_DAGKNIGHT_CONSENSUS_HEIGHT - 1));
    BOOST_CHECK(IsDAGKnightConsensusActiveAtHeight(MAINNET_DAGKNIGHT_CONSENSUS_HEIGHT));
    nRegtestDAGKnightConsensusHeight = nWas;
    fRegTest = fWasRegTest;
    fTestNet = fWasTestNet;
}

BOOST_AUTO_TEST_SUITE_END()
