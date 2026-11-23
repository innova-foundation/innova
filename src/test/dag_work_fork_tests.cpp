// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Work-weighted fork choice from the 5205 fork: trust is DAG_WORK_BASE + blue work,
// equal work breaks on the lower hash, red blocks add nothing.

#include <boost/test/unit_test.hpp>

#include "../bignum.h"
#include "../dag.h"
#include "../main.h"

#include <string>
#include <vector>

extern bool fRegTest;
extern bool fTestNet;

BOOST_AUTO_TEST_SUITE(dag_work_fork_tests)

namespace {

struct Dag
{
    std::vector<uint256>      vHashes;
    std::vector<CBlockIndex*> vBlocks;
    CBlockIndex*              pOldBest;
    bool                      fOldRegTest;
    bool                      fOldTestNet;
    CBigNum                   bnOldLimit;
    int                       nOldWork;
    int                       nOldMergeset;

    Dag()
    {
        fOldRegTest = fRegTest;
        fOldTestNet = fTestNet;
        bnOldLimit = bnProofOfWorkLimit;
        pOldBest = pindexBest;
        nOldWork = nRegtestDAGWorkHeight;
        nOldMergeset = nRegtestMergesetHeight;
        fRegTest = true;
        fTestNet = false;
        bnProofOfWorkLimit = CBigNum(~uint256(0) >> 1);
        pindexBest = NULL;
        nRegtestDAGWorkHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
        nRegtestMergesetHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
    }

    ~Dag()
    {
        for (size_t i = vHashes.size(); i-- > 0; )
        {
            g_dagManager.RemoveBlockDAGData(vHashes[i]);
            mapBlockIndex.erase(vHashes[i]);
            delete vBlocks[i];
        }
        pindexBest = pOldBest;
        bnProofOfWorkLimit = bnOldLimit;
        fRegTest = fOldRegTest;
        fTestNet = fOldTestNet;
        nRegtestDAGWorkHeight = nOldWork;
        nRegtestMergesetHeight = nOldMergeset;
    }

    static int BaseHeight()
    {
        return std::max(FORK_HEIGHT_EPOCH_STATE_V3, FORK_HEIGHT_DAGKNIGHT) + 4;
    }

    CBlockIndex* Add(const std::vector<uint256>& vParents, int nShift = 1)
    {
        const size_t i = vBlocks.size();
        CBlockIndex* pprev = vParents.empty() ? NULL : mapBlockIndex[vParents[0]];

        CBlock block;
        block.nVersion = 1;
        block.hashPrevBlock = pprev ? pprev->GetBlockHash() : uint256(0);
        block.nTime = (unsigned int)(1700000000 + i);
        block.nBits = CBigNum(~uint256(0) >> nShift).GetCompact();
        block.nNonce = (unsigned int)(i + 1);
        block.hashMerkleRoot = uint256((unsigned int)(i + 1));
        while (!CheckProofOfWork(block.GetHash(), block.nBits))
            ++block.nNonce;

        const uint256 hash = block.GetHash();
        CBlockIndex* pindex = new CBlockIndex(0, 0, block);
        pindex->nHeight = pprev ? pprev->nHeight + 1 : BaseHeight();
        pindex->pprev = pprev;
        std::pair<std::map<uint256, CBlockIndex*>::iterator, bool> ins =
            mapBlockIndex.insert(std::make_pair(hash, pindex));
        BOOST_REQUIRE(ins.second);
        pindex->phashBlock = &ins.first->first;
        vHashes.push_back(hash);
        vBlocks.push_back(pindex);

        BOOST_REQUIRE(g_dagManager.InitBlockDAGData(pindex, vParents));
        BOOST_REQUIRE(g_dagManager.ColorBlockDAGKnight(pindex));
        pindex->nChainTrust = g_dagManager.ComputeDAGScore(pindex);
        return pindex;
    }

    CBlockIndex* On(CBlockIndex* p, int nShift = 1)
    {
        return Add(std::vector<uint256>(1, p->GetBlockHash()), nShift);
    }

    CBlockIndex* Merge(CBlockIndex* p, CBlockIndex* m)
    {
        std::vector<uint256> v(1, p->GetBlockHash());
        v.push_back(m->GetBlockHash());
        return Add(v);
    }

    CBlockIndex* Chain(CBlockIndex* p, int n, int nShift = 1)
    {
        for (int i = 0; i < n; i++)
            p = On(p, nShift);
        return p;
    }
};

std::vector<uint256> Hashes(CBlockIndex* a, CBlockIndex* b)
{
    std::vector<uint256> v(1, a->GetBlockHash());
    v.push_back(b->GetBlockHash());
    return v;
}

} // namespace

BOOST_AUTO_TEST_CASE(heavier_branch_wins_above_the_fork)
{
    {
        Dag dag;
        CBlockIndex* c = dag.Chain(dag.Add(std::vector<uint256>()), 2);
        CBlockIndex* easy = dag.Chain(c, 10, 1);
        CBlockIndex* hard = dag.Chain(c, 6, 3);
        BOOST_CHECK(easy->nChainTrust < DAG_WORK_BASE);
        BOOST_CHECK(BetterTip(easy, hard));
    }
    {
        Dag dag;
        CBlockIndex* c = dag.Chain(dag.Add(std::vector<uint256>()), 2);
        nRegtestDAGWorkHeight = c->nHeight + 1;
        CBlockIndex* easy = dag.Chain(c, 10, 1);
        CBlockIndex* hard = dag.Chain(c, 6, 3);
        BOOST_CHECK(easy->nChainTrust >= DAG_WORK_BASE);
        BOOST_CHECK(BetterTip(hard, easy));
        uint256 nSix = 0;
        for (int i = 0; i < 6; i++)
            nSix = nSix + hard->GetDAGBlockWork();
        BOOST_CHECK(hard->nChainTrust - DAG_WORK_BASE == nSix);
    }
}

BOOST_AUTO_TEST_CASE(equal_work_lower_hash_wins)
{
    Dag dag;
    CBlockIndex* c = dag.Chain(dag.Add(std::vector<uint256>()), 2);
    nRegtestDAGWorkHeight = c->nHeight + 1;
    CBlockIndex* a = dag.On(c);
    CBlockIndex* b = dag.On(c);
    BOOST_REQUIRE(a->nChainTrust == b->nChainTrust);
    CBlockIndex* lo = a->GetBlockHash() < b->GetBlockHash() ? a : b;
    CBlockIndex* hi = lo == a ? b : a;
    BOOST_CHECK(BetterTip(lo, hi));
    BOOST_CHECK(!BetterTip(hi, lo));
    BOOST_CHECK(g_dagManager.TestSelectedParent(Hashes(hi, lo)) == lo->GetBlockHash());

    std::string strError;
    BOOST_CHECK(g_dagManager.CheckMergesetParentSet(Hashes(lo, hi), lo->nHeight + 1, strError));
    BOOST_CHECK(!g_dagManager.CheckMergesetParentSet(Hashes(hi, lo), lo->nHeight + 1, strError));

    // Below the fork equal trust still prefers height before hash.
    nRegtestDAGWorkHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
    CBlockIndex x = *lo, y = *hi;
    x.nChainTrust = y.nChainTrust = 1;
    x.nHeight = y.nHeight + 1;
    BOOST_CHECK(BetterTip(&x, &y) && !BetterTip(&y, &x));
}

// Below the work fork chain trust ignores merged blocks while the parent-set rule ranks by
// blue score, so the best tip can rank below a sibling that merged more. A block on the best
// tip must then drop that sibling, never declare it primary-ranked.
BOOST_AUTO_TEST_CASE(mergeset_best_tip_below_a_merging_sibling)
{
    Dag dag;
    CBlockIndex* c = dag.Chain(dag.Add(std::vector<uint256>()), 2);
    CBlockIndex* s = dag.On(c->pprev);
    nRegtestMergesetHeight = c->nHeight + 1;
    CBlockIndex* a = dag.On(c);
    CBlockIndex* b = dag.Merge(c, s);
    // Pre-work chain trust is parent plus own entropy trust; merged blocks add nothing.
    b->nChainTrust = c->nChainTrust + b->GetBlockTrust();
    a->nChainTrust = b->nChainTrust + 1;
    BOOST_REQUIRE(g_dagManager.ComputeDAGScore(b) > g_dagManager.ComputeDAGScore(a));
    BOOST_CHECK(BetterTip(a, b));

    std::string strError;
    std::vector<uint256> vOnBest(1, a->GetBlockHash());
    BOOST_CHECK(g_dagManager.CheckMergesetParentSet(vOnBest, a->nHeight + 1, strError));
    BOOST_CHECK(!g_dagManager.CheckMergesetParentSet(Hashes(a, b), a->nHeight + 1, strError));
    BOOST_CHECK_EQUAL(strError, "selected parent is not the primary parent");
    BOOST_CHECK(g_dagManager.CheckMergesetParentSet(Hashes(b, a), a->nHeight + 1, strError));
    BOOST_CHECK(g_dagManager.CheckMergesetParentSet(Hashes(a, s), a->nHeight + 1, strError));
}

BOOST_AUTO_TEST_CASE(red_merged_block_adds_no_work)
{
    Dag dag;
    CBlockIndex* c = dag.Chain(dag.Add(std::vector<uint256>()), 2);
    nRegtestDAGWorkHeight = c->nHeight + 1;
    nRegtestMergesetHeight = c->nHeight + 1;

    CBlockIndex* s = dag.On(c);
    CBlockIndex* m = dag.Chain(c, 1);
    CBlockIndex* blue = dag.Merge(m, s);
    BOOST_CHECK(blue->nChainTrust == m->nChainTrust + s->GetDAGBlockWork() + blue->GetDAGBlockWork());

    CBlockIndex* r = dag.On(c);
    CBlockIndex* tip = dag.Chain(c, GHOSTDAG_K + 2);
    CBlockIndex* red = dag.Merge(tip, r);
    std::vector<std::pair<uint256, bool> > vSet;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(g_dagManager.GetDAGMergeSet(red->GetBlockHash(), vSet, strError), strError);
    BOOST_REQUIRE_EQUAL(vSet.size(), 1U);
    BOOST_CHECK(!vSet[0].second);
    BOOST_CHECK(red->nChainTrust == tip->nChainTrust + red->GetDAGBlockWork());
}

BOOST_AUTO_TEST_CASE(primary_check_above_and_below_the_fork)
{
    Dag dag;
    CBlockIndex* c = dag.Chain(dag.Add(std::vector<uint256>()), 2);
    CBlockIndex* light = dag.On(c, 1);
    CBlockIndex* heavy = dag.On(c, 3);
    std::string strError;

    // Every parent below the fork: the primary is accepted as declared.
    nRegtestDAGWorkHeight = light->nHeight + 1;
    BOOST_CHECK(g_dagManager.CheckMergesetParentSet(Hashes(light, heavy), light->nHeight + 1, strError));
    BOOST_CHECK(g_dagManager.CheckMergesetParentSet(Hashes(heavy, light), light->nHeight + 1, strError));

    // Parents at the fork: the lighter primary is refused.
    nRegtestDAGWorkHeight = light->nHeight;
    CBlockIndex* l2 = dag.On(c, 1);
    CBlockIndex* h2 = dag.On(c, 3);
    BOOST_REQUIRE(h2->nChainTrust > l2->nChainTrust);
    BOOST_CHECK(!g_dagManager.CheckMergesetParentSet(Hashes(l2, h2), l2->nHeight + 1, strError));
    BOOST_CHECK(g_dagManager.CheckMergesetParentSet(Hashes(h2, l2), l2->nHeight + 1, strError));
}

BOOST_AUTO_TEST_CASE(trust_increases_across_the_fork)
{
    Dag dag;
    CBlockIndex* base = dag.Add(std::vector<uint256>());
    CBlockIndex* c = dag.Chain(base, 3);
    nRegtestDAGWorkHeight = c->nHeight + 1;
    CBlockIndex* tip = dag.Chain(c, 5);
    for (CBlockIndex* p = tip; p != base; p = p->pprev)
        BOOST_CHECK(p->nChainTrust > p->pprev->nChainTrust);
    BOOST_CHECK(c->nChainTrust < DAG_WORK_BASE);
    BOOST_CHECK(tip->nChainTrust >= DAG_WORK_BASE);
}

BOOST_AUTO_TEST_CASE(advertised_headers_do_not_waive_the_reorg_policy)
{
    const bool fOld = fRegTest;
    fRegTest = false;
    CBlockIndex tip, cand;
    tip.nHeight = 1000;
    cand.nHeight = 1000 + MAX_REORG_DEPTH * 4;
    tip.nTime = (unsigned int)GetTime();
    BOOST_CHECK(!ReorgPolicySyncExempt(&tip, &cand));
    tip.nTime = (unsigned int)(GetTime() - REORG_POLICY_STALE_TIP_SECONDS - 60);
    BOOST_CHECK(ReorgPolicySyncExempt(&tip, &cand));
    fRegTest = fOld;
}

BOOST_AUTO_TEST_SUITE_END()
