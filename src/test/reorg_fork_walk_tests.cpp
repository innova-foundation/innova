#include <boost/test/unit_test.hpp>

#include "../main.h"
#include "../util.h"

#include <random>

namespace {

class WalkChain
{
    std::vector<uint256> hashes;
    unsigned int nonce = 0;

public:
    ~WalkChain()
    {
        for (size_t i = 0; i < hashes.size(); ++i)
        {
            delete mapBlockIndex[hashes[i]];
            mapBlockIndex.erase(hashes[i]);
        }
    }

    CBlockIndex* Add(CBlockIndex* prev, int height)
    {
        CBlock block;
        block.hashPrevBlock = prev ? prev->GetBlockHash() : 0;
        block.hashMerkleRoot = uint256(0xB5200000U);
        block.nNonce = ++nonce;
        block.nTime = 1;
        block.nBits = 0x207fffff;
        const uint256 hash = block.GetHash();
        BOOST_REQUIRE(mapBlockIndex.count(hash) == 0);
        CBlockIndex* index = new CBlockIndex(0, 0, block);
        index->pprev = prev;
        index->nHeight = height;
        mapBlockIndex[hash] = index;
        index->phashBlock = &mapBlockIndex.find(hash)->first;
        index->BuildSkip();
        hashes.push_back(hash);
        return index;
    }
};

const CBlockIndex* NaiveFork(const CBlockIndex* pa, const CBlockIndex* pb)
{
    while (pa && pb && pa != pb)
    {
        if (pa->nHeight > pb->nHeight)
            pa = pa->pprev;
        else if (pb->nHeight > pa->nHeight)
            pb = pb->pprev;
        else
        {
            pa = pa->pprev;
            pb = pb->pprev;
        }
    }
    return (pa && pb) ? pa : NULL;
}

// The two-climb policy as it stood before the shared walk.
bool ReferencePolicy(const CBlockIndex* pTip, const CBlockIndex* pCand)
{
    if (pTip && pCand && pTip->nHeight >= FORK_HEIGHT_EPOCH_STATE_V3 && pCand != pTip && pCand->pprev != pTip)
    {
        const CBlockIndex* f = NaiveFork(pTip, pCand);
        if (!(!f || f->nHeight >= pTip->nFinalizedHeight || fImporting || fReindex ||
              (fRegTest && ReorgPolicySyncExempt(pTip, pCand))))
            return false;
    }
    const int nMaxDepth = GetMaxReorgDepth();
    if (nMaxDepth == 0 || !pTip || !pCand || pCand == pTip || pCand->pprev == pTip)
        return true;
    const CBlockIndex* f = NaiveFork(pTip, pCand);
    if (!f || f == pTip || f == pCand || f->nHeight < FORK_HEIGHT_DAG ||
        pTip->nHeight - f->nHeight <= nMaxDepth)
        return true;
    return ReorgPolicySyncExempt(pTip, pCand);
}

struct WalkFixture
{
    bool oldRegTest = fRegTest;
    bool oldImporting = fImporting;
    bool oldReindex = fReindex;
    int oldHeaderHeight = nBestHeaderHeight;
    bool hadMaxDepth = mapArgs.count("-maxreorgdepth") != 0;
    std::string oldMaxDepth = hadMaxDepth ? mapArgs["-maxreorgdepth"] : "";
    WalkChain chain;

    WalkFixture()
    {
        fRegTest = true;
        fImporting = false;
        fReindex = false;
        nBestHeaderHeight = -1;
        mapArgs["-maxreorgdepth"] = "40";
    }
    ~WalkFixture()
    {
        nBestHeaderHeight = oldHeaderHeight;
        fRegTest = oldRegTest;
        fImporting = oldImporting;
        fReindex = oldReindex;
        if (hadMaxDepth)
            mapArgs["-maxreorgdepth"] = oldMaxDepth;
        else
            mapArgs.erase("-maxreorgdepth");
    }
};

int Base() { return std::max(FORK_HEIGHT_DAG, FORK_HEIGHT_EPOCH_STATE_V3) + 10; }

} // namespace

BOOST_FIXTURE_TEST_SUITE(reorg_fork_walk_tests, WalkFixture)

BOOST_AUTO_TEST_CASE(shared_walk_matches_two_climbs_on_random_trees)
{
    LOCK(cs_main);
    std::mt19937 gen(0x5205);
    auto rnd = [&gen](size_t n) { return (size_t)(gen() % n); };
    for (int nTree = 0; nTree < 20; nTree++)
    {
        WalkChain trees;
        std::vector<CBlockIndex*> v;
        v.push_back(trees.Add(NULL, Base()));
        if (nTree % 4 == 0) // a disjoint root: no common ancestor
            v.push_back(trees.Add(NULL, Base() + 5));
        for (int i = 0; i < 300; i++)
        {
            CBlockIndex* prev = (rnd(4) == 0) ? v[rnd(v.size())] : v.back();
            v.push_back(trees.Add(prev, prev->nHeight + 1));
        }
        for (int t = 0; t < 8; t++)
        {
            CBlockIndex* tip = v[rnd(v.size())];
            tip->nFinalizedHeight = tip->nHeight - (int)rnd(60);
            ReorgForkMemo memo;
            for (int pass = 0; pass < 2; pass++)
                for (size_t c = 0; c < v.size(); c++)
                {
                    BOOST_CHECK(ReorgForkPoint(tip, v[c]) == NaiveFork(tip, v[c]));
                    BOOST_CHECK(ReorgForkPoint(tip, v[c], &memo) == NaiveFork(tip, v[c]));
                    const bool fRef = ReferencePolicy(tip, v[c]);
                    BOOST_CHECK_EQUAL(AllowReorgByPolicy(tip, v[c], &memo), fRef);
                    BOOST_CHECK_EQUAL(AllowReorgByPolicy(tip, v[c]), fRef);
                    BOOST_CHECK_EQUAL(AllowReorgByFinalityPolicy(tip, v[c]) && AllowReorgByDepthPolicy(tip, v[c]), fRef);
                }
        }
    }
}

BOOST_AUTO_TEST_CASE(memo_resets_on_a_new_tip)
{
    LOCK(cs_main);
    CBlockIndex* root = chain.Add(NULL, Base());
    CBlockIndex* a = root;
    for (int i = 0; i < 10; i++)
        a = chain.Add(a, a->nHeight + 1);
    CBlockIndex* b = chain.Add(root, root->nHeight + 1);
    ReorgForkMemo memo;
    BOOST_CHECK(ReorgForkPoint(a, b, &memo) == root);
    BOOST_CHECK(ReorgForkPoint(b, a, &memo) == root);
    BOOST_CHECK(memo.pTip == b);
    BOOST_CHECK(ReorgForkPoint(a->pprev, a, &memo) == a->pprev);
}

// A tall refused branch is walked once per pass, not once per candidate.
BOOST_AUTO_TEST_CASE(tall_refused_branch_walks_once)
{
    LOCK(cs_main);
    mapArgs["-maxreorgdepth"] = "0";
    CBlockIndex* fork = chain.Add(NULL, Base());
    CBlockIndex* tip = fork;
    for (int i = 0; i < 3000; i++)
        tip = chain.Add(tip, tip->nHeight + 1);
    tip->nFinalizedHeight = tip->nHeight - 500;
    nBestHeaderHeight = tip->nHeight;
    std::vector<CBlockIndex*> side;
    CBlockIndex* p = fork;
    for (int i = 0; i < 4000; i++)
        side.push_back(p = chain.Add(p, p->nHeight + 1));
    ReorgForkMemo memo;
    const int64_t nStart = GetTimeMillis();
    for (size_t i = side.size(); i-- > 0;)
        BOOST_CHECK(!AllowReorgByPolicy(tip, side[i], &memo));
    BOOST_CHECK_EQUAL(memo.mapFork.size(), side.size());
    BOOST_CHECK(GetTimeMillis() - nStart < 2000);
}

BOOST_AUTO_TEST_SUITE_END()
