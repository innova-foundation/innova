// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Anchor records: a state rebuilt from records equals the arrival state, across a prune
// frontier, a restart and the work fork; a missing record fails closed; post-fork trust
// loads to the arrival value.

#include <boost/test/unit_test.hpp>

#include "../bignum.h"
#include "../dag.h"
#include "../main.h"
#include "../txdb.h"

#include <algorithm>
#include <string>
#include <vector>

extern bool fRegTest;
extern bool fTestNet;

BOOST_AUTO_TEST_SUITE(dag_anchor_record_tests)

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
    int                       nOldPruned;
    int                       nBase;

    Dag() : nBase(-1)
    {
        fOldRegTest = fRegTest;
        fOldTestNet = fTestNet;
        bnOldLimit = bnProofOfWorkLimit;
        pOldBest = pindexBest;
        nOldWork = nRegtestDAGWorkHeight;
        nOldMergeset = nRegtestMergesetHeight;
        nOldPruned = g_dagManager.GetPrunedBelowHeight();
        fRegTest = true;
        fTestNet = false;
        bnProofOfWorkLimit = CBigNum(~uint256(0) >> 1);
        pindexBest = NULL;
        nRegtestDAGWorkHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
        nRegtestMergesetHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
        g_dagManager.TestSetAllowFrontierSeed(false);
    }

    ~Dag()
    {
        for (size_t i = vHashes.size(); i-- > 0; )
        {
            g_dagManager.RemoveBlockDAGData(vHashes[i]);
            mapBlockIndex.erase(vHashes[i]);
            delete vBlocks[i];
        }
        g_dagManager.TestClearAnchorCaches();
        g_dagManager.SetPrunedBelowHeight(nOldPruned);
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
        pindex->nHeight = pprev ? pprev->nHeight + 1 : (nBase >= 0 ? nBase : BaseHeight());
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
        std::string strWhy;
        BOOST_CHECK_MESSAGE(g_dagManager.TestLoadedStateMatchesCached(hash, strWhy),
                            "block " << i << " at height " << pindex->nHeight
                            << ": loaded state differs from arrival (" << strWhy << ")");
        return pindex;
    }

    CBlockIndex* On(CBlockIndex* p, int nShift = 1)
    {
        return Add(std::vector<uint256>(1, p->GetBlockHash()), nShift);
    }

    CBlockIndex* Chain(CBlockIndex* p, int n, int nShift = 1)
    {
        for (int i = 0; i < n; i++)
            p = On(p, nShift);
        return p;
    }

    // n siblings on p; returns them.
    std::vector<CBlockIndex*> Burst(CBlockIndex* p, int n)
    {
        std::vector<CBlockIndex*> v;
        for (int i = 0; i < n; i++)
            v.push_back(On(p));
        return v;
    }

    // Chain blocks on tip, each merging up to nPer of the burst.
    CBlockIndex* MergeBurst(CBlockIndex* tip, const std::vector<CBlockIndex*>& vBurst, int nPer)
    {
        for (size_t i = 0; i < vBurst.size(); i += nPer)
        {
            std::vector<uint256> v(1, tip->GetBlockHash());
            for (size_t j = i; j < vBurst.size() && j < i + (size_t)nPer; j++)
                v.push_back(vBurst[j]->GetBlockHash());
            // The primary is the selected parent, as the mergeset rule requires.
            const uint256 hashSP = g_dagManager.TestSelectedParent(v);
            std::vector<uint256>::iterator sp = std::find(v.begin(), v.end(), hashSP);
            BOOST_REQUIRE(sp != v.end());
            std::iter_swap(v.begin(), sp);
            tip = Add(v);
        }
        return tip;
    }

    // What a restart plus PruneDAGData leaves: vertices a margin below the floor are gone,
    // block indexes stay, and no cached state survives.
    void PruneAndRestart(int nFloor)
    {
        for (size_t i = 0; i < vBlocks.size(); i++)
            if (vBlocks[i]->nHeight < nFloor - DAG_ANCHOR_RECORD_MARGIN &&
                g_dagManager.HasDAGData(vHashes[i]))
                g_dagManager.RemoveBlockDAGData(vHashes[i]);
        g_dagManager.SetPrunedBelowHeight(nFloor);
        g_dagManager.TestClearAnchorCaches();
    }
};

struct Outcome
{
    std::vector<bool> vHave;
    std::vector<CDAGAnchorRecord> vRecords;
    std::vector<uint256> vTrust;
};

// Pre-fork burst wider than k straddling the prune floor, then a second burst across F.
// fPrune: prune and restart at the floor, and restart again mid-way through the second burst.
Outcome RunShape(bool fPrune)
{
    Outcome out;
    Dag dag;
    CBlockIndex* base = dag.Add(std::vector<uint256>());
    CBlockIndex* tip = dag.Chain(base, 2);
    nRegtestMergesetHeight = tip->nHeight + 1;
    tip = dag.Chain(tip, DAG_ANCHOR_RECORD_MARGIN + 20);

    const int nFloor = tip->nHeight;
    nRegtestDAGWorkHeight = nFloor + 40;

    std::vector<CBlockIndex*> vA = dag.Burst(tip->pprev, GHOSTDAG_K + 6);
    if (fPrune)
        dag.PruneAndRestart(nFloor);
    tip = dag.MergeBurst(tip, vA, 6);
    tip = dag.Chain(tip, nRegtestDAGWorkHeight - 3 - tip->nHeight);

    std::vector<CBlockIndex*> vB = dag.Burst(tip, GHOSTDAG_K + 6);
    tip = dag.Chain(tip, 3);
    BOOST_REQUIRE(IsDAGWorkActiveAtHeight(tip->nHeight));
    std::vector<CBlockIndex*> vB1(vB.begin(), vB.begin() + 12);
    std::vector<CBlockIndex*> vB2(vB.begin() + 12, vB.end());
    tip = dag.MergeBurst(tip, vB1, 4);
    if (fPrune)
        g_dagManager.TestClearAnchorCaches();
    tip = dag.MergeBurst(tip, vB2, 4);
    tip = dag.Chain(tip, DAGKNIGHT_MAX_ANTICONE_WINDOW + 4);

    for (size_t i = 0; i < dag.vHashes.size(); i++)
    {
        CDAGAnchorRecord rec;
        out.vHave.push_back(g_dagManager.GetAnchorRecord(dag.vHashes[i], rec));
        out.vRecords.push_back(rec);
        out.vTrust.push_back(dag.vBlocks[i]->nChainTrust);
    }
    return out;
}

} // namespace

// The differential: a node that pruned and restarted in the middle of two wide bursts,
// one across the prune floor and one across F, records exactly what a node that never
// did records, colours included.
BOOST_AUTO_TEST_CASE(records_match_across_prune_restart_and_fork)
{
    const Outcome ref = RunShape(false);
    const Outcome pruned = RunShape(true);
    BOOST_REQUIRE_EQUAL(ref.vRecords.size(), pruned.vRecords.size());

    int nCompared = 0, nRed = 0, nWork = 0;
    for (size_t i = 0; i < ref.vRecords.size(); i++)
    {
        if (!pruned.vHave[i])
            continue;
        BOOST_REQUIRE(ref.vHave[i]);
        BOOST_CHECK_MESSAGE(ref.vRecords[i] == pruned.vRecords[i], "record " << i << " differs");
        BOOST_CHECK_MESSAGE(ref.vTrust[i] == pruned.vTrust[i], "trust " << i << " differs");
        for (size_t j = 0; j < ref.vRecords[i].vMergeSet.size(); j++)
            if (!ref.vRecords[i].vMergeSet[j].second)
                nRed++;
        if (ref.vRecords[i].nVersion == DAG_ANCHOR_RECORD_WORK)
            nWork++;
        nCompared++;
    }
    // The shape has to exercise what it claims to.
    BOOST_CHECK(nCompared > 100);
    BOOST_CHECK_MESSAGE(nRed > 0, "no burst exceeded k");
    BOOST_CHECK(nWork > 0);
}

// A pre-fork record whose selected parent is a merge parent (node-local scores) must not
// steer the reload of a post-fork window: it follows pprev, as arrival does.
BOOST_AUTO_TEST_CASE(reload_below_fork_follows_pprev_not_recorded_parent)
{
    Dag dag;
    CBlockIndex* base = dag.Add(std::vector<uint256>());
    CBlockIndex* tip = dag.Chain(base, 2);
    nRegtestMergesetHeight = tip->nHeight + 1;
    tip = dag.Chain(tip, 20);
    nRegtestDAGWorkHeight = tip->nHeight + 10;

    std::vector<CBlockIndex*> vSide = dag.Burst(tip, GHOSTDAG_K + 6);
    tip = dag.On(tip);
    CBlockIndex* const pMain = tip;
    CBlockIndex* merger = dag.MergeBurst(tip, std::vector<CBlockIndex*>(1, vSide[0]), 1);
    BOOST_REQUIRE(!IsDAGWorkActiveAtHeight(merger->nHeight));
    tip = dag.Chain(merger, nRegtestDAGWorkHeight - merger->nHeight + 4);
    BOOST_REQUIRE(IsDAGWorkActiveAtHeight(tip->nHeight));

    std::vector<CBlockIndex*> vPost = dag.Burst(tip->pprev, 3);
    tip = dag.MergeBurst(tip, vPost, 3);

    const uint256 hashOther = merger->pprev == pMain ? vSide[0]->GetBlockHash() : pMain->GetBlockHash();
    g_dagManager.TestSetRecordSelectedParent(merger->GetBlockHash(), hashOther);
    // Every post-fork anchor rebuilt from records still equals its arrival state.
    for (CBlockIndex* p = tip; p && IsDAGWorkActiveAtHeight(p->nHeight); p = p->pprev)
    {
        std::string strWhy;
        BOOST_CHECK_MESSAGE(g_dagManager.TestLoadedStateMatchesCached(p->GetBlockHash(), strWhy),
                            "height " << p->nHeight << ": " << strWhy);
    }
    g_dagManager.TestClearAnchorCaches();
    BOOST_CHECK(g_dagManager.TestEnsureAnchorState(tip->GetBlockHash()));
}

BOOST_AUTO_TEST_CASE(a_missing_record_above_the_floor_fails_closed)
{
    Dag dag;
    CBlockIndex* base = dag.Add(std::vector<uint256>());
    CBlockIndex* tip = dag.Chain(base, 2);
    nRegtestMergesetHeight = tip->nHeight + 1;
    tip = dag.Chain(tip, 40);
    CBlockIndex* mid = tip->pprev->pprev->pprev;

    g_dagManager.TestEraseAnchorRecord(mid->GetBlockHash());
    g_dagManager.TestClearAnchorCaches();
    // The tip's state needs the missing record; nothing is reseeded in its place.
    BOOST_CHECK(!g_dagManager.TestEnsureAnchorState(tip->GetBlockHash()));
    std::string strError;
    std::vector<std::pair<uint256, bool> > vSet;
    // The mergeset of a recorded anchor is still served from its record.
    BOOST_CHECK(g_dagManager.GetDAGMergeSet(tip->GetBlockHash(), vSet, strError));
}

BOOST_AUTO_TEST_CASE(records_survive_a_database_round_trip)
{
    Dag dag;
    CBlockIndex* base = dag.Add(std::vector<uint256>());
    CBlockIndex* tip = dag.Chain(base, 2);
    nRegtestMergesetHeight = tip->nHeight + 1;
    std::vector<CBlockIndex*> v = dag.Burst(tip, 4);
    tip = dag.MergeBurst(tip, v, 4);

    std::vector<CDAGAnchorRecord> vBefore;
    {
        CTxDB txdb;
        BOOST_REQUIRE(txdb.TxnBegin());
        for (size_t i = 0; i < dag.vHashes.size(); i++)
        {
            BOOST_REQUIRE(g_dagManager.WriteDAGLinks(txdb, dag.vHashes[i]));
            CDAGAnchorRecord rec;
            BOOST_REQUIRE(g_dagManager.GetAnchorRecord(dag.vHashes[i], rec));
            vBefore.push_back(rec);
        }
        BOOST_REQUIRE(txdb.TxnCommit());
    }
    {
        CTxDB txdb;
        BOOST_REQUIRE(g_dagManager.LoadAnchorRecords(txdb));
        g_dagManager.TestSetAllowFrontierSeed(false);
        for (size_t i = 0; i < dag.vHashes.size(); i++)
        {
            CDAGAnchorRecord rec;
            BOOST_REQUIRE(g_dagManager.GetAnchorRecord(dag.vHashes[i], rec));
            BOOST_CHECK(rec == vBefore[i]);
        }
        BOOST_REQUIRE(txdb.TxnBegin());
        for (size_t i = 0; i < dag.vHashes.size(); i++)
            BOOST_CHECK(txdb.EraseDAGLinks(dag.vHashes[i]) &&
                        txdb.EraseDAGAnchorRecord(dag.vHashes[i]));
        BOOST_REQUIRE(txdb.TxnCommit());
    }
    // A rebuild keeps the records: nothing is recoloured.
    g_dagManager.RebuildDAGOrder();
    for (size_t i = 0; i < dag.vHashes.size(); i++)
    {
        CDAGAnchorRecord rec;
        BOOST_REQUIRE(g_dagManager.GetAnchorRecord(dag.vHashes[i], rec));
        BOOST_CHECK(rec == vBefore[i]);
    }
}

// Restart across F: trust recomputed the way LoadBlockIndex does equals the arrival
// trust, including blue merged work, and sits on the right side of the base.
BOOST_AUTO_TEST_CASE(restart_across_the_fork_restores_arrival_trust)
{
    Dag dag;
    CBlockIndex* base = dag.Add(std::vector<uint256>());
    CBlockIndex* tip = dag.Chain(base, 2);
    nRegtestMergesetHeight = tip->nHeight + 1;
    tip = dag.Chain(tip, 4);
    nRegtestDAGWorkHeight = tip->nHeight + 3;
    std::vector<CBlockIndex*> v = dag.Burst(tip, 3);
    tip = dag.Chain(tip, 4);
    tip = dag.MergeBurst(tip, v, 3);
    tip = dag.Chain(tip, 3, 2);
    BOOST_REQUIRE(IsDAGWorkActiveAtHeight(tip->nHeight));

    std::vector<uint256> vArrival;
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
        vArrival.push_back(dag.vBlocks[i]->nChainTrust);

    // The pre-fix load formula lands below the base above F.
    uint256 nLegacy = 0;
    for (CBlockIndex* p = tip; p; p = p->pprev)
        nLegacy = nLegacy + p->GetBlockTrust();
    BOOST_CHECK(nLegacy < DAG_WORK_BASE);

    g_dagManager.TestClearAnchorCaches();
    std::vector<std::pair<int, size_t> > vByHeight;
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
        vByHeight.push_back(std::make_pair(dag.vBlocks[i]->nHeight, i));
    std::sort(vByHeight.begin(), vByHeight.end());
    for (size_t k = 0; k < vByHeight.size(); k++)
        dag.vBlocks[vByHeight[k].second]->nChainTrust =
            GetIndexOnlyChainTrust(dag.vBlocks[vByHeight[k].second]);
    for (size_t k = 0; k < vByHeight.size(); k++)
    {
        CBlockIndex* p = dag.vBlocks[vByHeight[k].second];
        if (IsDAGWorkActiveAtHeight(p->nHeight))
            p->nChainTrust = GetLoadedChainTrust(p);
    }
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
    {
        if (!IsDAGWorkActiveAtHeight(dag.vBlocks[i]->nHeight))
            continue;
        BOOST_CHECK_MESSAGE(dag.vBlocks[i]->nChainTrust == vArrival[i],
                            "block " << i << " loads to a different trust");
        BOOST_CHECK(dag.vBlocks[i]->nChainTrust >= DAG_WORK_BASE);
    }

    // A block mined after the restart extends the restored state.
    CBlockIndex* next = dag.On(tip);
    BOOST_CHECK(next->nChainTrust == tip->nChainTrust + next->GetDAGBlockWork());
}

// Below the work fork a reload restores the arrival blue score, not the pprev-only sum.
BOOST_AUTO_TEST_CASE(restart_before_the_work_fork_restores_arrival_trust)
{
    Dag dag;
    CBlockIndex* base = dag.Add(std::vector<uint256>());
    CBlockIndex* tip = dag.Chain(base, 2);
    nRegtestMergesetHeight = tip->nHeight + 1;
    std::vector<CBlockIndex*> v = dag.Burst(tip, 4);
    tip = dag.Chain(tip, 2);
    tip = dag.MergeBurst(tip, v, 4);
    dag.Chain(tip, 3);
    tip = dag.Chain(tip, 4);
    BOOST_REQUIRE(!IsDAGWorkActiveAtHeight(tip->nHeight));

    std::vector<uint256> vArrival;
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
        vArrival.push_back(dag.vBlocks[i]->nChainTrust);
    uint256 nLinear = 0;
    for (CBlockIndex* p = tip; p; p = p->pprev)
        nLinear = nLinear + p->GetBlockTrust();
    BOOST_CHECK(nLinear < tip->nChainTrust);

    g_dagManager.TestClearAnchorCaches();
    std::vector<std::pair<int, size_t> > vByHeight;
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
        vByHeight.push_back(std::make_pair(dag.vBlocks[i]->nHeight, i));
    std::sort(vByHeight.begin(), vByHeight.end());
    for (size_t k = 0; k < vByHeight.size(); k++)
        dag.vBlocks[vByHeight[k].second]->nChainTrust =
            GetIndexOnlyChainTrust(dag.vBlocks[vByHeight[k].second]);
    for (size_t k = 0; k < vByHeight.size(); k++)
    {
        CBlockIndex* p = dag.vBlocks[vByHeight[k].second];
        p->nChainTrust = GetLoadedChainTrust(p);
    }
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
        BOOST_CHECK_MESSAGE(dag.vBlocks[i]->nChainTrust == vArrival[i],
                            "block " << i << " loads to a different trust");
    g_dagManager.RebuildDAGOrder();
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
        BOOST_CHECK(dag.vBlocks[i]->nChainTrust == vArrival[i]);
}

// A datadir written without records: the first start builds them, and its trust then matches
// every later start even when the old persisted scores sit on another scale.
BOOST_AUTO_TEST_CASE(first_start_after_the_record_build_matches_later_starts)
{
    Dag dag;
    CBlockIndex* base = dag.Add(std::vector<uint256>());
    CBlockIndex* tip = dag.Chain(base, 2);
    nRegtestMergesetHeight = tip->nHeight + 1;
    std::vector<CBlockIndex*> v = dag.Burst(tip, 4);
    tip = dag.Chain(tip, 2);
    tip = dag.MergeBurst(tip, v, 4);
    tip = dag.Chain(tip, 3);
    BOOST_REQUIRE(!IsDAGWorkActiveAtHeight(tip->nHeight));
    CBlockIndex* pOldBest = pindexBest;
    pindexBest = tip;

    std::vector<uint256> vRecord;
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
    {
        vRecord.push_back(dag.vBlocks[i]->nChainTrust);
        g_dagManager.TestEraseAnchorRecord(dag.vHashes[i]);
        g_dagManager.TestSetDAGScore(dag.vHashes[i], vRecord[i] + uint256(1000));
    }
    g_dagManager.TestClearAnchorCaches();

    std::vector<std::pair<int, size_t> > vByHeight;
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
        vByHeight.push_back(std::make_pair(dag.vBlocks[i]->nHeight, i));
    std::sort(vByHeight.begin(), vByHeight.end());
    for (size_t k = 0; k < vByHeight.size(); k++)
    {
        CBlockIndex* p = dag.vBlocks[vByHeight[k].second];
        p->nChainTrust = GetIndexOnlyChainTrust(p);
    }
    for (size_t k = 0; k < vByHeight.size(); k++)
    {
        CBlockIndex* p = dag.vBlocks[vByHeight[k].second];
        p->nChainTrust = GetLoadedChainTrust(p);
    }
    BOOST_CHECK(tip->nChainTrust == vRecord.back() + uint256(1000));

    g_dagManager.TestSetAllowFrontierSeed(true);
    {
        CTxDB txdb;
        BOOST_REQUIRE(g_dagManager.MigrateAnchorRecords(txdb));
    }
    ReloadDAGEraChainTrust();
    std::vector<uint256> vFirst;
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
    {
        vFirst.push_back(dag.vBlocks[i]->nChainTrust);
        BOOST_CHECK_MESSAGE(vFirst[i] == vRecord[i], "block " << i << " first start differs from its record");
    }
    BOOST_CHECK(nBestChainTrust == tip->nChainTrust);

    // The next start reads the records it built.
    g_dagManager.TestClearAnchorCaches();
    for (size_t k = 0; k < vByHeight.size(); k++)
    {
        CBlockIndex* p = dag.vBlocks[vByHeight[k].second];
        p->nChainTrust = GetIndexOnlyChainTrust(p);
    }
    for (size_t k = 0; k < vByHeight.size(); k++)
    {
        CBlockIndex* p = dag.vBlocks[vByHeight[k].second];
        p->nChainTrust = GetLoadedChainTrust(p);
    }
    for (size_t i = 0; i < dag.vBlocks.size(); i++)
        BOOST_CHECK_MESSAGE(dag.vBlocks[i]->nChainTrust == vFirst[i], "block " << i << " second start differs");

    {
        CTxDB txdb;
        BOOST_REQUIRE(txdb.TxnBegin());
        for (size_t i = 0; i < dag.vHashes.size(); i++)
            txdb.EraseDAGAnchorRecord(dag.vHashes[i]);
        BOOST_REQUIRE(txdb.TxnCommit());
    }
    pindexBest = pOldBest;
}

// A restart inside the walk window after DAGKNIGHT reloads every record the fork choice
// reads, including pre-fork ancestors whose records were built after their links were written.
static void RestartAfterActivation(int nOffset, bool fDropPreFork)
{
    Dag dag;
    dag.nBase = FORK_HEIGHT_DAG;
    CBlockIndex* tip = dag.Add(std::vector<uint256>());
    std::vector<CBlockIndex*> vBurst;
    CTxDB txdb;
    BOOST_REQUIRE(txdb.TxnBegin());
    BOOST_REQUIRE(g_dagManager.WriteDAGLinks(txdb, tip->GetBlockHash()));
    while (tip->nHeight < FORK_HEIGHT_DAGKNIGHT - 1 + nOffset)
    {
        if (tip->nHeight == FORK_HEIGHT_DAGKNIGHT + 2 && vBurst.empty())
            vBurst = dag.Burst(tip, 3);
        if (!vBurst.empty() && tip->nHeight == FORK_HEIGHT_DAGKNIGHT + 4)
            tip = dag.MergeBurst(tip, vBurst, 3);
        else
            tip = dag.On(tip);
        BOOST_REQUIRE(g_dagManager.WriteDAGLinks(txdb, tip->GetBlockHash()));
        if (tip->pprev)
            BOOST_REQUIRE(g_dagManager.WriteDAGLinks(txdb, tip->pprev->GetBlockHash()));
    }
    for (size_t i = 0; i < vBurst.size(); i++)
        BOOST_REQUIRE(g_dagManager.WriteDAGLinks(txdb, vBurst[i]->GetBlockHash()));
    BOOST_REQUIRE(txdb.TxnCommit());

    std::vector<bool> vHave;
    std::vector<CDAGAnchorRecord> vBefore;
    for (size_t i = 0; i < dag.vHashes.size(); i++)
    {
        CDAGAnchorRecord rec;
        vHave.push_back(g_dagManager.GetAnchorRecord(dag.vHashes[i], rec));
        vBefore.push_back(rec);
    }
    if (!fDropPreFork)
    {
        std::map<uint256, CDAGAnchorRecord> mapWritten;
        BOOST_REQUIRE(txdb.IterateDAGAnchorRecords(mapWritten));
        for (size_t i = 0; i < dag.vHashes.size(); i++)
            BOOST_CHECK_MESSAGE(!vHave[i] || (mapWritten.count(dag.vHashes[i]) &&
                                              mapWritten[dag.vHashes[i]] == vBefore[i]),
                                "unwritten: offset " << nOffset << " height " << dag.vBlocks[i]->nHeight);
    }
    if (fDropPreFork)
    {
        // A datadir written before the flush: pre-fork ancestor records never reached disk.
        BOOST_REQUIRE(txdb.TxnBegin());
        for (size_t i = 0; i < dag.vBlocks.size(); i++)
            if (dag.vBlocks[i]->nHeight < FORK_HEIGHT_DAGKNIGHT && dag.vBlocks[i]->nHeight > FORK_HEIGHT_DAG)
                BOOST_REQUIRE(txdb.EraseDAGAnchorRecord(dag.vHashes[i]));
        BOOST_REQUIRE(txdb.TxnCommit());
    }

    BOOST_REQUIRE(g_dagManager.LoadAnchorRecords(txdb));
    BOOST_REQUIRE(g_dagManager.MigrateAnchorRecords(txdb));
    g_dagManager.TestSetAllowFrontierSeed(false);
    for (size_t i = 0; i < dag.vHashes.size(); i++)
    {
        CDAGAnchorRecord rec;
        BOOST_CHECK_MESSAGE(g_dagManager.GetAnchorRecord(dag.vHashes[i], rec) == vHave[i],
                            "offset " << nOffset << " height " << dag.vBlocks[i]->nHeight);
        BOOST_CHECK_MESSAGE(!vHave[i] || rec == vBefore[i],
                            "offset " << nOffset << " height " << dag.vBlocks[i]->nHeight);
    }
    std::map<uint256, CDAGAnchorRecord> mapDisk;
    BOOST_REQUIRE(txdb.IterateDAGAnchorRecords(mapDisk));
    for (size_t i = 0; i < dag.vHashes.size(); i++)
        BOOST_CHECK(!vHave[i] || (mapDisk.count(dag.vHashes[i]) && mapDisk[dag.vHashes[i]] == vBefore[i]));
    // New blocks extend the reloaded chain.
    tip = dag.Chain(tip, 3);
    BOOST_CHECK(g_dagManager.TestEnsureAnchorState(tip->GetBlockHash()));

    BOOST_REQUIRE(txdb.TxnBegin());
    for (size_t i = 0; i < dag.vHashes.size(); i++)
        BOOST_CHECK(txdb.EraseDAGLinks(dag.vHashes[i]) && txdb.EraseDAGAnchorRecord(dag.vHashes[i]));
    BOOST_REQUIRE(txdb.TxnCommit());
}

BOOST_AUTO_TEST_CASE(restart_after_activation_reloads_every_record)
{
    const int vOffsets[] = {1, 5, 50, 200, 250};
    for (size_t i = 0; i < sizeof(vOffsets) / sizeof(vOffsets[0]); i++)
    {
        RestartAfterActivation(vOffsets[i], false);
        RestartAfterActivation(vOffsets[i], true);
    }
}

BOOST_AUTO_TEST_SUITE_END()
