#include <boost/test/unit_test.hpp>

#include "../main.h"
#include "../txdb.h"

namespace {

class W10TestTxDB : public CTxDB
{
public:
    using CTxDB::Read;
};

class W10Chain
{
    std::vector<uint256> hashes;
    unsigned int nonce = 0;

public:
    ~W10Chain()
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
        block.hashMerkleRoot = uint256(0xB5100000U);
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

    CBlockIndex* Extend(CBlockIndex* prev, int count)
    {
        for (int i = 0; i < count; ++i)
            prev = Add(prev, prev ? prev->nHeight + 1 : 0);
        return prev;
    }

    CBlockIndex* Linear(int height) { return Extend(Add(NULL, 0), height); }
};

struct W10Fixture
{
    bool oldRegTest = fRegTest;
    bool oldTestNet = fTestNet;
    bool oldImporting = fImporting;
    bool oldReindex = fReindex;
    int oldBestHeight = nBestHeight;
    int oldHeaderHeight = nBestHeaderHeight;
    CBlockIndex* oldBest = pindexBest;
    bool hadMaxDepth = mapArgs.count("-maxreorgdepth") != 0;
    std::string oldMaxDepth = hadMaxDepth ? mapArgs["-maxreorgdepth"] : "";
    W10Chain chain;
    std::vector<uint256> persisted;

    W10Fixture()
    {
        fRegTest = true;
        fTestNet = false;
        fImporting = false;
        fReindex = false;
        nBestHeaderHeight = -1;
        mapArgs.erase("-maxreorgdepth");
    }

    ~W10Fixture()
    {
        CTxDB txdb;
        for (size_t i = 0; i < persisted.size(); ++i)
            txdb.EraseBlockIndex(persisted[i]);
        pindexBest = oldBest;
        nBestHeight = oldBestHeight;
        nBestHeaderHeight = oldHeaderHeight;
        fRegTest = oldRegTest;
        fTestNet = oldTestNet;
        fImporting = oldImporting;
        fReindex = oldReindex;
        if (hadMaxDepth)
            mapArgs["-maxreorgdepth"] = oldMaxDepth;
        else
            mapArgs.erase("-maxreorgdepth");
    }

    CBlockIndex* Tip(int nHeight)
    {
        CBlockIndex* p = chain.Linear(nHeight);
        BOOST_REQUIRE(p);
        pindexBest = p;
        nBestHeight = nHeight;
        return p;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(w10_deep_reorg_tests, W10Fixture)

BOOST_AUTO_TEST_CASE(option_is_local_and_has_no_activation_height)
{
    LOCK(cs_main);
    BOOST_CHECK_EQUAL(GetMaxReorgDepth(), 1440);
    CBlockIndex* fork = chain.Add(NULL, FORK_HEIGHT_DAG);
    CBlockIndex* tip = chain.Extend(fork, MAX_REORG_DEPTH + 1);
    CBlockIndex* candidate = chain.Extend(fork, MAX_REORG_DEPTH + 2);
    BOOST_REQUIRE(tip && candidate);
    pindexBest = tip;
    nBestHeight = tip->nHeight;
    BOOST_CHECK(!AllowReorgByDepthPolicy(tip, candidate));
    mapArgs["-maxreorgdepth"] = "0";
    BOOST_CHECK_EQUAL(GetMaxReorgDepth(), 0);
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
    fRegTest = false;
    BOOST_CHECK_EQUAL(GetMaxReorgDepth(), 0);
    fTestNet = true;
    BOOST_CHECK_EQUAL(GetMaxReorgDepth(), 0);
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
}

BOOST_AUTO_TEST_CASE(refusal_preserves_validity_and_stored_indexes)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_DAG + MAX_REORG_DEPTH + 1);
    CBlockIndex* fork = tip->GetAncestor(FORK_HEIGHT_DAG);
    CBlockIndex* candidate = chain.Extend(fork, MAX_REORG_DEPTH + 2);
    BOOST_REQUIRE(candidate);
    CBlockIndex* root = candidate->GetAncestor(fork->nHeight + 1);
    CBlockIndex* sibling = chain.Extend(root, 2);
    BOOST_REQUIRE(sibling);
    const unsigned int flags = candidate->nFlags;
    const uint256 invalidTrust = nBestInvalidTrust;
    CTxDB txdb;
    BOOST_REQUIRE(txdb.WriteBlockIndex(CDiskBlockIndex(candidate)));
    persisted.push_back(candidate->GetBlockHash());

    CBlock block;
    bool permanent = true, policy = false;
    CBlockFailReason reason;
    BOOST_CHECK(!block.SetBestChain(txdb, candidate, &permanent, &reason, &policy));
    BOOST_CHECK(!permanent);
    BOOST_CHECK(policy);
    BOOST_CHECK(pindexBest == tip);
    BOOST_CHECK(nBestInvalidTrust == invalidTrust);
    BOOST_CHECK(mapBlockIndex.count(candidate->GetBlockHash()) == 1);
    BOOST_CHECK(!root->IsInvalid());
    BOOST_CHECK(!candidate->IsInvalid());
    BOOST_CHECK(!sibling->IsInvalid());
    BOOST_CHECK_EQUAL(candidate->nFlags, flags);
    BOOST_CHECK(!txdb.ReadBlockFailReason(root->GetBlockHash(), reason));
    BOOST_CHECK(!txdb.ReadBlockFailReason(candidate->GetBlockHash(), reason));

    W10TestTxDB reopened;
    CDiskBlockIndex disk;
    BOOST_REQUIRE(reopened.Read(std::make_pair(std::string("blockindex"), candidate->GetBlockHash()), disk));
    BOOST_CHECK(disk.GetBlockHash() == candidate->GetBlockHash());
    BOOST_CHECK_EQUAL(disk.nFlags, flags);
    BOOST_CHECK(!disk.IsInvalid());
    BOOST_CHECK(!AllowReorgByDepthPolicy(tip, candidate));

    // A later tip or a disabled limit immediately permits another attempt.
    BOOST_CHECK(AllowReorgByDepthPolicy(tip->pprev, candidate));
    mapArgs["-maxreorgdepth"] = "0";
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
}

BOOST_AUTO_TEST_CASE(shallow_exact_limit_and_custom_limit)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_DAG + MAX_REORG_DEPTH + 10);
    const int depths[] = {1, MAX_REORG_DEPTH};
    for (size_t i = 0; i < sizeof(depths) / sizeof(depths[0]); ++i)
    {
        CBlockIndex* fork = tip->GetAncestor(tip->nHeight - depths[i]);
        CBlockIndex* candidate = chain.Extend(fork, depths[i] + 1);
        BOOST_REQUIRE(candidate);
        BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
    }
    CBlockIndex* fork = tip->GetAncestor(tip->nHeight - 3);
    CBlockIndex* candidate = chain.Extend(fork, 4);
    BOOST_REQUIRE(candidate);
    mapArgs["-maxreorgdepth"] = "2";
    BOOST_CHECK(!AllowReorgByDepthPolicy(tip, candidate));
    mapArgs["-maxreorgdepth"] = "3";
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
    mapArgs["-maxreorgdepth"] = "2147483647";
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
}

BOOST_AUTO_TEST_CASE(pre_dag_fork_extensions_rollbacks_and_genesis)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_DAG + MAX_REORG_DEPTH + 1);
    CBlockIndex* preDAG = chain.Extend(tip->GetAncestor(FORK_HEIGHT_DAG - 1), MAX_REORG_DEPTH + 3);
    CBlockIndex* extension = chain.Extend(tip, MAX_REORG_DEPTH + 2);
    BOOST_REQUIRE(preDAG && extension);
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, preDAG));
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, tip));
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, extension));
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, tip->GetAncestor(FORK_HEIGHT_DAG)));
    BOOST_CHECK(AllowReorgByDepthPolicy(NULL, extension));
    for (int h = 0; h < extension->nHeight; ++h)
        BOOST_CHECK(AllowReorgByDepthPolicy(extension->GetAncestor(h), extension->GetAncestor(h + 1)));
}

BOOST_AUTO_TEST_CASE(sync_import_and_reindex_are_exempt)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_DAG + MAX_REORG_DEPTH + 1);
    CBlockIndex* candidate = chain.Extend(tip->GetAncestor(FORK_HEIGHT_DAG), MAX_REORG_DEPTH + 2);
    BOOST_REQUIRE(candidate);
    BOOST_CHECK(!AllowReorgByDepthPolicy(tip, candidate));
    fImporting = true;
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
    fImporting = false;
    fReindex = true;
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
    fReindex = false;

    // Mainnet IBD also exempts a nonempty selected chain below the checkpoints.
    fRegTest = false;
    BOOST_REQUIRE(IsInitialBlockDownload());
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
}

BOOST_AUTO_TEST_CASE(checked_header_lag_exempts_a_nonempty_regtest_node)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_DAG + MAX_REORG_DEPTH + 1);
    CBlockIndex* candidate = chain.Extend(tip->GetAncestor(FORK_HEIGHT_DAG), MAX_REORG_DEPTH + 2);
    BOOST_REQUIRE(candidate);
    BOOST_REQUIRE(!IsInitialBlockDownload());
    nBestHeaderHeight = tip->nHeight + MAX_REORG_DEPTH;
    BOOST_CHECK(!AllowReorgByDepthPolicy(tip, candidate));
    nBestHeaderHeight++;
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
    nBestHeaderHeight = tip->nHeight;
    BOOST_CHECK(!AllowReorgByDepthPolicy(tip, candidate));
    BOOST_CHECK(!candidate->IsInvalid());
}

BOOST_AUTO_TEST_CASE(a_far_ahead_body_also_proves_header_lag)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_DAG + MAX_REORG_DEPTH + 1);
    CBlockIndex* candidate = chain.Extend(tip->GetAncestor(FORK_HEIGHT_DAG),
                                         2 * MAX_REORG_DEPTH + 2);
    BOOST_REQUIRE(candidate);
    BOOST_CHECK(AllowReorgByDepthPolicy(tip, candidate));
    BOOST_CHECK(!candidate->IsInvalid());
}

BOOST_AUTO_TEST_CASE(arrival_order_does_not_change_branch_validity)
{
    LOCK(cs_main);
    CBlockIndex* fork = chain.Add(NULL, FORK_HEIGHT_DAG);
    CBlockIndex* first = chain.Extend(fork, MAX_REORG_DEPTH + 1);
    CBlockIndex* second = chain.Extend(fork, MAX_REORG_DEPTH + 2);
    BOOST_REQUIRE(first && second);
    pindexBest = first;
    nBestHeight = first->nHeight;
    BOOST_CHECK(!AllowReorgByDepthPolicy(first, second));
    pindexBest = second;
    nBestHeight = second->nHeight;
    BOOST_CHECK(!AllowReorgByDepthPolicy(second, first));
    for (const CBlockIndex* p = first; p; p = p->pprev)
        BOOST_CHECK(!p->IsInvalid());
    for (const CBlockIndex* p = second; p; p = p->pprev)
        BOOST_CHECK(!p->IsInvalid());
}

BOOST_AUTO_TEST_CASE(v3_finality_policy_refuses_below_but_allows_at_boundary)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_EPOCH_STATE_V3 + 10);
    const int boundary = tip->nHeight - 3;
    tip->nFinalizedHeight = boundary;
    mapArgs["-maxreorgdepth"] = "0";
    for (int offset = -1; offset <= 1; ++offset)
    {
        CBlockIndex* candidate = chain.Extend(tip->GetAncestor(boundary + offset), 5);
        BOOST_REQUIRE(candidate);
        BOOST_CHECK_EQUAL(AllowReorgByFinalityPolicy(tip, candidate), offset >= 0);
        BOOST_CHECK_EQUAL(AllowReorgByPolicy(tip, candidate), offset >= 0);
        BOOST_CHECK(!candidate->IsInvalid());
    }
    BOOST_CHECK(AllowReorgByPolicy(tip, tip));
    BOOST_CHECK(AllowReorgByPolicy(tip, chain.Extend(tip, 1)));
    BOOST_CHECK(!AllowReorgByFinalityPolicy(tip, tip->GetAncestor(boundary - 1)));
    BOOST_CHECK(AllowReorgByFinalityPolicy(tip, tip->GetAncestor(boundary)));
}

// The late-upgrade reconnect from fork - 1 runs with the bypass off: the original branch
// is still reachable and a heavier branch below the finalized height is refused.
BOOST_AUTO_TEST_CASE(late_upgrade_bypass_covers_only_the_rewind)
{
    LOCK(cs_main);
    CBlockIndex* oldTip = Tip(FORK_HEIGHT_EPOCH_STATE_V3 + 20);
    CBlockIndex* rewound = oldTip->GetAncestor(FORK_HEIGHT_EPOCH_STATE_V3 + 10);
    const int boundary = rewound->nHeight - 3;
    rewound->nFinalizedHeight = boundary;
    mapArgs["-maxreorgdepth"] = "0";
    CBlockIndex* heavier = chain.Extend(rewound->GetAncestor(boundary - 1), 40);
    BOOST_REQUIRE(heavier);
    pindexBest = rewound;
    nBestHeight = rewound->nHeight;

    BOOST_REQUIRE(!fReorgGuardRepairBypass);
    {
        ReorgGuardRepairBypassScope bypass;
        BOOST_CHECK(fReorgGuardRepairBypass);
        BOOST_CHECK(AllowReorgByPolicy(oldTip, rewound));
        BOOST_CHECK(AllowReorgByPolicy(rewound, heavier));
    }
    BOOST_CHECK(!fReorgGuardRepairBypass);
    BOOST_CHECK(!AllowReorgByPolicy(rewound, heavier));
    BOOST_CHECK(AllowReorgByPolicy(rewound, oldTip));
}

BOOST_AUTO_TEST_CASE(late_upgrade_pending_only_past_an_unmarked_fork)
{
    LOCK(cs_main);
    const int nSaved = nRegtestPrivateFinalityHeight;
    CBlockIndex* tip = Tip(FORK_HEIGHT_DAG + 20);
    CTxDB txdb("r");
    const bool fMarked = txdb.HaveRules5205Marker();
    nRegtestPrivateFinalityHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
    BOOST_CHECK(!IsRules5205LateUpgradePending(txdb));
    nRegtestPrivateFinalityHeight = tip->nHeight + 1;
    BOOST_CHECK(!IsRules5205LateUpgradePending(txdb));
    nRegtestPrivateFinalityHeight = tip->nHeight;
    BOOST_CHECK_EQUAL(IsRules5205LateUpgradePending(txdb), !fMarked);
    nRegtestPrivateFinalityHeight = nSaved;
}

BOOST_AUTO_TEST_CASE(late_upgrade_rewind_steps_are_bounded)
{
    std::vector<int> v = GetRules5205RewindSteps(10000, 4999, 2000);
    BOOST_REQUIRE_EQUAL(v.size(), 3U);
    BOOST_CHECK_EQUAL(v[0], 8000);
    BOOST_CHECK_EQUAL(v[1], 6000);
    BOOST_CHECK_EQUAL(v[2], 4999);
    v = GetRules5205RewindSteps(5000, 4999, 2000);
    BOOST_REQUIRE_EQUAL(v.size(), 1U);
    BOOST_CHECK_EQUAL(v[0], 4999);
    BOOST_CHECK(GetRules5205RewindSteps(4999, 4999, 2000).empty());
    BOOST_CHECK_EQUAL(GetRules5205RewindSteps(10, 0, 0).size(), 10U);
}

// A downgrade that connects past the fork and an upgrade back are rewound to the last
// block these rules connected; a disconnect alone needs no rewind.
BOOST_AUTO_TEST_CASE(late_upgrade_target_follows_the_recorded_tip)
{
    LOCK(cs_main);
    const int nSaved = nRegtestPrivateFinalityHeight;
    CBlockIndex* tip = Tip(FORK_HEIGHT_DAG + 40);
    const int nFork = FORK_HEIGHT_DAG + 10;
    nRegtestPrivateFinalityHeight = nFork;
    CTxDB txdb;
    const bool fMarked = txdb.HaveRules5205Marker();
    uint256 hashSaved;
    const bool fHadTip = txdb.ReadRules5205Tip(hashSaved);

    // No marker: rewind to fork - 1.
    BOOST_REQUIRE(txdb.EraseRules5205Marker());
    BOOST_REQUIRE(txdb.EraseRules5205Tip());
    BOOST_CHECK(GetRules5205RewindTarget(txdb) == tip->GetAncestor(nFork - 1));
    // Marker without a tip record: trusted.
    BOOST_REQUIRE(txdb.WriteRules5205Marker());
    BOOST_CHECK(GetRules5205RewindTarget(txdb) == NULL);
    // Recorded tip is the tip: nothing to do.
    BOOST_REQUIRE(txdb.WriteRules5205Tip(tip->GetBlockHash()));
    BOOST_CHECK(GetRules5205RewindTarget(txdb) == NULL);
    BOOST_CHECK(!IsRules5205LateUpgradePending(txdb));
    {
        std::string strApply;
        BOOST_CHECK(ApplyRules5205LateUpgrade(strApply));
        BOOST_CHECK(strApply.empty());
    }
    BOOST_CHECK(pindexBest == tip);
    // Another binary extended the recorded tip by 5 blocks.
    CBlockIndex* recorded = tip->GetAncestor(FORK_HEIGHT_DAG + 35);
    BOOST_REQUIRE(txdb.WriteRules5205Tip(recorded->GetBlockHash()));
    BOOST_CHECK(GetRules5205RewindTarget(txdb) == recorded);
    // It reorged below the record onto another branch.
    CBlockIndex* branch = chain.Extend(tip->GetAncestor(FORK_HEIGHT_DAG + 20), 30);
    pindexBest = branch;
    nBestHeight = branch->nHeight;
    BOOST_CHECK(GetRules5205RewindTarget(txdb) == branch->GetAncestor(FORK_HEIGHT_DAG + 20));
    // The common block is below the fork: rewind to fork - 1.
    CBlockIndex* deep = chain.Extend(tip->GetAncestor(nFork - 5), 40);
    pindexBest = deep;
    nBestHeight = deep->nHeight;
    BOOST_CHECK(GetRules5205RewindTarget(txdb) == deep->GetAncestor(nFork - 1));
    // Only disconnected since the record.
    pindexBest = recorded->GetAncestor(FORK_HEIGHT_DAG + 30);
    nBestHeight = pindexBest->nHeight;
    BOOST_CHECK(GetRules5205RewindTarget(txdb) == NULL);
    // An unknown recorded block rewinds to fork - 1.
    pindexBest = tip;
    nBestHeight = tip->nHeight;
    BOOST_REQUIRE(txdb.WriteRules5205Tip(uint256(0xDEADu)));
    BOOST_CHECK(GetRules5205RewindTarget(txdb) == tip->GetAncestor(nFork - 1));

    if (fHadTip) BOOST_REQUIRE(txdb.WriteRules5205Tip(hashSaved));
    else BOOST_REQUIRE(txdb.EraseRules5205Tip());
    if (!fMarked) BOOST_REQUIRE(txdb.EraseRules5205Marker());
    nRegtestPrivateFinalityHeight = nSaved;
}

BOOST_AUTO_TEST_CASE(v3_migration_allows_unfinalized_forks_across_activation)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_EPOCH_STATE_V3);
    BOOST_REQUIRE_EQUAL(tip->nFinalizedHeight, 0);
    CBlockIndex* below = chain.Extend(tip->GetAncestor(FORK_HEIGHT_EPOCH_STATE_V3 - 2), 3);
    CBlockIndex* at = chain.Extend(tip->pprev, 2);
    BOOST_REQUIRE(below && at);
    BOOST_REQUIRE(!IsInitialBlockDownload());
    BOOST_CHECK(AllowReorgByFinalityPolicy(tip, below));
    BOOST_CHECK(AllowReorgByPolicy(tip, below));
    mapArgs["-maxreorgdepth"] = "0";
    BOOST_CHECK(AllowReorgByPolicy(tip, below));
    BOOST_CHECK(AllowReorgByFinalityPolicy(tip, at));
    BOOST_CHECK(AllowReorgByFinalityPolicy(tip->pprev, below));
    BOOST_CHECK(AllowReorgByFinalityPolicy(NULL, below));
    const int migrationEpoch = GetEpochForHeight(FORK_HEIGHT_EPOCH_STATE_V3) - 1;
    BOOST_CHECK_EQUAL(GetFirstV3EpochStateRebuildEpoch(FORK_HEIGHT_EPOCH_STATE_V3 - 2),
                      migrationEpoch);
    BOOST_CHECK(!below->IsInvalid());
}

BOOST_AUTO_TEST_CASE(v3_policy_uses_finalized_height_below_migration_base)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_EPOCH_STATE_V3);
    const int boundary = FORK_HEIGHT_EPOCH_STATE_V3 - 3;
    tip->nFinalizedHeight = boundary;
    mapArgs["-maxreorgdepth"] = "0";
    CBlockIndex* below = chain.Extend(tip->GetAncestor(boundary - 1), 5);
    CBlockIndex* at = chain.Extend(tip->GetAncestor(boundary), 4);
    BOOST_REQUIRE(below && at);
    BOOST_CHECK(!AllowReorgByPolicy(tip, below));
    BOOST_CHECK(AllowReorgByPolicy(tip, at));
}

BOOST_AUTO_TEST_CASE(v3_policy_refusal_preserves_indexes_and_opens_no_transaction)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_EPOCH_STATE_V3 + 10);
    tip->nFinalizedHeight = tip->nHeight - 2;
    CBlockIndex* candidate = chain.Extend(tip->GetAncestor(tip->nFinalizedHeight - 1), 5);
    BOOST_REQUIRE(candidate);
    const unsigned int flags = candidate->nFlags;
    const uint256 invalidTrust = nBestInvalidTrust;
    mapArgs["-maxreorgdepth"] = "0";
    CTxDB txdb;
    BOOST_REQUIRE(txdb.WriteBlockIndex(CDiskBlockIndex(candidate)));
    persisted.push_back(candidate->GetBlockHash());

    CBlock block;
    bool permanent = true, policy = false;
    CBlockFailReason reason;
    BOOST_CHECK(!block.SetBestChain(txdb, candidate, &permanent, &reason, &policy));
    BOOST_CHECK(!permanent);
    BOOST_CHECK(policy);
    BOOST_CHECK(!txdb.IsTxnActive());
    BOOST_CHECK(pindexBest == tip);
    BOOST_CHECK(nBestInvalidTrust == invalidTrust);
    BOOST_CHECK_EQUAL(candidate->nFlags, flags);
    BOOST_CHECK(!candidate->IsInvalid());
    BOOST_CHECK(!txdb.ReadBlockFailReason(candidate->GetBlockHash(), reason));
    W10TestTxDB reopened;
    CDiskBlockIndex disk;
    BOOST_REQUIRE(reopened.Read(std::make_pair(std::string("blockindex"), candidate->GetBlockHash()), disk));
    BOOST_CHECK_EQUAL(disk.nFlags, flags);
    BOOST_CHECK(!disk.IsInvalid());
}

BOOST_AUTO_TEST_CASE(v3_finality_policy_exempts_sync_import_and_reindex)
{
    LOCK(cs_main);
    CBlockIndex* tip = Tip(FORK_HEIGHT_EPOCH_STATE_V3 + 10);
    tip->nFinalizedHeight = tip->nHeight - 2;
    CBlockIndex* candidate = chain.Extend(tip->GetAncestor(tip->nFinalizedHeight - 1), 5);
    BOOST_REQUIRE(candidate);
    BOOST_CHECK(!AllowReorgByFinalityPolicy(tip, candidate));
    fImporting = true;
    BOOST_CHECK(AllowReorgByFinalityPolicy(tip, candidate));
    fImporting = false;
    fReindex = true;
    BOOST_CHECK(AllowReorgByFinalityPolicy(tip, candidate));
    fReindex = false;
    nBestHeaderHeight = tip->nHeight + MAX_REORG_DEPTH + 1;
    BOOST_CHECK(AllowReorgByFinalityPolicy(tip, candidate));
    nBestHeaderHeight = -1;
    CBlockIndex* farAhead = chain.Extend(candidate, MAX_REORG_DEPTH + 1);
    BOOST_CHECK(AllowReorgByFinalityPolicy(tip, farAhead));
    fRegTest = false;
    BOOST_REQUIRE(IsInitialBlockDownload());
    BOOST_CHECK(AllowReorgByFinalityPolicy(tip, candidate));
    BOOST_CHECK(!candidate->IsInvalid());
}

BOOST_AUTO_TEST_SUITE_END()
