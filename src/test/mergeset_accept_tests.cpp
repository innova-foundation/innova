// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Mergeset fork: the mergeset is the DAGKNIGHT order delta without its anchor, the
// selected parent must be the primary parent, and a mergeset holds at most 64 blocks.

#include <boost/test/unit_test.hpp>

#include "../bignum.h"
#include "../dag.h"
#include "../main.h"
#include "../hooks.h"
#include "../key.h"
#include "../nullsend_v2008.h"

#include <string>
#include <vector>

extern bool fRegTest;
extern bool fTestNet;

BOOST_AUTO_TEST_SUITE(mergeset_accept_tests)

namespace {

struct Dag
{
    std::vector<uint256>      vHashes;
    std::vector<CBlockIndex*> vBlocks;
    CBlockIndex*              pOldBest;
    bool                      fOldRegTest;
    bool                      fOldTestNet;
    CBigNum                   bnOldLimit;

    Dag()
    {
        fOldRegTest = fRegTest;
        fOldTestNet = fTestNet;
        bnOldLimit = bnProofOfWorkLimit;
        pOldBest = pindexBest;
        fRegTest = true;
        fTestNet = false;
        bnProofOfWorkLimit = CBigNum(~uint256(0) >> 1);
        pindexBest = NULL;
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
    }

    static int BaseHeight()
    {
        return std::max(FORK_HEIGHT_EPOCH_STATE_V3, FORK_HEIGHT_DAGKNIGHT) + 4;
    }

    // A block on vParents[0] (or a base block) committing vParents, coloured as AddToBlockIndex does.
    CBlockIndex* Add(const std::vector<uint256>& vParents)
    {
        const size_t i = vBlocks.size();
        CBlockIndex* pprev = vParents.empty() ? NULL : mapBlockIndex[vParents[0]];

        CBlock block;
        block.nVersion = 1;
        block.hashPrevBlock = pprev ? pprev->GetBlockHash() : uint256(0);
        block.nTime = (unsigned int)(1700000000 + i);
        block.nBits = bnProofOfWorkLimit.GetCompact();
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

    CBlockIndex* On(CBlockIndex* p) { return Add(std::vector<uint256>(1, p->GetBlockHash())); }

    CBlockIndex* Merge(CBlockIndex* p, CBlockIndex* m)
    {
        std::vector<uint256> v(1, p->GetBlockHash());
        v.push_back(m->GetBlockHash());
        return Add(v);
    }

    CBlockIndex* Chain(CBlockIndex* p, int n)
    {
        for (int i = 0; i < n; i++)
            p = On(p);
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

BOOST_AUTO_TEST_CASE(mergeset_is_the_order_delta_without_its_anchor)
{
    Dag dag;
    CBlockIndex* c0 = dag.Add(std::vector<uint256>());
    CBlockIndex* c2 = dag.Chain(c0, 2);
    CBlockIndex* c5 = dag.Chain(c2, 3);
    CBlockIndex* s3 = dag.On(c2);
    CBlockIndex* s4 = dag.On(s3);
    CBlockIndex* b = dag.Merge(c5, s4);

    std::vector<std::pair<uint256, bool> > vSet;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(g_dagManager.GetDAGMergeSet(b->GetBlockHash(), vSet, strError), strError);
    BOOST_REQUIRE_EQUAL(vSet.size(), 2U);
    BOOST_CHECK(vSet[0].first == s3->GetBlockHash());
    BOOST_CHECK(vSet[1].first == s4->GetBlockHash());

    // A chain block merges nothing.
    BOOST_REQUIRE(g_dagManager.GetDAGMergeSet(c5->GetBlockHash(), vSet, strError));
    BOOST_CHECK(vSet.empty());
}

BOOST_AUTO_TEST_CASE(selected_parent_must_be_the_primary_parent)
{
    Dag dag;
    CBlockIndex* c0 = dag.Add(std::vector<uint256>());
    CBlockIndex* c2 = dag.Chain(c0, 2);
    CBlockIndex* c3 = dag.On(c2);
    CBlockIndex* s3 = dag.On(c2);
    CBlockIndex* c4 = dag.On(c3);
    CBlockIndex* m4 = dag.Merge(c3, s3);
    BOOST_REQUIRE(m4->nChainTrust > c4->nChainTrust);

    std::string strError;
    BOOST_CHECK(g_dagManager.CheckMergesetParentSet(Hashes(m4, c4), c4->nHeight + 1, strError));
    BOOST_CHECK(!g_dagManager.CheckMergesetParentSet(Hashes(c4, m4), c4->nHeight + 1, strError));
    BOOST_CHECK(strError.find("primary parent") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(mergeset_above_the_bound_is_refused)
{
    Dag dag;
    CBlockIndex* c0 = dag.Add(std::vector<uint256>());
    CBlockIndex* fork = dag.Chain(c0, 4);
    // The anchor sits at fork + 65, so the depth floor keeps every block above fork.
    CBlockIndex* tip = dag.Chain(fork, MERGESET_MAX_BLOCKS);
    CBlockIndex* branch = dag.Chain(fork, MERGESET_MAX_BLOCKS - 1);
    CBlockIndex* side = dag.On(fork);

    std::vector<uint256> vExact = Hashes(tip, branch);
    vExact.push_back(side->GetBlockHash());
    std::vector<uint256> vOver = vExact;
    vOver.push_back(dag.On(side)->GetBlockHash());

    std::string strError;
    BOOST_CHECK_MESSAGE(g_dagManager.CheckMergesetParentSet(vExact, tip->nHeight + 1, strError), strError);
    BOOST_CHECK(!g_dagManager.CheckMergesetParentSet(vOver, tip->nHeight + 1, strError));
    BOOST_CHECK(strError.find("limit") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(mergeset_retarget_smoothing)
{
    CBigNum bnLimit(~uint256(0) >> 20);
    CBigNum bnPrev(~uint256(0) >> 24);
    const unsigned int nBits = bnPrev.GetCompact();
    BOOST_CHECK_EQUAL(ComputeRetargetedBits(nBits, 300, 1, 300, true, bnLimit, 900), nBits);
    CBigNum bnFast, bnSlow;
    bnFast.SetCompact(ComputeRetargetedBits(nBits, 600, 1, 300, true, bnLimit));
    bnSlow.SetCompact(ComputeRetargetedBits(nBits, 600, 1, 300, true, bnLimit, 900));
    BOOST_CHECK(bnSlow > bnPrev && bnSlow < bnFast);
}

namespace {
CTransaction SpendTx(unsigned int n)
{
    CTransaction tx;
    tx.vin.push_back(CTxIn(COutPoint(uint256(n + 1), 0)));
    tx.vout.push_back(CTxOut(1000 + n, CScript() << OP_TRUE));
    return tx;
}

struct WorkHeightGuard
{
    bool fOldRegTest;
    int nOldWork;
    WorkHeightGuard() : fOldRegTest(fRegTest), nOldWork(nRegtestDAGWorkHeight)
    {
        fRegTest = true;
        if (!hooks) hooks = InitHook();
    }
    ~WorkHeightGuard() { fRegTest = fOldRegTest; nRegtestDAGWorkHeight = nOldWork; }
};
} // namespace

// D1: a duplicate of a tx already taken costs its full size below F and 32 bytes from F.
BOOST_AUTO_TEST_CASE(merged_duplicate_charge_from_the_work_fork)
{
    WorkHeightGuard guard;
    const int nHeight = 5000;
    const CTransaction tx = SpendTx(7);
    std::set<uint256> setSeen;
    setSeen.insert(tx.GetHash());
    const uint64_t nSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    bool fAccepted = true;

    nRegtestDAGWorkHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
    BOOST_CHECK_EQUAL(TestMergedTxExaminedBytes(tx, nHeight, setSeen, fAccepted), nSize);
    BOOST_CHECK(!fAccepted);

    nRegtestDAGWorkHeight = nHeight;
    BOOST_CHECK_EQUAL(TestMergedTxExaminedBytes(tx, nHeight, setSeen, fAccepted), 32U);
    BOOST_CHECK(!fAccepted);

    // A new tx is still charged its size.
    const CTransaction fresh = SpendTx(8);
    BOOST_CHECK_EQUAL(TestMergedTxExaminedBytes(fresh, nHeight, setSeen, fAccepted),
                      (uint64_t)::GetSerializeSize(fresh, SER_NETWORK, PROTOCOL_VERSION));
}

// D2: only skipped, not-yet-indexed, non-coinbase txs are re-offered, within the caps.
BOOST_AUTO_TEST_CASE(merged_skipped_txs_reoffer_set)
{
    std::vector<CTransaction> vtx;
    CTransaction coinbase;
    coinbase.vin.push_back(CTxIn());
    coinbase.vout.push_back(CTxOut(1, CScript() << OP_TRUE));
    vtx.push_back(coinbase);
    for (unsigned int i = 0; i < 6; i++)
        vtx.push_back(SpendTx(100 + i));

    std::set<uint256> setSkipped, setIndexed;
    setSkipped.insert(coinbase.GetHash());
    for (unsigned int i = 1; i <= 4; i++)
        setSkipped.insert(vtx[i].GetHash());
    setIndexed.insert(vtx[2].GetHash());
    const std::function<bool(const uint256&)> fIndexed =
        [&](const uint256& h) { return setIndexed.count(h) != 0; };

    std::vector<CTransaction> vOut;
    size_t nBytes = 0;
    SelectMergedReofferTxs(vtx, setSkipped, fIndexed, 256, nBytes, vOut);
    BOOST_REQUIRE_EQUAL(vOut.size(), 3U);
    BOOST_CHECK(vOut[0].GetHash() == vtx[1].GetHash());
    BOOST_CHECK(vOut[1].GetHash() == vtx[3].GetHash());
    BOOST_CHECK(vOut[2].GetHash() == vtx[4].GetHash());

    vOut.clear();
    nBytes = 0;
    SelectMergedReofferTxs(vtx, setSkipped, fIndexed, 2, nBytes, vOut);
    BOOST_CHECK_EQUAL(vOut.size(), 2U);

    vOut.clear();
    nBytes = MAX_BLOCK_SIZE - 1;
    SelectMergedReofferTxs(vtx, setSkipped, fIndexed, 256, nBytes, vOut);
    BOOST_CHECK(vOut.empty());
}

// D3: a rendezvous record carried by a merged tx enters the index on connect and leaves it
// on disconnect.
BOOST_AUTO_TEST_CASE(merged_tx_rendezvous_is_indexed)
{
    CKey key;
    key.MakeNewKey(true);
    const int64_t nSlot = 46711;
    const uint256 hashRound(0x6161);
    const unsigned int nTime = (unsigned int)(nSlot * MIX_RENDEZVOUS_SLOT_SECONDS);
    CMixRendezvousRecord record;
    BOOST_REQUIRE(SignMixRendezvous(key, nSlot, hashRound, record));
    CTransaction tx;
    tx.vout.push_back(CTxOut(0, BuildMixRendezvousScript(record)));
    std::vector<CTransaction> vAccepted(1, tx);

    CMixRendezvousIndex index;
    CMixRendezvousIndex* pSaved = g_pmixRendezvousIndex;
    g_pmixRendezvousIndex = &index;
    NoteMergedMixRendezvousTxs(std::vector<CTransaction>(), nTime, true);
    BOOST_CHECK_EQUAL(index.Size(), 0u);
    NoteMergedMixRendezvousTxs(vAccepted, nTime, true);
    BOOST_CHECK(index.Authorises(key.GetPubKey(), nSlot, hashRound));
    NoteMergedMixRendezvousTxs(vAccepted, nTime, false);
    BOOST_CHECK(!index.Authorises(key.GetPubKey(), nSlot, hashRound));
    g_pmixRendezvousIndex = pSaved;
}

// Disconnect undoes the IV5 pool as own txs (reverse), coinbase, merged (reverse), while connect
// applied coinbase, merged, own. Acceptance range-checks merged deltas from the parent pool
// without the coinbase, so every state the disconnect passes through was validated already.
BOOST_AUTO_TEST_CASE(iv5_pool_undo_order_only_visits_validated_states)
{
    struct
    {
        uint64_t x = 0x9e3779b97f4a7c15ULL;
        uint64_t rand64()
        {
            uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
            z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
            return z ^ (z >> 31);
        }
        uint32_t rand32() { return (uint32_t)rand64(); }
    } rng;
    int nBlocks = 0, nSkipped = 0;
    for (int iter = 0; iter < 20000; ++iter)
    {
        const int64_t nP0 = (int64_t)(rng.rand64() % (uint64_t)(50 * COIN));
        std::string strErr;

        // Acceptance: merged deltas from nP0 alone; out-of-range ones are skipped.
        std::vector<int64_t> vMerged;
        int64_t nAcc = nP0;
        for (int k = 0, n = (int)(rng.rand32() % 6); k < n; ++k)
        {
            const int64_t d = (int64_t)(rng.rand64() % (uint64_t)(40 * COIN)) - 25 * COIN;
            int64_t next = nAcc;
            if (!ApplyPrivacyVNextPoolDelta(next, d, strErr))
            {
                ++nSkipped;
                continue;
            }
            nAcc = next;
            vMerged.push_back(d);
        }

        // Connect: coinbase fee note, merged, own; a block failing any step is invalid.
        const int64_t c = (int64_t)(rng.rand64() % (uint64_t)(2 * COIN));
        std::vector<int64_t> vOwn;
        for (int k = 0, n = (int)(rng.rand32() % 6); k < n; ++k)
            vOwn.push_back((int64_t)(rng.rand64() % (uint64_t)(40 * COIN)) - 25 * COIN);
        int64_t nPool = nP0;
        bool fValid = ApplyPrivacyVNextPoolDelta(nPool, c, strErr);
        for (size_t k = 0; fValid && k < vMerged.size(); ++k)
            fValid = ApplyPrivacyVNextPoolDelta(nPool, vMerged[k], strErr);
        for (size_t k = 0; fValid && k < vOwn.size(); ++k)
            fValid = ApplyPrivacyVNextPoolDelta(nPool, vOwn[k], strErr);
        if (!fValid)
            continue;
        ++nBlocks;

        // DisconnectBlock's order.
        int64_t nUndo = nPool;
        for (size_t k = vOwn.size(); k-- > 0; )
            BOOST_REQUIRE(ApplyPrivacyVNextPoolDelta(nUndo, -vOwn[k], strErr));
        BOOST_REQUIRE(ApplyPrivacyVNextPoolDelta(nUndo, -c, strErr));
        BOOST_REQUIRE_EQUAL(nUndo, nAcc);
        for (size_t k = vMerged.size(); k-- > 0; )
            BOOST_REQUIRE(ApplyPrivacyVNextPoolDelta(nUndo, -vMerged[k], strErr));
        BOOST_REQUIRE_EQUAL(nUndo, nP0);

        // Exact reverse of connect reaches the same state.
        int64_t nRev = nPool;
        for (size_t k = vOwn.size(); k-- > 0; )
            BOOST_REQUIRE(ApplyPrivacyVNextPoolDelta(nRev, -vOwn[k], strErr));
        for (size_t k = vMerged.size(); k-- > 0; )
            BOOST_REQUIRE(ApplyPrivacyVNextPoolDelta(nRev, -vMerged[k], strErr));
        BOOST_REQUIRE(ApplyPrivacyVNextPoolDelta(nRev, -c, strErr));
        BOOST_REQUIRE_EQUAL(nRev, nP0);
    }
    BOOST_CHECK(nBlocks > 1000);
    BOOST_CHECK(nSkipped > 0);

    // Without the parent-only acceptance check, a merged release covered only by the
    // coinbase deposit would make the coinbase-first undo underflow.
    std::string strErr;
    int64_t nPool = 0;
    BOOST_CHECK(!ApplyPrivacyVNextPoolDelta(nPool, -1 * COIN, strErr));
}

BOOST_AUTO_TEST_SUITE_END()
