// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>

#ifndef WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "checkpoints.h"
#include "dag.h"
#include "init.h"
#include "main.h"
#include "net.h"
#include "txdb.h"
#include "util.h"
#include "version.h"
#include "wallet.h"
#include "walletdb.h"

#include <leveldb/cache.h>

#include <map>
#include <set>
#include <vector>

BOOST_AUTO_TEST_SUITE(sync_ibd_tests)

namespace {
struct Peer
{
    CNode node;
    Peer() : node(INVALID_SOCKET, CAddress(CService("203.0.113.9", 14530)), "", false) {}
};
}

BOOST_AUTO_TEST_CASE(peer_scan_does_not_expire_in_flight_entries)
{
    const int64_t nNow = GetTime();
    Peer peer;
    peer.node.nBestKnownHeight = 1000;
    peer.node.nLastHeightUpdate = nNow;
    const uint256 hash((uint64_t)0x1bd0001ull);
    peer.node.setBlocksInFlight.insert(hash);
    peer.node.mapBlockInFlightSince[hash] = nNow - 700;

    std::vector<CNode*> vPeers(1, &peer.node);
    int nFresh = -1;
    int64_t nLastRecv = 0;
    BOOST_CHECK(!ScanPeersForCatchup(vPeers, nNow, 10, nFresh, nLastRecv));
    BOOST_CHECK_EQUAL(nFresh, 1000);
    BOOST_CHECK_EQUAL(peer.node.setBlocksInFlight.count(hash), 1U);
    BOOST_CHECK_EQUAL(peer.node.mapBlockInFlightSince.count(hash), 1U);
}

BOOST_AUTO_TEST_CASE(a_live_request_to_a_peer_ahead_is_catchup)
{
    const int64_t nNow = GetTime();
    Peer peer;
    peer.node.nBestKnownHeight = 1000;
    const uint256 hash((uint64_t)0x1bd0002ull);
    peer.node.setBlocksInFlight.insert(hash);
    peer.node.mapBlockInFlightSince[hash] = nNow;
    peer.node.PublishRequestState();

    std::vector<CNode*> vPeers(1, &peer.node);
    int nFresh = -1;
    int64_t nLastRecv = 0;
    BOOST_CHECK(ScanPeersForCatchup(vPeers, nNow, 10, nFresh, nLastRecv));
    BOOST_CHECK(!ScanPeersForCatchup(vPeers, nNow, 999, nFresh, nLastRecv));
}

BOOST_AUTO_TEST_CASE(repeated_calls_give_the_same_answer)
{
    const bool f1 = IsInitialBlockDownload();
    const bool f2 = IsInitialBlockDownload();
    BOOST_CHECK_EQUAL(f1, f2);
}

BOOST_AUTO_TEST_CASE(a_send_drain_below_the_limit_wakes_the_handler)
{
    BOOST_CHECK(SendDrainUnblocksGetData(10000, 9999, 10000));
    BOOST_CHECK(!SendDrainUnblocksGetData(9000, 100, 10000));
    BOOST_CHECK(!SendDrainUnblocksGetData(20000, 10000, 10000));
}

BOOST_AUTO_TEST_CASE(ibd_commits_sync_per_batch_or_time_slice)
{
    BOOST_CHECK(IBDBatchShouldSync(false, 0, 0, 500, 10000));
    BOOST_CHECK(IBDBatchShouldSync(true, 0, 0, 0, 10000));
    BOOST_CHECK(!IBDBatchShouldSync(true, 0, 0, 500, 10000));
    BOOST_CHECK(!IBDBatchShouldSync(true, 498, 9999, 500, 10000));
    BOOST_CHECK(IBDBatchShouldSync(true, 499, 0, 500, 10000));
    BOOST_CHECK(IBDBatchShouldSync(true, 3, 10000, 500, 10000));
}

BOOST_AUTO_TEST_CASE(header_prechecks_run_without_the_index)
{
    BOOST_REQUIRE(pindexGenesisBlock != NULL);
    const CBlock genesis = pindexGenesisBlock->GetBlockHeader();
    std::vector<CBlock> vHeaders(2000, genesis);
    vHeaders[1].nBits = 0x01010000;
    std::vector<uint256> vHash;
    std::vector<char> vPowOk;

    const int64_t nStart = GetTimeMicros();
    PrecheckHeaders(vHeaders, vHash, vPowOk);
    const int64_t nElapsed = GetTimeMicros() - nStart;
    BOOST_TEST_MESSAGE("PrecheckHeaders: 2000 headers in " << nElapsed << " us");

    BOOST_REQUIRE_EQUAL(vHash.size(), 2000U);
    BOOST_REQUIRE_EQUAL(vPowOk.size(), 2000U);
    BOOST_CHECK(vHash[0] == genesis.GetHash());
    BOOST_CHECK(vHash[1] == vHeaders[1].GetHash());
    BOOST_CHECK_EQUAL(vPowOk[0] != 0, CheckProofOfWork(vHash[0], genesis.nBits));
    BOOST_CHECK(!vPowOk[1]);
}

namespace {
struct ToyChain
{
    std::vector<uint256> vHash;
    std::vector<CBlockIndex> vIndex;
    ToyChain() : vHash(10), vIndex(10)
    {
        // 0..5 main (5 is linked onward to 9 so it counts as main), 6..8 a side branch off 2, 9 the tip pad
        for (int i = 0; i < 10; i++)
        {
            vHash[i] = uint256((uint64_t)(0x5100 + i));
            vIndex[i].phashBlock = &vHash[i];
        }
        for (int i = 1; i <= 5; i++)
        {
            vIndex[i].pprev = &vIndex[i - 1];
            vIndex[i - 1].pnext = &vIndex[i];
            vIndex[i].nHeight = i;
        }
        vIndex[5].pnext = &vIndex[9];
        vIndex[9].pprev = &vIndex[5];
        vIndex[9].nHeight = 6;
        vIndex[6].pprev = &vIndex[2]; vIndex[6].nHeight = 3;
        vIndex[7].pprev = &vIndex[6]; vIndex[7].nHeight = 4;
        vIndex[8].pprev = &vIndex[7]; vIndex[8].nHeight = 5;
    }
    CBlockIndex* operator[](int i) { return &vIndex[i]; }
};
}

BOOST_AUTO_TEST_CASE(getheaders_serves_a_side_branch_from_the_fork)
{
    ToyChain c;
    std::vector<CBlockIndex*> vOut;
    std::set<uint256> setHave;

    setHave.insert(c.vHash[2]);
    BOOST_CHECK(CollectSideBranchHeaders(setHave, c[2], c[8], 2000, vOut));
    BOOST_REQUIRE_EQUAL(vOut.size(), 3U);
    BOOST_CHECK(vOut[0] == c[6] && vOut[1] == c[7] && vOut[2] == c[8]);

    setHave.clear();
    setHave.insert(c.vHash[0]);
    BOOST_CHECK(CollectSideBranchHeaders(setHave, c[0], c[8], 2000, vOut));
    BOOST_REQUIRE_EQUAL(vOut.size(), 5U);
    BOOST_CHECK(vOut[0] == c[1] && vOut[1] == c[2] && vOut[2] == c[6] && vOut[4] == c[8]);

    BOOST_CHECK(CollectSideBranchHeaders(setHave, c[0], c[8], 3, vOut));
    BOOST_REQUIRE_EQUAL(vOut.size(), 3U);
    BOOST_CHECK(vOut[2] == c[6]);

    setHave.clear();
    setHave.insert(c.vHash[6]);
    BOOST_CHECK(CollectSideBranchHeaders(setHave, c[2], c[8], 2000, vOut));
    BOOST_REQUIRE_EQUAL(vOut.size(), 2U);
    BOOST_CHECK(vOut[0] == c[7]);
}

BOOST_AUTO_TEST_CASE(getheaders_side_branch_stops_at_an_invalid_block)
{
    ToyChain c;
    std::vector<CBlockIndex*> vOut;
    std::set<uint256> setHave;
    setHave.insert(c.vHash[2]);
    c[7]->SetFailedValid();
    BOOST_CHECK(CollectSideBranchHeaders(setHave, c[2], c[8], 2000, vOut));
    BOOST_REQUIRE_EQUAL(vOut.size(), 1U);
    BOOST_CHECK(vOut[0] == c[6]);
}

BOOST_AUTO_TEST_CASE(getheaders_main_chain_stop_uses_the_main_chain_path)
{
    ToyChain c;
    std::vector<CBlockIndex*> vOut;
    std::set<uint256> setHave;
    setHave.insert(c.vHash[0]);
    BOOST_CHECK(!CollectSideBranchHeaders(setHave, c[0], c[4], 2000, vOut));
    BOOST_CHECK(vOut.empty());
}

BOOST_AUTO_TEST_CASE(a_bdb_write_fsyncs_the_pending_ibd_batch_first)
{
    mapArgs["-ibdbatchalways"] = "1";
    InitIBDBatching();
    BOOST_CHECK(!IBDBlockCommitSync());
    BOOST_CHECK(!IBDBatchPending());
    NoteUnsyncedIBDCommit();
    BOOST_CHECK(IBDBatchPending());
    {
        CWalletDB walletdb(pwalletMain->strWalletFile);
        BOOST_CHECK(walletdb.WriteName("ibd-batch-test", "x"));
    }
    BOOST_CHECK(!IBDBatchPending());
    NoteUnsyncedIBDCommit();
    FlushIBDBatch();
    BOOST_CHECK(!IBDBatchPending());
    mapArgs.erase("-ibdbatchalways");
    InitIBDBatching();
}

static DB_LSN LastCheckpointLsn()
{
    DB_TXN_STAT* pstat = NULL;
    BOOST_REQUIRE_EQUAL(bitdb.dbenv.txn_stat(&pstat, 0), 0);
    const DB_LSN lsn = pstat->st_last_ckp;
    free(pstat);
    return lsn;
}

BOOST_AUTO_TEST_CASE(a_wallet_write_does_not_checkpoint_on_every_close)
{
    bitdb.dbenv.txn_checkpoint(0, 0, 0);
    const DB_LSN before = LastCheckpointLsn();
    for (int i = 0; i < 3; i++)
    {
        CWalletDB walletdb(pwalletMain->strWalletFile);
        BOOST_CHECK(walletdb.WriteName("lazy-checkpoint-test", strprintf("%d", i)));
    }
    const DB_LSN after = LastCheckpointLsn();
    BOOST_CHECK_MESSAGE(before.file == after.file && before.offset == after.offset,
                        "closing a wallet handle forced a checkpoint");
    bitdb.dbenv.txn_checkpoint(0, 0, 0);
    const DB_LSN forced = LastCheckpointLsn();
    BOOST_CHECK(forced.file != after.file || forced.offset != after.offset);
}

static std::string strIBDFlushFailure;
static void RecordIBDFlushFailure(const std::string& s) { strIBDFlushFailure = s; }

// Restores the injected-failure globals and batching mode however a case exits.
struct CFlushFailureGuard
{
    void (*pPrev)(const std::string&);
    CFlushFailureGuard() : pPrev(pIBDFlushFailed)
    {
        pIBDFlushFailed = RecordIBDFlushFailure;
        strIBDFlushFailure.clear();
    }
    ~CFlushFailureGuard()
    {
        fBlockFileSyncFailForTest = false;
        fIBDFlushFailForTest = false;
        pIBDFlushFailed = pPrev;
        mapArgs.erase("-ibdbatchalways");
        InitIBDBatching();
        SyncBlockFiles();
        FlushIBDBatch();
    }
};

BOOST_AUTO_TEST_CASE(failed_ibd_flush_refuses_the_wallet_write)
{
    CFlushFailureGuard guard;
    mapArgs["-ibdbatchalways"] = "1";
    InitIBDBatching();
    NoteUnsyncedIBDCommit();
    fIBDFlushFailForTest = true;
    {
        CWalletDB walletdb(pwalletMain->strWalletFile);
        BOOST_CHECK(!walletdb.WriteName("ibd-flush-fail", "x"));
    }
    BOOST_CHECK(strIBDFlushFailure.find("sync failed") != std::string::npos);
    BOOST_CHECK(IBDBatchPending());
    BOOST_CHECK(!FlushIBDBatch());
    fIBDFlushFailForTest = false;
    BOOST_CHECK(FlushIBDBatch());
    BOOST_CHECK(!IBDBatchPending());
}

BOOST_AUTO_TEST_CASE(orphans_parked_long_ago_stop_counting_toward_the_cap)
{
    LOCK(cs_main);
    const std::map<uint256, COrphanBlock> savedBlocks = mapOrphanBlocks;
    const std::map<uint256, NodeId> savedByNode = mapOrphanBlocksByNode;
    mapOrphanBlocks.clear();
    mapOrphanBlocksByNode.clear();
    const int64_t nNow = 1000000;
    // Peer 7 holds 760 orphans, 700 of them parked two minutes ago; peer 8 holds one fresh one.
    for (int i = 0; i < 761; i++)
    {
        const uint256 hash((uint64_t)(0x0c0000 + i));
        mapOrphanBlocks[hash] = COrphanBlock(NULL, 100, uint256((uint64_t)0), i < 700 ? nNow - 120 : nNow - 5);
        mapOrphanBlocksByNode[hash] = (i == 760) ? (NodeId)8 : (NodeId)7;
    }
    BOOST_CHECK_EQUAL(OrphanCountTowardCap(7, 10, nNow), 10);
    BOOST_CHECK_EQUAL(OrphanCountTowardCap(7, 760, nNow), 60);
    BOOST_CHECK_EQUAL(OrphanCountTowardCap(7, 760, nNow - 100), 760);
    BOOST_CHECK_EQUAL(OrphanCountTowardCap(8, 750, nNow), 750);
    // The decay stops at the hard ceiling, so one peer cannot climb to the pool limit.
    BOOST_CHECK_EQUAL(OrphanPeerHardCeiling(DEFAULT_MAX_ORPHAN_BLOCKS), 1000);
    BOOST_CHECK_EQUAL(OrphanPeerHardCeiling(100), 750);
    BOOST_CHECK_EQUAL(OrphanCountTowardCap(7, 999, nNow), 299);
    BOOST_CHECK_EQUAL(OrphanCountTowardCap(7, 1000, nNow), 1000);
    mapOrphanBlocks = savedBlocks;
    mapOrphanBlocksByNode = savedByNode;
}

BOOST_AUTO_TEST_CASE(headers_forking_below_the_last_checkpoint_are_refused)
{
    BOOST_CHECK(HeaderForksBelowCheckpoint(1000, 5000, 4000));
    BOOST_CHECK(HeaderForksBelowCheckpoint(4000, 4000, 4000));
    BOOST_CHECK(!HeaderForksBelowCheckpoint(4001, 5000, 4000));
    BOOST_CHECK(!HeaderForksBelowCheckpoint(1000, 3999, 4000));
    BOOST_CHECK(!HeaderForksBelowCheckpoint(1, 5000, 0));
}

namespace {
// True when the handshake was accepted. A socketless peer raises fDisconnect on any send.
bool DeliverVersion(CNode& receiver, int nVersion)
{
    CNode scratch(INVALID_SOCKET, CAddress(CService("203.0.113.10", 14531)), "", false);
    scratch.PushMessage("version", nVersion, (uint64_t)NODE_NETWORK, GetTime(),
                        CAddress(CService("203.0.113.11", 14532)), CAddress(CService("203.0.113.10", 14531)),
                        (uint64_t)1, std::string("/test/"), 1);
    CSerializeData data;
    {
        LOCK(scratch.cs_vSend);
        BOOST_REQUIRE(!scratch.vSendMsg.empty());
        data = scratch.vSendMsg.back();
    }
    BOOST_REQUIRE(receiver.ReceiveMsgBytes(&data[0], (unsigned int)data.size()));
    LOCK(receiver.cs_vRecvMsg);
    ProcessMessages(&receiver);
    return receiver.fSuccessfullyConnected;
}
}

BOOST_AUTO_TEST_CASE(peers_below_52002_are_disconnected_at_any_height)
{
    BOOST_CHECK_EQUAL(MIN_PEER_PROTO_VERSION, 52002);
    {
        CNode node(INVALID_SOCKET, CAddress(CService("203.0.113.12", 14533)), "", false);
        node.nPingNonceSent = 1;
        BOOST_CHECK(!DeliverVersion(node, 52001));
        BOOST_CHECK(node.fDisconnect);
    }
    {
        CNode node(INVALID_SOCKET, CAddress(CService("203.0.113.13", 14534)), "", false);
        node.nPingNonceSent = 1;
        BOOST_CHECK(!DeliverVersion(node, 43950));
        BOOST_CHECK(node.fDisconnect);
    }
    {
        CNode node(INVALID_SOCKET, CAddress(CService("203.0.113.14", 14535)), "", false);
        node.nPingNonceSent = 1;
        BOOST_CHECK(DeliverVersion(node, 52002));
        BOOST_CHECK_EQUAL(node.nVersion, 52002);
    }
}

BOOST_AUTO_TEST_CASE(signature_skip_needs_the_checkpointed_chain)
{
    ToyChain c;
    for (int i = 0; i < 10; i++)
        c[i]->BuildSkip();
    Checkpoints::MapCheckpoints cps;
    cps[0] = c.vHash[0];
    cps[2] = c.vHash[2];
    cps[4] = c.vHash[4];
    std::map<uint256, CBlockIndex*> mapIndex;
    for (int i = 0; i < 4; i++)
        mapIndex[c.vHash[i]] = c[i];

    // Last checkpoint not indexed yet: only up to the highest indexed one, on its ancestry.
    BOOST_CHECK(Checkpoints::IsCheckpointedAncestor(cps, mapIndex, c[1]));
    BOOST_CHECK(Checkpoints::IsCheckpointedAncestor(cps, mapIndex, c[2]));
    BOOST_CHECK(!Checkpoints::IsCheckpointedAncestor(cps, mapIndex, c[3]));
    BOOST_CHECK(!Checkpoints::IsCheckpointedAncestor(cps, mapIndex, c[6]));
    CBlockIndex fork1;
    fork1.nHeight = 1;
    fork1.pprev = c[0];
    BOOST_CHECK(!Checkpoints::IsCheckpointedAncestor(cps, mapIndex, &fork1));
    Checkpoints::MapCheckpoints cpsBad = cps;
    cpsBad[2] = uint256((uint64_t)0xbad);
    BOOST_CHECK(Checkpoints::IsCheckpointedAncestor(cpsBad, mapIndex, c[0]));
    BOOST_CHECK(!Checkpoints::IsCheckpointedAncestor(cpsBad, mapIndex, c[1]));
    BOOST_CHECK(!Checkpoints::IsCheckpointedAncestor(Checkpoints::MapCheckpoints(), mapIndex, c[0]));

    // Indexed: ancestry of the last checkpoint only.
    mapIndex[c.vHash[4]] = c[4];
    BOOST_CHECK(Checkpoints::IsCheckpointedAncestor(cps, mapIndex, c[3]));
    BOOST_CHECK(Checkpoints::IsCheckpointedAncestor(cps, mapIndex, c[4]));
    BOOST_CHECK(!Checkpoints::IsCheckpointedAncestor(cps, mapIndex, c[6]));
    BOOST_CHECK(!Checkpoints::IsCheckpointedAncestor(cps, mapIndex, c[7]));

    // Never above the last checkpoint.
    BOOST_CHECK(!Checkpoints::IsCheckpointedAncestor(cps, mapIndex, c[5]));
    BOOST_CHECK(!Checkpoints::IsCheckpointedAncestor(cps, mapIndex, NULL));
}

BOOST_AUTO_TEST_CASE(memory_defaults_follow_the_synced_marker)
{
    const int64_t nNow = 2000000000;
    BOOST_CHECK(!OpensSynced(0, nNow));
    BOOST_CHECK(OpensSynced(nNow - 3600, nNow));
    BOOST_CHECK(!OpensSynced(nNow - 2 * 24 * 3600, nNow));
    BOOST_CHECK_EQUAL(DefaultDbCacheMB(false), 300);
    BOOST_CHECK_EQUAL(DefaultDbCacheMB(true), 64);
}

namespace {
void DeleteNothing(const leveldb::Slice&, void*) {}
}

BOOST_AUTO_TEST_CASE(leveldb_cache_shrinks_in_place)
{
    leveldb::Cache* cache = leveldb::NewLRUCache(16 * 1000);
    static int nValue = 0;
    for (int i = 0; i < 1000; i++)
    {
        const std::string key = strprintf("k%d", i);
        cache->Release(cache->Insert(key, &nValue, 10, DeleteNothing));
    }
    int nBefore = 0;
    for (int i = 0; i < 1000; i++)
    {
        leveldb::Cache::Handle* h = cache->Lookup(strprintf("k%d", i));
        if (h) { nBefore++; cache->Release(h); }
    }
    cache->SetCapacity(16 * 10);
    int nAfter = 0;
    for (int i = 0; i < 1000; i++)
    {
        leveldb::Cache::Handle* h = cache->Lookup(strprintf("k%d", i));
        if (h) { nAfter++; cache->Release(h); }
    }
    BOOST_CHECK_EQUAL(nBefore, 1000);
    BOOST_CHECK(nAfter <= 16 * 1 + 16);
    delete cache;
}

static std::vector<uint256> FetchRun(uint64_t nFirst, size_t n)
{
    std::vector<uint256> v;
    for (size_t i = 0; i < n; i++)
        v.push_back(uint256(nFirst + i));
    return v;
}

BOOST_AUTO_TEST_CASE(header_fetch_run_appends_at_the_tail_and_replaces_from_the_index)
{
    std::vector<uint256> vQueue;
    size_t nNext = 0;
    int nTail = -1;
    const std::vector<uint256> vFirst = FetchRun(0x5f0001ull, 2000);
    BOOST_CHECK(MergeHeaderFetchRun(vQueue, nNext, nTail, uint256((uint64_t)7), true, vFirst, 2100));
    BOOST_CHECK_EQUAL(vQueue.size(), 2000u);
    BOOST_CHECK_EQUAL(nTail, 2100);

    // Linked at the tail: appended, the cursor kept.
    nNext = 10;
    const std::vector<uint256> vNext = FetchRun(0x6f0001ull, 500);
    BOOST_CHECK(MergeHeaderFetchRun(vQueue, nNext, nTail, vFirst.back(), false, vNext, 2600));
    BOOST_CHECK_EQUAL(vQueue.size(), 2500u);
    BOOST_CHECK_EQUAL(nNext, 10u);
    BOOST_CHECK(vQueue.back() == vNext.back());
    BOOST_CHECK_EQUAL(nTail, 2600);

    // Neither linked nor rooted in the index while entries remain: refused, queue unchanged.
    const std::vector<uint256> vLoose = FetchRun(0x7f0001ull, 5);
    BOOST_CHECK(!MergeHeaderFetchRun(vQueue, nNext, nTail, uint256((uint64_t)9), false, vLoose, 3000));
    BOOST_CHECK_EQUAL(vQueue.size(), 2500u);
    BOOST_CHECK_EQUAL(nTail, 2600);

    // Rooted in the index: the peer's current chain replaces the queue.
    BOOST_CHECK(MergeHeaderFetchRun(vQueue, nNext, nTail, uint256((uint64_t)9), true, vLoose, 3000));
    BOOST_CHECK_EQUAL(vQueue.size(), 5u);
    BOOST_CHECK_EQUAL(nNext, 0u);
    BOOST_CHECK_EQUAL(nTail, 3000);

    // A shorter run from the index, such as a side branch, leaves the queue in place.
    const std::vector<uint256> vSide = FetchRun(0x8f0001ull, 3);
    BOOST_CHECK(!MergeHeaderFetchRun(vQueue, nNext, nTail, uint256((uint64_t)13), true, vSide, 2990));
    BOOST_CHECK_EQUAL(vQueue.size(), 5u);
    BOOST_CHECK_EQUAL(nTail, 3000);

    // A drained queue takes any run.
    nNext = vQueue.size();
    BOOST_CHECK(MergeHeaderFetchRun(vQueue, nNext, nTail, uint256((uint64_t)11), false, vFirst, 5000));
    BOOST_CHECK_EQUAL(vQueue.size(), 2000u);
    BOOST_CHECK_EQUAL(nNext, 0u);
}

BOOST_AUTO_TEST_CASE(header_fetch_queue_is_bounded_and_compacted)
{
    std::vector<uint256> vQueue = FetchRun(0x100001ull, 2000);
    size_t nNext = 0;
    int nTail = 2000;
    // A run that would put more than the cap ahead of the cursor is refused.
    const std::vector<uint256> vMore = FetchRun(0x200001ull, 2000);
    BOOST_CHECK(MergeHeaderFetchRun(vQueue, nNext, nTail, vQueue.back(), false, vMore, 4000));
    const std::vector<uint256> vOver = FetchRun(0x300001ull, 2000);
    BOOST_CHECK(!MergeHeaderFetchRun(vQueue, nNext, nTail, vQueue.back(), false, vOver, 6000));
    BOOST_CHECK_EQUAL(vQueue.size(), 4000u);

    // Held entries before the cursor are dropped once past the compaction mark.
    nNext = 3000;
    const uint256 hashAtCursor = vQueue[nNext];
    BOOST_CHECK(MergeHeaderFetchRun(vQueue, nNext, nTail, vQueue.back(), false, vOver, 6000));
    BOOST_CHECK_EQUAL(nNext, 0u);
    BOOST_CHECK(vQueue.front() == hashAtCursor);
    BOOST_CHECK_EQUAL(vQueue.size(), 3000u);
    BOOST_CHECK_EQUAL(nTail, 6000);
}

BOOST_AUTO_TEST_CASE(header_fetch_extends_below_the_refill_mark_while_the_peer_is_ahead)
{
    const int64_t nNow = 1000000;
    BOOST_CHECK(ShouldExtendHeaderFetch(2000, 1500, 2000, 9000, false, nNow - 5, nNow));
    BOOST_CHECK(!ShouldExtendHeaderFetch(2000, 100, 2000, 9000, false, nNow - 5, nNow));
    BOOST_CHECK(!ShouldExtendHeaderFetch(2000, 1500, 2000, 2000, false, nNow - 5, nNow));
    BOOST_CHECK(!ShouldExtendHeaderFetch(2000, 1500, 2000, 9000, true, nNow - 5, nNow));
    BOOST_CHECK(!ShouldExtendHeaderFetch(0, 0, -1, 9000, false, nNow - 5, nNow));
    // At most once a second, drained or not.
    BOOST_CHECK(!ShouldExtendHeaderFetch(2000, 2000, 2000, 9000, false, nNow, nNow));
    BOOST_CHECK(ShouldExtendHeaderFetch(2000, 2000, 2000, 9000, false, nNow - 1, nNow));
}

BOOST_AUTO_TEST_CASE(getblocks_is_the_fallback_only_after_an_unanswered_getheaders)
{
    const int64_t nNow = 1000000;
    BOOST_CHECK(!HeadersRequestUnanswered(false, nNow - 100, nNow));
    BOOST_CHECK(!HeadersRequestUnanswered(true, nNow - HEADERS_REPLY_WAIT, nNow));
    BOOST_CHECK(HeadersRequestUnanswered(true, nNow - HEADERS_REPLY_WAIT - 1, nNow));
    BOOST_CHECK(HeadersRequestOpen(true, nNow - HEADERS_REPLY_WAIT, nNow));
    BOOST_CHECK(!HeadersRequestOpen(true, nNow - HEADERS_REPLY_WAIT - 1, nNow));
    BOOST_CHECK(!HeadersRequestOpen(false, nNow, nNow));
}

BOOST_AUTO_TEST_CASE(expired_requests_release_only_this_peers_ask_record)
{
    const int64_t nNow = GetTime();
    Peer peer;
    const uint256 hashOwn((uint64_t)0x5e0001ull);
    const uint256 hashRetaken((uint64_t)0x5e0002ull);
    const uint256 hashFresh((uint64_t)0x5e0003ull);
    const uint256 hashOther((uint64_t)0x5e0004ull);
    const int64_t nOld = nNow - 100;
    peer.node.setBlocksInFlight.insert(hashOwn);
    peer.node.mapBlockInFlightSince[hashOwn] = nOld;
    peer.node.setBlocksInFlight.insert(hashRetaken);
    peer.node.mapBlockInFlightSince[hashRetaken] = nOld;
    peer.node.setBlocksInFlight.insert(hashFresh);
    peer.node.mapBlockInFlightSince[hashFresh] = nNow;
    {
        LOCK(cs_mapAlreadyAskedFor);
        mapAlreadyAskedFor[CInv(MSG_BLOCK, hashOwn)] = nOld * 1000000;
        // Asked again by another peer after this one.
        mapAlreadyAskedFor[CInv(MSG_BLOCK, hashRetaken)] = (nNow - 2) * 1000000;
        mapAlreadyAskedFor[CInv(MSG_BLOCK, hashFresh)] = nNow * 1000000;
        mapAlreadyAskedFor[CInv(MSG_BLOCK, hashOther)] = nOld * 1000000;
    }
    peer.node.ExpireBlockInFlight(nNow, 15);
    BOOST_CHECK_EQUAL(peer.node.vExpiredBlockRequests.size(), 2u);
    BOOST_CHECK(peer.node.setBlocksInFlight.count(hashFresh));
    ReleaseExpiredBlockRequests(&peer.node);
    BOOST_CHECK(peer.node.vExpiredBlockRequests.empty());
    {
        LOCK(cs_mapAlreadyAskedFor);
        BOOST_CHECK(!mapAlreadyAskedFor.count(CInv(MSG_BLOCK, hashOwn)));
        BOOST_CHECK(mapAlreadyAskedFor.count(CInv(MSG_BLOCK, hashRetaken)));
        BOOST_CHECK(mapAlreadyAskedFor.count(CInv(MSG_BLOCK, hashFresh)));
        // Another peer's stale record is not this peer's to clear.
        BOOST_CHECK(mapAlreadyAskedFor.count(CInv(MSG_BLOCK, hashOther)));
        mapAlreadyAskedFor.erase(CInv(MSG_BLOCK, hashRetaken));
        mapAlreadyAskedFor.erase(CInv(MSG_BLOCK, hashFresh));
        mapAlreadyAskedFor.erase(CInv(MSG_BLOCK, hashOther));
    }
}

BOOST_AUTO_TEST_CASE(stale_block_ask_records_are_pruned_and_fresh_ones_kept)
{
    const int64_t nNowUs = GetTime() * 1000000;
    const int64_t nTimeoutUs = CNode::BlockInFlightTimeout() * 1000000;
    const CInv invOld(MSG_BLOCK, uint256((uint64_t)0x5d0001ull));
    const CInv invFresh(MSG_BLOCK, uint256((uint64_t)0x5d0002ull));
    const CInv invLater(MSG_BLOCK, uint256((uint64_t)0x5d0003ull));
    const CInv invTx(MSG_TX, uint256((uint64_t)0x5d0004ull));
    const CInv invFar(MSG_BLOCK, uint256((uint64_t)0x5d0005ull));
    {
        LOCK(cs_mapAlreadyAskedFor);
        mapAlreadyAskedFor[invOld] = nNowUs - nTimeoutUs - 1000000;
        mapAlreadyAskedFor[invFresh] = nNowUs - 1000000;
        mapAlreadyAskedFor[invLater] = nNowUs + 5 * 1000000;
        mapAlreadyAskedFor[invFar] = nNowUs + nTimeoutUs + 1000000;
        mapAlreadyAskedFor[invTx] = nNowUs - nTimeoutUs - 1000000;
    }
    PruneStaleBlockAskRecords(nNowUs);
    LOCK(cs_mapAlreadyAskedFor);
    BOOST_CHECK(!mapAlreadyAskedFor.count(invOld));
    BOOST_CHECK(mapAlreadyAskedFor.count(invFresh));
    BOOST_CHECK(mapAlreadyAskedFor.count(invLater));
    BOOST_CHECK(!mapAlreadyAskedFor.count(invFar));
    BOOST_CHECK(mapAlreadyAskedFor.count(invTx));
    mapAlreadyAskedFor.erase(invFresh);
    mapAlreadyAskedFor.erase(invLater);
    mapAlreadyAskedFor.erase(invTx);
}

BOOST_AUTO_TEST_CASE(peer_stats_do_not_expire_in_flight_requests)
{
    Peer peer;
    const uint256 hash((uint64_t)0x5d0011ull);
    peer.node.setBlocksInFlight.insert(hash);
    peer.node.mapBlockInFlightSince[hash] = GetTime() - 1000;
    CNodeStats stats;
    peer.node.copyStats(stats);
    BOOST_CHECK_EQUAL(stats.nBlocksInFlight, 1);
    BOOST_CHECK(peer.node.vExpiredBlockRequests.empty());
    BOOST_CHECK(peer.node.setBlocksInFlight.count(hash));
}

BOOST_AUTO_TEST_CASE(sync_round_starts_below_half_a_window_with_the_peer_ahead)
{
    const int64_t nNow = 1000000;
    BOOST_CHECK(ShouldStartSyncRound(0, 50000, 10000, 0, 0, nNow));
    BOOST_CHECK(ShouldStartSyncRound(SYNC_ROUND_LOW_WATER - 1, 50000, 10000, 0, 0, nNow));
    BOOST_CHECK(!ShouldStartSyncRound(SYNC_ROUND_LOW_WATER, 50000, 10000, 0, 0, nNow));
    BOOST_CHECK(!ShouldStartSyncRound(MAX_BLOCKS_IN_FLIGHT_PER_PEER, 50000, 10000, 0, 0, nNow));
    BOOST_CHECK_EQUAL(SYNC_ROUND_LOW_WATER, MAX_BLOCKS_IN_FLIGHT_PER_PEER / 2);
}

BOOST_AUTO_TEST_CASE(sync_round_not_started_when_pending_requests_cover_the_gap)
{
    const int64_t nNow = 1000000;
    BOOST_CHECK(!ShouldStartSyncRound(0, 10000, 10000, 0, 0, nNow));
    BOOST_CHECK(!ShouldStartSyncRound(0, 9000, 10000, 0, 0, nNow));
    BOOST_CHECK(!ShouldStartSyncRound(0, 10000 + SYNC_ROUND_MARGIN, 10000, 0, 0, nNow));
    BOOST_CHECK(ShouldStartSyncRound(0, 10001 + SYNC_ROUND_MARGIN, 10000, 0, 0, nNow));
    BOOST_CHECK(!ShouldStartSyncRound(20, 10020 + SYNC_ROUND_MARGIN, 10000, 0, 0, nNow));
    BOOST_CHECK(ShouldStartSyncRound(20, 10021 + SYNC_ROUND_MARGIN, 10000, 0, 0, nNow));
}

BOOST_AUTO_TEST_CASE(sync_round_interval_doubles_while_the_height_stands_still)
{
    BOOST_CHECK_EQUAL(SyncRoundInterval(0), SYNC_ROUND_INTERVAL);
    BOOST_CHECK_EQUAL(SyncRoundInterval(1), 2 * SYNC_ROUND_INTERVAL);
    BOOST_CHECK_EQUAL(SyncRoundInterval(2), 4 * SYNC_ROUND_INTERVAL);
    BOOST_CHECK_EQUAL(SyncRoundInterval(5), SYNC_ROUND_INTERVAL_MAX);
    BOOST_CHECK_EQUAL(SyncRoundInterval(1000), SYNC_ROUND_INTERVAL_MAX);
    BOOST_CHECK_EQUAL(SyncRoundInterval(-1), SYNC_ROUND_INTERVAL);
    for (int i = 0; i < 20; i++)
        BOOST_CHECK(SyncRoundInterval(i) <= SyncRoundInterval(i + 1));

    const int64_t nLast = 1000000;
    BOOST_CHECK(!ShouldStartSyncRound(0, 50000, 10000, nLast, 0, nLast + SYNC_ROUND_INTERVAL - 1));
    BOOST_CHECK(ShouldStartSyncRound(0, 50000, 10000, nLast, 0, nLast + SYNC_ROUND_INTERVAL));
    BOOST_CHECK(!ShouldStartSyncRound(0, 50000, 10000, nLast, 3, nLast + SYNC_ROUND_INTERVAL));
    BOOST_CHECK(ShouldStartSyncRound(0, 50000, 10000, nLast, 3, nLast + SyncRoundInterval(3)));
    BOOST_CHECK(!ShouldStartSyncRound(0, 50000, 10000, nLast, 16, nLast + SYNC_ROUND_INTERVAL_MAX - 1));
    BOOST_CHECK(ShouldStartSyncRound(0, 50000, 10000, nLast, 16, nLast + SYNC_ROUND_INTERVAL_MAX));
}

BOOST_AUTO_TEST_CASE(a_synced_index_commit_syncs_block_files_first)
{
    CFlushFailureGuard guard;
    unsigned int nFile = 0;
    FILE* file = AppendBlockFile(nFile);
    BOOST_REQUIRE(file != NULL);
    fclose(file);
    BOOST_REQUIRE(SyncBlockFiles());
    BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 0U);

    // An unsynced commit leaves the file pending; a synced one clears it.
    NoteBlockFileWrite(nFile, false);
    {
        CTxDB txdb;
        BOOST_REQUIRE(txdb.TxnBegin());
        BOOST_CHECK(txdb.TxnCommit(false));
        BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 1U);
        BOOST_REQUIRE(txdb.TxnBegin());
        BOOST_CHECK(txdb.TxnCommit(true));
        BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 0U);
    }

    // A committed write of the same file clears it too.
    NoteBlockFileWrite(nFile, false);
    NoteBlockFileWrite(nFile, true);
    BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 0U);

    // A block file that cannot be synced refuses the synced commit.
    NoteBlockFileWrite(nFile, false);
    fBlockFileSyncFailForTest = true;
    {
        CTxDB txdb;
        BOOST_REQUIRE(txdb.TxnBegin());
        BOOST_CHECK(!txdb.TxnCommit(true));
        BOOST_CHECK(txdb.TxnBegin());
        BOOST_CHECK(txdb.TxnAbort());
    }
    BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 1U);
    fBlockFileSyncFailForTest = false;
    BOOST_CHECK(SyncBlockFiles());
    BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 0U);
}

BOOST_AUTO_TEST_CASE(the_ibd_flush_syncs_block_files_before_the_index)
{
    CFlushFailureGuard guard;
    mapArgs["-ibdbatchalways"] = "1";
    InitIBDBatching();

    unsigned int nFile = 0;
    FILE* file = AppendBlockFile(nFile);
    BOOST_REQUIRE(file != NULL);
    fclose(file);
    NoteBlockFileWrite(nFile, false);
    NoteUnsyncedIBDCommit();

    fBlockFileSyncFailForTest = true;
    BOOST_CHECK(!FlushIBDBatch());
    BOOST_CHECK(strIBDFlushFailure.find("block file sync failed") != std::string::npos);
    BOOST_CHECK(IBDBatchPending());
    BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 1U);

    fBlockFileSyncFailForTest = false;
    BOOST_CHECK(FlushIBDBatch());
    BOOST_CHECK(!IBDBatchPending());
    BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 0U);
}

// A wallet write goes through when a block file cannot be synced; the index stays pending.
BOOST_AUTO_TEST_CASE(a_wallet_write_does_not_depend_on_block_file_sync)
{
    CFlushFailureGuard guard;
    mapArgs["-ibdbatchalways"] = "1";
    InitIBDBatching();
    unsigned int nFile = 0;
    FILE* file = AppendBlockFile(nFile);
    BOOST_REQUIRE(file != NULL);
    fclose(file);
    NoteBlockFileWrite(nFile, false);
    NoteUnsyncedIBDCommit();
    fBlockFileSyncFailForTest = true;
    {
        CWalletDB walletdb(pwalletMain->strWalletFile);
        BOOST_CHECK(walletdb.WriteName("ibd-block-sync-fail", "x"));
    }
    BOOST_CHECK(strIBDFlushFailure.empty());
    BOOST_CHECK(IBDBatchPending());
    BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 1U);
    fBlockFileSyncFailForTest = false;
    BOOST_CHECK(FlushIBDBatch());
    BOOST_CHECK(!IBDBatchPending());
    BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 0U);
}

// While a synced index write holds the block-file lock, a block write waits for it.
BOOST_AUTO_TEST_CASE(a_block_write_waits_for_a_synced_index_write)
{
    unsigned int nFile = 0;
    FILE* file = AppendBlockFile(nFile);
    BOOST_REQUIRE(file != NULL);
    fclose(file);
    BOOST_REQUIRE(SyncBlockFiles());
    std::atomic<bool> fNoted(false);
    std::thread writer;
    {
        LOCK(BlockFilesUnsyncedLock());
        writer = std::thread([&]() { NoteBlockFileWrite(nFile, false); fNoted = true; });
        MilliSleep(100);
        BOOST_CHECK(!fNoted);
    }
    writer.join();
    BOOST_CHECK(fNoted);
    BOOST_CHECK_EQUAL(BlockFilesUnsynced(), 1U);
    BOOST_CHECK(SyncBlockFiles());
}

BOOST_AUTO_TEST_CASE(sync_round_backs_off_per_peer_without_deliveries)
{
    BOOST_CHECK_EQUAL(NextSyncRoundIdle(0, false, true), 0);
    BOOST_CHECK_EQUAL(NextSyncRoundIdle(3, false, true), 0);
    // Our height moved but this peer delivered nothing: idle.
    BOOST_CHECK_EQUAL(NextSyncRoundIdle(0, false, false), 1);
    BOOST_CHECK_EQUAL(NextSyncRoundIdle(0, true, true), 1);
    BOOST_CHECK_EQUAL(NextSyncRoundIdle(16, false, false), 16);
}

BOOST_AUTO_TEST_CASE(sync_round_claimed_height_dropped_once_rounds_are_idle)
{
    BOOST_CHECK_EQUAL(SyncRoundPeerHeight(1000, 2000000000, 0, false), 2000000000);
    BOOST_CHECK_EQUAL(SyncRoundPeerHeight(1000, 2000000000, SYNC_ROUND_CLAIM_IDLE - 1, false), 2000000000);
    BOOST_CHECK_EQUAL(SyncRoundPeerHeight(1000, 2000000000, SYNC_ROUND_CLAIM_IDLE, false), 1000);
    // A peer still delivering keeps its claim.
    BOOST_CHECK_EQUAL(SyncRoundPeerHeight(1000, 3000, SYNC_ROUND_CLAIM_IDLE, true), 3000);
    BOOST_CHECK_EQUAL(SyncRoundPeerHeight(5000, 1000, 0, false), 5000);
}

BOOST_AUTO_TEST_CASE(threads_still_running_are_named)
{
    int vnSaved[THREAD_MAX];
    for (int n = 0; n < THREAD_MAX; n++) { vnSaved[n] = vnThreadsRunning[n]; vnThreadsRunning[n] = 0; }
    BOOST_CHECK(ThreadsStillRunning().empty());
    vnThreadsRunning[THREAD_MESSAGEHANDLER] = 2;
    vnThreadsRunning[THREAD_RPCHANDLER] = 1;
    BOOST_CHECK_EQUAL(ThreadsStillRunning(), "ThreadMessageHandler x2, ThreadsRPCServer");
    for (int n = 0; n < THREAD_MAX; n++) vnThreadsRunning[n] = 0;
    for (int n = 0; n < THREAD_MAX; n++)
    {
        vnThreadsRunning[n] = 1;
        BOOST_CHECK(!ThreadsStillRunning().empty());
        BOOST_CHECK(ThreadsStillRunning().find(',') == std::string::npos);
        vnThreadsRunning[n] = 0;
    }
    for (int n = 0; n < THREAD_MAX; n++) vnThreadsRunning[n] = vnSaved[n];
}

namespace {

struct ServingArgs
{
    std::map<std::string, std::string> saved;
    ServingArgs()
    {
        for (const char* key : {"-maxsendbuffer", "-getdatablockbatch"})
        {
            if (mapArgs.count(key))
                saved[key] = mapArgs[key];
            mapArgs.erase(key);
        }
    }
    ~ServingArgs()
    {
        for (const char* key : {"-maxsendbuffer", "-getdatablockbatch"})
        {
            mapArgs.erase(key);
            if (saved.count(key))
                mapArgs[key] = saved[key];
        }
    }
};

void InitServingPeer(CNode& node)
{
    node.nVersion = MIN_PEER_PROTO_VERSION;
    node.ssSend.SetVersion(MIN_PEER_PROTO_VERSION);
    node.nPingNonceSent = 1;
    node.fStartSync = false;
    node.fWhitelisted = true;
}

std::string ServingCommand(const CSerializeData& data)
{
    const size_t offset = CMessageHeader::MESSAGE_SIZE_OFFSET - CMessageHeader::COMMAND_SIZE;
    return std::string(&data[offset]);
}

size_t CountServingMessages(CNode& node, const std::string& command)
{
    LOCK(node.cs_vSend);
    size_t count = 0;
    for (const CSerializeData& data : node.vSendMsg)
        if (ServingCommand(data) == command)
            ++count;
    return count;
}

template <typename T>
std::vector<T> ServingPayload(CNode& node, const std::string& command)
{
    LOCK(node.cs_vSend);
    for (const CSerializeData& data : node.vSendMsg)
    {
        if (ServingCommand(data) != command)
            continue;
        CDataStream ss(&data[0] + CMessageHeader::HEADER_SIZE, &data[0] + data.size(),
                       SER_NETWORK, MIN_PEER_PROTO_VERSION);
        std::vector<T> result;
        ss >> result;
        return result;
    }
    return std::vector<T>();
}

struct ServingChain
{
    std::vector<CBlockIndex> index;
    std::vector<uint256> hashes;
    std::vector<CBlockIndex> mergeIndex;
    std::vector<uint256> mergeHashes;
    ServingChain() : index(std::max(MAX_GETBLOCKS_RESULTS, MAX_HEADERS_RESULTS) + 3), hashes(index.size())
    {
        LOCK(cs_main);
        for (size_t i = 0; i < index.size(); ++i)
        {
            hashes[i] = uint256((uint64_t)(0x5e120000 + i));
            BOOST_REQUIRE(mapBlockIndex.insert(std::make_pair(hashes[i], &index[i])).second);
            index[i].phashBlock = &hashes[i];
            index[i].nHeight = -1; // No DAG disk reads for this synthetic chain.
            index[i].pprev = i ? &index[i - 1] : NULL;
            index[i].pnext = i + 1 < index.size() ? &index[i + 1] : NULL;
        }
    }
    ~ServingChain()
    {
        LOCK(cs_main);
        for (const uint256& hash : hashes)
            mapBlockIndex.erase(hash);
        for (const uint256& hash : mergeHashes)
            if (hash != 0)
                mapBlockIndex.erase(hash);
    }

    void AddMergeParents()
    {
        BOOST_REQUIRE(fRegTest);
        LOCK(cs_main);
        mergeIndex.resize(index.size());
        mergeHashes.resize(index.size());
        const auto writeBlock = [&](CBlockIndex& entry, uint256& hash,
                                    const std::vector<uint256>& parents, int height) {
            CBlock block;
            block.hashPrevBlock = parents.front();
            block.nTime = 1700000000 + height;
            block.nBits = 0x207fffff;
            CTransaction coinbase;
            coinbase.vin.resize(1);
            coinbase.vin[0].prevout.SetNull();
            coinbase.vin[0].scriptSig = CScript() << height << OP_0;
            coinbase.vout.push_back(CTxOut(0, BuildDAGParentScript(parents)));
            block.vtx.push_back(coinbase);
            block.hashMerkleRoot = block.BuildMerkleTree();
            CBigNum target;
            target.SetCompact(block.nBits);
            while (block.GetPoWHash() > target.getuint256())
                ++block.nNonce;
            BOOST_REQUIRE(block.WriteToDisk(entry.nFile, entry.nBlockPos));
            if (hash != 0)
                mapBlockIndex.erase(hash);
            hash = block.GetHash();
            entry.phashBlock = &hash;
            entry.nHeight = height;
            BOOST_REQUIRE(mapBlockIndex.insert(std::make_pair(hash, &entry)).second);
        };
        index[0].nHeight = FORK_HEIGHT_DAG;
        for (size_t i = 1; i < index.size(); ++i)
        {
            const int height = FORK_HEIGHT_DAG + (int)i;
            std::vector<uint256> parents(1, hashes[i - 1]);
            writeBlock(mergeIndex[i], mergeHashes[i], parents, height);
            mergeIndex[i].pprev = &index[i - 1];
            parents.push_back(mergeHashes[i]);
            writeBlock(index[i], hashes[i], parents, height);
        }
    }
};

void RequestServingChain(CNode& node, const char* command, const uint256& root)
{
    Peer sender;
    InitServingPeer(sender.node);
    sender.node.PushMessage(command, CBlockLocator(std::vector<uint256>(1, root)), uint256(0));
    CSerializeData data;
    {
        LOCK(sender.node.cs_vSend);
        data = sender.node.vSendMsg.back();
    }
    BOOST_REQUIRE(node.ReceiveMsgBytes(&data[0], (unsigned int)data.size()));
    LOCK(node.cs_vRecvMsg);
    BOOST_REQUIRE(ProcessMessages(&node));
}

} // namespace

BOOST_FIXTURE_TEST_CASE(serving_buffer_default_and_override, ServingArgs)
{
    Peer peer;
    BOOST_CHECK_EQUAL(SendBufferSize(), 64000000U);
    peer.node.nSendSize = SendBufferSize() - 1;
    BOOST_CHECK(!peer.node.SendBufferFull());
    ++peer.node.nSendSize;
    BOOST_CHECK(peer.node.SendBufferFull());
    BOOST_CHECK(SendDrainUnblocksGetData(peer.node.nSendSize, peer.node.nSendSize - 1, SendBufferSize()));
    mapArgs["-maxsendbuffer"] = "1";
    BOOST_CHECK_EQUAL(SendBufferSize(), 1000U);
}

BOOST_FIXTURE_TEST_CASE(getdata_serves_a_full_window_to_a_minimum_peer, ServingArgs)
{
    BOOST_REQUIRE(pindexGenesisBlock != NULL);
    Peer peer;
    InitServingPeer(peer.node);
    const uint256 hash = pindexGenesisBlock->GetBlockHash();
    peer.node.hashContinue = hash;
    peer.node.vRecvGetData.assign(MAX_BLOCKS_IN_FLIGHT_PER_PEER, CInv(MSG_BLOCK, hash));
    {
        LOCK(peer.node.cs_vRecvMsg);
        BOOST_REQUIRE(ProcessMessages(&peer.node));
    }
    BOOST_CHECK(peer.node.vRecvGetData.empty());
    BOOST_CHECK_EQUAL(CountServingMessages(peer.node, "block"), MAX_BLOCKS_IN_FLIGHT_PER_PEER);
    BOOST_CHECK_EQUAL(CountServingMessages(peer.node, "inv"), 1U);
    BOOST_CHECK_EQUAL(CountServingMessages(peer.node, "notfound"), 0U);
    BOOST_CHECK(peer.node.hashContinue == 0);
}

BOOST_FIXTURE_TEST_CASE(getdata_backpressure_preserves_pending_requests, ServingArgs)
{
    Peer peer;
    InitServingPeer(peer.node);
    peer.node.nSendSize = SendBufferSize();
    peer.node.vRecvGetData.push_back(CInv(MSG_BLOCK, uint256(0x5e13)));
    {
        LOCK(peer.node.cs_vRecvMsg);
        BOOST_REQUIRE(ProcessMessages(&peer.node));
    }
    BOOST_CHECK_EQUAL(peer.node.vRecvGetData.size(), 1U);
    BOOST_CHECK(peer.node.vSendMsg.empty());
    peer.node.nSendSize = 0;
    {
        LOCK(peer.node.cs_vRecvMsg);
        BOOST_REQUIRE(ProcessMessages(&peer.node));
    }
    BOOST_CHECK(peer.node.vRecvGetData.empty());
    BOOST_CHECK_EQUAL(ServingPayload<CInv>(peer.node, "notfound").size(), 1U);
}

BOOST_FIXTURE_TEST_CASE(getdata_skips_unreadable_and_mismatched_blocks, ServingArgs)
{
    ServingChain chain;
    BOOST_REQUIRE(pindexGenesisBlock != NULL);
    chain.index[1].nFile = pindexGenesisBlock->nFile;
    chain.index[1].nBlockPos = pindexGenesisBlock->nBlockPos;
    Peer peer;
    InitServingPeer(peer.node);
    const CInv unreadable(MSG_BLOCK, chain.hashes[0]);
    const CInv mismatch(MSG_BLOCK, chain.hashes[1]);
    const CInv filtered(MSG_FILTERED_BLOCK, chain.hashes[0]);
    peer.node.hashContinue = mismatch.hash;
    peer.node.vRecvGetData.push_back(unreadable);
    peer.node.vRecvGetData.push_back(mismatch);
    peer.node.vRecvGetData.push_back(filtered);
    {
        LOCK(peer.node.cs_vRecvMsg);
        BOOST_REQUIRE(ProcessMessages(&peer.node));
    }
    const std::vector<CInv> missing = ServingPayload<CInv>(peer.node, "notfound");
    BOOST_REQUIRE_EQUAL(missing.size(), 3U);
    BOOST_CHECK_EQUAL(missing[0].type, unreadable.type);
    BOOST_CHECK(missing[0].hash == unreadable.hash);
    BOOST_CHECK_EQUAL(missing[1].type, mismatch.type);
    BOOST_CHECK(missing[1].hash == mismatch.hash);
    BOOST_CHECK_EQUAL(missing[2].type, filtered.type);
    BOOST_CHECK(missing[2].hash == filtered.hash);
    BOOST_CHECK_EQUAL(CountServingMessages(peer.node, "block"), 0U);
    BOOST_CHECK_EQUAL(CountServingMessages(peer.node, "merkleblock"), 0U);
    BOOST_CHECK_EQUAL(CountServingMessages(peer.node, "inv"), 0U);
    BOOST_CHECK(peer.node.hashContinue == mismatch.hash);
}

BOOST_AUTO_TEST_CASE(getblocks_leaves_receiver_inventory_headroom)
{
    ServingChain chain;
    chain.AddMergeParents();
    Peer peer;
    InitServingPeer(peer.node);
    RequestServingChain(peer.node, "getblocks", chain.hashes[0]);
    BOOST_REQUIRE_EQUAL(peer.node.vInventoryToSend.size(), MAX_GETBLOCKS_RESULTS);
    BOOST_CHECK(peer.node.vInventoryToSend.size() <= MAX_INV_SZ);
    BOOST_CHECK(peer.node.vInventoryToSend.size() < INV_RATE_LIMIT_ITEMS);
    const size_t mainCount = MAX_GETBLOCKS_RESULTS / 2;
    BOOST_REQUIRE_EQUAL(mainCount * 2, MAX_GETBLOCKS_RESULTS);
    for (size_t i = 1; i <= mainCount; ++i)
    {
        BOOST_CHECK(peer.node.vInventoryToSend[2 * (i - 1)].hash == chain.mergeHashes[i]);
        BOOST_CHECK(peer.node.vInventoryToSend[2 * i - 1].hash == chain.hashes[i]);
    }
    BOOST_CHECK(peer.node.hashContinue == chain.hashes[mainCount]);
    BOOST_CHECK(peer.node.vInventoryToSend.back().hash == peer.node.hashContinue);

    Peer next;
    InitServingPeer(next.node);
    RequestServingChain(next.node, "getblocks", peer.node.hashContinue);
    BOOST_REQUIRE_EQUAL(next.node.vInventoryToSend.size(), MAX_GETBLOCKS_RESULTS);
    BOOST_CHECK(next.node.vInventoryToSend.front().hash == chain.mergeHashes[mainCount + 1]);
    BOOST_CHECK(next.node.vInventoryToSend[1].hash == chain.hashes[mainCount + 1]);
    BOOST_CHECK(next.node.hashContinue == chain.hashes[2 * mainCount]);

    BOOST_REQUIRE(fRegTest);
    BOOST_REQUIRE(pindexBest != NULL);
    struct TipTimeGuard
    {
        CBlockIndex* tip;
        unsigned int saved;
        TipTimeGuard() : tip(pindexBest), saved(tip->nTime) { tip->nTime = GetTime(); }
        ~TipTimeGuard() { tip->nTime = saved; }
    } tipTime;
    BOOST_REQUIRE(!IsInitialBlockDownload());
    Peer receiver;
    InitServingPeer(receiver.node);
    receiver.node.fWhitelisted = false;

    const auto receiveInventory = [&](const std::vector<CInv>& inventory) {
        peer.node.PushMessage("inv", inventory);
        CSerializeData data;
        {
            LOCK(peer.node.cs_vSend);
            data = peer.node.vSendMsg.back();
        }
        BOOST_REQUIRE(receiver.node.ReceiveMsgBytes(&data[0], (unsigned int)data.size()));
        LOCK(receiver.node.cs_vRecvMsg);
        BOOST_REQUIRE(ProcessMessages(&receiver.node));
    };
    receiveInventory(peer.node.vInventoryToSend);
    BOOST_CHECK_EQUAL(receiver.node.nInvCount, MAX_GETBLOCKS_RESULTS);
    BOOST_CHECK_EQUAL(receiver.node.nMisbehavior, 0);

    const std::vector<CInv> announcement(1, CInv(MSG_BLOCK, chain.hashes[1]));
    for (unsigned int i = 0; i < 4; ++i)
    {
        receiveInventory(announcement);
        BOOST_CHECK_EQUAL(receiver.node.nInvCount, MAX_GETBLOCKS_RESULTS + i + 1);
        BOOST_CHECK_EQUAL(receiver.node.nMisbehavior, 0);
        BOOST_CHECK(!receiver.node.fDisconnect);
    }
}

BOOST_AUTO_TEST_CASE(getheaders_keeps_the_minimum_peer_wire_limit)
{
    ServingChain chain;
    Peer peer;
    InitServingPeer(peer.node);
    RequestServingChain(peer.node, "getheaders", chain.hashes[0]);
    BOOST_CHECK_EQUAL(ServingPayload<CBlock>(peer.node, "headers").size(), MAX_HEADERS_RESULTS);
    BOOST_CHECK_EQUAL(MAX_HEADERS_RESULTS, 2000U);
}

#ifndef WIN32
BOOST_FIXTURE_TEST_CASE(getdata_disk_read_releases_main_and_survives_index_removal, ServingArgs)
{
    const unsigned int file = 9998;
    const boost::filesystem::path path = GetDataDir() / strprintf("blk%04u.dat", file);
    BOOST_REQUIRE(!boost::filesystem::exists(path));
    BOOST_REQUIRE_EQUAL(mkfifo(path.string().c_str(), 0600), 0);
    ServingChain chain;
    chain.index[0].nFile = file;
    chain.index[0].nBlockPos = 0;
    Peer peer;
    InitServingPeer(peer.node);
    peer.node.vRecvGetData.push_back(CInv(MSG_BLOCK, chain.hashes[0]));
    std::atomic<bool> done(false);
    boost::thread reader([&]() {
        LOCK(peer.node.cs_vRecvMsg);
        ProcessMessages(&peer.node);
        done = true;
    });

    // Opening the writer proves the reader reached disk I/O.
    int writer = -1;
    for (int i = 0; i < 1000 && writer < 0 && !done; ++i)
    {
        writer = open(path.string().c_str(), O_WRONLY | O_NONBLOCK);
        if (writer < 0)
            MilliSleep(5);
    }
    bool mainAvailable = false;
    if (writer >= 0)
    {
        {
            TRY_LOCK(cs_main, lockMain);
            mainAvailable = lockMain;
            if (lockMain)
                mapBlockIndex.erase(chain.hashes[0]);
        }
        const char truncated = 0;
        const ssize_t written = write(writer, &truncated, 1);
        BOOST_CHECK_EQUAL(written, 1);
        close(writer);
    }
    reader.join();
    boost::filesystem::remove(path);
    BOOST_REQUIRE(writer >= 0);
    BOOST_CHECK(mainAvailable);
    BOOST_CHECK_EQUAL(CountServingMessages(peer.node, "block"), 0U);
    BOOST_CHECK_EQUAL(ServingPayload<CInv>(peer.node, "notfound").size(), 1U);
}
#endif

namespace {
struct TipPeers
{
    std::vector<CNode*> vPeers;
    bool fRegTestSaved, fTestNetSaved;
    TipPeers() : fRegTestSaved(fRegTest), fTestNetSaved(fTestNet)
    {
        fRegTest = false;
        fTestNet = true;
        ResetIBDLatch();
    }
    CNode* Add(int nPort, int nHeight)
    {
        CNode* pnode = new CNode(INVALID_SOCKET, CAddress(CService("203.0.113.77", nPort)), "", false);
        pnode->nVersion = PROTOCOL_VERSION;
        pnode->nChainHeight = nHeight;
        pnode->UpdateBestKnownBlock(nHeight, uint256(0));
        vPeers.push_back(pnode);
        LOCK(cs_vNodes);
        vNodes.push_back(pnode);
        return pnode;
    }
    ~TipPeers()
    {
        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vPeers)
            {
                vNodes.erase(std::remove(vNodes.begin(), vNodes.end(), pnode), vNodes.end());
                delete pnode;
            }
        }
        fRegTest = fRegTestSaved;
        fTestNet = fTestNetSaved;
        ResetIBDLatch();
    }
};
}

BOOST_AUTO_TEST_CASE(the_peer_scan_reads_only_the_published_request_state)
{
    const int64_t nNow = GetTime();
    Peer peer;
    peer.node.nBestKnownHeight = 1000;
    const uint256 hash((uint64_t)0x1bd0101ull);
    peer.node.MarkBlockInFlight(hash);
    BOOST_CHECK(peer.node.HasPublishedLiveRequest(nNow));

    // A map edit the owner has not published yet is not seen.
    peer.node.setBlocksInFlight.clear();
    peer.node.mapBlockInFlightSince.clear();
    std::vector<CNode*> vPeers(1, &peer.node);
    int nFresh = -1;
    int64_t nLastRecv = 0;
    BOOST_CHECK(ScanPeersForCatchup(vPeers, nNow, 10, nFresh, nLastRecv));
    peer.node.PublishRequestState();
    BOOST_CHECK(!ScanPeersForCatchup(vPeers, nNow, 10, nFresh, nLastRecv));

    peer.node.AskFor(CInv(MSG_TX, uint256((uint64_t)0x1bd0102ull)));
    BOOST_CHECK(ScanPeersForCatchup(vPeers, nNow, 10, nFresh, nLastRecv));
}

BOOST_AUTO_TEST_CASE(the_ibd_flag_reads_peers_while_their_requests_change)
{
    TipPeers peers;
    CNode* pnode = peers.Add(19701, nBestHeight + 1000000);
    std::atomic<bool> fStop{false};
    std::thread owner([&]() {
        unsigned int n = 0;
        while (!fStop)
        {
            const uint256 hash((uint64_t)(0x1bd0200ull + (n++ % 512)));
            pnode->MarkBlockInFlight(hash);
            if (n % 3 == 0)
                pnode->ClearBlockInFlight(hash);
        }
    });
    unsigned int nTrue = 0;
    for (int i = 0; i < 20000; i++)
        nTrue += IsInitialBlockDownload() ? 1 : 0;
    fStop = true;
    owner.join();
    BOOST_CHECK_EQUAL(nTrue, 20000U);
}

BOOST_AUTO_TEST_CASE(the_ibd_decision_latches_out_and_needs_a_large_lag_to_return)
{
    // Not latched: the narrow tolerance, catch-up and staleness all count.
    BOOST_CHECK(IBDPeerDecision(false, 100, 109, 8, 600, false, false));
    BOOST_CHECK(IBDPeerDecision(false, 100, 100, 8, 600, true, false));
    BOOST_CHECK(IBDPeerDecision(false, 100, 101, 8, 600, false, true));
    BOOST_CHECK(!IBDPeerDecision(false, 100, 108, 8, 600, false, false));
    // Latched out: only a lag past the latch bound returns.
    BOOST_CHECK(!IBDPeerDecision(true, 100, 109, 8, 600, false, false));
    BOOST_CHECK(!IBDPeerDecision(true, 100, 105, 8, 600, true, true));
    BOOST_CHECK(!IBDPeerDecision(true, 100, 700, 8, 600, true, true));
    BOOST_CHECK(IBDPeerDecision(true, 100, 701, 8, 600, false, false));
}

BOOST_AUTO_TEST_CASE(a_node_at_the_tip_stays_out_of_ibd_and_parks_relayed_blocks)
{
    BOOST_REQUIRE(pindexBest != NULL);
    TipPeers peers;
    // Heights count above zero only; one block ahead is at the tip.
    CNode* pA = peers.Add(19711, nBestHeight + 1);
    CNode* pB = peers.Add(19712, nBestHeight + 1);
    BOOST_REQUIRE(!IsInitialBlockDownload());

    // Peers a few blocks ahead with live requests: active catch-up before the latch.
    pA->UpdateBestKnownBlock(nBestHeight + 3, uint256(0));
    pB->UpdateBestKnownBlock(nBestHeight + 3, uint256(0));
    pA->MarkBlockInFlight(uint256((uint64_t)0x1bd0301ull));
    pB->MarkBlockInFlight(uint256((uint64_t)0x1bd0302ull));
    for (int i = 0; i < 10; i++)
        BOOST_CHECK_MESSAGE(!IsInitialBlockDownload(), "a node at the tip re-entered initial download");

    // A block relayed by those peers parks instead of being dropped.
    BOOST_CHECK(!RelayedOrphanFromBehind(nBestHeight + 3, nBestHeight));
    BOOST_CHECK(!RelayedOrphanFromBehind(nBestHeight + (int)MAX_BLOCKS_IN_FLIGHT_PER_PEER, nBestHeight));
    BOOST_CHECK(RelayedOrphanFromBehind(nBestHeight + (int)MAX_BLOCKS_IN_FLIGHT_PER_PEER + 1, nBestHeight));

    // A large lag still returns the node to initial download.
    pA->UpdateBestKnownBlock(nBestHeight + 1000000, uint256(0));
    pB->UpdateBestKnownBlock(nBestHeight + 1000000, uint256(0));
    BOOST_CHECK(IsInitialBlockDownload());
}

BOOST_AUTO_TEST_CASE(mining_pauses_past_a_small_lag_while_the_ibd_latch_holds)
{
    BOOST_CHECK(!MiningLagDecision(100, 108, 8));
    BOOST_CHECK(MiningLagDecision(100, 109, 8));
    BOOST_CHECK(!MiningLagDecision(100, -1, 8));

    BOOST_REQUIRE(pindexBest != NULL);
    TipPeers peers;
    BOOST_REQUIRE(GetTargetSpacingForHeight(nBestHeight + 1) <= 1);
    CNode* pA = peers.Add(19731, nBestHeight + 1);
    CNode* pB = peers.Add(19732, nBestHeight + 1);
    BOOST_REQUIRE(!IsInitialBlockDownload());
    BOOST_CHECK(!IsBehindForMining());

    pA->UpdateBestKnownBlock(nBestHeight + 8, uint256(0));
    pB->UpdateBestKnownBlock(nBestHeight + 8, uint256(0));
    BOOST_CHECK(!IsBehindForMining());

    pA->UpdateBestKnownBlock(nBestHeight + 38, uint256(0));
    pB->UpdateBestKnownBlock(nBestHeight + 38, uint256(0));
    BOOST_CHECK(!IsInitialBlockDownload());
    BOOST_CHECK_MESSAGE(IsBehindForMining(), "a node 38 blocks behind kept mining");
}

BOOST_AUTO_TEST_CASE(an_import_sets_the_node_import_flags_and_syncs_on_exit)
{
    BOOST_REQUIRE(pindexBest != NULL);
    TipPeers peers;
    peers.Add(19741, nBestHeight + 1);
    BOOST_REQUIRE(!IsInitialBlockDownload());
    {
        CBlockImportScope scope(true);
        BOOST_CHECK(fImporting);
        BOOST_CHECK(fReindex);
        BOOST_CHECK(IsInitialBlockDownload());
        NoteUnsyncedIBDCommit();
    }
    BOOST_CHECK(!fImporting);
    BOOST_CHECK(!fReindex);
    BOOST_CHECK(!IBDBatchPending());
    {
        CBlockImportScope scope(false);
        BOOST_CHECK(fImporting);
        BOOST_CHECK(!fReindex);
    }
    BOOST_CHECK(!fImporting);
}

BOOST_AUTO_TEST_CASE(a_cs_vnodes_miss_repeats_the_last_answer)
{
    BOOST_REQUIRE(pindexBest != NULL);
    TipPeers peers;
    peers.Add(19721, nBestHeight + 1000000);
    peers.Add(19722, nBestHeight + 1000000);
    BOOST_REQUIRE(IsInitialBlockDownload());

    std::atomic<bool> fHeld{false}, fRelease{false};
    std::thread holder([&]() {
        LOCK(cs_vNodes);
        fHeld = true;
        while (!fRelease)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    });
    while (!fHeld)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    const bool fMiss = IsInitialBlockDownload();
    fRelease = true;
    holder.join();
    BOOST_CHECK_MESSAGE(fMiss, "a lock miss read as being at the tip");
}

BOOST_AUTO_TEST_CASE(orphan_getblocks_are_throttled_per_peer)
{
    Peer peer;
    peer.node.PushGetBlocksForOrphan(pindexBest, uint256((uint64_t)0x1bd0401ull));
    peer.node.PushGetBlocksForOrphan(pindexBest, uint256((uint64_t)0x1bd0402ull));
    peer.node.PushGetBlocksForOrphan(pindexBest, uint256((uint64_t)0x1bd0403ull));
    BOOST_CHECK_EQUAL(peer.node.getBlocksIndex.size(), 1U);

    // A pair already queued is not queued again, even past the pair throttle.
    Peer other;
    other.node.PushGetBlocks(pindexBest, uint256((uint64_t)0x1bd0404ull));
    other.node.nLastGetBlocksTime -= 10;
    other.node.PushGetBlocks(pindexBest, uint256((uint64_t)0x1bd0404ull));
    BOOST_CHECK_EQUAL(other.node.getBlocksIndex.size(), 1U);
}

BOOST_AUTO_TEST_CASE(stall_recovery_throttle_lives_on_the_peer)
{
    Peer peer;
    BOOST_CHECK_EQUAL(peer.node.nLastStallRecovery, 0);
}

BOOST_AUTO_TEST_SUITE_END()
