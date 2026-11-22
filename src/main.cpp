// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2017-2021 The Denarius developers
// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "bloom.h"
#include "checkpoints.h"
#include "db.h"
#include "txdb.h"
#include "verifycache.h"
#include "net.h"
#include "init.h"
#include "wallet.h"
#include "ui_interface.h"
#include "kernel.h"
#include "collateral.h"
#include "nullsend_v2008.h"
#include "collateralnode.h"
#include "nullsend.h"
#include "smessage.h"
#include "namecoin.h"
#include "dandelion.h"
#include "lelantus.h"
#include "curvetree.h"
#include "finality.h"
#include "subsidy.h"
#include "cn_payee.h"
#include "muhash.h"

static void ApplyTxToUtxoMuHash(MuHash3072& hash, const CTransaction& tx,
                                const std::vector<CTxOut>& vSpent, bool fConnect);
static bool GetSpentOutputs(const CTransaction& tx, const MapPrevTx* pInputs, CTxDB* ptxdb,
                            std::vector<CTxOut>& vSpent);

#include <memory>
#include <atomic>
#include "dag.h"
#include "dagknight_shadow.h"
#include "dagknight_consensus.h"
#include "dagheaders.h"
#include "blockprofile.h"
#include "privacy_vnext_ffi.h"
#include "privacy_vnext_store.h"
#include "privacy_vnext_builder.h"
#include "privacy_vnext/rust/include/innova_privacy_vnext.h"
#include "ed25519_zk.h"
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <boost/algorithm/string/replace.hpp>
#include <boost/filesystem.hpp>
#include <boost/filesystem/fstream.hpp>
#include <algorithm>

#if BOOST_VERSION >= 107300
#include <boost/bind/bind.hpp>
using boost::placeholders::_1;
using boost::placeholders::_2;
#else
#include <boost/bind.hpp>
#endif

using namespace std;
namespace fs = boost::filesystem;

// Validate only the commitments named by this spend.  The reverse lookup is
// bounded by LELANTUS_MAX_SET_SIZE, and the forward read prevents a stale or
// corrupt reverse-index entry from authenticating a different commitment.
static bool CheckShieldedAnonSetChainState(
    CTxDB& txdb,
    const std::vector<CPedersenCommitment>& vAnonSet,
    std::string& strErrorOut)
{
    if (vAnonSet.size() > (size_t)LELANTUS_MAX_SET_SIZE)
    {
        strErrorOut = strprintf("anonymity set size %u exceeds maximum %u",
                                (unsigned int)vAnonSet.size(),
                                (unsigned int)LELANTUS_MAX_SET_SIZE);
        return false;
    }

    uint64_t nCommitmentCount = 0;
    if (!txdb.ReadShieldedCommitmentCount(nCommitmentCount))
    {
        strErrorOut = "shielded commitment count missing or unreadable";
        return false;
    }

    for (size_t i = 0; i < vAnonSet.size(); ++i)
    {
        uint64_t nCommitmentIndex = 0;
        if (!txdb.ReadShieldedCommitmentIndex(
                vAnonSet[i].vchCommitment, nCommitmentIndex))
        {
            strErrorOut = strprintf(
                "anonymity set commitment %u reverse index missing or unreadable",
                (unsigned int)i);
            return false;
        }
        if (nCommitmentIndex >= nCommitmentCount)
        {
            strErrorOut = strprintf(
                "anonymity set commitment %u reverse index %" PRIu64
                " is outside commitment count %" PRIu64,
                (unsigned int)i, nCommitmentIndex, nCommitmentCount);
            return false;
        }

        CPedersenCommitment indexedCommitment;
        if (!txdb.ReadShieldedCommitment(nCommitmentIndex,
                                         indexedCommitment))
        {
            strErrorOut = strprintf(
                "anonymity set commitment %u indexed value missing or unreadable",
                (unsigned int)i);
            return false;
        }
        if (indexedCommitment.vchCommitment !=
            vAnonSet[i].vchCommitment)
        {
            strErrorOut = strprintf(
                "anonymity set commitment %u reverse-index/value mismatch",
                (unsigned int)i);
            return false;
        }
    }

    return true;
}

//
// Global state
//

CCriticalSection cs_setpwalletRegistered;
set<CWallet*> setpwalletRegistered;

CCriticalSection cs_main;

CTxMemPool mempool;
//unsigned int nTransactionsUpdated = 0;

const uint256 CMerkleTx::ABANDON_HASH(1);

map<uint256, CBlockIndex*> mapBlockIndex;
set<pair<COutPoint, unsigned int> > setStakeSeen;

CBigNum bnProofOfWorkLimit(~uint256(0) >> 20);      // "standard" scrypt target limit for proof of work, results with 0,000244140625 proof-of-work difficulty
CBigNum bnProofOfStakeLimit(~uint256(0) >> 20);
CBigNum bnProofOfStakeLimitTestNet(~uint256(0) >> 10); // 1024x easier for testnet
CBigNum bnProofOfWorkLimitTestNet(~uint256(0) >> 16);

/** Fees smaller than this (in innovai) are considered zero fee (for relaying and mining) */
// CFeeRate minRelayTxFee = CFeeRate(SUBCENT);

// Block Variables

unsigned int nTargetSpacing     = 15;               // 15 seconds
unsigned int nStakeMinAge       = 10 * 60 * 60;     // 10 hour min stake age
unsigned int nStakeMaxAge       = -1;               // unlimited (original behavior)
unsigned int nModifierInterval  = 10 * 60;          // time to elapse before new modifier is computed
int64_t nLastCoinStakeSearchTime = GetAdjustedTime();
int nCoinbaseMaturity = 65; //75 on Mainnet I n n o v a
CBlockIndex* pindexGenesisBlock = NULL;
int nRegtestBoundaryBHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
int nRegtestSupplyCapHeight = -1;       // -1: follow the DAG fork like every other network
int64_t nRegtestSupplyCapAmount = 0;    // 0: no override, cap is MAX_MONEY
int nRegtestIV5FeeNoteHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
int nRegtestIV5NoteVoteHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
int nRegtestMergesetHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
int nRegtestCNPayeeHeight = 711;
int nRegtestPrivateFinalityHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
int nRegtestDAGWorkHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
int nRegtestMigrationHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
bool fRegtestMergesetEmission = false;
int nRegtestIDNSResetHeight = 0;
// Regtest millisecond-timestamp gate (-regtestmstimestamp). Defaults to the
// POEM rung so the regtest ladder exercises the rule without an override.
int nRegtestMsTimestampHeight = 9;
int nRegtestCNPaymentsHeight = 0;
int nRegtestColdStakingHeight = 0;
bool fRegtestShieldedVNextRehearsal = false;
bool fRegtestHoldPrivacyVNextLeafIndex = false;
int nBestHeight = -1;
int nBestHeaderHeight = -1;
bool CollateralNReorgBlock = true;
uint256 nBestChainTrust = 0;
uint256 nBestInvalidTrust = 0;

uint256 hashBestChain = 0;
CBlockIndex* pindexBest = NULL;
int64_t nTimeBestReceived = 0;

bool fImporting = false;
bool fReindex = false;
bool fFullReplayVerify = false;
bool fAddrIndex = false;

bool fSPVMode = false;
bool fSPVHeadersOnly = false;
int nSPVStartHeight = 0;

bool fHybridSPV = false;
bool fSPVStakingEnabled = false;
StakingMode nStakingMode = STAKE_TRANSPARENT;
CCriticalSection cs_stakingMode;

int nLastFinalizedHeight = 0;
uint256 hashLastFinalized = 0;
CCriticalSection cs_finality;

CMedianFilter<int> cPeerBlockCounts(5, 0); // Amount of blocks that other nodes claim to have

std::map<int64_t, CAnonOutputCount> mapAnonOutputStats;
//map<int64_t, CAnonOutputCount> mapAnonOutputStats; // display only, not 100% accurate, height could become inaccurate due to undos
map<uint256, COrphanBlock> mapOrphanBlocks;
multimap<uint256, CBlock*> mapOrphanBlocksByPrev;
map<uint256, NodeId> mapOrphanBlocksByNode;
map<NodeId, int> mapOrphanCountByNode;
static const int MAX_ORPHAN_BLOCKS_PER_PEER = 750;
// Room above the cap kept for the gap roots this node asked a peer for, so the
// block the pool is parked on can still be admitted at the cap. Only hashes in the
// gap set published for that peer qualify; the byte share still bounds occupancy.
static const int ORPHAN_GAP_RESERVE_PER_PEER = (int)MAX_BLOCKS_IN_FLIGHT_PER_PEER;
// A joiner fetching a merge set holds the merging block, one in-flight window of blocks
// behind it and the set itself, one orphan each, inside this allowance.
static_assert(1 + (int)MAX_BLOCKS_IN_FLIGHT_PER_PEER + DAG_MERGE_SET_BOUND <= MAX_ORPHAN_BLOCKS_PER_PEER,
              "DAG_MERGE_SET_BOUND does not fit a joiner's per-peer orphan allowance");
set<pair<COutPoint, unsigned int> > setStakeSeenOrphan;

// Bytes charged for the held orphans. Written only by AddOrphanBlock and
// EraseOrphanBlock, from the footprint stored in the record they move, so it is
// always the sum of mapOrphanBlocks' footprints.
static size_t nOrphanBlocksFootprint = 0;

// The same total split by owner so no peer occupies the whole ceiling. Never reset:
// the IBD relief clears mapOrphanCountByNode, and a share that followed it would hand one peer the pool.
static map<NodeId, size_t> mapOrphanBytesByNode;
static size_t nOrphanBytesUnowned = 0;

// Departed peers, under a leaf lock taken alone. setOrphanDepartedPending holds ids the
// next sweep must release; setOrphanGoneNodes outlives that release so a later park for
// the same id is refused. Retired when the CNode is destroyed.
static CCriticalSection cs_orphanDeparted;
static set<NodeId> setOrphanDepartedPending;
static set<NodeId> setOrphanGoneNodes;

// Hashes whose footprint the pool can never hold, when each suppression expires, and the
// hashes the refused block waits on. Lifted early once the whole wait set is indexed.
// Leaf lock, so CNode::AskFor can consult it without cs_main.
struct COrphanSuppression
{
    int64_t nUntil;
    std::vector<uint256> vWaitedOn;
    COrphanSuppression() : nUntil(0) {}
    COrphanSuppression(int64_t nUntilIn, const std::vector<uint256>& vWaitedOnIn)
        : nUntil(nUntilIn), vWaitedOn(vWaitedOnIn) {}
};
static CCriticalSection cs_orphanNeverFits;
static map<uint256, COrphanSuppression> mapOrphanNeverFits;

// Per peer, the unheld ancestors that peer's orphans wait on. A gated peer is asked only
// for those. Derived from mapOrphanBlocks at each pool mutation, never maintained. Keyed
// by owner so one peer's gap never reaches another's request window. Leaf lock.
static CCriticalSection cs_orphanGap;
static map<NodeId, set<uint256> > mapOrphanGapHashesByOwner;

// Consecutive refusals of one hash, so the re-ask deferral backs off. mapAlreadyAskedFor
// is reset on every getdata and cannot carry it. Leaf lock, read outside cs_main.
struct COrphanRefusal
{
    int64_t nTime;
    int nShift;
    COrphanRefusal() : nTime(0), nShift(0) {}
    COrphanRefusal(int64_t nTimeIn, int nShiftIn) : nTime(nTimeIn), nShift(nShiftIn) {}
};
static CCriticalSection cs_orphanRefused;
static map<uint256, COrphanRefusal> mapOrphanRefused;

// Wire size plus vector overhead plus the cached merkle tree. The wire term uses the
// CheckBlock/AcceptBlock flags, so it is bounded by ADAPTIVE_BLOCK_CEILING.
size_t OrphanBlockFootprint(const CBlock& block)
{
    size_t nFootprint = ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
    nFootprint += block.vtx.size() * sizeof(CTransaction);
    nFootprint += block.vMerkleTree.size() * sizeof(uint256);
    for (unsigned int i = 0; i < block.vtx.size(); i++)
    {
        const CTransaction& tx = block.vtx[i];
        nFootprint += tx.vin.size() * sizeof(CTxIn);
        nFootprint += tx.vout.size() * sizeof(CTxOut);
        nFootprint += tx.vShieldedSpend.size() * sizeof(CShieldedSpendDescription);
        nFootprint += tx.vShieldedOutput.size() * sizeof(CShieldedOutputDescription);
    }
    return nFootprint;
}

size_t GetOrphanBlocksFootprint()
{
    return nOrphanBlocksFootprint;
}

size_t GetOrphanBlocksFootprintForNode(NodeId owner)
{
    if (owner < 0)
        return nOrphanBytesUnowned;
    map<NodeId, size_t>::const_iterator it = mapOrphanBytesByNode.find(owner);
    return it == mapOrphanBytesByNode.end() ? 0 : it->second;
}

size_t GetOrphanOwnerBucketCount()
{
    return mapOrphanBytesByNode.size();
}

size_t GetOrphanRefusalRecordCount()
{
    LOCK(cs_orphanRefused);
    return mapOrphanRefused.size();
}

void ClearOrphanRefusalRecords()
{
    LOCK(cs_orphanRefused);
    mapOrphanRefused.clear();
}

int64_t GetOrphanRefusalBackoff(const uint256& hash)
{
    LOCK(cs_orphanRefused);
    map<uint256, COrphanRefusal>::const_iterator it = mapOrphanRefused.find(hash);
    if (it == mapOrphanRefused.end())
        return ORPHAN_REFUSAL_BACKOFF_SECONDS;
    return ORPHAN_REFUSAL_BACKOFF_SECONDS << it->second.nShift;
}

// Whether the last refusal's deferral still stands. Read from the refusal record, which
// only a refusal writes, not from mapAlreadyAskedFor, which announcements advance.
bool IsOrphanRequestDeferred(const uint256& hash, int64_t nNow)
{
    LOCK(cs_orphanRefused);
    map<uint256, COrphanRefusal>::const_iterator it = mapOrphanRefused.find(hash);
    if (it == mapOrphanRefused.end())
        return false;
    return nNow < it->second.nTime + (ORPHAN_REFUSAL_BACKOFF_SECONDS << it->second.nShift);
}

// Block hashes each peer answered notfound for, held off that peer for the in-flight
// timeout. Inv/headers announcements are not gated. Leaf lock, read outside cs_main.
struct CPeerDeclinedBlocks
{
    std::map<uint256, int64_t> mapDeclined;
    int64_t nLastDecline;
    CPeerDeclinedBlocks() : nLastDecline(0) {}
};
static CCriticalSection cs_blocksDeclined;
static map<NodeId, CPeerDeclinedBlocks> mapBlocksDeclinedByPeer;
// A memory bound, not a rate limit: past it the oldest record is dropped and
// that hash may be re-asked from the peer sooner.
static const size_t MAX_DECLINED_BLOCKS_PER_PEER = 2 * MAX_BLOCKS_IN_FLIGHT_PER_PEER;

static int64_t BlockInFlightTimeoutSeconds()
{
    int64_t nTimeout = GetArg("-blockinflighttimeout", 30);
    if (nTimeout < 5)
        nTimeout = 5;
    if (nTimeout > 600)
        nTimeout = 600;
    return nTimeout;
}

void MarkBlockDeclinedByPeer(NodeId id, const uint256& hash, int64_t nNow)
{
    if (id < 0)
        return;
    const int64_t nTimeout = BlockInFlightTimeoutSeconds();
    LOCK(cs_blocksDeclined);
    // Peers whose records have all lapsed are dropped here, once a second, so a
    // departed peer holds no entry past one timeout.
    static int64_t nLastSweep = 0;
    if (nNow != nLastSweep)
    {
        nLastSweep = nNow;
        for (map<NodeId, CPeerDeclinedBlocks>::iterator it = mapBlocksDeclinedByPeer.begin();
             it != mapBlocksDeclinedByPeer.end(); )
        {
            if (it->first != id && nNow - it->second.nLastDecline >= nTimeout)
                it = mapBlocksDeclinedByPeer.erase(it);
            else
                ++it;
        }
    }
    CPeerDeclinedBlocks& rec = mapBlocksDeclinedByPeer[id];
    if (!rec.mapDeclined.count(hash) && rec.mapDeclined.size() >= MAX_DECLINED_BLOCKS_PER_PEER)
    {
        std::map<uint256, int64_t>::iterator itOldest = rec.mapDeclined.begin();
        for (std::map<uint256, int64_t>::iterator it = rec.mapDeclined.begin();
             it != rec.mapDeclined.end(); ++it)
            if (it->second < itOldest->second)
                itOldest = it;
        rec.mapDeclined.erase(itOldest);
    }
    rec.mapDeclined[hash] = nNow;
    rec.nLastDecline = nNow;
}

bool IsBlockDeclinedByPeer(NodeId id, const uint256& hash, int64_t nNow)
{
    if (id < 0)
        return false;
    LOCK(cs_blocksDeclined);
    map<NodeId, CPeerDeclinedBlocks>::iterator itPeer = mapBlocksDeclinedByPeer.find(id);
    if (itPeer == mapBlocksDeclinedByPeer.end())
        return false;
    std::map<uint256, int64_t>::iterator it = itPeer->second.mapDeclined.find(hash);
    if (it == itPeer->second.mapDeclined.end())
        return false;
    if (nNow - it->second < BlockInFlightTimeoutSeconds())
        return true;
    itPeer->second.mapDeclined.erase(it);
    if (itPeer->second.mapDeclined.empty())
        mapBlocksDeclinedByPeer.erase(itPeer);
    return false;
}

size_t GetBlocksDeclinedByPeerCount(NodeId id)
{
    LOCK(cs_blocksDeclined);
    map<NodeId, CPeerDeclinedBlocks>::const_iterator it = mapBlocksDeclinedByPeer.find(id);
    return it == mapBlocksDeclinedByPeer.end() ? 0 : it->second.mapDeclined.size();
}

size_t GetBlockDeclinePeerCount()
{
    LOCK(cs_blocksDeclined);
    return mapBlocksDeclinedByPeer.size();
}

void ClearBlockDeclineRecords()
{
    LOCK(cs_blocksDeclined);
    mapBlocksDeclinedByPeer.clear();
}

bool OrphanOwnerHasDeparted(NodeId owner)
{
    if (owner < 0)
        return false;
    LOCK(cs_orphanDeparted);
    return setOrphanGoneNodes.count(owner) != 0 || setOrphanDepartedPending.count(owner) != 0;
}

size_t GetOrphanDepartedOwnerCount()
{
    LOCK(cs_orphanDeparted);
    return setOrphanGoneNodes.size();
}

void ClearOrphanDepartedOwners()
{
    LOCK(cs_orphanDeparted);
    setOrphanDepartedPending.clear();
    setOrphanGoneNodes.clear();
}

// Consulted by CNode::AskFor, so the suppression covers every path that requests
// a block and not only the refusal that raised it.
bool IsOrphanBlockRequestSuppressed(const uint256& hash)
{
    LOCK(cs_orphanNeverFits);
    map<uint256, COrphanSuppression>::iterator it = mapOrphanNeverFits.find(hash);
    if (it == mapOrphanNeverFits.end())
        return false;
    if (GetTime() >= it->second.nUntil)
    {
        mapOrphanNeverFits.erase(it);
        return false;
    }
    return true;
}

void SuppressOrphanBlockRequest(const uint256& hash, int64_t nNow,
                                const std::vector<uint256>& vWaitedOn)
{
    LOCK(cs_orphanNeverFits);
    map<uint256, COrphanSuppression>::iterator it = mapOrphanNeverFits.find(hash);
    if (it != mapOrphanNeverFits.end())
    {
        // The wait set follows the latest refusal: a block refused for an
        // unknown parent is refused again for its merge parents once the
        // parent is in.
        it->second = COrphanSuppression(nNow + ORPHAN_NEVER_FITS_SUPPRESS_SECONDS, vWaitedOn);
        return;
    }
    // Past the cap nothing is recorded and the hash is requested as before, so
    // the map cannot grow with the hashes a peer offers.
    if (mapOrphanNeverFits.size() >= MAX_ORPHAN_NEVER_FITS_RECORDS)
        return;
    mapOrphanNeverFits.insert(make_pair(hash, COrphanSuppression(nNow + ORPHAN_NEVER_FITS_SUPPRESS_SECONDS,
                                                                 vWaitedOn)));
}

// The premise of the suppression is that the block would be parked. Once the
// pool holds it that is moot, so the record is dropped.
void LiftOrphanBlockRequestSuppression(const uint256& hash)
{
    LOCK(cs_orphanNeverFits);
    mapOrphanNeverFits.erase(hash);
}

// Lift only once every hash the refusal waited on is indexed, i.e. the block would be
// accepted on delivery rather than parked.
bool LiftOrphanBlockRequestSuppressionIfConnectable(const uint256& hash)
{
    AssertLockHeld(cs_main);
    LOCK(cs_orphanNeverFits);
    map<uint256, COrphanSuppression>::iterator it = mapOrphanNeverFits.find(hash);
    if (it == mapOrphanNeverFits.end())
        return false;
    for (unsigned int i = 0; i < it->second.vWaitedOn.size(); i++)
        if (!mapBlockIndex.count(it->second.vWaitedOn[i]))
            return false;
    mapOrphanNeverFits.erase(it);
    return true;
}

size_t GetOrphanBlockRequestSuppressionCount()
{
    LOCK(cs_orphanNeverFits);
    return mapOrphanNeverFits.size();
}

void ClearOrphanBlockRequestSuppression()
{
    LOCK(cs_orphanNeverFits);
    mapOrphanNeverFits.clear();
}

bool IsOrphanGapGatedPeer(NodeId owner)
{
    if (owner < 0)
        return false;
    LOCK(cs_orphanGap);
    return mapOrphanGapHashesByOwner.count(owner) != 0;
}

bool IsOrphanGapHashForPeer(NodeId owner, const uint256& hash)
{
    if (owner < 0)
        return false;
    LOCK(cs_orphanGap);
    map<NodeId, set<uint256> >::const_iterator it = mapOrphanGapHashesByOwner.find(owner);
    return it != mapOrphanGapHashesByOwner.end() && it->second.count(hash) != 0;
}

std::vector<uint256> GetOrphanGapHashesForPeer(NodeId owner)
{
    if (owner < 0)
        return std::vector<uint256>();
    LOCK(cs_orphanGap);
    map<NodeId, set<uint256> >::const_iterator it = mapOrphanGapHashesByOwner.find(owner);
    if (it == mapOrphanGapHashesByOwner.end())
        return std::vector<uint256>();
    return std::vector<uint256>(it->second.begin(), it->second.end());
}

std::map<NodeId, std::set<uint256> > GetOrphanGapSnapshot()
{
    LOCK(cs_orphanGap);
    return mapOrphanGapHashesByOwner;
}

// Distinct gap hashes over every gated peer. A reporting count only: no request
// path reads it, since no peer is ever asked from a union.
size_t GetOrphanGapHashCount()
{
    LOCK(cs_orphanGap);
    set<uint256> setAll;
    for (map<NodeId, set<uint256> >::const_iterator it = mapOrphanGapHashesByOwner.begin();
         it != mapOrphanGapHashesByOwner.end(); ++it)
        setAll.insert(it->second.begin(), it->second.end());
    return setAll.size();
}

size_t GetOrphanGapGatedPeerCount()
{
    LOCK(cs_orphanGap);
    return mapOrphanGapHashesByOwner.size();
}

void ClearOrphanGaps()
{
    LOCK(cs_orphanGap);
    mapOrphanGapHashesByOwner.clear();
}

// The unheld ancestor a record ultimately waits on, following hashWaitedFor through held
// orphans. Memoised per recompute; 0 means the walk did not terminate (a wait-edge cycle).
static uint256 OrphanGapRootOf(const uint256& hash, map<uint256, uint256>& mapMemo)
{
    AssertLockHeld(cs_main);

    vector<uint256> vPath;
    uint256 hashCur = hash;
    uint256 hashRoot = 0;
    const size_t nLimit = mapOrphanBlocks.size() + 1;
    while (true)
    {
        map<uint256, uint256>::const_iterator itMemo = mapMemo.find(hashCur);
        if (itMemo != mapMemo.end())
        {
            hashRoot = itMemo->second;
            break;
        }
        map<uint256, COrphanBlock>::const_iterator it = mapOrphanBlocks.find(hashCur);
        if (it == mapOrphanBlocks.end())
        {
            hashRoot = hashCur;
            break;
        }
        if (vPath.size() > nLimit)
            break;
        vPath.push_back(hashCur);
        hashCur = it->second.hashWaitedFor;
    }
    for (unsigned int i = 0; i < vPath.size(); i++)
        mapMemo[vPath[i]] = hashRoot;
    return hashRoot;
}

// Republish the snapshot. O(pool), called at the pool's mutation boundaries:
// every path out of ProcessBlock and the end of the sweep.
void RecomputeOrphanGaps()
{
    AssertLockHeld(cs_main);

    map<NodeId, set<uint256> > mapByOwner;
    map<uint256, uint256> mapMemo;
    for (map<uint256, COrphanBlock>::const_iterator it = mapOrphanBlocks.begin();
         it != mapOrphanBlocks.end(); ++it)
    {
        // A record with no live owner gates nobody, so it publishes no gap: the
        // hash is only ever used to decide what to ask the peer that delivered
        // the record waiting on it.
        map<uint256, NodeId>::const_iterator itOwner = mapOrphanBlocksByNode.find(it->first);
        if (itOwner == mapOrphanBlocksByNode.end() || itOwner->second < 0)
            continue;
        const uint256 hashRoot = OrphanGapRootOf(it->first, mapMemo);
        // A root already in the index is not a gap: the record is drainable and
        // there is nothing left to fetch for it, so its owner is not gated.
        if (hashRoot == 0 || mapBlockIndex.count(hashRoot))
            continue;
        mapByOwner[itOwner->second].insert(hashRoot);
    }

    LOCK(cs_orphanGap);
    mapOrphanGapHashesByOwner.swap(mapByOwner);
}

void RecomputeOrphanBlocksFootprint()
{
    size_t nTotal = 0;
    mapOrphanBytesByNode.clear();
    nOrphanBytesUnowned = 0;
    for (std::map<uint256, COrphanBlock>::const_iterator it = mapOrphanBlocks.begin();
         it != mapOrphanBlocks.end(); ++it)
    {
        nTotal += it->second.nFootprint;
        std::map<uint256, NodeId>::const_iterator itOwner = mapOrphanBlocksByNode.find(it->first);
        if (itOwner == mapOrphanBlocksByNode.end())
            nOrphanBytesUnowned += it->second.nFootprint;
        else
            mapOrphanBytesByNode[itOwner->second] += it->second.nFootprint;
    }
    nOrphanBlocksFootprint = nTotal;
}

size_t GetMaxOrphanBlocksFootprint()
{
    int64_t nMB = GetArg("-maxorphanmem", DEFAULT_MAX_ORPHAN_BLOCKS_MEM);
    if (nMB < (int64_t)MIN_MAX_ORPHAN_BLOCKS_MEM)
        nMB = MIN_MAX_ORPHAN_BLOCKS_MEM;
    // Clamped from above as well: the megabyte-to-byte multiply is done in
    // size_t, and an absurd argument would otherwise wrap to a ceiling smaller
    // than the floor.
    const int64_t nMaxMB = (int64_t)(((size_t)-1) >> 20);
    if (nMB > nMaxMB)
        nMB = nMaxMB;
    return (size_t)nMB * 1024 * 1024;
}

size_t GetMaxOrphanBlocksFootprintPerPeer()
{
    // Divide before multiplying: the ceiling is at least MIN_MAX_ORPHAN_BLOCKS_MEM
    // so the loss of precision is bytes, and the product cannot wrap.
    return GetMaxOrphanBlocksFootprint() / 100 * MAX_ORPHAN_MEM_SHARE_PER_PEER_PERCENT;
}

void EraseStakeSeenOrphanIfUnreferenced(const std::pair<COutPoint, unsigned int>& stake)
{
    if (!setStakeSeenOrphan.count(stake))
        return;
    for (std::map<uint256, COrphanBlock>::const_iterator mi = mapOrphanBlocks.begin();
         mi != mapOrphanBlocks.end(); ++mi)
    {
        const CBlock* orphan = mi->second.pblock;
        if (!orphan->IsProofOfStake() || orphan->vtx.size() < 2)
            continue;
        // The stake's second element is the coinstake nTime, which is readable
        // without work. GetProofOfStake() hashes the whole coinstake for the
        // NullStake versions, so only pay that once the cheap half matches.
        if (orphan->vtx[1].nTime != stake.second)
            continue;
        if (orphan->GetProofOfStake() == stake)
            return;
    }
    setStakeSeenOrphan.erase(stake);
}


map<uint256, CTransaction> mapOrphanTransactions;
map<uint256, set<uint256> > mapOrphanTransactionsByPrev;

// Constant stuff for coinbase transactions we create:
CScript COINBASE_FLAGS;

const string strMessageMagic = "Innova Signed Message:\n";

// Settings
int64_t nTransactionFee = MIN_TX_FEE;
int64_t nReserveBalance = 0;
int64_t nMinimumInputValue = 0;

unsigned int nCoinCacheSize = 5000;


std::set<uint256> setValidatedTx;

CHooks* hooks; // This adds Innova Name DB hooks which allow splicing of code inside standard Innova functions.

//////////////////////////////////////////////////////////////////////////////
//
// dispatching functions
//

// These functions dispatch to one or all registered wallets

namespace {
struct CMainSignals {
    // Notifies listeners of updated transaction data (passing hash, transaction, and optionally the block it is found in.
    boost::signals2::signal<void (const CTransaction &, const CBlock *, bool)> SyncTransaction;
    // Notifies listeners of an erased transaction (currently disabled, requires transaction replacement).
    boost::signals2::signal<void (const uint256 &)> EraseTransaction;
    // Notifies listeners of an updated transaction without new data (for now: a coinbase potentially becoming visible).
    boost::signals2::signal<void (const uint256 &)> UpdatedTransaction;
    // Notifies listeners about an inventory item being seen on the network.
    boost::signals2::signal<void (const uint256 &)> Inventory;
    // Tells listeners to broadcast their data.
    boost::signals2::signal<void (bool)> Broadcast;

} g_signals;
}

void RegisterWallet(CWallet* pwalletIn) {
    g_signals.EraseTransaction.connect(boost::bind(&CWallet::EraseFromWallet, pwalletIn, _1));
    g_signals.UpdatedTransaction.connect(boost::bind(&CWallet::UpdatedTransaction, pwalletIn, _1));
    g_signals.Inventory.connect(boost::bind(&CWallet::Inventory, pwalletIn, _1));
    g_signals.Broadcast.connect(boost::bind(&CWallet::ResendWalletTransactions, pwalletIn, _1));
    {
            LOCK(cs_setpwalletRegistered);
            setpwalletRegistered.insert(pwalletIn);
    }
}

void UnregisterWallet(CWallet* pwalletIn) {
    g_signals.Broadcast.disconnect(boost::bind(&CWallet::ResendWalletTransactions, pwalletIn, _1));
    g_signals.Inventory.disconnect(boost::bind(&CWallet::Inventory, pwalletIn, _1));
    g_signals.UpdatedTransaction.disconnect(boost::bind(&CWallet::UpdatedTransaction, pwalletIn, _1));
    g_signals.EraseTransaction.disconnect(boost::bind(&CWallet::EraseFromWallet, pwalletIn, _1));
    {
            LOCK(cs_setpwalletRegistered);
            setpwalletRegistered.erase(pwalletIn);
    }
}


// check whether the passed transaction is from us
bool static IsFromMe(CTransaction& tx)
{
    for (CWallet* pwallet : setpwalletRegistered)
        if (pwallet->IsFromMe(tx))
            return true;
    return false;
}


// get the wallet transaction with the given hash (if it exists)
bool static GetTransaction(const uint256& hashTx, CWalletTx& wtx)
{
    for (CWallet* pwallet : setpwalletRegistered)
        if (pwallet->GetTransaction(hashTx,wtx))
            return true;
    return false;
}

// erases transaction with the given hash from all wallets
void static EraseFromWallets(uint256 hash)
{
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->EraseFromWallet(hash);
}

// Make sure all wallets know about the given transaction.  The checked form is
// used after a durable best-chain commit, where silently losing a wallet write
// would make the wallet locator lie about how far recovery has progressed.
static bool SyncWithWalletsChecked(const CTransaction& tx, const CBlock* pblock,
                                   bool fUpdate, bool fConnect,
                                   std::string& strErrorOut,
                                   const std::set<uint256>* pDAGSkippedTxs = NULL)
{
    strErrorOut.clear();
    if (!fConnect)
    {
        // ppcoin: wallets need to refund inputs when disconnecting coinstake
        if (tx.IsCoinStake())
        {
            for (CWallet* pwallet : setpwalletRegistered)
            {
                if (pwallet->IsFromMe(tx))
                {
                    std::string strWalletError;
                    if (!pwallet->DisableTransactionChecked(tx, strWalletError))
                    {
                        strErrorOut = strWalletError;
                        return false;
                    }
                }
            };
        };

        if (tx.nVersion == ANON_TXN_VERSION)
        {
            for (CWallet* pwallet : setpwalletRegistered)
            {
                if (!pwallet->UndoAnonTransaction(tx))
                {
                    strErrorOut = strprintf("failed to undo anonymous wallet transaction %s",
                                            tx.GetHash().ToString().substr(0, 20).c_str());
                    return false;
                }
            }
        };
        return true;
    };

    //uint256 hash = tx.GetHash();
    for (CWallet* pwallet : setpwalletRegistered)
    {
        std::string strWalletError;
        pwallet->AddToWalletIfInvolvingMe(tx, pblock, fUpdate, false,
                                          &strWalletError,
                                          pDAGSkippedTxs);
        if (!strWalletError.empty())
        {
            strErrorOut = strWalletError;
            return false;
        }
    }
    return true;
}

void SyncWithWallets(const CTransaction& tx, const CBlock* pblock,
                     bool fUpdate, bool fConnect)
{
    std::string strError;
    if (!SyncWithWalletsChecked(tx, pblock, fUpdate, fConnect, strError))
        error("SyncWithWallets() : %s", strError.c_str());
}

// notify wallets about a new best chain
static bool SetWalletBestChainChecked(const CBlockLocator& loc,
                                      std::string& strErrorOut)
{
    strErrorOut.clear();
    for (CWallet* pwallet : setpwalletRegistered)
    {
        if (!pwallet->SetBestChainChecked(loc))
        {
            strErrorOut = "failed to persist a wallet best-block locator";
            return false;
        }
    }
    return true;
}

// Deferred wallet best-block locator. Safe because the locator only lags the durable
// chain state and startup rescan catches it up; in-flight shielded state is covered by
// the LevelDB recovery outbox.
static const int WALLET_LOCATOR_BATCH_BLOCKS_DEFAULT = 1000;
static const int64_t WALLET_LOCATOR_BATCH_MAX_SECONDS = 30;

static bool g_fPendingWalletLocator = false;
static CBlockLocator g_pendingWalletLocator;
static int g_nPendingWalletLocatorBlocks = 0;
static int64_t g_nPendingWalletLocatorStarted = 0;

static int WalletLocatorBatchBlocks()
{
    static int nBatch = -1;
    if (nBatch < 0)
    {
        nBatch = (int)GetArg("-walletlocatorbatch",
                             WALLET_LOCATOR_BATCH_BLOCKS_DEFAULT);
        if (nBatch < 0)
            nBatch = 0;
    }
    return nBatch;
}

bool HasPendingWalletLocator()
{
    return g_fPendingWalletLocator;
}

int PendingWalletLocatorBlocks()
{
    return g_nPendingWalletLocatorBlocks;
}

// Same rule as the name-index cursor: flush on block count or on age, so a tip
// follower stays near-current without a separate steady-state path.
static bool WalletLocatorBatchDue()
{
    if (!g_fPendingWalletLocator)
        return false;
    if (WalletLocatorBatchBlocks() <= 0)
        return true;
    if (g_nPendingWalletLocatorBlocks >= WalletLocatorBatchBlocks())
        return true;
    return g_nPendingWalletLocatorStarted != 0 &&
           GetTime() - g_nPendingWalletLocatorStarted >=
               WALLET_LOCATOR_BATCH_MAX_SECONDS;
}

static void DeferWalletBestChain(const CBlockLocator& loc)
{
    g_pendingWalletLocator = loc;
    if (!g_fPendingWalletLocator)
    {
        g_fPendingWalletLocator = true;
        g_nPendingWalletLocatorBlocks = 0;
        g_nPendingWalletLocatorStarted = GetTime();
    }
    g_nPendingWalletLocatorBlocks++;
}

bool FlushWalletBestChainLocator(std::string& strErrorOut)
{
    strErrorOut.clear();
    if (!g_fPendingWalletLocator)
        return true;
    if (!SetWalletBestChainChecked(g_pendingWalletLocator, strErrorOut))
        return false;
    g_fPendingWalletLocator = false;
    g_nPendingWalletLocatorBlocks = 0;
    g_nPendingWalletLocatorStarted = 0;
    return true;
}

// notify wallets about an updated transaction
void static UpdatedTransaction(const uint256& hashTx)
{
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->UpdatedTransaction(hashTx);
}
/*
// dump all wallets
void static PrintWallets(const CBlock& block)
{
    BOOST_FOREACH(CWallet* pwallet, setpwalletRegistered)
        pwallet->PrintWallet(block);
} */

// notify wallets about an incoming inventory (for request counts)
void static Inventory(const uint256& hash)
{
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->Inventory(hash);
}

// ask wallets to resend their transactions
void ResendWalletTransactions(bool fForce)
{
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->ResendWalletTransactions(fForce);
}

// Set once this process holds the datadir lock: what shutdown may remove and close is
// only what this process took.
bool fDataDirLockHeld = false;

bool Finalise()
{
    printf("Finalise()");

    // Join the wallet flusher before taking cs_main and before its chain/DB state is destroyed;
    // joining under cs_main could deadlock a flusher inside IsInitialBlockDownload().
    StopWalletDBFlushThread();

    LOCK(cs_main);

    SecureMsgShutdown();
    //nTransactionsUpdated++;
    mempool.AddTransactionsUpdated(1);

    // Persist the deferred locator while the wallet is still registered. A miss
    // here only costs a catch-up rescan on the next start, so it is not fatal.
    std::string strLocatorError;
    const bool fWalletLocatorSynced = FlushWalletBestChainLocator(strLocatorError);
    if (!fWalletLocatorSynced)
        printf("Finalise() : could not persist the deferred wallet best-block "
               "locator: %s; the next start rescans from the last durable one\n",
               strLocatorError.c_str());

    bitdb.Flush(false);
    const bool fThreadsExited = StopNode();
    bitdb.Flush(true);
    // A start refused the lock is looking at the running node's pid file, not its own.
    if (fDataDirLockHeld)
        fs::remove(GetPidFile());
    // A thread still running may wake into the wallet or the index: both are left to the exit.
    if (!fThreadsExited)
    {
        printf("Finalise() : node threads still running; wallet and index left open\n");
        return false;
    }
    CWallet* pwalletDel = pwalletMain;
    pwalletMain = NULL;
    UnregisterWallet(pwalletDel);
    delete pwalletDel;

    finaliseRingSigs();

    // Closing a database this process never opened would open it first, which throws
    // while another process holds it (a start refused the datadir lock).
    if (IsTxDBOpen())
    {
        try
        {
            CTxDB().Close();
        }
        catch (const std::exception& e)
        {
            printf("Finalise() : the transaction index could not be closed: %s\n", e.what());
            return false;
        }
    }


    return fWalletLocatorSynced;
}

bool AbortNode(const std::string &strMessage, const std::string &userMessage) {
    strMiscWarning = strMessage;
    printf("*** %s\n", strMessage.c_str());
	/*
    uiInterface.ThreadSafeMessageBox(
        userMessage.empty() ? _("Error: A fatal internal error occured, see debug.log for details") : userMessage,
        "", CClientUIInterface::MSG_ERROR);
		*/
    StartShutdown();
    return false;
}

bool GetNodeStateStats(NodeId nodeid, CNodeStateStats &stats)
{
    // TODO:
    return false;
}

//////////////////////////////////////////////////////////////////////////////
//
// mapOrphanTransactions
//

bool AddOrphanTx(const CTransaction& tx)
{
    uint256 hash = tx.GetHash();
    if (mapOrphanTransactions.count(hash))
        return false;

    // Ignore big transactions, to avoid a
    // send-big-orphans memory exhaustion attack. If a peer has a legitimate
    // large transaction with a missing parent then we assume
    // it will rebroadcast it later, after the parent transaction(s)
    // have been mined or received.
    // 10,000 orphans, each of which is at most 5,000 bytes big is
    // at most 500 megabytes of orphans:

    size_t nSize = tx.GetSerializeSize(SER_NETWORK, CTransaction::CURRENT_VERSION);

    if (nSize > 5000)
    {
        printf("ignoring large orphan tx (size: %" PRIszu", hash: %s)\n", nSize, hash.ToString().substr(0,10).c_str());
        return false;
    };

    mapOrphanTransactions[hash] = tx;
    for (const CTxIn& txin : tx.vin)
        mapOrphanTransactionsByPrev[txin.prevout.hash].insert(hash);

    printf("stored orphan tx %s (mapsz %" PRIszu")\n", hash.ToString().substr(0,10).c_str(),
        mapOrphanTransactions.size());
    return true;
}

void static EraseOrphanTx(uint256 hash)
{
    if (!mapOrphanTransactions.count(hash))
        return;
    const CTransaction& tx = mapOrphanTransactions[hash];
    for (const CTxIn& txin : tx.vin)
    {
        mapOrphanTransactionsByPrev[txin.prevout.hash].erase(hash);
        if (mapOrphanTransactionsByPrev[txin.prevout.hash].empty())
            mapOrphanTransactionsByPrev.erase(txin.prevout.hash);
    }
    mapOrphanTransactions.erase(hash);
}

unsigned int LimitOrphanTxSize(unsigned int nMaxOrphans)
{
    unsigned int nEvicted = 0;
    while (mapOrphanTransactions.size() > nMaxOrphans)
    {
        // Evict a random orphan:
        uint256 randomhash = GetRandHash();
        map<uint256, CTransaction>::iterator it = mapOrphanTransactions.lower_bound(randomhash);
        if (it == mapOrphanTransactions.end())
            it = mapOrphanTransactions.begin();
        EraseOrphanTx(it->first);
        ++nEvicted;
    }
    return nEvicted;
}







//////////////////////////////////////////////////////////////////////////////
//
// CTransaction and CTxIndex
//

// CMutableTransaction::CMutableTransaction() : nVersion(CTransaction::CURRENT_VERSION), nTime(GetAdjustedTime()), nLockTime(0) {}
// CMutableTransaction::CMutableTransaction(const CTransaction& tx) : nVersion(tx.nVersion), nTime(tx.nTime), vin(tx.vin), vout(tx.vout), nLockTime(tx.nLockTime) {}

// uint256 CMutableTransaction::GetHash() const
// {
//     return SerializeHash(*this);
// }

// void CTransaction::UpdateHash() const
// {
//     *const_cast<uint256*>(&hash) = SerializeHash(*this);
// }

// CTransaction::CTransaction() : hash(0), nVersion(CTransaction::CURRENT_VERSION), nTime(GetAdjustedTime()), vin(), vout(), nLockTime(0) { }

// CTransaction::CTransaction(const CMutableTransaction &tx) : nVersion(tx.nVersion), nTime(tx.nTime), vin(tx.vin), vout(tx.vout), nLockTime(tx.nLockTime) {
//     UpdateHash();
// }



bool CTransaction::ReadFromDisk(CTxDB& txdb, COutPoint prevout, CTxIndex& txindexRet)
{
    SetNull();
    if (!txdb.ReadTxIndex(prevout.hash, txindexRet))
        return false;
    if (!ReadFromDisk(txindexRet.pos))
        return false;
    if (prevout.n >= vout.size())
    {
        SetNull();
        return false;
    }
    return true;
}

bool CTransaction::ReadFromDisk(CTxDB& txdb, COutPoint prevout)
{
    CTxIndex txindex;
    return ReadFromDisk(txdb, prevout, txindex);
}

bool CTransaction::ReadFromDisk(CTxDB& txdb, const uint256& hashTx, CTxIndex& txindexRet)
{
    SetNull();
    if (!txdb.ReadTxIndex(hashTx, txindexRet))
        return false;
    return ReadFromDisk(txindexRet.pos);
}

bool CTransaction::ReadFromDisk(COutPoint prevout)
{
    CTxDB txdb("r");
    CTxIndex txindex;
    return ReadFromDisk(txdb, prevout, txindex);
}

// bool CTransaction::IsStandard() const
// {
//     if (nVersion > CTransaction::CURRENT_VERSION)
//         return false;

//     BOOST_FOREACH(const CTxIn& txin, vin)
//     {
//         // Biggest 'standard' txin is a 3-signature 3-of-3 CHECKMULTISIG
//         // pay-to-script-hash, which is 3 ~80-byte signatures, 3
//         // ~65-byte public keys, plus a few script ops.
//         if (txin.scriptSig.size() > 500)
//             return false;
//         if (!txin.scriptSig.IsPushOnly())
//             return false;
//         if (fEnforceCanonical && !txin.scriptSig.HasCanonicalPushes()) {
//             return false;
//         }
//     }

//     unsigned int nDataOut = 0;
//     unsigned int nTxnOut = 0;

//     txnouttype whichType;
//     BOOST_FOREACH(const CTxOut& txout, vout) {
//         if (!::IsStandard(txout.scriptPubKey, whichType))
//             return false;
//         if (whichType == TX_NULL_DATA)
//         {
//             nDataOut++;
//         } else
//         {
//             if (txout.nValue == 0)
//                 return false;
//             nTxnOut++;
//         }
//         if (fEnforceCanonical && !txout.scriptPubKey.HasCanonicalPushes()) {
//             return false;
//         }
//     }

//     // only one OP_RETURN txout per txn out is permitted
//     if (nDataOut > nTxnOut) {
//         return false;
//     }

//     return true;
// }

bool IsStandardTx(const CTransaction& tx, string& reason)
{
    // IsShielded() is false once an IV5 payload is present, so an IV5 transaction has to be
    // admitted on its own terms or every one of them is nonstandard and never relays. Only
    // mainnet consults this, which is why the regtest and testnet paths never showed it.
    if (tx.nVersion > CTransaction::CURRENT_VERSION && tx.nVersion != ANON_TXN_VERSION &&
        tx.nVersion != NAMECOIN_TX_VERSION && !tx.IsShielded() && !tx.IsPrivacyVNext()) { //WIP
        reason = "version";
        return false;
    }

    // Treat non-final transactions as non-standard to prevent a specific type
    // of double-spend attack, as well as DoS attacks. (if the transaction
    // can't be mined, the attacker isn't expending resources broadcasting it)
    // Basically we don't want to propagate transactions that can't be included in
    // the next block.
    //
    // However, IsFinalTx() is confusing... Without arguments, it uses
    // chainActive.Height() to evaluate nLockTime; when a block is accepted, chainActive.Height()
    // is set to the value of nHeight in the block. However, when IsFinalTx()
    // is called within CBlock::AcceptBlock(), the height of the block *being*
    // evaluated is what is used. Thus if we want to know if a transaction can
    // be part of the *next* block, we need to call IsFinalTx() with one more
    // than chainActive.Height().
    //
    // Timestamps on the other hand don't get any special treatment, because we
    // can't know what timestamp the next block will have, and there aren't
    // timestamp applications where it matters.
    //if (!IsFinalTx(tx, nBestHeight + 1)) {
	  if (!tx.IsFinal(nBestHeight + 1)) {
        reason = "non-final";
        return false;
    }
    // nTime has different purpose from nLockTime but can be used in similar attacks
    if (tx.nTime > FutureDrift(GetAdjustedTime())) {
        reason = "time-too-new";
        return false;
    }

    // Extremely large transactions with lots of inputs can cost the network
    // almost as much to process as they cost the sender in fees, because
    // computing signature hashes is O(ninputs*txsize). Limiting transactions
    // to MAX_STANDARD_TX_SIZE mitigates CPU exhaustion attacks.
    unsigned int sz = tx.GetSerializeSize(SER_NETWORK, CTransaction::CURRENT_VERSION);
    if (sz >= MAX_STANDARD_TX_SIZE) {
        reason = "tx-size";
        return false;
    }

    for (const CTxIn& txin : tx.vin)
    {
        if (txin.IsAnonInput())
        {
            int nRingSize = txin.ExtractRingSize();

            if (tx.nVersion != ANON_TXN_VERSION
                || nRingSize < (int)MIN_RING_SIZE
                || nRingSize > (int)MAX_RING_SIZE
                || txin.scriptSig.size() > sizeof(COutPoint) + 2 + (33 + 32 + 32) * nRingSize)
            {
                printf("IsStandard() anon txin failed.\n");
                return false;
            };
            continue;
        };
        // Biggest 'standard' txin is a 15-of-15 P2SH multisig with compressed
        // keys. (remember the 520 byte limit on redeemScript size) That works
        // out to a (15*(33+1))+3=513 byte redeemScript, 513+1+15*(73+1)+3=1627
        // bytes of scriptSig, which we round off to 1650 bytes for some minor
        // future-proofing. That's also enough to spend a 20-of-20
        // CHECKMULTISIG scriptPubKey, though such a scriptPubKey is not
        // considered standard)
        if (txin.scriptSig.size() > 1650) {
            reason = "scriptsig-size";
            return false;
        }
        if (!txin.scriptSig.IsPushOnly()) {
            reason = "scriptsig-not-pushonly";
            return false;
        }
        if (!txin.scriptSig.HasCanonicalPushes()) {
            reason = "scriptsig-non-canonical-push";
            return false;
        }
    }

    unsigned int nDataOut = 0;
    unsigned int nTxnOut = 0;

    txnouttype whichType;
    for (const CTxOut& txout : tx.vout) {
        if (txout.IsAnonOutput())
        {
            if (tx.nVersion != ANON_TXN_VERSION
                || txout.nValue < 1
                || txout.scriptPubKey.size() > MIN_ANON_OUT_SIZE + MAX_ANON_NARRATION_SIZE)
            {
                printf("IsStandard() anon txout failed.\n");
                return false;
            }
            //nTxnOut++; anon outputs don't count (narrations are embedded in scriptPubKey)
            continue;
        };

         // A mix rendezvous record exceeds the data-push bound; it is admitted only at its exact
         // canonical shape, so every other OP_RETURN keeps its limit.
         {
             CMixRendezvousRecord rendezvousRecord;
             if (DecodeMixRendezvousScript(txout.scriptPubKey, rendezvousRecord))
             {
                 nDataOut++;
                 continue;
             }
         }
         {
             CCNRegistration registration;
             if (txout.nValue == 0 && DecodeCNRegistration(txout.scriptPubKey, registration) == CN_REG_VALID)
             {
                 nDataOut++;
                 continue;
             }
         }
         // A CN payout capsule only in its exact paid publication shape.
         if (IsCNPayoutPublicationShape(tx))
         {
             nDataOut++;
             continue;
         }
         if (!::IsStandard(txout.scriptPubKey, whichType)) {
             reason = "scriptpubkey";
             return false;
         }
         if (whichType == TX_NULL_DATA)
         {
             nDataOut++;
         } else
         {
             if (txout.nValue == 0)
                 return false;
             nTxnOut++;
         }
         if (fEnforceCanonical && !txout.scriptPubKey.HasCanonicalPushes()) {
             reason = "scriptpubkey-non-canonical-push";
             return false;
         }
    }

    // only one OP_RETURN txout per txn out is permitted
    // An IV5 vout may be a single data stamp; the payload's transparent binding covers it.
    const bool fPrivacyVNextStamp = tx.IsPrivacyVNext() && nDataOut <= 1;
    const bool fBurnSweep = nDataOut == 1 && IsBurnSweepTx(tx);
    if (nDataOut > nTxnOut && !fPrivacyVNextStamp && !fBurnSweep) {
        reason = "multi-op-return";
        return false;
    }

    return true;
}

bool IsFinalTx(const CTransaction &tx, int nBlockHeight, int64_t nBlockTime)
{
    AssertLockHeld(cs_main);
    // Time based nLockTime implemented in 0.1.6
    if (tx.nLockTime == 0)
        return true;
    if (nBlockHeight == 0)
        nBlockHeight = nBestHeight;
    if (nBlockTime == 0)
        nBlockTime = GetAdjustedTime();
    if ((int64_t)tx.nLockTime < ((int64_t)tx.nLockTime < LOCKTIME_THRESHOLD ? (int64_t)nBlockHeight : nBlockTime))
        return true;
    for (const CTxIn& txin : tx.vin)
        if (!txin.IsFinal())
            return false;
    return true;
}

//
// Check transaction inputs, and make sure any
// pay-to-script-hash transactions are evaluating IsStandard scripts
//
// Why bother? To avoid denial-of-service attacks; an attacker
// can submit a standard HASH... OP_EQUAL transaction,
// which will get accepted into blocks. The redemption
// script can be anything; an attacker could use a very
// expensive-to-check-upon-redemption script like:
//   DUP CHECKSIG DROP ... repeated 100 times... OP_1
//
// Burns empty-script CN fallback outputs: OP_TRUE inputs, OP_RETURN-only outputs.
bool IsBurnSweepTx(const CTransaction& tx)
{
    if (tx.IsCoinBase() || tx.IsCoinStake() || tx.vin.empty() || tx.vout.empty())
        return false;
    const CScript scriptTrue = CScript() << OP_TRUE;
    for (const CTxIn& txin : tx.vin)
        if (txin.scriptSig != scriptTrue)
            return false;
    for (const CTxOut& txout : tx.vout)
        if (!txout.scriptPubKey.IsUnspendable())
            return false;
    return true;
}

bool AreInputsStandard(const CTransaction& tx, const MapPrevTx& mapInputs)
{
    if (tx.IsCoinBase())
        return true; // Coinbases don't use vin normally

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        if (tx.nVersion == ANON_TXN_VERSION
            && tx.vin[i].IsAnonInput())
            continue;

        const CTxOut& prev = tx.GetOutputFor(tx.vin[i], mapInputs);

        vector<vector<unsigned char> > vSolutions;
        txnouttype whichType;
        // get the scriptPubKey corresponding to this input:
        const CScript& prevScript = prev.scriptPubKey;
        if (prevScript.empty() && IsBurnSweepTx(tx))
            continue;
        if (!Solver(prevScript, whichType, vSolutions))
            return false;
        int nArgsExpected = ScriptSigArgsExpected(whichType, vSolutions);
        if (nArgsExpected < 0)
            return false;

        // Transactions with extra stuff in their scriptSigs are
        // non-standard. Note that this EvalScript() call will
        // be quick, because if there are any operations
        // beside "push data" in the scriptSig
        // IsStandard() will have already returned false
        // and this method isn't called.
        vector<vector<unsigned char> > stack;
        if (!EvalScript(stack, tx.vin[i].scriptSig, tx, i, SCRIPT_VERIFY_NONE, 0))
            return false;

        if (whichType == TX_SCRIPTHASH)
        {
            if (stack.empty())
                return false;
            CScript subscript(stack.back().begin(), stack.back().end());
            vector<vector<unsigned char> > vSolutions2;
            txnouttype whichType2;
            if (Solver(subscript, whichType2, vSolutions2))
            {
                int tmpExpected = ScriptSigArgsExpected(whichType2, vSolutions2);
                if (tmpExpected < 0)
                    return false;
                nArgsExpected += tmpExpected;
            }
            else
            {
                // Any other Script with less than 15 sigops OK:
                unsigned int sigops = subscript.GetSigOpCount(true);
                if (sigops > MAX_P2SH_SIGOPS)
                    return false;
                // ... extra data left on the stack after execution is OK, too. Continue: returning
                // true would let one unknown redeem script skip policy checks for later inputs.
                continue;
            }
        }

        if (stack.size() != (unsigned int)nArgsExpected)
            return false;
    }

    return true;
}

bool CTransaction::HasStealthOutput() const
{
    // -- todo: scan without using GetOp

    std::vector<uint8_t> vchEphemPK;
    opcodetype opCode;

    for (vector<CTxOut>::const_iterator it = vout.begin(); it != vout.end(); ++it)
    {
        if (nVersion == ANON_TXN_VERSION
            && it->IsAnonOutput())
            continue;

        CScript::const_iterator itScript = it->scriptPubKey.begin();

        if (!it->scriptPubKey.GetOp(itScript, opCode, vchEphemPK)
            || opCode != OP_RETURN
            || !it->scriptPubKey.GetOp(itScript, opCode, vchEphemPK) // rule out np narrations
            || vchEphemPK.size() != ec_compressed_size)
            continue;

        return true;
    };

    return false;
};

unsigned int CTransaction::GetLegacySigOpCount() const
{
    unsigned int nSigOps = 0;
    for (const CTxIn& txin : vin)
    {
        nSigOps += txin.scriptSig.GetSigOpCount(false);
    };
    for (const CTxOut& txout : vout)
    {
        nSigOps += txout.scriptPubKey.GetSigOpCount(false);
    };
    return nSigOps;
}


int CMerkleTx::SetMerkleBranch(const CBlock* pblock)
{
    AssertLockHeld(cs_main);

    CBlock blockTmp;
    if (pblock == NULL)
    {
        // Load the block this tx is in
        CTxIndex txindex;
        if (!CTxDB("r").ReadTxIndex(GetHash(), txindex))
            return 0;
        if (!blockTmp.ReadFromDisk(txindex.pos.nFile, txindex.pos.nBlockPos))
            return 0;
        pblock = &blockTmp;
    }

    // Update the tx's hashBlock
    hashBlock = pblock->GetHash();

    // Locate the transaction
    for (nIndex = 0; nIndex < (int)pblock->vtx.size(); nIndex++)
        if (pblock->vtx[nIndex] == *(CTransaction*)this)
            break;
    if (nIndex == (int)pblock->vtx.size())
    {
        vMerkleBranch.clear();
        nIndex = -1;
        printf("ERROR: SetMerkleBranch() : couldn't find tx in block\n");
        return 0;
    }

    // Fill in merkle branch
    vMerkleBranch = pblock->GetMerkleBranch(nIndex);

    // Is the tx in a block that's in the main chain
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex || !pindex->IsInMainChain())
        return 0;

    if (!pindexBest)
        return 0;

    return pindexBest->nHeight - pindex->nHeight + 1;
}







// ---------------------------------------------------------------------------
// Adaptive Block Size (Monero-inspired, tuned for 1s DAG blocks)
// ---------------------------------------------------------------------------

unsigned int GetAdaptiveBlockSizeLimit(const CBlockIndex* pindex)
{
    if (!pindex)
        return MAX_BLOCK_SIZE_LEGACY;

    // Pre-DAG: fixed 1 MB
    if (pindex->nHeight < FORK_HEIGHT_DAG)
        return MAX_BLOCK_SIZE_LEGACY;

    // Walk back ADAPTIVE_MEDIAN_WINDOW blocks and collect sizes
    std::vector<unsigned int> vSizes;
    vSizes.reserve(ADAPTIVE_MEDIAN_WINDOW);
    const CBlockIndex* pWalk = pindex;

    for (unsigned int i = 0; i < ADAPTIVE_MEDIAN_WINDOW && pWalk; i++)
    {
        vSizes.push_back(pWalk->nSize > 0 ? pWalk->nSize : 1);
        pWalk = pWalk->pprev;
    }

    if (vSizes.empty())
        return ADAPTIVE_BLOCK_FLOOR;

    // Short-term median
    std::nth_element(vSizes.begin(), vSizes.begin() + vSizes.size() / 2, vSizes.end());
    unsigned int nShortMedian = vSizes[vSizes.size() / 2];

    // Apply floor: penalty-free zone
    if (nShortMedian < ADAPTIVE_BLOCK_FLOOR)
        nShortMedian = ADAPTIVE_BLOCK_FLOOR;

    // Long-term median anchor (independent window, starts after short-term window).
    // Its cap is at least floor * cap factor; skip the walk while that exceeds the ceiling.
    std::vector<unsigned int> vLongSizes;
    if ((uint64_t)ADAPTIVE_BLOCK_FLOOR * ADAPTIVE_LONG_MEDIAN_CAP < ADAPTIVE_BLOCK_CEILING)
    {
        // pWalk is already at the end of the short-term window — continue from there
        for (unsigned int i = 0; i < ADAPTIVE_LONG_MEDIAN_WINDOW && pWalk; i++)
        {
            vLongSizes.push_back(pWalk->nSize > 0 ? pWalk->nSize : 1);
            pWalk = pWalk->pprev;
        }
    }

    if (!vLongSizes.empty())
    {
        std::nth_element(vLongSizes.begin(), vLongSizes.begin() + vLongSizes.size() / 2, vLongSizes.end());
        unsigned int nLongMedian = vLongSizes[vLongSizes.size() / 2];
        if (nLongMedian < ADAPTIVE_BLOCK_FLOOR)
            nLongMedian = ADAPTIVE_BLOCK_FLOOR;

        // Cap short-term median at ADAPTIVE_LONG_MEDIAN_CAP * long-term median (overflow-safe)
        uint64_t nCap64 = (uint64_t)nLongMedian * ADAPTIVE_LONG_MEDIAN_CAP;
        unsigned int nCap = (nCap64 > ADAPTIVE_BLOCK_CEILING) ? ADAPTIVE_BLOCK_CEILING : (unsigned int)nCap64;
        if (nShortMedian > nCap)
            nShortMedian = nCap;
    }

    // Effective limit = 2x median (max allowed size, matches Monero) — overflow-safe
    uint64_t nEffective64 = (uint64_t)nShortMedian * 2;
    unsigned int nEffectiveLimit = (nEffective64 > ADAPTIVE_BLOCK_CEILING) ? ADAPTIVE_BLOCK_CEILING : (unsigned int)nEffective64;

    // Clamp to ceiling
    if (nEffectiveLimit > ADAPTIVE_BLOCK_CEILING)
        nEffectiveLimit = ADAPTIVE_BLOCK_CEILING;

    return nEffectiveLimit;
}

int GetBlockIndexSizeBackfillDepth()
{
    // Deepest index a window reaches: one short plus one long window below FORK_HEIGHT_DAG,
    // plus one spare short window for growth.
    return (int)(ADAPTIVE_MEDIAN_WINDOW * 2 +
                 ADAPTIVE_LONG_MEDIAN_WINDOW + 1);
}

int GetBlockIndexSizeBackfillFloor()
{
    const int64_t nFloor = (int64_t)FORK_HEIGHT_DAG - GetBlockIndexSizeBackfillDepth();
    return nFloor < 0 ? 0 : (int)nFloor;
}

bool BlockIndexNeedsSizeRestore(const CBlockIndex* pindex, int nFloor)
{
    return pindex && pindex->nSize == 0 && pindex->nHeight >= nFloor;
}

// Re-measure one block against the size its prefix claims (SER_DISK vs the SER_NETWORK
// nSize a fresh sync assigns); a mismatch would give a restarted node a different size.
static bool VerifyStoredBlockSize(const CBlockIndex* pindex, unsigned int nStoredSize,
                                  std::string& strError)
{
    CAutoFile filein = CAutoFile(OpenBlockFile(pindex->nFile, pindex->nBlockPos, "rb"),
                                 SER_DISK, CLIENT_VERSION);
    if (!filein)
    {
        strError = strprintf("block %d: block data unreadable at file %u offset %u",
                             pindex->nHeight, pindex->nFile, pindex->nBlockPos);
        return false;
    }
    CBlock block;
    try
    {
        filein >> block;
    }
    catch (const std::exception&)
    {
        strError = strprintf("block %d: block data would not deserialize", pindex->nHeight);
        return false;
    }
    const unsigned int nMeasured = ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
    if (nMeasured != nStoredSize)
    {
        strError = strprintf("block %d: stored size %u but the block measures %u",
                             pindex->nHeight, nStoredSize, nMeasured);
        return false;
    }
    return true;
}

bool BackfillBlockIndexSizes(const std::vector<CBlockIndex*>& vNeedSize,
                             int& nRestoredOut, std::string& strError)
{
    nRestoredOut = 0;
    strError.clear();

    // Group by file/offset: the reads are sequential within a block file.
    std::vector<std::pair<std::pair<unsigned int, unsigned int>, CBlockIndex*> > vOrdered;
    vOrdered.reserve(vNeedSize.size());
    for (std::vector<CBlockIndex*>::const_iterator it = vNeedSize.begin();
         it != vNeedSize.end(); ++it)
    {
        CBlockIndex* pindex = *it;
        if (!pindex || pindex->nSize > 0)
            continue;
        // Header-only entries carry no block payload to measure.
        if (pindex->nFile == 0 || pindex->nBlockPos < 8)
            continue;
        vOrdered.push_back(std::make_pair(
            std::make_pair(pindex->nFile, pindex->nBlockPos), pindex));
    }
    std::sort(vOrdered.begin(), vOrdered.end());

    // Each verification reads a whole block, so spread a bounded number of them
    // across the set instead of re-measuring every entry.
    const size_t nStride = vOrdered.empty() ? 1 :
        (vOrdered.size() + BLOCKINDEX_SIZE_RESTORE_VERIFY_SAMPLES - 1) /
        BLOCKINDEX_SIZE_RESTORE_VERIFY_SAMPLES;

    unsigned int nOpenFile = 0;
    FILE* file = NULL;
    for (size_t i = 0; i < vOrdered.size(); i++)
    {
        CBlockIndex* pindex = vOrdered[i].second;
        if (file && nOpenFile != pindex->nFile)
        {
            fclose(file);
            file = NULL;
        }
        if (!file)
        {
            file = OpenBlockFile(pindex->nFile, 0, "rb");
            if (!file)
            {
                strError = strprintf("block file %u could not be opened", pindex->nFile);
                return false;
            }
            nOpenFile = pindex->nFile;
        }

        // WriteToDisk lays down the network magic and the serialized size
        // immediately before the block, so both sit at nBlockPos - 8.
        unsigned char pchHeader[8];
        if (fseek(file, (long)pindex->nBlockPos - 8, SEEK_SET) != 0 ||
            fread(pchHeader, 1, sizeof(pchHeader), file) != sizeof(pchHeader))
        {
            strError = strprintf("block %d: size prefix unreadable at file %u offset %u",
                                 pindex->nHeight, pindex->nFile, pindex->nBlockPos);
            fclose(file);
            return false;
        }
        if (memcmp(pchHeader, pchMessageStart, sizeof(pchMessageStart)) != 0)
        {
            strError = strprintf("block %d: bad network magic ahead of block data", pindex->nHeight);
            fclose(file);
            return false;
        }
        unsigned int nStoredSize = 0;
        memcpy(&nStoredSize, pchHeader + 4, 4);
        if (nStoredSize == 0 || nStoredSize > ADAPTIVE_BLOCK_CEILING)
        {
            strError = strprintf("block %d: stored size %u out of range", pindex->nHeight, nStoredSize);
            fclose(file);
            return false;
        }
        if ((i % nStride == 0 || i + 1 == vOrdered.size()) &&
            !VerifyStoredBlockSize(pindex, nStoredSize, strError))
        {
            fclose(file);
            return false;
        }
        pindex->nSize = nStoredSize;
        nRestoredOut++;
    }
    if (file)
        fclose(file);
    return true;
}

int64_t GetBlockSizePenalty(unsigned int nBlockSize, unsigned int nMedianSize)
{
    // No penalty if block is at or below the median
    if (nBlockSize <= nMedianSize || nMedianSize == 0)
        return 0;

    // Quadratic penalty: penalty = baseReward * ((blockSize / median) - 1)^2
    // Returns the penalty as a fraction of COIN (COIN = 100% of block reward lost)
    // At blockSize == 2 * median: penalty = COIN (100% — miner gets nothing)
    // Clamp ratio: block can't exceed 2x median by consensus, so cap at 2*COIN
    int64_t nRatio = ((int64_t)nBlockSize * COIN) / nMedianSize;
    if (nRatio > 2 * COIN)
        nRatio = 2 * COIN;
    int64_t nExcess = nRatio - COIN; // (blockSize/median - 1) * COIN
    if (nExcess <= 0)
        return 0;

    // penalty = excess^2 / COIN (quadratic, overflow-safe with clamped nExcess <= COIN)
    int64_t nPenalty = (nExcess * nExcess) / COIN;

    // Cap at COIN (100% penalty)
    if (nPenalty > COIN)
        nPenalty = COIN;

    return nPenalty;
}

/** Apply adaptive block size penalty to a reward. Returns adjusted reward.
 *  Must be called with the block being validated and its parent index. */
int64_t ApplyBlockSizePenalty(int64_t nReward, const CBlock& block, const CBlockIndex* pindexPrev)
{
    return ApplyBlockSizePenaltyBytes(nReward, ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION),
                                      pindexPrev);
}

uint64_t GetTxMass(const CTransaction& tx)
{
    return ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION) +
           (uint64_t)MERGESET_OUTPUT_MASS * tx.vout.size();
}

// Mergeset payout and IPAY outputs are not block size.
unsigned int GetMergesetExemptBytes(const CTransaction& coinbase,
                                    const std::set<CScript>& setPayees)
{
    unsigned int nBytes = 0;
    for (const CTxOut& out : coinbase.vout)
    {
        CTransaction probe;
        probe.vout.push_back(out);
        CScript payee;
        if (setPayees.count(out.scriptPubKey) || GetMergesetPayee(probe, payee))
            nBytes += ::GetSerializeSize(out, SER_NETWORK, PROTOCOL_VERSION);
    }
    return nBytes;
}

int64_t ApplyBlockSizePenaltyBytes(int64_t nReward, unsigned int nBlockBytes,
                                   const CBlockIndex* pindexPrev)
{
    if (!pindexPrev || pindexPrev->nHeight + 1 < FORK_HEIGHT_DAG)
        return nReward;

    // The adaptive limit is 2x median; the median is limit/2
    unsigned int nMedian = GetAdaptiveBlockSizeLimit(pindexPrev) / 2;
    if (nMedian < ADAPTIVE_BLOCK_FLOOR)
        nMedian = ADAPTIVE_BLOCK_FLOOR;

    int64_t nPenalty = GetBlockSizePenalty(nBlockBytes, nMedian);
    if (nPenalty > 0 && nReward > 0)
    {
        int64_t nPenaltyAmount = (nReward * nPenalty) / COIN;
        nReward -= nPenaltyAmount;
        if (nReward < 0) nReward = 0;
    }
    return nReward;
}


bool CTransaction::CheckTransaction() const
{
    if (IsPrivacyVNext())
    {
        // Coinbase and coinstake value is settled by subsidy rules, not ConnectInputs, so a
        // payload would credit the pool unbacked. Exception: from the fee-note fork a coinbase
        // carries the fee note; ConnectBlock enforces its block-level equality and height gate.
        if (IsCoinStake())
            return DoS(100, error("CTransaction::CheckTransaction() : IV5 payload cannot be coinstake"));

        // Versions 2000-2002 are legacy pool envelopes that block assembly never mines;
        // refuse them here so they cannot pin the mempool. One envelope per operation.
        if (nVersion >= SHIELDED_TX_VERSION && nVersion <= SHIELDED_TX_VERSION_FCMP)
            return DoS(100, error("CTransaction::CheckTransaction() : an IV5 payload "
                                  "may not ride legacy pool version %d", nVersion));

        PrivacyVNextPayloadValidation validation;
        {
            BLOCK_PHASE(BP_CHECKTX_VNEXT);
            validation = ValidatePrivacyVNextPayload(
                static_cast<uint32_t>(nVersion),
                privacyVNext.vchPayload);
        }
        if (validation.fLocalFailure)
        {
            StartShutdown();
            return error("CTransaction::CheckTransaction() : local IV5 failure: %s",
                         validation.strError.c_str());
        }
        if (!validation.IsValid())
            return DoS(100, error("CTransaction::CheckTransaction() : %s",
                                  validation.strError.c_str()));
        if (!IsShieldedVNextConsensusReady())
            return DoS(100, error("CTransaction::CheckTransaction() : IV5 consensus implementation is inactive"));
        if (IsCoinBase())
        {
            PrivacyVNextStateEffects coinbaseEffects;
            const PrivacyVNextPayloadValidation coinbaseResult =
                ExtractPrivacyVNextPayloadEffects(static_cast<uint32_t>(nVersion),
                                                  privacyVNext.vchPayload,
                                                  coinbaseEffects);
            if (coinbaseResult.fLocalFailure)
            {
                StartShutdown();
                return error("CTransaction::CheckTransaction() : local IV5 failure: %s",
                             coinbaseResult.strError.c_str());
            }
            if (!coinbaseResult.IsValid())
                return DoS(100, error("CTransaction::CheckTransaction() : %s",
                                      coinbaseResult.strError.c_str()));
            if (!coinbaseEffects.keyImages.empty())
                return DoS(100, error("CTransaction::CheckTransaction() : coinbase IV5 payload spends notes"));
            if (coinbaseEffects.nFee != 0)
                return DoS(100, error("CTransaction::CheckTransaction() : coinbase IV5 payload charges a fee"));
            if (coinbaseEffects.nTransparentValueBalance <= 0)
                return DoS(100, error("CTransaction::CheckTransaction() : coinbase IV5 payload takes no value into the pool"));
        }
        // Value accounting picks one shape per transaction: a payload is settled
        // against the pool, legacy fields against nValueBalance. Carrying both
        // would leave the legacy side unvalidated and unaccounted.
        if (nValueBalance != 0 || !vShieldedSpend.empty() || !vShieldedOutput.empty())
            return DoS(100, error("CTransaction::CheckTransaction() : IV5 payload cannot carry legacy shielded fields"));
    }

    // Versions 2000--2007 never activated on a public network; their decoder is kept for
    // regtest coverage only and never yields consensus validity on mainnet/testnet.
    if (IsShielded() &&
        IsLegacyPrivacyPolicyDisabled())
        return DoS(100, error("CTransaction::CheckTransaction() : legacy shielded transaction version %d is disabled on public networks",
                              nVersion));

    if (IsRetiredNullStake())
        return DoS(100, error("CTransaction::CheckTransaction() : retired NullStake encoding"));

    // Basic checks that don't depend on any context
    if (vin.empty() && !IsShielded() && !IsPrivacyVNext())
        return DoS(10, error("CTransaction::CheckTransaction() : vin empty"));
    if (vout.empty() && !IsShielded() && !IsPrivacyVNext())
        return DoS(10, error("CTransaction::CheckTransaction() : vout empty"));
    // Size limits
    size_t nSerializedSize;
    {
        BLOCK_PHASE(BP_CHECKTX_SIZE);
        nSerializedSize = ::GetSerializeSize(*this, SER_NETWORK, PROTOCOL_VERSION);
    }
    if (nSerializedSize > MAX_BLOCK_SIZE)
        return DoS(100, error("CTransaction::CheckTransaction() : size limits failed"));

    // Check for negative or overflow output values
    int64_t nValueOut = 0;
    for (unsigned int i = 0; i < vout.size(); i++)
    {
        const CTxOut& txout = vout[i];
        if (txout.IsEmpty() && !IsCoinBase() && !IsCoinStake())
            return DoS(100, error("CTransaction::CheckTransaction() : txout empty for user transaction"));
        if (txout.nValue < 0)
            return DoS(100, error("CTransaction::CheckTransaction() : txout.nValue negative"));
        if (txout.nValue > MAX_MONEY)
            return DoS(100, error("CTransaction::CheckTransaction() : txout.nValue too high"));
        nValueOut += txout.nValue;
        if (!MoneyRange(nValueOut))
            return DoS(100, error("CTransaction::CheckTransaction() : txout total out of range"));
    }

    // Check for duplicate inputs
    set<COutPoint> vInOutPoints;
    for (const CTxIn& txin : vin)
    {
        if (nVersion == ANON_TXN_VERSION
            && txin.IsAnonInput())
        {
            // -- blank the upper 3 bytes of n to prevent the same keyimage passing with different ring sizes
            COutPoint opTest = txin.prevout;
            opTest.n &= 0xFF;
            if (vInOutPoints.count(opTest))
            {
                if (fDebugRingSig)
                    printf("CheckTransaction() failed - found duplicate keyimage in txn %s\n", GetHash().ToString().c_str());
                return false;
            };
            vInOutPoints.insert(opTest);
            continue;
        };

        if (vInOutPoints.count(txin.prevout))
            return false;
        vInOutPoints.insert(txin.prevout);
    };

    if (nVersion == ANON_TXN_VERSION)
    {
        // -- Check for duplicate anon outputs
        // NOTE: is this necessary, duplicate coins would not be spendable anyway?
        set<CPubKey> vAnonOutPubkeys;
        CPubKey pkTest;
        for (const CTxOut& txout : vout)
        {
            if (!txout.IsAnonOutput())
                continue;

            const CScript &s = txout.scriptPubKey;
            pkTest = CPubKey(&s[2+1], 33);
            if (vAnonOutPubkeys.count(pkTest))
                return false;
            vAnonOutPubkeys.insert(pkTest);
        };
    };

    if (IsShielded())
    {
        if (IsCoinBase())
            return DoS(100, error("CTransaction::CheckTransaction() : shielded transaction cannot be coinbase"));
        if (IsCoinStake() && nVersion != SHIELDED_TX_VERSION_NULLSTAKE && nVersion != SHIELDED_TX_VERSION_NULLSTAKE_V2 && nVersion != SHIELDED_TX_VERSION_NULLSTAKE_COLD)
            return DoS(100, error("CTransaction::CheckTransaction() : shielded transaction cannot be coinstake"));

        // A NullStake coinstake only ever ADDS the stake reward to the shielded
        // pool (nValueBalance = -reward). A positive balance on a coinstake-shaped
        // tx is an unshield placed under the coinstake exemptions — reject it
        // shape-wide so it can never reach the exempted ConnectInputs paths.
        if (IsCoinStake() && nValueBalance > 0)
            return DoS(100, error("CTransaction::CheckTransaction() : coinstake with positive shielded value balance"));

        if (vShieldedSpend.empty() && vShieldedOutput.empty())
            return DoS(100, error("CTransaction::CheckTransaction() : shielded tx has no shielded components"));

        if (vShieldedSpend.size() > MAX_SHIELDED_INPUTS)
            return DoS(100, error("CTransaction::CheckTransaction() : too many shielded spends (%u > %u)",
                                  (unsigned int)vShieldedSpend.size(), (unsigned int)MAX_SHIELDED_INPUTS));
        if (vShieldedOutput.size() > MAX_SHIELDED_OUTPUTS)
            return DoS(100, error("CTransaction::CheckTransaction() : too many shielded outputs (%u > %u)",
                                  (unsigned int)vShieldedOutput.size(), (unsigned int)MAX_SHIELDED_OUTPUTS));

        for (const CShieldedOutputDescription& output : vShieldedOutput)
        {
            if (output.nRetiredMintType != 0)
                return DoS(100, error("CTransaction::CheckTransaction() : retired shielded output extension"));
            if (output.vchRetiredMintLink.size() > RETIRED_NULLSTAKE_MINT_LINK_SIZE)
                return DoS(100, error("CTransaction::CheckTransaction() : retired shielded output link too large (%u > %u)",
                                      (unsigned int)output.vchRetiredMintLink.size(),
                                      (unsigned int)RETIRED_NULLSTAKE_MINT_LINK_SIZE));
        }

        if (nValueBalance < -MAX_MONEY || nValueBalance > MAX_MONEY)
            return DoS(100, error("CTransaction::CheckTransaction() : shielded nValueBalance out of range"));

        set<uint256> vNullifiers;
        for (const CShieldedSpendDescription& spend : vShieldedSpend)
        {
            if (spend.vchRk.size() > SHIELDED_SPEND_AUTH_KEY_MAX_SIZE)
                return DoS(100, error("CTransaction::CheckTransaction() : shielded spend rk too large (%u > %u)",
                                      (unsigned int)spend.vchRk.size(),
                                      (unsigned int)SHIELDED_SPEND_AUTH_KEY_MAX_SIZE));
            if (spend.vchSpendAuthSig.size() > SHIELDED_SPEND_AUTH_SIG_SIZE)
                return DoS(100, error("CTransaction::CheckTransaction() : shielded spend authorization signature too large (%u > %u)",
                                      (unsigned int)spend.vchSpendAuthSig.size(),
                                      (unsigned int)SHIELDED_SPEND_AUTH_SIG_SIZE));
            if (spend.vchLelantusProof.size() > SHIELDED_TX_FIELD_MAX_WIRE_SIZE)
                return DoS(100, error("CTransaction::CheckTransaction() : shielded spend Lelantus proof too large (%u > %u)",
                                      (unsigned int)spend.vchLelantusProof.size(),
                                      (unsigned int)SHIELDED_TX_FIELD_MAX_WIRE_SIZE));
            if (spend.vAnonSet.size() > (size_t)LELANTUS_MAX_SET_SIZE)
                return DoS(100, error("CTransaction::CheckTransaction() : shielded spend anonymity set too large (%u > %u)",
                                      (unsigned int)spend.vAnonSet.size(),
                                      (unsigned int)LELANTUS_MAX_SET_SIZE));
            if (spend.vchNullifierPoint.size() > NULLIFIER_POINT_SIZE)
                return DoS(100, error("CTransaction::CheckTransaction() : shielded spend nullifier point too large (%u > %u)",
                                      (unsigned int)spend.vchNullifierPoint.size(),
                                      (unsigned int)NULLIFIER_POINT_SIZE));
            if (spend.vchNullifierBindingProof.size() > NULLIFIER_BINDING_PROOF_SIZE)
                return DoS(100, error("CTransaction::CheckTransaction() : shielded spend nullifier binding proof too large (%u > %u)",
                                      (unsigned int)spend.vchNullifierBindingProof.size(),
                                      (unsigned int)NULLIFIER_BINDING_PROOF_SIZE));

            if (spend.nullifier == 0)
                return DoS(100, error("CTransaction::CheckTransaction() : zero shielded nullifier"));

            if (vNullifiers.count(spend.nullifier))
                return DoS(100, error("CTransaction::CheckTransaction() : duplicate shielded nullifier"));
            vNullifiers.insert(spend.nullifier);
        }

        if (IsDSP())
        {
            if (nBestHeight < FORK_HEIGHT_DSP)
                return DoS(100, error("CTransaction::CheckTransaction() : DSP transactions not active until height %d", FORK_HEIGHT_DSP));

            if (nPrivacyMode > PRIVACY_MODE_MASK)
                return DoS(100, error("CTransaction::CheckTransaction() : invalid privacy mode %d (max 7)", nPrivacyMode));

            bool fHideAmount   = DSP_HideAmount(nPrivacyMode);
            bool fHideSender   = DSP_HideSender(nPrivacyMode);
            bool fHideReceiver = DSP_HideReceiver(nPrivacyMode);

            for (size_t i = 0; i < vShieldedSpend.size(); i++)
            {
                const CShieldedSpendDescription& spend = vShieldedSpend[i];
                if (!fHideAmount)
                {
                    if (spend.nPlaintextValue < 0 || spend.nPlaintextValue > MAX_MONEY)
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP spend %u invalid plaintext value", (unsigned int)i));
                    if (spend.vchPlaintextBlind.size() != 32)
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP spend %u missing blinding factor", (unsigned int)i));
                }
                else
                {
                    if (spend.nPlaintextValue != -1)
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP spend %u has plaintext value in hidden-amount mode", (unsigned int)i));
                    if (!spend.vchPlaintextBlind.empty())
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP spend %u has blinding factor in hidden-amount mode", (unsigned int)i));
                }
                if (!fHideSender)
                {
                    if (!spend.vchLelantusProof.empty() || !spend.vAnonSet.empty())
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP spend %u has Lelantus proof in public-sender mode", (unsigned int)i));
                }
            }

            for (size_t i = 0; i < vShieldedOutput.size(); i++)
            {
                const CShieldedOutputDescription& output = vShieldedOutput[i];
                if (!fHideAmount)
                {
                    if (output.nPlaintextValue < 0 || output.nPlaintextValue > MAX_MONEY)
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP output %u invalid plaintext value", (unsigned int)i));
                    if (output.vchPlaintextBlind.size() != 32)
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP output %u missing blinding factor", (unsigned int)i));
                }
                else
                {
                    if (output.nPlaintextValue != -1)
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP output %u has plaintext value in hidden-amount mode", (unsigned int)i));
                    if (!output.vchPlaintextBlind.empty())
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP output %u has blinding factor in hidden-amount mode", (unsigned int)i));
                }
                if (fHideReceiver)
                {
                    if (!output.vchRecipientScript.empty())
                        return DoS(100, error("CTransaction::CheckTransaction() : DSP output %u has public recipient in hidden-receiver mode", (unsigned int)i));
                }
            }
        }
    };

    if (IsCoinBase())
    {
        if (vin[0].scriptSig.size() < 2 || vin[0].scriptSig.size() > 100)
            return DoS(100, error("CTransaction::CheckTransaction() : coinbase script size is invalid"));
    }
    else
    {
        for (const CTxIn& txin : vin)
            if (txin.prevout.IsNull())
                return DoS(10, error("CTransaction::CheckTransaction() : prevout is null"));
    } //New ban code for hybrid collateralnodes and FMPS - Not for prime time yet, may or may not be used
	/*
	else
	{
		BOOST_FOREACH(const CTxIn& txin, vin)
			if (txin.prevout.IsBanned()){ // new function that checks if the txin.prevout matches an address
				txin.prevout.SetNull(); // this should set the UTXO to null
				return DoS(10, error("CheckTransaction(): You have been caught trying to cheat. Kthxbai"));
			}
	}
	*/
    //return hooks->CheckTransaction(*this);
    return true;
}

int64_t CTransaction::GetMinFee(unsigned int nBlockSize, enum GetMinFee_mode mode, unsigned int nBytes) const
{
    // Base fee is either MIN_TX_FEE or MIN_RELAY_TX_FEE for standard txns, and MIN_TX_FEE_ANON for anon txns

    if (nVersion == ANON_TXN_VERSION || IsShielded())
        mode = GMF_ANON;

    int64_t nBaseFee;
    switch (mode)
    {
        case GMF_RELAY: nBaseFee = MIN_RELAY_TX_FEE; break;
        case GMF_ANON:  nBaseFee = MIN_TX_FEE_ANON;  break;
        default:        nBaseFee = MIN_TX_FEE;       break;
    };

    unsigned int nNewBlockSize = nBlockSize + nBytes;
    int64_t nMinFee = (1 + (int64_t)nBytes / 1000) * nBaseFee;

    // To limit dust spam, require MIN_TX_FEE/MIN_RELAY_TX_FEE if any output is less than 0.01
    if (nMinFee < nBaseFee)
    {
        for (const CTxOut& txout : vout)
            if (txout.nValue < CENT)
                nMinFee = nBaseFee;
    };

    // Raise the price as the block approaches full
    if (mode != GMF_ANON && nBlockSize != 1 && nNewBlockSize >= MAX_BLOCK_SIZE_GEN/2)
    {
        if (nNewBlockSize >= MAX_BLOCK_SIZE_GEN)
            return MAX_MONEY;
        nMinFee *= MAX_BLOCK_SIZE_GEN / (MAX_BLOCK_SIZE_GEN - nNewBlockSize);
    };

    if (!MoneyRange(nMinFee))
        nMinFee = MAX_MONEY;
    return nMinFee;
}

// The chain context every payload must declare to be ours. Lives here because the
// genesis constants do; the FFI layer stamps it onto each validation request so the
// network id and genesis hash are consensus-checked with the rest of the header.
uint8_t PrivacyVNextLocalNetworkId()
{
    if (fRegTest)
        return 2;
    return fTestNet ? 1 : 0;
}

void PrivacyVNextLocalGenesis(unsigned char out[32])
{
    std::memcpy(out, GetGenesisBlockHash().begin(), 32);
}

// What an IV5 payload commits of its transaction's transparent side: vin prevouts, vout,
// nLockTime, and a coinbase's BIP34 height push. scriptSigs and nTime are excluded, so a
// spend's txid stays mutable; key on key image.
static std::vector<unsigned char> CoinbaseHeightPush(const CScript& scriptSig)
{
    CScript::const_iterator pc = scriptSig.begin();
    opcodetype opcode;
    std::vector<unsigned char> vchData;
    if (!scriptSig.GetOp(pc, opcode, vchData))
        return std::vector<unsigned char>();
    return std::vector<unsigned char>(scriptSig.begin(), pc);
}

uint256 GetPrivacyVNextTransparentBinding(const CTransaction& tx)
{
    static const char* pszDomain = "Innova/IV5/TransparentBinding/v2";
    CHashWriter ss(SER_GETHASH, PROTOCOL_VERSION);
    ss.write(pszDomain, strlen(pszDomain));
    ss << (unsigned int)tx.vin.size();
    for (unsigned int i = 0; i < tx.vin.size(); i++)
        ss << tx.vin[i].prevout;
    ss << tx.vout;
    ss << tx.nLockTime;
    if (tx.IsCoinBase())
        ss << CoinbaseHeightPush(tx.vin[0].scriptSig);
    return ss.GetHash();
}

// Operation 9 (finality member registration) is refused at every height; the finality
// certificate needs no committee.
static const char* const IV5_MEMBER_REGISTRATION_REFUSED =
    "IV5 finality member registration is not a valid operation";

// Mempool pre-check on the declared operation byte, before decode. Refuses nothing
// CheckPrivacyVNextNoMemberRegistration would admit.
static bool DeclaresPrivacyVNextMemberRegistration(const CTransaction& tx)
{
    if (!tx.IsPrivacyVNext() || tx.privacyVNext.vchPayload.empty())
        return false;
    uint8_t nOperation = 0;
    uint8_t nDisclosureMask = 0;
    return iv5::ReadDeclaredEnvelope(&tx.privacyVNext.vchPayload[0],
                                     tx.privacyVNext.vchPayload.size(),
                                     nOperation, nDisclosureMask) &&
           nOperation == iv5::NOTE_FINALITY_MEMBER_REGISTER;
}

bool CheckPrivacyVNextNoMemberRegistration(const PrivacyVNextStateEffects& effects,
                                           std::string& strError)
{
    if (!effects.HasMemberKey())
        return true;
    strError = IV5_MEMBER_REGISTRATION_REFUSED;
    return false;
}

bool ConnectPrivacyVNextAttestations(CTxDB& txdb,
                                     const CTransaction& tx,
                                     const PrivacyVNextStateEffects& effects,
                                     int nHeight,
                                     bool fJustCheck,
                                     std::set<uint256>& setBlockAttestations,
                                     const std::set<uint256>& setBlockNullifiers,
                                     bool& fLocalFailure,
                                     std::string& strError)
{
    fLocalFailure = false;
    strError.clear();

    if (!CheckPrivacyVNextNoMemberRegistration(effects, strError))
        return false;

    for (size_t i = 0; i < effects.attestationKeyImages.size(); ++i)
    {
        uint256 keyImage;
        memcpy(keyImage.begin(), effects.attestationKeyImages[i].data(),
               effects.attestationKeyImages[i].size());
        if (!setBlockAttestations.insert(keyImage).second)
        {
            strError = strprintf("duplicate IV5 attestation %s in active DAG block",
                                 keyImage.ToString().substr(0,10).c_str());
            return false;
        }

        // An attestation over a spent note proves nothing about live collateral,
        // so the note must still be unspent when it is made.
        CPrivacyVNextNullifierSpent spent;
        const TxDBReadStatus spentStatus =
            txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent);
        if (spentStatus == TXDB_READ_ERROR)
        {
            fLocalFailure = true;
            strError = strprintf(
                "corrupt IV5 spent-key index for %s; -reindex/resync required",
                keyImage.ToString().substr(0,10).c_str());
            return false;
        }
        if (spentStatus == TXDB_READ_FOUND || setBlockNullifiers.count(keyImage))
        {
            strError = strprintf(
                "IV5 attestation %s names a note already spent by %s",
                keyImage.ToString().substr(0,10).c_str(),
                spent.txnHash.ToString().substr(0,10).c_str());
            return false;
        }

        // One node per note across both attestation operations. The record is never replaced and
        // is erased only by its own disconnect, so connect and disconnect stay exact inverses.
        CPrivacyVNextCollateralAttestation prior;
        const TxDBReadStatus watchStatus =
            txdb.ReadPrivacyVNextCollateralStatus(keyImage, prior);
        if (watchStatus == TXDB_READ_ERROR)
        {
            fLocalFailure = true;
            strError = strprintf(
                "corrupt IV5 collateral index for %s; -reindex/resync required",
                keyImage.ToString().substr(0,10).c_str());
            return false;
        }
        if (watchStatus == TXDB_READ_FOUND)
        {
            strError = strprintf(
                "IV5 collateral %s was already attested by %s",
                keyImage.ToString().substr(0,10).c_str(),
                prior.txnHash.ToString().substr(0,10).c_str());
            return false;
        }

        if (fJustCheck)
            continue;
        const CPrivacyVNextCollateralAttestation attested(
            tx.GetHash(),
            uint256(std::vector<unsigned char>(
                effects.registrationContext.begin(),
                effects.registrationContext.end())),
            nHeight);
        if (!txdb.WritePrivacyVNextCollateral(keyImage, attested))
        {
            fLocalFailure = true;
            strError = "IV5 collateral attestation write failed";
            return false;
        }
    }
    return true;
}

bool DisconnectPrivacyVNextAttestations(CTxDB& txdb,
                                        const CTransaction& tx,
                                        const PrivacyVNextStateEffects& effects,
                                        std::string& strError)
{
    strError.clear();
    for (size_t j = effects.attestationKeyImages.size(); j > 0; --j)
    {
        uint256 keyImage;
        memcpy(keyImage.begin(), effects.attestationKeyImages[j - 1].data(),
               effects.attestationKeyImages[j - 1].size());
        CPrivacyVNextCollateralAttestation attested;
        const TxDBReadStatus status =
            txdb.ReadPrivacyVNextCollateralStatus(keyImage, attested);
        if (status != TXDB_READ_FOUND || attested.txnHash != tx.GetHash())
        {
            strError = strprintf(
                "IV5 collateral undo record is %s or owned by another attestation for %s",
                status == TXDB_READ_NOT_FOUND ? "missing" :
                status == TXDB_READ_ERROR ? "corrupt" : "mismatched",
                keyImage.ToString().substr(0,10).c_str());
            return false;
        }
        if (!txdb.ErasePrivacyVNextCollateral(keyImage))
        {
            strError = "IV5 collateral erase failed";
            return false;
        }
    }
    return true;
}

bool IsPrivacyVNextCollateralRegistered(
    CTxDB& txdb,
    const uint256& keyImage,
    CPrivacyVNextCollateralAttestation& attestedOut,
    bool& fLocalFailure)
{
    attestedOut = CPrivacyVNextCollateralAttestation();
    fLocalFailure = false;

    const TxDBReadStatus watchStatus =
        txdb.ReadPrivacyVNextCollateralStatus(keyImage, attestedOut);
    if (watchStatus == TXDB_READ_ERROR)
    {
        fLocalFailure = true;
        return false;
    }
    if (watchStatus != TXDB_READ_FOUND)
        return false;

    CPrivacyVNextNullifierSpent spent;
    const TxDBReadStatus spentStatus =
        txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent);
    if (spentStatus == TXDB_READ_ERROR)
    {
        fLocalFailure = true;
        return false;
    }
    // The spend is the deregistration. Nothing is erased for it: the record stays
    // and stops meaning "registered", which is what makes a reorg that
    // reorders the attestation and the spend land the same way on every node.
    return spentStatus != TXDB_READ_FOUND;
}

bool CheckPrivacyVNextTransparentBinding(const CTransaction& tx,
                                         const PrivacyVNextStateEffects& effects,
                                         std::string& strError)
{
    strError.clear();
    const uint256 expected = GetPrivacyVNextTransparentBinding(tx);
    if (!std::equal(effects.transparentBinding.begin(),
                    effects.transparentBinding.end(), expected.begin()))
    {
        strError = "IV5 payload does not bind this transaction's transparent side";
        return false;
    }
    return true;
}

bool CheckPrivacyVNextParameterDigest(
    const PrivacyVNextStateEffects& effects,
    const std::vector<unsigned char>& vchChainDigest,
    std::string& strError)
{
    strError.clear();
    // Only the digest the chain carries: admitting digests compiled into the binary would
    // make one block valid on some nodes and invalid on others.
    if (vchChainDigest.size() != effects.parameterDigest.size() ||
        !std::equal(effects.parameterDigest.begin(),
                    effects.parameterDigest.end(), vchChainDigest.begin()))
    {
        strError = "IV5 payload parameter digest is not the one this chain carries";
        return false;
    }
    return true;
}

static bool ValidatePrivacyVNextFinalizedContext(
    CTxDB& txdb, const CBlockIndex* pindexAnchorTip, int nContextHeight,
    const PrivacyVNextStateEffects& effects,
    bool& fLocalFailure, bool& fUnavailable, std::string& strError,
    int* pnAnchorEpochOut = NULL)
{
    fLocalFailure = false;
    fUnavailable = false;
    strError.clear();
    if (pnAnchorEpochOut)
        *pnAnchorEpochOut = -1;

    // A note finality vote anchors one epoch back and must name the carrier chain's own
    // boundary block; neither is the spend path's rule, so it is judged on its own.
    if (effects.HasVoteBoundary())
        return ValidatePrivacyVNextNoteVoteContext(txdb, pindexAnchorTip, nContextHeight,
                                                   effects, fLocalFailure, fUnavailable,
                                                   strError);

    // The epoch state consulted is fixed by nContextHeight, so a not-yet-produced state is
    // the chain's answer; only an unreadable record is local.
    CEpochState finalizedState;
    int nFinalizedAsOf = 0;
    if (!g_dagManager.GetFinalizedEpochStateAsOf(
            txdb, nContextHeight, finalizedState, fLocalFailure, &nFinalizedAsOf))
    {
        strError = fLocalFailure
                       ? "finalized epoch state cannot be read; -reindex/resync required"
                       : "no finalized epoch state exists at this height";
        return false;
    }

    std::vector<unsigned char> expectedRoot;
    std::vector<unsigned char> expectedParameterDigest;
    uint64_t nExpectedTreeSize = 0;
    if (finalizedState.nSerVersion >= EPOCHSTATE_SER_VERSION_V4)
    {
        // Anchor finality is derived from the finalized height in force here, not read from the
        // record. Accept both finalized and deep-enough epochs: the resolver may return either.
        if (!EpochStateMayAnchorAt(finalizedState, nFinalizedAsOf, nContextHeight))
        {
            strError = strprintf(
                "the anchor epoch is neither finalized nor %d blocks deep",
                EPOCHSTATE_VNEXT_MIN_UNFINALIZED_ANCHOR_DEPTH);
            return false;
        }
        if (finalizedState.vchVNextRoot.size() !=
                EPOCHSTATE_VNEXT_DIGEST_SIZE ||
            finalizedState.vchVNextParameterDigest.size() !=
                EPOCHSTATE_VNEXT_DIGEST_SIZE)
        {
            fLocalFailure = true;
            strError = "persisted finalized IV5 epoch state is malformed";
            return false;
        }
        expectedRoot = finalizedState.vchVNextRoot;
        expectedParameterDigest = finalizedState.vchVNextParameterDigest;
        nExpectedTreeSize = finalizedState.nVNextTreeSize;
    }
    else
    {
        if (!effects.keyImages.empty())
        {
            strError = "no finalized IV5 root is available for a spend";
            return false;
        }
        PrivacyVNextEpochSeed seed;
        std::string strSeedError;
        if (!LoadPrivacyVNextEpochSeed(seed, strSeedError))
        {
            fLocalFailure = true;
            strError = "canonical IV5 bootstrap seed is unavailable: " +
                       strSeedError;
            return false;
        }
        expectedRoot = seed.vchRoot;
        expectedParameterDigest = seed.vchParameterDigest;
        nExpectedTreeSize = seed.nTreeSize;
    }

    // A spend may anchor to any of the last few finalized roots; the tree only grows and
    // double spends are caught by the nullifier set.
    // From F a spend's anchor must end a coinbase maturity before its carrier, so a
    // shielded coinbase reward is never spent younger than a transparent one.
    const bool fMatureAnchor =
        IsCNPayeeActiveAtHeight(nContextHeight) && !effects.keyImages.empty();
    bool fAnchorMatches =
        std::equal(effects.finalizedRoot.begin(), effects.finalizedRoot.end(),
                   expectedRoot.begin()) &&
        effects.nFinalizedTreeSize == nExpectedTreeSize &&
        (!fMatureAnchor ||
         (int64_t)nContextHeight - finalizedState.nHeightEnd >= nCoinbaseMaturity);
    int nAnchorEpoch = (fAnchorMatches &&
                        finalizedState.nSerVersion >= EPOCHSTATE_SER_VERSION_V4)
                           ? finalizedState.nEpoch
                           : -1;
    if (!fAnchorMatches &&
        finalizedState.nSerVersion >= EPOCHSTATE_SER_VERSION_V4)
    {
        for (int nBack = 1;
             !fAnchorMatches && nBack < EPOCHSTATE_VNEXT_MAX_ANCHOR_AGE_EPOCHS;
             ++nBack)
        {
            CEpochState olderState;
            bool fOlderLocalFailure = false;
            if (!g_dagManager.GetFinalizedEpochStateAsOf(txdb, nContextHeight,
                                                         nBack, olderState,
                                                         &fOlderLocalFailure))
            {
                if (fOlderLocalFailure)
                {
                    fLocalFailure = true;
                    strError = strprintf("epoch-state record %d back from the finalized epoch "
                                         "is unreadable on this node", nBack);
                    return false;
                }
                break;
            }
            // An older anchor is deeper than the one resolved above, so the same
            // finalized-or-deep rule applies and never admits anything shallower.
            if (!EpochStateMayAnchorAt(olderState, nFinalizedAsOf, nContextHeight) ||
                olderState.nSerVersion < EPOCHSTATE_SER_VERSION_V4 ||
                olderState.vchVNextRoot.size() != EPOCHSTATE_VNEXT_DIGEST_SIZE ||
                olderState.vchVNextParameterDigest.size() !=
                    EPOCHSTATE_VNEXT_DIGEST_SIZE)
                continue;
            if (std::equal(effects.finalizedRoot.begin(),
                           effects.finalizedRoot.end(),
                           olderState.vchVNextRoot.begin()) &&
                effects.nFinalizedTreeSize == olderState.nVNextTreeSize &&
                (!fMatureAnchor ||
                 (int64_t)nContextHeight - olderState.nHeightEnd >= nCoinbaseMaturity))
            {
                fAnchorMatches = true;
                nAnchorEpoch = olderState.nEpoch;
                expectedParameterDigest = olderState.vchVNextParameterDigest;
            }
        }
    }
    if (!fAnchorMatches)
    {
        strError = "payload finalized root or tree size does not match consensus state";
        return false;
    }
    // Judged against the digest the anchor epoch carries, which is the same record on
    // every node at this height.
    if (!CheckPrivacyVNextParameterDigest(effects, expectedParameterDigest, strError))
        return false;
    if (pnAnchorEpochOut)
        *pnAnchorEpochOut = nAnchorEpoch;
    return true;
}

bool CheckPrivacyVNextSpendAnchor(CTxDB& txdb, int nContextHeight,
                                  const PrivacyVNextDigest& finalizedRoot,
                                  uint64_t nFinalizedTreeSize,
                                  const PrivacyVNextDigest& parameterDigest,
                                  int& nAnchorEpochOut, bool& fLocalFailure,
                                  std::string& strError)
{
    PrivacyVNextStateEffects effects;
    effects.finalizedRoot = finalizedRoot;
    effects.nFinalizedTreeSize = nFinalizedTreeSize;
    effects.parameterDigest = parameterDigest;
    // A spend: the bootstrap seed anchors shields only.
    effects.keyImages.resize(1);
    bool fUnavailable = false;
    return ValidatePrivacyVNextFinalizedContext(txdb, NULL, nContextHeight, effects,
                                                fLocalFailure, fUnavailable, strError,
                                                &nAnchorEpochOut);
}

// Whether an IV5 transaction's anchor is still inside the consensus window at a height;
// otherwise a miner keeps selecting a transaction its own ConnectBlock rejects.
bool CheckPrivacyVNextFinalizedAnchor(CTxDB& txdb, const CBlockIndex* pindexAnchorTip,
                                      int nHeight, const CTransaction& tx,
                                      std::string& strError,
                                      bool fHoldBeforeCarryStart)
{
    strError.clear();
    if (!tx.IsPrivacyVNext())
        return true;

    PrivacyVNextStateEffects effects;
    const PrivacyVNextPayloadValidation validation =
        ExtractPrivacyVNextPayloadEffects(
            static_cast<uint32_t>(tx.nVersion), tx.privacyVNext.vchPayload,
            effects);
    if (!validation.IsValid())
    {
        strError = validation.strError;
        return false;
    }

    bool fLocalFailure = false;
    bool fUnavailable = false;
    if (fHoldBeforeCarryStart)
        nHeight = GetNoteVoteMempoolContextHeight(effects, nHeight);
    return ValidatePrivacyVNextFinalizedContext(txdb, pindexAnchorTip, nHeight, effects,
                                                fLocalFailure, fUnavailable, strError);
}

bool ValidatePrivacyVNextNoteVoteContext(CTxDB& txdb,
                                         const CBlockIndex* pindexAnchorTip,
                                         int nContextHeight,
                                         const PrivacyVNextStateEffects& effects,
                                         bool& fLocalFailure,
                                         bool& fUnavailable,
                                         std::string& strError)
{
    fLocalFailure = false;
    fUnavailable = false;
    strError.clear();

    if (nContextHeight < 0)
    {
        strError = "an IV5 note finality vote is judged only in a chain context";
        return false;
    }
    // Gated on the decoded effects, not the declared operation byte: the header read is
    // not a decoder.
    if (!IsIV5NoteVoteActiveAtHeight(nContextHeight))
    {
        strError = "IV5 note finality votes are not active at this height";
        return false;
    }
    if (effects.nVoteBoundaryHeight >
        static_cast<uint32_t>(std::numeric_limits<int>::max()))
    {
        strError = "IV5 note finality vote names a boundary height out of range";
        return false;
    }
    const int nBoundaryHeight = static_cast<int>(effects.nVoteBoundaryHeight);
    if (nBoundaryHeight < FORK_HEIGHT_DAG || !IsEpochBoundaryHeight(nBoundaryHeight))
    {
        strError = strprintf("IV5 note finality vote names height %d, which opens no "
                             "post-DAG epoch", nBoundaryHeight);
        return false;
    }
    // R1 of the note lane: an epoch-E note vote connects only in E's own first
    // FINALITY_NOTE_VOTE_INCLUSION_WINDOW blocks; a private epoch's after its carry start.
    const int nCarryStart = IsPrivateFinalityActiveAtBoundary(nBoundaryHeight)
        ? nBoundaryHeight + FINALITY_PRIVATE_VOTE_CARRY_START
        : nBoundaryHeight;
    if (nContextHeight < nCarryStart ||
        nContextHeight >= nBoundaryHeight + FINALITY_NOTE_VOTE_INCLUSION_WINDOW)
    {
        strError = strprintf("IV5 note finality vote for boundary %d is outside its "
                             "inclusion window at height %d",
                             nBoundaryHeight, nContextHeight);
        return false;
    }
    // The predecessor epoch ends at H_E - 1; from F it must be a coinbase maturity old.
    if (IsCNPayeeActiveAtHeight(nContextHeight) &&
        (int64_t)nContextHeight - (nBoundaryHeight - 1) < nCoinbaseMaturity)
    {
        strError = strprintf("IV5 note finality vote for boundary %d is not mature until "
                             "height %d", nBoundaryHeight,
                             nBoundaryHeight - 1 + nCoinbaseMaturity);
        return false;
    }
    const int nEpoch = GetEpochForHeight(nBoundaryHeight);
    if (nEpoch < 1)
    {
        strError = "IV5 note finality vote names an epoch with no predecessor to anchor to";
        return false;
    }

    // In a chain context the named block is by construction an ancestor every node has
    // indexed, so a miss is the producer's choice, identically bad everywhere; a null
    // entry is this node's own corruption.
    uint256 hashBoundary;
    memcpy(hashBoundary.begin(), effects.voteBoundaryHash.data(),
           effects.voteBoundaryHash.size());
    std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hashBoundary);
    if (mi == mapBlockIndex.end())
    {
        strError = "IV5 note finality vote names an unknown epoch boundary block";
        return false;
    }
    if (mi->second == NULL)
    {
        fLocalFailure = true;
        strError = "IV5 note finality vote boundary block index entry is corrupt";
        return false;
    }
    const CBlockIndex* pBoundary = mi->second;
    if (pBoundary->nHeight != nBoundaryHeight)
    {
        strError = "IV5 note finality vote boundary block is not at the height it names";
        return false;
    }
    if (!pBoundary->IsProofOfWork())
    {
        strError = "IV5 note finality votes must name a proof-of-work boundary block";
        return false;
    }
    // Bind the block to the carrier's own ancestors: a sibling branch's boundary is indexed
    // too. With no carrier, refuse (fail closed).
    if (pindexAnchorTip == NULL)
    {
        strError = "IV5 note finality vote judged with no carrier chain to bind it to";
        return false;
    }
    if (GetFinalityAncestorOnChain(pindexAnchorTip, nBoundaryHeight,
                                   FINALITY_ANCESTOR_MAX_WALK) != pBoundary)
    {
        strError = "IV5 note finality vote boundary block is not an ancestor of the carrier";
        return false;
    }
    if (pBoundary->pprev == NULL)
    {
        strError = "IV5 note finality vote boundary block has no predecessor";
        return false;
    }

    // The anchor is epoch state E-1, a function of blocks [H_{E-1}, H_E). A boundary-block
    // mismatch is local state, not the vote's fault; only a root mismatch under a matching
    // identity is.
    const int nAnchorEpoch = nEpoch - 1;
    CEpochState anchorState;
    if (!txdb.ReadEpochState(nAnchorEpoch, anchorState))
    {
        if (txdb.ProbeEpochState(nAnchorEpoch) != TXDB_READ_NOT_FOUND)
        {
            fLocalFailure = true;
            strError = strprintf("epoch state %d cannot be read; -reindex/resync required",
                                 nAnchorEpoch);
            return false;
        }
        fUnavailable = true;
        strError = strprintf("epoch state %d is not available on this node yet",
                             nAnchorEpoch);
        return false;
    }
    if (anchorState.nEpoch != nAnchorEpoch ||
        anchorState.nHeightEnd != nBoundaryHeight - 1 ||
        anchorState.hashBoundaryBlock != pBoundary->pprev->GetBlockHash())
    {
        fUnavailable = true;
        strError = strprintf("epoch state %d on this node is not the carrier chain's",
                             nAnchorEpoch);
        return false;
    }
    if (anchorState.nSerVersion < EPOCHSTATE_SER_VERSION_V4)
    {
        strError = strprintf("epoch state %d carries no IV5 root to anchor a vote to",
                             nAnchorEpoch);
        return false;
    }
    if (anchorState.vchVNextRoot.size() != EPOCHSTATE_VNEXT_DIGEST_SIZE ||
        anchorState.vchVNextParameterDigest.size() != EPOCHSTATE_VNEXT_DIGEST_SIZE)
    {
        fLocalFailure = true;
        strError = strprintf("persisted IV5 epoch state %d is malformed", nAnchorEpoch);
        return false;
    }
    if (!std::equal(effects.finalizedRoot.begin(), effects.finalizedRoot.end(),
                    anchorState.vchVNextRoot.begin()) ||
        effects.nFinalizedTreeSize != anchorState.nVNextTreeSize)
    {
        strError = strprintf("IV5 note finality vote is not anchored to epoch state %d",
                             nAnchorEpoch);
        return false;
    }
    return CheckPrivacyVNextParameterDigest(effects, anchorState.vchVNextParameterDigest,
                                            strError);
}

// First height at which an epoch's note vote connects: the carry start, or from F the
// predecessor's coinbase maturity, whichever is later.
int GetNoteVoteCarryStartHeight(int nBoundary)
{
    const int nBase = IsPrivateFinalityActiveAtBoundary(nBoundary)
        ? nBoundary + FINALITY_PRIVATE_VOTE_CARRY_START : nBoundary;
    if (!IsCNPayeeActiveAtHeight(nBase))
        return nBase;
    return std::max<int64_t>(nBase, (int64_t)nBoundary - 1 + nCoinbaseMaturity);
}

int GetNoteVoteMempoolContextHeight(const PrivacyVNextStateEffects& effects, int nNextHeight)
{
    if (!effects.HasVoteBoundary() ||
        effects.nVoteBoundaryHeight > static_cast<uint32_t>(std::numeric_limits<int>::max()))
        return nNextHeight;
    const int nBoundary = static_cast<int>(effects.nVoteBoundaryHeight);
    // Held, not refused, until the carry start.
    const int nCarryStart = GetNoteVoteCarryStartHeight(nBoundary);
    if (nNextHeight >= nBoundary && nNextHeight < nCarryStart &&
        nCarryStart < nBoundary + FINALITY_NOTE_VOTE_INCLUSION_WINDOW)
        return nCarryStart;
    return nNextHeight;
}

bool CheckPrivacyVNextNoteVoteCarrier(const CTransaction& tx,
                                      const PrivacyVNextStateEffects& effects,
                                      std::string& strError)
{
    strError.clear();
    if (!effects.HasVoteBoundary())
        return true;
    // A coinbase's single null input is refused by the same rule.
    if (!tx.vin.empty() || !tx.vout.empty())
    {
        strError = "IV5 note finality vote carries a transparent side";
        return false;
    }
    // Fields outside the proof binding are pinned, so a relay cannot re-stamp a vote.
    if (effects.nVoteBoundaryHeight <= (uint64_t)std::numeric_limits<int>::max() &&
        IsPrivateFinalityActiveForEpoch(GetEpochForHeight((int)effects.nVoteBoundaryHeight)) &&
        (tx.nVersion != SHIELDED_TX_VERSION_DSP || tx.nTime != 0 || tx.nLockTime != 0))
    {
        strError = "IV5 note finality vote is not in canonical form (version, nTime, nLockTime)";
        return false;
    }
    return true;
}

bool IsPrivacyVNextNoteVoteShape(const CTransaction& tx)
{
    if (!tx.IsPrivacyVNext() || tx.privacyVNext.vchPayload.empty())
        return false;
    if (!tx.vin.empty() || !tx.vout.empty())
        return false;
    uint8_t nOperation = 0;
    uint8_t nDisclosureMask = 0;
    if (!iv5::ReadDeclaredEnvelope(&tx.privacyVNext.vchPayload[0],
                                   tx.privacyVNext.vchPayload.size(),
                                   nOperation, nDisclosureMask))
        return false;
    return iv5::IsNoteFinalityVoteOperation(nOperation);
}

unsigned int CountPrivacyVNextNoteVoteShapes(const CBlock& block)
{
    unsigned int nCount = 0;
    for (size_t i = 0; i < block.vtx.size(); ++i)
        if (IsPrivacyVNextNoteVoteShape(block.vtx[i]))
            ++nCount;
    return nCount;
}

// Raw note-vote shape count per block hash: a pure function of the block bytes, so a hit
// and a disk read always agree.
static CCriticalSection cs_noteVoteShapeMemo;
static std::map<uint256, unsigned int> mapNoteVoteShapeMemo;
static const size_t NOTE_VOTE_SHAPE_MEMO_MAX = 100000;

void MemoPrivacyVNextNoteVoteShapes(const uint256& hashBlock, unsigned int nShapes)
{
    LOCK(cs_noteVoteShapeMemo);
    if (mapNoteVoteShapeMemo.size() >= NOTE_VOTE_SHAPE_MEMO_MAX)
        mapNoteVoteShapeMemo.clear();
    mapNoteVoteShapeMemo[hashBlock] = nShapes;
}

static bool LookupPrivacyVNextNoteVoteShapes(const uint256& hashBlock, unsigned int& nShapesOut)
{
    LOCK(cs_noteVoteShapeMemo);
    std::map<uint256, unsigned int>::const_iterator it = mapNoteVoteShapeMemo.find(hashBlock);
    if (it == mapNoteVoteShapeMemo.end())
        return false;
    nShapesOut = it->second;
    return true;
}

bool CountConnectedPrivacyVNextNoteVotes(const CBlockIndex* pindexFrom,
                                         int nBoundaryHeight,
                                         unsigned int nStopAfter,
                                         unsigned int& nCountOut,
                                         std::string& strError)
{
    nCountOut = 0;
    strError.clear();
    // A connected block carries only payloads ConnectBlock validated, so the operation
    // its header declares is the operation that was proved.
    int nSteps = 0;
    for (const CBlockIndex* p = pindexFrom;
         p != NULL && p->nHeight >= nBoundaryHeight &&
         nSteps < FINALITY_NOTE_VOTE_INCLUSION_WINDOW;
         p = p->pprev, ++nSteps)
    {
        const uint256 hashBlock = p->GetBlockHash();
        unsigned int nShapes = 0;
        if (!LookupPrivacyVNextNoteVoteShapes(hashBlock, nShapes))
        {
            CBlock block;
            if (!block.ReadFromDisk(p))
            {
                strError = strprintf("block %s at height %d cannot be read for the IV5 "
                                     "note-vote count",
                                     hashBlock.ToString().substr(0,10).c_str(),
                                     p->nHeight);
                return false;
            }
            nShapes = CountPrivacyVNextNoteVoteShapes(block);
            MemoPrivacyVNextNoteVoteShapes(hashBlock, nShapes);
        }
        nCountOut += nShapes;
        if (nCountOut > nStopAfter)
            return true;
    }
    return true;
}

// Mempool note votes per epoch. Entries whose tx left the pool are dropped on count.
static CCriticalSection cs_mempoolNoteVoteEpochs;
static std::map<uint256, int> mapMempoolNoteVoteEpoch;

static unsigned int CountMempoolNoteVotesForEpoch(int nEpoch, int nTipEpoch)
{
    std::vector<uint256> vTxids;
    {
        LOCK(cs_mempoolNoteVoteEpochs);
        for (const auto& pair : mapMempoolNoteVoteEpoch)
            vTxids.push_back(pair.first);
    }
    std::set<uint256> setGone;
    for (const uint256& txid : vTxids)
        if (!mempool.exists(txid))
            setGone.insert(txid);
    LOCK(cs_mempoolNoteVoteEpochs);
    unsigned int nCount = 0;
    for (std::map<uint256, int>::iterator it = mapMempoolNoteVoteEpoch.begin();
         it != mapMempoolNoteVoteEpoch.end(); )
    {
        if (setGone.count(it->first) || it->second < nTipEpoch - 1)
        {
            mapMempoolNoteVoteEpoch.erase(it++);
            continue;
        }
        if (it->second == nEpoch)
            nCount++;
        ++it;
    }
    return nCount;
}

void RecordMempoolNoteVoteEpoch(const uint256& txid, int nEpoch)
{
    LOCK(cs_mempoolNoteVoteEpochs);
    mapMempoolNoteVoteEpoch[txid] = nEpoch;
}

static CCriticalSection cs_ownNoteVoteOrigins;
static std::set<uint256> setOwnNoteVoteOrigins;

void MarkOwnNoteVoteOrigin(const uint256& txid)
{
    LOCK(cs_ownNoteVoteOrigins);
    if (setOwnNoteVoteOrigins.size() > 1024)
        setOwnNoteVoteOrigins.clear();
    setOwnNoteVoteOrigins.insert(txid);
}

bool IsOwnNoteVoteOrigin(const uint256& txid)
{
    LOCK(cs_ownNoteVoteOrigins);
    return setOwnNoteVoteOrigins.count(txid) != 0;
}

bool IsDandelionStemPhase(const uint256& txid)
{
    if (!dandelionState.IsEnabled())
        return false;
    CDandelionTxState state;
    return dandelionState.GetTxState(txid, state) && state.phase == DANDELION_STEM;
}

NoteVoteGateResult CheckNoteVotePreProofGate(CTxDB& txdb, const CTransaction& tx,
                                             int nNextHeight, int* pnEpochOut,
                                             std::string& strError)
{
    strError.clear();
    if (pnEpochOut)
        *pnEpochOut = -1;
    if (!IsPrivacyVNextNoteVoteShape(tx))
        return NOTE_VOTE_GATE_NOT_A_VOTE;

    // Structure only: this read never accepts, it only refuses before the proof runs.
    PrivacyVNextStateEffects effects;
    const PrivacyVNextPayloadValidation decoded =
        ExtractPrivacyVNextPayloadEffectsAssumeValid(
            static_cast<uint32_t>(tx.nVersion), tx.privacyVNext.vchPayload, effects);
    if (!decoded.IsValid() || !effects.HasVoteBoundary())
    {
        strError = "note vote payload does not decode";
        return NOTE_VOTE_GATE_REFUSED;
    }
    if (effects.nVoteBoundaryHeight > static_cast<uint32_t>(std::numeric_limits<int>::max()))
    {
        strError = "note vote boundary out of range";
        return NOTE_VOTE_GATE_REFUSED;
    }
    const int nBoundary = static_cast<int>(effects.nVoteBoundaryHeight);
    if (nBoundary < FORK_HEIGHT_DAG || !IsEpochBoundaryHeight(nBoundary))
    {
        strError = "note vote names no epoch boundary";
        return NOTE_VOTE_GATE_REFUSED;
    }
    const int nEpoch = GetEpochForHeight(nBoundary);
    if (pnEpochOut)
        *pnEpochOut = nEpoch;
    const int nContext = GetNoteVoteMempoolContextHeight(effects, nNextHeight);
    const int nCarryStart = GetNoteVoteCarryStartHeight(nBoundary);
    if (nContext < nCarryStart || nContext >= nBoundary + FINALITY_NOTE_VOTE_INCLUSION_WINDOW)
    {
        strError = "note vote is outside its inclusion window";
        return NOTE_VOTE_GATE_REFUSED;
    }
    std::string strCarrier;
    if (!CheckPrivacyVNextNoteVoteCarrier(tx, effects, strCarrier))
    {
        strError = strCarrier;
        return NOTE_VOTE_GATE_INVALID;
    }
    // Same refusals, and the same words, as the full path below: a private-epoch vote's
    // key image is never replaceable, so a re-stamped copy cannot displace the first.
    const bool fPrivateVote = IsPrivateFinalityActiveForEpoch(nEpoch);
    for (size_t i = 0; i < effects.keyImages.size(); ++i)
    {
        uint256 keyImage;
        memcpy(keyImage.begin(), effects.keyImages[i].data(), effects.keyImages[i].size());
        if (fPrivateVote)
        {
            LOCK(mempool.cs);
            std::map<uint256, CShieldedNullifierSpent>::const_iterator it =
                mempool.mapPrivacyVNextNullifier.find(keyImage);
            if (it != mempool.mapPrivacyVNextNullifier.end())
            {
                strError = strprintf("IV5 spent key %s is reserved by %s",
                                     keyImage.ToString().substr(0,10).c_str(),
                                     it->second.txnHash.ToString().substr(0,10).c_str());
                return NOTE_VOTE_GATE_REFUSED;
            }
        }
        CPrivacyVNextNullifierSpent spent;
        const TxDBReadStatus status = txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent);
        if (status == TXDB_READ_FOUND)
        {
            strError = strprintf("IV5 spent key %s was already consumed by %s",
                                 keyImage.ToString().substr(0,10).c_str(),
                                 spent.txnHash.ToString().substr(0,10).c_str());
            return NOTE_VOTE_GATE_REFUSED;
        }
        // An unreadable index is not this vote's fault; the full path reports it.
        if (status != TXDB_READ_NOT_FOUND)
            break;
    }
    const int nTipEpoch = pindexBest ? GetEpochForHeight(pindexBest->nHeight) : nEpoch;
    if (pindexBest)
    {
        unsigned int nConnected = 0;
        std::string strCount;
        if (CountConnectedPrivacyVNextNoteVotes(pindexBest, nBoundary,
                                                FINALITY_MAX_EPOCH_NOTE_VOTES, nConnected, strCount) &&
            nConnected >= FINALITY_MAX_EPOCH_NOTE_VOTES)
        {
            strError = "the epoch's note votes are already connected in full";
            return NOTE_VOTE_GATE_REFUSED;
        }
    }
    if (CountMempoolNoteVotesForEpoch(nEpoch, nTipEpoch) >= FINALITY_PRIVATE_MEMPOOL_EPOCH_VOTES)
    {
        strError = "the mempool holds the epoch's note-vote limit";
        return NOTE_VOTE_GATE_REFUSED;
    }
    return NOTE_VOTE_GATE_PASSED;
}

void CPeerNoteVoteRefusals::Roll(int nTipEpoch)
{
    if (nTipEpoch != nEpoch)
    {
        nEpoch = nTipEpoch;
        mapCount.Clear();
    }
}

bool CPeerNoteVoteRefusals::AtCap(const CAddress& addr, int nTipEpoch)
{
    LOCK(cs);
    Roll(nTipEpoch);
    return mapCount.Get(addr) >= FINALITY_PRIVATE_PEER_EPOCH_VOTES;
}

void CPeerNoteVoteRefusals::Record(const CAddress& addr, int nTipEpoch)
{
    LOCK(cs);
    Roll(nTipEpoch);
    mapCount.Increment(addr);
}

bool CheckPrivacyVNextNoteVoteCaps(unsigned int nBlockVotes,
                                   unsigned int nPriorWindowVotes,
                                   std::string& strError,
                                   int nEpoch)
{
    strError.clear();
    const int nBlockCap = GetFinalityMaxBlockNoteVotes(nEpoch);
    if (nBlockVotes > static_cast<unsigned int>(nBlockCap))
    {
        strError = strprintf("more than %d IV5 note finality votes in one block", nBlockCap);
        return false;
    }
    if (nPriorWindowVotes > FINALITY_MAX_EPOCH_NOTE_VOTES ||
        nBlockVotes > FINALITY_MAX_EPOCH_NOTE_VOTES - nPriorWindowVotes)
    {
        strError = strprintf("more than %u IV5 note finality votes in one epoch's "
                             "inclusion window",
                             FINALITY_MAX_EPOCH_NOTE_VOTES);
        return false;
    }
    return true;
}

bool GetPrivacyVNextNoteVoteMintTotal(const CBlockIndex* pindexWindowTop,
                                      int nSettlementEpoch,
                                      int64_t& nTotalOut,
                                      bool& fLocalFailure,
                                      std::string& strError)
{
    nTotalOut = 0;
    fLocalFailure = false;
    strError.clear();
    if (pindexWindowTop == NULL)
        return true;
    // A window top below the lane's fork height can carry no vote, so no block is read and
    // settlement stays as cheap as without the lane.
    if (!IsIV5NoteVoteActiveAtHeight(pindexWindowTop->nHeight))
        return true;

    // Bound the epoch number before the boundary arithmetic multiplies it, the way the
    // accrual range does: rejecting the product afterwards would be reading an overflow.
    if (nSettlementEpoch < 1)
        return true;
    const int64_t nBoundary64 = GetEpochBoundaryHeight64(nSettlementEpoch);
    if (nBoundary64 > (int64_t)std::numeric_limits<int>::max())
        return true;
    const int nBoundaryHeight = (int)nBoundary64;
    const int64_t nReward = GetFinalityNoteVoteReward(nSettlementEpoch);
    if (nReward <= 0)
        return true;

    unsigned int nVotes = 0;
    if (!CountConnectedPrivacyVNextNoteVotes(pindexWindowTop, nBoundaryHeight,
                                             FINALITY_MAX_EPOCH_NOTE_VOTES, nVotes,
                                             strError))
    {
        fLocalFailure = true;
        return false;
    }
    // ConnectBlock refuses the block that would take the window past the cap, so an
    // ancestor chain that is over it did not connect here. Fail closed rather than
    // subtract more than the budget holds.
    if (nVotes > FINALITY_MAX_EPOCH_NOTE_VOTES)
    {
        strError = strprintf("epoch %d window carries %u note finality votes, above the "
                             "cap of %u", nSettlementEpoch, nVotes,
                             FINALITY_MAX_EPOCH_NOTE_VOTES);
        return false;
    }
    nTotalOut = (int64_t)nVotes * nReward;
    return true;
}

PrivacyVNextSpendResult ConnectPrivacyVNextSpentKeys(CTxDB& txdb,
                                                     const CTransaction& tx,
                                                     const PrivacyVNextStateEffects& effects,
                                                     int nHeight,
                                                     bool fJustCheck,
                                                     std::set<uint256>& setBlockKeyImages,
                                                     std::string& strError)
{
    strError.clear();
    for (size_t i = 0; i < effects.keyImages.size(); ++i)
    {
        uint256 keyImage;
        memcpy(keyImage.begin(), effects.keyImages[i].data(),
               effects.keyImages[i].size());
        if (!setBlockKeyImages.insert(keyImage).second)
        {
            strError = strprintf("duplicate IV5 spent key %s in active DAG block",
                                 keyImage.ToString().substr(0,10).c_str());
            return PRIVACY_VNEXT_SPEND_INVALID;
        }

        CPrivacyVNextNullifierSpent prior;
        const TxDBReadStatus status =
            txdb.ReadPrivacyVNextNullifierStatus(keyImage, prior);
        if (status == TXDB_READ_ERROR)
        {
            strError = strprintf("corrupt IV5 spent-key index for %s; "
                                 "-reindex/resync required",
                                 keyImage.ToString().substr(0,10).c_str());
            return PRIVACY_VNEXT_SPEND_INDEX_CORRUPT;
        }
        if (status == TXDB_READ_FOUND)
        {
            strError = strprintf("IV5 spent key %s was already consumed by %s",
                                 keyImage.ToString().substr(0,10).c_str(),
                                 prior.txnHash.ToString().substr(0,10).c_str());
            return PRIVACY_VNEXT_SPEND_INVALID;
        }

        if (!fJustCheck)
        {
            // The height this key was consumed at, so a reader anchored to a settled
            // height can ask whether the spend is inside its anchor instead of whether
            // this node happens to hold the record.
            CPrivacyVNextNullifierSpent spent;
            spent.txnHash = tx.GetHash();
            spent.nIndex = i;
            spent.nHeight = nHeight;
            if (!txdb.WritePrivacyVNextNullifier(keyImage, spent))
            {
                strError = "IV5 spent-key write failed";
                return PRIVACY_VNEXT_SPEND_WRITE_FAILED;
            }
        }
    }
    return PRIVACY_VNEXT_SPEND_OK;
}

PrivacyVNextUndoResult DisconnectPrivacyVNextSpentKeys(CTxDB& txdb,
                                                       const CTransaction& tx,
                                                       const PrivacyVNextStateEffects& effects,
                                                       int nHeight,
                                                       std::string& strError)
{
    strError.clear();
    for (size_t j = effects.keyImages.size(); j > 0; --j)
    {
        uint256 keyImage;
        memcpy(keyImage.begin(), effects.keyImages[j - 1].data(),
               effects.keyImages[j - 1].size());
        CPrivacyVNextNullifierSpent spent;
        const TxDBReadStatus status =
            txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent);
        // The height is part of what connecting the block wrote, so undoing it has to
        // find the height it wrote and no other: a record placed at a different height
        // belongs to a block this one is not.
        if (status != TXDB_READ_FOUND ||
            spent.txnHash != tx.GetHash() ||
            spent.nIndex != j - 1 ||
            spent.nHeight != nHeight)
        {
            strError = strprintf("IV5 spent-key undo record is %s or owned by another "
                                 "input for %s",
                                 status == TXDB_READ_NOT_FOUND ? "missing" :
                                 status == TXDB_READ_ERROR ? "corrupt" : "mismatched",
                                 keyImage.ToString().substr(0,10).c_str());
            return PRIVACY_VNEXT_UNDO_MISMATCH;
        }
        if (!txdb.ErasePrivacyVNextNullifier(keyImage))
        {
            strError = "IV5 spent-key erase failed";
            return PRIVACY_VNEXT_UNDO_ERASE_FAILED;
        }
    }
    return PRIVACY_VNEXT_UNDO_OK;
}

// The ancestry rule the gate rests on, separated from where the hash comes from so it can
// be tested directly. A block qualifies only when it IS the named block or lies on the
// selected-parent path to it; a block at the same height on any other branch does not.
bool IsPrivacyVNextAssumeValidAncestorOf(const uint256& hashAssumeValid,
                                         const CBlockIndex* pindex)
{
    if (pindex == NULL || hashAssumeValid == 0)
        return false;
    // Looked up every call rather than cached: the index entry may not exist yet when the
    // first blocks connect, and a cached miss would disable the gate for the whole run.
    std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hashAssumeValid);
    if (mi == mapBlockIndex.end() || mi->second == NULL)
        return DAGHeadersIsAssumeValidAncestor(hashAssumeValid, pindex);
    const CBlockIndex* pAssumeValid = mi->second;
    // Height first: GetAncestor above the tip would walk the whole chain to answer no.
    if (pindex->nHeight > pAssumeValid->nHeight)
        return false;
    return pAssumeValid->GetAncestor(pindex->nHeight) == pindex;
}

// Background verification: re-proves payloads assume-valid skipped. The only state is
// the walk height.

bool IsPrivacyVNextAssumeValidAncestor(const CBlockIndex* pindex);

// Where verification starts. Nothing shielded exists below the boundary that introduced
// it, so every block under that height has no payload to prove.
static int PrivacyVNextVerifyFloor()
{
    if (!IsBoundaryBConfigured())
        return -1;
    return FORK_HEIGHT_BOUNDARY_B;
}

int GetPrivacyVNextVerifiedHeight()
{
    CTxDB txdb("r");
    int nHeight = 0;
    if (!txdb.ReadPrivacyVNextVerifiedHeight(nHeight))
        return PrivacyVNextVerifyFloor() - 1;
    return nHeight;
}

// The active block a verification pass is owed, or a local reason there is none (pruned,
// unreadable, or missing connect-time DAG view); a local gap is not a failed proof.
static bool LoadPrivacyVNextActiveBlock(CBlockIndex* pindex, CBlock& activeBlockOut,
                                        std::string& strLocalOut)
{
    strLocalOut.clear();
    activeBlockOut.SetNull();
    if (pindex == NULL)
        return false;

    CBlock block;
    if (!block.ReadFromDisk(pindex, true))
    {
        strLocalOut = "unreadable";
        return false;
    }

    std::set<uint256> setDAGSkippedTxs;
    if (pindex->nHeight >= FORK_HEIGHT_DAG)
    {
        CTxDB txdb("r");
        std::string strActiveSetError;
        if (txdb.ReadDAGSkippedTxsStatus(block, setDAGSkippedTxs, strActiveSetError)
                != TXDB_READ_FOUND)
        {
            // Without the connect-time view the verified set could differ from what connected;
            // stop as a local gap.
            strLocalOut = "connect-time DAG active set unavailable";
            return false;
        }
    }
    activeBlockOut = GetDAGActiveBlock(block, setDAGSkippedTxs);
    return true;
}

// Every payload in a window, in block then transaction order. The pointers are into the
// window, which outlives the warm call.
void CollectPrivacyVNextWarmSet(
    const std::vector<std::pair<int, CBlock> >& vWindow,
    std::vector<std::pair<uint32_t, const std::vector<unsigned char>*> >& vWarmOut)
{
    vWarmOut.clear();
    for (size_t b = 0; b < vWindow.size(); ++b)
        for (size_t i = 0; i < vWindow[b].second.vtx.size(); ++i)
        {
            const CTransaction& tx = vWindow[b].second.vtx[i];
            if (tx.IsPrivacyVNext() && !tx.privacyVNext.vchPayload.empty())
                vWarmOut.push_back(std::make_pair(
                    static_cast<uint32_t>(tx.nVersion),
                    &tx.privacyVNext.vchPayload));
        }
}

// Re-prove one block's payloads; false only on a payload that does not verify.
static bool VerifyPrivacyVNextActiveBlockProofs(const CBlock& activeBlock, int nHeight,
                                                std::string& strErrorOut)
{
    strErrorOut.clear();
    for (size_t i = 0; i < activeBlock.vtx.size(); ++i)
    {
        const CTransaction& tx = activeBlock.vtx[i];
        if (!tx.IsPrivacyVNext() || tx.privacyVNext.vchPayload.empty())
            continue;
        PrivacyVNextStateEffects effects;
        const PrivacyVNextPayloadValidation validation =
            ExtractPrivacyVNextPayloadEffects(tx.nVersion, tx.privacyVNext.vchPayload,
                                              effects);
        if (!validation.IsValid())
        {
            strErrorOut = strprintf(
                "payload of %s at height %d does not verify: %s",
                tx.GetHash().ToString().substr(0, 16).c_str(), nHeight,
                validation.strError.c_str());
            return false;
        }
    }
    return true;
}

// Wait before the next pass: none if the pass found work and the tip did not move,
// otherwise the full interval, so the walk yields to block connection.
int64_t PrivacyVNextVerifyPacingMs(bool fWorkRemained, bool fTipMoved, int64_t nSleepMs)
{
    if (nSleepMs < 0)
        nSleepMs = 0;
    return (fWorkRemained && !fTipMoved) ? 0 : nSleepMs;
}

// One pass of the walk. Bounded so the thread yields.
bool RunPrivacyVNextBackgroundVerification(int nMaxBlocks, int& nVerifiedOut,
                                           std::string& strErrorOut)
{
    nVerifiedOut = 0;
    strErrorOut.clear();

    const int nFloor = PrivacyVNextVerifyFloor();
    if (nFloor < 0)
        return true;   // the boundary is unset: there are no shielded payloads at all

    int nFrom = GetPrivacyVNextVerifiedHeight() + 1;
    if (nFrom < nFloor)
        nFrom = nFloor;

    // Read and warm blocks in windows, then verify in order off the cache. Bounded by
    // payload count, which tracks both work and memory.
    static const size_t nWindowPayloads = 256;

    int nBlocksThisPass = 0;
    while (nBlocksThisPass < nMaxBlocks && !fShutdown)
    {
        std::vector<std::pair<int, CBlock> > vWindow;
        size_t nQueued = 0;
        bool fStop = false;

        while (nBlocksThisPass + (int)vWindow.size() < nMaxBlocks && !fShutdown)
        {
            CBlockIndex* pindex = NULL;
            {
                LOCK(cs_main);
                if (nFrom + (int)vWindow.size() > nBestHeight)
                {
                    fStop = true;
                    break;
                }
                pindex = FindBlockByHeight(nFrom + (int)vWindow.size());
                if (pindex == NULL || !pindex->IsInMainChain())
                {
                    fStop = true;
                    break;
                }
                // Only what the gate would have skipped is owed a second look. Above the
                // assume-valid block every payload was proved when it connected.
                if (!IsPrivacyVNextAssumeValidAncestor(pindex))
                {
                    if (vWindow.empty())
                    {
                        CTxDB txdb("rw");
                        txdb.WritePrivacyVNextVerifiedHeight(nBestHeight);
                        return true;
                    }
                    fStop = true;
                    break;
                }
            }

            CBlock activeBlock;
            std::string strLocal;
            if (!LoadPrivacyVNextActiveBlock(pindex, activeBlock, strLocal))
            {
                // A local gap still counts as walked; a disk problem must not be treated as a bad
                // proof.
                activeBlock.SetNull();
            }
            for (size_t i = 0; i < activeBlock.vtx.size(); ++i)
                if (activeBlock.vtx[i].IsPrivacyVNext() &&
                    !activeBlock.vtx[i].privacyVNext.vchPayload.empty())
                    ++nQueued;
            vWindow.push_back(std::make_pair(pindex->nHeight, activeBlock));
            if (nQueued >= nWindowPayloads)
                break;
        }

        if (vWindow.empty())
            break;

        // Filling the cache is all this does; every verdict below is still taken one
        // payload at a time, and a payload that does not verify is left uncached
        // for that loop to reject.
        {
            std::vector<std::pair<uint32_t, const std::vector<unsigned char>*> > vWarm;
            CollectPrivacyVNextWarmSet(vWindow, vWarm);
            WarmPrivacyVNextEffectsCache(vWarm, (int)GetArg("-parverify", 0));
        }

        for (size_t b = 0; b < vWindow.size(); ++b)
        {
            std::string strBlockError;
            if (!VerifyPrivacyVNextActiveBlockProofs(vWindow[b].second, vWindow[b].first,
                                                     strBlockError))
            {
                // An accepted block carries a payload that does not prove: the node cannot safely keep
                // serving this chain.
                strErrorOut = strBlockError;
                return false;
            }

            CTxDB txdb("rw");
            if (!txdb.WritePrivacyVNextVerifiedHeight(nFrom))
            {
                strErrorOut = strprintf("could not record verification progress at height %d",
                                        nFrom);
                return false;
            }
            ++nVerifiedOut;
            ++nFrom;
            ++nBlocksThisPass;
        }

        if (fStop)
            break;
    }
    return true;
}

void ThreadPrivacyVNextBackgroundVerify(void* parg)
{
    (void)parg;
    RenameThread("innova-iv5verify");

    // -assumevalid=0: every payload was verified at connect, nothing to re-prove.
    if (GetBoolArg("-assumevalid", true) == false)
    {
        printf("IV5 background verification: not needed, -assumevalid=0\n");
        return;
    }

    // Both settable, because the right pace depends on what else the node is doing and
    // the defaults are a guess at a middle. The batch also bounds how long one pass holds
    // the verifier without yielding, so it is not simply "higher is better".
    const int nBatch = std::max(1, (int)GetArg("-iv5verifybatch", 64));
    const int64_t nSleepMs = std::max((int64_t)0, GetArg("-iv5verifysleep", 500));

    bool fReported = false;
    while (!fShutdown)
    {
        bool fWorkRemained = false;
        bool fTipMoved = false;
        if (!IsInitialBlockDownload() && !IsBlockDataRepairPending())
        {
            const int nTipBefore = nBestHeight;
            int nVerified = 0;
            std::string strError;
            if (!RunPrivacyVNextBackgroundVerification(nBatch, nVerified, strError))
            {
                printf("IV5 background verification FAILED: %s\n"
                       "This node connected that block on the assume-valid assertion "
                       "compiled into this binary, and the payload does not prove. The "
                       "chain it built on is not one this node can serve. Shutting down; "
                       "restart with -assumevalid=0 to verify from the start.\n",
                       strError.c_str());
                StartShutdown();
                return;
            }
            if (nVerified > 0)
            {
                fReported = false;
                fWorkRemained = true;
            }
            else if (!fReported)
            {
                printf("IV5 background verification: complete through height %d\n",
                       GetPrivacyVNextVerifiedHeight());
                fReported = true;
            }
            fTipMoved = (nBestHeight != nTipBefore);
        }
        const int64_t nWaitMs = PrivacyVNextVerifyPacingMs(fWorkRemained, fTipMoved, nSleepMs);
        if (nWaitMs > 0)
            MilliSleep(nWaitMs);
    }
}

// The assume-valid gate: true only when the block is an ancestor of the configured hash
// (never a height test). -assumevalid=<hash> overrides, -assumevalid=0 disables; unset
// on testnet. Resolved once, except on regtest where tests move it.
static uint256 ResolvePrivacyVNextAssumeValid()
{
    static bool fResolved = false;
    static uint256 hashAssumeValid = 0;
    if (!fResolved || fRegTest)
    {
        fResolved = true;
        hashAssumeValid = 0;
        const std::string strArg =
            GetArg("-assumevalid", (fTestNet || fRegTest) ? std::string("0")
                                                          : std::string(MAINNET_ASSUME_VALID_BLOCK));
        if (strArg != "0" && !strArg.empty())
            hashAssumeValid.SetHex(strArg);
        if (hashAssumeValid != 0 && !fRegTest)
            printf("IV5: assume-valid below %s (-assumevalid=0 to verify every proof)\n",
                   hashAssumeValid.ToString().substr(0, 16).c_str());
    }
    return hashAssumeValid;
}

uint256 GetPrivacyVNextAssumeValidHash()
{
    return ResolvePrivacyVNextAssumeValid();
}

// Whether an assume-valid hash is compiled in or configured at all.
bool IsPrivacyVNextAssumeValidConfigured()
{
    return ResolvePrivacyVNextAssumeValid() != 0;
}

bool IsPrivacyVNextAssumeValidAncestor(const CBlockIndex* pindex)
{
    if (pindex == NULL)
        return false;
    return IsPrivacyVNextAssumeValidAncestorOf(ResolvePrivacyVNextAssumeValid(), pindex);
}

bool GetPrivacyVNextPoolDelta(const PrivacyVNextStateEffects& effects,
                              int64_t& nDeltaOut,
                              std::string& strError)
{
    nDeltaOut = 0;
    strError.clear();

    const int64_t nBalance = effects.nTransparentValueBalance;
    if (nBalance == std::numeric_limits<int64_t>::min() ||
        !MoneyRange(nBalance < 0 ? -nBalance : nBalance))
    {
        strError = "IV5 transparent value balance is out of range";
        return false;
    }
    if (effects.nFee > (uint64_t)MAX_MONEY)
    {
        strError = "IV5 fee is out of range";
        return false;
    }
    // Both operands are in [-MAX_MONEY, MAX_MONEY], so the difference cannot overflow.
    nDeltaOut = nBalance - (int64_t)effects.nFee;
    return true;
}

bool GetPrivacyVNextNoteVoteMint(const PrivacyVNextStateEffects& effects,
                                 int64_t& nMintOut,
                                 std::string& strError)
{
    nMintOut = 0;
    strError.clear();
    // Every other operation's positive balance is a shield the transparent inputs cover.
    // Only a vote may bring value into the pool with no transparent side to pay for it,
    // and only the exact amount its epoch owes it.
    if (!effects.HasVoteBoundary())
        return true;

    if (effects.nVoteBoundaryHeight >
        static_cast<uint32_t>(std::numeric_limits<int>::max()))
    {
        strError = "IV5 note finality vote names a boundary height out of range";
        return false;
    }
    const int nBoundaryHeight = static_cast<int>(effects.nVoteBoundaryHeight);
    if (nBoundaryHeight < FORK_HEIGHT_DAG || !IsEpochBoundaryHeight(nBoundaryHeight))
    {
        strError = "IV5 note finality vote names a height that opens no post-DAG epoch";
        return false;
    }
    // A pure function of the epoch number: the emission schedule over a closed height
    // range. No chain state reaches it, so the mempool, the miner, ConnectInputs,
    // ConnectBlock and the epoch build all arrive at the same figure.
    const int nEpoch = GetEpochForHeight(nBoundaryHeight);
    const int64_t nReward = GetFinalityNoteVoteReward(nEpoch);
    if (nReward < 0 || !MoneyRange(nReward))
    {
        strError = "IV5 note finality vote entitlement is out of range";
        return false;
    }
    if (effects.nFee != 0)
    {
        strError = "IV5 note finality vote charges a fee";
        return false;
    }
    if (effects.nTransparentValueBalance != nReward)
    {
        strError = strprintf("IV5 note finality vote for epoch %d declares %" PRId64
                             " against an entitlement of %" PRId64,
                             nEpoch, effects.nTransparentValueBalance, nReward);
        return false;
    }
    nMintOut = nReward;
    return true;
}

bool CheckPrivacyVNextUnshieldRetired(int64_t nDeclaredBalance, int nHeight,
                                      std::string& strError)
{
    strError.clear();
    if (!IsIV5FeeNoteActiveAtHeight(nHeight))
        return true;
    if (nDeclaredBalance < 0)
    {
        strError = strprintf(
            "IV5 unshield is retired from height %d: payload declares %" PRId64
            " leaving the pool", FORK_HEIGHT_IV5_FEE_NOTE, -nDeclaredBalance);
        return false;
    }
    return true;
}

// Transparent value an IV5 transaction moves across the pool boundary. The pool delta
// is the pool's share; whatever the transparent side contributes beyond it is the fee.
static bool GetPrivacyVNextTransparentFlowInner(const CTransaction& tx,
                                                int64_t& nAbsorbedOut,
                                                int64_t& nReleasedOut,
                                                bool& fLocalFailure,
                                                std::string& strError,
                                                int64_t* pnDeclaredFeeOut,
                                                int64_t* pnDeclaredBalanceOut,
                                                int64_t* pnNoteVoteMintOut,
                                                bool fAssumeValid)
{
    nAbsorbedOut = 0;
    nReleasedOut = 0;
    fLocalFailure = false;
    strError.clear();
    if (pnDeclaredFeeOut)
        *pnDeclaredFeeOut = 0;
    if (pnDeclaredBalanceOut)
        *pnDeclaredBalanceOut = 0;
    if (pnNoteVoteMintOut)
        *pnNoteVoteMintOut = 0;

    PrivacyVNextStateEffects effects;
    // Private. The two public entry points below differ only in what they pass here, so
    // which one a call site named is visible at the call site rather than in an argument
    // it may have omitted.
    PrivacyVNextPayloadValidation validation;
    {
        BLOCK_PHASE(BP_VFLOW_EXTRACT);
        validation =
            fAssumeValid
                ? ExtractPrivacyVNextPayloadEffectsAssumeValid(
                      static_cast<uint32_t>(tx.nVersion), tx.privacyVNext.vchPayload, effects)
                : ExtractPrivacyVNextPayloadEffects(
                      static_cast<uint32_t>(tx.nVersion), tx.privacyVNext.vchPayload, effects);
    }
    if (validation.fLocalFailure)
    {
        fLocalFailure = true;
        strError = validation.strError;
        return false;
    }
    if (!validation.IsValid())
    {
        strError = validation.strError;
        return false;
    }

    int64_t nDelta = 0;
    {
        BLOCK_PHASE(BP_VFLOW_DELTA);
        if (!GetPrivacyVNextPoolDelta(effects, nDelta, strError))
            return false;
    }
    if (!MoneyRange(nDelta < 0 ? -nDelta : nDelta))
    {
        strError = "IV5 pool delta is out of range";
        return false;
    }
    // Every IV5 shape is checked, not just the releasing ones: released value is safe only
    // if the payload named the outputs that receive it.
    {
        BLOCK_PHASE(BP_VFLOW_BINDING);
        if (!CheckPrivacyVNextTransparentBinding(tx, effects, strError))
            return false;
    }

    // A note finality vote's value is a mint with no transparent side. The entitlement is
    // bounded here, the derivation all fee-accounting callers share.
    int64_t nNoteVoteMint = 0;
    {
        BLOCK_PHASE(BP_VFLOW_MINT);
        if (!GetPrivacyVNextNoteVoteMint(effects, nNoteVoteMint, strError))
            return false;
    }
    if (pnNoteVoteMintOut)
        *pnNoteVoteMintOut = nNoteVoteMint;

    // GetPrivacyVNextPoolDelta has already range-checked both fields.
    if (pnDeclaredFeeOut)
        *pnDeclaredFeeOut = (int64_t)effects.nFee;
    if (pnDeclaredBalanceOut)
        *pnDeclaredBalanceOut = effects.nTransparentValueBalance;

    if (nDelta > 0)
        nAbsorbedOut = nDelta;
    else
        nReleasedOut = -nDelta;
    return true;
}

bool GetPrivacyVNextTransparentFlow(const CTransaction& tx,
                                    int64_t& nAbsorbedOut,
                                    int64_t& nReleasedOut,
                                    bool& fLocalFailure,
                                    std::string& strError,
                                    int64_t* pnDeclaredFeeOut,
                                    int64_t* pnDeclaredBalanceOut,
                                    int64_t* pnNoteVoteMintOut)
{
    return GetPrivacyVNextTransparentFlowInner(
        tx, nAbsorbedOut, nReleasedOut, fLocalFailure, strError,
        pnDeclaredFeeOut, pnDeclaredBalanceOut, pnNoteVoteMintOut, false);
}

bool GetPrivacyVNextTransparentFlowAssumeValid(const CTransaction& tx,
                                               int64_t& nAbsorbedOut,
                                               int64_t& nReleasedOut,
                                               bool& fLocalFailure,
                                               std::string& strError,
                                               int64_t* pnDeclaredFeeOut,
                                               int64_t* pnDeclaredBalanceOut,
                                               int64_t* pnNoteVoteMintOut)
{
    return GetPrivacyVNextTransparentFlowInner(
        tx, nAbsorbedOut, nReleasedOut, fLocalFailure, strError,
        pnDeclaredFeeOut, pnDeclaredBalanceOut, pnNoteVoteMintOut, true);
}

// An attestation has no transparent side and no pool flow, so it pays no fee; callers
// pair this with a computed fee of zero.
bool IsPrivacyVNextFeeExemptShape(const CTransaction& tx)
{
    if (!tx.IsPrivacyVNext() || tx.privacyVNext.vchPayload.empty())
        return false;
    if (!tx.vin.empty() || !tx.vout.empty())
        return false;
    uint8_t nOperation = 0;
    uint8_t nDisclosureMask = 0;
    if (!iv5::ReadDeclaredEnvelope(&tx.privacyVNext.vchPayload[0],
                                   tx.privacyVNext.vchPayload.size(),
                                   nOperation, nDisclosureMask))
        return false;
    // A note finality vote is also zero-fee: the decoder pins its fee to zero and its value
    // to the spent note plus the epoch's entitlement. Its lane is gated elsewhere.
    return iv5::IsAttestationOperation(nOperation) ||
           iv5::IsNoteFinalityVoteOperation(nOperation);
}

bool IsMigrationShape(const CTransaction& tx)
{
    if (!tx.IsPrivacyVNext() || tx.privacyVNext.vchPayload.empty())
        return false;
    if (tx.vin.empty() || tx.vin.size() > MIGRATION_MAX_INPUTS || !tx.vout.empty())
        return false;
    uint8_t nOperation = 0;
    uint8_t nDisclosureMask = 0;
    if (!iv5::ReadDeclaredEnvelope(&tx.privacyVNext.vchPayload[0],
                                   tx.privacyVNext.vchPayload.size(),
                                   nOperation, nDisclosureMask))
        return false;
    return nOperation == iv5::NOTE_SHIELD;
}

bool MigrationDeclaresZeroFee(const CTransaction& tx)
{
    if (!IsMigrationShape(tx))
        return false;
    // Structure only, no proofs, and nothing is cached.
    PrivacyVNextStateEffects effects;
    const PrivacyVNextPayloadValidation validation =
        ExtractPrivacyVNextPayloadEffectsAssumeValid(
            static_cast<uint32_t>(tx.nVersion), tx.privacyVNext.vchPayload, effects);
    return validation.IsValid() && effects.nFee == 0;
}

bool CheckMigrationEffects(const CTransaction& tx, std::string& strReason)
{
    if (!IsMigrationShape(tx))
    {
        strReason = "not a migration shape";
        return false;
    }
    // Callers run the pool flow first, so this is a cache hit.
    PrivacyVNextStateEffects effects;
    const PrivacyVNextPayloadValidation validation = ExtractPrivacyVNextPayloadEffects(
        static_cast<uint32_t>(tx.nVersion), tx.privacyVNext.vchPayload, effects);
    if (!validation.IsValid())
    {
        strReason = "payload effects unavailable";
        return false;
    }
    if (effects.outputLeaves.size() != 1 || !effects.keyImages.empty() ||
        !effects.attestationKeyImages.empty() || effects.HasVoteBoundary() ||
        effects.HasMemberKey())
    {
        strReason = "migration must be one pool output and nothing else";
        return false;
    }
    if (effects.nFee != 0 || effects.nTransparentValueBalance <= 0)
    {
        strReason = "migration must declare a zero fee and a positive shield";
        return false;
    }
    return true;
}

// Height of the main-chain block holding pos, via its header; false for a mempool or
// side-chain position.
static bool GetMigrationInputHeight(const CDiskTxPos& pos, const CBlockIndex* pindexChain,
                                    int& nHeightOut)
{
    if (pos.IsNull() || pos == CDiskTxPos(1,1,1) || pindexChain == NULL)
        return false;
    CBlock block;
    if (!block.ReadFromDisk(pos.nFile, pos.nBlockPos, false, false))
        return false;
    std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(block.GetHash());
    if (mi == mapBlockIndex.end() || mi->second == NULL)
        return false;
    const CBlockIndex* pindex = mi->second;
    if (pindex->nFile != pos.nFile || pindex->nBlockPos != pos.nBlockPos)
        return false;
    if (pindex->nHeight > pindexChain->nHeight ||
        pindexChain->GetAncestor(pindex->nHeight) != pindex)
        return false;
    nHeightOut = pindex->nHeight;
    return true;
}

bool CheckMigrationInputs(const CTransaction& tx, const MapPrevTx& inputs,
                          const CBlockIndex* pindexChain, std::string& strReason)
{
    const int nSnapshot = GetMigrationSnapshotHeight();
    bool fHaveDest = false;
    CScript scriptFirst;
    for (size_t i = 0; i < tx.vin.size(); ++i)
    {
        const COutPoint& prevout = tx.vin[i].prevout;
        MapPrevTx::const_iterator it = inputs.find(prevout.hash);
        if (it == inputs.end() || prevout.n >= it->second.second.vout.size())
        {
            strReason = "missing input";
            return false;
        }
        int nHeight = 0;
        if (!GetMigrationInputHeight(it->second.first.pos, pindexChain, nHeight) ||
            nHeight > nSnapshot)
        {
            strReason = "input not confirmed at or below the snapshot height";
            return false;
        }
        CTxDestination dest;
        if (!ExtractDestination(it->second.second.vout[prevout.n].scriptPubKey, dest))
        {
            strReason = "input has no single destination";
            return false;
        }
        // P2PK and P2PKH of one key normalize to the same P2PKH script.
        CScript scriptDest;
        scriptDest.SetDestination(dest);
        if (scriptDest.empty())
        {
            strReason = "input has no single destination";
            return false;
        }
        if (!fHaveDest)
        {
            scriptFirst = scriptDest;
            fHaveDest = true;
        }
        else if (scriptDest != scriptFirst)
        {
            strReason = "inputs pay more than one destination";
            return false;
        }
    }
    return fHaveDest;
}

bool IsFeeExemptMigration(const CTransaction& tx, int nInclusionHeight, int64_t nTxFee,
                          const MapPrevTx& inputs, const CBlockIndex* pindexChain,
                          std::string* pstrReason)
{
    std::string strReason;
    bool fOk = false;
    if (!IsMigrationActiveAtHeight(nInclusionHeight))
        strReason = "migration window closed";
    else if (nTxFee != 0)
        strReason = "migration fee is not zero";
    else if (!IsMigrationShape(tx))
        strReason = "not a migration shape";
    else if (CheckMigrationInputs(tx, inputs, pindexChain, strReason) &&
             CheckMigrationEffects(tx, strReason))
        fOk = true;
    if (pstrReason)
        *pstrReason = strReason;
    return fOk;
}

int GetMigrationOldestInputHeight(CTxDB& txdb, const CTransaction& tx,
                                  const CBlockIndex* pindexChain)
{
    int nOldest = std::numeric_limits<int>::max();
    for (size_t i = 0; i < tx.vin.size(); ++i)
    {
        CTxIndex txindex;
        int nHeight = 0;
        if (txdb.ReadTxIndex(tx.vin[i].prevout.hash, txindex) &&
            GetMigrationInputHeight(txindex.pos, pindexChain, nHeight))
            nOldest = std::min(nOldest, nHeight);
    }
    return nOldest;
}

bool CTxMemPool::accept(CTxDB& txdb, CTransaction &tx, bool fCheckInputs,
                        bool* pfMissingInputs, bool fOnlyCheckWithoutAdding)
{
    AssertLockHeld(cs_main);
    printf("CTxMemPool::accept, fCheckInputs = %d, fOnlyCheckWithoutAdding = %d, ver=%d, vin=%u, vout=%u, vSS=%u, vSO=%u\n",
           fCheckInputs, fOnlyCheckWithoutAdding, tx.nVersion, (unsigned)tx.vin.size(),
           (unsigned)tx.vout.size(), (unsigned)tx.vShieldedSpend.size(), (unsigned)tx.vShieldedOutput.size());
    if (pfMissingInputs)
        *pfMissingInputs = false;

    const int nEffectiveMempoolHeight =
        nBestHeight == std::numeric_limits<int>::max()
            ? nBestHeight : nBestHeight + 1;
    int64_t nValidatedAnonValueIn = 0;
    std::vector<std::pair<ec_point, CKeyImageSpent> >
        vAnonRelayKeyImages;
    std::vector<uint256> vPrivacyVNextKeyImages;
    std::vector<uint256> vPrivacyVNextAttestations;
    if (tx.nVersion == ANON_TXN_VERSION &&
        (IsLegacyPrivacyPolicyDisabled() ||
         nEffectiveMempoolHeight >= FORK_HEIGHT_RINGSIG_DEPRECATION))
        return error("CTxMemPool::accept() : legacy ANON relay is permanently disabled");
    if (tx.IsShielded() &&
        (IsLegacyPrivacyPolicyDisabled() ||
         IsBoundaryAActiveAtHeight(nEffectiveMempoolHeight)))
        return error("CTxMemPool::accept() : legacy shielded/privacy relay is disabled pending privacy vNext");
    if (tx.IsPrivacyVNext() &&
        (!IsBoundaryBActiveAtHeight(nEffectiveMempoolHeight) ||
         !IsShieldedVNextConsensusReady()))
        return error("CTxMemPool::accept() : privacy-vNext is inactive before Boundary B");

    const size_t nMaxMempoolSize =
        (size_t)std::max<int64_t>(0, GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE)) * 1000000;

    // No DoS score, as for the post-decode refusal below: a peer on an older build may
    // still relay one.
    if (DeclaresPrivacyVNextMemberRegistration(tx))
        return error("CTxMemPool::accept() : %s", IV5_MEMBER_REGISTRATION_REFUSED);

    // Note votes: cheap refusals before any proof is verified.
    int nNoteVoteEpoch = -1;
    bool fNoteVoteGated = false;
    {
        std::string strGateError;
        const NoteVoteGateResult gate = CheckNoteVotePreProofGate(
            txdb, tx, nEffectiveMempoolHeight, &nNoteVoteEpoch, strGateError);
        if (gate == NOTE_VOTE_GATE_INVALID)
            return tx.DoS(100, error("CTxMemPool::accept() : %s", strGateError.c_str()));
        if (gate == NOTE_VOTE_GATE_REFUSED)
            return error("CTxMemPool::accept() : note vote refused: %s", strGateError.c_str());
        fNoteVoteGated = gate == NOTE_VOTE_GATE_PASSED;
    }

    // A private-epoch vote that passed the cheap checks and then fails its proof is the
    // sender's doing.
    const bool fScoreNoteVote = fNoteVoteGated && IsPrivateFinalityActiveForEpoch(nNoteVoteEpoch);
    if (!tx.CheckTransaction())
    {
        if (fScoreNoteVote)
            return tx.DoS(100, error("CTxMemPool::accept() : note vote failed verification"));
        return error("CTxMemPool::accept() : CheckTransaction failed");
    }

    // Cheap migration checks before any proof is verified.
    if (MigrationDeclaresZeroFee(tx))
    {
        if (!IsMigrationActiveAtHeight(nEffectiveMempoolHeight))
            return tx.DoS(1, error("CTxMemPool::accept() : zero-fee migration outside the window"));
        MapPrevTx mapMigrationInputs;
        std::map<uint256, CTxIndex> mapMigrationUnused;
        bool fMigrationInvalid = false;
        if (!tx.FetchInputs(txdb, mapMigrationUnused, false, false, mapMigrationInputs,
                            fMigrationInvalid))
        {
            if (fMigrationInvalid)
                return tx.DoS(10, error("CTxMemPool::accept() : zero-fee migration has invalid inputs"));
            if (pfMissingInputs)
                *pfMissingInputs = true;
            return false;
        }
        std::string strMigrationReason;
        if (!CheckMigrationInputs(tx, mapMigrationInputs, pindexBest, strMigrationReason))
            return tx.DoS(10, error("CTxMemPool::accept() : zero-fee migration refused: %s",
                                    strMigrationReason.c_str()));
    }

    if (tx.IsPrivacyVNext())
    {
        PrivacyVNextStateEffects effects;
        const PrivacyVNextPayloadValidation validation =
            ExtractPrivacyVNextPayloadEffects(
                static_cast<uint32_t>(tx.nVersion),
                tx.privacyVNext.vchPayload, effects);
        if (validation.fLocalFailure)
        {
            StartShutdown();
            return error("CTxMemPool::accept() : local IV5 payload-effects failure: %s",
                         validation.strError.c_str());
        }
        if (!validation.IsValid())
        {
            if (fScoreNoteVote)
                return tx.DoS(100, error("CTxMemPool::accept() : invalid IV5 note vote: %s",
                                         validation.strError.c_str()));
            return error("CTxMemPool::accept() : invalid IV5 payload effects: %s",
                         validation.strError.c_str());
        }

        std::string strMemberError;
        if (!CheckPrivacyVNextNoMemberRegistration(effects, strMemberError))
            return error("CTxMemPool::accept() : %s", strMemberError.c_str());

        std::string strBindingError;
        if (!CheckPrivacyVNextTransparentBinding(tx, effects, strBindingError))
            return tx.DoS(100, error("CTxMemPool::accept() : %s",
                                     strBindingError.c_str()));

        // Judged at the height this transaction would occupy, not the tip: one
        // accepted before the fork must not be relayable into a block after it.
        std::string strRetiredError;
        if (!CheckPrivacyVNextUnshieldRetired(effects.nTransparentValueBalance,
                                              nEffectiveMempoolHeight,
                                              strRetiredError))
            return error("CTxMemPool::accept() : %s", strRetiredError.c_str());

        bool fContextLocalFailure = false;
        bool fContextUnavailable = false;
        std::string strContextError;
        if (!ValidatePrivacyVNextFinalizedContext(
                txdb, pindexBest,
                GetNoteVoteMempoolContextHeight(effects, nEffectiveMempoolHeight), effects,
                fContextLocalFailure, fContextUnavailable, strContextError))
        {
            if (fContextLocalFailure)
                StartShutdown();
            return error("CTxMemPool::accept() : IV5 finalized context rejected: %s",
                         strContextError.c_str());
        }
        // A vote rides its payload alone; a transparent side is refused before any fee
        // rule is asked to price it.
        std::string strCarrierError;
        if (!CheckPrivacyVNextNoteVoteCarrier(tx, effects, strCarrierError))
            return tx.DoS(100, error("CTxMemPool::accept() : %s",
                                     strCarrierError.c_str()));

        std::set<uint256> setTransactionKeyImages;
        vPrivacyVNextKeyImages.reserve(effects.keyImages.size());
        for (size_t i = 0; i < effects.keyImages.size(); ++i)
        {
            uint256 keyImage;
            memcpy(keyImage.begin(), effects.keyImages[i].data(),
                   effects.keyImages[i].size());
            if (!setTransactionKeyImages.insert(keyImage).second)
                return error("CTxMemPool::accept() : duplicate IV5 spent key %s",
                             keyImage.ToString().substr(0,10).c_str());

            CPrivacyVNextNullifierSpent spent;
            const TxDBReadStatus status =
                txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent);
            if (status == TXDB_READ_ERROR)
            {
                StartShutdown();
                return error("CTxMemPool::accept() : IV5 spent-key index is corrupt for %s; "
                             "-reindex/resync required",
                             keyImage.ToString().substr(0,10).c_str());
            }
            if (status == TXDB_READ_FOUND)
                return error("CTxMemPool::accept() : IV5 spent key %s was already consumed by %s",
                             keyImage.ToString().substr(0,10).c_str(),
                             spent.txnHash.ToString().substr(0,10).c_str());
            vPrivacyVNextKeyImages.push_back(keyImage);
        }

        // An attestation the chain would refuse is worth no relay either, and a
        // miner that built on one would produce a block every peer rejects.
        std::set<uint256> setTransactionAttestations;
        vPrivacyVNextAttestations.reserve(effects.attestationKeyImages.size());
        for (size_t i = 0; i < effects.attestationKeyImages.size(); ++i)
        {
            uint256 keyImage;
            memcpy(keyImage.begin(), effects.attestationKeyImages[i].data(),
                   effects.attestationKeyImages[i].size());
            if (!setTransactionAttestations.insert(keyImage).second)
                return error("CTxMemPool::accept() : duplicate IV5 attestation %s",
                             keyImage.ToString().substr(0,10).c_str());

            CPrivacyVNextNullifierSpent spent;
            const TxDBReadStatus spentStatus =
                txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent);
            if (spentStatus == TXDB_READ_ERROR)
            {
                StartShutdown();
                return error("CTxMemPool::accept() : IV5 spent-key index is corrupt for %s; "
                             "-reindex/resync required",
                             keyImage.ToString().substr(0,10).c_str());
            }
            if (spentStatus == TXDB_READ_FOUND)
                return error("CTxMemPool::accept() : IV5 attestation %s names a note already "
                             "spent by %s",
                             keyImage.ToString().substr(0,10).c_str(),
                             spent.txnHash.ToString().substr(0,10).c_str());

            CPrivacyVNextCollateralAttestation attested;
            const TxDBReadStatus watchStatus =
                txdb.ReadPrivacyVNextCollateralStatus(keyImage, attested);
            if (watchStatus == TXDB_READ_ERROR)
            {
                StartShutdown();
                return error("CTxMemPool::accept() : IV5 collateral index is corrupt for %s; "
                             "-reindex/resync required",
                             keyImage.ToString().substr(0,10).c_str());
            }
            if (watchStatus == TXDB_READ_FOUND)
                return error("CTxMemPool::accept() : IV5 collateral %s was already attested by %s",
                             keyImage.ToString().substr(0,10).c_str(),
                             attested.txnHash.ToString().substr(0,10).c_str());
            vPrivacyVNextAttestations.push_back(keyImage);
        }
        if (!effects.attestationKeyImages.empty() &&
            IsCNPayeeActiveAtHeight(nEffectiveMempoolHeight))
        {
            std::string strBindingError;
            const std::shared_ptr<const CCNPayeeState> pState =
                GetMempoolCNPayeeState(txdb, pindexBest);
            if (!pState)
                return error("CTxMemPool::accept() : CN payee state unavailable");
            // Its publication must be mined first, or the key is consumed with no payee.
            if (ClassifyCNPayoutAttestation(*pState, effects, nEffectiveMempoolHeight,
                                            strBindingError) != CN_ATTEST_POOL_OK)
                return error("CTxMemPool::accept() : %s", strBindingError.c_str());
        }

    }

    // Coinbase is only valid in a block, not as a loose transaction
    if (tx.IsCoinBase())
        return tx.DoS(100, error("CTxMemPool::accept() : coinbase as individual tx"));

    // ppcoin: coinstake is also only valid in a block, not as a loose transaction
    if (tx.IsCoinStake())
        return tx.DoS(100, error("CTxMemPool::accept() : coinstake as individual tx"));

    // A name op's scripts are nonstandard, so it is exempt only if it carries an operation
    // connect would index at the candidate height. The fee half is checked below.
    string strNameReason;
    const bool isNameTx =
        tx.nVersion == NAMECOIN_TX_VERSION &&
        hooks->CheckNameTxShape(tx, nBestHeight + 1, strNameReason);
    if (tx.nVersion == NAMECOIN_TX_VERSION && !isNameTx)
        return error("CTxMemPool::accept() : name transaction %s rejected: %s",
                     tx.GetHash().ToString().substr(0,10).c_str(),
                     strNameReason.c_str());

    if (IsCNPayeeActiveAtHeight(nEffectiveMempoolHeight) && !tx.IsShielded() && tx.nVersion != ANON_TXN_VERSION)
    {
        bool hasRegistration = false;
        for (const CTxOut& out : tx.vout)
        {
            CCNRegistration registration;
            if (DecodeCNRegistration(out.scriptPubKey, registration) != CN_REG_NONE) hasRegistration = true;
        }
        if (hasRegistration)
        {
            const std::shared_ptr<const CCNPayeeState> pState =
                GetMempoolCNPayeeState(txdb, pindexBest);
            if (!pState || !CheckCNRegistrationTx(*pState, tx))
                return error("CTxMemPool::accept() : invalid CN registration");
        }
    }

    // Rather not work on nonstandard transactions (unless -testnet)
    string reason;
    if (!fTestNet && !IsStandardTx(tx, reason) && !isNameTx) //!IsStandardTx(tx, reason)
        return error("CTxMemPool::accept() : nonstandard transaction type");

    // Votes, attestations, name ops and legacy privacy txs neither replace nor are replaced.
    const bool fReplaceableClass =
        !isNameTx && tx.nVersion != ANON_TXN_VERSION && !tx.IsShielded() &&
        !IsPrivacyVNextFeeExemptShape(tx) && vPrivacyVNextAttestations.empty();
    const bool fMayReplace =
        fReplaceableClass &&
        GetBoolArg("-mempoolreplacement", DEFAULT_MEMPOOL_REPLACEMENT);
    std::set<uint256> setConflicts;
    std::string strKeyConflict;
    int64_t nAcceptedFee = -1;
    unsigned int nAcceptedSize = 0;
    bool fMigrationExempt = false;

    // Do we already have it?
    uint256 hash = tx.GetHash();
    {
        LOCK(cs);
        if (mapTx.count(hash))
            return false;
        // Reject txids already included in a DAG sibling block
        if (setDAGSeenTxids.count(hash))
            return error("CTxMemPool::accept() : tx %s already in DAG sibling block", hash.ToString().substr(0, 20).c_str());
        for (std::vector<uint256>::const_iterator it =
                 vPrivacyVNextKeyImages.begin();
             it != vPrivacyVNextKeyImages.end(); ++it)
        {
            std::map<uint256, CShieldedNullifierSpent>::const_iterator spentIt =
                mapPrivacyVNextNullifier.find(*it);
            if (spentIt != mapPrivacyVNextNullifier.end() && fMayReplace)
            {
                setConflicts.insert(spentIt->second.txnHash);
                if (strKeyConflict.empty())
                    strKeyConflict = strprintf("IV5 spent key %s is reserved by %s: ",
                                               it->ToString().substr(0,10).c_str(),
                                               spentIt->second.txnHash.ToString().substr(0,10).c_str());
            }
            else if (spentIt != mapPrivacyVNextNullifier.end())
                return error("CTxMemPool::accept() : IV5 spent key %s is reserved by %s",
                             it->ToString().substr(0,10).c_str(),
                             spentIt->second.txnHash.ToString().substr(0,10).c_str());
        }
        for (std::vector<uint256>::const_iterator it =
                 vPrivacyVNextAttestations.begin();
             it != vPrivacyVNextAttestations.end(); ++it)
        {
            std::map<uint256, CShieldedNullifierSpent>::const_iterator attIt =
                mapPrivacyVNextAttestation.find(*it);
            if (attIt != mapPrivacyVNextAttestation.end())
                return error("CTxMemPool::accept() : IV5 collateral %s is reserved by %s",
                             it->ToString().substr(0,10).c_str(),
                             attIt->second.txnHash.ToString().substr(0,10).c_str());
            // A pending spend of the same note retires it: the attestation can never
            // connect after that spend, and a miner that put both in one block, spend
            // first, would build a block its own ConnectBlock rejects.
            if (HasPendingPrivacyVNextSpend(*it))
                return error("CTxMemPool::accept() : IV5 collateral %s is already being "
                             "spent by %s",
                             it->ToString().substr(0,10).c_str(),
                             mapPrivacyVNextNullifier[*it].txnHash
                                 .ToString().substr(0,10).c_str());
        }
    }

    if (txdb.ContainsTx(hash))
        return false;

    // Check for conflicts with in-memory transactions
    {
        LOCK(cs);
        for (unsigned int i = 0; i < tx.vin.size(); i++)
        {
            std::map<COutPoint, CInPoint>::const_iterator it = mapNextTx.find(tx.vin[i].prevout);
            if (it == mapNextTx.end())
                continue;
            if (!fMayReplace)
                return false;
            setConflicts.insert(it->second.ptx->GetHash());
        }
    }

    {
        MapPrevTx mapInputs;
        //map<uint256, CTxIndex> mapUnused;
		std::map<uint256, CTxIndex> mapUnused;
        bool fInvalid = false;
        int64_t nFees;
        if (!tx.FetchInputs(txdb, mapUnused, false, false, mapInputs, fInvalid))
        {
            if (fInvalid)
            {
                if (fDebug)
                    return error("CTxMemPool::accept() : FetchInputs found invalid tx %s", hash.ToString().substr(0,10).c_str());
                else return false;
            }

            if (pfMissingInputs)
                *pfMissingInputs = true;
            return false;
        }
            // Check for non-standard pay-to-script-hash in inputs
            if (!AreInputsStandard(tx, mapInputs) && !fTestNet && !isNameTx)
                return error("CTxMemPool::accept() : nonstandard transaction input");

            nFees = tx.GetValueIn(mapInputs) - tx.GetValueOut();

            if (tx.IsShielded() && tx.nValueBalance != 0)
                nFees += tx.nValueBalance;

            if (tx.IsPrivacyVNext())
            {
                // Same counterparty rule the block accounting uses: without it a
                // shield's transparent inputs read as an enormous fee.
                int64_t nAbsorbed = 0;
                int64_t nReleased = 0;
                int64_t nNoteVoteMint = 0;
                bool fFlowLocalFailure = false;
                std::string strFlowError;
                if (!GetPrivacyVNextTransparentFlow(tx, nAbsorbed, nReleased,
                                                    fFlowLocalFailure, strFlowError,
                                                    NULL, NULL, &nNoteVoteMint))
                {
                    if (fFlowLocalFailure)
                        StartShutdown();
                    return error("CTxMemPool::accept() : IV5 pool flow rejected: %s",
                                 strFlowError.c_str());
                }
                if (nReleased > MAX_MONEY - nFees)
                    return error("CTxMemPool::accept() : IV5 released value overflow");
                nFees += nReleased;
                // A vote's absorbed value is the epoch's own reserve, pinned above, not
                // value some transparent input owes. Charging it here would make every
                // vote look like a transaction paying a negative fee.
                if (nNoteVoteMint > MAX_MONEY - nFees)
                    return error("CTxMemPool::accept() : IV5 note vote mint overflow");
                nFees += nNoteVoteMint;
                nFees -= nAbsorbed;
                if (nFees < 0)
                    return error("CTxMemPool::accept() : IV5 transaction does not cover its pool flow");
            }

            GetMinFee_mode feeMode = GMF_RELAY;

            if (tx.nVersion == ANON_TXN_VERSION)
            {
                if (nEffectiveMempoolHeight >=
                        FORK_HEIGHT_RINGSIG_DEPRECATION)
                    return error("CTxMemPool::accept() : ring signature transactions (ANON_TXN_VERSION) deprecated after height %d. Use shielded transactions.", FORK_HEIGHT_RINGSIG_DEPRECATION);

                if (!tx.CheckAnonInputs(
                        txdb, nEffectiveMempoolHeight,
                        nValidatedAnonValueIn, fInvalid, true, NULL,
                        &vAnonRelayKeyImages))
                {
                    if (fInvalid)
                        return error("CTxMemPool::accept() : CheckAnonInputs found invalid tx %s", hash.ToString().substr(0,10).c_str());
                    if (pfMissingInputs)
                        *pfMissingInputs = true;
                    return false;
                };

                if (nValidatedAnonValueIn < 0 ||
                    nFees > MAX_MONEY - nValidatedAnonValueIn)
                    return error("CTxMemPool::accept() : anonymous input value overflow");
                nFees += nValidatedAnonValueIn;

                feeMode = GMF_ANON;
            };

            if (tx.IsShielded())
            {
                if (pindexBest && pindexBest->nHeight < FORK_HEIGHT_SHIELDED)
                    return error("CTxMemPool::accept() : shielded tx rejected before fork height %d", FORK_HEIGHT_SHIELDED);

                const bool fStrictV3Anchors =
                    nEffectiveMempoolHeight >= FORK_HEIGHT_EPOCH_STATE_V3;

                for (const CShieldedSpendDescription& spend : tx.vShieldedSpend)
                {
                    CShieldedNullifierSpent nfs;
                    if (txdb.ReadShieldedNullifier(spend.nullifier, nfs))
                        return error("CTxMemPool::accept() : shielded nullifier %s already spent",
                                     spend.nullifier.ToString().substr(0,10).c_str());

                    CShieldedNullifierSpent nfsMem;
                    if (lookupShieldedNullifier(spend.nullifier, nfsMem))
                        return error("CTxMemPool::accept() : shielded nullifier %s already in mempool",
                                     spend.nullifier.ToString().substr(0,10).c_str());

                    int nAnchorHeight = 0;
                    if (fStrictV3Anchors)
                    {
                        const TxDBReadStatus anchorStatus =
                            txdb.ReadShieldedAnchorStatus(spend.anchor);
                        if (anchorStatus == TXDB_READ_ERROR)
                            return error("CTxMemPool::accept() : shielded anchor %s record is corrupt/unreadable; -reindex/resync required",
                                         spend.anchor.ToString().substr(0,10).c_str());
                        if (anchorStatus == TXDB_READ_NOT_FOUND)
                            return error("CTxMemPool::accept() : shielded anchor %s not found",
                                         spend.anchor.ToString().substr(0,10).c_str());
                        if (txdb.ReadShieldedAnchorHeightStatus(
                                spend.anchor, nAnchorHeight) != TXDB_READ_FOUND ||
                            nAnchorHeight < FORK_HEIGHT_SHIELDED ||
                            nAnchorHeight > nBestHeight)
                            return error("CTxMemPool::accept() : shielded anchor %s height is missing/corrupt; -reindex/resync required",
                                         spend.anchor.ToString().substr(0,10).c_str());
                        if (nBestHeight - nAnchorHeight < MIN_SHIELDED_SPEND_DEPTH)
                            return error("CTxMemPool::accept() : shielded anchor %s too recent (height=%d, need %d confirmations)",
                                         spend.anchor.ToString().substr(0,10).c_str(),
                                         nAnchorHeight, MIN_SHIELDED_SPEND_DEPTH);
                    }
                    else
                    {
                        if (!txdb.ReadShieldedAnchor(spend.anchor))
                            return error("CTxMemPool::accept() : shielded anchor %s not found",
                                         spend.anchor.ToString().substr(0,10).c_str());
                        if (txdb.ReadShieldedAnchorHeight(spend.anchor,
                                                         nAnchorHeight) &&
                            nBestHeight - nAnchorHeight < MIN_SHIELDED_SPEND_DEPTH)
                            return error("CTxMemPool::accept() : shielded anchor %s too recent (height=%d, need %d confirmations)",
                                         spend.anchor.ToString().substr(0,10).c_str(),
                                         nAnchorHeight, MIN_SHIELDED_SPEND_DEPTH);
                    }
                }

                int64_t nTransparentIn = tx.GetValueIn(mapInputs);
                int64_t nTransparentOut = tx.GetValueOut();

                int64_t nEffectiveIn = nTransparentIn;
                if (tx.nValueBalance > 0)
                {
                    if (nEffectiveIn > MAX_MONEY - tx.nValueBalance)
                        return error("CTxMemPool::accept() : nEffectiveIn overflow");
                    nEffectiveIn += tx.nValueBalance;
                }

                int64_t nEffectiveOut = nTransparentOut;
                if (tx.nValueBalance < 0)
                {
                    if (tx.nValueBalance == std::numeric_limits<int64_t>::min())
                        return error("CTxMemPool::accept() : nValueBalance is INT64_MIN");
                    int64_t nAbsBalance = -tx.nValueBalance;
                    if (nEffectiveOut > MAX_MONEY - nAbsBalance)
                        return error("CTxMemPool::accept() : nEffectiveOut overflow");
                    nEffectiveOut += nAbsBalance;
                }

                if (nEffectiveIn < nEffectiveOut)
                    return error("CTxMemPool::accept() : shielded value balance mismatch (in=%" PRId64 " out=%" PRId64 ")",
                                 nEffectiveIn, nEffectiveOut);

                nFees = nEffectiveIn - nEffectiveOut;

                if (!CZKContext::IsInitialized())
                    return error("CTxMemPool::accept() : ZK context not initialized, cannot validate shielded tx");

                {
                    uint256 sighash = tx.GetBindingSigHash();

                    bool fHideAmount   = tx.IsDSP() ? DSP_HideAmount(tx.nPrivacyMode)   : true;
                    bool fHideSender   = tx.IsDSP() ? DSP_HideSender(tx.nPrivacyMode)   : true;

                    if (nBestHeight >= FORK_HEIGHT_FCMP_VALIDATION && !tx.vShieldedSpend.empty()
                        && tx.nVersion < SHIELDED_TX_VERSION_FCMP)
                    {
                        return error("CTxMemPool::accept() : tx version %d with shielded spends rejected after FCMP fork (need version >= %d)",
                                     tx.nVersion, SHIELDED_TX_VERSION_FCMP);
                    }

                    for (size_t i = 0; i < tx.vShieldedSpend.size(); i++)
                    {
                        const CPedersenCommitment& cvSpendValue = tx.vShieldedSpend[i].cv;

                        if (fHideAmount)
                        {
                            if (!VerifyBulletproofRangeProof(cvSpendValue, tx.vShieldedSpend[i].rangeProof))
                                return error("CTxMemPool::accept() : shielded spend %d range proof failed", (int)i);
                        }
                        else
                        {
                            if (!VerifyPedersenCommitment(tx.vShieldedSpend[i].cv,
                                                           tx.vShieldedSpend[i].nPlaintextValue,
                                                           tx.vShieldedSpend[i].vchPlaintextBlind))
                                return error("CTxMemPool::accept() : DSP spend %d commitment opening proof failed", (int)i);
                        }

                        if (tx.vShieldedSpend[i].vchSpendAuthSig.empty() || tx.vShieldedSpend[i].vchRk.empty())
                            return error("CTxMemPool::accept() : shielded spend %d missing spend auth signature or rk", (int)i);

                        if (!VerifySpendAuthSignature(tx.vShieldedSpend[i].vchRk, sighash, tx.vShieldedSpend[i].vchSpendAuthSig))
                            return error("CTxMemPool::accept() : shielded spend %d spend auth signature failed", (int)i);

                        if (fHideSender)
                        {
                            if (tx.vShieldedSpend[i].vchLelantusProof.empty() || tx.vShieldedSpend[i].vAnonSet.empty())
                                return error("CTxMemPool::accept() : shielded spend %d missing mandatory Lelantus proof", (int)i);

                            if ((int)tx.vShieldedSpend[i].vAnonSet.size() < LELANTUS_MIN_SET_SIZE)
                                return error("CTxMemPool::accept() : shielded spend %d anonymity set size %d below minimum %d",
                                             (int)i, (int)tx.vShieldedSpend[i].vAnonSet.size(), LELANTUS_MIN_SET_SIZE);

                            {
                                {
                                    CTxDB txdb("r");
                                    std::string strAnonSetError;
                                    if (!CheckShieldedAnonSetChainState(
                                            txdb,
                                            tx.vShieldedSpend[i].vAnonSet,
                                            strAnonSetError))
                                        return error("CTxMemPool::accept() : shielded spend %d %s",
                                                     (int)i, strAnonSetError.c_str());
                                }

                                CAnonymitySet anonSet;
                                anonSet.vCommitments = tx.vShieldedSpend[i].vAnonSet;
                                CLelantusProof proof;
                                proof.vchProof = tx.vShieldedSpend[i].vchLelantusProof;
                                proof.serialNumber = tx.vShieldedSpend[i].lelantusSerial;

                                if (!VerifyLelantusProof(anonSet, proof, tx.vShieldedSpend[i].cv))
                                    return error("CTxMemPool::accept() : shielded spend %d Lelantus proof failed", (int)i);
                            }
                        }

                        // FCMP path proofs are unverifiable; such a spend is never relayable.
                        if (tx.nVersion >= SHIELDED_TX_VERSION_FCMP && nBestHeight >= FORK_HEIGHT_FCMP_VALIDATION)
                            return error("CTxMemPool::accept() : shielded spend %d FCMP-era membership is unverifiable; the encoding is permanently invalid", (int)i);

                        // Nullifier binding, mirrored from ConnectInputs so an
                        // unbound spend is dropped before relay. Gate on the
                        // height the tx would confirm at (next block).
                        if (nBestHeight + 1 >= FORK_HEIGHT_NULLIFIER_BINDING)
                        {
                            const CShieldedSpendDescription& sp = tx.vShieldedSpend[i];
                            if (sp.vchNullifierPoint.size() != NULLIFIER_POINT_SIZE ||
                                sp.vchNullifierBindingProof.size() != NULLIFIER_BINDING_PROOF_SIZE)
                                return error("CTxMemPool::accept() : shielded spend %d missing nullifier binding proof (required post-fork)", (int)i);
                            if (sp.nullifier != NullifierTagFromPoint(sp.vchNullifierPoint))
                                return error("CTxMemPool::accept() : shielded spend %d nullifier does not match bound note", (int)i);
                            if (!VerifyNullifierBindingProof(cvSpendValue, sp.vchNullifierPoint, sighash, sp.vchNullifierBindingProof, nBestHeight + 1))
                                return error("CTxMemPool::accept() : shielded spend %d nullifier binding proof failed", (int)i);
                        }

                        if (fDebug)
                            printf("CTxMemPool::accept() : spend %d passed all checks\n", (int)i);
                    }

                    if (fDebug)
                        printf("CTxMemPool::accept() : verifying output proofs\n");
                    for (size_t i = 0; i < tx.vShieldedOutput.size(); i++)
                    {
                        if (fHideAmount)
                        {
                            if (!VerifyBulletproofRangeProof(tx.vShieldedOutput[i].cv, tx.vShieldedOutput[i].rangeProof))
                                return error("CTxMemPool::accept() : shielded output %d range proof failed", (int)i);
                        }
                        else
                        {
                            if (!VerifyPedersenCommitment(tx.vShieldedOutput[i].cv,
                                                           tx.vShieldedOutput[i].nPlaintextValue,
                                                           tx.vShieldedOutput[i].vchPlaintextBlind))
                                return error("CTxMemPool::accept() : DSP output %d commitment opening proof failed", (int)i);
                        }
                    }

                    if (!fHideAmount)
                    {
                        int64_t nPlainIn = 0, nPlainOut = 0;
                        for (size_t i = 0; i < tx.vShieldedSpend.size(); i++)
                            nPlainIn += tx.vShieldedSpend[i].nPlaintextValue;
                        for (size_t i = 0; i < tx.vShieldedOutput.size(); i++)
                            nPlainOut += tx.vShieldedOutput[i].nPlaintextValue;
                        if (nPlainIn - nPlainOut != tx.nValueBalance)
                            return error("CTxMemPool::accept() : DSP plaintext value balance mismatch (in=%" PRId64 " out=%" PRId64 " balance=%" PRId64 ")",
                                         nPlainIn, nPlainOut, tx.nValueBalance);
                    }

                    if (fDebug)
                        printf("CTxMemPool::accept() : output proofs passed\n");

                    if (tx.bindingSig.IsNull())
                        return error("CTxMemPool::accept() : shielded tx missing mandatory binding signature");

                    {
                        std::vector<CPedersenCommitment> vInCommits, vOutCommits;
                        for (size_t i = 0; i < tx.vShieldedSpend.size(); i++)
                        {
                            const CPedersenCommitment& cvIn = tx.vShieldedSpend[i].cv;
                            vInCommits.push_back(cvIn);
                        }
                        for (size_t i = 0; i < tx.vShieldedOutput.size(); i++)
                        {
                            const CPedersenCommitment& cvOut = tx.vShieldedOutput[i].cv;
                            vOutCommits.push_back(cvOut);
                        }

                        if (!VerifyBindingSignature(vInCommits, vOutCommits, tx.nValueBalance, sighash, tx.bindingSig.bindingSig))
                            return error("CTxMemPool::accept() : shielded binding signature verification failed");
                    }
                }
            };

            // Note: if you modify this code to accept non-standard transactions, then
            // you should add code here to check that the transaction does a
            // reasonable number of ECDSA signature verifications.

            unsigned int nSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
            // Don't accept it if it can't get into a block

            int64_t txMinFee = tx.GetMinFee(1000, feeMode, nSize);

            const bool fAttestationExempt = nFees == 0 && IsPrivacyVNextFeeExemptShape(tx);
            fMigrationExempt =
                !fAttestationExempt && nFees == 0 && IsMigrationShape(tx) &&
                IsFeeExemptMigration(tx, nEffectiveMempoolHeight, 0, mapInputs, pindexBest);
            if (fMigrationExempt && !setConflicts.empty())
                return error("CTxMemPool::accept() : fee-exempt migration %s may not replace",
                             hash.ToString().substr(0,10).c_str());
            const bool fFeeExempt = fAttestationExempt || fMigrationExempt;

            // The name rate replaces the ordinary minimum only for the ops that
            // owe it, and only once the tx is shown to have paid it.
            bool fPaidNameFee = false;
            if (isNameTx)
            {
                string strFeeReason;
                if (!hooks->CheckNameTxFee(tx, nFees, fPaidNameFee, strFeeReason))
                    return error("CTxMemPool::accept() : name transaction %s rejected: %s",
                                 hash.ToString().substr(0,10).c_str(),
                                 strFeeReason.c_str());
            }

            if (nFees < txMinFee && !fPaidNameFee && !fFeeExempt)
            {
                return error("CTxMemPool::accept() : not enough fees %s, %" PRId64" < %" PRId64,
                             hash.ToString().c_str(),
                             nFees, txMinFee);
            };

            const int64_t nRollingMinRate = GetRollingMinFeeRate(nMaxMempoolSize);
            if (!fFeeExempt && nRollingMinRate > 0 &&
                MempoolFeeRate(nFees, nSize) < nRollingMinRate)
                return error("CTxMemPool::accept() : mempool min fee not met %s, rate %" PRId64" < %" PRId64,
                             hash.ToString().substr(0,10).c_str(),
                             MempoolFeeRate(nFees, nSize), nRollingMinRate);

            {
                std::set<uint256> setReplaced, setEvicted;
                int64_t nEvictedRate = 0;
                std::string strPlanReason;
                if (!PlanAdmission(tx, nFees, nSize, setConflicts, fMayReplace,
                                   nMaxMempoolSize, setReplaced, setEvicted,
                                   nEvictedRate, strPlanReason))
                    return error("CTxMemPool::accept() : %s: %s%s",
                                 hash.ToString().substr(0,10).c_str(),
                                 strKeyConflict.c_str(), strPlanReason.c_str());
            }
            nAcceptedFee = nFees;
            nAcceptedSize = nSize;

            // Continuously rate-limit free transactions
            // This mitigates 'penny-flooding' -- sending thousands of free transactions just to
            // be annoying or make others' transactions take longer to confirm.
            // A gated note vote is bounded per epoch by the gate instead.
            if (nFees < MIN_RELAY_TX_FEE && !fMigrationExempt && !fNoteVoteGated)
            {
                static CCriticalSection cs;
                static double dFreeCount;
                static int64_t nLastTime;
                int64_t nNow = GetTime();

                {
                    LOCK(cs);
                    // Use an exponentially decaying ~10-minute window:
                    dFreeCount *= pow(1.0 - 1.0/600.0, (double)(nNow - nLastTime));
                    nLastTime = nNow;
                    // -limitfreerelay unit is thousand-bytes-per-minute
                    // At default rate it would take over a month to fill 1GB
                    if (dFreeCount > GetArg("-limitfreerelay", 15)*10*1000 && !IsFromMe(tx))
                        return error("CTxMemPool::accept() : free transaction rejected by rate limiter");
                    if (fDebug)
                        printf("Rate limit dFreeCount: %g => %g\n", dFreeCount, dFreeCount+nSize);
                    dFreeCount += nSize;
                }
            };

            // Check against previous transactions
            // This is done last to help prevent CPU exhaustion denial-of-service attacks.
            printf("CTxMemPool::accept() : calling ConnectInputs for %s\n", hash.ToString().substr(0,10).c_str());
            const bool fAnonPrevalidated =
                tx.nVersion == ANON_TXN_VERSION;
            if (!tx.ConnectInputs(
                    txdb, mapInputs, mapUnused, CDiskTxPos(1,1,1),
                    pindexBest, false, false, STANDARD_SCRIPT_VERIFY_FLAGS,
                    true, false, fAnonPrevalidated,
                    nEffectiveMempoolHeight, nValidatedAnonValueIn))
            {
                return error("CTxMemPool::accept() : ConnectInputs failed %s", hash.ToString().substr(0,10).c_str());
            };
        };

    // Do not write to memory if read only mode.
    if(!fOnlyCheckWithoutAdding)
    {
        std::set<uint256> setReplaced, setEvicted;
        // Store transaction in memory
        {
            LOCK(cs);
            int64_t nEvictedRate = 0;
            std::string strPlanReason;
            if (!PlanAdmission(tx, nAcceptedFee, nAcceptedSize, setConflicts, fMayReplace,
                               nMaxMempoolSize, setReplaced, setEvicted, nEvictedRate,
                               strPlanReason))
                return error("CTxMemPool::accept() : %s: %s%s",
                             hash.ToString().substr(0,10).c_str(),
                             strKeyConflict.c_str(), strPlanReason.c_str());
            if (!setReplaced.empty())
                printf("CTxMemPool::accept() : %s replaces %u transaction(s)\n",
                       hash.ToString().substr(0,10).c_str(), (unsigned)setReplaced.size());
            if (!setEvicted.empty())
                printf("CTxMemPool::accept() : %s evicts %u transaction(s) below rate %" PRId64"\n",
                       hash.ToString().substr(0,10).c_str(), (unsigned)setEvicted.size(),
                       MempoolFeeRate(nAcceptedFee, nAcceptedSize));
            RemoveSet(setReplaced);
            RemoveSet(setEvicted);
            if (!setEvicted.empty())
                TrackEviction(nEvictedRate);

            if (tx.IsPrivacyVNext())
                EvictPrivacyVNextAttestationsSpentBy(vPrivacyVNextKeyImages, hash);

            addUnchecked(hash, tx, nAcceptedFee, fReplaceableClass);
            if (fMigrationExempt)
                TrackMigrationExempt(hash, nAcceptedSize);
            if (fNoteVoteGated)
                RecordMempoolNoteVoteEpoch(hash, nNoteVoteEpoch);

            if (tx.IsPrivacyVNext())
            {
                mapPrivacyVNextTxNullifiers[hash] = vPrivacyVNextKeyImages;
                for (size_t i = 0; i < vPrivacyVNextKeyImages.size(); ++i)
                {
                    CShieldedNullifierSpent spent;
                    spent.txnHash = hash;
                    spent.nIndex = i;
                    mapPrivacyVNextNullifier[vPrivacyVNextKeyImages[i]] = spent;
                }
                mapPrivacyVNextTxAttestations[hash] = vPrivacyVNextAttestations;
                for (size_t i = 0; i < vPrivacyVNextAttestations.size(); ++i)
                {
                    CShieldedNullifierSpent attested;
                    attested.txnHash = hash;
                    attested.nIndex = i;
                    mapPrivacyVNextAttestation[vPrivacyVNextAttestations[i]] = attested;
                }
            }

            if (tx.nVersion == ANON_TXN_VERSION)
            {
                for (std::vector<std::pair<ec_point, CKeyImageSpent> >::const_iterator it =
                         vAnonRelayKeyImages.begin();
                     it != vAnonRelayKeyImages.end(); ++it)
                    mapKeyImage[it->first] = it->second;
            }

            if (tx.IsShielded())
            {
                for (unsigned int i = 0; i < tx.vShieldedSpend.size(); i++)
                {
                    CShieldedNullifierSpent nfs;
                    nfs.txnHash = hash;
                    nfs.nIndex = i;
                    insertShieldedNullifier(tx.vShieldedSpend[i].nullifier, nfs);
                }
            }

            //Add the TX to our Pending Names in Name DB
            hooks->AddToPendingNames(tx);
        }

        for (std::set<uint256>::const_iterator it = setReplaced.begin();
             it != setReplaced.end(); ++it)
            EraseFromWallets(*it);

        printf("CTxMemPool::accept() : accepted %s (poolsz %" PRIszu")\n", hash.ToString().substr(0,10).c_str(), mapTx.size());
    }
    return true;
}

bool CTransaction::AcceptToMemoryPool(CTxDB& txdb,  bool fCheckInputs, bool* pfMissingInputs, bool fOnlyCheckWithoutAdding)
{
    return mempool.accept(txdb, *this, fCheckInputs, pfMissingInputs, fOnlyCheckWithoutAdding);
}

bool AcceptableInputs(CTxMemPool& pool, const CTransaction &txo, bool fLimitFree,
                        bool* pfMissingInputs)
{
    AssertLockHeld(cs_main);
    if (pfMissingInputs)
        *pfMissingInputs = false;

    CTransaction tx(txo);

    if (!tx.CheckTransaction())
        return error("AcceptableInputs : CheckTransaction failed");

    if (tx.IsShielded())
        return error("AcceptableInputs : shielded transactions require full validation");

    // Coinbase is only valid in a block, not as a loose transaction
    if (tx.IsCoinBase())
        return tx.DoS(100, error("AcceptableInputs : coinbase as individual tx"));

    // ppcoin: coinstake is also only valid in a block, not as a loose transaction
    if (tx.IsCoinStake())
        return tx.DoS(100, error("AcceptableInputs : coinstake as individual tx"));

    // Rather not work on nonstandard transactions (unless -testnet)
    string reason;
    if (false && !fTestNet && !IsStandardTx(tx, reason))
        return error("AcceptableInputs : nonstandard transaction");

    // is it already in the memory pool?
    uint256 hash = tx.GetHash();
    if (pool.exists(hash))
        return false;

    // Check for conflicts with in-memory transactions
    {
    LOCK(pool.cs); // protect pool.mapNextTx
    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        COutPoint outpoint = tx.vin[i].prevout;
        if (pool.mapNextTx.count(outpoint))
        {
            // Disable replacement feature for now
            return false;
        }
    }
    }

    {
        CTxDB txdb("r");

        // do we already have it?
        if (txdb.ContainsTx(hash))
            return false;

        MapPrevTx mapInputs;
        map<uint256, CTxIndex> mapUnused;
        bool fInvalid = false;
        if (!tx.FetchInputs(txdb, mapUnused, false, false, mapInputs, fInvalid))
        {
            if (fInvalid)
            {
                if (fDebugNet)
                    return error("AcceptableInputs : FetchInputs found invalid tx %s",
                                 hash.ToString().substr(0,10).c_str());
                return false;
            }
            if (pfMissingInputs)
                *pfMissingInputs = true;
            return false;
        }

        // Check for non-standard pay-to-script-hash in inputs
        //if (!fTestNet() && !tx.AreInputsStandard(mapInputs))
          //  return error("AcceptToMemoryPool : nonstandard transaction input");

	    // Check that the transaction doesn't have an excessive number of
        // sigops, making it impossible to mine. Since the coinbase transaction
        // itself can contain sigops MAX_TX_SIGOPS is less than
        // MAX_BLOCK_SIGOPS; we still consider this an invalid rather than
        // merely non-standard transaction.
	    unsigned int nSigOps = tx.GetLegacySigOpCount();
	    nSigOps += tx.GetP2SHSigOpCount(mapInputs);
        if (nSigOps > MAX_TX_SIGOPS)
            return tx.DoS(0,
                          error("AcceptToMemoryPool : too many sigops %s, %d > %d",
                                hash.ToString().c_str(), nSigOps, MAX_TX_SIGOPS));

        int64_t nFees = tx.GetValueIn(mapInputs)-tx.GetValueOut();
        unsigned int nSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);

        // Don't accept it if it can't get into a block
        int64_t txMinFee = tx.GetMinFee(1000, GMF_RELAY, nSize);
        if ((fLimitFree && nFees < txMinFee) || (!fLimitFree && nFees < MIN_TX_FEE))
            return error("AcceptableInputs : not enough fees %s, %ld < %ld",
                         hash.ToString().c_str(),
                         nFees, txMinFee);

        // Continuously rate-limit free transactions
        // This mitigates 'penny-flooding' -- sending thousands of free transactions just to
        // be annoying or make others' transactions take longer to confirm.
        if (fLimitFree && nFees < MIN_RELAY_TX_FEE)
        {
            static CCriticalSection csFreeLimiter;
            static double dFreeCount;
            static int64_t nLastTime;
            int64_t nNow = GetTime();

            LOCK(csFreeLimiter);

            // Use an exponentially decaying ~10-minute window:
            dFreeCount *= pow(1.0 - 1.0/600.0, (double)(nNow - nLastTime));
            nLastTime = nNow;
            // -limitfreerelay unit is thousand-bytes-per-minute
            // At default rate it would take over a month to fill 1GB
            if (dFreeCount > GetArg("-limitfreerelay", 15)*10*1000)
                return error("AcceptableInputs : free transaction rejected by rate limiter");
            printf("mempool: Rate limit dFreeCount: %g => %g\n", dFreeCount, dFreeCount+nSize);
            dFreeCount += nSize;
        }

        // Check against previous transactions
        // This is done last to help prevent CPU exhaustion denial-of-service attacks.
        const int nCandidateHeight =
            nBestHeight == std::numeric_limits<int>::max()
                ? nBestHeight : nBestHeight + 1;
        if (!tx.ConnectInputs(
                txdb, mapInputs, mapUnused, CDiskTxPos(1,1,1),
                pindexBest, true, false, STANDARD_SCRIPT_VERIFY_FLAGS,
                false, false, false, nCandidateHeight, 0))
        {
            return error("AcceptableInputs : ConnectInputs failed %s", hash.ToString().c_str());
        }
    }

	//Minimize debug spam
    if (fDebug) {
        printf("mempool: AcceptableInputs : accepted %s (poolsz %lu)\n",
               hash.ToString().substr(0,10).c_str(),
               pool.mapTx.size());
    }
    return true;
}

int GetInputAge(CTxIn& vin, CBlockIndex* pindex)
{
    const uint256& prevHash = vin.prevout.hash;
    CTransaction tx;
    uint256 hashBlock;
    bool fFound = GetTransaction(prevHash, tx, hashBlock);
    if(fFound)
    {
    if(mapBlockIndex.find(hashBlock) != mapBlockIndex.end())
    {
        return pindex->nHeight - mapBlockIndex[hashBlock]->nHeight;
    }
    else
        return 0;
    }
    else
        return 0;
}

unsigned int CTxMemPool::GetTransactionsUpdated() const
{
    LOCK(cs);
    return nTransactionsUpdated;
}

void CTxMemPool::AddTransactionsUpdated(unsigned int n)
{
    LOCK(cs);
    nTransactionsUpdated += n;
}

bool CTxMemPool::addUnchecked(const uint256& hash, CTransaction &tx, int64_t nFee,
                              bool fReplaceable)
{
    // Add to memory pool without checking anything.  Don't call this directly,
    // call CTxMemPool::accept to properly check the transaction first.
    {
        TrackRemoved(hash);
        mapTx[hash] = tx;
        for (unsigned int i = 0; i < tx.vin.size(); i++)
            mapNextTx[tx.vin[i].prevout] = CInPoint(&mapTx[hash], i);
        TrackAdded(hash, tx, nFee, fReplaceable);
        nTransactionsUpdated++;
    }
    return true;
}

int64_t MempoolFeeRate(int64_t nFee, size_t nSize)
{
    if (nSize == 0)
        return 0;
    nFee = std::max<int64_t>(0, std::min<int64_t>(nFee, MAX_MONEY));
    return nFee * 1000 / (int64_t)nSize;
}

int64_t MempoolIncrementalFee(size_t nSize)
{
    const int64_t nFee = MEMPOOL_INCREMENTAL_RELAY_FEE * (int64_t)nSize / 1000;
    return (nFee == 0 && nSize > 0) ? 1 : nFee;
}

void CTxMemPool::TrackAdded(const uint256& hash, const CTransaction& tx, int64_t nFee,
                            bool fReplaceable)
{
    CTxMemPoolFeeInfo info;
    info.nFee = nFee;
    info.nSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    info.fReplaceable = fReplaceable && nFee >= 0;
    mapTxFeeInfo[hash] = info;
    nTotalTxSize += info.nSize;
    if (info.fReplaceable)
        setFeeRateIndex.insert(std::make_pair(MempoolFeeRate(nFee, info.nSize), hash));
}

void CTxMemPool::TrackRemoved(const uint256& hash)
{
    for (std::list<std::pair<uint256, unsigned int> >::iterator mi = lstMigrationExempt.begin();
         mi != lstMigrationExempt.end(); ++mi)
        if (mi->first == hash)
        {
            nMigrationExemptBytes -= std::min<size_t>(nMigrationExemptBytes, mi->second);
            lstMigrationExempt.erase(mi);
            break;
        }
    std::map<uint256, CTxMemPoolFeeInfo>::iterator it = mapTxFeeInfo.find(hash);
    if (it == mapTxFeeInfo.end())
        return;
    nTotalTxSize -= std::min<size_t>(nTotalTxSize, it->second.nSize);
    if (it->second.fReplaceable)
        setFeeRateIndex.erase(std::make_pair(
            MempoolFeeRate(it->second.nFee, it->second.nSize), hash));
    mapTxFeeInfo.erase(it);
}

void CTxMemPool::CalculateDescendants(const uint256& hash,
                                      std::set<uint256>& setDescendants) const
{
    LOCK(cs);
    std::vector<uint256> vStack(1, hash);
    while (!vStack.empty())
    {
        const uint256 hashCur = vStack.back();
        vStack.pop_back();
        std::map<uint256, CTransaction>::const_iterator txIt = mapTx.find(hashCur);
        if (txIt == mapTx.end() || !setDescendants.insert(hashCur).second)
            continue;
        for (unsigned int i = 0; i < txIt->second.vout.size(); i++)
        {
            std::map<COutPoint, CInPoint>::const_iterator it =
                mapNextTx.find(COutPoint(hashCur, i));
            if (it != mapNextTx.end())
                vStack.push_back(it->second.ptx->GetHash());
        }
    }
}

bool CTxMemPool::PlanAdmission(const CTransaction& tx, int64_t nFee, unsigned int nSize,
                               const std::set<uint256>& setConflicts, bool fMayReplace,
                               size_t nLimit, std::set<uint256>& setReplaced,
                               std::set<uint256>& setEvicted, int64_t& nEvictedFeeRate,
                               std::string& strReason) const
{
    LOCK(cs);
    setReplaced.clear();
    setEvicted.clear();
    nEvictedFeeRate = 0;
    const int64_t nFeeRate = MempoolFeeRate(nFee, nSize);

    std::set<uint256> setParents;
    for (const CTxIn& txin : tx.vin)
        if (mapTx.count(txin.prevout.hash))
            setParents.insert(txin.prevout.hash);

    int64_t nFreed = 0;
    if (!setConflicts.empty())
    {
        if (!fMayReplace)
        {
            strReason = "conflicts with a mempool transaction and may not replace it";
            return false;
        }
        std::set<uint256> setConflictParents;
        for (std::set<uint256>::const_iterator it = setConflicts.begin();
             it != setConflicts.end(); ++it)
        {
            std::map<uint256, CTransaction>::const_iterator txIt = mapTx.find(*it);
            std::map<uint256, CTxMemPoolFeeInfo>::const_iterator infoIt = mapTxFeeInfo.find(*it);
            if (txIt == mapTx.end() || infoIt == mapTxFeeInfo.end() ||
                !infoIt->second.fReplaceable)
            {
                strReason = strprintf("conflicting tx %s is not replaceable",
                                      it->ToString().substr(0,10).c_str());
                return false;
            }
            const int64_t nOldRate = MempoolFeeRate(infoIt->second.nFee, infoIt->second.nSize);
            if (nFeeRate <= nOldRate)
            {
                strReason = strprintf("fee rate %" PRId64" does not exceed %" PRId64" of %s",
                                      nFeeRate, nOldRate, it->ToString().substr(0,10).c_str());
                return false;
            }
            for (const CTxIn& txin : txIt->second.vin)
                if (mapTx.count(txin.prevout.hash))
                    setConflictParents.insert(txin.prevout.hash);
            CalculateDescendants(*it, setReplaced);
            if (setReplaced.size() > MAX_REPLACEMENT_CANDIDATES)
            {
                strReason = strprintf("replaces more than %u transactions",
                                      MAX_REPLACEMENT_CANDIDATES);
                return false;
            }
        }

        int64_t nReplacedFees = 0;
        for (std::set<uint256>::const_iterator it = setReplaced.begin();
             it != setReplaced.end(); ++it)
        {
            std::map<uint256, CTxMemPoolFeeInfo>::const_iterator infoIt = mapTxFeeInfo.find(*it);
            if (infoIt == mapTxFeeInfo.end() || !infoIt->second.fReplaceable)
            {
                strReason = strprintf("descendant %s is not replaceable",
                                      it->ToString().substr(0,10).c_str());
                return false;
            }
            nReplacedFees = std::min<int64_t>(MAX_MONEY, nReplacedFees + infoIt->second.nFee);
            nFreed += infoIt->second.nSize;
        }

        for (std::set<uint256>::const_iterator it = setParents.begin();
             it != setParents.end(); ++it)
        {
            if (setReplaced.count(*it))
            {
                strReason = "spends an output of a transaction it replaces";
                return false;
            }
            if (!setConflictParents.count(*it))
            {
                strReason = "adds an unconfirmed input the replaced transactions did not spend";
                return false;
            }
        }

        if (nFee < nReplacedFees + MempoolIncrementalFee(nSize))
        {
            strReason = strprintf("fee %" PRId64" does not cover replaced fees %" PRId64
                                  " plus incremental %" PRId64,
                                  nFee, nReplacedFees, MempoolIncrementalFee(nSize));
            return false;
        }
    }

    int64_t nAfter = (int64_t)nTotalTxSize - nFreed + (int64_t)nSize;
    for (std::set<std::pair<int64_t, uint256> >::const_iterator it = setFeeRateIndex.begin();
         it != setFeeRateIndex.end() && nAfter > (int64_t)nLimit; ++it)
    {
        if (it->first >= nFeeRate)
            break;
        if (setReplaced.count(it->second) || setEvicted.count(it->second))
            continue;
        std::set<uint256> setUnit;
        CalculateDescendants(it->second, setUnit);
        bool fEvictable = true;
        int64_t nUnitFee = 0;
        int64_t nUnitSize = 0;
        for (std::set<uint256>::iterator u = setUnit.begin(); u != setUnit.end(); )
        {
            if (setReplaced.count(*u) || setEvicted.count(*u))
            {
                setUnit.erase(u++);
                continue;
            }
            std::map<uint256, CTxMemPoolFeeInfo>::const_iterator infoIt = mapTxFeeInfo.find(*u);
            if (setParents.count(*u) || infoIt == mapTxFeeInfo.end() ||
                !infoIt->second.fReplaceable)
            {
                fEvictable = false;
                break;
            }
            nUnitFee = std::min<int64_t>(MAX_MONEY, nUnitFee + infoIt->second.nFee);
            nUnitSize += infoIt->second.nSize;
            ++u;
        }
        if (!fEvictable || setUnit.empty())
            continue;
        const int64_t nUnitRate = std::max(it->first, MempoolFeeRate(nUnitFee, nUnitSize));
        if (nUnitRate >= nFeeRate)
            continue;
        setEvicted.insert(setUnit.begin(), setUnit.end());
        nAfter -= nUnitSize;
        nEvictedFeeRate = std::max(nEvictedFeeRate, nUnitRate);
    }
    if (nAfter > (int64_t)nLimit)
    {
        setEvicted.clear();
        nEvictedFeeRate = 0;
        strReason = strprintf("mempool full (%" PRIu64" bytes) and nothing cheaper to evict",
                              (uint64_t)nLimit);
        return false;
    }
    return true;
}

void CTxMemPool::TrackMigrationExempt(const uint256& hash, unsigned int nSize)
{
    LOCK(cs);
    lstMigrationExempt.push_back(std::make_pair(hash, nSize));
    nMigrationExemptBytes += nSize;
    while (lstMigrationExempt.size() > 1 &&
           (lstMigrationExempt.size() > MIGRATION_MEMPOOL_MAX_TXS ||
            nMigrationExemptBytes > MIGRATION_MEMPOOL_MAX_BYTES))
    {
        std::set<uint256> setOldest;
        setOldest.insert(lstMigrationExempt.front().first);
        const size_t nBefore = lstMigrationExempt.size();
        RemoveSet(setOldest);
        if (lstMigrationExempt.size() == nBefore)
        {
            nMigrationExemptBytes -= std::min<size_t>(nMigrationExemptBytes,
                                                       lstMigrationExempt.front().second);
            lstMigrationExempt.pop_front();
        }
    }
}

void CTxMemPool::PruneMigrationExempt(int nNextHeight)
{
    if (IsMigrationActiveAtHeight(nNextHeight))
        return;
    std::set<uint256> setAll;
    {
        LOCK(cs);
        for (std::list<std::pair<uint256, unsigned int> >::const_iterator mi =
                 lstMigrationExempt.begin(); mi != lstMigrationExempt.end(); ++mi)
            setAll.insert(mi->first);
    }
    if (setAll.empty())
        return;
    RemoveSet(setAll);
    LOCK(cs);
    lstMigrationExempt.clear();
    nMigrationExemptBytes = 0;
}

void CTxMemPool::GetMigrationExemptHashes(std::vector<uint256>& vHashes) const
{
    LOCK(cs);
    vHashes.clear();
    for (std::list<std::pair<uint256, unsigned int> >::const_iterator mi =
             lstMigrationExempt.begin(); mi != lstMigrationExempt.end(); ++mi)
        vHashes.push_back(mi->first);
}

bool CTxMemPool::IsMigrationExempt(const uint256& hash) const
{
    LOCK(cs);
    for (std::list<std::pair<uint256, unsigned int> >::const_iterator mi =
             lstMigrationExempt.begin(); mi != lstMigrationExempt.end(); ++mi)
        if (mi->first == hash)
            return true;
    return false;
}

void CTxMemPool::RemoveSet(const std::set<uint256>& setHashes)
{
    LOCK(cs);
    for (std::set<uint256>::const_iterator it = setHashes.begin(); it != setHashes.end(); ++it)
    {
        std::map<uint256, CTransaction>::const_iterator txIt = mapTx.find(*it);
        if (txIt == mapTx.end())
            continue;
        const CTransaction txCopy = txIt->second;
        remove(txCopy);
    }
}

void CTxMemPool::TrackEviction(int64_t nEvictedFeeRate)
{
    LOCK(cs);
    const double dRate = (double)(nEvictedFeeRate + MEMPOOL_INCREMENTAL_RELAY_FEE);
    if (dRate > dRollingMinFeeRate)
        dRollingMinFeeRate = dRate;
    nLastRollingFeeUpdate = GetTime();
}

int64_t CTxMemPool::GetRollingMinFeeRate(size_t nLimit)
{
    LOCK(cs);
    if (dRollingMinFeeRate == 0)
        return 0;
    const int64_t nNow = GetTime();
    if (nNow > nLastRollingFeeUpdate + 10)
    {
        double dHalfLife = MEMPOOL_ROLLING_FEE_HALFLIFE;
        if (nTotalTxSize < nLimit / 4)
            dHalfLife /= 4;
        else if (nTotalTxSize < nLimit / 2)
            dHalfLife /= 2;
        dRollingMinFeeRate /= pow(2.0, (nNow - nLastRollingFeeUpdate) / dHalfLife);
        nLastRollingFeeUpdate = nNow;
        if (dRollingMinFeeRate < (double)MEMPOOL_INCREMENTAL_RELAY_FEE / 2)
        {
            dRollingMinFeeRate = 0;
            return 0;
        }
    }
    return std::max((int64_t)llround(dRollingMinFeeRate), MEMPOOL_INCREMENTAL_RELAY_FEE);
}


bool CTxMemPool::HasPendingPrivacyVNextSpend(const uint256& keyImage) const
{
    LOCK(cs);
    return mapPrivacyVNextNullifier.count(keyImage) != 0;
}

// An attestation is only ever refused or dropped for a spend, never the other way
// round: the spend is an ordinary transaction consensus does not delay, and it is
// itself the deregistration.
size_t CTxMemPool::EvictPrivacyVNextAttestationsSpentBy(
    const std::vector<uint256>& vKeyImages, const uint256& hashSpend)
{
    LOCK(cs);
    std::set<uint256> setDoomed;
    for (size_t i = 0; i < vKeyImages.size(); ++i)
    {
        std::map<uint256, CShieldedNullifierSpent>::const_iterator attIt =
            mapPrivacyVNextAttestation.find(vKeyImages[i]);
        if (attIt != mapPrivacyVNextAttestation.end())
            setDoomed.insert(attIt->second.txnHash);
    }

    size_t nRemoved = 0;
    for (std::set<uint256>::const_iterator it = setDoomed.begin();
         it != setDoomed.end(); ++it)
    {
        std::map<uint256, CTransaction>::const_iterator txIt = mapTx.find(*it);
        if (txIt == mapTx.end())
            continue;
        // remove() erases the map entry and then reads the transaction it was handed,
        // so it must not be the one still living in the map.
        const CTransaction doomed = txIt->second;
        printf("CTxMemPool: dropping IV5 attestation %s; %s spends the collateral it "
               "names\n", it->ToString().substr(0,10).c_str(),
               hashSpend.ToString().substr(0,10).c_str());
        if (remove(doomed))
            nRemoved++;
    }
    return nRemoved;
}

bool CTxMemPool::remove(const CTransaction &txIn, bool fRecursive)
{
    // Remove transaction from memory pool
    {
        LOCK(cs);
        // txIn may be the map entry erased below.
        const CTransaction tx = txIn;
        uint256 hash = tx.GetHash();
        if (mapTx.count(hash))
        {
            if (fRecursive)
            {
                for (unsigned int i = 0; i < tx.vout.size(); i++)
                {
                    std::map<COutPoint, CInPoint>::iterator it = mapNextTx.find(COutPoint(hash, i));
                    if (it != mapNextTx.end())
                        remove(*it->second.ptx, true);
                };
            };
            for (const CTxIn& txin : tx.vin)
                mapNextTx.erase(txin.prevout);
            TrackRemoved(hash);
            mapTx.erase(hash);

            if (tx.nVersion == ANON_TXN_VERSION)
            {
                // -- remove key images
                for (unsigned int i = 0; i < tx.vin.size(); ++i)
                {
                    const CTxIn& txin = tx.vin[i];

                    if (!txin.IsAnonInput())
                        continue;

                    ec_point vchImage;
                    txin.ExtractKeyImage(vchImage);

                    mapKeyImage.erase(vchImage);
                };
            };

            if (tx.IsShielded())
            {
                for (const CShieldedSpendDescription& spend : tx.vShieldedSpend)
                {
                    removeShieldedNullifier(spend.nullifier);
                }
            };

            if (tx.IsPrivacyVNext())
            {
                std::map<uint256, std::vector<uint256> >::iterator reverseIt =
                    mapPrivacyVNextTxNullifiers.find(hash);
                if (reverseIt == mapPrivacyVNextTxNullifiers.end())
                {
                    StartShutdown();
                    printf("CTxMemPool::remove: missing IV5 reverse reservation for %s\n",
                           hash.ToString().substr(0,10).c_str());
                }
                else
                {
                    for (std::vector<uint256>::const_iterator it =
                             reverseIt->second.begin();
                         it != reverseIt->second.end(); ++it)
                    {
                        std::map<uint256, CShieldedNullifierSpent>::iterator spentIt =
                            mapPrivacyVNextNullifier.find(*it);
                        if (spentIt == mapPrivacyVNextNullifier.end() ||
                            spentIt->second.txnHash != hash)
                        {
                            StartShutdown();
                            printf("CTxMemPool::remove: mismatched IV5 reservation %s for %s\n",
                                   it->ToString().substr(0,10).c_str(),
                                   hash.ToString().substr(0,10).c_str());
                            continue;
                        }
                        mapPrivacyVNextNullifier.erase(spentIt);
                    }
                    mapPrivacyVNextTxNullifiers.erase(reverseIt);
                }

                std::map<uint256, std::vector<uint256> >::iterator attReverseIt =
                    mapPrivacyVNextTxAttestations.find(hash);
                if (attReverseIt == mapPrivacyVNextTxAttestations.end())
                {
                    StartShutdown();
                    printf("CTxMemPool::remove: missing IV5 attestation reservation for %s\n",
                           hash.ToString().substr(0,10).c_str());
                }
                else
                {
                    for (std::vector<uint256>::const_iterator it =
                             attReverseIt->second.begin();
                         it != attReverseIt->second.end(); ++it)
                    {
                        std::map<uint256, CShieldedNullifierSpent>::iterator attIt =
                            mapPrivacyVNextAttestation.find(*it);
                        if (attIt == mapPrivacyVNextAttestation.end() ||
                            attIt->second.txnHash != hash)
                        {
                            StartShutdown();
                            printf("CTxMemPool::remove: mismatched IV5 attestation reservation %s for %s\n",
                                   it->ToString().substr(0,10).c_str(),
                                   hash.ToString().substr(0,10).c_str());
                            continue;
                        }
                        mapPrivacyVNextAttestation.erase(attIt);
                    }
                    mapPrivacyVNextTxAttestations.erase(attReverseIt);
                }
            }

            nTransactionsUpdated++;
        };
    }
    return true;
}

bool CTxMemPool::removeConflicts(const CTransaction &tx)
{
    // Remove transactions which depend on inputs of tx, recursively
    LOCK(cs);
    for (const CTxIn &txin : tx.vin) {
        std::map<COutPoint, CInPoint>::iterator it = mapNextTx.find(txin.prevout);
        if (it != mapNextTx.end()) {
            const CTransaction &txConflict = *it->second.ptx;
            if (txConflict != tx)
                remove(txConflict, true);
        }
    }

    if (tx.IsShielded())
    {
        for (const CShieldedSpendDescription& spend : tx.vShieldedSpend)
        {
            for (std::map<uint256, CTransaction>::iterator mi = mapTx.begin(); mi != mapTx.end(); )
            {
                const CTransaction& txPool = mi->second;
                if (txPool.GetHash() == tx.GetHash()) { ++mi; continue; }
                if (!txPool.IsShielded()) { ++mi; continue; }

                bool fConflict = false;
                for (const CShieldedSpendDescription& poolSpend : txPool.vShieldedSpend)
                {
                    if (poolSpend.nullifier == spend.nullifier)
                    {
                        fConflict = true;
                        break;
                    }
                }
                if (fConflict)
                {
                    CTransaction txToRemove = txPool;
                    ++mi;
                    remove(txToRemove, true);
                }
                else
                {
                    ++mi;
                }
            }
        }
    }

    if (tx.IsPrivacyVNext())
    {
        PrivacyVNextStateEffects effects;
        const PrivacyVNextPayloadValidation validation =
            ExtractPrivacyVNextPayloadEffects(
                static_cast<uint32_t>(tx.nVersion),
                tx.privacyVNext.vchPayload, effects);
        if (!validation.IsValid())
        {
            StartShutdown();
            return error("CTxMemPool::removeConflicts: accepted IV5 payload cannot be decoded");
        }
        for (size_t i = 0; i < effects.keyImages.size(); ++i)
        {
            uint256 keyImage;
            memcpy(keyImage.begin(), effects.keyImages[i].data(),
                   effects.keyImages[i].size());
            std::map<uint256, CShieldedNullifierSpent>::const_iterator spentIt =
                mapPrivacyVNextNullifier.find(keyImage);
            if (spentIt == mapPrivacyVNextNullifier.end() ||
                spentIt->second.txnHash == tx.GetHash())
                continue;
            std::map<uint256, CTransaction>::const_iterator txIt =
                mapTx.find(spentIt->second.txnHash);
            if (txIt != mapTx.end())
            {
                const CTransaction txToRemove = txIt->second;
                remove(txToRemove, true);
            }
        }
        // A spend of an attested note is legitimate and deregisters the node,
        // but a second attestation of the same note is not, so only a pending
        // attestation is evicted here and never a pending spend.
        for (size_t i = 0; i < effects.attestationKeyImages.size(); ++i)
        {
            uint256 keyImage;
            memcpy(keyImage.begin(), effects.attestationKeyImages[i].data(),
                   effects.attestationKeyImages[i].size());
            std::map<uint256, CShieldedNullifierSpent>::const_iterator attIt =
                mapPrivacyVNextAttestation.find(keyImage);
            if (attIt == mapPrivacyVNextAttestation.end() ||
                attIt->second.txnHash == tx.GetHash())
                continue;
            std::map<uint256, CTransaction>::const_iterator txIt =
                mapTx.find(attIt->second.txnHash);
            if (txIt != mapTx.end())
            {
                const CTransaction txToRemove = txIt->second;
                remove(txToRemove, true);
            }
        }
    }

    return true;
}

// Remove mempool transactions that appear in a DAG sibling block
void CTxMemPool::RemoveDAGConflicts(const uint256& hashBlock)
{
    CBlock block;
    std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return;

    if (!block.ReadFromDisk(mi->second))
        return;

    LOCK(cs);

    // Cap setDAGSeenTxids to prevent unbounded memory growth
    static const size_t MAX_DAG_SEEN_TXIDS = 100000;
    if (setDAGSeenTxids.size() > MAX_DAG_SEEN_TXIDS)
        setDAGSeenTxids.clear(); // periodic reset when cap exceeded

    int nRemoved = 0;
    for (const CTransaction& tx : block.vtx)
    {
        uint256 txHash = tx.GetHash();
        setDAGSeenTxids.insert(txHash);

        if (mapTx.count(txHash))
        {
            // Full cleanup: mapTx, mapNextTx, mapShieldedNullifier
            CTransaction txCopy = mapTx[txHash];

            for (const CTxIn& txin : txCopy.vin)
                mapNextTx.erase(txin.prevout);

            // Clean up shielded nullifiers
            for (const CShieldedSpendDescription& spend : txCopy.vShieldedSpend)
                mapShieldedNullifier.erase(spend.nullifier);

            std::map<uint256, std::vector<uint256> >::iterator reverseIt =
                mapPrivacyVNextTxNullifiers.find(txHash);
            if (reverseIt != mapPrivacyVNextTxNullifiers.end())
            {
                for (std::vector<uint256>::const_iterator it =
                         reverseIt->second.begin();
                     it != reverseIt->second.end(); ++it)
                {
                    std::map<uint256, CShieldedNullifierSpent>::iterator spentIt =
                        mapPrivacyVNextNullifier.find(*it);
                    if (spentIt != mapPrivacyVNextNullifier.end() &&
                        spentIt->second.txnHash == txHash)
                        mapPrivacyVNextNullifier.erase(spentIt);
                }
                mapPrivacyVNextTxNullifiers.erase(reverseIt);
            }

            std::map<uint256, std::vector<uint256> >::iterator attReverseIt =
                mapPrivacyVNextTxAttestations.find(txHash);
            if (attReverseIt != mapPrivacyVNextTxAttestations.end())
            {
                for (std::vector<uint256>::const_iterator it =
                         attReverseIt->second.begin();
                     it != attReverseIt->second.end(); ++it)
                {
                    std::map<uint256, CShieldedNullifierSpent>::iterator attIt =
                        mapPrivacyVNextAttestation.find(*it);
                    if (attIt != mapPrivacyVNextAttestation.end() &&
                        attIt->second.txnHash == txHash)
                        mapPrivacyVNextAttestation.erase(attIt);
                }
                mapPrivacyVNextTxAttestations.erase(attReverseIt);
            }

            TrackRemoved(txHash);
            mapTx.erase(txHash);
            nRemoved++;
            ++nTransactionsUpdated;
        }
    }

    if (nRemoved > 0)
        printf("RemoveDAGConflicts: removed %d txs from mempool (sibling block %s)\n",
               nRemoved, hashBlock.ToString().substr(0, 20).c_str());
}

void CTxMemPool::clear()
{
    LOCK(cs);
    mapTx.clear();
    mapTxFeeInfo.clear();
    setFeeRateIndex.clear();
    nTotalTxSize = 0;
    lstMigrationExempt.clear();
    nMigrationExemptBytes = 0;
    dRollingMinFeeRate = 0;
    nLastRollingFeeUpdate = GetTime();
    mapNextTx.clear();
    mapKeyImage.clear();
    mapShieldedNullifier.clear();
    mapPrivacyVNextNullifier.clear();
    mapPrivacyVNextTxNullifiers.clear();
    mapPrivacyVNextAttestation.clear();
    mapPrivacyVNextTxAttestations.clear();
    setDAGSeenTxids.clear();
    ++nTransactionsUpdated;
}

void CTxMemPool::queryHashes(std::vector<uint256>& vtxid)
{
    vtxid.clear();

    LOCK(cs);
    vtxid.reserve(mapTx.size());
    for (map<uint256, CTransaction>::iterator mi = mapTx.begin(); mi != mapTx.end(); ++mi)
        vtxid.push_back((*mi).first);
}

int CMerkleTx::GetDepthInMainChainINTERNAL(CBlockIndex* &pindexRet) const
{
    if (hashBlock == 0 || nIndex == -1)
        return 0;
    AssertLockHeld(cs_main);

    // Find the block it claims to be in
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex)
        return 0;
    CBlockIndex* pindexConfirming = pindex;
    if (!pindex->IsInMainChain())
    {
        // Merged tx: confirmed by its accepting block.
        uint256 hashAccepting;
        if (!IsMergesetConfigured() || !CTxDB("r").ReadTxAccept(GetHash(), hashAccepting))
            return 0;
        map<uint256, CBlockIndex*>::iterator ai = mapBlockIndex.find(hashAccepting);
        if (ai == mapBlockIndex.end() || !ai->second || !ai->second->IsInMainChain())
            return 0;
        pindexConfirming = ai->second;
    }

    // Make sure the merkle branch connects to this block
    if (!fMerkleVerified)
    {
        if (CBlock::CheckMerkleBranch(GetHash(), vMerkleBranch, nIndex) != pindex->hashMerkleRoot)
            return 0;
        fMerkleVerified = true;
    }

    pindex = pindexConfirming;
    pindexRet = pindex;
    if (!pindexBest)
        return 0;
    return pindexBest->nHeight - pindex->nHeight + 1;
}

int CMerkleTx::GetDepthInMainChain(CBlockIndex* &pindexRet) const
{
    AssertLockHeld(cs_main);
    int nResult = GetDepthInMainChainINTERNAL(pindexRet);
    if (nResult == 0 && !mempool.exists(GetHash()))
        return -1; // Not in chain, not in mempool

    return nResult;
}

int CMerkleTx::GetBlocksToMaturity() const
{
    if (!(IsCoinBase() || IsCoinStake()))
        return 0;
    // A generated output is spendable only once GetDepthInMainChain() exceeds
    // nCoinbaseMaturity, matching ConnectInputs.
    int nWalletMaturity =
        fRegTest ? nCoinbaseMaturity + 1 : nCoinbaseMaturity + 10;
    return max(0, nWalletMaturity - GetDepthInMainChain());
}


bool CMerkleTx::AcceptToMemoryPool(CTxDB& txdb)
{
    return CTransaction::AcceptToMemoryPool(txdb);
}

bool CMerkleTx::AcceptToMemoryPool()
{
    CTxDB txdb("r");
    return AcceptToMemoryPool(txdb);
}

bool CWalletTx::AcceptWalletTransaction(CTxDB& txdb)
{

    {
        // Add previous supporting transactions first
        for (CMerkleTx& tx : vtxPrev)
        {
            if (!(tx.IsCoinBase() || tx.IsCoinStake()))
            {
                uint256 hash = tx.GetHash();
                if (!mempool.exists(hash) && !txdb.ContainsTx(hash))
                    tx.AcceptToMemoryPool(txdb);
            }
        }
        return AcceptToMemoryPool(txdb);
    }
    return false;
}

bool CWalletTx::AcceptWalletTransaction()
{
    CTxDB txdb("r");
    return AcceptWalletTransaction(txdb);
}

int CTxIndex::GetDepthInMainChain() const
{
    // Read block header
    CBlock block;
    if (!block.ReadFromDisk(pos.nFile, pos.nBlockPos, false))
        return 0;
    // Find the block in the index
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(block.GetHash());
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex || !pindex->IsInMainChain())
        return 0;
    return 1 + nBestHeight - pindex->nHeight;
}

// Return transaction in tx, and if it was found inside a block, its hash is placed in hashBlock
bool GetTransaction(const uint256 &hash, CTransaction &tx, uint256 &hashBlock, bool s)
{
    {
        if(s)
        {
          LOCK(cs_main);
          {
            if (mempool.lookup(hash, tx))
            {
                return true;
            }
          }
        }
        CTxDB txdb("r");
        CTxIndex txindex;
        if (tx.ReadFromDisk(txdb, hash, txindex))
        {
            CBlock block;
            if (block.ReadFromDisk(txindex.pos.nFile, txindex.pos.nBlockPos, false))
                hashBlock = block.GetHash();
            // Merged tx: confirmed by its accepting block.
            uint256 hashAccepting;
            if (txdb.ReadTxAccept(hash, hashAccepting))
                hashBlock = hashAccepting;
            return true;
        }
    }
    return false;
}

bool GetKeyImage(CTxDB* ptxdb, ec_point& keyImage, CKeyImageSpent& keyImageSpent, bool& fInMempool)
{
    AssertLockHeld(cs_main);


    // -- check txdb first
    fInMempool = false;
    if (ptxdb->ReadKeyImage(keyImage, keyImageSpent))
        return true;

    if (mempool.lookupKeyImage(keyImage, keyImageSpent))
    {
        fInMempool = true;
        return true;
    };

    return false;
};

bool TxnHashInSystem(CTxDB* ptxdb, uint256& txnHash)
{
    // -- is the transaction hash known in the system

    AssertLockHeld(cs_main);

    // TODO: thin mode

    if (mempool.exists(txnHash))
        return true;

    CTxIndex txnIndex;
    if (ptxdb->ReadTxIndex(txnHash, txnIndex))
    {
        if (txnIndex.GetDepthInMainChain() > 0)
            return true;
    };

    return false;
};

//////////////////////////////////////////////////////////////////////////////
//
// CBlock and CBlockIndex
//

// bool ReadBlockFromDisk(CBlock& block, const CDiskBlockPos& pos)
// {
//     block.SetNull();

//     // Open history file to read
//     CAutoFile filein(OpenBlockFile(pos, true), SER_DISK, CLIENT_VERSION);
//     if (filein.IsNull())
//         return error("ReadBlockFromDisk : OpenBlockFile failed");

//     // Read block
//     try {
//         filein >> block;
//     }
//     catch (std::exception &e) {
//         return error("%s : Deserialize or I/O error - %s", __func__, e.what());
//     }

//     // Check the header
//     if (block.IsProofOfWork() && !CheckProofOfWork(block.GetHash(), block.nBits))
//         return error("ReadBlockFromDisk : Errors in block header");

//     return true;
// }

// bool ReadBlockFromDisk(CBlock& block, const CBlockIndex* pindex)
// {
//     if (!ReadBlockFromDisk(block, pindex->nBlockPos))
//         return false;
//     if (block.GetHash() != pindex->GetBlockHash())
//         return error("ReadBlockFromDisk(CBlock&, CBlockIndex*) : GetHash() doesn't match index");
//     return true;
// }

bool RebuildMainChainForwardLinks()
{
    if (pindexBest == NULL)
        return pindexGenesisBlock == NULL;

    // Collect the walk before touching anything. The old order cleared every
    // pnext first, so a walk that failed left the index worse than it found it
    // and the node had nothing to fall back on.
    std::vector<CBlockIndex*> vChain;
    CBlockIndex* pindex = pindexBest;
    while (pindex->pprev)
    {
        if (pindex->pprev->nHeight >= pindex->nHeight)
        {
            printf("RebuildMainChainForwardLinks() : invalid height link %d -> %d at %s; "
                   "keeping the stored forward links\n",
                   pindex->pprev->nHeight, pindex->nHeight,
                   pindex->GetBlockHash().ToString().substr(0, 20).c_str());
            return true;
        }
        vChain.push_back(pindex);
        pindex = pindex->pprev;
    }

    if (pindex != pindexGenesisBlock)
    {
        printf("RebuildMainChainForwardLinks() : best chain stops at height %d (%s) instead of "
               "genesis after %d links; keeping the stored forward links\n",
               pindex->nHeight, pindex->GetBlockHash().ToString().substr(0, 20).c_str(),
               (int)vChain.size());
        return true;
    }

    // Count what was wrong before overwriting it, so only real repairs are reported.
    int nRepaired = 0;
    for (size_t i = 0; i < vChain.size(); ++i)
        if (vChain[i]->pprev->pnext != vChain[i])
            nRepaired++;

    for (PAIRTYPE(const uint256, CBlockIndex*)& item : mapBlockIndex)
        item.second->pnext = NULL;
    for (size_t i = 0; i < vChain.size(); ++i)
        vChain[i]->pprev->pnext = vChain[i];

    if (nRepaired > 0)
        printf("Rebuilt %d main-chain forward links (%d were missing or wrong)\n",
               (int)vChain.size(), nRepaired);
    return true;
}

static CBlockIndex* pblockindexFBBHLast;

namespace {

static int InvertLowestOne(int n)
{
    return n & (n - 1);
}

static int GetSkipHeight(int height)
{
    if (height < 2)
        return 0;
    return (height & 1)
        ? InvertLowestOne(InvertLowestOne(height - 1)) + 1
        : InvertLowestOne(height);
}

} // namespace

void CBlockIndex::BuildSkip()
{
    if (pprev)
        pskip = pprev->GetAncestor(GetSkipHeight(nHeight));
    else
        pskip = NULL;
}

const CBlockIndex* CBlockIndex::GetAncestor(int nHeightTarget) const
{
    if (nHeightTarget > nHeight || nHeightTarget < 0)
        return NULL;

    const CBlockIndex* pindexWalk = this;
    int nHeightWalk = nHeight;
    while (nHeightWalk > nHeightTarget)
    {
        int nHeightSkip = GetSkipHeight(nHeightWalk);
        int nHeightSkipPrev = GetSkipHeight(nHeightWalk - 1);
        if (pindexWalk->pskip &&
            (nHeightSkip == nHeightTarget ||
             (nHeightSkip > nHeightTarget &&
              !(nHeightSkipPrev < nHeightSkip - 2 &&
                nHeightSkipPrev >= nHeightTarget))))
        {
            pindexWalk = pindexWalk->pskip;
            nHeightWalk = nHeightSkip;
        }
        else
        {
            // A holed index can end a chain early. The old locator walk stopped
            // on a null pprev; keep that rather than dereferencing it below.
            if (!pindexWalk->pprev)
                return pindexWalk;
            pindexWalk = pindexWalk->pprev;
            --nHeightWalk;
        }
    }
    return pindexWalk;
}

CBlockIndex* CBlockIndex::GetAncestor(int nHeightTarget)
{
    return const_cast<CBlockIndex*>(static_cast<const CBlockIndex*>(this)->GetAncestor(nHeightTarget));
}

CBlockIndex* FindBlockByHeight(int nHeight)
{
    CBlockIndex *pblockindex;
    if (nHeight < nBestHeight / 2)
        pblockindex = pindexGenesisBlock;
    else
        pblockindex = pindexBest;
    if (pblockindexFBBHLast && abs(nHeight - pblockindex->nHeight) > abs(nHeight - pblockindexFBBHLast->nHeight))
        pblockindex = pblockindexFBBHLast;
    while (pblockindex->nHeight > nHeight)
        pblockindex = pblockindex->pprev;
    while (pblockindex->nHeight < nHeight)
        pblockindex = pblockindex->pnext;
    pblockindexFBBHLast = pblockindex;
    return pblockindex;
}

bool CBlock::ReadFromDisk(const CBlockIndex* pindex, bool fReadTransactions)
{
    if (!fReadTransactions)
    {
        *this = pindex->GetBlockHeader();
        return true;
    }
    if (!ReadFromDisk(pindex->nFile, pindex->nBlockPos, fReadTransactions))
        return false;
    if (GetHash() != pindex->GetBlockHash())
        return error("CBlock::ReadFromDisk() : GetHash() doesn't match index");
    return true;
}

uint256 static GetOrphanRoot(const CBlock* pblock)
{
    // Work back to the first block in the orphan chain
    std::map<uint256, COrphanBlock>::const_iterator mi;
    while ((mi = mapOrphanBlocks.find(pblock->hashPrevBlock)) != mapOrphanBlocks.end())
        pblock = mi->second.pblock;
    return pblock->GetHash();
}

// ppcoin: find block wanted by given orphan block
uint256 WantedByOrphan(const CBlock* pblockOrphan)
{
    // Work back to the first block in the orphan chain
    std::map<uint256, COrphanBlock>::const_iterator mi;
    while ((mi = mapOrphanBlocks.find(pblockOrphan->hashPrevBlock)) != mapOrphanBlocks.end())
        pblockOrphan = mi->second.pblock;
    return pblockOrphan->hashPrevBlock;
}

// Least spacing between two ancestry requests to one peer from the park site.
static const int64_t ORPHAN_ANCESTRY_REQUEST_INTERVAL = 10;

// Queue headers from pindexFrom toward hashStop; the reply becomes a forward run
// requested one in-flight window at a time. Throttled per peer.
static void RequestOrphanAncestry(CNode* pfrom, CBlockIndex* pindexFrom, const uint256& hashStop,
                                  bool fContinue)
{
    if (!pfrom || !pindexFrom || fSPVMode)
        return;
    const int64_t nNow = GetTime();
    if (!fContinue)
    {
        if (pfrom->nAncestryFillNext < pfrom->vAncestryFill.size())
            return;
        if (pfrom->nAncestryFillRequested > 0 &&
            nNow - pfrom->nAncestryFillRequested < ORPHAN_ANCESTRY_REQUEST_INTERVAL)
            return;
    }
    pfrom->nAncestryFillRequested = nNow;
    pfrom->pindexAncestryFrom = pindexFrom;
    pfrom->hashAncestryStop = hashStop;
}

// At the per-peer cap, orphans a peer parked more than this long ago stop counting against it,
// up to a hard ceiling of ORPHAN_PEER_SHARE_PERCENT of the pool's entries.
static const int64_t ORPHAN_CAP_DECAY_SECONDS = 60;
static const int ORPHAN_PEER_SHARE_PERCENT = 40;

int OrphanPeerHardCeiling(int64_t nMaxEntries)
{
    return (int)std::max<int64_t>(MAX_ORPHAN_BLOCKS_PER_PEER, nMaxEntries * ORPHAN_PEER_SHARE_PERCENT / 100);
}

int OrphanCountTowardCap(NodeId id, int nHeld, int64_t nNow)
{
    if (nHeld < MAX_ORPHAN_BLOCKS_PER_PEER)
        return nHeld;
    if (nHeld >= OrphanPeerHardCeiling(GetArg("-maxorphanblocks", DEFAULT_MAX_ORPHAN_BLOCKS)))
        return nHeld;
    int nStale = 0;
    for (std::map<uint256, NodeId>::const_iterator it = mapOrphanBlocksByNode.begin(); it != mapOrphanBlocksByNode.end(); ++it)
    {
        if (it->second != id)
            continue;
        std::map<uint256, COrphanBlock>::const_iterator mi = mapOrphanBlocks.find(it->first);
        if (mi != mapOrphanBlocks.end() && nNow - mi->second.nTimeParked >= ORPHAN_CAP_DECAY_SECONDS)
            nStale++;
    }
    return nHeld > nStale ? nHeld - nStale : 0;
}

// The only writer that adds to the orphan tables.
bool AddOrphanBlock(const uint256& hash, CBlock* pblock, const uint256& hashWaitedFor,
                    NodeId owner, size_t nFootprint)
{
    AssertLockHeld(cs_main);

    // Checked against a marker that outlives the sweep, so a park and the owner's departure
    // give the same result in either order.
    if (OrphanOwnerHasDeparted(owner))
    {
        if (fDebug)
            printf("orphan pool: not parking %s, peer %d has departed\n",
                   hash.ToString().substr(0,20).c_str(), (int)owner);
        delete pblock;
        return false;
    }

    // Takes ownership: a duplicate hash is already refused earlier in
    // ProcessBlock, and dropping the copy here is what keeps that true. The
    // caller is told so it cannot go on to read the block it handed over.
    if (!mapOrphanBlocks.insert(make_pair(hash, COrphanBlock(pblock, nFootprint, hashWaitedFor,
                                                             GetTime()))).second)
    {
        delete pblock;
        return false;
    }
    mapOrphanBlocksByPrev.insert(make_pair(hashWaitedFor, pblock));
    nOrphanBlocksFootprint += nFootprint;
    // Parked, so the refusals that preceded it are spent, and the pool held it,
    // so no suppression of it stands.
    {
        LOCK(cs_orphanRefused);
        mapOrphanRefused.erase(hash);
    }
    LiftOrphanBlockRequestSuppression(hash);

    if (owner >= 0)
    {
        mapOrphanBlocksByNode[hash] = owner;
        mapOrphanCountByNode[owner]++;
        mapOrphanBytesByNode[owner] += nFootprint;
    }
    else
        nOrphanBytesUnowned += nFootprint;

    return true;
}

// The only writer that removes from them. Subtracts the footprint the record
// was charged, never a recomputed one, so the total follows the set exactly.
bool EraseOrphanBlock(const uint256& hash, bool fEraseByPrevEntries)
{
    AssertLockHeld(cs_main);

    std::map<uint256, COrphanBlock>::iterator it = mapOrphanBlocks.find(hash);
    if (it == mapOrphanBlocks.end())
        return false;

    CBlock* pblock = it->second.pblock;
    const size_t nFootprint = it->second.nFootprint;
    const uint256 hashWaitedFor = it->second.hashWaitedFor;
    const bool fIsProofOfStake = pblock->IsProofOfStake();
    const std::pair<COutPoint, unsigned int> stake = pblock->GetProofOfStake();

    if (fEraseByPrevEntries)
    {
        std::multimap<uint256, CBlock*>::iterator lo = mapOrphanBlocksByPrev.lower_bound(hashWaitedFor);
        const std::multimap<uint256, CBlock*>::iterator hi = mapOrphanBlocksByPrev.upper_bound(hashWaitedFor);
        while (lo != hi)
        {
            if (lo->second == pblock)
                mapOrphanBlocksByPrev.erase(lo++);
            else
                ++lo;
        }
    }

    mapOrphanBlocks.erase(it);
    nOrphanBlocksFootprint -= (nFootprint <= nOrphanBlocksFootprint) ? nFootprint : nOrphanBlocksFootprint;

    // The marker check reads the remaining records, so it has to run after this
    // block's record is gone.
    if (fIsProofOfStake)
        EraseStakeSeenOrphanIfUnreferenced(stake);

    std::map<uint256, NodeId>::iterator nodeIt = mapOrphanBlocksByNode.find(hash);
    if (nodeIt != mapOrphanBlocksByNode.end())
    {
        std::map<NodeId, int>::iterator countIt = mapOrphanCountByNode.find(nodeIt->second);
        if (countIt != mapOrphanCountByNode.end())
        {
            countIt->second--;
            // The IBD reset clears counts but not the ownership map, so clamp at zero and
            // erase; the map holds only NodeIds that currently hold orphans.
            if (countIt->second <= 0)
                mapOrphanCountByNode.erase(countIt);
        }
        std::map<NodeId, size_t>::iterator bytesIt = mapOrphanBytesByNode.find(nodeIt->second);
        if (bytesIt != mapOrphanBytesByNode.end())
        {
            bytesIt->second -= (nFootprint <= bytesIt->second) ? nFootprint : bytesIt->second;
            if (bytesIt->second == 0)
                mapOrphanBytesByNode.erase(bytesIt);
        }
        mapOrphanBlocksByNode.erase(nodeIt);
    }
    else
        nOrphanBytesUnowned -= (nFootprint <= nOrphanBytesUnowned) ? nFootprint : nOrphanBytesUnowned;

    delete pblock;
    return true;
}

// Peer release is deferred to the next sweep under cs_main (cs_vNodes is taken under
// cs_main). The id is queued twice: as work, and as a marker that stops a later park
// from re-charging it.
void OrphanBlocksNodeDisconnected(NodeId owner)
{
    if (owner < 0)
        return;
    LOCK(cs_orphanDeparted);
    setOrphanDepartedPending.insert(owner);
    setOrphanGoneNodes.insert(owner);
}

// Called from ~CNode: no park can name the id any more, so the marker is retired here,
// keeping it bounded by the live CNode objects.
void OrphanBlocksNodeDestroyed(NodeId owner)
{
    if (owner < 0)
        return;
    LOCK(cs_orphanDeparted);
    setOrphanGoneNodes.erase(owner);
}

// Release a departed peer's byte and entry accounting along with its blocks, so
// reconnecting under a fresh NodeId cannot pin the pool.
size_t ReleaseDepartedOrphanOwners()
{
    AssertLockHeld(cs_main);

    set<NodeId> setDeparted;
    {
        LOCK(cs_orphanDeparted);
        if (setOrphanDepartedPending.empty())
            return 0;
        // Only the work list is taken. setOrphanGoneNodes stays, so a park that
        // lands after this sweep is still refused for these ids.
        setDeparted.swap(setOrphanDepartedPending);
    }

    vector<uint256> vOwned;
    for (map<uint256, NodeId>::const_iterator it = mapOrphanBlocksByNode.begin();
         it != mapOrphanBlocksByNode.end(); ++it)
        if (setDeparted.count(it->second))
            vOwned.push_back(it->first);

    size_t nReleased = 0;
    for (unsigned int i = 0; i < vOwned.size(); i++)
        if (EraseOrphanBlock(vOwned[i], true))
            nReleased++;

    // The buckets themselves, in case the periodic count reset during initial
    // download left one behind that no record erase would have cleared.
    for (set<NodeId>::const_iterator it = setDeparted.begin(); it != setDeparted.end(); ++it)
    {
        mapOrphanCountByNode.erase(*it);
        mapOrphanBytesByNode.erase(*it);
    }

    if (nReleased && fDebug)
        printf("orphan pool: released %u records from %u departed peers (%u bytes held)\n",
               (unsigned)nReleased, (unsigned)setDeparted.size(), (unsigned)nOrphanBlocksFootprint);
    return nReleased;
}

// Orphans expire so a block whose parent never arrives is not held forever. Expiry is
// not a rejection: the block returns via headers or a fresh inv.
int64_t GetOrphanBlockExpirySeconds()
{
    if (!fRegTest)
        return ORPHAN_BLOCK_EXPIRY_SECONDS;
    const int64_t nSeconds = GetArg("-orphanexpiry", ORPHAN_BLOCK_EXPIRY_SECONDS);
    return nSeconds < 1 ? 1 : nSeconds;
}

size_t ExpireOrphanBlocks(int64_t nNow)
{
    AssertLockHeld(cs_main);

    const int64_t nExpiry = GetOrphanBlockExpirySeconds();
    if (nExpiry <= 0)
        return 0;

    vector<uint256> vExpired;
    for (map<uint256, COrphanBlock>::const_iterator it = mapOrphanBlocks.begin();
         it != mapOrphanBlocks.end(); ++it)
        if (nNow - it->second.nTimeParked > nExpiry)
            vExpired.push_back(it->first);

    size_t nDropped = 0;
    for (unsigned int i = 0; i < vExpired.size(); i++)
        if (EraseOrphanBlock(vExpired[i], true))
            nDropped++;

    if (nDropped && fDebug)
        printf("orphan pool: expired %u records older than %" PRId64"s (%u bytes held)\n",
               (unsigned)nDropped, nExpiry,
               (unsigned)nOrphanBlocksFootprint);
    return nDropped;
}

size_t SweepOrphanPool(int64_t nNow)
{
    AssertLockHeld(cs_main);

    // Refusal records outlive their usefulness once the longest deferral they
    // can produce has passed, and nothing else drops one for a hash that is
    // never offered again.
    const int64_t nStale = (ORPHAN_REFUSAL_BACKOFF_SECONDS << ORPHAN_REFUSAL_BACKOFF_MAX_SHIFT) * 2;
    {
        LOCK(cs_orphanRefused);
        for (map<uint256, COrphanRefusal>::iterator it = mapOrphanRefused.begin();
             it != mapOrphanRefused.end(); )
        {
            if (nNow - it->second.nTime > nStale)
                mapOrphanRefused.erase(it++);
            else
                ++it;
        }
    }

    // Suppression records the same way: AskFor drops one it finds lapsed, but a
    // hash nothing asks for again would otherwise sit in the map.
    {
        LOCK(cs_orphanNeverFits);
        for (map<uint256, COrphanSuppression>::iterator it = mapOrphanNeverFits.begin();
             it != mapOrphanNeverFits.end(); )
        {
            if (nNow >= it->second.nUntil)
                mapOrphanNeverFits.erase(it++);
            else
                ++it;
        }
    }

    const size_t nSwept = ReleaseDepartedOrphanOwners() + ExpireOrphanBlocks(nNow);
    // The sweep mutates the pool outside ProcessBlock -- an expiry or a departed
    // peer's release can be the last thing holding a gap open -- and the gate
    // reads the snapshot, not the tables.
    RecomputeOrphanGaps();
    return nSwept;
}

// Sweep driver, called from the message-handler loop so it runs even with no peers
// connected. Rate limited: it walks the pool.
void PeriodicOrphanPoolSweep()
{
    static int64_t nLastOrphanSweep = 0;

    const int64_t nNow = GetTime();
    if (nNow - nLastOrphanSweep < ORPHAN_POOL_SWEEP_INTERVAL_SECONDS)
        return;

    TRY_LOCK(cs_main, lockMain);
    if (!lockMain)
        return;

    nLastOrphanSweep = nNow;
    SweepOrphanPool(nNow);
}

// A block larger than an empty pool's room (or the owner's full share) can never be
// held, so re-asking it is pointless.
bool OrphanPoolCouldEverHold(size_t nFootprint, NodeId owner)
{
    if (GetArg("-maxorphanblocks", DEFAULT_MAX_ORPHAN_BLOCKS) <= 0)
        return false;
    if (nFootprint > GetMaxOrphanBlocksFootprint())
        return false;
    if (owner >= 0 && nFootprint > GetMaxOrphanBlocksFootprintPerPeer())
        return false;
    return true;
}

// A random orphan with no orphan depending on it, as the entry bound has always
// picked one.
static uint256 RandomOrphanLeaf()
{
    if (mapOrphanBlocksByPrev.empty())
        return mapOrphanBlocks.empty() ? uint256(0) : mapOrphanBlocks.begin()->first;

    unsigned char randBytes[4];
    unsigned int randVal;
    if (RAND_bytes(randBytes, sizeof(randBytes)) != 1) {
        randVal = GetTime() ^ (unsigned int)mapOrphanBlocksByPrev.size();
    } else {
        randVal = (randBytes[0] << 24) | (randBytes[1] << 16) |
                  (randBytes[2] << 8) | randBytes[3];
    }
    int pos = randVal % mapOrphanBlocksByPrev.size();
    std::multimap<uint256, CBlock*>::iterator it = mapOrphanBlocksByPrev.begin();
    while (pos--) it++;

    // As long as this block has other orphans depending on it, move to one of those successors.
    do {
        std::multimap<uint256, CBlock*>::iterator it2 = mapOrphanBlocksByPrev.find(it->second->GetHash());
        if (it2 == mapOrphanBlocksByPrev.end())
            break;
        it = it2;
    } while(1);

    return it->second->GetHash();
}

// Make room for one orphan of nIncomingFootprint bytes charged to owner. The byte bound
// refuses and never evicts; entry pressure evicts a random leaf. A refused park evicts nothing.
bool PruneOrphanBlocks(size_t nIncomingFootprint, NodeId owner)
{
    AssertLockHeld(cs_main);

    // Sweep first so the park is measured against the live pool. Only removes.
    SweepOrphanPool(GetTime());

    const size_t nMaxEntries = (size_t)std::max((int64_t)0, GetArg("-maxorphanblocks", DEFAULT_MAX_ORPHAN_BLOCKS));
    const size_t nMaxFootprint = GetMaxOrphanBlocksFootprint();

    if (nMaxEntries == 0)
        return false;

    if (nOrphanBlocksFootprint + nIncomingFootprint > nMaxFootprint)
    {
        if (fDebug)
            printf("PruneOrphanBlocks: byte-bound refusal of %u bytes (pool %u entries, %u of %u bytes)\n",
                   (unsigned)nIncomingFootprint, (unsigned)mapOrphanBlocks.size(),
                   (unsigned)nOrphanBlocksFootprint, (unsigned)nMaxFootprint);
        return false;
    }

    if (owner >= 0)
    {
        const size_t nShare = GetMaxOrphanBlocksFootprintPerPeer();
        const size_t nHeld = GetOrphanBlocksFootprintForNode(owner);
        if (nHeld + nIncomingFootprint > nShare)
        {
            if (fDebug)
                printf("PruneOrphanBlocks: peer %d over its byte share (%u held + %u incoming > %u)\n",
                       (int)owner, (unsigned)nHeld, (unsigned)nIncomingFootprint, (unsigned)nShare);
            return false;
        }
    }

    while (!mapOrphanBlocks.empty() && mapOrphanBlocks.size() + 1 > nMaxEntries)
    {
        const uint256 hashEvict = RandomOrphanLeaf();
        if (fDebug)
            printf("PruneOrphanBlocks: entry-bound eviction of %s (pool %u entries, %u bytes)\n",
                   hashEvict.ToString().substr(0,20).c_str(),
                   (unsigned)mapOrphanBlocks.size(), (unsigned)nOrphanBlocksFootprint);
        if (!EraseOrphanBlock(hashEvict, true))
            break;
    }

    return mapOrphanBlocks.size() + 1 <= nMaxEntries;
}

// Requeue a refused block for that peer (a re-announce is swallowed by setInventoryKnown).
// mapAlreadyAskedFor is the backoff; a block the pool can never hold is suppressed pool-side.
static void ReAskForRefusedOrphan(CNode* pfrom, const uint256& hash, size_t nFootprint,
                                  NodeId owner, const std::vector<uint256>& vWaitedOn)
{
    AssertLockHeld(cs_main);

    if (!OrphanPoolCouldEverHold(nFootprint, owner))
    {
        SuppressOrphanBlockRequest(hash, GetTime(), vWaitedOn);
        if (fDebug)
            printf("orphan pool: suppressing %s for %" PRId64"s, %u bytes never fits\n",
                   hash.ToString().substr(0,20).c_str(),
                   (int64_t)ORPHAN_NEVER_FITS_SUPPRESS_SECONDS, (unsigned)nFootprint);
        return;
    }
    if (!pfrom)
        return;

    const int64_t nNow = GetTime();
    int64_t nBackoff = ORPHAN_REFUSAL_BACKOFF_SECONDS;
    {
        LOCK(cs_orphanRefused);
        map<uint256, COrphanRefusal>::iterator it = mapOrphanRefused.find(hash);
        if (it == mapOrphanRefused.end())
        {
            // Past the cap no record is kept and the base deferral stands, so
            // the map cannot grow with the hashes a peer offers.
            if (mapOrphanRefused.size() < MAX_ORPHAN_REFUSAL_RECORDS)
                mapOrphanRefused.insert(make_pair(hash, COrphanRefusal(nNow, 0)));
        }
        else
        {
            if (it->second.nShift < ORPHAN_REFUSAL_BACKOFF_MAX_SHIFT)
                it->second.nShift++;
            it->second.nTime = nNow;
            nBackoff = ORPHAN_REFUSAL_BACKOFF_SECONDS << it->second.nShift;
        }
    }

    const CInv inv(MSG_BLOCK, hash);
    {
        LOCK(cs_mapAlreadyAskedFor);
        std::map<CInv, int64_t>::iterator it = mapAlreadyAskedFor.find(inv);
        if (it == mapAlreadyAskedFor.end())
        {
            // Mirrors AskFor's own cap: inserting past it here would grow the
            // map by the one path that bypasses the check.
            if (mapAlreadyAskedFor.size() >= MAX_ASKFOR_SIZE)
                return;
            it = mapAlreadyAskedFor.insert(std::make_pair(inv, (int64_t)0)).first;
        }
        const int64_t nNowUs = nNow * 1000000;
        if (it->second < nNowUs)
            it->second = nNowUs;
        it->second += nBackoff * 1000000;
        // Capped against now: the record is keyed by hash, so without a cap one peer's
        // refusals would push the request out for every peer without limit.
        const int64_t nCapUs = nNowUs + ORPHAN_REASK_MAX_DEFERRAL_SECONDS * 1000000;
        if (it->second > nCapUs)
            it->second = nCapUs;
        nBackoff = (it->second - nNowUs) / 1000000;
    }
    pfrom->AskFor(inv);

    if (fDebug)
        printf("orphan pool: refused %s, next request deferred %" PRId64"s\n",
               hash.ToString().substr(0,20).c_str(), nBackoff);
}

// The parent fetch paths request and serve merge parents by this list, so they
// read it with the same height-selected decoder the validity gate and the index
// writer use. A reader of its own would chase a parent set no rule checked.
static std::vector<uint256> GetDAGParentsFromBlock(const CBlock& block, int nHeight)
{
    std::vector<uint256> vDAGParents;

    if (block.vtx.empty())
        return vDAGParents;

    std::vector<CScript> vScripts;
    for (std::vector<CTxOut>::const_iterator it = block.vtx[0].vout.begin();
         it != block.vtx[0].vout.end(); ++it)
        vScripts.push_back(it->scriptPubKey);

    std::string strDAGError;
    if (!ReadDAGParentCommitmentAtHeight(vScripts, nHeight, vDAGParents,
                                         strDAGError))
        vDAGParents.clear();

    return vDAGParents;
}

// ---------------------------------------------------------------------------
// Merge-set bound
// ---------------------------------------------------------------------------

CDAGMergeSetWalk::CDAGMergeSetWalk(const CBlockIndex* pindexPrevIn)
    : pindexPrev(pindexPrevIn),
      nFloorHeight(pindexPrevIn ? pindexPrevIn->nHeight - DAG_MERGE_SET_BOUND : 0),
      pindexRoot(NULL), pindexChainScan(pindexPrevIn), nCounted(0)
{
    if (pindexPrev && nFloorHeight >= 0)
        pindexRoot = pindexPrev->GetAncestor(nFloorHeight);
}

// Whether a primary-chain block committed pindex as a merge parent. The primary chain is
// scanned top-down only as far as needed (a merge parent is within DAG_MERGE_DEPTH + 1
// of its child). A chain block without a vertex commits nothing.
bool CDAGMergeSetWalk::IsMergedByPrimaryChain(const CBlockIndex* pindex)
{
    while (pindexChainScan && pindexChainScan->nHeight > pindex->nHeight)
    {
        CBlockDAGData data;
        if (g_dagManager.GetDAGData(pindexChainScan->GetBlockHash(), data))
            for (size_t i = 1; i < data.vDAGParents.size(); i++)
                setChainMerged.insert(data.vDAGParents[i]);
        pindexChainScan = pindexChainScan->pprev;
    }
    return setChainMerged.count(pindex->GetBlockHash()) != 0;
}

// Both cuts come before the root test: blocks in past(primary parent) were already
// measured when the primary chain committed them.
bool CDAGMergeSetWalk::AddMergeParent(const uint256& hashMergeParent, std::string& strError)
{
    if (!pindexPrev)
    {
        strError = "has no primary parent to measure against";
        return false;
    }
    if (nFloorHeight >= 0 && (!pindexRoot || pindexRoot->nHeight != nFloorHeight))
    {
        strError = strprintf("has no primary-chain block at height %d to root its merge set",
                             nFloorHeight);
        return false;
    }

    std::vector<uint256> vWork(1, hashMergeParent);
    while (!vWork.empty())
    {
        const uint256 hash = vWork.back();
        vWork.pop_back();
        if (!setVisited.insert(hash).second)
            continue;

        std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hash);
        if (mi == mapBlockIndex.end() || !mi->second)
        {
            strError = strprintf("commits %s, which is not indexed",
                                 hash.ToString().substr(0,20).c_str());
            return false;
        }
        const CBlockIndex* pindex = mi->second;

        if (pindex->nHeight <= pindexPrev->nHeight &&
            pindexPrev->GetAncestor(pindex->nHeight) == pindex)
            continue;
        if (IsMergedByPrimaryChain(pindex))
            continue;

        if (pindexRoot &&
            (pindex->nHeight < nFloorHeight || pindex->GetAncestor(nFloorHeight) != pindexRoot))
        {
            strError = strprintf("merge set reaches %s at height %d, which does not descend from "
                                 "the primary chain's block at height %d (bound %d)",
                                 hash.ToString().substr(0,20).c_str(), pindex->nHeight,
                                 nFloorHeight, DAG_MERGE_SET_BOUND);
            return false;
        }
        if (++nCounted > DAG_MERGE_SET_BOUND)
        {
            strError = strprintf("merge set exceeds %d blocks", DAG_MERGE_SET_BOUND);
            return false;
        }

        if (pindex->pprev)
            vWork.push_back(pindex->pprev->GetBlockHash());
        CBlockDAGData data;
        if (g_dagManager.GetDAGData(hash, data))
            for (size_t i = 1; i < data.vDAGParents.size(); i++)
                vWork.push_back(data.vDAGParents[i]);
    }
    return true;
}

static std::vector<uint256> GetMissingDAGMergeParents(const CBlock& block)
{
    std::vector<uint256> vMissing;

    std::map<uint256, CBlockIndex*>::iterator miPrev = mapBlockIndex.find(block.hashPrevBlock);
    if (miPrev == mapBlockIndex.end())
        return vMissing;

    int nHeight = miPrev->second->nHeight + 1;
    if (nHeight < FORK_HEIGHT_DAG)
        return vMissing;

    std::vector<uint256> vDAGParents = GetDAGParentsFromBlock(block, nHeight);
    for (unsigned int j = 1; j < vDAGParents.size(); j++)
    {
        if (mapBlockIndex.count(vDAGParents[j]))
            continue;

        if (std::find(vMissing.begin(), vMissing.end(), vDAGParents[j]) == vMissing.end())
            vMissing.push_back(vDAGParents[j]);
    }

    return vMissing;
}

static void QueueBlockInventory(CNode* pfrom, const uint256& hash, std::set<uint256>& setQueued)
{
    if (!pfrom)
        return;

    if (!setQueued.insert(hash).second)
        return;

    CInv inv(MSG_BLOCK, hash);
    LOCK(pfrom->cs_inventory);
    pfrom->vInventoryToSend.push_back(inv);
}

void PushBlockAnnouncement(CNode* pnode, const CBlock& header, bool fForce)
{
    if (!pnode)
        return;

    CInv inv(MSG_BLOCK, header.GetHash());
    if (pnode->fPreferHeaders)
    {
        if (!fForce)
        {
            LOCK(pnode->cs_inventory);
            if (pnode->setInventoryKnown.count(inv))
                return;
        }
        std::vector<CBlock> vHeaders;
        vHeaders.push_back(header);
        pnode->PushMessage("headers", vHeaders);
        return;
    }

    LOCK(pnode->cs_inventory);
    if (fForce || !pnode->setInventoryKnown.count(inv))
        pnode->vInventoryToSend.push_back(inv);
}

// Ceiling on side-block inventory one getblocks may assemble: the walk reads each block
// from disk under cs_main on the message handler thread.
static const size_t MAX_DAG_SIDE_INV_PER_GETBLOCKS = 2000;

static void QueueDAGSideBlockWithAncestors(CNode* pfrom, const uint256& hash, std::set<uint256>& setQueued, std::set<uint256>& setVisiting, int nDepth, size_t nLimit)
{
    if (!pfrom || nDepth > DAG_MERGE_DEPTH)
        return;

    // Already queued for this request: skip, or shared side blocks are re-walked once per
    // merge parent reaching them (exponential).
    if (setQueued.count(hash))
        return;
    if (setQueued.size() >= nLimit)
        return;

    std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hash);
    if (mi == mapBlockIndex.end())
        return;

    CBlockIndex* pindex = mi->second;
    if (pindex->IsInMainChain())
        return;

    if (!setVisiting.insert(hash).second)
        return;

    CBlock block;
    if (!block.ReadFromDisk(pindex))
    {
        setVisiting.erase(hash);
        return;
    }

    std::map<uint256, CBlockIndex*>::iterator miPrev = mapBlockIndex.find(block.hashPrevBlock);
    if (miPrev != mapBlockIndex.end() && !miPrev->second->IsInMainChain())
        QueueDAGSideBlockWithAncestors(pfrom, block.hashPrevBlock, setQueued, setVisiting, nDepth + 1, nLimit);

    std::vector<uint256> vDAGParents = GetDAGParentsFromBlock(block, pindex->nHeight);
    for (unsigned int i = 1; i < vDAGParents.size(); i++)
        QueueDAGSideBlockWithAncestors(pfrom, vDAGParents[i], setQueued, setVisiting, nDepth + 1, nLimit);

    if (setQueued.size() < nLimit)
        QueueBlockInventory(pfrom, hash, setQueued);
    setVisiting.erase(hash);
}

static void QueueDAGMergeParentInventories(CNode* pfrom, CBlockIndex* pindex, std::set<uint256>& setQueued, size_t nLimit)
{
    nLimit = std::min(nLimit, MAX_DAG_SIDE_INV_PER_GETBLOCKS);
    if (!pfrom || !pindex || pindex->nHeight < FORK_HEIGHT_DAG || setQueued.size() >= nLimit)
        return;

    CBlock block;
    if (!block.ReadFromDisk(pindex))
        return;

    std::vector<uint256> vDAGParents = GetDAGParentsFromBlock(block, pindex->nHeight);
    std::set<uint256> setVisiting;
    for (unsigned int i = 1; i < vDAGParents.size(); i++)
        QueueDAGSideBlockWithAncestors(pfrom, vDAGParents[i], setQueued, setVisiting, 0, nLimit);
}

// Finality rewards are minted once per epoch at the settlement height
// (CheckFinalitySettlementOutputs), not per carrier block.

bool CheckFinalityStakeProofsNotSpentInBlock(const CBlock& block, const std::vector<CFinalityVote>& vVotes)
{
    if (vVotes.empty())
        return true;

    std::set<COutPoint> setSpentInBlock;
    for (const CTransaction& tx : block.vtx)
    {
        if (tx.IsCoinBase())
            continue;
        for (const CTxIn& txin : tx.vin)
            setSpentInBlock.insert(txin.prevout);
    }

    for (const CFinalityVote& vote : vVotes)
    {
        if (vote.IsPrivate())
            continue;
        for (const COutPoint& proof : vote.vStakeProof)
        {
            if (setSpentInBlock.count(proof))
                return error("CheckFinalityStakeProofsNotSpentInBlock() : finality stake proof spent in same block");
        }
    }

    return true;
}

// An IV5 transaction's conflict tags live in its payload. An undecodable payload
// contributes nothing; its block is rejected by the decoding validation.
// Output owners are not tagged: a repeated owner only burns the copier's value.
void AppendPrivacyVNextConflictTags(const CTransaction& tx,
                                    std::set<uint256>& setTagsOut)
{
    if (!tx.IsPrivacyVNext() || !tx.privacyVNext.IsPresent())
        return;

    PrivacyVNextStateEffects effects;
    const PrivacyVNextPayloadValidation validation =
        ExtractPrivacyVNextPayloadEffects(
            static_cast<uint32_t>(tx.nVersion), tx.privacyVNext.vchPayload,
            effects);
    if (!validation.IsValid())
        return;

    for (size_t i = 0; i < effects.keyImages.size(); ++i)
    {
        uint256 keyImage;
        memcpy(keyImage.begin(), effects.keyImages[i].data(),
               effects.keyImages[i].size());
        setTagsOut.insert(keyImage);
    }

    // Two attestations of one note across siblings conflict. Domain-separated from the
    // key-image tag, so an attestation and a spend of the same note do not.
    for (size_t i = 0; i < effects.attestationKeyImages.size(); ++i)
    {
        CHashWriter ss(SER_GETHASH, 0);
        ss << std::string("Innova/IV5/CollateralAttestationConflictTag/v1");
        ss.write((const char*)effects.attestationKeyImages[i].data(),
                 effects.attestationKeyImages[i].size());
        setTagsOut.insert(ss.GetHash());
    }
}

bool TransactionConflictsWithDAGSiblingSpends(const CTransaction& tx,
                                              const std::set<COutPoint>& setDAGSpentOutputs,
                                              const std::set<uint256>& setDAGSpentNullifiers)
{
    if (tx.IsCoinBase() || tx.IsCoinStake())
        return false;

    for (const CTxIn& txin : tx.vin)
        if (setDAGSpentOutputs.count(txin.prevout))
            return true;

    for (const CShieldedSpendDescription& spend : tx.vShieldedSpend)
        if (setDAGSpentNullifiers.count(spend.nullifier))
            return true;

    // Without this an IV5 double-spend across siblings kills the later block
    // instead of the later transaction, which lets anyone destroy an honest
    // miner's block by broadcasting two spends of one note to disjoint peers.
    std::set<uint256> setTags;
    AppendPrivacyVNextConflictTags(tx, setTags);
    for (std::set<uint256>::const_iterator it = setTags.begin();
         it != setTags.end(); ++it)
        if (setDAGSpentNullifiers.count(*it))
            return true;

    return false;
}

// Sibling precedence is a consensus input, so it uses only committed data: (height,
// hash), which is total and topologically consistent. nDAGOrder is node-local. Only
// reachable from FORK_HEIGHT_DAG upward.
bool DAGSiblingPrecedesBlock(const uint256& hashBlock,
                             const uint256& hashSibling)
{
    std::map<uint256, CBlockIndex*>::const_iterator miBlock = mapBlockIndex.find(hashBlock);
    std::map<uint256, CBlockIndex*>::const_iterator miSibling = mapBlockIndex.find(hashSibling);
    const int nBlockHeight =
        (miBlock != mapBlockIndex.end() && miBlock->second) ? miBlock->second->nHeight : -1;
    const int nSiblingHeight =
        (miSibling != mapBlockIndex.end() && miSibling->second) ? miSibling->second->nHeight : -1;
    return nSiblingHeight != nBlockHeight
               ? nSiblingHeight < nBlockHeight
               : hashSibling < hashBlock;
}

std::set<uint256> GetDAGSkippedTxsFromSiblingSpends(const CBlock& block,
                                                    const std::set<COutPoint>& setDAGSpentOutputs,
                                                    const std::set<uint256>& setDAGSpentNullifiers)
{
    std::set<uint256> setDAGSkippedTxs;
    bool fChanged = true;

    while (fChanged)
    {
        fChanged = false;
        for (const CTransaction& tx : block.vtx)
        {
            if (tx.IsCoinBase() || tx.IsCoinStake())
                continue;

            uint256 hashTx = tx.GetHash();
            if (setDAGSkippedTxs.count(hashTx))
                continue;

            bool fSkip = TransactionConflictsWithDAGSiblingSpends(tx, setDAGSpentOutputs, setDAGSpentNullifiers);
            if (!fSkip)
            {
                for (const CTxIn& txin : tx.vin)
                {
                    if (setDAGSkippedTxs.count(txin.prevout.hash))
                    {
                        fSkip = true;
                        break;
                    }
                }
            }

            if (fSkip && setDAGSkippedTxs.insert(hashTx).second)
                fChanged = true;
        }
    }

    return setDAGSkippedTxs;
}

static std::set<uint256> GetDAGSkippedTxsForBlockInternal(const CBlock& block,
                                                          const CBlockIndex* pindex,
                                                          std::map<uint256, std::set<uint256> >& mapSkipCache,
                                                          std::set<uint256>& setVisiting,
                                                          bool* pfIncomplete)
{
    std::set<uint256> setDAGSkippedTxs;
    // Mergeset fork: no sibling skips.
    if (!pindex || pindex->nHeight < FORK_HEIGHT_DAG || !pindex->phashBlock ||
        IsMergesetActiveAtHeight(pindex->nHeight))
        return setDAGSkippedTxs;

    uint256 hashBlock = pindex->GetBlockHash();
    std::map<uint256, std::set<uint256> >::const_iterator miCached = mapSkipCache.find(hashBlock);
    if (miCached != mapSkipCache.end())
        return miCached->second;
    if (setVisiting.count(hashBlock))
        return setDAGSkippedTxs;
    setVisiting.insert(hashBlock);

    std::set<COutPoint> setDAGSpentOutputs;
    std::set<uint256> setDAGSpentNullifiers;

    // Anything this set depends on that is missing here -- a vertex, a sibling's index or
    // its body -- is reported instead of shrinking the set: every other node computes the
    // full set, and a smaller one connects a transaction they skipped.
    std::set<uint256> siblings = g_dagManager.GetDAGSiblingBlocks(hashBlock, pfIncomplete);

    for (const uint256& hashSibling : siblings)
    {
        if (!DAGSiblingPrecedesBlock(hashBlock, hashSibling))
            continue;

        std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashSibling);
        if (mi == mapBlockIndex.end())
        {
            if (pfIncomplete)
                *pfIncomplete = true;
            continue;
        }

        CBlock sibBlock;
        if (!sibBlock.ReadFromDisk(mi->second))
        {
            if (pfIncomplete)
                *pfIncomplete = true;
            continue;
        }

        std::set<uint256> setSiblingSkippedTxs =
            GetDAGSkippedTxsForBlockInternal(sibBlock, mi->second, mapSkipCache, setVisiting,
                                             pfIncomplete);

        for (const CTransaction& sibTx : sibBlock.vtx)
        {
            if (sibTx.IsCoinBase() || sibTx.IsCoinStake() || setSiblingSkippedTxs.count(sibTx.GetHash()))
                continue;
            for (const CTxIn& txin : sibTx.vin)
                setDAGSpentOutputs.insert(txin.prevout);
            for (const CShieldedSpendDescription& spend : sibTx.vShieldedSpend)
                setDAGSpentNullifiers.insert(spend.nullifier);
            AppendPrivacyVNextConflictTags(sibTx, setDAGSpentNullifiers);
        }
    }

    if (!setDAGSpentOutputs.empty() || !setDAGSpentNullifiers.empty())
        setDAGSkippedTxs = GetDAGSkippedTxsFromSiblingSpends(block, setDAGSpentOutputs, setDAGSpentNullifiers);

    mapSkipCache[hashBlock] = setDAGSkippedTxs;
    setVisiting.erase(hashBlock);
    return setDAGSkippedTxs;
}

std::set<uint256> GetDAGSkippedTxsForBlock(const CBlock& block, const CBlockIndex* pindex,
                                           bool* pfIncomplete)
{
    if (pfIncomplete)
        *pfIncomplete = false;
    std::map<uint256, std::set<uint256> > mapSkipCache;
    std::set<uint256> setVisiting;
    return GetDAGSkippedTxsForBlockInternal(block, pindex, mapSkipCache, setVisiting, pfIncomplete);
}

uint256 ComputeShieldedWalletEffectPlanDigest(
    const std::vector<CShieldedWalletEffectDigestEntry>& vEntries)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova shielded wallet recovery plan v1");
    ss << (uint64_t)vEntries.size();
    for (std::vector<CShieldedWalletEffectDigestEntry>::const_iterator it =
             vEntries.begin(); it != vEntries.end(); ++it)
    {
        ss << (unsigned char)(it->fConnect ? 1 : 0);
        ss << it->hashBlock;
        ss << std::vector<uint256>(it->setDAGSkippedTxs.begin(),
                                  it->setDAGSkippedTxs.end());
    }
    return ss.GetHash();
}

CBlock GetDAGActiveBlock(const CBlock& block, const std::set<uint256>& setDAGSkippedTxs)
{
    if (setDAGSkippedTxs.empty())
        return block;

    CBlock activeBlock = block;
    std::vector<CTransaction> vActiveTx;
    vActiveTx.reserve(activeBlock.vtx.size());
    for (const CTransaction& tx : activeBlock.vtx)
    {
        if (!setDAGSkippedTxs.count(tx.GetHash()))
            vActiveTx.push_back(tx);
    }
    activeBlock.vtx.swap(vActiveTx);
    return activeBlock;
}

namespace
{
static const size_t DAG_ACTIVE_SET_RECOVERY_CHUNK = 512;

CBlockIndex* GetAncestorAtHeight(CBlockIndex* pindex, int nHeight)
{
    if (nHeight < 0)
        return NULL;
    while (pindex && pindex->nHeight > nHeight)
        pindex = pindex->pprev;
    return pindex && pindex->nHeight == nHeight ? pindex : NULL;
}

CBlockIndex* FindCommonPrimaryAncestor(CBlockIndex* a, CBlockIndex* b)
{
    while (a && b && a->nHeight > b->nHeight)
        a = a->pprev;
    while (a && b && b->nHeight > a->nHeight)
        b = b->pprev;
    while (a && b && a != b)
    {
        a = a->pprev;
        b = b->pprev;
    }
    return a == b ? a : NULL;
}

bool ValidateDAGActiveSetTipBinding(CTxDB& txdb,
                                    CBlockIndex* pindexTip,
                                    std::string& strError)
{
    strError.clear();
    if (!pindexTip || pindexTip->nHeight < FORK_HEIGHT_DAG)
        return true;
    if (!pindexTip->phashBlock)
    {
        strError = "canonical DAG tip has no block hash";
        return false;
    }
    CBlock block;
    if (!block.ReadFromDisk(pindexTip, true) ||
        block.GetHash() != pindexTip->GetBlockHash() ||
        block.BuildMerkleTree() != pindexTip->hashMerkleRoot)
    {
        strError = "canonical DAG tip block data is missing or corrupt";
        return false;
    }
    std::set<uint256> setSkipped;
    const TxDBReadStatus status =
        txdb.ReadDAGSkippedTxsStatus(block, setSkipped, strError);
    if (status != TXDB_READ_FOUND)
    {
        if (strError.empty())
            strError = status == TXDB_READ_NOT_FOUND
                ? "canonical DAG tip active set is missing"
                : "canonical DAG tip active set is corrupt";
        return false;
    }
    return true;
}

bool ProveLegacyCanonicalBlockFullyActive(
    CTxDB& txdb, const CBlock& block, const CBlockIndex* pindex,
    std::string& strError)
{
    strError.clear();
    if (!pindex || !pindex->phashBlock || block.vtx.empty() ||
        block.GetHash() != pindex->GetBlockHash() ||
        block.BuildMerkleTree() != block.hashMerkleRoot ||
        block.hashMerkleRoot != pindex->hashMerkleRoot)
    {
        strError = "legacy DAG active-set recovery received mismatched block data";
        return false;
    }

    const uint64_t nHeaderBytes = ::GetSerializeSize(
        CBlock(), SER_DISK, CLIENT_VERSION);
    const uint64_t nEmptyVectorBytes = 2 * GetSizeOfCompactSize(0);
    if (nHeaderBytes < nEmptyVectorBytes)
    {
        strError = "legacy DAG active-set recovery block-header size underflow";
        return false;
    }
    uint64_t nTxPos = (uint64_t)pindex->nBlockPos + nHeaderBytes -
                      nEmptyVectorBytes +
                      GetSizeOfCompactSize(block.vtx.size());
    std::set<uint256> setSeenTx;
    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
    {
        const uint256 hashTx = it->GetHash();
        if (!setSeenTx.insert(hashTx).second)
        {
            strError = strprintf(
                "height %d contains duplicate transaction %s; its historical "
                "active instance is ambiguous",
                pindex->nHeight, hashTx.ToString().substr(0, 20).c_str());
            return false;
        }
        const uint64_t nTxSize = ::GetSerializeSize(
            *it, SER_DISK, CLIENT_VERSION);
        if (nTxPos > std::numeric_limits<unsigned int>::max() ||
            nTxSize > std::numeric_limits<unsigned int>::max() - nTxPos)
        {
            strError = strprintf(
                "height %d transaction positions overflow the legacy disk format",
                pindex->nHeight);
            return false;
        }

        CTxIndex txindex;
        const TxDBReadStatus status =
            txdb.ReadTxIndexStatus(hashTx, txindex);
        if (status != TXDB_READ_FOUND)
        {
            // NOT_FOUND is deliberately not interpreted as "skipped".  It can
            // equally mean an active tx-index record was lost.  No historical
            // arrival-order evidence survives elsewhere in the legacy DB.
            strError = strprintf(
                "height %d transaction %s has %s transaction-index state; "
                "cannot prove historically skipped versus missing/corrupt active "
                "state without guessing from the current DAG",
                pindex->nHeight, hashTx.ToString().substr(0, 20).c_str(),
                status == TXDB_READ_NOT_FOUND ? "no" : "corrupt");
            return false;
        }
        const CDiskTxPos expected(pindex->nFile, pindex->nBlockPos,
                                  (unsigned int)nTxPos);
        if (txindex.pos != expected)
        {
            strError = strprintf(
                "height %d transaction %s index points to a different disk "
                "position; duplicate/overwritten versus inactive history is ambiguous",
                pindex->nHeight, hashTx.ToString().substr(0, 20).c_str());
            return false;
        }
        if (txindex.vSpent.size() != it->vout.size())
        {
            strError = strprintf(
                "height %d transaction %s index output count is corrupt",
                pindex->nHeight, hashTx.ToString().substr(0, 20).c_str());
            return false;
        }
        nTxPos += nTxSize;
    }
    return true;
}

bool CommitDAGActiveSetBuildMarker(CTxDB& txdb,
                                   CDAGActiveSetBuildRecord record,
                                   std::string& strError)
{
    if (!txdb.TxnBegin())
    {
        strError = "could not begin DAG active-set recovery marker transaction";
        return false;
    }
    if (!txdb.WriteDAGActiveSetBuild(record))
    {
        txdb.TxnAbort();
        strError = "could not stage DAG active-set recovery marker";
        return false;
    }
    if (!txdb.TxnCommit(true))
    {
        strError = "could not durably commit DAG active-set recovery marker";
        return false;
    }
    return true;
}
} // namespace

bool ValidateCNPayeeReplayRecords(CTxDB& txdb, const CBlockIndex* parent, std::string& error)
{
    error.clear();
    for (const CBlockIndex* p = parent;
         p && (p->nHeight >= FORK_HEIGHT_DAG || IsMergesetActiveAtHeight(p->nHeight));
         p = p->pprev)
    {
        if (fRequestShutdown) { error = "shutdown requested during CN replay record validation"; return false; }
        if (p->nHeight >= FORK_HEIGHT_DAG)
        {
            uint32_t count = 0;
            std::string detail;
            if (txdb.ReadDAGSkippedTxMetadataStatus(p->GetBlockHash(), p->hashMerkleRoot,
                                                   count, detail) != TXDB_READ_FOUND)
            {
                error = strprintf("CN replay skip record missing or corrupt at height %d%s%s",
                                  p->nHeight, detail.empty() ? "" : ": ", detail.c_str());
                return false;
            }
        }
        if (IsMergesetActiveAtHeight(p->nHeight))
        {
            CMergesetAcceptRecord record;
            std::vector<CTransaction> merged;
            if (!txdb.ReadMergesetAccept(p->GetBlockHash(), record) ||
                record.nSchema != CMergesetAcceptRecord().nSchema ||
                !ReadMergesetAcceptedTxs(record, merged))
            {
                error = strprintf("CN replay mergeset record missing or corrupt at height %d", p->nHeight);
                return false;
            }
        }
        if (p->nHeight > 0 && (!p->pprev || p->pprev->nHeight != p->nHeight - 1))
        {
            error = strprintf("CN replay ancestry is incomplete at height %d", p->nHeight);
            return false;
        }
    }
    return true;
}

bool ValidateAndRecoverDAGActiveSetPersistence(CTxDB& txdb,
                                               std::string& strError)
{
    LOCK(cs_main);
    strError.clear();
    if (!pindexBest || !pindexBest->phashBlock)
        return true;

    uint256 hashDurableBest;
    if (!txdb.ReadHashBestChain(hashDurableBest) ||
        hashDurableBest != pindexBest->GetBlockHash())
    {
        strError = "DAG active-set recovery target is not the durable best chain";
        return false;
    }

    CShieldedWalletRecoveryRecord pendingWalletRecovery;
    const TxDBReadStatus walletStatus =
        txdb.ReadShieldedWalletRecoveryStatus(pendingWalletRecovery);
    if (walletStatus == TXDB_READ_ERROR)
    {
        strError = "shielded-wallet recovery marker is corrupt during DAG active-set validation";
        return false;
    }

    uint256 hashRecordedBest;
    const TxDBReadStatus bestStatus =
        txdb.ReadDAGActiveSetBest(hashRecordedBest);
    if (bestStatus == TXDB_READ_ERROR)
    {
        strError = "DAG active-set completed-tip marker is corrupt";
        return false;
    }
    CDAGActiveSetBuildRecord build;
    const TxDBReadStatus buildStatus = txdb.ReadDAGActiveSetBuild(build);
    if (buildStatus == TXDB_READ_ERROR)
    {
        strError = "DAG active-set recovery-progress marker is corrupt";
        return false;
    }

    std::string strCoverageError;
    const bool fCompletedAtCurrentTip =
        bestStatus == TXDB_READ_FOUND &&
        hashRecordedBest == hashDurableBest;
    // The completed marker, tip record and hashBestChain share every chain WriteBatch, so a
    // matching marker proves coverage; per-block reads still fail closed.
    if (fCompletedAtCurrentTip &&
        ValidateDAGActiveSetTipBinding(
            txdb, pindexBest, strCoverageError))
    {
        if (buildStatus == TXDB_READ_FOUND)
        {
            if (!txdb.TxnBegin())
            {
                strError = "could not begin stale DAG recovery-marker cleanup";
                return false;
            }
            if (!txdb.EraseDAGActiveSetBuild())
            {
                txdb.TxnAbort();
                strError = "could not stage stale DAG recovery-marker cleanup";
                return false;
            }
            if (!txdb.TxnCommit(true))
            {
                strError = "could not commit stale DAG recovery-marker cleanup";
                return false;
            }
        }
        return true;
    }

    if (walletStatus == TXDB_READ_FOUND)
    {
        strError = strprintf(
            "DAG active-set persistence needs repair (%s), but a committed "
            "shielded-wallet transition is pending; disconnected-block plans "
            "cannot be reconstructed from the current transaction index",
            strCoverageError.empty() ? "best-tip marker mismatch"
                                     : strCoverageError.c_str());
        return false;
    }

    // A tip below the DAG fork has no variable activation sets.  Stamp it
    // directly; this also gives downgrade detection before activation.
    if (pindexBest->nHeight < FORK_HEIGHT_DAG)
    {
        if (!txdb.TxnBegin())
        {
            strError = "could not begin pre-DAG active-set marker transaction";
            return false;
        }
        if (!txdb.WriteDAGActiveSetBest(hashDurableBest) ||
            (buildStatus == TXDB_READ_FOUND &&
             !txdb.EraseDAGActiveSetBuild()))
        {
            txdb.TxnAbort();
            strError = "could not stage pre-DAG active-set marker";
            return false;
        }
        if (!txdb.TxnCommit(true))
        {
            strError = "could not commit pre-DAG active-set marker";
            return false;
        }
        return true;
    }

    bool fResumeBuild = false;
    if (buildStatus == TXDB_READ_FOUND &&
        build.hashTargetBest == hashDurableBest &&
        build.nTargetHeight == pindexBest->nHeight)
    {
        CBlockIndex* pTrusted = GetAncestorAtHeight(
            pindexBest, build.nTrustedBaseHeight);
        CBlockIndex* pNext = GetAncestorAtHeight(
            pindexBest, build.nNextHeight);
        if ((build.nTrustedBaseHeight < 0 ||
             (pTrusted && pTrusted->GetBlockHash() == build.hashTrustedBase)) &&
            (build.nNextHeight < 0 ||
             (pNext && pNext->GetBlockHash() == build.hashNextBlock)))
            fResumeBuild = true;
    }

    if (!fResumeBuild)
    {
        int nTrustedBaseHeight = FORK_HEIGHT_DAG - 1;
        CBlockIndex* pTrustedBase = GetAncestorAtHeight(
            pindexBest, nTrustedBaseHeight);
        int nMode = DAG_ACTIVE_SET_BUILD_REBUILD_SUFFIX;
        if (fCompletedAtCurrentTip)
        {
            // The marker matches but an interior record is absent/corrupt.
            // Retain every individually exact record and recover only holes.
            nMode = DAG_ACTIVE_SET_BUILD_REPAIR_CANONICAL;
        }
        else if (bestStatus == TXDB_READ_FOUND)
        {
            std::map<uint256, CBlockIndex*>::const_iterator itOld =
                mapBlockIndex.find(hashRecordedBest);
            if (itOld != mapBlockIndex.end() && itOld->second)
            {
                CBlockIndex* pCommon = FindCommonPrimaryAncestor(
                    pindexBest, itOld->second);
                if (pCommon && pCommon->nHeight > nTrustedBaseHeight)
                {
                    std::string strTrustedCoverageError;
                    if (!ValidateDAGActiveSetTipBinding(
                            txdb, pCommon, strTrustedCoverageError))
                    {
                        strError = strprintf(
                            "previously completed DAG active-set prefix is no longer exact: %s",
                            strTrustedCoverageError.c_str());
                        return false;
                    }
                    nTrustedBaseHeight = pCommon->nHeight;
                    pTrustedBase = pCommon;
                }
            }
        }
        if (!pTrustedBase || !pTrustedBase->phashBlock)
        {
            strError = strprintf(
                "canonical chain is truncated before DAG recovery base height %d",
                nTrustedBaseHeight);
            return false;
        }

        build = CDAGActiveSetBuildRecord();
        build.nMode = nMode;
        build.hashTargetBest = hashDurableBest;
        build.nTargetHeight = pindexBest->nHeight;
        build.hashTrustedBase = pTrustedBase->GetBlockHash();
        build.nTrustedBaseHeight = nTrustedBaseHeight;
        build.hashNextBlock = build.hashTargetBest;
        build.nNextHeight = build.nTargetHeight;
        if (!CommitDAGActiveSetBuildMarker(txdb, build, strError))
            return false;
    }

    CBlockIndex* pNext = GetAncestorAtHeight(
        pindexBest, build.nNextHeight);
    if (!pNext || !pNext->phashBlock ||
        pNext->GetBlockHash() != build.hashNextBlock)
    {
        strError = "DAG active-set recovery progress is not on the canonical chain";
        return false;
    }
    if (build.nTrustedBaseHeight >= FORK_HEIGHT_DAG)
    {
        CBlockIndex* pTrustedBase = GetAncestorAtHeight(
            pindexBest, build.nTrustedBaseHeight);
        std::string strTrustedCoverageError;
        if (!pTrustedBase ||
            !ValidateDAGActiveSetTipBinding(
                txdb, pTrustedBase, strTrustedCoverageError))
        {
            strError = strprintf(
                "DAG active-set recovery trusted prefix is incomplete%s%s",
                strTrustedCoverageError.empty() ? "" : ": ",
                strTrustedCoverageError.c_str());
            return false;
        }
    }

    // Walk the target tip's pprev chain newest to oldest; the records are independent, and
    // persisted pnext pointers are not trusted.
    CBlockIndex* pCursor = pNext;
    while (build.nNextHeight > build.nTrustedBaseHeight)
    {
        if (fRequestShutdown)
        {
            strError = "shutdown requested during DAG active-set recovery";
            return false;
        }
        if (!txdb.TxnBegin())
        {
            strError = "could not begin DAG active-set recovery chunk";
            return false;
        }
        bool fChunkOK = true;
        size_t nChunkCount = 0;
        for (; pCursor &&
               pCursor->nHeight > build.nTrustedBaseHeight &&
               nChunkCount < DAG_ACTIVE_SET_RECOVERY_CHUNK;
             ++nChunkCount)
        {
            CBlockIndex* pindex = pCursor;
            if (!pindex->phashBlock ||
                pindex->nHeight != build.nNextHeight ||
                pindex->GetBlockHash() != build.hashNextBlock)
            {
                strError = "canonical DAG recovery pprev suffix is truncated/non-contiguous";
                fChunkOK = false;
                break;
            }
            CBlock block;
            if (!block.ReadFromDisk(pindex, true) ||
                block.GetHash() != pindex->GetBlockHash() ||
                block.BuildMerkleTree() != pindex->hashMerkleRoot)
            {
                strError = strprintf(
                    "cannot read/verify canonical block at height %d during DAG active-set recovery",
                    pindex->nHeight);
                fChunkOK = false;
                break;
            }

            bool fHaveExactRecord = false;
            if (build.nMode == DAG_ACTIVE_SET_BUILD_REPAIR_CANONICAL)
            {
                std::set<uint256> setExisting;
                std::string strReadError;
                fHaveExactRecord = txdb.ReadDAGSkippedTxsStatus(
                    block, setExisting, strReadError) == TXDB_READ_FOUND;
            }
            if (!fHaveExactRecord)
            {
                if (!ProveLegacyCanonicalBlockFullyActive(
                        txdb, block, pindex, strError))
                {
                    fChunkOK = false;
                    break;
                }
                std::string strWriteError;
                if (!txdb.WriteDAGSkippedTxs(
                        block, std::set<uint256>(), strWriteError))
                {
                    strError = strprintf(
                        "failed to stage recovered active set at height %d: %s",
                        pindex->nHeight, strWriteError.c_str());
                    fChunkOK = false;
                    break;
                }
            }
            pCursor = pindex->pprev;
            if (!pCursor || !pCursor->phashBlock)
            {
                strError = "canonical DAG recovery pprev suffix ended before its trusted base";
                fChunkOK = false;
                break;
            }
            build.hashNextBlock = pCursor->GetBlockHash();
            build.nNextHeight = pCursor->nHeight;
        }
        if (fChunkOK && nChunkCount == 0)
        {
            strError = "canonical DAG recovery made no bounded progress";
            fChunkOK = false;
        }
        if (!fChunkOK || !txdb.WriteDAGActiveSetBuild(build))
        {
            txdb.TxnAbort();
            if (fChunkOK)
                strError = "failed to stage DAG active-set recovery progress";
            return false;
        }
        if (!txdb.TxnCommit(true))
        {
            strError = "failed to durably commit DAG active-set recovery chunk";
            return false;
        }
        printf("DAG active-set recovery: next height %d (trusted base %d, target %d)\n",
               build.nNextHeight, build.nTrustedBaseHeight,
               build.nTargetHeight);
    }
    if (build.nNextHeight != build.nTrustedBaseHeight ||
        build.hashNextBlock != build.hashTrustedBase)
    {
        strError = "DAG active-set recovery did not reach its target tip";
        return false;
    }

    if (!ValidateDAGActiveSetTipBinding(
            txdb, pindexBest, strCoverageError))
    {
        strError = strprintf(
            "DAG active-set recovery completed an invalid suffix: %s",
            strCoverageError.c_str());
        return false;
    }
    uint256 hashBestCheck;
    if (!txdb.ReadHashBestChain(hashBestCheck) ||
        hashBestCheck != build.hashTargetBest ||
        pindexBest->GetBlockHash() != build.hashTargetBest)
    {
        strError = "durable best changed during DAG active-set recovery";
        return false;
    }
    if (!txdb.TxnBegin())
    {
        strError = "could not begin DAG active-set recovery finalization";
        return false;
    }
    if (!txdb.WriteDAGActiveSetBest(build.hashTargetBest) ||
        !txdb.EraseDAGActiveSetBuild())
    {
        txdb.TxnAbort();
        strError = "could not stage DAG active-set recovery finalization";
        return false;
    }
    if (!txdb.TxnCommit(true))
    {
        strError = "could not durably finalize DAG active-set recovery";
        return false;
    }
    printf("DAG active-set recovery complete at height %d (%s)\n",
           pindexBest->nHeight,
           pindexBest->GetBlockHash().ToString().substr(0, 20).c_str());
    return true;
}

// Issuance headroom under the supply cap for the block extending pindexPrev. Reads only
// pindexPrev->nMoneySupply, a fold over the block's ancestors, so it is deterministic.
int64_t GetRemainingIssuance(const CBlockIndex* pindexPrev, int64_t nCommitted)
{
    // Height of the block being paid, taken from its own parent rather than the tip.
    const int nHeight = pindexPrev ? pindexPrev->nHeight + 1 : 0;
    if (!IsSupplyCapActiveAtHeight(nHeight))
        return std::numeric_limits<int64_t>::max();

    const int64_t nCap = GetSupplyCapAmount();
    const int64_t nSupply = pindexPrev ? pindexPrev->nMoneySupply : 0;
    if (nSupply >= nCap)
        return 0;
    int64_t nRemaining = nCap - nSupply;
    if (nCommitted > 0)
        nRemaining = (nCommitted >= nRemaining) ? 0 : nRemaining - nCommitted;
    return nRemaining;
}

int64_t ClampSubsidyToSupplyCap(int64_t nSubsidy, const CBlockIndex* pindexPrev, int64_t nCommitted)
{
    if (nSubsidy <= 0)
        return nSubsidy;
    const int64_t nRemaining = GetRemainingIssuance(pindexPrev, nCommitted);
    return (nSubsidy > nRemaining) ? nRemaining : nSubsidy;
}

// The block subsidy schedule: height in, issuance out. No fees, supply clamp or size
// penalty, so the finality reserve can be a share of it at any height.

// One rung of the post-DAG PoW ladder: last height it pays, in pre-DAG-cadence blocks
// past FORK_HEIGHT_DAG, and its pre-DAG reward. Offsets are (15s rung end -
// FORK_HEIGHT_DAG), so they must be re-derived whenever MAINNET_V5_ACTIVATION_SHIFT moves.
struct PoWPostDagTier
{
    int nOffsetLast;    // last height, in pre-DAG-cadence blocks past the fork
    int64_t nSubsidy;   // pre-DAG-cadence reward, before the spacing divisor
};

// Mainnet rungs above the DAG fork, as offsets from FORK_HEIGHT_DAG = 8,151,240 (inside
// the 8,250,000 rung). Stretched, the first ends at 9,632,640, the last at 35,882,640.
// Not shift-invariant.
static const PoWPostDagTier vPoWPostDagMainnet[] = {
    {   98760,  20000000 },   // 0.2 INN (was <= 8,250,000)
    {  348760,  15000000 },   // 0.15    (was <= 8,500,000)
    {  598760,  10000000 },   // 0.1     (was <= 8,750,000)
    {  848760,   5000000 },   // 0.05    (was <= 9,000,000)
    { 1098760,   1000000 },   // 0.01    (was <= 9,250,000)
    { 1348760,   5000000 },   // 0.05    (was <= 9,500,000)
    { 1598760,  10000000 },   // 0.1     (was <= 9,750,000)
    { 1848760,  20000000 },   // 0.2     (was <= 10,000,000)
};

static const int64_t nPoWPostDagTailMainnet = 10000;      // 0.0001

// Testnet: mainnet's rung rewards over rungs a hundredth as long (666666 satoshi a block
// on the first rung).
static const PoWPostDagTier vPoWPostDagTestnet[] = {
    {   2000,  10000000 },
    {   4500,   5000000 },
    {   7000,   1000000 },
    {   9500,   5000000 },
    {  12000,  10000000 },
    {  14500,  20000000 },
};
static const int64_t nPoWPostDagTailTestnet = 10000;

// Regtest: the same rung shape, first post-fork rung paying exactly the pre-fork 50 INN,
// over rungs short enough to mine across.
static const PoWPostDagTier vPoWPostDagRegtest[] = {
    {  20,  75000000000LL },   //  750 INN -> 50 INN after the divisor
    {  40,  37500000000LL },   //  375     -> 25
    {  60,   7500000000LL },   //   75     ->  5
    {  80,  37500000000LL },   //  375     -> 25
    { 100,  75000000000LL },   //  750     -> 50
    { 120, 150000000000LL },   // 1500     -> 100
};
// Regtest tail funds multi-epoch harnesses rather than modelling scarcity. 500 INN/block
// keeps MAX_MONEY unreached until ~37,600. Read only when fRegTest is set.
static const int64_t nPoWPostDagTailRegtest = 750000000000LL;  // 7500 -> 500

static const PoWPostDagTier* GetPoWPostDagLadder(size_t& nCount, int64_t& nTail)
{
    if (fRegTest)
    {
        nCount = ARRAYLEN(vPoWPostDagRegtest);
        nTail = nPoWPostDagTailRegtest;
        return vPoWPostDagRegtest;
    }
    if (fTestNet)
    {
        nCount = ARRAYLEN(vPoWPostDagTestnet);
        nTail = nPoWPostDagTailTestnet;
        return vPoWPostDagTestnet;
    }
    nCount = ARRAYLEN(vPoWPostDagMainnet);
    nTail = nPoWPostDagTailMainnet;
    return vPoWPostDagMainnet;
}

// Post-DAG PoW subsidy, before fees, on every network. Rewards are divided by the
// spacing ratio (PRE_DAG_TARGET_SPACING / GetTargetSpacingForHeight) and rung
// boundaries stretched by the same ratio, preserving wall-clock issuance.
// Mergeset era: 6-month ramp 864 -> 2,300 INN/day, halving every 2 years, 700/day floor.
static const int64_t MERGESET_ERA_START = 1000000;        //   864 INN a day
static const int64_t MERGESET_ERA_PEAK = 2662037;         // 2,300 INN a day
static const int64_t MERGESET_ERA_FLOOR = 810185;         //   700 INN a day
static const int64_t MERGESET_ERA_RAMP_BLOCKS = 15724800;     // 182 days
static const int64_t MERGESET_ERA_HALVING_BLOCKS = 63072000;  // 730 days

int64_t GetMergesetEraSubsidy(int nHeight)
{
    const int64_t nDelta = (int64_t)nHeight - FORK_HEIGHT_MERGESET;
    if (nDelta < 0)
        return MERGESET_ERA_START;
    if (nDelta < MERGESET_ERA_RAMP_BLOCKS)
        return MERGESET_ERA_START +
               (MERGESET_ERA_PEAK - MERGESET_ERA_START) * nDelta / MERGESET_ERA_RAMP_BLOCKS;
    const int64_t nHalvings = (nDelta - MERGESET_ERA_RAMP_BLOCKS) / MERGESET_ERA_HALVING_BLOCKS;
    const int64_t nSubsidy = nHalvings >= 62 ? 0 : (MERGESET_ERA_PEAK >> nHalvings);
    return std::max(nSubsidy, MERGESET_ERA_FLOOR);
}

int64_t GetPostDagProofOfWorkSubsidy(int nHeight)
{
    if (((!fRegTest && !fTestNet) || (fRegTest && fRegtestMergesetEmission)) &&
        IsMergesetActiveAtHeight(nHeight))
        return GetMergesetEraSubsidy(nHeight);
    return GetPostDagLadderSubsidy(nHeight);
}

// Post-DAG ladder, below the mergeset fork.
int64_t GetPostDagLadderSubsidy(int nHeight)
{

    const int64_t nPostSpacing = (int64_t)GetTargetSpacingForHeight(nHeight);
    size_t nCount = 0;
    int64_t nSubsidy = 0;
    const PoWPostDagTier* pLadder = GetPoWPostDagLadder(nCount, nSubsidy);

    for (size_t i = 0; i < nCount; i++)
    {
        const int64_t nLast = (int64_t)FORK_HEIGHT_DAG +
            (int64_t)pLadder[i].nOffsetLast * PRE_DAG_TARGET_SPACING / nPostSpacing;
        if ((int64_t)nHeight <= nLast)
        {
            nSubsidy = pLadder[i].nSubsidy;
            break;
        }
    }

    return nSubsidy * nPostSpacing / PRE_DAG_TARGET_SPACING;
}


int64_t GetBlockSubsidySchedule(int nHeight)
{
  int64_t nSubsidy = 1 * COIN;

  // Shared by every network from its own DAG fork height. Kept ahead of the
  // per-network ladders below so those describe pre-DAG emission only.
  if (nHeight >= FORK_HEIGHT_DAG)
  {
      nSubsidy = GetPostDagProofOfWorkSubsidy(nHeight);

      if (fDebug && GetBoolArg("-printcreation"))
          printf("GetBlockSubsidySchedule() : create=%s nSubsidy=%" PRId64"\n", FormatMoney(nSubsidy).c_str(), nSubsidy);

      return nSubsidy;
  }

  // use nHeight parameter instead of pindexBest->nHeight
  // to correctly compute reward during validation of non-tip blocks
  if (fRegTest) {
       // Regtest: simple flat reward for easy testing (similar to Bitcoin regtest)
       if (nHeight == 0)
           nSubsidy = 0;  // Genesis block has no spendable reward
       else
           nSubsidy = 50 * COIN;  // 50 INN per block

       return nSubsidy;
  } else if (fTestNet) {
       if (nHeight == 1)
           nSubsidy = 1000000 * COIN;  // 10m INN Premine for Testnet for testing
       else if (nHeight <= FAIR_LAUNCH_BLOCK) // Block 490, Instamine prevention
           nSubsidy = 1 * COIN/2;
       else if (nHeight <= 5000)
           nSubsidy = 10 * COIN;
       else // Block 5000
           nSubsidy = 0;

       return nSubsidy;
   } else {
  // use nHeight parameter throughout
  if (nHeight == 1)
      nSubsidy = 10350000 * COIN;  //Swap amount for Innova Chain v0.12 + Founders Fund 2.25 million
    else if (nHeight <= FAIR_LAUNCH_BLOCK) // Block 490, Instamine prevention
      nSubsidy = 0.165 * COIN/2;
    else if (nHeight <= 5000)
      nSubsidy = 0.33 * COIN;
    else if (nHeight <= 10000)
      nSubsidy = 0.66 * COIN;
    else if (nHeight <= 15000)
      nSubsidy = 0.99 * COIN;
    else if (nHeight <= 20000)
      nSubsidy = 1.32 * COIN;
    else if (nHeight <= 25000)
      nSubsidy = 1.65 * COIN;
    else if (nHeight <= 27500)
      nSubsidy = 1.485 * COIN;
    else if (nHeight <= 30000)
      nSubsidy = 1.32 * COIN;
    else if (nHeight <= 32500)
      nSubsidy = 1.155 * COIN;
    else if (nHeight <= 35000)
      nSubsidy = 0.99 * COIN;
    else if (nHeight <= 37500)
      nSubsidy = 0.825 * COIN;
    else if (nHeight <= 40000)
      nSubsidy = 0.66 * COIN;
    else if (nHeight <= 42500)
      nSubsidy = 0.495 * COIN;
    else if (nHeight <= 45000)
      nSubsidy = 0.33 * COIN;
    else if (nHeight <= 47500)
      nSubsidy = 0.165 * COIN;
    else if (nHeight <= 50000)
      nSubsidy = 0.0825 * COIN;
    else if (nHeight > ZERO_POW_BLOCK && nHeight < 2000000)
      nSubsidy = 0 * COIN;
    else if (nHeight > 2000000 && nHeight <= 2080000) // Hard Fork roll back - Innova Foundation Fund hack
      nSubsidy = 1 * COIN;
    else if (nHeight <= 2150000)
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 2400000)
      nSubsidy = 0.1 * COIN;
    else if (nHeight <= 2700000) // New PoW Structure restarts here
      nSubsidy = 0.0001 * COIN;
    else if (nHeight <= 2750000) // 0.15 Coin PoW Reward to release 7,500 INN in 50,000 blocks
      nSubsidy = 0.15 * COIN;
    else if (nHeight <= 3000000) // 0.2 Coin PoW Reward to release 50,000 INN in 250,000 blocks
      nSubsidy = 0.2 * COIN;
    else if (nHeight <= 3250000) // 0.25 Coin PoW Reward to release 62,500 INN in 250,000 blocks
      nSubsidy = 0.25 * COIN;
    else if (nHeight <= 3500000) // 0.5 Coin PoW Reward to release 125,000 INN in 250,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 3750000) // 0.75 Coin PoW Reward to release 187,500 INN in 250,000 blocks
      nSubsidy = 0.75 * COIN;
    else if (nHeight <= 4000000) // 0.5 Coin PoW Reward to release 125,000 INN in 250,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 4025000) // 1 Coin PoW Reward for peak payout in new cycle to release 1 CollateralNode in 25,000 blocks!!
      nSubsidy = 1 * COIN;
    else if (nHeight <= 4250000) // 0.5 Coin PoW Reward to release 112,500 INN in 225,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 4500000) // 0.25 Coin PoW Reward to release 62,500 INN in 250,000 blocks
      nSubsidy = 0.25 * COIN;
    else if (nHeight <= 4750000) // 0.2 Coin PoW Reward to release 50,000 INN in 250,000 blocks
      nSubsidy = 0.2 * COIN;
    else if (nHeight <= 5000000) // 0.15 Coin PoW Reward to release 37,500 INN in 250,000 blocks
      nSubsidy = 0.15 * COIN;
    else if (nHeight <= 5250000) // 0.1 Coin PoW Reward to release 1 CollateralNode in 250,000 blocks
      nSubsidy = 0.1 * COIN;
    else if (nHeight <= 5500000) // 0.05 Coin PoW Reward to release 12,500 INN in 250,000 blocks
      nSubsidy = 0.05 * COIN;
    else if (nHeight <= 5750000) // 0.01 Coin PoW Reward to release 2,500 INN in 250,000 blocks
      nSubsidy = 0.01 * COIN;
    else if (nHeight <= 6000000) // 0.1 Coin PoW Reward for peak payout in new cycle to release 1 Collateral Node in 250,000 blocks
      nSubsidy = 0.1 * COIN;
    else if (nHeight <= 6250000) // 0.15 Coin PoW Reward to release 37,500 INN in 250,000 blocks
      nSubsidy = 0.15 * COIN;
    else if (nHeight <= 6500000) // 0.2 Coin PoW Reward to release 50,000 INN in 250,000 blocks
      nSubsidy = 0.2 * COIN;
    else if (nHeight <= 6750000) // 0.25 Coin PoW Reward to release 62,500 INN in 250,000 blocks
      nSubsidy = 0.25 * COIN;
    else if (nHeight <= 7000000) // 0.5 Coin PoW Reward to release 125,000 INN in 250,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 7250000) // 0.75 Coin PoW Reward to release 187,500 INN in 250,000 blocks
      nSubsidy = 0.75 * COIN;
    else if (nHeight <= 7500000) // 0.5 Coin PoW Reward to release 125,000 INN in 250,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 7525000) // 1 Coin PoW Reward for peak payout in new cycle to release 1 CollateralNode in 25,000 blocks!!
      nSubsidy = 1 * COIN;
    else if (nHeight <= 7750000) // 0.5 Coin PoW Reward to release 112,500 INN in 225,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 8000000) // 0.25 Coin PoW Reward to release 62,500 INN in 250,000 blocks
      nSubsidy = 0.25 * COIN;
    else if (nHeight <= 8250000) // 0.2 Coin PoW Reward to release 50,000 INN in 250,000 blocks
      nSubsidy = 0.2 * COIN;
    else if (nHeight <= 8500000) // 0.15 Coin PoW Reward to release 37,500 INN in 250,000 blocks
      nSubsidy = 0.15 * COIN;
    else
      // Unreachable at the current fork height (the post-DAG path takes 8,280,000 on); kept
      // as the 15s schedule's next rung in case the fork moves.
      nSubsidy = 10000000; // 0.1 INN

      return nSubsidy;
    }
}

// PoW coinbase reward: the schedule, clamped to the issuance headroom, plus fees.
// nCommitted (the finality settlement payout, itself clamped) comes off the headroom
// first, so the subsidy yields to it.
int64_t GetProofOfWorkReward(int nHeight, int64_t nFees, const CBlockIndex* pindexPrev, int64_t nCommitted)
{
    int64_t nSubsidy = ClampSubsidyToSupplyCap(GetBlockSubsidySchedule(nHeight), pindexPrev, nCommitted);

    if (fDebug && GetBoolArg("-printcreation"))
        printf("GetProofOfWorkReward() : create=%s nSubsidy=%" PRId64"\n", FormatMoney(nSubsidy).c_str(), nSubsidy);

    return nSubsidy + nFees;
}

const int YEARLY_BLOCKCOUNT = 2103792; // Amount of Blocks per year

// Proof of Stake miner's coin stake reward based on coin age spent (coin-days)
int64_t GetProofOfStakeReward(int64_t nCoinAge, int64_t nFees, const CBlockIndex* pindexPrev, int64_t nCommitted)
{
    // Height of the block being paid, from its own parent, never the node's tip.
    const int nHeight = pindexPrev ? pindexPrev->nHeight + 1 : 0;

    // Unreachable: YEARLY_BLOCKCOUNT * 9000 == 18,934,128,000, and nHeight is an int.
    // Retained because it states the intended shape -- past the cutoff, fees only --
    // which is what the supply cap below actually delivers.
    if ((int64_t)nHeight > (int64_t)YEARLY_BLOCKCOUNT * 9000) // It's Over 9000!! [years] - Vegeta
        return nFees;

    int64_t nRewardCoinYear;
    nRewardCoinYear = COIN_YEAR_REWARD; // 0.06 6%

    int64_t nSubsidy;
    nSubsidy = nCoinAge / 365 * nRewardCoinYear + nCoinAge % 365 * nRewardCoinYear / 365;

    // Total-supply cap. Coin-age carries no height bound, so this is the only
    // thing that ever stops the stake subsidy. Fees are added after the clamp and
    // keep paying at and past the cap.
    nSubsidy = ClampSubsidyToSupplyCap(nSubsidy, pindexPrev, nCommitted);

    if (fDebug && GetBoolArg("-printcreation"))
        printf("GetProofOfStakeReward(): create=%s nCoinAge=%" PRId64"\n", FormatMoney(nSubsidy).c_str(), nCoinAge);

    return nSubsidy + nFees;
}

static const int64_t nTargetTimespan = 30;

//
// maximum nBits value could possible be required nTime after
//
unsigned int ComputeMaxBits(CBigNum bnTargetLimit, unsigned int nBase, int64_t nTime)
{
    CBigNum bnResult;
    bnResult.SetCompact(nBase);
    bnResult *= 2;
    while (nTime > 0 && bnResult < bnTargetLimit)
    {
        // Maximum 200% adjustment per day...
        bnResult *= 2;
        nTime -= 24 * 60 * 60;
    }
    if (bnResult > bnTargetLimit)
        bnResult = bnTargetLimit;
    return bnResult.GetCompact();
}

//
// minimum amount of work that could possibly be required nTime after
// minimum proof-of-work required was nBase
//
unsigned int ComputeMinWork(unsigned int nBase, int64_t nTime)
{
    return ComputeMaxBits(bnProofOfWorkLimit, nBase, nTime);
}

//
// minimum amount of stake that could possibly be required nTime after
// minimum proof-of-stake required was nBase
//
unsigned int ComputeMinStake(unsigned int nBase, int64_t nTime, unsigned int nBlockTime)
{
    return ComputeMaxBits(bnProofOfStakeLimit, nBase, nTime);
}


// ppcoin: find last block index up to pindex
const CBlockIndex* GetLastBlockIndex(const CBlockIndex* pindex, bool fProofOfStake)
{
    while (pindex && pindex->pprev && (pindex->IsProofOfStake() != fProofOfStake))
        pindex = pindex->pprev;
    return pindex;
}

unsigned int ComputeRetargetedBits(unsigned int nPrevBits, int64_t nActualSpan,
                                   unsigned int nEffectiveSpacing, int nWindow,
                                   bool fTighterDrift, const CBigNum& bnTargetLimit,
                                   int64_t nSmoothOverride)
{
    if (nWindow < 1) nWindow = 1;
    int64_t nTargetSpan = (int64_t)nEffectiveSpacing * nWindow;

    // Clamp the observation (tighter bounds post-fork, negative-only pre-fork)
    if (!fTighterDrift)
    {
        if (nActualSpan < 0)
            nActualSpan = nTargetSpan;
    }
    else
    {
        const int nClampFactor = 4;
        int64_t nMinSpan = nTargetSpan / nClampFactor;
        if (nMinSpan < 1) nMinSpan = 1;
        int64_t nMaxSpan = nTargetSpan * nClampFactor;

        if (nActualSpan < nMinSpan)
        {
            if (nActualSpan < 0)
                printf("WARNING: ComputeRetargetedBits() : negative actual span %" PRId64 " (clamping to %" PRId64 ")\n",
                       nActualSpan, nMinSpan);
            nActualSpan = nMinSpan;
        }
        if (nActualSpan > nMaxSpan)
            nActualSpan = nMaxSpan;
    }

    CBigNum bnNew;
    bnNew.SetCompact(nPrevBits);
    int64_t nSmoothTimespan = nSmoothOverride > 0 ? nSmoothOverride : fTighterDrift ? 180 : nTargetTimespan;
    int64_t nInterval = nSmoothTimespan / nEffectiveSpacing;
    bnNew *= ((nInterval - 1) * nTargetSpan + nActualSpan + nActualSpan);
    bnNew /= ((nInterval + 1) * nTargetSpan);

    if (bnNew <= 0 || bnNew > bnTargetLimit)
        bnNew = bnTargetLimit;

    return bnNew.GetCompact();
}

unsigned int GetNextTargetRequired(const CBlockIndex* pindexLast, bool fProofOfStake)
{
    CBigNum bnTargetLimit = fProofOfStake ? bnProofOfStakeLimit : bnProofOfWorkLimit;

    if (pindexLast == NULL)
        return bnTargetLimit.GetCompact(); // genesis block

    // Regtest does not retarget: nBits is pinned at the limit, so the post-DAG window
    // below cannot ramp difficulty.
    if (fRegTest)
        return bnTargetLimit.GetCompact();

    const CBlockIndex* pindexPrev = GetLastBlockIndex(pindexLast, fProofOfStake);
    if (pindexPrev->pprev == NULL)
        return bnTargetLimit.GetCompact(); // first block
    const CBlockIndex* pindexPrevPrev = GetLastBlockIndex(pindexPrev->pprev, fProofOfStake);
    if (pindexPrevPrev->pprev == NULL)
        return bnTargetLimit.GetCompact(); // second block

    int nNextHeight = pindexLast->nHeight + 1;
    unsigned int nEffectiveSpacing = GetTargetSpacingForHeight(nNextHeight);
    bool fTighterDrift = (nNextHeight >= FORK_HEIGHT_TIGHTER_DRIFT);

    // Observation window. Pre-DAG it is 1, bit-identical to the old retarget. Post-DAG a
    // 1s gap is at timestamp resolution, so a window is needed for difficulty to tighten;
    // it only spans blocks at or after the DAG fork.
    int nWindow = 1;
    const CBlockIndex* pindexWindow = pindexPrevPrev;
    // Mergeset fork: an epoch-long window measured median to median.
    const bool fMedianSpan = IsMergesetActiveAtHeight(nNextHeight);
    if (nNextHeight >= FORK_HEIGHT_DAG)
    {
        int nAvailable = pindexPrev->nHeight - FORK_HEIGHT_DAG;
        int nWant = std::min(fMedianSpan ? MERGESET_RETARGET_WINDOW : POST_DAG_RETARGET_WINDOW,
                             nAvailable);
        while (nWindow < nWant && pindexWindow->pprev)
        {
            const CBlockIndex* pindexStep = GetLastBlockIndex(pindexWindow->pprev, fProofOfStake);
            if (pindexStep == NULL || pindexStep->pprev == NULL)
                break;
            pindexWindow = pindexStep;
            nWindow++;
        }
    }

    int64_t nActualSpan = fMedianSpan
        ? pindexPrev->GetMedianTimePast() - pindexWindow->GetMedianTimePast()
        : pindexPrev->GetBlockTime() - pindexWindow->GetBlockTime();

    return ComputeRetargetedBits(pindexPrev->nBits, nActualSpan, nEffectiveSpacing,
                                 nWindow, fTighterDrift, bnTargetLimit,
                                 fMedianSpan ? MERGESET_RETARGET_SMOOTHING : 0);
}

bool CheckProofOfWork(uint256 hash, unsigned int nBits)
{
    CBigNum bnTarget;
    bnTarget.SetCompact(nBits);

    // Check range
    if (bnTarget <= 0 || bnTarget > bnProofOfWorkLimit)
        return error("CheckProofOfWork() : nBits below minimum work");

    // Check proof of work matches claimed amount
    if (hash > bnTarget.getuint256())
        return error("CheckProofOfWork() : hash doesn't match nBits");

    return true;
}

// Lower median, so one peer's announced height cannot move it; -1 when empty.
static int LowerMedianPeerHeight(std::vector<int> vHeights)
{
    if (vHeights.empty())
        return -1;
    std::sort(vHeights.begin(), vHeights.end());
    return vHeights[(vHeights.size() - 1) / 2];
}

// Blocks that other nodes claim to have: lower median of fresh peer heights.
int GetNumBlocksOfPeers()
{
    int nPeerHeight = -1;
    int64_t nNow = GetTime();
    TRY_LOCK(cs_vNodes, lockNodes);
    if (lockNodes)
    {
        std::vector<int> vFresh;
        for (CNode* pnode : vNodes)
        {
            if (!pnode || pnode->fClient)
                continue;
            if (pnode->nBestKnownHeight > 0 && pnode->nLastHeightUpdate > 0 && nNow - pnode->nLastHeightUpdate <= 120)
                vFresh.push_back(pnode->nBestKnownHeight);
        }
        nPeerHeight = LowerMedianPeerHeight(vFresh);
    }
    if (nPeerHeight >= 0)
        return std::max(nPeerHeight, Checkpoints::GetTotalBlocksEstimate());
    return std::max(cPeerBlockCounts.median(), Checkpoints::GetTotalBlocksEstimate());
}

bool IsSynchronized() {
  static bool rc = false;
  if(rc == false) rc = !IsInitialBlockDownload();
  return rc;
}

bool ValidatePrivacyVNextIndexPersistence(
    CTxDB& txdb, std::string& strError)
{
    LOCK(cs_main);
    strError.clear();
    if (!pindexBest || !pindexBest->phashBlock ||
        !IsBoundaryBActiveAtHeight(pindexBest->nHeight))
        return true;

    std::vector<CBlockIndex*> vBoundaryBChain;
    for (CBlockIndex* pindex = pindexBest;
         pindex && IsBoundaryBActiveAtHeight(pindex->nHeight);
         pindex = pindex->pprev)
        vBoundaryBChain.push_back(pindex);
    std::reverse(vBoundaryBChain.begin(), vBoundaryBChain.end());

    std::set<uint256> setExpectedKeyImages;
    std::set<uint256> setExpectedAttestations;
    for (std::vector<CBlockIndex*>::const_iterator blockIt =
             vBoundaryBChain.begin();
         blockIt != vBoundaryBChain.end(); ++blockIt)
    {
        CBlockIndex* pindex = *blockIt;
        CBlock block;
        if (!block.ReadFromDisk(pindex, true) ||
            block.GetHash() != pindex->GetBlockHash() ||
            block.BuildMerkleTree() != pindex->hashMerkleRoot)
        {
            strError = strprintf("Boundary-B block %d is unavailable or corrupt",
                                 pindex->nHeight);
            return false;
        }

        std::set<uint256> setSkipped;
        if (pindex->nHeight >= FORK_HEIGHT_DAG)
        {
            std::string strActiveSetError;
            const TxDBReadStatus status = txdb.ReadDAGSkippedTxsStatus(
                block, setSkipped, strActiveSetError);
            if (status != TXDB_READ_FOUND)
            {
                strError = strprintf(
                    "Boundary-B DAG active set is missing/corrupt at height %d%s%s",
                    pindex->nHeight,
                    strActiveSetError.empty() ? "" : ": ",
                    strActiveSetError.c_str());
                return false;
            }
        }
        const CBlock activeBlock = GetDAGActiveBlock(block, setSkipped);
        for (std::vector<CTransaction>::const_iterator txIt =
                 activeBlock.vtx.begin();
             txIt != activeBlock.vtx.end(); ++txIt)
        {
            const CTransaction& tx = *txIt;
            if (!tx.IsPrivacyVNext())
                continue;
            PrivacyVNextStateEffects effects;
            const PrivacyVNextPayloadValidation validation =
                ExtractPrivacyVNextPayloadEffects(
                    static_cast<uint32_t>(tx.nVersion),
                    tx.privacyVNext.vchPayload, effects);
            if (!validation.IsValid())
            {
                strError = strprintf(
                    "accepted IV5 payload %s cannot be replayed: %s",
                    tx.GetHash().ToString().substr(0,10).c_str(),
                    validation.strError.c_str());
                return false;
            }
            std::string strBindingError;
            if (!CheckPrivacyVNextTransparentBinding(tx, effects,
                                                     strBindingError))
            {
                strError = strprintf(
                    "accepted IV5 payload %s: %s",
                    tx.GetHash().ToString().substr(0,10).c_str(),
                    strBindingError.c_str());
                return false;
            }

            bool fContextLocalFailure = false;
            bool fContextUnavailable = false;
            std::string strContextError;
            if (!ValidatePrivacyVNextFinalizedContext(
                    txdb, pindex, pindex->nHeight, effects,
                    fContextLocalFailure, fContextUnavailable, strContextError))
            {
                strError = strprintf(
                    "accepted IV5 payload %s has invalid finalized context: %s",
                    tx.GetHash().ToString().substr(0,10).c_str(),
                    strContextError.c_str());
                return false;
            }

            for (size_t i = 0; i < effects.keyImages.size(); ++i)
            {
                uint256 keyImage;
                memcpy(keyImage.begin(), effects.keyImages[i].data(),
                       effects.keyImages[i].size());
                if (!setExpectedKeyImages.insert(keyImage).second)
                {
                    strError = strprintf(
                        "duplicate IV5 spent key %s in active chain",
                        keyImage.ToString().substr(0,10).c_str());
                    return false;
                }
                CPrivacyVNextNullifierSpent spent;
                const TxDBReadStatus status =
                    txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent);
                if (status != TXDB_READ_FOUND ||
                    spent.txnHash != tx.GetHash() || spent.nIndex != i ||
                    spent.nHeight != pindex->nHeight)
                {
                    strError = strprintf(
                        "IV5 spent-key record %s is missing, corrupt, misplaced, or owned "
                        "by another input",
                        keyImage.ToString().substr(0,10).c_str());
                    return false;
                }
            }

            for (size_t i = 0; i < effects.attestationKeyImages.size(); ++i)
            {
                uint256 keyImage;
                memcpy(keyImage.begin(),
                       effects.attestationKeyImages[i].data(),
                       effects.attestationKeyImages[i].size());
                if (!setExpectedAttestations.insert(keyImage).second)
                {
                    strError = strprintf(
                        "duplicate IV5 attestation %s in active chain",
                        keyImage.ToString().substr(0,10).c_str());
                    return false;
                }
                CPrivacyVNextCollateralAttestation attested;
                const TxDBReadStatus status =
                    txdb.ReadPrivacyVNextCollateralStatus(keyImage, attested);
                if (status != TXDB_READ_FOUND ||
                    attested.txnHash != tx.GetHash())
                {
                    strError = strprintf(
                        "IV5 collateral record %s is missing, corrupt, or owned by "
                        "another attestation",
                        keyImage.ToString().substr(0,10).c_str());
                    return false;
                }
            }

        }
    }

    uint64_t nPersistedCount = 0;
    if (!txdb.CountPrivacyVNextNullifiers(nPersistedCount, strError))
        return false;
    if (nPersistedCount != setExpectedKeyImages.size())
    {
        strError = strprintf(
            "IV5 spent-key index count mismatch (persisted=%" PRIu64 ", expected=%" PRIu64 ")",
            nPersistedCount,
            static_cast<uint64_t>(setExpectedKeyImages.size()));
        return false;
    }

    uint64_t nPersistedAttestations = 0;
    if (!txdb.CountPrivacyVNextCollateral(nPersistedAttestations, strError))
        return false;
    if (nPersistedAttestations != setExpectedAttestations.size())
    {
        strError = strprintf(
            "IV5 collateral index count mismatch (persisted=%" PRIu64 ", expected=%" PRIu64 ")",
            nPersistedAttestations,
            static_cast<uint64_t>(setExpectedAttestations.size()));
        return false;
    }
    return true;
}

// Read-only: an in-flight entry past its timeout is ignored here, not expired.
bool ScanPeersForCatchup(const std::vector<CNode*>& vPeers, int64_t nNow, int nHeight,
                         int& nFreshPeerHeight, int64_t& nFreshPeerLastBlockRecv)
{
    std::vector<int> vFresh, vKnown, vBusy;
    nFreshPeerLastBlockRecv = 0;
    for (const CNode* pnode : vPeers)
    {
        if (!pnode || pnode->fClient)
            continue;
        if (pnode->nBestKnownHeight > 0 && pnode->nLastHeightUpdate > 0 &&
            nNow - pnode->nLastHeightUpdate <= 120)
            vFresh.push_back(pnode->nBestKnownHeight);
        if (pnode->nBestKnownHeight > 0)
            vKnown.push_back(pnode->nBestKnownHeight);
        if (pnode->nLastBlockRecv > nFreshPeerLastBlockRecv)
            nFreshPeerLastBlockRecv = pnode->nLastBlockRecv;
        // A peer at the tip stops raising its height, so busy peers count without a fresh height.
        if (pnode->HasLiveBlockInFlight(nNow) || !pnode->mapAskFor.empty())
            vBusy.push_back(pnode->nBestKnownHeight);
    }
    nFreshPeerHeight = LowerMedianPeerHeight(vFresh);
    const int nKnownMedian = LowerMedianPeerHeight(vKnown);
    for (int nBusyHeight : vBusy)
        if (std::min(nBusyHeight, nKnownMedian) > nHeight + 2)
            return true;
    return false;
}

bool IsInitialBlockDownload()
{
    if (fRegTest && pindexBest != NULL)
        return false;
    if (fImporting || fReindex || pindexBest == NULL)
        return true;

    if (nBestHeight < Checkpoints::GetTotalBlocksEstimate())
        return true;

    int64_t nNow = GetTime();
    int nFreshPeerHeight = -1;
    int64_t nFreshPeerLastBlockRecv = 0;
    bool fActiveCatchup = false;
    {
        TRY_LOCK(cs_vNodes, lockNodes);
        if (lockNodes)
            fActiveCatchup = ScanPeersForCatchup(vNodes, nNow, nBestHeight, nFreshPeerHeight, nFreshPeerLastBlockRecv);
    }

    unsigned int nTargetSpacing = GetTargetSpacingForHeight(nBestHeight + 1);
    int nLagTolerance = (nTargetSpacing <= 1) ? (int)GetArg("-ibdheightlag", 8) : nCoinbaseMaturity * 2;
    if (nFreshPeerHeight > nBestHeight + nLagTolerance)
        return true;

    if (fActiveCatchup)
        return true;

    int64_t nLocalLastBlockRecv = nTimeBestReceived > 0 ? nTimeBestReceived : pindexBest->GetBlockTime();
    int64_t nStaleSeconds = (nTargetSpacing <= 1) ? GetArg("-ibdstaleseconds", 30) : 300;
    if (nFreshPeerHeight > nBestHeight &&
        nFreshPeerLastBlockRecv > nLocalLastBlockRecv + 2 &&
        nNow - nLocalLastBlockRecv > nStaleSeconds)
        return true;

    return false;

}

void static InvalidChainFound(CBlockIndex* pindexNew)
{
    if (pindexNew->nChainTrust > nBestInvalidTrust)
    {
        nBestInvalidTrust = pindexNew->nChainTrust;
        CTxDB().WriteBestInvalidTrust(CBigNum(nBestInvalidTrust));
        if (pindexBest)
        {
            static int64_t nLastInvalidChainNotify = 0;
            int64_t nNow = GetTime();
            if (nNow - nLastInvalidChainNotify >= 5)
            {
                nLastInvalidChainNotify = nNow;
                uiInterface.NotifyBlocksChanged(pindexBest->nHeight, GetNumBlocksOfPeers());
            }
        }
    }

    uint256 nBestInvalidBlockTrust = (pindexNew->nHeight != 0 && pindexNew->pprev != NULL) ? (pindexNew->nChainTrust - pindexNew->pprev->nChainTrust) : pindexNew->nChainTrust;

    printf("InvalidChainFound: invalid block=%s  height=%d  trust=%s  blocktrust=%" PRId64"  date=%s\n",
      pindexNew->GetBlockHash().ToString().substr(0,20).c_str(), pindexNew->nHeight,
      CBigNum(pindexNew->nChainTrust).ToString().c_str(), nBestInvalidBlockTrust.Get64(),
      DateTimeStrFormat("%x %H:%M:%S", pindexNew->GetBlockTime()).c_str());
    if (pindexBest)
    {
        uint256 nBestBlockTrust = (pindexBest->nHeight != 0 && pindexBest->pprev != NULL) ? (pindexBest->nChainTrust - pindexBest->pprev->nChainTrust) : pindexBest->nChainTrust;
        printf("InvalidChainFound:  current best=%s  height=%d  trust=%s  blocktrust=%" PRId64"  date=%s\n",
          hashBestChain.ToString().substr(0,20).c_str(), nBestHeight,
          CBigNum(pindexBest->nChainTrust).ToString().c_str(),
          nBestBlockTrust.Get64(),
          DateTimeStrFormat("%x %H:%M:%S", pindexBest->GetBlockTime()).c_str());
    }
}


void CBlock::UpdateTime(const CBlockIndex* pindexPrev)
{
    nTime = max(GetBlockTime(), GetAdjustedTime());
}





// Requires cs_main.
void Misbehaving(NodeId pnode, int howmuch, const std::string& reason)
{
    if (howmuch == 0)
        return;

    LOCK(cs_vNodes);
    for (CNode* pn : vNodes)
    {
        if(pn->GetId() == pnode)
        {
            LOCK(pn->cs_nMisbehavior);
            pn->nMisbehavior += howmuch;
            int banscore = GetArg("-banscore", 100);
            if (pn->nMisbehavior >= banscore)
            {
                printf("Misbehaving: %s (%d -> %d) BAN THRESHOLD EXCEEDED%s%s\n",
                       pn->addrName.c_str(), pn->nMisbehavior-howmuch, pn->nMisbehavior,
                       reason.empty() ? "" : " reason=", reason.empty() ? "" : reason.c_str());
                pn->MarkDisconnect("ban-threshold-exceeded");
            }
            else
                printf("Misbehaving: %s (%d -> %d)%s%s\n",
                       pn->addrName.c_str(), pn->nMisbehavior-howmuch, pn->nMisbehavior,
                       reason.empty() ? "" : " reason=", reason.empty() ? "" : reason.c_str());

            break;
        }
    }
}





bool CTransaction::DisconnectInputs(CTxDB& txdb)
{
    //hooks->DisconnectInputs(*this); //Disconnect Name DB Inputs

    // Relinquish previous transactions' spent pointers
    if (!IsCoinBase())
    {
        for (const CTxIn& txin : vin)
        {
            // ANON prevouts encode a key image and ring size, not a
            // transaction-index outpoint.  Their exact chain record is undone
            // by DisconnectLegacyAnonChainState in the enclosing block batch.
            if (nVersion == ANON_TXN_VERSION && txin.IsAnonInput())
                continue;
            COutPoint prevout = txin.prevout;

            // Get prev txindex from disk
            CTxIndex txindex;
            if (!txdb.ReadTxIndex(prevout.hash, txindex))
                return error("DisconnectInputs() : ReadTxIndex failed");

            if (prevout.n >= txindex.vSpent.size())
                return error("DisconnectInputs() : prevout.n out of range");

            // Mark outpoint as not spent
            txindex.vSpent[prevout.n].SetNull();

            // Write back
            if (!txdb.UpdateTxIndex(prevout.hash, txindex))
                return error("DisconnectInputs() : UpdateTxIndex failed");
        }
    }

    // Remove transaction from index
    // This can fail if a duplicate of this transaction was in a chain that got
    // reorganized away. This is only possible if this transaction was completely
    // spent, so erasing it would be a no-op anyway.
    txdb.EraseTxIndex(*this);

    return true;
}


bool CTransaction::FetchInputs(CTxDB& txdb, const map<uint256, CTxIndex>& mapTestPool,
                               bool fBlock, bool fMiner, MapPrevTx& inputsRet, bool& fInvalid)
{
    // FetchInputs can return false either because we just haven't seen some inputs
    // (in which case the transaction should be stored as an orphan)
    // or because the transaction is malformed (in which case the transaction should
    // be dropped).  If tx is definitely invalid, fInvalid will be set to true.
    fInvalid = false;

    if (IsCoinBase())
        return true; // Coinbase transactions have no inputs to fetch.

    for (unsigned int i = 0; i < vin.size(); i++)
    {
        if (nVersion == ANON_TXN_VERSION
            && vin[i].IsAnonInput())
            continue;

        COutPoint prevout = vin[i].prevout;
        if (inputsRet.count(prevout.hash))
            continue; // Got it already

        // Read txindex
        CTxIndex& txindex = inputsRet[prevout.hash].first;
        bool fFound = true;
        if ((fBlock || fMiner) && mapTestPool.count(prevout.hash))
        {
            // Get txindex from current proposed changes
            txindex = mapTestPool.find(prevout.hash)->second;
        }
        else
        {
            // Read txindex from txdb
            fFound = txdb.ReadTxIndex(prevout.hash, txindex);
        }
        if (!fFound && (fBlock || fMiner))
            return fMiner ? false : error("FetchInputs() : %s prev tx %s index entry not found", GetHash().ToString().substr(0,10).c_str(),  prevout.hash.ToString().substr(0,10).c_str());

        // Read txPrev
        CTransaction& txPrev = inputsRet[prevout.hash].second;
        if (!fFound || txindex.pos == CDiskTxPos(1,1,1))
        {
            // Get prev tx from single transactions in memory
            if (!mempool.lookup(prevout.hash, txPrev))
                return error("FetchInputs() : %s mempool Tx prev not found %s", GetHash().ToString().substr(0,10).c_str(),  prevout.hash.ToString().substr(0,10).c_str());
            if (!fFound)
                txindex.vSpent.resize(txPrev.vout.size());
        }
        else
        {
            // Get prev tx from disk
            if (!txPrev.ReadFromDisk(txindex.pos))
                return error("FetchInputs() : %s ReadFromDisk prev tx %s failed", GetHash().ToString().substr(0,10).c_str(),  prevout.hash.ToString().substr(0,10).c_str());
        }
    }

    // Make sure all prevout.n indexes are valid:
    for (unsigned int i = 0; i < vin.size(); i++)
    {
        if (nVersion == ANON_TXN_VERSION
            && vin[i].IsAnonInput())
            continue;

        const COutPoint prevout = vin[i].prevout;
        if (inputsRet.count(prevout.hash) == 0)
            return DoS(100, error("ConnectInputs() : missing input %s", prevout.hash.ToString().substr(0,10).c_str()));
        const CTxIndex& txindex = inputsRet[prevout.hash].first;
        const CTransaction& txPrev = inputsRet[prevout.hash].second;
        if (prevout.n >= txPrev.vout.size() || prevout.n >= txindex.vSpent.size())
        {
            // Revisit this if/when transaction replacement is implemented and allows
            // adding inputs:
            fInvalid = true;
            if (fDebugNet)
                return DoS(100, error("FetchInputs() : %s prevout.n out of range %d %" PRIszu" %" PRIszu" prev tx %s\n%s", GetHash().ToString().substr(0,10).c_str(), prevout.n, txPrev.vout.size(), txindex.vSpent.size(), prevout.hash.ToString().substr(0,10).c_str(), txPrev.ToString().c_str()));
            return DoS(100, false);

        }
    }

    return true;
}

// Ring Signatures - I n n o v a
int GetAnonTxnPreImage(const CTransaction& tx, uint256& hashOut)
{
    CHashWriter ss(SER_GETHASH, PROTOCOL_VERSION);
    ss << tx.nVersion;
    ss << tx.nTime;
    for (uint32_t i = 0; i < tx.vin.size(); ++i)
    {
        const CTxIn& txin = tx.vin[i];
        ss << txin.prevout; // key image only

        const int nRingSize = txin.ExtractRingSize();
        if (nRingSize < 0 ||
            (size_t)nRingSize >
                (std::numeric_limits<size_t>::max() - 2) /
                    ec_compressed_size)
        {
            printf("anonymous preimage has invalid ring size %d at input %u\n",
                   nRingSize, i);
            return 1;
        }
        const size_t nPubkeyBytes =
            (size_t)nRingSize * ec_compressed_size;
        if (txin.scriptSig.size() < 2 + nPubkeyBytes)
        {
            printf("scriptSig is too small, input %u, ring size %d.\n",
                   i, nRingSize);
            return 1;
        }
        if (nPubkeyBytes > 0)
            ss.write((const char*)&txin.scriptSig[2], nPubkeyBytes);
    }

    for (uint32_t i = 0; i < tx.vout.size(); ++i)
        ss << tx.vout[i];
    ss << tx.nLockTime;
    hashOut = ss.GetHash();
    return 0;
}

static bool LegacyAnonRecordsEqual(const CKeyImageSpent& a,
                                   const CKeyImageSpent& b)
{
    return a.txnHash == b.txnHash &&
           a.inputNo == b.inputNo &&
           a.nValue == b.nValue;
}

static bool LegacyAnonRecordsEqual(const CAnonOutput& a,
                                   const CAnonOutput& b)
{
    return a.outpoint == b.outpoint &&
           a.nValue == b.nValue &&
           a.nBlockHeight == b.nBlockHeight &&
           a.nCompromised == b.nCompromised;
}

static bool LegacyAnonOutputMatureAtCandidate(const CAnonOutput& output,
                                               int nCandidateHeight)
{
    if (output.nBlockHeight <= 0 || nCandidateHeight <= 0)
        return false;
    const int64_t nPredecessorHeight = (int64_t)nCandidateHeight - 1;
    return nPredecessorHeight - output.nBlockHeight >=
           MIN_ANON_SPEND_DEPTH;
}

static int LegacyAnonMaxRingSizeAtCandidate(int nCandidateHeight)
{
    // MAX_RING_SIZE_OLD applied only while the predecessor was genesis; keyed on the
    // candidate height, not the live tip.
    return nCandidateHeight <= 1 ? (int)MAX_RING_SIZE_OLD
                                 : (int)MAX_RING_SIZE;
}

static bool CheckAnonInputAB(CTxDB &txdb, const CTxIn &txin, int i,
                             int nRingSize,
                             std::vector<uint8_t> &vchImage,
                             uint256 &preimage, int64_t &nCoinValue,
                             int nCandidateHeight, bool& fInvalid)
{
    const CScript &s = txin.scriptSig;

    CPubKey pkRingCoin;
    CAnonOutput ao;
    CTxIndex txindex;

    ec_point pSigC;
    pSigC.resize(ec_secret_size);
    memcpy(&pSigC[0], &s[2], ec_secret_size);
    const unsigned char *pSigS    = &s[2 + ec_secret_size];
    const unsigned char *pPubkeys = &s[2 + ec_secret_size + ec_secret_size * nRingSize];
    for (int ri = 0; ri < nRingSize; ++ri)
    {
        pkRingCoin = CPubKey(&pPubkeys[ri * ec_compressed_size], ec_compressed_size);
        const TxDBReadStatus outputStatus =
            txdb.ReadAnonOutputStatus(pkRingCoin, ao);
        if (outputStatus != TXDB_READ_FOUND)
        {
            printf("CheckAnonInputsAB(): Error input %d, element %d AnonOutput %s %s.\n",
                   i, ri, HexStr(pkRingCoin.Raw()).c_str(),
                   outputStatus == TXDB_READ_NOT_FOUND
                       ? "not found" : "corrupt/unreadable");
            if (outputStatus == TXDB_READ_NOT_FOUND)
                fInvalid = true;
            return false;
        };

        if (nCoinValue == -1)
        {
            nCoinValue = ao.nValue;
        } else
        if (nCoinValue != ao.nValue)
        {
            printf("CheckAnonInputsAB(): Error input %d, element %d ring amount mismatch %" PRId64 ", %" PRId64 ".\n",
                   i, ri, nCoinValue, ao.nValue);
            fInvalid = true;
            return false;
        };

        if (!LegacyAnonOutputMatureAtCandidate(ao, nCandidateHeight))
        {
            printf("CheckAnonInputsAB(): Error input %d, element %d depth < MIN_ANON_SPEND_DEPTH.\n", i, ri);
            fInvalid = true;
            return false;
        };
    };

    if (verifyRingSignatureAB(vchImage, preimage, nRingSize, pPubkeys, pSigC, pSigS) != 0)
    {
        printf("CheckAnonInputsAB(): Error input %d verifyRingSignatureAB() failed.\n", i);
        fInvalid = true;
        return false;
    };

    return true;
};

bool CTransaction::CheckAnonInputs(
    CTxDB& txdb, int nCandidateHeight, int64_t& nSumValue,
    bool& fInvalid, bool fRelay,
    std::set<ec_point>* pBlockKeyImages,
    std::vector<std::pair<ec_point, CKeyImageSpent> >* pKeyImageEffects) const
{
    AssertLockHeld(cs_main);
    fInvalid = false;
    nSumValue = 0;
    if (pKeyImageEffects)
        pKeyImageEffects->clear();

    if (nVersion != ANON_TXN_VERSION)
    {
        printf("CheckAnonInputs(): called for non-ANON transaction.\n");
        fInvalid = true;
        return false;
    }
    if (nCandidateHeight < 0)
    {
        printf("CheckAnonInputs(): candidate height is unavailable.\n");
        return false;
    }
    if (nCandidateHeight >= FORK_HEIGHT_RINGSIG_DEPRECATION)
    {
        printf("CheckAnonInputs(): ANON transaction is retired at candidate height %d.\n",
               nCandidateHeight);
        fInvalid = true;
        return false;
    }

    uint256 preimage;
    if (GetAnonTxnPreImage(*this, preimage) != 0)
    {
        printf("CheckAnonInputs(): Error GetTxnPreImage() failed.\n");
        fInvalid = true; return false;
    };

    uint256 txnHash = GetHash();

    for (uint32_t i = 0; i < vin.size(); i++)
    {
        const CTxIn &txin = vin[i];

        if (!txin.IsAnonInput())
            continue;

        const CScript &s = txin.scriptSig;

        std::vector<uint8_t> vchImage;
        txin.ExtractKeyImage(vchImage);

        if (pBlockKeyImages &&
            !pBlockKeyImages->insert(vchImage).second)
        {
            printf("CheckAnonInputs(): duplicate key image %s in active block.\n",
                   HexStr(vchImage).c_str());
            fInvalid = true;
            return false;
        }

        CKeyImageSpent spentKeyImage;
        const TxDBReadStatus keyImageStatus =
            txdb.ReadKeyImageStatus(vchImage, spentKeyImage);
        if (keyImageStatus == TXDB_READ_ERROR)
        {
            printf("CheckAnonInputs(): key-image record is corrupt/unreadable.\n");
            return false;
        }
        bool fHaveKeyImage = keyImageStatus == TXDB_READ_FOUND;
        bool fKeyImageFromMempool = false;
        if (!fHaveKeyImage && fRelay &&
            mempool.lookupKeyImage(vchImage, spentKeyImage))
        {
            fHaveKeyImage = true;
            fKeyImageFromMempool = true;
        }
        if (fHaveKeyImage)
        {
            // Idempotent validation of the same transaction is permitted; a key image owned by any
            // other transaction/input is spent. The chain path never consults mempool or live-chain lookups.
            if (spentKeyImage.txnHash == txnHash &&
                spentKeyImage.inputNo == i)
            {
                if (fDebugRingSig)
                    printf("Input %d keyimage %s matches txn %s.\n", i, HexStr(vchImage).c_str(), txnHash.ToString().c_str());
            }
            else
            {
                printf("CheckAnonInputs(): Error input %d keyimage %s already spent.\n",
                       i, HexStr(vchImage).c_str());
                fInvalid = true;
                return false;
            }
        }

        int64_t nCoinValue = -1;
        int nRingSize = txin.ExtractRingSize();
        // Consensus floor is 1 as in v4.3.9.5; MIN_RING_SIZE is relay policy.
        if (nRingSize < 1
          ||nRingSize > LegacyAnonMaxRingSizeAtCandidate(nCandidateHeight))
        {
            printf("CheckAnonInputs(): Error input %d ringsize %d not in range [%d, %d].\n", i, nRingSize, MIN_RING_SIZE, MAX_RING_SIZE);
            fInvalid = true; return false;
        };


        if (nRingSize > 1 && s.size() == 2 + ec_secret_size + (ec_secret_size + ec_compressed_size) * nRingSize)
        {
            // ringsig AB
            if (!CheckAnonInputAB(txdb, txin, i, nRingSize, vchImage,
                                  preimage, nCoinValue, nCandidateHeight,
                                  fInvalid))
            {
                return false;
            };

            if (nCoinValue < 0 || nCoinValue > MAX_MONEY - nSumValue)
            {
                printf("CheckAnonInputs(): anonymous input sum overflow.\n");
                fInvalid = true;
                return false;
            }
            nSumValue += nCoinValue;

            CKeyImageSpent expected;
            expected.txnHash = txnHash;
            expected.inputNo = i;
            expected.nValue = nCoinValue;
            if (fHaveKeyImage &&
                !LegacyAnonRecordsEqual(spentKeyImage, expected))
            {
                printf("CheckAnonInputs(): key-image metadata mismatch for input %d%s.\n",
                       i, fKeyImageFromMempool ? " in mempool" : " on disk");
                if (fKeyImageFromMempool)
                    fInvalid = true;
                return false;
            }
            if (pKeyImageEffects)
                pKeyImageEffects->push_back(
                    std::make_pair(vchImage, expected));
            continue;
        };

        if (s.size() < 2 + (ec_compressed_size + ec_secret_size + ec_secret_size) * nRingSize)
        {
            printf("CheckAnonInputs(): Error input %d scriptSig too small.\n", i);
            fInvalid = true; return false;
        };


        CPubKey pkRingCoin;
        CAnonOutput ao;
        CTxIndex txindex;
        const unsigned char* pPubkeys = &s[2];
        const unsigned char* pSigc    = &s[2 + ec_compressed_size * nRingSize];
        const unsigned char* pSigr    = &s[2 + (ec_compressed_size + ec_secret_size) * nRingSize];
        for (int ri = 0; ri < nRingSize; ++ri)
        {
            pkRingCoin = CPubKey(&pPubkeys[ri * ec_compressed_size], ec_compressed_size);
            const TxDBReadStatus outputStatus =
                txdb.ReadAnonOutputStatus(pkRingCoin, ao);
            if (outputStatus != TXDB_READ_FOUND)
            {
                printf("CheckAnonInputs(): Error input %d, element %d AnonOutput %s %s.\n",
                       i, ri, HexStr(pkRingCoin.Raw()).c_str(),
                       outputStatus == TXDB_READ_NOT_FOUND
                           ? "not found" : "corrupt/unreadable");
                if (outputStatus == TXDB_READ_NOT_FOUND)
                    fInvalid = true;
                return false;
            };

            if (nCoinValue == -1)
            {
                nCoinValue = ao.nValue;
            } else
            if (nCoinValue != ao.nValue)
            {
                printf("CheckAnonInputs(): Error input %d, element %d ring amount mismatch %" PRId64 ", %" PRId64 ".\n",
                       i, ri, nCoinValue, ao.nValue);
                fInvalid = true; return false;
            };

            if (!LegacyAnonOutputMatureAtCandidate(ao, nCandidateHeight))
            {
                printf("CheckAnonInputs(): Error input %d, element %d depth < MIN_ANON_SPEND_DEPTH.\n", i, ri);
                fInvalid = true; return false;
            };
        };

        if (verifyRingSignature(vchImage, preimage, nRingSize, pPubkeys, pSigc, pSigr) != 0)
        {
            printf("CheckAnonInputs(): Error input %d verifyRingSignature() failed.\n", i);
            fInvalid = true; return false;
        };

        if (nCoinValue < 0 || nCoinValue > MAX_MONEY - nSumValue)
        {
            printf("CheckAnonInputs(): anonymous input sum overflow.\n");
            fInvalid = true;
            return false;
        }
        nSumValue += nCoinValue;

        CKeyImageSpent expected;
        expected.txnHash = txnHash;
        expected.inputNo = i;
        expected.nValue = nCoinValue;
        if (fHaveKeyImage && !LegacyAnonRecordsEqual(spentKeyImage, expected))
        {
            printf("CheckAnonInputs(): key-image metadata mismatch for input %d%s.\n",
                   i, fKeyImageFromMempool ? " in mempool" : " on disk");
            // Disk mismatch for the same tx/input is local corruption.  Relay
            // metadata mismatch is a conflicting transaction and is invalid.
            if (fKeyImageFromMempool)
                fInvalid = true;
            return false;
        }
        if (pKeyImageEffects)
            pKeyImageEffects->push_back(
                std::make_pair(vchImage, expected));
    }

    return true;
}

bool CTransaction::CheckAnonInputs(CTxDB& txdb, int64_t& nSumValue,
                                   bool& fInvalid,
                                   bool fCheckExists) const
{
    // Compatibility for local block-template code.  Consensus callers use
    // the explicit-height overload above.  Mempool visibility is enabled only
    // for the historical relay call (fCheckExists=true).
    const int nCandidateHeight =
        nBestHeight == std::numeric_limits<int>::max()
            ? nBestHeight : nBestHeight + 1;
    return CheckAnonInputs(txdb, nCandidateHeight, nSumValue, fInvalid,
                           fCheckExists, NULL, NULL);
}

bool CTransaction::BuildLegacyAnonEffectPlan(
    CTxDB& txdb, int nCandidateHeight,
    std::set<ec_point>& setBlockKeyImages,
    CLegacyAnonEffectPlan& plan, bool& fInvalid) const
{
    AssertLockHeld(cs_main);
    plan.Clear();
    fInvalid = false;

    if (nVersion != ANON_TXN_VERSION)
    {
        fInvalid = true;
        return false;
    }
    if (nCandidateHeight >= FORK_HEIGHT_RINGSIG_DEPRECATION)
    {
        fInvalid = true;
        return false;
    }

    // Publish block-local key images only after the entire transaction and
    // output plan succeeds.  A failed transaction cannot leave partial state
    // in the caller's duplicate set.
    std::set<ec_point> setCandidateKeyImages(setBlockKeyImages);
    if (!CheckAnonInputs(txdb, nCandidateHeight, plan.nValueIn,
                         fInvalid, false, &setCandidateKeyImages,
                         &plan.vKeyImages))
        return false;

    const uint256 hashTx = GetHash();
    for (uint32_t i = 0; i < vout.size(); ++i)
    {
        const CTxOut& txout = vout[i];
        if (!txout.IsAnonOutput())
            continue;

        const CPubKey pkCoin = txout.ExtractAnonPk();
        COutPoint outpoint(hashTx, i);
        const CAnonOutput expected(outpoint, txout.nValue,
                                   nCandidateHeight, 0);
        CAnonOutput existing;
        const TxDBReadStatus status =
            txdb.ReadAnonOutputStatus(pkCoin, existing);
        if (status == TXDB_READ_ERROR)
        {
            printf("BuildLegacyAnonEffectPlan(): anon-output record is corrupt/unreadable.\n");
            return false;
        }
        if (status == TXDB_READ_FOUND &&
            !LegacyAnonRecordsEqual(existing, expected))
        {
            // A legacy unconfirmed wallet residue used height zero.  Repair it
            // only when every consensus-visible identity/value field matches;
            // any other same-key record is a conflict or local corruption.
            const bool fRepairableLegacyResidue =
                existing.outpoint == expected.outpoint &&
                existing.nValue == expected.nValue &&
                existing.nBlockHeight == 0 &&
                existing.nCompromised == expected.nCompromised;
            if (!fRepairableLegacyResidue)
            {
                if (existing.outpoint != expected.outpoint)
                    fInvalid = true;
                printf("BuildLegacyAnonEffectPlan(): conflicting anon output %s.\n",
                       HexStr(pkCoin.Raw()).c_str());
                return false;
            }
        }
        plan.vOutputs.push_back(std::make_pair(pkCoin, expected));
    }

    setBlockKeyImages.swap(setCandidateKeyImages);
    return true;
}

bool ApplyLegacyAnonEffectPlan(CTxDB& txdb,
                               const CLegacyAnonEffectPlan& plan,
                               std::string& strError)
{
    strError.clear();
    if (!txdb.IsTxnActive())
    {
        strError = "legacy ANON effects require the outer chain transaction";
        return false;
    }
    for (std::vector<std::pair<ec_point, CKeyImageSpent> >::const_iterator it =
             plan.vKeyImages.begin(); it != plan.vKeyImages.end(); ++it)
    {
        CKeyImageSpent existing;
        const TxDBReadStatus status =
            txdb.ReadKeyImageStatus(it->first, existing);
        if (status == TXDB_READ_ERROR)
        {
            strError = "legacy ANON key-image record is corrupt/unreadable";
            return false;
        }
        if (status == TXDB_READ_FOUND)
        {
            if (!LegacyAnonRecordsEqual(existing, it->second))
            {
                strError = "legacy ANON key-image record changed after validation";
                return false;
            }
            continue;
        }
        if (!txdb.WriteKeyImage(it->first, it->second))
        {
            strError = "failed to stage legacy ANON key-image record";
            return false;
        }
    }

    for (std::vector<std::pair<CPubKey, CAnonOutput> >::const_iterator it =
             plan.vOutputs.begin(); it != plan.vOutputs.end(); ++it)
    {
        CAnonOutput existing;
        const TxDBReadStatus status =
            txdb.ReadAnonOutputStatus(it->first, existing);
        if (status == TXDB_READ_ERROR)
        {
            strError = "legacy ANON output record is corrupt/unreadable";
            return false;
        }
        if (status == TXDB_READ_FOUND &&
            LegacyAnonRecordsEqual(existing, it->second))
            continue;
        if (status == TXDB_READ_FOUND)
        {
            const bool fRepairableLegacyResidue =
                existing.outpoint == it->second.outpoint &&
                existing.nValue == it->second.nValue &&
                existing.nBlockHeight == 0 &&
                existing.nCompromised == it->second.nCompromised;
            if (!fRepairableLegacyResidue)
            {
                strError = "legacy ANON output record changed after validation";
                return false;
            }
        }
        if (!txdb.WriteAnonOutput(it->first, it->second))
        {
            strError = "failed to stage legacy ANON output record";
            return false;
        }
    }
    return true;
}

static bool ReadLegacyAnonInputValueForDisconnect(
    CTxDB& txdb, const CTxIn& txin, int nBlockHeight,
    int64_t& nValue, std::string& strError)
{
    nValue = -1;
    const int nRingSize = txin.ExtractRingSize();
    if (nRingSize < 1 ||
        nRingSize > LegacyAnonMaxRingSizeAtCandidate(nBlockHeight))
    {
        strError = "legacy ANON disconnect has invalid ring size";
        return false;
    }

    const CScript& script = txin.scriptSig;
    const size_t nABSize = 2 + ec_secret_size +
        (ec_secret_size + ec_compressed_size) * (size_t)nRingSize;
    const bool fAB = nRingSize > 1 && script.size() == nABSize;
    const size_t nStandardMinimum = 2 +
        (ec_compressed_size + ec_secret_size + ec_secret_size) *
            (size_t)nRingSize;
    if (!fAB && script.size() < nStandardMinimum)
    {
        strError = "legacy ANON disconnect script is truncated";
        return false;
    }
    const size_t nPubkeyOffset = fAB
        ? 2 + ec_secret_size + ec_secret_size * (size_t)nRingSize
        : 2;

    for (int ri = 0; ri < nRingSize; ++ri)
    {
        const size_t offset = nPubkeyOffset +
            (size_t)ri * ec_compressed_size;
        if (offset > script.size() ||
            script.size() - offset < ec_compressed_size)
        {
            strError = "legacy ANON disconnect pubkey layout is truncated";
            return false;
        }
        const CPubKey pkCoin(&script[offset], ec_compressed_size);
        CAnonOutput output;
        if (txdb.ReadAnonOutputStatus(pkCoin, output) != TXDB_READ_FOUND)
        {
            strError = "legacy ANON disconnect ring output is missing/corrupt";
            return false;
        }
        if (nValue == -1)
            nValue = output.nValue;
        else if (nValue != output.nValue)
        {
            strError = "legacy ANON disconnect ring values disagree";
            return false;
        }
    }
    return nValue >= 0;
}

bool DisconnectLegacyAnonChainState(CTxDB& txdb,
                                    const CTransaction& tx,
                                    int nBlockHeight,
                                    std::string& strError)
{
    strError.clear();
    if (tx.nVersion != ANON_TXN_VERSION)
        return true;
    if (!txdb.IsTxnActive())
    {
        strError = "legacy ANON rollback requires the outer chain transaction";
        return false;
    }

    const uint256 hashTx = tx.GetHash();
    for (int i = (int)tx.vin.size() - 1; i >= 0; --i)
    {
        const CTxIn& txin = tx.vin[i];
        if (!txin.IsAnonInput())
            continue;

        ec_point keyImage;
        txin.ExtractKeyImage(keyImage);
        int64_t nValue = -1;
        if (!ReadLegacyAnonInputValueForDisconnect(
                txdb, txin, nBlockHeight, nValue, strError))
            return false;

        CKeyImageSpent expected;
        expected.txnHash = hashTx;
        expected.inputNo = i;
        expected.nValue = nValue;
        CKeyImageSpent existing;
        if (txdb.ReadKeyImageStatus(keyImage, existing) !=
                TXDB_READ_FOUND ||
            !LegacyAnonRecordsEqual(existing, expected))
        {
            strError = "legacy ANON disconnect key-image record is missing/corrupt/mismatched";
            return false;
        }
        if (!txdb.EraseKeyImage(keyImage))
        {
            strError = "failed to stage legacy ANON key-image erase";
            return false;
        }
    }

    for (int i = (int)tx.vout.size() - 1; i >= 0; --i)
    {
        const CTxOut& txout = tx.vout[i];
        if (!txout.IsAnonOutput())
            continue;
        const CPubKey pkCoin = txout.ExtractAnonPk();
        COutPoint outpoint(hashTx, i);
        const CAnonOutput expected(outpoint, txout.nValue,
                                   nBlockHeight, 0);
        CAnonOutput existing;
        if (txdb.ReadAnonOutputStatus(pkCoin, existing) !=
                TXDB_READ_FOUND ||
            !LegacyAnonRecordsEqual(existing, expected))
        {
            strError = "legacy ANON disconnect output record is missing/corrupt/mismatched";
            return false;
        }
        if (!txdb.EraseAnonOutput(pkCoin))
        {
            strError = "failed to stage legacy ANON output erase";
            return false;
        }
    }
    return true;
}

const CTxOut& CTransaction::GetOutputFor(const CTxIn& input, const MapPrevTx& inputs) const
{
    MapPrevTx::const_iterator mi = inputs.find(input.prevout.hash);
    if (mi == inputs.end())
        throw std::runtime_error("CTransaction::GetOutputFor() : prevout.hash not found");

    const CTransaction& txPrev = (mi->second).second;
    if (input.prevout.n >= txPrev.vout.size())
        throw std::runtime_error("CTransaction::GetOutputFor() : prevout.n out of range");

    return txPrev.vout[input.prevout.n];
}

int64_t CTransaction::GetValueIn(const MapPrevTx& inputs) const
{
    if (IsCoinBase())
        return 0;

    int64_t nResult = 0;
    for (unsigned int i = 0; i < vin.size(); i++)
    {
        if (nVersion == ANON_TXN_VERSION
            && vin[i].IsAnonInput())
        {
            continue;
        };
        nResult += GetOutputFor(vin[i], inputs).nValue;
    };

    return nResult;
}

unsigned int CTransaction::GetP2SHSigOpCount(const MapPrevTx& inputs) const
{
    if (IsCoinBase())
        return 0;

    unsigned int nSigOps = 0;
    for (unsigned int i = 0; i < vin.size(); i++)
    {
        if (nVersion == ANON_TXN_VERSION
            && vin[i].IsAnonInput())
            continue;
        const CTxOut& prevout = GetOutputFor(vin[i], inputs);
        if (prevout.scriptPubKey.IsPayToScriptHash())
            nSigOps += prevout.scriptPubKey.GetSigOpCount(vin[i].scriptSig);
    };

    return nSigOps;
}

bool CTransaction::ConnectInputs(CTxDB& txdb, MapPrevTx inputs, map<uint256, CTxIndex>& mapTestPool, const CDiskTxPos& posThisTx,
    const CBlockIndex* pindexBlock, bool fBlock, bool fMiner, unsigned int flags, bool fValidateSig,
    bool fValidatedCoinstake, bool fAnonPrevalidated,
    int nAnonCandidateHeight, int64_t nPrevalidatedAnonValueIn, bool fForceSigs,
    bool* pfFeeExemptMigration)
{
    if (pfFeeExemptMigration)
        *pfFeeExemptMigration = false;
    const bool fSkipSigsCheckpointed = fBlock && !fForceSigs && !fFullReplayVerify &&
                                       Checkpoints::IsCheckpointedAncestor(pindexBlock);
    // Take over previous transactions' spent pointers
    // fBlock is true when this is called from AcceptBlock when a new best-block is added to the blockchain
    // fMiner is true when called from the internal bitcoin miner
    // ... both are false when called from CTransaction::AcceptToMemoryPool
    if (!IsCoinBase())
    {
        const int nContextHeight = pindexBlock ? pindexBlock->nHeight : nBestHeight;
        // Fork gates use the carrying block's height; the mempool and miner pass the previous
        // index, so at the activation height a transaction can clear their gate and fail here.
        int nInclusionHeight = nAnonCandidateHeight;
        if (nInclusionHeight < 0)
        {
            nInclusionHeight = nContextHeight;
            if (!fBlock && nInclusionHeight < std::numeric_limits<int>::max())
                ++nInclusionHeight;
        }
        // OP_CHECKCOLDSTAKEVERIFY follows the carrying block's height, whatever the caller passed.
        flags = (flags & ~(unsigned int)SCRIPT_VERIFY_COLDSTAKE) | GetColdStakeScriptFlags(nInclusionHeight);
        if (IsShielded() &&
            (IsLegacyPrivacyPolicyDisabled() ||
             IsBoundaryAActiveAtHeight(nInclusionHeight)))
            return DoS(100, error("ConnectInputs() : legacy shielded transaction version %d is disabled in this network/era",
                                  nVersion));
        if (IsRetiredNullStake())
            return DoS(100, error("ConnectInputs() : retired NullStake encoding"));
        if (IsPrivacyVNext() &&
            (!IsBoundaryBActiveAtHeight(nInclusionHeight) ||
             !IsShieldedVNextConsensusReady()))
            return DoS(100, error("ConnectInputs() : privacy-vNext is inactive before Boundary B"));
        // Coinstake exemptions below may only be claimed by the kernel-validated
        // vtx[1] of a proof-of-stake block (fValidatedCoinstake, set by
        // ConnectBlock). Pre-DAG heights keep the historical shape-keyed
        // behavior so existing chains revalidate unchanged.
        const bool fCoinStakeExempt = IsCoinStake() &&
            (fValidatedCoinstake || nContextHeight < FORK_HEIGHT_DAG);
        // vector<CTransaction> vTxPrev;
        // vector<CTxIndex> vTxindex;
        int64_t nValueIn = 0;
        int64_t nFees = 0;
        for (unsigned int i = 0; i < vin.size(); i++)
        {
            if (nVersion == ANON_TXN_VERSION && vin[i].IsAnonInput())
                continue;
            COutPoint prevout = vin[i].prevout;
            if (inputs.count(prevout.hash) == 0)
                return DoS(100, error("ConnectInputs() : missing input %s", prevout.hash.ToString().c_str()));
            CTxIndex& txindex = inputs[prevout.hash].first;
            CTransaction& txPrev = inputs[prevout.hash].second;

            if (prevout.n >= txPrev.vout.size() || prevout.n >= txindex.vSpent.size())
                return DoS(100, error("ConnectInputs() : %s prevout.n out of range %d %" PRIszu" %" PRIszu" prev tx %s\n%s", GetHash().ToString().substr(0,10).c_str(), prevout.n, txPrev.vout.size(), txindex.vSpent.size(), prevout.hash.ToString().substr(0,10).c_str(), txPrev.ToString().c_str()));

            // If prev is coinbase or coinstake, check that it's matured
            if (txPrev.IsCoinBase() || txPrev.IsCoinStake())
                for (const CBlockIndex* pindex = pindexBlock; pindex && pindexBlock->nHeight - pindex->nHeight < nCoinbaseMaturity; pindex = pindex->pprev)
                    if (pindex->nBlockPos == txindex.pos.nBlockPos && pindex->nFile == txindex.pos.nFile)
                        return error("ConnectInputs() : tried to spend %s at depth %d", txPrev.IsCoinBase() ? "coinbase" : "coinstake", pindexBlock->nHeight - pindex->nHeight);

            // ppcoin: check transaction timestamp
            if (txPrev.nTime > nTime)
                return DoS(100, error("ConnectInputs() : transaction timestamp earlier than input transaction"));

            // Check for negative or overflow input values
            nValueIn += txPrev.vout[prevout.n].nValue;
            if (!MoneyRange(txPrev.vout[prevout.n].nValue) || !MoneyRange(nValueIn))
                return DoS(100, error("ConnectInputs() : txin values out of range"));

        }
        // The first loop above does all the inexpensive checks.
        // Only if ALL inputs pass do we perform expensive ECDSA signature checks.
        // Helps prevent CPU exhaustion attacks.
        for (unsigned int i = 0; i < vin.size(); i++)
        {
            if (nVersion == ANON_TXN_VERSION
                && vin[i].IsAnonInput())
                continue;
            COutPoint prevout = vin[i].prevout;
            if (inputs.count(prevout.hash) == 0)
                return DoS(100, error("ConnectInputs() : missing input %s", prevout.hash.ToString().c_str()));
            CTxIndex& txindex = inputs[prevout.hash].first;
            CTransaction& txPrev = inputs[prevout.hash].second;

            // Check for conflicts (double-spend); a stale relayed spend is not misbehaviour.
            if (!txindex.vSpent[prevout.n].IsNull())
            {
                printf("WARNING: ConnectInputs() : %s double-spend attempt at %s\n",
                       GetHash().ToString().substr(0,10).c_str(), txindex.vSpent[prevout.n].ToString().c_str());
                const std::string strErr = strprintf("ConnectInputs() : %s prev tx already used at %s",
                    GetHash().ToString().substr(0,10).c_str(), txindex.vSpent[prevout.n].ToString().c_str());
                return fBlock ? DoS(100, error("%s", strErr.c_str())) : error("%s", strErr.c_str());
            }

            {
            // Signatures are skipped only in blocks on the checkpointed chain at or below the last
            // checkpoint (-fullreplayverify and merged txs always verify).
            if (!fSkipSigsCheckpointed)
            {
                // Verify signature
                bool fSigOk;
                {
                    BLOCK_PHASE(BP_SIGVERIFY);
                    fSigOk = VerifySignature(txPrev, *this, i, flags, 0);
                }
                if (!fSigOk)
                {
                    if (flags & STANDARD_NOT_MANDATORY_VERIFY_FLAGS) {
                    // Check whether the failure was caused by a
                    // non-mandatory script verification check, such as
                    // non-null dummy arguments;
                    // if so, don't trigger DoS protection to
                    // avoid splitting the network between upgraded and
                    // non-upgraded nodes.
                    if (VerifySignature(txPrev, *this, i, flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS, 0))
                        return error("ConnectInputs() : %s non-mandatory VerifySignature failed", GetHash().ToString().c_str());
                    }
                    // Failures of other flags indicate a transaction that is
                    // invalid in new blocks, e.g. a invalid P2SH. We DoS ban
                    // such nodes as they are not following the protocol. That
                    // said during an upgrade careful thought should be taken
                    // as to the correct behavior - we may want to continue
                    // peering with non-upgraded nodes even after a soft-fork
                    // super-majority vote has passed.
                    return DoS(100,error("ConnectInputs() : %s VerifySignature failed", GetHash().ToString().substr(0,10).c_str()));
                }
            }
            }
            // Mark outpoints as spent
            txindex.vSpent[prevout.n] = posThisTx;

            // Write back
            if (fBlock || fMiner)
            {
                mapTestPool[prevout.hash] = txindex;
            }
            //Push txPrev and txindex to vTxPrev and VTxIndex
            // vTxPrev.push_back(txPrev);
            // vTxindex.push_back(txindex);
        }
        //vector<nameTempProxy>& vName
        //If it can't connect inputs return false to the Name DB
        // if (!hooks->ConnectInputs(txdb, mapTestPool, *this, posThisTx, pindexBlock, fBlock, fMiner, flags, vName)) {
        //     return false;
        // }

        if (nVersion == ANON_TXN_VERSION)
        {
            if (nAnonCandidateHeight < 0 && pindexBlock)
            {
                nAnonCandidateHeight = pindexBlock->nHeight;
                if (fMiner && nAnonCandidateHeight <
                                  std::numeric_limits<int>::max())
                    ++nAnonCandidateHeight;
            }
            if (nAnonCandidateHeight < 0)
                return error("ConnectInputs() : ANON candidate height is unavailable");
            if (nAnonCandidateHeight >= FORK_HEIGHT_RINGSIG_DEPRECATION)
                return DoS(100, error("ConnectInputs() : ring signature transactions deprecated after height %d", FORK_HEIGHT_RINGSIG_DEPRECATION));

            if (fAnonPrevalidated)
            {
                if (nPrevalidatedAnonValueIn < 0 ||
                    nPrevalidatedAnonValueIn > MAX_MONEY - nValueIn)
                    return DoS(100, error("ConnectInputs() : prevalidated anonymous input value is out of range"));
                nValueIn += nPrevalidatedAnonValueIn;
            }
            else
            {
                int64_t nSumAnon = 0;
                bool fInvalid = false;
                if (!CheckAnonInputs(txdb, nAnonCandidateHeight, nSumAnon,
                                     fInvalid, false, NULL, NULL))
                    return fInvalid
                        ? DoS(100, error("ConnectInputs() : CheckAnonInputs found invalid tx %s",
                                         GetHash().ToString().substr(0,10).c_str()))
                        : error("ConnectInputs() : CheckAnonInputs could not read chain state for %s",
                                GetHash().ToString().substr(0,10).c_str());
                if (nSumAnon < 0 || nSumAnon > MAX_MONEY - nValueIn)
                    return DoS(100, error("ConnectInputs() : anonymous input value overflow"));
                nValueIn += nSumAnon;
            }
        };

        if (IsShielded())
        {
            if (pindexBlock && pindexBlock->nHeight < FORK_HEIGHT_SHIELDED)
                return DoS(100, error("ConnectInputs() : shielded tx before activation height %d", FORK_HEIGHT_SHIELDED));

            int nAnchorValidationHeight = pindexBlock
                ? pindexBlock->nHeight : nBestHeight;
            if (!fBlock && nAnchorValidationHeight <
                               std::numeric_limits<int>::max())
                ++nAnchorValidationHeight;
            const bool fStrictV3Anchors =
                nAnchorValidationHeight >= FORK_HEIGHT_EPOCH_STATE_V3;

            for (const CShieldedSpendDescription& spend : vShieldedSpend)
            {
                CShieldedNullifierSpent nfs;
                if (txdb.ReadShieldedNullifier(spend.nullifier, nfs))
                    return DoS(100, error("ConnectInputs() : shielded nullifier %s already spent in tx %s",
                                          spend.nullifier.ToString().substr(0,10).c_str(),
                                          nfs.txnHash.ToString().substr(0,10).c_str()));

                int nAnchorHeight = 0;
                if (fStrictV3Anchors)
                {
                    const TxDBReadStatus anchorStatus =
                        txdb.ReadShieldedAnchorStatus(spend.anchor);
                    if (anchorStatus == TXDB_READ_ERROR)
                        return error("ConnectInputs() : shielded anchor %s record is corrupt/unreadable; -reindex/resync required",
                                     spend.anchor.ToString().substr(0,10).c_str());
                    if (anchorStatus == TXDB_READ_NOT_FOUND)
                        return DoS(100, error("ConnectInputs() : shielded anchor %s not found",
                                              spend.anchor.ToString().substr(0,10).c_str()));
                    if (txdb.ReadShieldedAnchorHeightStatus(
                            spend.anchor, nAnchorHeight) != TXDB_READ_FOUND ||
                        nAnchorHeight < FORK_HEIGHT_SHIELDED ||
                        (pindexBlock && nAnchorHeight > pindexBlock->nHeight))
                        return error("ConnectInputs() : shielded anchor %s height is missing/corrupt; -reindex/resync required",
                                     spend.anchor.ToString().substr(0,10).c_str());
                    if (pindexBlock &&
                        pindexBlock->nHeight - nAnchorHeight <
                            MIN_SHIELDED_SPEND_DEPTH)
                        return DoS(100, error("ConnectInputs() : shielded anchor %s too recent (height=%d, block=%d, need %d)",
                                              spend.anchor.ToString().substr(0,10).c_str(),
                                              nAnchorHeight, pindexBlock->nHeight, MIN_SHIELDED_SPEND_DEPTH));
                }
                else
                {
                    if (!txdb.ReadShieldedAnchor(spend.anchor))
                        return DoS(100, error("ConnectInputs() : shielded anchor %s not found",
                                              spend.anchor.ToString().substr(0,10).c_str()));
                    if (pindexBlock && txdb.ReadShieldedAnchorHeight(
                            spend.anchor, nAnchorHeight) &&
                        pindexBlock->nHeight - nAnchorHeight <
                            MIN_SHIELDED_SPEND_DEPTH)
                        return DoS(100, error("ConnectInputs() : shielded anchor %s too recent (height=%d, block=%d, need %d)",
                                              spend.anchor.ToString().substr(0,10).c_str(),
                                              nAnchorHeight, pindexBlock->nHeight, MIN_SHIELDED_SPEND_DEPTH));
                }
            }

            if (nValueBalance > 0)
            {
                if (nValueIn > MAX_MONEY - nValueBalance)
                    return DoS(100, error("ConnectInputs() : nValueIn overflow with shielded balance"));
                nValueIn += nValueBalance;
            }
            if (nValueBalance == std::numeric_limits<int64_t>::min())
                return DoS(100, error("ConnectInputs() : nValueBalance is INT64_MIN"));
            int64_t nShieldedAbsorbed = (nValueBalance < 0) ? (-nValueBalance) : 0;

            if (GetValueOut() > MAX_MONEY - nShieldedAbsorbed)
                return DoS(100, error("ConnectInputs() : GetValueOut + nShieldedAbsorbed overflow"));

            // Validated NullStake coinstakes are exempt: the reward enters the
            // shielded pool from block subsidy, not from transparent inputs. The
            // reward amount is validated separately in ConnectBlock() against
            // GetProofOfStakeReward().
            if ((nVersion != SHIELDED_TX_VERSION_NULLSTAKE && nVersion != SHIELDED_TX_VERSION_NULLSTAKE_V2 && nVersion != SHIELDED_TX_VERSION_NULLSTAKE_COLD) || !fCoinStakeExempt)
            {
                if (nValueIn < GetValueOut() + nShieldedAbsorbed)
                    return DoS(100, error("ConnectInputs() : %s shielded value balance failed (in=%" PRId64 " out=%" PRId64 " shielded=%" PRId64 ")",
                                          GetHash().ToString().substr(0,10).c_str(),
                                          nValueIn, GetValueOut(), nShieldedAbsorbed));
            }

            // Node-local: in block context this is a transient refusal (no score, so
            // ConnectBlock does not persist it); a relayed tx still costs the peer.
            if (!CZKContext::IsInitialized())
                return fBlock ? error("ConnectInputs() : ZK context not initialized, cannot validate shielded tx")
                              : DoS(100, error("ConnectInputs() : ZK context not initialized, cannot validate shielded tx"));

            {
                uint256 sighash = GetBindingSigHash();

                // DSP mode flags (default to fully private for v2000)
                bool fHideAmount   = IsDSP() ? DSP_HideAmount(nPrivacyMode)   : true;
                bool fHideSender   = IsDSP() ? DSP_HideSender(nPrivacyMode)   : true;

                int nBlockHeight = pindexBlock ? pindexBlock->nHeight : nBestHeight;

                // Post-fork enforcement: after FCMP fork, reject old tx versions with shielded spends
                if (nBlockHeight >= FORK_HEIGHT_FCMP_VALIDATION && !vShieldedSpend.empty()
                    && nVersion < SHIELDED_TX_VERSION_FCMP)
                {
                    return DoS(100, error("ConnectInputs() : tx version %d with shielded spends rejected after FCMP fork (need version >= %d)",
                                          nVersion, SHIELDED_TX_VERSION_FCMP));
                }

                for (size_t i = 0; i < vShieldedSpend.size(); i++)
                {
                    const CPedersenCommitment& cvSpendValue = vShieldedSpend[i].cv;

                    if (fHideAmount)
                    {
                        if (!VerifyBulletproofRangeProof(cvSpendValue, vShieldedSpend[i].rangeProof))
                            return DoS(100, error("ConnectInputs() : shielded spend %d range proof failed", (int)i));
                    }
                    else
                    {
                        if (!VerifyPedersenCommitment(cvSpendValue,
                                                       vShieldedSpend[i].nPlaintextValue,
                                                       vShieldedSpend[i].vchPlaintextBlind))
                            return DoS(100, error("ConnectInputs() : DSP spend %d commitment opening proof failed", (int)i));
                    }

                    if (vShieldedSpend[i].vchSpendAuthSig.empty() || vShieldedSpend[i].vchRk.empty())
                        return DoS(100, error("ConnectInputs() : shielded spend %d missing spend auth sig or rk", (int)i));

                    if (!VerifySpendAuthSignature(vShieldedSpend[i].vchRk, sighash, vShieldedSpend[i].vchSpendAuthSig))
                        return DoS(100, error("ConnectInputs() : shielded spend %d spend auth sig failed", (int)i));

                    if (fHideSender)
                    {
                        if (vShieldedSpend[i].vchLelantusProof.empty() || vShieldedSpend[i].vAnonSet.empty())
                            return DoS(100, error("ConnectInputs() : shielded spend %d missing mandatory Lelantus proof", (int)i));

                        if ((int)vShieldedSpend[i].vAnonSet.size() < LELANTUS_MIN_SET_SIZE)
                            return DoS(100, error("ConnectInputs() : shielded spend %d anonymity set size %d below minimum %d",
                                                  (int)i, (int)vShieldedSpend[i].vAnonSet.size(), LELANTUS_MIN_SET_SIZE));

                        {
                            {
                                std::string strAnonSetError;
                                if (!CheckShieldedAnonSetChainState(
                                        txdb, vShieldedSpend[i].vAnonSet,
                                        strAnonSetError))
                                    return DoS(100, error("ConnectInputs() : shielded spend %d %s",
                                                          (int)i, strAnonSetError.c_str()));
                            }

                            CAnonymitySet anonSet;
                            anonSet.vCommitments = vShieldedSpend[i].vAnonSet;
                            CLelantusProof proof;
                            proof.vchProof = vShieldedSpend[i].vchLelantusProof;
                            proof.serialNumber = vShieldedSpend[i].lelantusSerial;

                            if (!VerifyLelantusProof(anonSet, proof, vShieldedSpend[i].cv))
                                return DoS(100, error("ConnectInputs() : shielded spend %d Lelantus proof failed", (int)i));
                        }
                    }

                    // FCMP path proofs are unverifiable; such a spend never connects.
                    if (nVersion >= SHIELDED_TX_VERSION_FCMP && nBlockHeight >= FORK_HEIGHT_FCMP_VALIDATION)
                        return DoS(100, error("ConnectInputs() : shielded spend %d FCMP-era membership is unverifiable; the encoding is permanently invalid", (int)i));

                    // Nullifier must be bound to the spent note (no re-spend under
                    // a different nullifier). No coinstake exemption: a NullStake
                    // coinstake spends a real note too, and an exemption keyed on
                    // tx shape is claimable by a coinstake-shaped tx placed at
                    // vtx[>=2] of a proof-of-work block.
                    if (nBlockHeight >= FORK_HEIGHT_NULLIFIER_BINDING)
                    {
                        const CShieldedSpendDescription& sp = vShieldedSpend[i];
                        if (sp.vchNullifierPoint.size() != NULLIFIER_POINT_SIZE ||
                            sp.vchNullifierBindingProof.size() != NULLIFIER_BINDING_PROOF_SIZE)
                            return DoS(100, error("ConnectInputs() : shielded spend %d missing nullifier binding proof (required post-fork)", (int)i));
                        if (sp.nullifier != NullifierTagFromPoint(sp.vchNullifierPoint))
                            return DoS(100, error("ConnectInputs() : shielded spend %d nullifier does not match bound note", (int)i));
                        if (!VerifyNullifierBindingProof(cvSpendValue, sp.vchNullifierPoint, sighash, sp.vchNullifierBindingProof, fBlock ? nBlockHeight : nBlockHeight + 1))
                            return DoS(100, error("ConnectInputs() : shielded spend %d nullifier binding proof failed", (int)i));
                    }
                }
                for (size_t i = 0; i < vShieldedOutput.size(); i++)
                {
                    if (fHideAmount)
                    {
                        if (!VerifyBulletproofRangeProof(vShieldedOutput[i].cv, vShieldedOutput[i].rangeProof))
                            return DoS(100, error("ConnectInputs() : shielded output %d range proof failed", (int)i));
                    }
                    else
                    {
                        if (!VerifyPedersenCommitment(vShieldedOutput[i].cv,
                                                       vShieldedOutput[i].nPlaintextValue,
                                                       vShieldedOutput[i].vchPlaintextBlind))
                            return DoS(100, error("ConnectInputs() : DSP output %d commitment opening proof failed", (int)i));
                    }
                }
                if (!fHideAmount)
                {
                    int64_t nPlainIn = 0, nPlainOut = 0;
                    for (size_t i = 0; i < vShieldedSpend.size(); i++)
                        nPlainIn += vShieldedSpend[i].nPlaintextValue;
                    for (size_t i = 0; i < vShieldedOutput.size(); i++)
                        nPlainOut += vShieldedOutput[i].nPlaintextValue;
                    if (nPlainIn - nPlainOut != nValueBalance)
                        return DoS(100, error("ConnectInputs() : DSP plaintext value balance mismatch"));
                }

                if (bindingSig.IsNull())
                    return DoS(100, error("ConnectInputs() : shielded tx missing mandatory binding signature"));

                {
                    std::vector<CPedersenCommitment> vInCommits, vOutCommits;
                    for (size_t i = 0; i < vShieldedSpend.size(); i++)
                    {
                        const CPedersenCommitment& cvIn = vShieldedSpend[i].cv;
                        vInCommits.push_back(cvIn);
                    }
                    for (size_t i = 0; i < vShieldedOutput.size(); i++)
                    {
                        const CPedersenCommitment& cvOut = vShieldedOutput[i].cv;
                        vOutCommits.push_back(cvOut);
                    }

                    if (!VerifyBindingSignature(vInCommits, vOutCommits, nValueBalance, sighash, bindingSig.bindingSig))
                        return DoS(100, error("ConnectInputs() : shielded binding signature verification failed"));
                }
            }
        };

        if (!fCoinStakeExempt)
        {
            int64_t nEffectiveOut = GetValueOut();
            if (IsShielded() && nValueBalance < 0)
                nEffectiveOut += (-nValueBalance); // shielded value absorbed from transparent

            int64_t nEffectiveIn = nValueIn;
            int64_t nDeclaredPayloadFee = 0;
            if (IsPrivacyVNext())
            {
                int64_t nAbsorbed = 0;
                int64_t nReleased = 0;
                int64_t nDeclaredBalance = 0;
                int64_t nNoteVoteMint = 0;
                bool fFlowLocalFailure = false;
                std::string strFlowError;
                if (!GetPrivacyVNextTransparentFlow(*this, nAbsorbed, nReleased,
                                                    fFlowLocalFailure, strFlowError,
                                                    &nDeclaredPayloadFee,
                                                    &nDeclaredBalance,
                                                    &nNoteVoteMint))
                {
                    if (fFlowLocalFailure)
                    {
                        StartShutdown();
                        return error("ConnectInputs() : local IV5 pool-flow failure for %s: %s",
                                     GetHash().ToString().substr(0,10).c_str(),
                                     strFlowError.c_str());
                    }
                    return DoS(100, error("ConnectInputs() : %s IV5 pool flow rejected: %s",
                                          GetHash().ToString().substr(0,10).c_str(),
                                          strFlowError.c_str()));
                }
                std::string strRetiredError;
                if (!CheckPrivacyVNextUnshieldRetired(nDeclaredBalance,
                                                      nInclusionHeight,
                                                      strRetiredError))
                    return DoS(100, error("ConnectInputs() : %s",
                                          strRetiredError.c_str()));
                if (nAbsorbed > MAX_MONEY - nEffectiveOut)
                    return DoS(100, error("ConnectInputs() : IV5 absorbed value overflow"));
                nEffectiveOut += nAbsorbed;
                if (nReleased > MAX_MONEY - nEffectiveIn)
                    return DoS(100, error("ConnectInputs() : IV5 released value overflow"));
                nEffectiveIn += nReleased;
                // A note finality vote has no transparent input; crediting the epoch entitlement here
                // makes its fee exactly zero.
                if (nNoteVoteMint > MAX_MONEY - nEffectiveIn)
                    return DoS(100, error("ConnectInputs() : IV5 note vote mint overflow"));
                nEffectiveIn += nNoteVoteMint;
            }

            if (nEffectiveIn < nEffectiveOut)
                return DoS(100, error("ConnectInputs() : %s value in < value out", GetHash().ToString().substr(0,10).c_str()));

            // Tally transaction fees
            int64_t nTxFee = nEffectiveIn - nEffectiveOut;
            if (nTxFee < 0)
                return DoS(100, error("ConnectInputs() : %s nTxFee < 0", GetHash().ToString().substr(0,10).c_str()));

            // From the fee-note fork the coinbase allowance drops the declared IV5 fees and the fee
            // note credits them back; the declared fee must therefore be covered by the inputs.
            if (IsPrivacyVNext() &&
                IsIV5FeeNoteActiveAtHeight(nInclusionHeight) &&
                nTxFee < nDeclaredPayloadFee)
                return DoS(100, error("ConnectInputs() : %s declares an IV5 fee of %" PRId64
                                      " but its transparent side pays %" PRId64,
                                      GetHash().ToString().substr(0,10).c_str(),
                                      nDeclaredPayloadFee, nTxFee));

            // enforce transaction fees for every block
            // An IV5 attestation has no transparent side or pool flow, so it pays no fee.
            const bool fAttestationNoFee =
                nTxFee == 0 && IsPrivacyVNextFeeExemptShape(*this);
            const bool fMigrationNoFee =
                !fAttestationNoFee && nTxFee == 0 && IsMigrationShape(*this) &&
                IsFeeExemptMigration(*this, nInclusionHeight, nTxFee, inputs, pindexBlock);
            if (pfFeeExemptMigration)
                *pfFeeExemptMigration = fMigrationNoFee;
            if (nTxFee < GetMinFee() && !fAttestationNoFee && !fMigrationNoFee)
                return fBlock? DoS(100, error("ConnectInputs() : %s not paying required fee=%s, paid=%s", GetHash().ToString().substr(0,10).c_str(), FormatMoney(GetMinFee()).c_str(), FormatMoney(nTxFee).c_str())) : false;

            nFees += nTxFee;
            if (!MoneyRange(nFees))
                return DoS(100, error("ConnectInputs() : nFees out of range"));
        }
    }

    return true;
}

bool CBlock::DisconnectBlock(CTxDB& txdb, CBlockIndex* pindex, bool fWriteNames)
{
    if (pindex && IsCNPayeeActiveAtHeight(pindex->nHeight) &&
        !UndoCNPayeeState(txdb, pindex))
        return error("DisconnectBlock() : public collateral undo unavailable");
    // Name, wallet and UI effects are journaled by best-chain callers and replayed after
    // commit; the argument is kept for source compatibility and never dispatches here.
    (void)fWriteNames;
    std::set<uint256> setDAGSkippedTxs;
    if (pindex && pindex->nHeight >= FORK_HEIGHT_DAG)
    {
        std::string strActiveSetError;
        const TxDBReadStatus status = txdb.ReadDAGSkippedTxsStatus(
            *this, setDAGSkippedTxs, strActiveSetError);
        if (status != TXDB_READ_FOUND)
            return error("DisconnectBlock() : exact connect-time DAG active set is %s%s%s; "
                         "refusing mutable-DAG recomputation (-reindex/resync required)",
                         status == TXDB_READ_NOT_FOUND ? "missing" : "corrupt",
                         strActiveSetError.empty() ? "" : ": ",
                         strActiveSetError.c_str());
    }
    CBlock activeBlock = GetDAGActiveBlock(*this, setDAGSkippedTxs);

    // Decode finality carriers before staging any disconnect mutation, under the schema of
    // the block's own height; a malformed carrier is never read as "no vote".
    std::vector<CFinalityTallyCertificate> vFinalityCerts;
    std::vector<CFinalityVote> vFinalityVotes;
    FinalityEnvelopeDecodeResult certEnvelopeFailure = FINALITY_ENVELOPE_NO_MATCH;
    FinalityEnvelopeDecodeResult voteEnvelopeFailure = FINALITY_ENVELOPE_NO_MATCH;
    if (!ExtractFinalityTallyCertificatesFromBlockForHeight(
            activeBlock, pindex->nHeight, vFinalityCerts,
            &certEnvelopeFailure))
        return error("DisconnectBlock() : invalid finality certificate envelope for height %d (decode=%d)",
                     pindex->nHeight, (int)certEnvelopeFailure);
    if (!ExtractFinalityVotesFromBlockForHeight(
            activeBlock, pindex->nHeight, vFinalityVotes,
            &voteEnvelopeFailure))
        return error("DisconnectBlock() : invalid finality vote envelope for height %d (decode=%d)",
                     pindex->nHeight, (int)voteEnvelopeFailure);
    std::vector<CNoteFinalityVote> vNoteFinalityVotes;
    FinalityEnvelopeDecodeResult noteVoteEnvelopeFailure = FINALITY_ENVELOPE_NO_MATCH;
    if (!ExtractNoteFinalityVotesFromBlockForHeight(
            activeBlock, pindex->nHeight, vNoteFinalityVotes,
            &noteVoteEnvelopeFailure))
        return error("DisconnectBlock() : invalid note finality vote envelope for height %d (decode=%d)",
                     pindex->nHeight, (int)noteVoteEnvelopeFailure);

    // Reverse the pool in the exact order ConnectBlock applied it. A deposit
    // followed by a release is valid forward but underflows if undone in the
    // same order.
    const bool fUndoPrivacyVNextPool =
        pindex && IsBoundaryBActiveAtHeight(pindex->nHeight);
    int64_t nPrivacyVNextPool = 0;
    if (fUndoPrivacyVNextPool &&
        txdb.ReadPrivacyVNextPoolValueStatus(nPrivacyVNextPool) !=
            TXDB_READ_FOUND)
        return error("DisconnectBlock() : missing IV5 pool balance record; "
                     "-reindex/resync required");

    const bool fUndoUtxoHash = pindex && IsMergesetActiveAtHeight(pindex->nHeight);
    MuHash3072 utxoState;
    if (fUndoUtxoHash && txdb.ReadUtxoMuHash(utxoState) != TXDB_READ_FOUND)
        return error("DisconnectBlock() : UTXO hash record missing or unreadable");

    // Disconnect in reverse order
    for (int i = vtx.size()-1; i >= 0; i--)
    {
        if (setDAGSkippedTxs.count(vtx[i].GetHash()))
            continue;
        if (vtx[i].nVersion == ANON_TXN_VERSION)
        {
            std::string strAnonDisconnectError;
            if (!DisconnectLegacyAnonChainState(
                    txdb, vtx[i], pindex->nHeight,
                    strAnonDisconnectError))
                return error("DisconnectBlock() : legacy ANON chain-state rollback failed for %s: %s",
                             vtx[i].GetHash().ToString().substr(0,10).c_str(),
                             strAnonDisconnectError.c_str());
        }
        if (vtx[i].IsPrivacyVNext())
        {
            PrivacyVNextStateEffects effects;
            const PrivacyVNextPayloadValidation validation =
                ExtractPrivacyVNextPayloadEffects(
                    static_cast<uint32_t>(vtx[i].nVersion),
                    vtx[i].privacyVNext.vchPayload, effects);
            if (!validation.IsValid())
            {
                StartShutdown();
                return error("DisconnectBlock() : accepted IV5 payload cannot be decoded: %s; "
                             "local state is inconsistent (-reindex/resync required)",
                             validation.strError.c_str());
            }

            // Exact reverse of the connect order: attestations were written after
            // the spent keys.
            {
                std::string strAttestError;
                if (!DisconnectPrivacyVNextAttestations(txdb, vtx[i], effects,
                                                        strAttestError))
                {
                    StartShutdown();
                    return error("DisconnectBlock() : %s (-reindex/resync required)",
                                 strAttestError.c_str());
                }
            }

            {
                std::string strUndoError;
                switch (DisconnectPrivacyVNextSpentKeys(txdb, vtx[i], effects,
                                                        pindex->nHeight, strUndoError))
                {
                case PRIVACY_VNEXT_UNDO_OK:
                    break;
                case PRIVACY_VNEXT_UNDO_MISMATCH:
                    StartShutdown();
                    return error("DisconnectBlock() : %s (-reindex/resync required)",
                                 strUndoError.c_str());
                case PRIVACY_VNEXT_UNDO_ERASE_FAILED:
                default:
                    return error("DisconnectBlock() : %s", strUndoError.c_str());
                }
            }

            if (fUndoPrivacyVNextPool)
            {
                int64_t nDelta = 0;
                std::string strPoolError;
                if (!GetPrivacyVNextPoolDelta(effects, nDelta, strPoolError) ||
                    !ApplyPrivacyVNextPoolDelta(nPrivacyVNextPool, -nDelta,
                                                strPoolError))
                {
                    StartShutdown();
                    return error("DisconnectBlock() : IV5 pool reversal for %s "
                                 "is inconsistent (-reindex/resync required)",
                                 vtx[i].GetHash().ToString().substr(0,10).c_str());
                }
            }
        }
        if (fUndoUtxoHash)
        {
            std::vector<CTxOut> vSpentOuts;
            if (!GetSpentOutputs(vtx[i], NULL, &txdb, vSpentOuts))
                return error("DisconnectBlock() : UTXO hash inputs unreadable");
            ApplyTxToUtxoMuHash(utxoState, vtx[i], vSpentOuts, false);
        }
        if (!vtx[i].DisconnectInputs(txdb))
            return false;
    }

    // Undo merged txs after the block's own, in reverse.
    if (pindex && IsMergesetActiveAtHeight(pindex->nHeight))
    {
        const uint256 hashThis = pindex->GetBlockHash();
        CMergesetAcceptRecord rec;
        if (!txdb.ReadMergesetAccept(hashThis, rec))
            return error("DisconnectBlock() : mergeset acceptance record missing "
                         "(-reindex/resync required)");
        std::vector<CTransaction> vMergedTxs;
        if (!ReadMergesetAcceptedTxs(rec, vMergedTxs))
            return error("DisconnectBlock() : a merged tx's carrying block is unreadable");
        for (size_t i = rec.vAccepted.size(); i-- > 0; )
        {
            CTransaction txMerged = vMergedTxs[i];
            if (txMerged.IsPrivacyVNext())
            {
                PrivacyVNextStateEffects effects;
                std::string strUndoError;
                int64_t nDelta = 0;
                if (!ExtractPrivacyVNextPayloadEffects(static_cast<uint32_t>(txMerged.nVersion),
                                                       txMerged.privacyVNext.vchPayload,
                                                       effects).IsValid() ||
                    !DisconnectPrivacyVNextAttestations(txdb, txMerged, effects, strUndoError) ||
                    DisconnectPrivacyVNextSpentKeys(txdb, txMerged, effects, pindex->nHeight,
                                                    strUndoError) != PRIVACY_VNEXT_UNDO_OK ||
                    (fUndoPrivacyVNextPool &&
                     (!GetPrivacyVNextPoolDelta(effects, nDelta, strUndoError) ||
                      !ApplyPrivacyVNextPoolDelta(nPrivacyVNextPool, -nDelta, strUndoError))))
                {
                    StartShutdown();
                    return error("DisconnectBlock() : merged IV5 tx %s undo failed: %s "
                                 "(-reindex/resync required)",
                                 rec.vAccepted[i].second.ToString().substr(0, 20).c_str(),
                                 strUndoError.c_str());
                }
            }
            std::vector<CTxOut> vSpentOuts;
            if (!GetSpentOutputs(txMerged, NULL, &txdb, vSpentOuts))
                return error("DisconnectBlock() : UTXO hash inputs unreadable");
            ApplyTxToUtxoMuHash(utxoState, txMerged, vSpentOuts, false);
            if (!txMerged.DisconnectInputs(txdb) ||
                !txdb.EraseTxAccept(rec.vAccepted[i].second))
                return error("DisconnectBlock() : could not undo merged tx %s",
                             rec.vAccepted[i].second.ToString().substr(0, 20).c_str());
        }
        for (const uint256& hashMerged : rec.vMergedBlocks)
        {
            uint256 hashMergedBy;
            if (txdb.ReadDAGMergedBy(hashMerged, hashMergedBy) && hashMergedBy == hashThis &&
                !txdb.EraseDAGMergedBy(hashMerged))
                return error("DisconnectBlock() : could not erase merged-by record");
        }
        if (!txdb.WriteUtxoMuHash(utxoState))
            return error("DisconnectBlock() : UTXO hash write failed");
        // Kept for the wallet's post-commit disconnect.
    }

    if (fUndoPrivacyVNextPool &&
        !txdb.WritePrivacyVNextPoolValue(nPrivacyVNextPool))
        return error("DisconnectBlock() : IV5 pool balance write failed");

    if (pindex->nHeight >= FORK_HEIGHT_DAG)
    {
        if (!vFinalityCerts.empty() &&
            !g_finalityTracker.DisconnectBlockTallyCertificates(txdb, pindex->GetBlockHash(), vFinalityCerts))
            return error("DisconnectBlock() : DisconnectBlockTallyCertificates failed");

        std::vector<CFinalityTallyShare> vFinalityShares = ExtractFinalityTallySharesFromBlock(activeBlock);
        if (!vFinalityShares.empty() &&
            !g_finalityTracker.DisconnectBlockTallyShares(txdb, pindex->GetBlockHash(), vFinalityShares))
            return error("DisconnectBlock() : DisconnectBlockTallyShares failed");

        if (!vFinalityVotes.empty() &&
            !g_finalityTracker.DisconnectBlockVotes(txdb, pindex->GetBlockHash(), vFinalityVotes))
            return error("DisconnectBlock() : DisconnectBlockVotes failed");

        if (!vNoteFinalityVotes.empty() &&
            !g_finalityTracker.DisconnectBlockNoteVotes(txdb, pindex->GetBlockHash(), vNoteFinalityVotes))
            return error("DisconnectBlock() : DisconnectBlockNoteVotes failed");

        g_finalityTracker.ReturnCarriedEquivocationEvidence(pindex->GetBlockHash(), pindex->nHeight);
    }

    if (pindex->nHeight >= FORK_HEIGHT_SHIELDED)
    {
        bool fV3ShieldedPersistence = false;
        std::string strIndexModeError;
        if (!txdb.ResolveShieldedCommitmentIndexV3Mode(
                pindex->nHeight, FORK_HEIGHT_EPOCH_STATE_V3,
                fV3ShieldedPersistence, strIndexModeError))
            return error("DisconnectBlock() : %s; -reindex/resync required",
                         strIndexModeError.c_str());

        int64_t nShieldedPool = 0;
        if (!txdb.ReadShieldedPoolValue(nShieldedPool))
            return error("DisconnectBlock() : missing shielded pool value");
        // Reverse the exact state-transition order used by ConnectBlock.  A
        // deposit followed by a withdrawal can be valid in forward order but
        // underflow if its deltas are undone in that same order.
        for (std::vector<CTransaction>::const_reverse_iterator txIt =
                 activeBlock.vtx.rbegin();
             txIt != activeBlock.vtx.rend(); ++txIt)
        {
            const CTransaction& tx = *txIt;
            if (!tx.IsShielded())
                continue;

            for (const CShieldedSpendDescription& spend : tx.vShieldedSpend)
            {
                if (!txdb.EraseShieldedNullifier(spend.nullifier))
                    return error("DisconnectBlock() : EraseShieldedNullifier failed");
            }

            if (tx.nValueBalance == std::numeric_limits<int64_t>::min() ||
                (tx.nValueBalance > 0 &&
                 nShieldedPool > MAX_MONEY - tx.nValueBalance) ||
                (tx.nValueBalance < 0 &&
                 nShieldedPool < -tx.nValueBalance))
                return error("DisconnectBlock() : shielded pool reversal overflow");
            nShieldedPool += tx.nValueBalance; // reverse the subtraction done in ConnectBlock
        }
        if (!MoneyRange(nShieldedPool) || !txdb.WriteShieldedPoolValue(nShieldedPool))
            return error("DisconnectBlock() : WriteShieldedPoolValue failed");

        CIncrementalMerkleTree currentTree;
        if (!txdb.ReadShieldedTree(currentTree))
            return error("DisconnectBlock() : missing current shielded tree");
        uint256 currentRoot = currentTree.Root();
        if (fV3ShieldedPersistence)
        {
            int nCurrentRootHeight = -1;
            if (txdb.ReadShieldedAnchorStatus(currentRoot) !=
                    TXDB_READ_FOUND ||
                txdb.ReadShieldedAnchorHeightStatus(
                    currentRoot, nCurrentRootHeight) != TXDB_READ_FOUND ||
                nCurrentRootHeight < FORK_HEIGHT_SHIELDED ||
                nCurrentRootHeight > pindex->nHeight)
                return error("DisconnectBlock() : current V3 shielded anchor pair missing/corrupt; -reindex/resync required");

            // A block with no outputs repeats its predecessor's root.  Keep
            // that still-live anchor and its original height; only remove a
            // root which first appeared in the block being disconnected.
            if (nCurrentRootHeight == pindex->nHeight &&
                (!txdb.EraseShieldedAnchor(currentRoot) ||
                 !txdb.EraseShieldedAnchorHeight(currentRoot)))
                return error("DisconnectBlock() : failed to erase V3 shielded anchor pair");
        }
        else if (!txdb.EraseShieldedAnchor(currentRoot))
        {
            return error("DisconnectBlock() : EraseShieldedAnchor failed");
        }

        CIncrementalMerkleTree prevTree;
        if (!txdb.ReadShieldedTreeAtBlock(pindex->GetBlockHash(), prevTree))
            return error("DisconnectBlock() : missing predecessor shielded-tree snapshot");
        if (!txdb.WriteShieldedTree(prevTree))
            return error("DisconnectBlock() : WriteShieldedTree failed");
        if (!txdb.EraseShieldedTreeAtBlock(pindex->GetBlockHash()))
            return error("DisconnectBlock() : EraseShieldedTreeAtBlock failed");
        if (fV3ShieldedPersistence &&
            pindex->nHeight != FORK_HEIGHT_SHIELDED)
        {
            const uint256 prevRoot = prevTree.Root();
            int nPrevRootHeight = -1;
            if (txdb.ReadShieldedAnchorStatus(prevRoot) !=
                    TXDB_READ_FOUND ||
                txdb.ReadShieldedAnchorHeightStatus(
                    prevRoot, nPrevRootHeight) != TXDB_READ_FOUND ||
                nPrevRootHeight < FORK_HEIGHT_SHIELDED ||
                nPrevRootHeight > pindex->nHeight - 1)
                return error("DisconnectBlock() : predecessor V3 shielded anchor pair missing/corrupt; -reindex/resync required");
        }

        // Erase the per-leaf records for leaves this block
        // added before shrinking the count. Missing records are corruption, not
        // a reason to reconstruct a partial commitment set.
        {
            uint64_t nOldCommitCount = 0;
            if (!txdb.ReadShieldedCommitmentCount(nOldCommitCount) ||
                nOldCommitCount < prevTree.Size() ||
                (fV3ShieldedPersistence &&
                 nOldCommitCount != currentTree.Size()))
                return error("DisconnectBlock() : corrupt shielded commitment count");
            for (uint64_t ci = nOldCommitCount;
                 ci-- > prevTree.Size(); )
            {
                CPedersenCommitment staleCommit;
                if (!txdb.ReadShieldedCommitment(ci, staleCommit))
                    return error("DisconnectBlock() : missing shielded commitment during rollback");
                std::string strIndexError;
                if (fV3ShieldedPersistence)
                {
                    if (!txdb.PopShieldedCommitmentIndexV3(
                            ci, staleCommit, strIndexError))
                        return error("DisconnectBlock() : V3 shielded reverse-index rollback failed at %" PRIu64 ": %s",
                                     ci, strIndexError.c_str());
                }
                else if (!txdb.EraseShieldedCommitmentIndex(
                             staleCommit.vchCommitment))
                {
                    return error("DisconnectBlock() : legacy shielded reverse-index erase failed");
                }
                if (
                    !txdb.EraseShieldedCommitmentHeight(ci) ||
                    !txdb.EraseShieldedCommitment(ci))
                    return error("DisconnectBlock() : incomplete shielded commitment rollback");
            }

            if (!txdb.WriteShieldedCommitmentCount(prevTree.Size()))
                return error("DisconnectBlock() : WriteShieldedCommitmentCount failed");
        }

        if (pindex->nHeight >= FORK_HEIGHT_FCMP &&
            pindex->nHeight < FORK_HEIGHT_EPOCH_ROOT_FCMP)
        {
            CCurveTree restoredCurveTree;
            if (txdb.ReadCurveTreeAtBlock(pindex->GetBlockHash(), restoredCurveTree))
            {
                if (!txdb.WriteCurveTree(restoredCurveTree))
                    return error("DisconnectBlock() : WriteCurveTree failed");
            }
            else
            {
                return error("DisconnectBlock() : missing predecessor curve-tree snapshot; "
                             "-reindex/resync required");
            }
            if (!txdb.EraseCurveTreeAtBlock(pindex->GetBlockHash()))
                return error("DisconnectBlock() : EraseCurveTreeAtBlock failed");
        }
    }

    // Update block index on disk without changing it in memory.
    // The memory index structure will be changed after the db commits.
    if (pindex->pprev)
    {
        CDiskBlockIndex blockindexPrev(pindex->pprev);
        blockindexPrev.hashNext = 0;
        if (!txdb.WriteBlockIndex(blockindexPrev))
            return error("DisconnectBlock() : WriteBlockIndex failed");
    }

    return true;
}

bool static BuildAddrIndex(const CScript &script, std::vector<uint160>& addrIds)
{
    CScript::const_iterator pc = script.begin();
    CScript::const_iterator pend = script.end();
    std::vector<unsigned char> data;
    opcodetype opcode;
    bool fHaveData = false;
    while (pc < pend) {
        script.GetOp(pc, opcode, data);
        if (0 <= opcode && opcode <= OP_PUSHDATA4 && data.size() >= 8) { // data element
            uint160 addrid = 0;
            if (data.size() <= 20) {
                memcpy(&addrid, &data[0], data.size());
            } else {
                addrid = Hash160(data);
            }
            addrIds.push_back(addrid);
            fHaveData = true;
        }
    }
    if (!fHaveData) {
        uint160 addrid = Hash160(script);
	addrIds.push_back(addrid);
        return true;
    }
    else
    {
	if(addrIds.size() > 0)
	    return true;
	else
  	    return false;
    }
}

bool FindTransactionsByDestination(const CTxDestination &dest, std::vector<uint256> &vtxhash) {
    uint160 addrid = 0;
    const CKeyID *pkeyid = boost::get<CKeyID>(&dest);
    if (pkeyid)
        addrid = static_cast<uint160>(*pkeyid);
    if (!addrid) {
        const CScriptID *pscriptid = boost::get<CScriptID>(&dest);
        if (pscriptid)
            addrid = static_cast<uint160>(*pscriptid);
    }
    if (!addrid)
    {
        printf("FindTransactionsByDestination(): Couldn't parse dest into addrid\n");
        return false;
    }

    LOCK(cs_main);
    CTxDB txdb("r");
    if(!txdb.ReadAddrIndex(addrid, vtxhash))
    {
	printf("FindTransactionsByDestination(): txdb.ReadAddrIndex failed\n");
	return false;
    }
    return true;
}

void CBlock::RebuildAddressIndex(CTxDB& txdb)
{
    for (CTransaction& tx : vtx)
    {
        uint256 hashTx = tx.GetHash();
	// inputs
	if(!tx.IsCoinBase())
	{
            MapPrevTx mapInputs;
	    map<uint256, CTxIndex> mapQueuedChangesT;
	    bool fInvalid;
            if (!tx.FetchInputs(txdb, mapQueuedChangesT, true, false, mapInputs, fInvalid))
                return;

	    MapPrevTx::const_iterator mi;
	    for(MapPrevTx::const_iterator mi = mapInputs.begin(); mi != mapInputs.end(); ++mi)
	    {
		    for (const CTxOut &atxout : (*mi).second.second.vout)
		    {
			std::vector<uint160> addrIds;
			if(BuildAddrIndex(atxout.scriptPubKey, addrIds))
			{
                    for (uint160 addrId : addrIds)
		            {
			            if(!txdb.WriteAddrIndex(addrId, hashTx))
				            printf("RebuildAddressIndex(): txins WriteAddrIndex failed addrId: %s txhash: %s\n", addrId.ToString().c_str(), hashTx.ToString().c_str());
                    }
			}
		    }
	    }

        }
	// outputs
	for (const CTxOut &atxout : tx.vout) {
	    std::vector<uint160> addrIds;
        if(BuildAddrIndex(atxout.scriptPubKey, addrIds))
	    {
		for (uint160 addrId : addrIds)
		{
		    if(!txdb.WriteAddrIndex(addrId, hashTx))
		        printf("RebuildAddressIndex(): txouts WriteAddrIndex failed addrId: %s txhash: %s\n", addrId.ToString().c_str(), hashTx.ToString().c_str());
        }
	    }
	}
    }
}

static int64_t nTimeVerify = 0;
static int64_t nTimeConnect = 0;
static int64_t nTimeIndex = 0;
static int64_t nTimeCallbacks = 0;
static int64_t nTimeTotal = 0;

static bool ComputeShieldedGenesisCommitment(int nSeed,
                                             CPedersenCommitment& commitmentOut)
{
    CHashWriter ssBlind(SER_GETHASH, 0);
    ssBlind << std::string("Innova_Genesis_Seed_");
    ssBlind << nSeed;
    uint256 blindHash = ssBlind.GetHash();
    std::vector<unsigned char> vchBlind(blindHash.begin(),
                                         blindHash.begin() + 32);
    return CreateBlindCommitment(vchBlind, commitmentOut);
}

bool ValidateAndMigrateShieldedGenesisCommitmentIndexes(
    CTxDB& txdb, std::string& strError)
{
    strError.clear();
    if (!pindexBest || pindexBest->nHeight < FORK_HEIGHT_SHIELDED)
        return true;

    if (!txdb.TxnBegin())
    {
        strError = "could not begin genesis commitment-index migration transaction";
        return false;
    }

    uint64_t nCommitmentCount = 0;
    if (!txdb.ReadShieldedCommitmentCount(nCommitmentCount) ||
        nCommitmentCount < (uint64_t)LELANTUS_GENESIS_SEED_COUNT)
    {
        txdb.TxnAbort();
        strError = "missing or truncated shielded commitment count";
        return false;
    }

    unsigned int nFilled = 0;
    for (int i = 0; i < LELANTUS_GENESIS_SEED_COUNT; ++i)
    {
        CPedersenCommitment expectedCommitment;
        if (!ComputeShieldedGenesisCommitment(i, expectedCommitment))
        {
            txdb.TxnAbort();
            strError = strprintf("could not recompute deterministic genesis commitment %d", i);
            return false;
        }

        CPedersenCommitment storedCommitment;
        if (!txdb.ReadShieldedCommitment((uint64_t)i, storedCommitment))
        {
            txdb.TxnAbort();
            strError = strprintf("genesis commitment value %d is missing or unreadable", i);
            return false;
        }
        if (storedCommitment.vchCommitment !=
            expectedCommitment.vchCommitment)
        {
            txdb.TxnAbort();
            strError = strprintf("genesis commitment value %d is not canonical", i);
            return false;
        }

        if (txdb.HasShieldedCommitmentIndex(
                expectedCommitment.vchCommitment))
        {
            uint64_t nStoredIndex = 0;
            if (!txdb.ReadShieldedCommitmentIndex(
                    expectedCommitment.vchCommitment, nStoredIndex) ||
                nStoredIndex != (uint64_t)i)
            {
                txdb.TxnAbort();
                strError = strprintf("genesis commitment reverse index %d is unreadable or conflicting", i);
                return false;
            }
        }
        else
        {
            if (!txdb.WriteShieldedCommitmentIndex(
                    expectedCommitment.vchCommitment, (uint64_t)i))
            {
                txdb.TxnAbort();
                strError = strprintf("could not backfill genesis commitment reverse index %d", i);
                return false;
            }
            ++nFilled;
        }

        if (txdb.HasShieldedCommitmentHeight((uint64_t)i))
        {
            int nStoredHeight = -1;
            if (!txdb.ReadShieldedCommitmentHeight((uint64_t)i,
                                                   nStoredHeight) ||
                nStoredHeight != FORK_HEIGHT_SHIELDED)
            {
                txdb.TxnAbort();
                strError = strprintf("genesis commitment height %d is unreadable or conflicting", i);
                return false;
            }
        }
        else
        {
            if (!txdb.WriteShieldedCommitmentHeight(
                    (uint64_t)i, FORK_HEIGHT_SHIELDED))
            {
                txdb.TxnAbort();
                strError = strprintf("could not backfill genesis commitment height %d", i);
                return false;
            }
            ++nFilled;
        }
    }

    if (!txdb.TxnCommit())
    {
        strError = "could not commit genesis commitment-index migration";
        return false;
    }

    if (nFilled > 0)
        printf("Shielded: atomically backfilled %u deterministic genesis index records\n",
               nFilled);
    return true;
}

// Seed deterministic unspendable commitments at fork height for Lelantus anonymity set.
// Each seed: blind_i = SHA256("Innova_Genesis_Seed_" || i), cv_i = blind_i * G (zero value),
// cmu_i = SHA256("Innova_Genesis_Seed_CMU_" || i). Unspendable: no spending key, no nullifier derivation.
bool SeedGenesisCommitments(CTxDB& txdb,
                            CIncrementalMerkleTree& shieldedTree,
                            CCurveTree* pCurveTree,
                            bool fV3ShieldedPersistence)
{
    for (int i = 0; i < LELANTUS_GENESIS_SEED_COUNT; i++)
    {
        CPedersenCommitment cv;
        if (!ComputeShieldedGenesisCommitment(i, cv))
            return error("SeedGenesisCommitments() : CreateBlindCommitment failed for seed %d", i);

        // Deterministic note commitment (Merkle leaf)
        CHashWriter ssCmu(SER_GETHASH, 0);
        ssCmu << std::string("Innova_Genesis_Seed_CMU_");
        ssCmu << i;
        uint256 cmu = ssCmu.GetHash();

        // Append to Merkle tree and write to commitment DB
        if (!shieldedTree.Append(cmu))
            return error("SeedGenesisCommitments() : Merkle append failed for seed %d", i);
        uint64_t nCommitIdx = shieldedTree.Size() - 1;
        if (nCommitIdx != (uint64_t)i)
            return error("SeedGenesisCommitments() : unexpected seed index %" PRIu64 " for seed %d",
                         nCommitIdx, i);
        if (!txdb.WriteShieldedCommitment(nCommitIdx, cv))
            return error("SeedGenesisCommitments() : WriteShieldedCommitment failed for seed %d", i);
        if (fV3ShieldedPersistence)
        {
            std::string strIndexError;
            if (!txdb.PushShieldedCommitmentIndexV3(
                    nCommitIdx, cv, strIndexError))
                return error("SeedGenesisCommitments() : V3 reverse-index push failed for seed %d: %s",
                             i, strIndexError.c_str());
        }
        else if (!txdb.WriteShieldedCommitmentIndex(
                     cv.vchCommitment, nCommitIdx))
        {
            return error("SeedGenesisCommitments() : WriteShieldedCommitmentIndex failed for seed %d", i);
        }
        if (!txdb.WriteShieldedCommitmentHeight(nCommitIdx, FORK_HEIGHT_SHIELDED))
            return error("SeedGenesisCommitments() : WriteShieldedCommitmentHeight failed for seed %d", i);

        if (pCurveTree && !pCurveTree->InsertLeaf(cv))
            return error("SeedGenesisCommitments() : curve-tree insertion failed for seed %d", i);
    }

    if (fDebug)
        printf("SeedGenesisCommitments() : seeded %d genesis commitments for Lelantus anonymity set\n",
               LELANTUS_GENESIS_SEED_COUNT);
    return true;
}


static const uint32_t CN_REGISTRATION_MAGIC = 0x524e4349; // ICNR

uint256 CNRegistrationHash(const CCNRegistration& registration)
{
    CHashWriter hash(SER_GETHASH, 0);
    hash << CN_REGISTRATION_MAGIC << registration.collateral << registration.pubkey << registration.version
         << registration.inputsHash << registration.sequence;
    return hash.GetHash();
}

uint256 CNRegistrationInputsHash(const CTransaction& tx)
{
    CHashWriter hash(SER_GETHASH, 0);
    hash << CN_REGISTRATION_MAGIC << uint64_t(tx.vin.size());
    for (const CTxIn& in : tx.vin) hash << in.prevout;
    return hash.GetHash();
}

CScript CNRegistrationScript(const CCNRegistration& registration)
{
    CDataStream data(SER_NETWORK, 0);
    data << CN_REGISTRATION_MAGIC << registration;
    return CScript() << OP_RETURN << std::vector<unsigned char>(data.begin(), data.end());
}

CNRegistrationDecode DecodeCNRegistration(const CScript& script, CCNRegistration& registration)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!script.GetOp(pc, opcode) || opcode != OP_RETURN ||
        !script.GetOp(pc, opcode, data) || data.size() < 4 ||
        data[0] != 'I' || data[1] != 'C' || data[2] != 'N' || data[3] != 'R')
        return CN_REG_NONE;
    if (pc != script.end() || data.size() > 213) return CN_REG_INVALID;
    try
    {
        CDataStream bytes(data, SER_NETWORK, 0);
        uint32_t magic;
        std::vector<unsigned char> pubkey;
        bytes >> magic >> registration.version >> registration.collateral >> pubkey
              >> registration.inputsHash >> registration.sequence >> registration.signature;
        registration.pubkey = CPubKey(pubkey);
        if (!bytes.empty() || registration.version != 2 || registration.sequence == 0 ||
            registration.collateral.IsNull() || !registration.pubkey.IsFullyValid() ||
            registration.signature.size() != 65 || registration.signature[0] < 27 ||
            registration.signature[0] > 34 || script != CNRegistrationScript(registration))
            return CN_REG_INVALID;
    }
    catch (const std::exception&) { return CN_REG_INVALID; }
    return CN_REG_VALID;
}

bool VerifyCNRegistration(const CCNRegistration& registration, const CScript& collateralScript,
                          const CTransaction& tx)
{
    CTxDestination dest;
    // The collateral owner authorizes these exact funding outpoints.
    if (registration.version != 2 || registration.sequence == 0 || tx.vin.empty() ||
        registration.inputsHash != CNRegistrationInputsHash(tx) || !registration.pubkey.IsFullyValid() ||
        registration.signature.size() != 65 || registration.signature[0] < 27 ||
        registration.signature[0] > 34 || !ExtractDestination(collateralScript, dest)) return false;
    const CKeyID* key = boost::get<CKeyID>(&dest);
    CPubKey recovered;
    return key && recovered.RecoverCompact(CNRegistrationHash(registration), registration.signature) &&
           recovered.GetID() == *key;
}

bool CheckCNRegistrationTx(const CCNPayeeState& state, const CTransaction& tx)
{
    if (tx.IsShielded() || tx.nVersion == ANON_TXN_VERSION) return true;
    std::map<COutPoint, uint64_t> sequences;
    for (const CTxOut& out : tx.vout)
    {
        CCNRegistration registration;
        const CNRegistrationDecode decoded = DecodeCNRegistration(out.scriptPubKey, registration);
        if (decoded == CN_REG_NONE) continue;
        if (decoded != CN_REG_VALID || out.nValue != 0 || tx.IsCoinBase() || tx.IsCoinStake()) return false;
        const auto coin = state.coins.find(registration.collateral);
        if (coin == state.coins.end() ||
            !VerifyCNRegistration(registration, coin->second.script, tx)) return false;
        const auto previous = sequences.find(registration.collateral);
        const uint64_t sequence = previous == sequences.end() ? coin->second.sequence : previous->second;
        if (registration.sequence <= sequence) return false;
        sequences[registration.collateral] = registration.sequence;
        for (const CTxIn& in : tx.vin)
            if (in.prevout == registration.collateral) return false;
    }
    return true;
}

static void RememberCNPayeeCoin(const CCNPayeeState& state, const COutPoint& out,
                                 CCNPayeeUndo* undo)
{
    if (!undo || undo->previous.count(out)) return;
    CNPayeeCoins::const_iterator it = state.coins.find(out);
    undo->previous[out] = it == state.coins.end()
        ? CCNPayeeCoin() : it->second;
}

static uint256 CNDigestToUint256(const PrivacyVNextDigest& digest)
{
    uint256 value;
    memcpy(value.begin(), digest.data(), digest.size());
    return value;
}

static PrivacyVNextDigest CNUint256ToDigest(const uint256& value)
{
    PrivacyVNextDigest digest;
    memcpy(digest.data(), value.begin(), digest.size());
    return digest;
}

uint256 CNShieldedRegistrationContext(const CKeyID& key)
{
    uint256 context;
    unsigned char* bytes = context.begin();
    std::memcpy(bytes, "ICNS", 4);
    bytes[4] = 1;
    bytes[5] = 0;
    std::copy(key.begin(), key.end(), bytes + 6);
    return context;
}

bool DecodeCNShieldedRegistrationContext(const uint256& context, CKeyID& key)
{
    const unsigned char* bytes = context.begin();
    if (std::memcmp(bytes, "ICNS", 4) != 0 || bytes[4] != 1 || bytes[5] != 0)
        return false;
    for (size_t i = 26; i < 32; ++i)
        if (bytes[i] != 0) return false;
    uint160 id;
    std::copy(bytes + 6, bytes + 26, id.begin());
    key = CKeyID(id);
    return true;
}

static const char CN_PAYOUT_MAGIC[4] = { 'I', 'C', 'N', 'P' };

std::vector<unsigned char> CCNPayoutCapsule::Encode() const
{
    std::vector<unsigned char> out(CN_PAYOUT_MAGIC, CN_PAYOUT_MAGIC + 4);
    out.push_back(CN_PAYOUT_CAPSULE_VERSION);
    out.push_back(nNetwork);
    out.push_back(nAddressType);
    out.push_back(nKind);
    out.insert(out.end(), id.begin(), id.end());
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), owner.begin(), owner.end());
    out.insert(out.end(), noteEphemeral.begin(), noteEphemeral.end());
    out.insert(out.end(), tweakEphemeral.begin(), tweakEphemeral.end());
    out.insert(out.end(), vchCiphertext.begin(), vchCiphertext.end());
    return out;
}

CScript CNPayoutCapsuleScript(const std::vector<unsigned char>& capsule)
{
    return CScript() << OP_RETURN << capsule;
}

CNPayoutDecode ReadCNPayoutCapsuleScript(const CScript& script, std::vector<unsigned char>& capsule)
{
    capsule.clear();
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!script.GetOp(pc, opcode) || opcode != OP_RETURN ||
        !script.GetOp(pc, opcode, data) || data.size() < 4 ||
        memcmp(&data[0], CN_PAYOUT_MAGIC, 4) != 0)
        return CN_PAYOUT_NONE;
    if (pc != script.end() || data.size() != CN_PAYOUT_CAPSULE_BYTES ||
        script.size() != CN_PAYOUT_CAPSULE_SCRIPT_BYTES || script != CNPayoutCapsuleScript(data))
        return CN_PAYOUT_INVALID;
    capsule.swap(data);
    return CN_PAYOUT_VALID;
}

// 1 a canonical prime-order non-identity point, 0 not, -1 local failure.
static int CheckCNPayoutPoint(const PrivacyVNextDigest& point)
{
    PrivacyVNextDigest identity;
    identity.fill(0);
    identity[0] = 1;
    if (point == identity) return 0;
    std::vector<PrivacyVNextCombineTerm> terms(1);
    terms[0].nSource = PRIVACY_VNEXT_TERM_SUPPLIED;
    terms[0].scalar.fill(0);
    terms[0].scalar[0] = 1;
    terms[0].point = point;
    PrivacyVNextDigest out;
    std::string error;
    bool fLocalFailure = false;
    if (!CombinePrivacyVNextPoints(terms, out, error, &fLocalFailure))
        return fLocalFailure ? -1 : 0;
    return out == point ? 1 : 0;
}

CNPayoutDecode DecodeCNPayoutCapsule(const std::vector<unsigned char>& bytes, CCNPayoutCapsule& capsule)
{
    capsule = CCNPayoutCapsule();
    if (bytes.size() != CN_PAYOUT_CAPSULE_BYTES || memcmp(&bytes[0], CN_PAYOUT_MAGIC, 4) != 0)
        return CN_PAYOUT_INVALID;
    if (bytes[4] != CN_PAYOUT_CAPSULE_VERSION || bytes[5] != PrivacyVNextLocalNetworkId() ||
        bytes[6] != 0 || bytes[7] > CN_PAYOUT_KIND_VISIBLE)
        return CN_PAYOUT_INVALID;
    capsule.nNetwork = bytes[5];
    capsule.nAddressType = bytes[6];
    capsule.nKind = bytes[7];
    size_t pos = 8;
    memcpy(capsule.id.begin(), &bytes[pos], 32); pos += 32;
    memcpy(capsule.nonce.begin(), &bytes[pos], 32); pos += 32;
    memcpy(capsule.owner.data(), &bytes[pos], 32); pos += 32;
    memcpy(capsule.noteEphemeral.data(), &bytes[pos], 32); pos += 32;
    memcpy(capsule.tweakEphemeral.data(), &bytes[pos], 32); pos += 32;
    capsule.vchCiphertext.assign(bytes.begin() + pos, bytes.end());
    if (capsule.id == 0 || capsule.nonce == 0 ||
        capsule.vchCiphertext.size() != CN_PAYOUT_CIPHERTEXT_BYTES ||
        capsule.vchCiphertext[0] != 1 || capsule.noteEphemeral == capsule.tweakEphemeral)
        return CN_PAYOUT_INVALID;
    const PrivacyVNextDigest* points[3] = { &capsule.owner, &capsule.noteEphemeral, &capsule.tweakEphemeral };
    for (const PrivacyVNextDigest* point : points)
    {
        const int checked = CheckCNPayoutPoint(*point);
        if (checked < 0) return CN_PAYOUT_LOCAL_FAILURE;
        if (checked == 0) return CN_PAYOUT_INVALID;
    }
    return CN_PAYOUT_VALID;
}

uint256 CNPayoutDescriptor(const std::vector<unsigned char>& capsule)
{
    static const char domain[] = "Innova/ICNS/Payout/v2";
    CHashWriter hash(SER_GETHASH, 0);
    hash.write(domain, sizeof(domain) - 1);
    hash << GetGenesisBlockHash();
    if (!capsule.empty()) hash.write((const char*)&capsule[0], capsule.size());
    return hash.GetHash();
}

uint256 CNPayoutTemplateContext(const CCNPayoutCapsule& capsule)
{
    static const char domain[] = "Innova/CNPayout/Capsule/v1";
    CHashWriter hash(SER_GETHASH, 0);
    hash.write(domain, sizeof(domain) - 1);
    hash << GetGenesisBlockHash() << capsule.nNetwork << capsule.nKind << capsule.id << capsule.nonce;
    return hash.GetHash();
}

uint256 CNPayoutVisibleId(const COutPoint& collateral)
{
    static const char domain[] = "Innova/CNPayout/Visible/v1";
    CHashWriter hash(SER_GETHASH, 0);
    hash.write(domain, sizeof(domain) - 1);
    hash << GetGenesisBlockHash() << collateral.hash << (uint32_t)collateral.n;
    return hash.GetHash();
}

const CCNPayoutPublication* FindCNPayoutPublication(const CCNPayeeState& state,
                                                    const uint256& descriptor, int nHeight)
{
    const auto it = state.publications.find(descriptor);
    if (it == state.publications.end() || it->second.height >= nHeight ||
        nHeight - it->second.height > CN_PAYOUT_PUBLICATION_LIFETIME)
        return NULL;
    return &it->second;
}

static const unsigned char CN_PAYOUT_ATTESTATION_TAG[4] = { 'I', 'C', 'A', 1 };

uint256 CNPayoutAttestationContext(const uint256& descriptor)
{
    uint256 context = descriptor;
    std::memcpy(context.begin(), CN_PAYOUT_ATTESTATION_TAG, 4);
    return context;
}

bool IsCNPayoutAttestationContext(const uint256& context)
{
    return std::memcmp(context.begin(), CN_PAYOUT_ATTESTATION_TAG, 4) == 0;
}

// Tagged contexts share the descriptor's high 28 bytes, so matches are adjacent in the map.
const CCNPayoutPublication* FindCNPayoutPublicationByContext(const CCNPayeeState& state,
                                                             const uint256& context, int nHeight,
                                                             bool* pfKnown, uint256* pDescriptor,
                                                             int* pnLive)
{
    if (pfKnown) *pfKnown = false;
    if (pnLive) *pnLive = 0;
    if (!IsCNPayoutAttestationContext(context)) return NULL;
    uint256 low = context;
    std::memset(low.begin(), 0, 4);
    const CCNPayoutPublication* found = NULL;
    int nLive = 0;
    for (auto it = state.publications.lower_bound(low); it != state.publications.end(); ++it)
    {
        if (std::memcmp(it->first.begin() + 4, context.begin() + 4, 28) != 0) break;
        if (pfKnown) *pfKnown = true;
        const CCNPayoutPublication* publication = FindCNPayoutPublication(state, it->first, nHeight);
        if (!publication) continue;
        ++nLive;
        found = publication;
        if (pDescriptor) *pDescriptor = it->first;
    }
    if (pnLive) *pnLive = nLive;
    return nLive == 1 ? found : NULL;
}

bool CheckCNPayoutAttestation(const CCNPayeeState& state, const PrivacyVNextStateEffects& effects,
                              int nHeight, bool& fLocalFailure, std::string& error)
{
    fLocalFailure = false;
    error.clear();
    if (!IsCNPayeeActiveAtHeight(nHeight) || effects.attestationKeyImages.empty() ||
        effects.HasMemberKey())
        return true;
    const uint256 context = CNDigestToUint256(effects.registrationContext);
    if (!IsCNPayoutAttestationContext(context)) return true;
    bool fKnown = false;
    int nLive = 0;
    const CCNPayoutPublication* publication =
        FindCNPayoutPublicationByContext(state, context, nHeight, &fKnown, NULL, &nLive);
    if (!publication)
    {
        // Same-block, unindexed, expired, or ambiguous: the key would be consumed with no payee.
        error = nLive > 1 ? "CN payout capsule context names more than one live publication"
              : fKnown    ? "CN payout capsule publication is not live"
                          : "CN payout capsule publication is not indexed";
        return false;
    }
    CCNPayoutCapsule capsule;
    // Indexed capsules were decoded when published; a failure now is local.
    if (DecodeCNPayoutCapsule(publication->capsule, capsule) != CN_PAYOUT_VALID)
    {
        fLocalFailure = true;
        error = "indexed CN payout capsule is unreadable";
        return false;
    }
    if (capsule.nKind != CN_PAYOUT_KIND_ATTESTED || effects.attestationKeyImages.size() != 1 ||
        capsule.id != CNDigestToUint256(effects.attestationKeyImages[0]))
    {
        error = "CN payout capsule names another collateral";
        return false;
    }
    return true;
}

bool IsCNPayoutPublicationPooled(const uint256& context)
{
    AssertLockHeld(mempool.cs);
    std::vector<unsigned char> capsule;
    for (const auto& entry : mempool.mapTx)
        if (IsCNPayoutPublicationShape(entry.second, &capsule) &&
            CNPayoutAttestationContext(CNPayoutDescriptor(capsule)) == context)
            return true;
    return false;
}

bool IsCNPayoutAttestationAwaitingPublication(const PrivacyVNextStateEffects& effects,
                                              const CCNPayeeState& state, int nHeight)
{
    if (effects.attestationKeyImages.size() != 1 || effects.HasMemberKey())
        return false;
    const uint256 context = CNDigestToUint256(effects.registrationContext);
    if (!IsCNPayoutAttestationContext(context) ||
        FindCNPayoutPublicationByContext(state, context, nHeight, NULL, NULL))
        return false;
    LOCK(mempool.cs);
    return IsCNPayoutPublicationPooled(context);
}

CNPayoutAttestationPoolAction ClassifyCNPayoutAttestation(const CCNPayeeState& state,
                                                          const PrivacyVNextStateEffects& effects,
                                                          int nHeight, std::string& error)
{
    error.clear();
    if (!IsCNPayeeActiveAtHeight(nHeight)) return CN_ATTEST_POOL_OK;
    if (IsCNPayoutAttestationAwaitingPublication(effects, state, nHeight))
    {
        error = "CN payout capsule publication is not yet mined";
        return CN_ATTEST_POOL_WAIT;
    }
    bool fLocal = false;
    if (CheckCNPayoutAttestation(state, effects, nHeight, fLocal, error))
        return CN_ATTEST_POOL_OK;
    return fLocal ? CN_ATTEST_POOL_LOCAL : CN_ATTEST_POOL_REFUSE;
}

CNPayoutAttestationPoolAction ClassifyCNPayoutAttestationTx(const CCNPayeeState& state,
                                                            const CTransaction& tx, int nHeight,
                                                            std::string& error)
{
    error.clear();
    if (!tx.IsPrivacyVNext() || tx.IsCoinBase() || !IsCNPayeeActiveAtHeight(nHeight))
        return CN_ATTEST_POOL_OK;
    PrivacyVNextStateEffects effects;
    if (!ExtractPrivacyVNextPayloadEffects(static_cast<uint32_t>(tx.nVersion),
                                           tx.privacyVNext.vchPayload, effects).IsValid())
    {
        // Pooled payloads were valid on entry; report this as local, never as a binding.
        error = "IV5 payload effects unavailable";
        return CN_ATTEST_POOL_LOCAL;
    }
    return ClassifyCNPayoutAttestation(state, effects, nHeight, error);
}

bool CheckCNPayoutAttestationTx(const CCNPayeeState& state, const CTransaction& tx, int nHeight,
                                std::string& error, bool* pfLocalFailure)
{
    bool fLocal = false;
    if (pfLocalFailure) *pfLocalFailure = false;
    error.clear();
    if (!tx.IsPrivacyVNext() || tx.IsCoinBase() || !IsCNPayeeActiveAtHeight(nHeight)) return true;
    PrivacyVNextStateEffects effects;
    const PrivacyVNextPayloadValidation validation = ExtractPrivacyVNextPayloadEffects(
        static_cast<uint32_t>(tx.nVersion), tx.privacyVNext.vchPayload, effects);
    if (!validation.IsValid())
    {
        // Pooled payloads were valid on entry; report this as local, never as a binding.
        if (pfLocalFailure) *pfLocalFailure = true;
        error = "IV5 payload effects unavailable";
        return false;
    }
    const bool fOk = CheckCNPayoutAttestation(state, effects, nHeight, fLocal, error);
    if (pfLocalFailure) *pfLocalFailure = fLocal;
    return fOk;
}

bool IsCNPayoutPublicationShape(const CTransaction& tx, std::vector<unsigned char>* pCapsule)
{
    if (pCapsule) pCapsule->clear();
    if (!tx.IsPrivacyVNext() || tx.IsCoinBase() || tx.IsCoinStake() ||
        tx.nVersion != SHIELDED_TX_VERSION_DSP || !tx.vin.empty() || tx.vout.size() != 1 ||
        tx.vout[0].nValue != 0 || tx.privacyVNext.vchPayload.empty())
        return false;
    uint8_t operation = 0, mask = 0;
    if (!iv5::ReadDeclaredEnvelope(&tx.privacyVNext.vchPayload[0], tx.privacyVNext.vchPayload.size(),
                                   operation, mask) ||
        operation != iv5::NOTE_TRANSFER || mask != iv5::DISCLOSURE_MASK)
        return false;
    std::vector<unsigned char> capsule;
    if (ReadCNPayoutCapsuleScript(tx.vout[0].scriptPubKey, capsule) != CN_PAYOUT_VALID)
        return false;
    if (pCapsule) pCapsule->swap(capsule);
    return true;
}

static void RememberCNShieldedPayee(const CCNPayeeState& state, const uint256& key,
                                    CCNPayeeUndo* undo)
{
    if (!undo || undo->previousShielded.count(key)) return;
    const auto it = state.shielded.find(key);
    undo->previousShielded[key] = it == state.shielded.end() ? CCNShieldedPayee() : it->second;
}

static void RememberCNPayoutPublication(const CCNPayeeState& state, const uint256& descriptor,
                                        CCNPayeeUndo* undo)
{
    if (!undo || undo->previousPublications.count(descriptor)) return;
    const auto it = state.publications.find(descriptor);
    undo->previousPublications[descriptor] =
        it == state.publications.end() ? CCNPayoutPublication() : it->second;
}

bool ApplyCNPayeeShieldedEffects(CCNPayeeState& state, const PrivacyVNextStateEffects& effects,
                                 int nHeight, CCNPayeeUndo* undo)
{
    if (!IsCNPayeeActiveAtHeight(nHeight)) return true;
    for (const auto& image : effects.keyImages)
    {
        const uint256 key = CNDigestToUint256(image);
        if (!state.shielded.count(key)) continue;
        RememberCNShieldedPayee(state, key, undo);
        state.shielded.erase(key);
    }
    // Tagged context: a capsule published in an earlier block.
    if (effects.attestationKeyImages.size() != 1 || effects.HasMemberKey()) return true;
    uint256 descriptor;
    const CCNPayoutPublication* publication = FindCNPayoutPublicationByContext(
        state, CNDigestToUint256(effects.registrationContext), nHeight, NULL, &descriptor);
    if (!publication) return true;
    CCNPayoutCapsule capsule;
    const CNPayoutDecode decoded = DecodeCNPayoutCapsule(publication->capsule, capsule);
    if (decoded != CN_PAYOUT_VALID) return false;
    const uint256 key = CNDigestToUint256(effects.attestationKeyImages[0]);
    if (capsule.nKind != CN_PAYOUT_KIND_ATTESTED || capsule.id != key) return true;
    RememberCNShieldedPayee(state, key, undo);
    CCNShieldedPayee entry;
    entry.height = nHeight;
    entry.descriptor = descriptor;
    entry.capsule = publication->capsule;
    state.shielded[key] = entry;
    return true;
}

bool ApplyCNPayeeTx(CCNPayeeState& state, const CTransaction& tx, int nHeight,
                     CCNPayeeUndo* undo)
{
    if (tx.IsPrivacyVNext() && !tx.IsCoinBase() &&
        IsCNPayeeActiveAtHeight(nHeight))
    {
        uint8_t operation = 0, mask = 0;
        // Even an empty map must reject an undecodable replay payload.
        if (!iv5::ReadDeclaredEnvelope(tx.privacyVNext.vchPayload.data(),
                                       tx.privacyVNext.vchPayload.size(), operation, mask))
            return false;
        std::vector<unsigned char> capsuleBytes;
        const bool fPublication = IsCNPayoutPublicationShape(tx, &capsuleBytes);
        if (!state.shielded.empty() || operation == iv5::NOTE_COLLATERAL_REGISTER || fPublication)
        {
            PrivacyVNextStateEffects effects;
            if (!ExtractPrivacyVNextConnectedPayloadEffects(
                    tx.nVersion, tx.privacyVNext.vchPayload, effects).IsValid())
                return false;
            if (!ApplyCNPayeeShieldedEffects(state, effects, nHeight, undo))
                return false;
            // A paid private self-transfer whose only transparent output is the capsule.
            if (fPublication && effects.nTransparentValueBalance == 0 && effects.nFee > 0 &&
                !effects.keyImages.empty() && !effects.outputLeaves.empty() &&
                effects.attestationKeyImages.empty() && !effects.HasMemberKey() &&
                !effects.HasVoteBoundary())
            {
                CCNPayoutCapsule capsule;
                const CNPayoutDecode decoded = DecodeCNPayoutCapsule(capsuleBytes, capsule);
                if (decoded == CN_PAYOUT_LOCAL_FAILURE) return false;
                const uint256 descriptor = CNPayoutDescriptor(capsuleBytes);
                // Identical republications keep the earliest live record, the lower txid
                // at equal height; an expired record is replaced.
                const auto prior = state.publications.find(descriptor);
                const bool fReplace = prior == state.publications.end() ||
                    (int64_t)nHeight - prior->second.height > CN_PAYOUT_PUBLICATION_LIFETIME ||
                    (prior->second.height == nHeight && tx.GetHash() < prior->second.txid);
                if (decoded == CN_PAYOUT_VALID && fReplace)
                {
                    RememberCNPayoutPublication(state, descriptor, undo);
                    CCNPayoutPublication publication;
                    publication.height = nHeight;
                    publication.txid = tx.GetHash();
                    publication.capsule.swap(capsuleBytes);
                    state.publications[descriptor] = publication;
                }
            }
        }
    }
    for (const CTxIn& in : tx.vin)
    {
        if (!state.coins.count(in.prevout)) continue;
        RememberCNPayeeCoin(state, in.prevout, undo);
        state.coins.erase(in.prevout);
    }
    const uint256 txid = tx.GetHash();
    for (unsigned int n = 0; n < tx.vout.size(); ++n)
    {
        const CTxOut& out = tx.vout[n];
        CTxDestination dest;
        if (out.nValue != GetMNCollateral() * COIN ||
            !ExtractDestination(out.scriptPubKey, dest) || !boost::get<CKeyID>(&dest))
            continue;
        const COutPoint point(txid, n);
        RememberCNPayeeCoin(state, point, undo);
        CCNPayeeCoin coin;
        coin.height = nHeight;
        coin.script = GetScriptForDestination(dest);
        state.coins[point] = coin;
    }
    if (tx.IsShielded() || tx.nVersion == ANON_TXN_VERSION || tx.IsCoinBase() || tx.IsCoinStake()) return true;
    // Invalid records do not replace a valid registration.
    for (const CTxOut& out : tx.vout)
    {
        CCNRegistration registration;
        if (out.nValue != 0 || DecodeCNRegistration(out.scriptPubKey, registration) != CN_REG_VALID) continue;
        auto coin = state.coins.find(registration.collateral);
        if (coin == state.coins.end() || registration.sequence <= coin->second.sequence ||
            !VerifyCNRegistration(registration, coin->second.script, tx)) continue;
        RememberCNPayeeCoin(state, coin->first, undo);
        coin->second.registrationHeight = nHeight;
        coin->second.pubkey = registration.pubkey;
        coin->second.sequence = registration.sequence;
    }
    return true;
}

void FinishCNPayeeBlock(CCNPayeeState& state, int nHeight, CCNPayeeUndo* undo)
{
    if (!IsCNPayeeActiveAtHeight(nHeight)) return;
    for (auto it = state.publications.begin(); it != state.publications.end();)
    {
        // Kept a second lifetime so an attestation naming an expired capsule is refused.
        if ((int64_t)nHeight + 1 - it->second.height <= 2 * (int64_t)CN_PAYOUT_PUBLICATION_LIFETIME)
        {
            ++it;
            continue;
        }
        RememberCNPayoutPublication(state, it->first, undo);
        it = state.publications.erase(it);
    }
}

uint256 GetCNPayeeSeed(const CBlockIndex* parent)
{
    if (!parent) return uint256();
    const CBlockIndex* ancestor = parent->GetAncestor(std::max(0, parent->nHeight - CN_PAYEE_SEED_LAG));
    assert(ancestor);
    return ancestor->GetBlockHash();
}

bool SelectCNPayee(const CCNPayeeState& state, int nParentHeight, const uint256& seed,
                   CCNPayeeSelection& winner)
{
    winner = CCNPayeeSelection();
    uint256 best;
    bool found = false;
    for (const auto& coin : state.coins)
    {
        if (coin.second.height > nParentHeight - CN_PAYEE_MIN_DEPTH ||
            coin.second.registrationHeight < 0 ||
            coin.second.registrationHeight > nParentHeight - CN_PAYEE_MIN_DEPTH) continue;
        CHashWriter score(SER_GETHASH, 0);
        score << seed << coin.first;
        const uint256 hash = score.GetHash();
        if (!found || hash < best)
        {
            found = true;
            best = hash;
            winner = CCNPayeeSelection();
            winner.kind = CN_PAYEE_TRANSPARENT;
            winner.script = coin.second.script;
            winner.nCNKind = CN_PAYOUT_KIND_VISIBLE;
            winner.id = CNPayoutVisibleId(coin.first);
        }
    }
    for (const auto& entry : state.shielded)
    {
        if (entry.second.height > nParentHeight - CN_PAYEE_MIN_DEPTH) continue;
        CHashWriter score(SER_GETHASH, 0);
        score << seed;
        score.write("ICNS", 4);
        score << entry.first;
        const uint256 hash = score.GetHash();
        if (!found || hash < best)
        {
            found = true;
            best = hash;
            winner = CCNPayeeSelection();
            winner.kind = CN_PAYEE_CAPSULE;
            winner.nCNKind = CN_PAYOUT_KIND_ATTESTED;
            winner.id = entry.first;
            winner.descriptor = entry.second.descriptor;
            winner.capsule = entry.second.capsule;
        }
    }
    return found;
}

uint256 CNPayoutRewardContext(const uint256& hashParent, int nHeight, uint8_t nKind,
                              const uint256& id, const uint256& descriptor, const uint256& binding)
{
    static const char domain[] = "Innova/CNPayout/Reward/v1";
    CHashWriter hash(SER_GETHASH, 0);
    hash.write(domain, sizeof(domain) - 1);
    hash << GetGenesisBlockHash() << PrivacyVNextLocalNetworkId() << hashParent
         << (uint32_t)nHeight << nKind << id << descriptor << binding;
    return hash.GetHash();
}

// reduce_l(SHA512(domain || J || counter_u32)), little endian.
static bool CNPayoutScalar(const char* domain, const uint256& context, uint32_t counter,
                           PrivacyVNextDigest& out)
{
    std::vector<unsigned char> preimage(domain, domain + strlen(domain));
    preimage.insert(preimage.end(), context.begin(), context.end());
    for (int i = 0; i < 4; ++i) preimage.push_back((unsigned char)(counter >> (8 * i)));
    std::vector<unsigned char> wide(64), reduced;
    SHA512(&preimage[0], preimage.size(), &wide[0]);
    if (!Ed25519ScalarReduce(wide, reduced) || reduced.size() != 32) return false;
    memcpy(out.data(), &reduced[0], 32);
    return true;
}

static bool IsCNPayoutZeroOrIdentity(const PrivacyVNextDigest& value, bool fPoint)
{
    PrivacyVNextDigest probe;
    probe.fill(0);
    if (fPoint) probe[0] = 1;
    return value == probe;
}

bool DeriveCNPayoutOutput(const CCNPayoutCapsule& capsule, const uint256& descriptor,
                          const uint256& hashParent, int nHeight, const uint256& binding,
                          int64_t nAmount, CCNPayoutOutput& out, bool& fLocalFailure,
                          std::string& error)
{
    out = CCNPayoutOutput();
    fLocalFailure = false;
    error.clear();
    if (nAmount <= 0 || !MoneyRange(nAmount))
    {
        error = "CN payout amount is out of range";
        return false;
    }
    const uint256 context = CNPayoutRewardContext(hashParent, nHeight, capsule.nKind, capsule.id,
                                                  descriptor, binding);
    PrivacyVNextDigest amount;
    amount.fill(0);
    for (int i = 0; i < 8; ++i) amount[i] = (unsigned char)((uint64_t)nAmount >> (8 * i));
    for (uint32_t counter = 0; counter < 256; ++counter)
    {
        PrivacyVNextDigest s, r;
        if (!CNPayoutScalar("Innova/CNPayout/Owner/v1", context, counter, s) ||
            !CNPayoutScalar("Innova/CNPayout/Mask/v1", context, counter, r))
        {
            fLocalFailure = true;
            error = "CN payout scalar reduction failed";
            return false;
        }
        if (IsCNPayoutZeroOrIdentity(s, false) || IsCNPayoutZeroOrIdentity(r, false)) continue;
        std::vector<PrivacyVNextCombineTerm> ownerTerms(2), commitmentTerms(2);
        ownerTerms[0].nSource = PRIVACY_VNEXT_TERM_SUPPLIED;
        ownerTerms[0].scalar.fill(0);
        ownerTerms[0].scalar[0] = 1;
        ownerTerms[0].point = capsule.owner;
        ownerTerms[1].nSource = PRIVACY_VNEXT_TERM_ED25519_G;
        ownerTerms[1].scalar = s;
        commitmentTerms[0].nSource = PRIVACY_VNEXT_TERM_ED25519_G;
        commitmentTerms[0].scalar = r;
        commitmentTerms[1].nSource = PRIVACY_VNEXT_TERM_MONERO_H;
        commitmentTerms[1].scalar = amount;
        PrivacyVNextDigest owner, commitment;
        bool fOwnerLocal = false, fCommitmentLocal = false;
        if (!CombinePrivacyVNextPoints(ownerTerms, owner, error, &fOwnerLocal) ||
            !CombinePrivacyVNextPoints(commitmentTerms, commitment, error, &fCommitmentLocal))
        {
            // The capsule points were validated, so any refusal here is local.
            fLocalFailure = true;
            return false;
        }
        if (IsCNPayoutZeroOrIdentity(owner, true) || IsCNPayoutZeroOrIdentity(commitment, true)) continue;
        out.nCounter = counter;
        out.nAmount = (uint64_t)nAmount;
        out.s = s;
        out.r = r;
        out.owner = owner;
        out.commitment = commitment;
        out.noteEphemeral = capsule.noteEphemeral;
        out.tweakEphemeral = capsule.tweakEphemeral;
        out.vchRecipientCiphertext = capsule.vchCiphertext;
        out.vchOutgoingCiphertext.assign(INNOVA_PRIVACY_VNEXT_OUTGOING_CIPHERTEXT_SIZE, 0);
        out.vchOutgoingCiphertext[0] = 1;
        return true;
    }
    error = "no CN payout counter yields a valid output";
    return false;
}

namespace {
struct CPrefixReader
{
    const std::vector<unsigned char>& bytes;
    size_t pos;
    explicit CPrefixReader(const std::vector<unsigned char>& v) : bytes(v), pos(0) {}
    bool Read(unsigned char* out, size_t n)
    {
        if (n > bytes.size() - pos) return false;
        if (n) memcpy(out, &bytes[pos], n);
        pos += n;
        return true;
    }
    bool Digest(PrivacyVNextDigest& out) { return Read(out.data(), out.size()); }
    bool U64(uint64_t& out)
    {
        unsigned char b[8];
        if (!Read(b, 8)) return false;
        out = 0;
        for (int i = 7; i >= 0; --i) out = (out << 8) | b[i];
        return true;
    }
    // Only single-byte sizes occur in the shapes projected here.
    bool Small(uint64_t& out)
    {
        unsigned char b;
        if (!Read(&b, 1) || b >= 253) return false;
        out = b;
        return true;
    }
    bool Vector(std::vector<unsigned char>& out, size_t expected)
    {
        uint64_t n = 0;
        if (!Small(n) || n != expected) return false;
        out.resize(expected);
        return Read(expected ? &out[0] : NULL, expected);
    }
};
}

bool ProjectPrivacyVNextCoinbasePrefix(const std::vector<unsigned char>& payload,
                                       std::vector<CPrivacyVNextOutputRecord>& outputs)
{
    outputs.clear();
    CPrefixReader reader(payload);
    unsigned char header[9];
    if (!reader.Read(header, sizeof(header)) ||
        header[0] != (unsigned char)iv5::PROTOCOL_SCHEMA || header[1] != 0 ||
        header[2] != iv5::NOTE_SHIELD || header[3] != 0 || header[4] != iv5::AUTH_OWNER ||
        header[5] != iv5::COINBASE_FEE_NOTE_DISCLOSURE_MASK || header[6] != 0 || header[8] != 0)
        return false;
    PrivacyVNextDigest ignored;
    uint64_t value = 0;
    // Genesis, parameter digest, root, tree size, balance, fee, binding.
    if (!reader.Digest(ignored) || !reader.Digest(ignored) || !reader.Digest(ignored) ||
        !reader.U64(value) || !reader.U64(value) || !reader.U64(value) || !reader.Digest(ignored))
        return false;
    uint64_t nInputs = 0, nOutputs = 0;
    if (!reader.Small(nInputs) || nInputs != 0 || !reader.Small(nOutputs) ||
        nOutputs < 1 || nOutputs > 2)
        return false;
    outputs.resize(nOutputs);
    for (CPrivacyVNextOutputRecord& out : outputs)
        if (!reader.Digest(out.owner) || !reader.Digest(out.commitment) ||
            !reader.Digest(out.noteEphemeral) || !reader.Digest(out.tweakEphemeral) ||
            !reader.Vector(out.vchRecipientCiphertext, INNOVA_PRIVACY_VNEXT_RECIPIENT_CIPHERTEXT_SIZE) ||
            !reader.Vector(out.vchOutgoingCiphertext, INNOVA_PRIVACY_VNEXT_OUTGOING_CIPHERTEXT_SIZE))
        {
            outputs.clear();
            return false;
        }
    // Mask 3 hides senders and receivers and discloses every amount.
    for (CPrivacyVNextOutputRecord& out : outputs)
        if (!reader.U64(out.nAmount) || !reader.Digest(out.mask))
        {
            outputs.clear();
            return false;
        }
    uint64_t nFinalityBody = 0;
    if (!reader.Small(nFinalityBody) || nFinalityBody != 0)
    {
        outputs.clear();
        return false;
    }
    return true;
}

static bool SameCNPayoutRecord(const CPrivacyVNextOutputRecord& actual, const CCNPayoutOutput& expected)
{
    return actual.owner == expected.owner && actual.commitment == expected.commitment &&
           actual.noteEphemeral == expected.noteEphemeral &&
           actual.tweakEphemeral == expected.tweakEphemeral &&
           actual.vchRecipientCiphertext == expected.vchRecipientCiphertext &&
           actual.vchOutgoingCiphertext == expected.vchOutgoingCiphertext &&
           actual.nAmount == expected.nAmount && actual.mask == expected.r;
}

bool CheckCNCapsulePayment(const CTransaction& coinbase, const PrivacyVNextStateEffects& effects,
                           const CCNPayeeSelection& winner, const uint256& hashParent,
                           int nHeight, int64_t nPayment, int64_t nIV5FeeSum,
                           bool& fLocalFailure, std::string& error)
{
    fLocalFailure = false;
    error.clear();
    if (winner.kind != CN_PAYEE_CAPSULE || nPayment <= 0 || !MoneyRange(nPayment))
    {
        error = "no shielded CN payment is due";
        return false;
    }
    if (!coinbase.IsPrivacyVNext() || coinbase.nVersion != SHIELDED_TX_VERSION_DSP ||
        coinbase.privacyVNext.vchPayload.empty())
    {
        error = "coinbase omits the shielded CN payment";
        return false;
    }
    uint8_t operation = 0, mask = 0;
    if (!iv5::ReadDeclaredEnvelope(&coinbase.privacyVNext.vchPayload[0],
                                   coinbase.privacyVNext.vchPayload.size(), operation, mask) ||
        operation != iv5::NOTE_SHIELD || mask != iv5::COINBASE_FEE_NOTE_DISCLOSURE_MASK ||
        effects.nFee != 0 || !effects.keyImages.empty() || !effects.attestationKeyImages.empty() ||
        effects.HasMemberKey() || effects.HasVoteBoundary())
    {
        error = "shielded CN payment payload has the wrong shape";
        return false;
    }
    std::vector<CPrivacyVNextOutputRecord> outputs;
    if (!ProjectPrivacyVNextCoinbasePrefix(coinbase.privacyVNext.vchPayload, outputs) ||
        outputs.size() != effects.outputLeaves.size())
    {
        error = "shielded CN payment prefix is not canonical";
        return false;
    }
    for (size_t i = 0; i < outputs.size(); ++i)
        if (outputs[i].owner != effects.outputLeaves[i].owner ||
            outputs[i].commitment != effects.outputLeaves[i].commitment)
        {
            error = "shielded CN payment prefix disagrees with its verified leaves";
            return false;
        }
    CCNPayoutCapsule capsule;
    if (DecodeCNPayoutCapsule(winner.capsule, capsule) != CN_PAYOUT_VALID)
    {
        fLocalFailure = true;
        error = "selected CN payout capsule is unreadable";
        return false;
    }
    CCNPayoutOutput expected;
    if (!DeriveCNPayoutOutput(capsule, winner.descriptor, hashParent, nHeight,
                              GetPrivacyVNextTransparentBinding(coinbase), nPayment, expected,
                              fLocalFailure, error))
        return false;
    if (!SameCNPayoutRecord(outputs[0], expected))
    {
        error = "coinbase output 0 is not the selected CN's derived payment";
        return false;
    }
    int64_t nTotal = nPayment;
    if (outputs.size() == 2)
    {
        if (nIV5FeeSum <= 0 || !MoneyRange(nIV5FeeSum) ||
            outputs[1].nAmount != (uint64_t)nIV5FeeSum || nPayment > MAX_MONEY - nIV5FeeSum)
        {
            error = "coinbase fee output does not claim exactly the block's IV5 fees";
            return false;
        }
        nTotal += nIV5FeeSum;
    }
    if (effects.nTransparentValueBalance != nTotal)
    {
        error = strprintf("coinbase IV5 payload declares %" PRId64 " against %" PRId64,
                          effects.nTransparentValueBalance, nTotal);
        return false;
    }
    return true;
}

size_t CNCoinbasePayloadSize(size_t nOutputs)
{
    // Prefix through binding, two counts, outputs, disclosed amounts, empty finality body,
    // then the five proof sections of which only the 64-byte balance proof is filled.
    const size_t nOutputBytes = 4 * 32 + 1 + INNOVA_PRIVACY_VNEXT_RECIPIENT_CIPHERTEXT_SIZE +
                                1 + INNOVA_PRIVACY_VNEXT_OUTGOING_CIPHERTEXT_SIZE;
    return 9 + 3 * 32 + 3 * 8 + 32 + 2 + nOutputs * (nOutputBytes + 8 + 32) + 1 + 1 + 1 + 65 + 1 + 1;
}

bool BuildCNCoinbasePayload(const CTransaction& coinbase, const CBlockIndex* pindexPrev,
                            const CCNPayeeSelection& winner, int64_t nPayment,
                            int64_t nFee, const PrivacyVNextNewOutput* pFeeRecipient,
                            const PrivacyVNextDigest* pFeeOutgoing,
                            std::vector<unsigned char>& payload, std::string& error)
{
    payload.clear();
    error.clear();
    if (!pindexPrev || winner.kind != CN_PAYEE_CAPSULE || nPayment <= 0)
    {
        error = "no shielded CN payment to build";
        return false;
    }
    const int nHeight = pindexPrev->nHeight + 1;
    CCNPayoutCapsule capsule;
    if (DecodeCNPayoutCapsule(winner.capsule, capsule) != CN_PAYOUT_VALID)
    {
        error = "selected CN payout capsule is unreadable";
        return false;
    }
    const uint256 binding = GetPrivacyVNextTransparentBinding(coinbase);
    CCNPayoutOutput cn;
    bool fLocalFailure = false;
    if (!DeriveCNPayoutOutput(capsule, winner.descriptor, pindexPrev->GetBlockHash(), nHeight,
                              binding, nPayment, cn, fLocalFailure, error))
        return false;

    // The same anchor a validator resolves at this height.
    PrivacyVNextDigest root, parameterDigest;
    uint64_t nTreeSize = 0;
    {
        LOCK(cs_main);
        CTxDB txdb("r");
        CEpochState finalized;
        std::vector<unsigned char> vchRoot, vchDigest;
        if (g_dagManager.GetFinalizedEpochStateAsOf(txdb, nHeight, finalized) &&
            finalized.nSerVersion >= EPOCHSTATE_SER_VERSION_V4 &&
            finalized.vchVNextRoot.size() == EPOCHSTATE_VNEXT_DIGEST_SIZE)
        {
            vchRoot = finalized.vchVNextRoot;
            vchDigest = finalized.vchVNextParameterDigest;
            nTreeSize = finalized.nVNextTreeSize;
        }
        else
        {
            PrivacyVNextEpochSeed seed;
            if (!LoadPrivacyVNextEpochSeed(seed, error)) return false;
            vchRoot = seed.vchRoot;
            vchDigest = seed.vchParameterDigest;
            nTreeSize = seed.nTreeSize;
        }
        if (vchRoot.size() != 32 || vchDigest.size() != 32)
        {
            error = "IV5 anchor is unavailable";
            return false;
        }
        memcpy(root.data(), &vchRoot[0], 32);
        memcpy(parameterDigest.data(), &vchDigest[0], 32);
    }

    std::vector<PrivacyVNextPrefixOutput> outputs(1);
    outputs[0].owner = cn.owner;
    outputs[0].commitment = cn.commitment;
    outputs[0].noteEphemeral = cn.noteEphemeral;
    outputs[0].tweakEphemeral = cn.tweakEphemeral;
    outputs[0].vchRecipientCiphertext = cn.vchRecipientCiphertext;
    outputs[0].vchOutgoingCiphertext = cn.vchOutgoingCiphertext;
    outputs[0].nAmount = cn.nAmount;
    outputs[0].mask = cn.r;

    const uint8_t nNetwork = PrivacyVNextLocalNetworkId();
    PrivacyVNextDigest genesis = CNUint256ToDigest(GetGenesisBlockHash());
    if (pFeeRecipient)
    {
        if (!pFeeOutgoing || nFee <= 0 || !MoneyRange(nFee))
        {
            error = "IV5 fee output is out of range";
            return false;
        }
        PrivacyVNextDigest inputContext;
        if (!DerivePrivacyVNextInputContext(iv5::NOTE_SHIELD, CNUint256ToDigest(binding),
                                            std::vector<PrivacyVNextDigest>(), inputContext, error))
            return false;
        PrivacyVNextDigest noteEphemeral, tweakEphemeral, y, mask;
        if (!RandomScalar(noteEphemeral, error) || !RandomScalar(tweakEphemeral, error) ||
            !RandomScalar(y, error) || !RandomScalar(mask, error))
            return false;
        PrivacyVNextEncryptedOutput encrypted;
        const bool fEncrypted = EncryptPrivacyVNextNote(
            nNetwork, pFeeRecipient->recipient.nAddressType, 1, genesis,
            pFeeRecipient->recipient.spendPublic, pFeeRecipient->recipient.viewPublic,
            *pFeeOutgoing, noteEphemeral, tweakEphemeral, (uint64_t)nFee, y, mask,
            inputContext, encrypted, error);
        OPENSSL_cleanse(noteEphemeral.data(), noteEphemeral.size());
        OPENSSL_cleanse(tweakEphemeral.data(), tweakEphemeral.size());
        OPENSSL_cleanse(y.data(), y.size());
        if (!fEncrypted) return false;
        PrivacyVNextPrefixOutput fee;
        fee.owner = encrypted.leaf.owner;
        fee.commitment = encrypted.leaf.commitment;
        fee.noteEphemeral = encrypted.noteEphemeral;
        fee.tweakEphemeral = encrypted.tweakEphemeral;
        fee.vchRecipientCiphertext = encrypted.vchRecipientCiphertext;
        fee.vchOutgoingCiphertext = encrypted.vchOutgoingCiphertext;
        fee.nAmount = (uint64_t)nFee;
        fee.mask = mask;
        outputs.push_back(fee);
    }
    if (!BuildPrivacyVNextPreparedCoinbasePayload(nNetwork, genesis, parameterDigest, root, nTreeSize,
                                                  CNUint256ToDigest(binding), outputs, payload, error))
        return false;
    if (payload.size() != CNCoinbasePayloadSize(outputs.size()))
    {
        payload.clear();
        error = "coinbase payout payload size is not the fixed shape";
        return false;
    }
    return true;
}

// Applies the blocks above base (an ancestor of parent) up to parent; with no usable
// base, replays from genesis. With backfill, also persists the undo of every
// post-activation block replayed, so blocks connected before an upgrade can be
// disconnected. Undo depends only on a block's ancestry, so it is written on a
// separate handle and survives an abort of the caller's transaction.
static bool ReplayCNPayeeState(CTxDB& txdb, const CBlockIndex* parent, CCNPayeeState& state,
                               bool fBackfill, const CCNPayeeState* base, int nMaxBlocks, bool& decodeFailure)
{
    decodeFailure = false;
    const int64_t started = GetTimeMillis();
    state = CCNPayeeState();
    if (!parent) return true;
    std::vector<const CBlockIndex*> chain;
    const CBlockIndex* p = parent;
    for (; p; p = p->pprev)
    {
        if (base && p->GetBlockHash() == base->hashTip) break;
        if (nMaxBlocks >= 0 && (int)chain.size() >= nMaxBlocks) return false;
        chain.push_back(p);
    }
    if (p) state = *base;

    std::unique_ptr<CTxDB> backfill;
    int nPending = 0;
    for (auto it = chain.rbegin(); it != chain.rend(); ++it)
    {
        if (fRequestShutdown) return false;
        p = *it;
        CBlock block;
        if (!block.ReadFromDisk(p)) return error("ReplayCNPayeeState() : block %d unreadable", p->nHeight);
        std::set<uint256> skipped;
        std::string strSkipError;
        if (p->nHeight >= FORK_HEIGHT_DAG &&
            txdb.ReadDAGSkippedTxsStatus(block, skipped, strSkipError) != TXDB_READ_FOUND)
            return error("ReplayCNPayeeState() : skipped txs at %d unavailable", p->nHeight);
        const bool fUndo = fBackfill && IsCNPayeeActiveAtHeight(p->nHeight);
        CCNPayeeUndo undo;
        CCNPayeeUndo* pundo = fUndo ? &undo : NULL;
        if (IsMergesetActiveAtHeight(p->nHeight))
        {
            CMergesetAcceptRecord rec;
            std::vector<CTransaction> merged;
            if (!txdb.ReadMergesetAccept(p->GetBlockHash(), rec) ||
                !ReadMergesetAcceptedTxs(rec, merged))
                return error("ReplayCNPayeeState() : merged txs at %d unavailable", p->nHeight);
            for (const CTransaction& tx : merged)
                if (!ApplyCNPayeeTx(state, tx, p->nHeight, pundo))
                {
                    decodeFailure = true;
                    return error("ReplayCNPayeeState() : merged payload at %d undecodable", p->nHeight);
                }
        }
        for (const CTransaction& tx : block.vtx)
            if (!skipped.count(tx.GetHash()) && !ApplyCNPayeeTx(state, tx, p->nHeight, pundo))
            {
                decodeFailure = true;
                return error("ReplayCNPayeeState() : payload at %d undecodable", p->nHeight);
            }
        FinishCNPayeeBlock(state, p->nHeight, pundo);
        if (!fUndo) continue;
        if (!backfill)
        {
            backfill.reset(new CTxDB());
            if (!backfill->TxnBegin()) return error("ReplayCNPayeeState() : undo batch unavailable");
        }
        if (!backfill->WriteCNPayeeUndo(p->GetBlockHash(), undo))
            return error("ReplayCNPayeeState() : undo write at %d failed", p->nHeight);
        if (++nPending >= 10000)
        {
            if (!backfill->TxnCommit() || !backfill->TxnBegin())
                return error("ReplayCNPayeeState() : undo commit at %d failed", p->nHeight);
            nPending = 0;
        }
    }
    if (backfill && !backfill->TxnCommit()) return error("ReplayCNPayeeState() : undo commit failed");
    if (chain.size() >= 1000)
        printf("CN payee replay: %u blocks, shielded start %d, %" PRId64 "ms\n",
               (unsigned int)chain.size(), FORK_HEIGHT_CN_PAYEE,
               GetTimeMillis() - started);
    state.hashTip = parent->GetBlockHash();
    return true;
}

// Shared between template creation, validation and the mempool. Caller holds cs_main.
// The cache only counts as backfilled when a writable handle built it; its blocks below
// activation need no undo.
static CCNPayeeState cnPayeeBootstrap;
static bool fCNPayeeBootstrapBackfilled = false;

bool LoadCNPayeeState(CTxDB& txdb, const CBlockIndex* parent, CCNPayeeState& state,
                      int nMaxReplay)
{
    state = CCNPayeeState();
    if (!parent) return true;
    const TxDBReadStatus status = txdb.ReadCNPayeeState(state);
    if (status == TXDB_READ_ERROR) return false;
    if (status == TXDB_READ_FOUND && state.hashTip == parent->GetBlockHash()) return true;

    const bool fBackfill = !txdb.IsReadOnly();
    const bool fCacheBackfilled = fCNPayeeBootstrapBackfilled ||
        !IsCNPayeeActiveAtHeight(parent->nHeight);
    if (cnPayeeBootstrap.hashTip == parent->GetBlockHash() && (fCacheBackfilled || !fBackfill))
    {
        state = cnPayeeBootstrap;
        return true;
    }
    // Extend an ancestor state. Below activation there is no undo to backfill.
    const CCNPayeeState* base = NULL;
    CCNPayeeState persisted = state;
    if (status == TXDB_READ_FOUND) base = &persisted;
    else if (!(cnPayeeBootstrap.hashTip == 0) && (fCacheBackfilled || !fBackfill))
        base = &cnPayeeBootstrap;
    bool decodeFailure = false;
    if (!ReplayCNPayeeState(txdb, parent, state, fBackfill, base, nMaxReplay, decodeFailure))
    {
        if (decodeFailure) return false;
        const bool useCache = base == &persisted && cnPayeeBootstrap.hashTip != persisted.hashTip &&
            !(cnPayeeBootstrap.hashTip == 0) && (fCacheBackfilled || !fBackfill);
        const bool cached = useCache && ReplayCNPayeeState(txdb, parent, state, fBackfill,
                                                          &cnPayeeBootstrap, nMaxReplay, decodeFailure);
        if (decodeFailure) return false;
        if (!cached && (nMaxReplay >= 0 ||
            !ReplayCNPayeeState(txdb, parent, state, fBackfill, NULL, -1, decodeFailure)))
            return false;
    }
    cnPayeeBootstrap = state;
    fCNPayeeBootstrapBackfilled = fBackfill || (base == &cnPayeeBootstrap && fCNPayeeBootstrapBackfilled);
    return true;
}

// The state at a block is fixed by its hash, so one copy serves every mempool check at a tip.
std::shared_ptr<const CCNPayeeState> GetMempoolCNPayeeState(CTxDB& txdb, const CBlockIndex* tip)
{
    static CCriticalSection csCache;
    static std::shared_ptr<const CCNPayeeState> cached;
    static uint256 hashCached;
    const uint256 hashTip = tip ? tip->GetBlockHash() : uint256(0);
    {
        LOCK(csCache);
        if (cached && hashCached == hashTip)
            return cached;
    }
    std::shared_ptr<CCNPayeeState> state = std::make_shared<CCNPayeeState>();
    if (!LoadCNPayeeState(txdb, tip, *state, CN_PAYEE_MEMPOOL_MAX_REPLAY))
        return std::shared_ptr<const CCNPayeeState>();
    LOCK(csCache);
    cached = state;
    hashCached = hashTip;
    return cached;
}

static void ApplyCNPayeeUndo(CCNPayeeState& state, const CCNPayeeUndo& undo)
{
    for (const auto& coin : undo.previous)
        if (coin.second.height < 0) state.coins.erase(coin.first);
        else state.coins[coin.first] = coin.second;
    for (const auto& entry : undo.previousShielded)
        if (entry.second.height < 0) state.shielded.erase(entry.first);
        else state.shielded[entry.first] = entry.second;
    for (const auto& entry : undo.previousPublications)
        if (entry.second.height < 0) state.publications.erase(entry.first);
        else state.publications[entry.first] = entry.second;
}

bool LoadCNPayeeStateBelowTip(CTxDB& txdb, const CBlockIndex* tip, const CBlockIndex* parent,
                              CCNPayeeState& state, int nMaxUndo)
{
    if (!tip || !parent || parent->nHeight > tip->nHeight ||
        tip->GetAncestor(parent->nHeight) != parent ||
        tip->nHeight - parent->nHeight > nMaxUndo)
        return false;
    if (!LoadCNPayeeState(txdb, tip, state)) return false;
    // Walk back by stored undo only; never replay.
    for (const CBlockIndex* p = tip; p != parent; p = p->pprev)
    {
        CCNPayeeUndo undo;
        if (!txdb.ReadCNPayeeUndo(p->GetBlockHash(), undo)) return false;
        ApplyCNPayeeUndo(state, undo);
        state.hashTip = p->pprev->GetBlockHash();
    }
    return true;
}

bool UndoCNPayeeState(CTxDB& txdb, const CBlockIndex* index)
{
    CCNPayeeState state;
    CCNPayeeUndo undo;
    const uint256 hash = index->GetBlockHash();
    const uint256 parent = index->pprev ? index->pprev->GetBlockHash() : uint256();
    if (txdb.ReadCNPayeeState(state) == TXDB_READ_FOUND && state.hashTip == hash &&
        txdb.ReadCNPayeeUndo(hash, undo))
    {
        ApplyCNPayeeUndo(state, undo);
        state.hashTip = parent;
        return txdb.WriteCNPayeeState(state) && txdb.EraseCNPayeeUndo(hash);
    }
    // State or undo predates this version: rebuild at the parent, backfilling the undo
    // of every earlier active block so a deeper disconnect takes the fast path.
    if (txdb.IsReadOnly()) return error("UndoCNPayeeState() : read-only database");
    printf("UndoCNPayeeState() : no undo for %s, rebuilding at parent\n", hash.ToString().substr(0,20).c_str());
    if (!LoadCNPayeeState(txdb, index->pprev, state)) return false;
    txdb.EraseCNPayeeUndo(hash);
    return txdb.WriteCNPayeeState(state);
}

bool CheckCNPayeePayment(int nHeight, const CTransaction& reward, const CScript& payee,
                          int64_t nPayment, const std::vector<CTxOut>& reserved)
{
    if (!IsCNPayeeActiveAtHeight(nHeight) || payee.empty() || nPayment == 0) return true;
    std::multiset<std::pair<CScript, int64_t> > outputs;
    for (const CTxOut& out : reward.vout) outputs.insert(std::make_pair(out.scriptPubKey, out.nValue));
    for (const CTxOut& out : reserved)
    {
        const auto it = outputs.find(std::make_pair(out.scriptPubKey, out.nValue));
        if (it == outputs.end()) return false;
        outputs.erase(it);
    }
    return outputs.count(std::make_pair(payee, nPayment)) != 0;
}

// The coinstake's allowance: one subsidy, split at payment. Post-DAG PoS blocks are
// rejected, so the finality reserve is zero here; routed through the split anyway.
static CBlockSubsidySplit GetCoinStakeSubsidySplit(uint64_t nCoinAge, int64_t nFees,
                                                   const CBlock& block, const CBlockIndex* pindex)
{
    const int64_t nSubsidy = GetProofOfStakeReward((int64_t)nCoinAge, 0, pindex->pprev, 0);
    const int64_t nTotal = ApplyBlockSizePenalty(nSubsidy + nFees, block, pindex->pprev);
    int64_t nIssuance = ApplyBlockSizePenalty(nSubsidy, block, pindex->pprev);
    if (nIssuance > nTotal)
        nIssuance = nTotal;
    return CBlockSubsidySplit::ForBlock(pindex->nHeight, nIssuance, nTotal - nIssuance,
                                        CollateralnodeShare::Paid);
}

// Collateralnode payment rule: node-local gate, node-local verdict (wall clock, own tip,
// gossiped list, mempool). A rejection under this gate must not reach the block index.
int64_t CollateralnodePaymentWindowSeconds()
{
    return 20 * (int64_t)nCoinbaseMaturity;
}

// A node catching up ignores CN announcements, so its list cannot vouch for a payee yet.
bool CollateralnodePaymentRuleApplies(bool fJustCheck, int64_t nBlockTime,
                                      int64_t nNow, bool fPaymentsEnabled,
                                      bool fIsInitialDownload)
{
    return !fJustCheck && fPaymentsEnabled && !fIsInitialDownload &&
           nBlockTime > nNow - CollateralnodePaymentWindowSeconds();
}

// The cold-stake CN payee check reads the same gossiped state, so it carries the same
// window. fPaymentsEnabled is true: the fork height scopes activation.
bool ColdStakeCNPayeeRuleApplies(bool fJustCheck, int nHeight, int64_t nCNPayment,
                                 int64_t nBlockTime, int64_t nNow)
{
    return nCNPayment > 0 && nHeight >= FORK_HEIGHT_CN_PAYMENT_VALIDATION &&
           CollateralnodePaymentRuleApplies(fJustCheck, nBlockTime, nNow, true);
}

// Whether this node's gossiped view recognises the payee. Not derivable from the chain,
// so two nodes can answer differently for the same block.
bool ColdStakeCNPayeeIsRegistered(int nHeight, const CScript& payeeScript)
{
    CScript expectedPayee;
    if (collateralnodePayments.GetBlockPayee(nHeight, expectedPayee) &&
        payeeScript == expectedPayee)
        return true;

    LOCK(cs_collateralnodes);
    for (CCollateralNode& mn : vecCollateralnodes)
    {
        if (!mn.IsEnabled())
            continue;
        CScript mnPayee;
        mnPayee.SetDestination(mn.pubkey.GetID());
        if (payeeScript == mnPayee)
            return true;
    }
    return false;
}

// Whether a ConnectBlock result may be persisted as BLOCK_FAILED_VALID: only a
// DoS-scored verdict every node reproduces. Both best-chain sites call this.
bool ConnectResultMayPersistVerdict(CBlock::ConnectResult result)
{
    return result == CBlock::CONNECT_RESULT_INVALID;
}

namespace
{
enum MergedTxResult { MERGED_TX_ACCEPTED, MERGED_TX_SKIPPED, MERGED_TX_LOCAL_ERROR };

struct CMergesetAcceptance
{
    CMergesetAcceptRecord rec;
    std::vector<CTransaction> vAcceptedTx;
    std::set<COutPoint> setSpent;
    std::set<uint256> setTxids;
    std::set<uint256> setConflictTags;      // IV5 key images and attestation tags taken
    int64_t nValueIn, nValueOut, nFees, nBurned, nIV5FeeSum, nPool;
    std::map<uint256, int64_t> mapFeesByBlock;
    std::map<uint256, std::pair<uint256, int64_t> > mapTxFee;   // txid -> (carrying block, fee)
    std::map<uint256, CScript> mapPayee;
    std::map<uint256, unsigned int> mapBlockBytes;
    std::set<uint256> setSpentKeyImages;     // raw key images spent and attested so far
    std::set<uint256> setAttestedKeyImages;
    bool fPoolLoaded;
    unsigned int nSigOps;
    uint64_t nExaminedBytes;
    int64_t nTxBudget;                        // epoch active-tx room left for merged txs
    MuHash3072 utxoDelta;
    CMergesetAcceptance()
        : nValueIn(0), nValueOut(0), nFees(0), nBurned(0), nIV5FeeSum(0), nPool(0),
          fPoolLoaded(false), nSigOps(0), nExaminedBytes(0),
          nTxBudget(std::numeric_limits<int64_t>::max()) {}
};

// Pre-checks every IV5 effects-stage rule; note votes are never merged.
uint256 DigestToUint256(const PrivacyVNextDigest& digest)
{
    uint256 value;
    memcpy(value.begin(), digest.data(), digest.size());
    return value;
}

MergedTxResult CheckMergedPrivacyVNext(CTxDB& txdb, const CTransaction& tx, CBlockIndex* pindex,
                                       CMergesetAcceptance& acc, int64_t& nAbsorbed,
                                       int64_t& nReleased, int64_t& nDeclaredFee,
                                       int64_t& nPoolAfter, std::vector<uint256>& vSpent,
                                       std::vector<uint256>& vAttested)
{
    if (!IsBoundaryBActiveAtHeight(pindex->nHeight))
        return MERGED_TX_SKIPPED;

    PrivacyVNextStateEffects effects;
    const PrivacyVNextPayloadValidation validation = ExtractPrivacyVNextPayloadEffects(
        static_cast<uint32_t>(tx.nVersion), tx.privacyVNext.vchPayload, effects);
    if (validation.fLocalFailure)
        return MERGED_TX_LOCAL_ERROR;
    if (!validation.IsValid() || effects.HasVoteBoundary())
        return MERGED_TX_SKIPPED;

    std::string strError;
    if (!CheckPrivacyVNextTransparentBinding(tx, effects, strError) ||
        !CheckPrivacyVNextUnshieldRetired(effects.nTransparentValueBalance, pindex->nHeight, strError))
        return MERGED_TX_SKIPPED;

    // A note spent in the mergeset cannot be attested, and vice versa.
    vSpent.clear();
    vAttested.clear();
    for (size_t i = 0; i < effects.keyImages.size(); ++i)
        vSpent.push_back(DigestToUint256(effects.keyImages[i]));
    for (size_t i = 0; i < effects.attestationKeyImages.size(); ++i)
        vAttested.push_back(DigestToUint256(effects.attestationKeyImages[i]));
    const std::set<uint256> setOwnSpent(vSpent.begin(), vSpent.end());
    for (const uint256& k : vSpent)
        if (acc.setAttestedKeyImages.count(k))
            return MERGED_TX_SKIPPED;
    for (const uint256& k : vAttested)
        if (acc.setSpentKeyImages.count(k) || setOwnSpent.count(k))
            return MERGED_TX_SKIPPED;
    if (!vAttested.empty() && IsCNPayeeActiveAtHeight(pindex->nHeight))
    {
        CCNPayeeState payeeState;
        bool fBindingLocal = false;
        if (!LoadCNPayeeState(txdb, pindex->pprev, payeeState))
            return MERGED_TX_LOCAL_ERROR;
        if (!CheckCNPayoutAttestation(payeeState, effects, pindex->nHeight, fBindingLocal, strError))
            return fBindingLocal ? MERGED_TX_LOCAL_ERROR : MERGED_TX_SKIPPED;
    }

    bool fLocal = false, fUnavailable = false;
    if (!ValidatePrivacyVNextFinalizedContext(txdb, pindex, pindex->nHeight, effects,
                                              fLocal, fUnavailable, strError))
        return (fLocal || fUnavailable) ? MERGED_TX_LOCAL_ERROR : MERGED_TX_SKIPPED;

    int64_t nNoteVoteMint = 0;
    if (!GetPrivacyVNextTransparentFlow(tx, nAbsorbed, nReleased, fLocal, strError,
                                        &nDeclaredFee, NULL, &nNoteVoteMint))
        return fLocal ? MERGED_TX_LOCAL_ERROR : MERGED_TX_SKIPPED;
    if (nNoteVoteMint != 0)
        return MERGED_TX_SKIPPED;

    if (!acc.fPoolLoaded)
    {
        const TxDBReadStatus poolStatus = txdb.ReadPrivacyVNextPoolValueStatus(acc.nPool);
        if (poolStatus == TXDB_READ_ERROR ||
            (poolStatus == TXDB_READ_NOT_FOUND && pindex->nHeight != FORK_HEIGHT_BOUNDARY_B))
            return MERGED_TX_LOCAL_ERROR;
        if (poolStatus == TXDB_READ_NOT_FOUND)
            acc.nPool = 0;
        acc.fPoolLoaded = true;
    }
    nPoolAfter = acc.nPool;
    int64_t nPoolDelta = 0;
    if (!GetPrivacyVNextPoolDelta(effects, nPoolDelta, strError) ||
        !ApplyPrivacyVNextPoolDelta(nPoolAfter, nPoolDelta, strError))
        return MERGED_TX_SKIPPED;

    std::set<uint256> setTags;
    AppendPrivacyVNextConflictTags(tx, setTags);
    for (const uint256& tag : setTags)
        if (acc.setConflictTags.count(tag))
            return MERGED_TX_SKIPPED;
    std::set<uint256> setNullifiersAfter, setAttestationsAfter;
    switch (ConnectPrivacyVNextSpentKeys(txdb, tx, effects, pindex->nHeight, true,
                                         setNullifiersAfter, strError))
    {
    case PRIVACY_VNEXT_SPEND_OK:
        break;
    case PRIVACY_VNEXT_SPEND_INVALID:
        return MERGED_TX_SKIPPED;
    default:
        return MERGED_TX_LOCAL_ERROR;
    }
    if (!ConnectPrivacyVNextAttestations(txdb, tx, effects, pindex->nHeight, true,
                                         setAttestationsAfter, setNullifiersAfter, fLocal, strError))
        return fLocal ? MERGED_TX_LOCAL_ERROR : MERGED_TX_SKIPPED;
    return MERGED_TX_ACCEPTED;
}


MergedTxResult MergedInputUsable(CTxDB& txdb, const COutPoint& prevout,
                                 const std::map<uint256, CTxIndex>& mapQueued)
{
    CTxIndex txindex;
    std::map<uint256, CTxIndex>::const_iterator mi = mapQueued.find(prevout.hash);
    if (mi != mapQueued.end())
        txindex = mi->second;
    else
    {
        const TxDBReadStatus status = txdb.ReadTxIndexStatus(prevout.hash, txindex);
        if (status == TXDB_READ_ERROR)
            return MERGED_TX_LOCAL_ERROR;
        if (status != TXDB_READ_FOUND)
            return MERGED_TX_SKIPPED;
    }
    if (prevout.n >= txindex.vSpent.size() || !txindex.vSpent[prevout.n].IsNull())
        return MERGED_TX_SKIPPED;
    return MERGED_TX_ACCEPTED;
}

MergedTxResult AcceptMergedTx(CTxDB& txdb, CTransaction tx, const CDiskTxPos& posTx,
                              CBlockIndex* pindex, unsigned int flags,
                              std::map<uint256, CTxIndex>& mapQueuedChanges,
                              CMergesetAcceptance& acc, const uint256& hashCarrying)
{
    // Legacy shielded, ANON and name txs are never merged.
    if (tx.IsCoinBase() || tx.IsCoinStake() || (tx.IsShielded() && !tx.IsPrivacyVNext()) ||
        tx.nVersion == ANON_TXN_VERSION || hooks->IsNameTx(tx.nVersion) ||
        !tx.IsFinal(pindex->nHeight, pindex->pprev ? pindex->pprev->GetMedianTimePast() : 0))
        return MERGED_TX_SKIPPED;

    if ((int64_t)acc.vAcceptedTx.size() >= acc.nTxBudget)
        return MERGED_TX_SKIPPED;
    // From the 5205 fork a duplicate is found first and charged a fixed 32 bytes.
    if (IsDAGWorkActiveAtHeight(pindex->nHeight))
    {
        // Past the budget every tx is skipped either way; no index read.
        if (acc.nExaminedBytes > MAX_BLOCK_SIZE)
            return MERGED_TX_SKIPPED;
        const uint256 hashDup = tx.GetHash();
        bool fDup = acc.setTxids.count(hashDup) || mapQueuedChanges.count(hashDup);
        if (!fDup)
        {
            CTxIndex txindexDup;
            const TxDBReadStatus dupStatus = txdb.ReadTxIndexStatus(hashDup, txindexDup);
            if (dupStatus == TXDB_READ_ERROR)
                return MERGED_TX_LOCAL_ERROR;
            fDup = dupStatus == TXDB_READ_FOUND;
        }
        if (fDup)
        {
            acc.nExaminedBytes += 32;
            return MERGED_TX_SKIPPED;
        }
    }
    // The budget covers every examined tx.
    const unsigned int nTxBytes = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    acc.nExaminedBytes += nTxBytes;
    acc.nSigOps += tx.GetLegacySigOpCount();
    if (acc.nExaminedBytes > MAX_BLOCK_SIZE || acc.nSigOps > MAX_BLOCK_SIGOPS)
        return MERGED_TX_SKIPPED;
    if (!tx.CheckTransaction())
        return MERGED_TX_SKIPPED;

    const uint256 hashTx = tx.GetHash();
    if (acc.setTxids.count(hashTx) || mapQueuedChanges.count(hashTx))
        return MERGED_TX_SKIPPED;
    CTxIndex txindexOld;
    const TxDBReadStatus status = txdb.ReadTxIndexStatus(hashTx, txindexOld);
    if (status == TXDB_READ_ERROR)
        return MERGED_TX_LOCAL_ERROR;
    if (status == TXDB_READ_FOUND)
        return MERGED_TX_SKIPPED;

    for (const CTxIn& txin : tx.vin)
    {
        const MergedTxResult r = MergedInputUsable(txdb, txin.prevout, mapQueuedChanges);
        if (r != MERGED_TX_ACCEPTED)
            return r;
    }

    MapPrevTx mapInputs;
    bool fInvalid = false;
    if (!tx.FetchInputs(txdb, mapQueuedChanges, true, false, mapInputs, fInvalid))
        return fInvalid ? MERGED_TX_SKIPPED : MERGED_TX_LOCAL_ERROR;
    acc.nSigOps += tx.GetP2SHSigOpCount(mapInputs);
    if (acc.nSigOps > MAX_BLOCK_SIGOPS)
        return MERGED_TX_SKIPPED;

    int64_t nTxValueIn = 0, nTxValueOut = 0;
    try
    {
        nTxValueIn = tx.GetValueIn(mapInputs);
        nTxValueOut = tx.GetValueOut();
    }
    catch (const std::runtime_error&)
    {
        return MERGED_TX_SKIPPED;
    }

    int64_t nDeclaredFee = 0, nPoolAfter = acc.nPool;
    std::vector<uint256> vSpentKeys, vAttestedKeys;
    if (tx.IsPrivacyVNext())
    {
        int64_t nAbsorbed = 0, nReleased = 0;
        const MergedTxResult r = CheckMergedPrivacyVNext(
            txdb, tx, pindex, acc, nAbsorbed, nReleased, nDeclaredFee, nPoolAfter,
            vSpentKeys, vAttestedKeys);
        if (r != MERGED_TX_ACCEPTED)
            return r;
        if (nAbsorbed > std::numeric_limits<int64_t>::max() - nTxValueOut ||
            nReleased > std::numeric_limits<int64_t>::max() - nTxValueIn)
            return MERGED_TX_SKIPPED;
        nTxValueOut += nAbsorbed;
        nTxValueIn += nReleased;
    }

    // Undo log for the entries ConnectInputs rewrites.
    std::vector<std::pair<uint256, std::pair<bool, CTxIndex> > > vUndo;
    std::set<uint256> setSaved;
    for (const CTxIn& txin : tx.vin)
    {
        if (!setSaved.insert(txin.prevout.hash).second)
            continue;
        std::map<uint256, CTxIndex>::const_iterator it = mapQueuedChanges.find(txin.prevout.hash);
        vUndo.push_back(std::make_pair(txin.prevout.hash, it != mapQueuedChanges.end()
                                           ? std::make_pair(true, it->second)
                                           : std::make_pair(false, CTxIndex())));
    }
    // A merged tx failing ConnectInputs is skipped, never a local error.
    // A merged migration is never fee-exempt; it waits for a canonical block.
    bool fMigrationExempt = false;
    if (!tx.ConnectInputs(txdb, mapInputs, mapQueuedChanges, posTx, pindex, true, false, flags,
                          true, false, false, -1, 0, true, &fMigrationExempt) ||
        fMigrationExempt)
    {
        for (size_t i = vUndo.size(); i-- > 0; )
        {
            if (vUndo[i].second.first)
                mapQueuedChanges[vUndo[i].first] = vUndo[i].second.second;
            else
                mapQueuedChanges.erase(vUndo[i].first);
        }
        return fShutdown ? MERGED_TX_LOCAL_ERROR : MERGED_TX_SKIPPED;
    }

    mapQueuedChanges[hashTx] = CTxIndex(posTx, tx.vout.size());
    if (tx.IsPrivacyVNext())
    {
        acc.nPool = nPoolAfter;
        acc.nIV5FeeSum += nDeclaredFee;
        AppendPrivacyVNextConflictTags(tx, acc.setConflictTags);
        acc.setSpentKeyImages.insert(vSpentKeys.begin(), vSpentKeys.end());
        acc.setAttestedKeyImages.insert(vAttestedKeys.begin(), vAttestedKeys.end());
    }
    std::vector<CTxOut> vSpentOuts;
    if (GetSpentOutputs(tx, &mapInputs, NULL, vSpentOuts))
        ApplyTxToUtxoMuHash(acc.utxoDelta, tx, vSpentOuts, true);
    acc.vAcceptedTx.push_back(tx);
    acc.setTxids.insert(hashTx);
    for (const CTxIn& txin : tx.vin)
        acc.setSpent.insert(txin.prevout);
    for (const CTxOut& out : tx.vout)
        if (out.scriptPubKey.IsUnspendable())
            acc.nBurned += out.nValue;
    acc.nValueIn += nTxValueIn;
    acc.nValueOut += nTxValueOut;
    acc.nFees += nTxValueIn - nTxValueOut;
    acc.mapFeesByBlock[hashCarrying] += nTxValueIn - nTxValueOut - nDeclaredFee;
    acc.mapTxFee[hashTx] = std::make_pair(hashCarrying, nTxValueIn - nTxValueOut - nDeclaredFee);
    return MERGED_TX_ACCEPTED;
}

// Applies merged txs before the block's own; invalid ones are skipped.
bool AcceptMergesetTxs(CTxDB& txdb, CBlockIndex* pindex,
                       const std::vector<std::pair<uint256, bool> >& vMergeSet, unsigned int flags,
                       std::map<uint256, CTxIndex>& mapQueuedChanges,
                       CMergesetAcceptance& acc, std::string& strError)
{
    for (const std::pair<uint256, bool>& merged : vMergeSet)
    {
        std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(merged.first);
        if (mi == mapBlockIndex.end() || !mi->second)
        {
            strError = "merged block index missing";
            return false;
        }
        CBlockIndex* pindexMerged = mi->second;

        if (pindex->pprev && pindex->pprev->GetAncestor(pindexMerged->nHeight) == pindexMerged)
            continue;

        uint256 hashMergedBy;
        if (txdb.ReadDAGMergedBy(merged.first, hashMergedBy))
        {
            std::map<uint256, CBlockIndex*>::iterator bi = mapBlockIndex.find(hashMergedBy);
            if (bi != mapBlockIndex.end() && bi->second && pindex->pprev &&
                pindex->pprev->GetAncestor(bi->second->nHeight) == bi->second)
                continue;
        }
        acc.rec.vMergedBlocks.push_back(merged.first);

        CBlock blockMerged;
        if (!blockMerged.ReadFromDisk(pindexMerged))
        {
            strError = "merged block body unreadable";
            return false;
        }
        CScript payee;
        if (!blockMerged.vtx.empty() && GetMergesetPayee(blockMerged.vtx[0], payee))
            acc.mapPayee[merged.first] = payee;
        acc.mapBlockBytes[merged.first] =
            ::GetSerializeSize(blockMerged, SER_NETWORK, PROTOCOL_VERSION);
        unsigned int nTxPos = pindexMerged->nBlockPos +
            ::GetSerializeSize(CBlock(), SER_DISK, CLIENT_VERSION) -
            (2 * GetSizeOfCompactSize(0)) + GetSizeOfCompactSize(blockMerged.vtx.size());
        for (size_t i = 0; i < blockMerged.vtx.size(); i++)
        {
            const CTransaction& tx = blockMerged.vtx[i];
            const CDiskTxPos posTx(pindexMerged->nFile, pindexMerged->nBlockPos, nTxPos);
            nTxPos += ::GetSerializeSize(tx, SER_DISK, CLIENT_VERSION);
            if (i == 0)
                continue;
            const MergedTxResult r = AcceptMergedTx(txdb, tx, posTx, pindex, flags,
                                                    mapQueuedChanges, acc, merged.first);
            if (r == MERGED_TX_LOCAL_ERROR)
            {
                strError = strprintf("local failure validating merged tx %s",
                                     tx.GetHash().ToString().substr(0, 20).c_str());
                return false;
            }
            if (r == MERGED_TX_ACCEPTED)
                acc.rec.vAccepted.push_back(std::make_pair(merged.first, tx.GetHash()));
            else
                acc.rec.vSkipped.push_back(tx.GetHash());
        }
    }
    return true;
}

} // namespace

bool MergesetOwnTxKeyConflict(const CTransaction& tx, const std::set<uint256>& setSpentKeyImages,
                              const std::set<uint256>& setAttestedKeyImages)
{
    if (!tx.IsPrivacyVNext() || (setSpentKeyImages.empty() && setAttestedKeyImages.empty()))
        return false;
    PrivacyVNextStateEffects effects;
    if (!ExtractPrivacyVNextPayloadEffects(static_cast<uint32_t>(tx.nVersion),
                                           tx.privacyVNext.vchPayload, effects).IsValid())
        return false;
    for (size_t i = 0; i < effects.keyImages.size(); ++i)
        if (setAttestedKeyImages.count(DigestToUint256(effects.keyImages[i])))
            return true;
    for (size_t i = 0; i < effects.attestationKeyImages.size(); ++i)
        if (setSpentKeyImages.count(DigestToUint256(effects.attestationKeyImages[i])))
            return true;
    return false;
}

namespace
{
// Own txs a merged tx applied or conflicts with; duplicates do not propagate.
std::set<uint256> GetMergesetOwnSkips(const CBlock& block, const CMergesetAcceptance& acc)
{
    std::set<uint256> setSkipped, setPropagating;
    const bool fRawKeys = !acc.setSpentKeyImages.empty() || !acc.setAttestedKeyImages.empty();
    for (const CTransaction& tx : block.vtx)
    {
        if (tx.IsCoinBase())
            continue;
        const uint256 hashTx = tx.GetHash();
        if (acc.setTxids.count(hashTx))
        {
            setSkipped.insert(hashTx);
            continue;
        }
        bool fConflict = TransactionConflictsWithDAGSiblingSpends(tx, acc.setSpent, acc.setConflictTags);
        for (const CTxIn& txin : tx.vin)
            fConflict = fConflict || setPropagating.count(txin.prevout.hash) > 0;
        if (!fConflict && fRawKeys)
            fConflict = MergesetOwnTxKeyConflict(tx, acc.setSpentKeyImages, acc.setAttestedKeyImages);
        if (fConflict)
        {
            setSkipped.insert(hashTx);
            setPropagating.insert(hashTx);
        }
    }
    return setSkipped;
}
} // namespace

int64_t GetMergesetEpochTxCeiling(int nHeight)
{
    const int nEpochEnd = GetEpochBoundaryHeight(GetEpochForHeight(nHeight) + 1, nHeight) - 1;
    return (int64_t)EPOCHSTATE_VNEXT_MAX_ACTIVE_TXS - std::max(0, nEpochEnd - nHeight);
}

bool GetMergesetWithheldCNForEpoch(CTxDB& txdb, const CBlockIndex* pindexPrev, int nSettlementEpoch,
                                   int64_t& nWithheld)
{
    nWithheld = 0;
    int nBegin = 0, nEnd = 0;
    if (!pindexPrev || !IsMergesetConfigured() || !GetFinalityAccrualRange(nSettlementEpoch, nBegin, nEnd))
        return true;
    const int nFirst = std::max(nBegin, FORK_HEIGHT_MERGESET);
    if (nEnd - 1 < nFirst || pindexPrev->nHeight < nEnd - 1)
        return true;
    for (const CBlockIndex* p = pindexPrev->GetAncestor(nEnd - 1); p && p->nHeight >= nFirst; p = p->pprev)
    {
        CMergesetAcceptRecord rec;
        if (!txdb.ReadMergesetAccept(p->GetBlockHash(), rec))
            return false;
        nWithheld += rec.nWithheldCN;
    }
    return true;
}

bool GetMergesetEpochActiveTxsBefore(CTxDB& txdb, const CBlockIndex* pindexPrev, int nHeight,
                                     int64_t& nCount)
{
    nCount = 0;
    if (!pindexPrev || !IsMergesetActiveAtHeight(pindexPrev->nHeight) ||
        GetEpochForHeight(pindexPrev->nHeight) != GetEpochForHeight(nHeight))
        return true;
    CMergesetAcceptRecord rec;
    if (!txdb.ReadMergesetAccept(pindexPrev->GetBlockHash(), rec))
        return false;
    nCount = rec.nEpochActiveTxs;
    return true;
}

// Test hook: the examined-byte charge of one merged tx at nHeight after setSeen.
uint64_t TestMergedTxExaminedBytes(const CTransaction& tx, int nHeight,
                                   const std::set<uint256>& setSeen, bool& fAccepted)
{
    CTxDB txdb("r");
    CBlockIndex index;
    index.nHeight = nHeight;
    CMergesetAcceptance acc;
    acc.setTxids = setSeen;
    std::map<uint256, CTxIndex> mapQueued;
    fAccepted = AcceptMergedTx(txdb, tx, CDiskTxPos(1, 1, 1), &index, 0, mapQueued, acc,
                               uint256(1)) == MERGED_TX_ACCEPTED;
    return acc.nExaminedBytes;
}

// Merged txs from their carrying blocks.
bool ReadMergesetAcceptedTxs(const CMergesetAcceptRecord& rec, std::vector<CTransaction>& vTxs);

// Rendezvous records carried by merged txs this block applied.
void NoteMergedMixRendezvousTxs(const std::vector<CTransaction>& vAccepted, unsigned int nTime,
                                bool fConnect)
{
    if (vAccepted.empty())
        return;
    CBlock merged;
    merged.nTime = nTime;
    merged.vtx = vAccepted;
    NoteMixRendezvousBlock(merged, std::set<uint256>(), fConnect);
}

static void NoteMergedMixRendezvous(CTxDB& txdb, const CBlock& block, const CBlockIndex* pindex,
                                    bool fConnect)
{
    CMergesetAcceptRecord rec;
    if (!IsMergesetActiveAtHeight(pindex->nHeight) ||
        !txdb.ReadMergesetAccept(pindex->GetBlockHash(), rec) || rec.vAccepted.empty())
        return;
    std::vector<CTransaction> vAccepted;
    if (!ReadMergesetAcceptedTxs(rec, vAccepted))
        return;
    NoteMergedMixRendezvousTxs(vAccepted, block.nTime, fConnect);
}

bool ReadMergesetAcceptedTxs(const CMergesetAcceptRecord& rec, std::vector<CTransaction>& vTxs)
{
    vTxs.clear();
    std::map<uint256, CBlock> mapCarrying;
    for (const std::pair<uint256, uint256>& accepted : rec.vAccepted)
    {
        std::map<uint256, CBlock>::iterator ci = mapCarrying.find(accepted.first);
        if (ci == mapCarrying.end())
        {
            std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(accepted.first);
            CBlock blockCarrying;
            if (mi == mapBlockIndex.end() || !mi->second || !blockCarrying.ReadFromDisk(mi->second))
                return false;
            ci = mapCarrying.insert(std::make_pair(accepted.first, blockCarrying)).first;
        }
        bool fFound = false;
        for (const CTransaction& tx : ci->second.vtx)
        {
            if (tx.GetHash() == accepted.second)
            {
                vTxs.push_back(tx);
                fFound = true;
                break;
            }
        }
        if (!fFound)
            return false;
    }
    return true;
}

bool SimulateMergesetAcceptance(CTxDB& txdb, CBlockIndex* pindexTemplate,
                                const std::vector<std::pair<uint256, bool> >& vMergeSet,
                                int64_t nTxBudget, CMergesetSimulation& sim, std::string& strError)
{
    std::map<uint256, CTxIndex> mapQueuedChanges;
    CMergesetAcceptance acc;
    acc.nTxBudget = nTxBudget;
    const unsigned int flags = pindexTemplate->nHeight >= FORK_HEIGHT_TIGHTER_DRIFT
        ? (MANDATORY_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_STRICTENC | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY)
        : (unsigned int)SCRIPT_VERIFY_NONE;
    if (!AcceptMergesetTxs(txdb, pindexTemplate, vMergeSet, flags, mapQueuedChanges, acc, strError))
        return false;
    sim.rec = acc.rec;
    sim.setTxids = acc.setTxids;
    sim.setSpent = acc.setSpent;
    sim.setConflictTags = acc.setConflictTags;
    sim.nFees = acc.nFees;
    sim.nIV5FeeSum = acc.nIV5FeeSum;
    sim.mapFeesByBlock = acc.mapFeesByBlock;
    sim.mapPayee = acc.mapPayee;
    sim.mapBlockBytes = acc.mapBlockBytes;
    sim.setSpentKeyImages = acc.setSpentKeyImages;
    sim.setAttestedKeyImages = acc.setAttestedKeyImages;
    sim.nAccepted = acc.vAcceptedTx.size();
    return true;
}

static const unsigned char MERGESET_PAYEE_TAG[4] = { 'I', 'P', 'A', 'Y' };
static const unsigned char MERGESET_ACCEPT_TAG[4] = { 'I', 'A', 'C', 'C' };

uint256 GetMergesetAcceptanceHash(const CMergesetAcceptRecord& rec, const uint256& hashUtxo)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova/mergeset/acceptance/v1") << rec.vMergedBlocks << rec.vAccepted
       << rec.vSkipped << hashUtxo;
    return ss.GetHash();
}

bool GetMergesetUtxoDigest(CTxDB& txdb, int nHeight, uint256& hashUtxo)
{
    MuHash3072 hash;
    const TxDBReadStatus nRead = txdb.ReadUtxoMuHash(hash);
    if (nRead == TXDB_READ_ERROR || (nRead == TXDB_READ_NOT_FOUND && nHeight != GetForkHeightMergeset()))
        return false;
    hash.Finalize(hashUtxo);
    return true;
}

// Inserts what a tx creates and removes what it spends; fConnect false undoes it.
static void ApplyTxToUtxoMuHash(MuHash3072& hash, const CTransaction& tx,
                                const std::vector<CTxOut>& vSpent, bool fConnect)
{
    for (size_t i = 0; i < tx.vout.size(); i++)
    {
        if (tx.vout[i].scriptPubKey.IsUnspendable())
            continue;
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << COutPoint(tx.GetHash(), i) << tx.vout[i];
        std::vector<unsigned char> v(ss.begin(), ss.end());
        fConnect ? hash.Insert(v) : hash.Remove(v);
    }
    for (size_t i = 0; i < vSpent.size() && i < tx.vin.size(); i++)
    {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << tx.vin[i].prevout << vSpent[i];
        std::vector<unsigned char> v(ss.begin(), ss.end());
        fConnect ? hash.Remove(v) : hash.Insert(v);
    }
}

static bool GetSpentOutputs(const CTransaction& tx, const MapPrevTx* pInputs, CTxDB* ptxdb,
                            std::vector<CTxOut>& vSpent)
{
    vSpent.clear();
    if (tx.IsCoinBase())
        return true;
    std::map<uint256, CTransaction> mapRead;
    for (const CTxIn& txin : tx.vin)
    {
        const CTransaction* pPrev = NULL;
        if (pInputs)
        {
            MapPrevTx::const_iterator mi = pInputs->find(txin.prevout.hash);
            if (mi == pInputs->end())
                return false;
            pPrev = &mi->second.second;
        }
        else
        {
            std::map<uint256, CTransaction>::iterator mi = mapRead.find(txin.prevout.hash);
            if (mi == mapRead.end())
            {
                CTransaction txPrev;
                if (!ptxdb || !ptxdb->ReadDiskTx(txin.prevout.hash, txPrev))
                    return false;
                mi = mapRead.insert(std::make_pair(txin.prevout.hash, txPrev)).first;
            }
            pPrev = &mi->second;
        }
        if (txin.prevout.n >= pPrev->vout.size())
            return false;
        vSpent.push_back(pPrev->vout[txin.prevout.n]);
    }
    return true;
}

CScript GetMergesetAcceptanceScript(const uint256& hash)
{
    std::vector<unsigned char> vData(MERGESET_ACCEPT_TAG, MERGESET_ACCEPT_TAG + 4);
    vData.insert(vData.end(), hash.begin(), hash.end());
    return CScript() << OP_RETURN << vData;
}
static const int MERGESET_REWARD_WINDOW = 300;

bool GetMergesetPayee(const CTransaction& coinbase, CScript& payee)
{
    for (const CTxOut& out : coinbase.vout)
    {
        CScript::const_iterator pc = out.scriptPubKey.begin();
        opcodetype opcode;
        std::vector<unsigned char> vData;
        if (!out.scriptPubKey.GetOp(pc, opcode) || opcode != OP_RETURN ||
            !out.scriptPubKey.GetOp(pc, opcode, vData) || pc != out.scriptPubKey.end() ||
            vData.size() <= 4 || vData.size() > 4 + 35 ||
            !std::equal(MERGESET_PAYEE_TAG, MERGESET_PAYEE_TAG + 4, vData.begin()))
            continue;
        const CScript script(vData.begin() + 4, vData.end());
        txnouttype type;
        std::vector<std::vector<unsigned char> > vSolutions;
        if (!Solver(script, type, vSolutions) ||
            (type != TX_PUBKEYHASH && type != TX_SCRIPTHASH && type != TX_PUBKEY))
            return false;
        payee = script;
        return true;
    }
    return false;
}

static int64_t ScaleAmount(int64_t nValue, int64_t nNum, int64_t nDen)
{
    if (nValue <= 0 || nDen <= 0)
        return 0;
    return (int64_t)(((__int128)nValue * nNum) / nDen);
}

// Equal scaled reward per paid blue block: k = (window target + carry/4) / window base.
bool ComputeMergesetReward(CTxDB& txdb, const CBlockIndex* pindexPrev, int nHeight,
                           int64_t nSubsidy, int64_t nIssuance, int64_t nCommitted,
                           const std::vector<std::pair<uint256, bool> >& vMergeSet,
                           const std::map<uint256, int64_t>& mapFeesByBlock,
                           const std::map<uint256, CScript>& mapPayee,
                           const std::map<uint256, unsigned int>& mapBlockBytes,
                           CMergesetReward& reward, std::string& strError)
{
    reward = CMergesetReward();
    CMergesetAcceptRecord recPrev, recWindow;
    if (pindexPrev && IsMergesetActiveAtHeight(pindexPrev->nHeight) &&
        !txdb.ReadMergesetAccept(pindexPrev->GetBlockHash(), recPrev))
    {
        strError = "parent mergeset record missing";
        return false;
    }
    const int nWindowHeight = pindexPrev ? pindexPrev->nHeight - MERGESET_REWARD_WINDOW : -1;
    if (nWindowHeight >= 0 && IsMergesetActiveAtHeight(nWindowHeight))
    {
        const CBlockIndex* pindexWindow = pindexPrev->GetAncestor(nWindowHeight);
        if (!pindexWindow || !txdb.ReadMergesetAccept(pindexWindow->GetBlockHash(), recWindow))
        {
            strError = "window mergeset record missing";
            return false;
        }
    }
    const int64_t nWindowTarget = recPrev.nCumTarget - recWindow.nCumTarget;
    const int64_t nWindowBase = recPrev.nCumBase - recWindow.nCumBase;
    const int64_t nCarry = recPrev.nCumTarget - recPrev.nCumPaid;
    int64_t nNum = 1, nDen = 1;
    if (nWindowBase > 0)
    {
        nNum = std::max<int64_t>(0, nWindowTarget + nCarry / 4);
        nDen = nWindowBase;
        if (nNum > nDen)
            nNum = nDen;
    }

    const int64_t nReserve = std::min(GetFinalityReservePerBlock(nHeight), nIssuance);
    const int64_t nOwnBase = nIssuance - nReserve;
    // Unpenalized base keeps payouts independent of this block's size.
    const int64_t nOwnFullBase =
        std::max<int64_t>(0, nSubsidy - std::min(GetFinalityReservePerBlock(nHeight), nSubsidy));

    struct PaidBlock { CScript payee; int64_t nBase; int64_t nReserve; int64_t nFees; };
    std::vector<PaidBlock> vPaid;
    int64_t nPaidBase = nOwnFullBase;
    for (const std::pair<uint256, bool>& merged : vMergeSet)
    {
        std::map<uint256, CScript>::const_iterator pi = mapPayee.find(merged.first);
        std::map<uint256, CBlockIndex*>::const_iterator bi = mapBlockIndex.find(merged.first);
        std::map<uint256, unsigned int>::const_iterator si = mapBlockBytes.find(merged.first);
        if (!merged.second || pi == mapPayee.end() || bi == mapBlockIndex.end() || !bi->second ||
            si == mapBlockBytes.end() || !IsMergesetActiveAtHeight(bi->second->nHeight))
            continue;
        PaidBlock paid;
        const int64_t nPenalized = ApplyBlockSizePenaltyBytes(nSubsidy, si->second, bi->second->pprev);
        paid.nReserve = std::min(GetFinalityReservePerBlock(nHeight), nPenalized);
        paid.nBase = nPenalized - paid.nReserve;
        std::map<uint256, int64_t>::const_iterator fi = mapFeesByBlock.find(merged.first);
        paid.nFees = (fi != mapFeesByBlock.end() && fi->second > 0) ? fi->second : 0;
        paid.payee = pi->second;
        vPaid.push_back(paid);
        nPaidBase += paid.nBase;
    }

    // Hard budget: paid never exceeds target.
    const int64_t nBudget = nOwnFullBase + std::max<int64_t>(0, nCarry);
    if (nPaidBase > 0 && (__int128)nNum * nPaidBase > (__int128)nBudget * nDen)
    {
        nNum = nBudget;
        nDen = nPaidBase;
    }

    const int64_t nOwnPaid = ScaleAmount(nOwnBase, nNum, nDen);
    reward.nOwnIssuance = nReserve + nOwnPaid;
    int64_t nRemaining = GetRemainingIssuance(pindexPrev, nCommitted);
    nRemaining = nRemaining > reward.nOwnIssuance ? nRemaining - reward.nOwnIssuance : 0;

    int64_t nCountedBase = nOwnFullBase, nPaid = nOwnPaid;
    for (const PaidBlock& paid : vPaid)
    {
        const int64_t nScaled = ScaleAmount(paid.nBase, nNum, nDen);
        if (nScaled > nRemaining)
            continue;
        const CBlockSubsidySplit split = CBlockSubsidySplit::ForBlock(
            nHeight, paid.nReserve + nScaled, paid.nFees, CollateralnodeShare::Paid);
        if (split.Producer() > 0)
            reward.vPayouts.push_back(std::make_pair(paid.payee, split.Producer()));
        reward.nExtraCollateralnode += split.Collateralnode();
        reward.nBlueFees += paid.nFees;
        nRemaining -= nScaled;
        nCountedBase += paid.nBase;
        nPaid += nScaled;
    }
    reward.nCumTarget = recPrev.nCumTarget + nOwnFullBase;
    reward.nCumBase = recPrev.nCumBase + nCountedBase;
    reward.nCumPaid = recPrev.nCumPaid + nPaid;
    return true;
}

bool CBlock::PrepareConnectBlock(CTxDB& txdb, CBlockIndex* pindex, bool fJustCheck) const
{
    if (txdb.IsTxnActive())
        return error("PrepareConnectBlock() : chain transaction already active");
    if (!pindexBest || pindexBest->GetBlockHash() != hashPrevBlock ||
        IsCNPayeeActiveAtHeight(pindex->nHeight) ||
        !CollateralnodePaymentRuleApplies(fJustCheck, GetBlockTime(), GetTime(),
            CollateralnodePaymentsEnabledAtHeight(pindex->nHeight), IsInitialBlockDownload()))
        return true;
    if (IsProofOfStake() &&
        (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE ||
         vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_V2 ||
         vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_COLD))
        return true;
    return GetCollateralnodeRanks(pindexBest);
}

bool CBlock::ConnectBlock(CTxDB& txdb, CBlockIndex* pindex, bool fJustCheck,
                          bool fWriteNames, ConnectResult* pResult)
{
    // Name, wallet, UI and notification effects are replayed by best-chain callers after the
    // durable tip is published; the argument is kept for source compatibility.
    (void)fWriteNames;
    // Consensus-invalid is the default; only a site identifying a local read/write/resource
    // condition downgrades it.
    if (pResult)
        *pResult = CONNECT_RESULT_INVALID;
    const auto TransientFailure = [&](bool fReturn) -> bool {
        if (pResult)
            *pResult = CONNECT_RESULT_TRANSIENT;
        return fReturn;
    };
    const auto Connected = [&]() -> bool {
        if (pResult)
            *pResult = CONNECT_RESULT_OK;
        return true;
    };
    // A verdict persists only if the site scored it. Every deterministic rejection here
    // is a DoS(...) return, so an INVALID result reached without raising nDoS came from a
    // bare return -- a clock or local read condition -- and is downgraded on exit.
    struct CVerdictScopeGuard
    {
        ConnectResult* pResult;
        const CBlock& block;
        const int nDoSAtEntry;
        ~CVerdictScopeGuard()
        {
            if (pResult && *pResult == CONNECT_RESULT_INVALID && block.nDoS <= nDoSAtEntry)
                *pResult = CONNECT_RESULT_TRANSIENT;
        }
    } verdictGuard = { pResult, *this, nDoS };

    BLOCK_PHASE(BP_CONNECTBLOCK);
    if (!fJustCheck)
        BlockProfileNoteHeight(pindex->nHeight);

    // Answered once, by ancestry and never by height: a fabricated low fork is not below
    // the assume-valid block and must not skip its proofs.
    const bool fAssumeValidBlock = IsPrivacyVNextAssumeValidAncestor(pindex);
    BlockProfileCount(fAssumeValidBlock ? "av_gate_open" : "av_gate_closed", 1);
    int64_t nConnectBlockStart = GetTimeMillis();
    int64_t nConnectCheckStart = GetTimeMillis();

    // Check it again in case a previous version let a bad block in, but skip BlockSig checking
    if (!CheckBlock(!fJustCheck, !fJustCheck, false))
        return false;
    int64_t nConnectCheckMs = GetTimeMillis() - nConnectCheckStart;

    if (pindex->nHeight >= FORK_HEIGHT_DAG && IsProofOfStake())
        return DoS(100, error("ConnectBlock() : proof-of-stake blocks are not allowed after DAG fork"));

    // Defense in depth (mirrors AcceptBlock): no coinstake of any shape outside
    // vtx[1] of a proof-of-stake block. Scanned over the RAW tx list — a
    // DAG-skipped coinstake must still invalidate the block.
    if (pindex->nHeight >= FORK_HEIGHT_SHIELDED)
    {
        for (unsigned int i = 2; i < vtx.size(); i++)
            if (vtx[i].IsCoinStake())
                return DoS(100, error("ConnectBlock() : coinstake at tx index %u (only vtx[1] of a proof-of-stake block may be a coinstake)", i));
    }

    // strict script verification post-fork
    unsigned int flags = SCRIPT_VERIFY_NONE;

    if (pindex->nHeight == 2080000 && GetHash() == uint256("0x000000001f9f67efdef5c02fc3da51f308011443c9e5dae6a79a11dba88525e8"))
        return DoS(100, error("ConnectBlock() : reject block from bad chain"));

    // Strict script verification after fork height
    if (pindex->nHeight >= FORK_HEIGHT_TIGHTER_DRIFT)
    {
        flags = MANDATORY_SCRIPT_VERIFY_FLAGS |
                SCRIPT_VERIFY_STRICTENC |
                SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    }

    //// issue here: it doesn't know the version
    unsigned int nTxPos;
    if (fJustCheck)
        // FetchInputs treats CDiskTxPos(1,1,1) as a special "refer to memorypool" indicator
        // Since we're just checking the block and not actually connecting it, it might not (and probably shouldn't) be on the disk to get the transaction from
        nTxPos = 1;
    else
        nTxPos = pindex->nBlockPos + ::GetSerializeSize(CBlock(), SER_DISK, CLIENT_VERSION) - (2 * GetSizeOfCompactSize(0)) + GetSizeOfCompactSize(vtx.size());

    map<uint256, CTxIndex> mapQueuedChanges;
    int64_t nFees = 0;
    int64_t nValueIn = 0;
    int64_t nValueOut = 0;
    // Note-vote entitlements this block pays into the pool, counted inside nValueOut.
    int64_t nNoteVoteMintBlock = 0;
    int64_t nAmountBurned = 0;
    int64_t nStakeReward = 0;
    unsigned int nBlockMigrations = 0;
    // Declared IV5 fees of this block's active transactions. From the fee-note fork
    // on this sum leaves the transparent coinbase allowance and is the exact value a
    // coinbase note may credit to the pool. One derivation feeds both.
    int64_t nIV5FeeSum = 0;
    unsigned int nSigOps = 0;

    //DiskTxPos pos(pindex->GetBlockPos(), GetSizeOfCompactSize(vtx.size()));
    CDiskTxPos pos(pindex->nFile, pindex->nBlockPos, nTxPos);
    std::vector<std::pair<uint256, CDiskTxPos> > vPos;
    vPos.reserve(vtx.size());

    std::vector<CAmount> vFees (vtx.size(), 0);

    // Mergeset fork: merged txs first, conflicting own txs skipped.
    const bool fMergeset = IsMergesetActiveAtHeight(pindex->nHeight);
    CMergesetAcceptance mergeset;
    std::vector<std::pair<uint256, bool> > vMergeSet;
    int64_t nEpochActiveBefore = 0;
    bool fCNSharedToStakers = false;
    MuHash3072 utxoState, utxoBlockDelta;
    uint256 hashUtxoBefore;
    if (IsMergesetActiveAtHeight(pindex->nHeight))
    {
        const TxDBReadStatus nUtxoRead = txdb.ReadUtxoMuHash(utxoState);
        if (nUtxoRead == TXDB_READ_ERROR ||
            (nUtxoRead == TXDB_READ_NOT_FOUND && pindex->nHeight != GetForkHeightMergeset()))
            return TransientFailure(error("ConnectBlock() : UTXO hash record missing or unreadable"));
        MuHash3072 utxoCopy = utxoState;
        utxoCopy.Finalize(hashUtxoBefore);
    }
    if (fMergeset)
    {
        std::string strMergesetError;
        if (!GetMergesetEpochActiveTxsBefore(txdb, pindex->pprev, pindex->nHeight, nEpochActiveBefore))
            return TransientFailure(error("ConnectBlock() : parent mergeset record missing"));
        mergeset.nTxBudget = GetMergesetEpochTxCeiling(pindex->nHeight) - nEpochActiveBefore - 1;
        if (!g_dagManager.GetDAGMergeSet(pindex->GetBlockHash(), vMergeSet, strMergesetError) ||
            !AcceptMergesetTxs(txdb, pindex, vMergeSet, flags, mapQueuedChanges, mergeset,
                               strMergesetError))
            return TransientFailure(error("ConnectBlock() : mergeset acceptance for %s: %s",
                                          pindex->GetBlockHash().ToString().substr(0,20).c_str(),
                                          strMergesetError.c_str()));
        nValueIn += mergeset.nValueIn;
        nValueOut += mergeset.nValueOut;
        nFees += mergeset.nFees;
        nAmountBurned += mergeset.nBurned;
        nIV5FeeSum += mergeset.nIV5FeeSum;
    }

    // IDAG: skipped transactions are a deterministic inactive subgraph.
    // Every consensus consumer below must use this same filtered block view.
    bool fSkipSetIncomplete = false;
    std::set<uint256> setDAGSkippedTxs = fMergeset
        ? GetMergesetOwnSkips(*this, mergeset)
        : GetDAGSkippedTxsForBlock(*this, pindex, &fSkipSetIncomplete);
    if (fSkipSetIncomplete)
        return TransientFailure(error("ConnectBlock() : DAG sibling set for %s is incomplete on this node "
                                      "(missing vertex or unreadable sibling)",
                                      pindex->GetBlockHash().ToString().substr(0,20).c_str()));
    if (fMergeset)
    {
        // The acceptance outcome is committed, so a node whose acceptance diverges fails here.
        const CScript scriptAccept =
            GetMergesetAcceptanceScript(GetMergesetAcceptanceHash(mergeset.rec, hashUtxoBefore));
        int nCommitments = 0, nMatching = 0;
        for (const CTxOut& out : vtx[0].vout)
        {
            if (out.scriptPubKey.size() == scriptAccept.size() &&
                std::equal(scriptAccept.begin(), scriptAccept.begin() + 6, out.scriptPubKey.begin()))
            {
                ++nCommitments;
                if (out.scriptPubKey == scriptAccept && out.nValue == 0)
                    ++nMatching;
            }
        }
        if (nCommitments != 1 || nMatching != 1)
            return DoS(100, error("ConnectBlock() : mergeset acceptance commitment missing or wrong"));

        mergeset.rec.nEpochActiveTxs = nEpochActiveBefore + (int64_t)mergeset.vAcceptedTx.size() +
                                       (int64_t)(vtx.size() - setDAGSkippedTxs.size());
        if (mergeset.rec.nEpochActiveTxs > GetMergesetEpochTxCeiling(pindex->nHeight))
            return DoS(100, error("ConnectBlock() : epoch active transaction cap exceeded"));
    }
    if (!fMergeset && !setDAGSkippedTxs.empty())
    {
        for (const CTransaction& tx : vtx)
        {
            if (setDAGSkippedTxs.count(tx.GetHash()) && hooks->IsNameTx(tx.nVersion))
                return DoS(100, error("ConnectBlock() : DAG conflict in name transaction %s",
                                      tx.GetHash().ToString().substr(0,10).c_str()));
        }
    }
    CBlock activeBlock;
    {
        BLOCK_PHASE(BP_CB_ACTIVESET);
        activeBlock = GetDAGActiveBlock(*this, setDAGSkippedTxs);
    }

    CCNPayeeState payeeState;
    CCNPayeeSelection cnWinner;
    const bool fCNPayee = IsCNPayeeActiveAtHeight(pindex->nHeight);
    if (fCNPayee)
    {
        if (!LoadCNPayeeState(txdb, pindex->pprev, payeeState))
            return TransientFailure(error("ConnectBlock() : CN payee state unavailable"));
        std::set<uint256> spent, attested;
        std::vector<const CTransaction*> transactions;
        for (const CTransaction& tx : mergeset.vAcceptedTx) transactions.push_back(&tx);
        for (const CTransaction& tx : activeBlock.vtx) transactions.push_back(&tx);
        for (const CTransaction* tx : transactions)
        {
            if (!tx->IsPrivacyVNext() || tx->IsCoinBase()) continue;
            PrivacyVNextStateEffects effects;
            const auto decoded = fAssumeValidBlock
                ? ExtractPrivacyVNextPayloadEffectsAssumeValid(tx->nVersion,
                      tx->privacyVNext.vchPayload, effects)
                : ExtractPrivacyVNextPayloadEffects(tx->nVersion,
                      tx->privacyVNext.vchPayload, effects);
            if (decoded.fLocalFailure)
                return TransientFailure(error("ConnectBlock() : local IV5 payload-effects failure: %s",
                                              decoded.strError.c_str()));
            if (!decoded.IsValid())
                return DoS(100, error("ConnectBlock() : invalid IV5 payload effects: %s",
                                      decoded.strError.c_str()));
            for (const auto& image : effects.keyImages)
            {
                const uint256 key = DigestToUint256(image);
                if (attested.count(key))
                    return DoS(100, error("ConnectBlock() : IV5 attestation and spend in the same block"));
                spent.insert(key);
            }
            for (const auto& image : effects.attestationKeyImages)
            {
                const uint256 key = DigestToUint256(image);
                if (spent.count(key))
                    return DoS(100, error("ConnectBlock() : IV5 attestation and spend in the same block"));
                attested.insert(key);
            }
            std::string strBindingError;
            bool fBindingLocal = false;
            if (!CheckCNPayoutAttestation(payeeState, effects, pindex->nHeight, fBindingLocal,
                                          strBindingError))
            {
                if (fBindingLocal)
                    return TransientFailure(error("ConnectBlock() : %s", strBindingError.c_str()));
                return DoS(100, error("ConnectBlock() : %s", strBindingError.c_str()));
            }
        }
        SelectCNPayee(payeeState, pindex->nHeight - 1, GetCNPayeeSeed(pindex->pprev), cnWinner);
    }
    // A capsule winner is paid inside the coinbase payload, never by a transparent output.
    const bool fCNCapsule = fCNPayee && cnWinner.kind == CN_PAYEE_CAPSULE;

    std::vector<CFinalityVote> vFinalityVotes;
    FinalityEnvelopeDecodeResult voteEnvelopeFailure = FINALITY_ENVELOPE_NO_MATCH;
    if (!ExtractFinalityVotesFromBlockForHeight(
            activeBlock, pindex->nHeight, vFinalityVotes,
            &voteEnvelopeFailure))
        return DoS(100, error(
            "ConnectBlock() : invalid finality vote envelope for height %d (decode=%d)",
            pindex->nHeight, (int)voteEnvelopeFailure));
    std::string strFinalityCapacityError;
    if (!g_finalityTracker.CheckCanonicalVoteSetCapacity(
            vFinalityVotes, pindex->nHeight, &strFinalityCapacityError))
        return DoS(100, error(
            "ConnectBlock() : canonical finality vote capacity exceeded: %s",
            strFinalityCapacityError.c_str()));
    if (!vFinalityVotes.empty() && (pindex->nHeight < FORK_HEIGHT_DAG || IsProofOfStake()))
        return DoS(100, error("ConnectBlock() : finality votes are only valid in post-DAG proof-of-work blocks"));
    std::vector<CFinalityEquivocationEvidence> vEquivocationEvidence;
    if (!ExtractFinalityEquivocationEvidenceFromBlockForHeight(
            activeBlock, pindex->nHeight, vEquivocationEvidence))
        return DoS(100, error("ConnectBlock() : invalid equivocation evidence envelope"));
    if (!vEquivocationEvidence.empty())
    {
        std::string strEvidenceError;
        if (IsProofOfStake())
            return DoS(100, error("ConnectBlock() : equivocation evidence in a proof-of-stake block"));
        if (!CheckFinalityEquivocationEvidenceForBlock(vEquivocationEvidence, pindex->nHeight,
                                                       &strEvidenceError))
            return DoS(100, error("ConnectBlock() : equivocation evidence invalid: %s",
                                  strEvidenceError.c_str()));
    }
    std::vector<CNoteFinalityVote> vNoteFinalityVotes;
    FinalityEnvelopeDecodeResult noteVoteEnvelopeFailure = FINALITY_ENVELOPE_NO_MATCH;
    if (!ExtractNoteFinalityVotesFromBlockForHeight(
            activeBlock, pindex->nHeight, vNoteFinalityVotes,
            &noteVoteEnvelopeFailure))
        return DoS(100, error(
            "ConnectBlock() : invalid note finality vote envelope for height %d (decode=%d)",
            pindex->nHeight, (int)noteVoteEnvelopeFailure));
    if (!vNoteFinalityVotes.empty() && IsProofOfStake())
        return DoS(100, error("ConnectBlock() : note finality votes are only valid in proof-of-work blocks"));
    if (vNoteFinalityVotes.size() > (size_t)FINALITY_MAX_BLOCK_NOTE_VOTES)
        return DoS(100, error("ConnectBlock() : too many note finality votes in block"));
    {
        std::map<int, int> mapBlockEpochVotes;
        for (const CNoteFinalityVote& noteVote : vNoteFinalityVotes)
            if (++mapBlockEpochVotes[noteVote.nEpoch] > GetFinalityMaxBlockNoteVotes(noteVote.nEpoch))
                return DoS(100, error("ConnectBlock() : too many note finality votes in block"));
    }
    if (IsIV5NoteVoteActiveAtHeight(pindex->nHeight))
        MemoPrivacyVNextNoteVoteShapes(pindex->GetBlockHash(), CountPrivacyVNextNoteVoteShapes(*this));
    std::vector<CFinalityTallyShare> vFinalityShares;
    if (pindex->nHeight >= FORK_HEIGHT_DAG)
        vFinalityShares = ExtractFinalityTallySharesFromBlock(activeBlock);
    if (!vFinalityShares.empty() && IsProofOfStake())
        return DoS(100, error("ConnectBlock() : finality tally shares are only valid in post-DAG proof-of-work blocks"));
    std::vector<CFinalityTallyCertificate> vFinalityCerts;
    FinalityEnvelopeDecodeResult certEnvelopeFailure = FINALITY_ENVELOPE_NO_MATCH;
    if (!ExtractFinalityTallyCertificatesFromBlockForHeight(
            activeBlock, pindex->nHeight, vFinalityCerts,
            &certEnvelopeFailure))
        return DoS(100, error(
            "ConnectBlock() : invalid finality certificate envelope for height %d (decode=%d)",
            pindex->nHeight, (int)certEnvelopeFailure));
    if (!vFinalityCerts.empty() && (pindex->nHeight < FORK_HEIGHT_DAG || IsProofOfStake()))
        return DoS(100, error("ConnectBlock() : finality tally certificates are only valid in post-DAG proof-of-work blocks"));

    // FCMP-era shielded spends (curve-tree path proofs) are rejected here. Versions at or
    // above FCMP with no shielded spend, including 2008, are untouched.
    if (pindex->nHeight >= FORK_HEIGHT_FCMP_VALIDATION)
    {
        for (unsigned int i = 1; i < activeBlock.vtx.size(); i++)
        {
            const CTransaction& tx = activeBlock.vtx[i];
            if (tx.nVersion >= SHIELDED_TX_VERSION_FCMP && !tx.vShieldedSpend.empty())
                return DoS(100, error("ConnectBlock() : tx %d carries an FCMP-era shielded spend whose membership is unverifiable; the encoding is permanently invalid", i));
        }
    }

    std::set<uint256> setBlockNullifiers;
    std::set<ec_point> setBlockAnonKeyImages;

    int64_t nTransparentValidateMicros = 0;
    int64_t nShieldedValidateMicros = 0;
    int64_t nPrivateStakeValidateMicros = 0;
    int64_t nAnonValidateMicros = 0;
    unsigned int nTransparentValidateCount = 0;
    unsigned int nShieldedValidateCount = 0;
    unsigned int nPrivateStakeValidateCount = 0;
    unsigned int nAnonValidateCount = 0;

    for (CTransaction& tx : vtx)
    {
        BLOCK_PHASE(BP_CB_TXLOOP);
        int64_t nTxValidateStart = GetTimeMicros();
        uint256 hashTx = tx.GetHash();
        unsigned int nTxSize = ::GetSerializeSize(tx, SER_DISK, CLIENT_VERSION);

        // Skip transactions whose inputs/nullifiers conflict with earlier DAG siblings.
        if (!tx.IsCoinBase() && setDAGSkippedTxs.count(hashTx))
        {
            if (fDebug)
                printf("ConnectBlock() : DAG conflict skip tx %s\n",
                       hashTx.ToString().substr(0, 20).c_str());
            if (!fJustCheck)
                nTxPos += nTxSize;
            pos.nTxPos += nTxSize;
            continue;
        }

        // Do not allow blocks that contain transactions which 'overwrite' older transactions,
        // unless those are already completely spent.
        // If such overwrites are allowed, coinbases and transactions depending upon those
        // can be duplicated to remove the ability to spend the first instance -- even after
        // being sent to another address.
        // See BIP30 and http://r6.ca/blog/20120206T005236Z.html for more information.
        // This logic is not necessary for memory pool transactions, as AcceptToMemoryPool
        // already refuses previously-known transaction ids entirely.
        // This rule was originally applied all blocks whose timestamp was after March 15, 2012, 0:00 UTC.
        // Now that the whole chain is irreversibly beyond that time it is applied to all blocks except the
        // two in the chain that violate it. This prevents exploiting the issue against nodes in their
        // initial block download.
        CTxIndex txindexOld;
        bool fHadTxIndex;
        {
            BLOCK_PHASE(BP_CB_TXINDEX_READ);
            fHadTxIndex = txdb.ReadTxIndex(hashTx, txindexOld);
        }
        if (fHadTxIndex) {
            for (CDiskTxPos &pos : txindexOld.vSpent)
                if (pos.IsNull())
                    return DoS(100, error("ConnectBlock() : transaction %s overwrites an unspent transaction",
                                          hashTx.ToString().substr(0,10).c_str()));
        }

        nSigOps += tx.GetLegacySigOpCount();
        if (nSigOps > MAX_BLOCK_SIGOPS)
            return DoS(100, error("ConnectBlock() : too many sigops"));

        CDiskTxPos posThisTx(pindex->nFile, pindex->nBlockPos, nTxPos);
        if (!fJustCheck)
            nTxPos += nTxSize;

        MapPrevTx mapInputs;
        CLegacyAnonEffectPlan anonEffectPlan;
        bool fHaveAnonEffectPlan = false;
        if (tx.IsCoinBase())
        {
            int64_t nCoinbaseValue;
            try {
                nCoinbaseValue = tx.GetValueOut();
            } catch (const std::runtime_error& e) {
                return DoS(100, error("ConnectBlock() : coinbase GetValueOut overflow: %s", e.what()));
            }
            nValueOut += nCoinbaseValue;
            // A coinbase fee note takes value into the pool, where it still exists.
            // Counting only the transparent claim here would shrink the money supply
            // by the note's amount on every block that carries one.
            if (tx.IsPrivacyVNext())
            {
                int64_t nCoinbaseAbsorbed = 0;
                int64_t nCoinbaseReleased = 0;
                bool fFlowLocalFailure = false;
                std::string strFlowError;
                bool fFlowOk;
                {
                    BLOCK_PHASE(BP_CB_VNEXT_FLOW);
                    fFlowOk = fAssumeValidBlock
                        ? GetPrivacyVNextTransparentFlowAssumeValid(
                              tx, nCoinbaseAbsorbed, nCoinbaseReleased,
                              fFlowLocalFailure, strFlowError)
                        : GetPrivacyVNextTransparentFlow(
                              tx, nCoinbaseAbsorbed, nCoinbaseReleased,
                              fFlowLocalFailure, strFlowError);
                }
                if (!fFlowOk)
                {
                    if (fFlowLocalFailure)
                    {
                        StartShutdown();
                        return TransientFailure(error(
                            "ConnectBlock() : local IV5 pool-flow failure for the coinbase: %s",
                            strFlowError.c_str()));
                    }
                    return DoS(100, error("ConnectBlock() : coinbase IV5 pool flow rejected: %s",
                                          strFlowError.c_str()));
                }
                if (nCoinbaseAbsorbed > std::numeric_limits<int64_t>::max() - nValueOut)
                    return DoS(100, error("ConnectBlock() : coinbase IV5 absorbed value overflow"));
                nValueOut += nCoinbaseAbsorbed;
            }
        }
        else
        {
            bool fInvalid;
            bool fFetchOk;
            {
                BLOCK_PHASE(BP_FETCHINPUTS);
                fFetchOk = tx.FetchInputs(txdb, mapQueuedChanges, true, false, mapInputs, fInvalid);
            }
            if (!fFetchOk)
            {
                if (fInvalid)
                    return DoS(100, error("ConnectBlock() : FetchInputs found invalid transaction %s",
                                          hashTx.ToString().substr(0,10).c_str()));
                return TransientFailure(error("ConnectBlock() : FetchInputs could not read inputs for %s",
                                              hashTx.ToString().substr(0,10).c_str()));
            }

            for (const CShieldedSpendDescription& spend : tx.vShieldedSpend)
            {
                if (!setBlockNullifiers.insert(spend.nullifier).second)
                    return DoS(100, error("ConnectBlock() : duplicate nullifier %s across txs in block",
                                          spend.nullifier.ToString().substr(0,10).c_str()));
            }

            // Add in sigops done by pay-to-script-hash inputs;
            // this is to prevent a "rogue miner" from creating
            // an incredibly-expensive-to-validate block.
            nSigOps += tx.GetP2SHSigOpCount(mapInputs);
            if (nSigOps > MAX_BLOCK_SIGOPS)
                return DoS(100, error("ConnectBlock() : too many sigops"));

            int64_t nTxValueIn = tx.GetValueIn(mapInputs);
            int64_t nTxValueOut = tx.GetValueOut();
            // Absorbed value a note finality vote minted rather than moved. It belongs in
            // the money supply and not in the block's fee pool, so it is tracked apart
            // from nTxValueOut, which feeds both.
            int64_t nTxNoteVoteMint = 0;

            if (tx.nVersion == ANON_TXN_VERSION)
            {
                // reject ring sig txs in blocks after deprecation fork
                if (pindex->nHeight >= FORK_HEIGHT_RINGSIG_DEPRECATION)
                    return DoS(100, error("ConnectBlock() : ring signature transactions deprecated after height %d", FORK_HEIGHT_RINGSIG_DEPRECATION));

                if (!tx.BuildLegacyAnonEffectPlan(
                        txdb, pindex->nHeight, setBlockAnonKeyImages,
                        anonEffectPlan, fInvalid))
                {
                    if (fInvalid)
                        return DoS(100, error("ConnectBlock() : legacy ANON effect plan is invalid for tx %s",
                                              tx.GetHash().ToString().substr(0,10).c_str()));
                    return TransientFailure(error("ConnectBlock() : legacy ANON effect plan could not read exact chain state for %s",
                                                  tx.GetHash().ToString().substr(0,10).c_str()));
                }

                if (anonEffectPlan.nValueIn < 0 ||
                    anonEffectPlan.nValueIn > MAX_MONEY - nTxValueIn)
                    return DoS(100, error("ConnectBlock() : legacy ANON input value overflow"));
                nTxValueIn += anonEffectPlan.nValueIn;
                fHaveAnonEffectPlan = true;
            }

            if (tx.IsShielded())
            {
                if (tx.nValueBalance > 0)
                {
                    if (tx.nValueBalance > std::numeric_limits<int64_t>::max() - nTxValueIn)
                        return DoS(100, error("ConnectBlock() : shielded value balance overflow (unshield)"));
                    nTxValueIn += tx.nValueBalance;
                }
                else if (tx.nValueBalance < 0)
                {
                    if (tx.nValueBalance == std::numeric_limits<int64_t>::min())
                        return DoS(100, error("ConnectBlock() : shielded value balance INT64_MIN"));
                    int64_t nAbsBalance = -tx.nValueBalance;
                    if (nAbsBalance > std::numeric_limits<int64_t>::max() - nTxValueOut)
                        return DoS(100, error("ConnectBlock() : shielded value balance overflow (shield)"));
                    nTxValueOut += nAbsBalance;
                }
            }

            if (tx.IsPrivacyVNext())
            {
                // The pool's share is the IV5 transaction's counterparty; without it a shield's inputs
                // would look like surplus payable to the miner as fee.
                int64_t nAbsorbed = 0;
                int64_t nReleased = 0;
                int64_t nDeclaredPayloadFee = 0;
                bool fFlowLocalFailure = false;
                std::string strFlowError;
                bool fFlowOkInLoop;
                {
                    BLOCK_PHASE(BP_CB_VNEXT_FLOW);
                    fFlowOkInLoop = fAssumeValidBlock
                        ? GetPrivacyVNextTransparentFlowAssumeValid(
                              tx, nAbsorbed, nReleased, fFlowLocalFailure, strFlowError,
                              &nDeclaredPayloadFee, NULL, &nTxNoteVoteMint)
                        : GetPrivacyVNextTransparentFlow(
                              tx, nAbsorbed, nReleased, fFlowLocalFailure, strFlowError,
                              &nDeclaredPayloadFee, NULL, &nTxNoteVoteMint);
                }
                if (!fFlowOkInLoop)
                {
                    if (fFlowLocalFailure)
                    {
                        StartShutdown();
                        return TransientFailure(error(
                            "ConnectBlock() : local IV5 pool-flow failure for %s: %s",
                            tx.GetHash().ToString().substr(0,10).c_str(),
                            strFlowError.c_str()));
                    }
                    return DoS(100, error("ConnectBlock() : IV5 pool flow rejected for %s: %s",
                                          tx.GetHash().ToString().substr(0,10).c_str(),
                                          strFlowError.c_str()));
                }
                if (nDeclaredPayloadFee > std::numeric_limits<int64_t>::max() - nIV5FeeSum)
                    return DoS(100, error("ConnectBlock() : IV5 fee sum overflow"));
                nIV5FeeSum += nDeclaredPayloadFee;
                if (nAbsorbed > std::numeric_limits<int64_t>::max() - nTxValueOut)
                    return DoS(100, error("ConnectBlock() : IV5 absorbed value overflow"));
                nTxValueOut += nAbsorbed;
                if (nReleased > std::numeric_limits<int64_t>::max() - nTxValueIn)
                    return DoS(100, error("ConnectBlock() : IV5 released value overflow"));
                nTxValueIn += nReleased;
            }

            if (nTxValueIn > std::numeric_limits<int64_t>::max() - nValueIn)
                return DoS(100, error("ConnectBlock() : block value-in overflow"));
            if (nTxValueOut > std::numeric_limits<int64_t>::max() - nValueOut)
                return DoS(100, error("ConnectBlock() : block value-out overflow"));
            nValueIn += nTxValueIn;
            nValueOut += nTxValueOut;
            if (nTxNoteVoteMint > std::numeric_limits<int64_t>::max() - nNoteVoteMintBlock)
                return DoS(100, error("ConnectBlock() : note-vote mint overflow"));
            nNoteVoteMintBlock += nTxNoteVoteMint;
            for (const CTxOut& out : tx.vout) {
              if(out.scriptPubKey.IsUnspendable())
                nAmountBurned += out.nValue;
            }
            if (!tx.IsCoinStake()) {
                // The mint is the epoch's withheld reserve reaching its voter, not collected value; left
                // in, it would lower the producer's coinbase allowance by the vote's payment.
                nFees += nTxValueIn - nTxValueOut + nTxNoteVoteMint;
            }
            if (tx.IsCoinStake())
                nStakeReward = nTxValueOut - nTxValueIn;

            // The coinstake exemptions inside ConnectInputs may only be claimed
            // by the kernel-validated coinstake: vtx[1] of a proof-of-stake
            // block. A coinstake-shaped tx anywhere else gets full ordinary-tx
            // validation.
            bool fValidatedCoinstake = IsProofOfStake() && (&tx == &vtx[1]);
            const int nTxDoSBeforeConnect = tx.nDoS;
            bool fConnectOk;
            {
                BLOCK_PHASE(BP_CONNECTINPUTS);
                bool fTxMigrationExempt = false;
                fConnectOk = tx.ConnectInputs(txdb, mapInputs, mapQueuedChanges,
                                              posThisTx, pindex, true, false, flags, true,
                                              fValidatedCoinstake,
                                              fHaveAnonEffectPlan, pindex->nHeight,
                                              anonEffectPlan.nValueIn, false,
                                              &fTxMigrationExempt);
                if (fConnectOk && fTxMigrationExempt &&
                    ++nBlockMigrations > MIGRATION_MAX_PER_BLOCK)
                    return DoS(100, error("ConnectBlock() : more than %u fee-exempt migrations",
                                          MIGRATION_MAX_PER_BLOCK));
            }
            if (!fConnectOk)
            {
                if (tx.nDoS > nTxDoSBeforeConnect)
                    return DoS(tx.nDoS - nTxDoSBeforeConnect, false);
                return TransientFailure(error("ConnectBlock() : ConnectInputs failed without a deterministic-invalid result for %s",
                                              hashTx.ToString().substr(0,10).c_str()));
            }

            if (fHaveAnonEffectPlan && !fJustCheck)
            {
                std::string strAnonEffectError;
                if (!ApplyLegacyAnonEffectPlan(txdb, anonEffectPlan,
                                               strAnonEffectError))
                    return TransientFailure(error(
                        "ConnectBlock() : failed to stage legacy ANON chain effects for %s: %s",
                        hashTx.ToString().substr(0,10).c_str(),
                        strAnonEffectError.c_str()));
            }

            int64_t nTxValidateMicros = GetTimeMicros() - nTxValidateStart;
            if (tx.IsCoinStake() && (tx.nVersion == SHIELDED_TX_VERSION_NULLSTAKE ||
                                     tx.nVersion == SHIELDED_TX_VERSION_NULLSTAKE_V2 ||
                                     tx.nVersion == SHIELDED_TX_VERSION_NULLSTAKE_COLD))
            {
                nPrivateStakeValidateMicros += nTxValidateMicros;
                nPrivateStakeValidateCount++;
            }
            else if (tx.IsShielded())
            {
                nShieldedValidateMicros += nTxValidateMicros;
                nShieldedValidateCount++;
            }
            else if (tx.nVersion == ANON_TXN_VERSION)
            {
                nAnonValidateMicros += nTxValidateMicros;
                nAnonValidateCount++;
            }
            else
            {
                nTransparentValidateMicros += nTxValidateMicros;
                nTransparentValidateCount++;
            }
        }

        mapQueuedChanges[hashTx] = CTxIndex(posThisTx, tx.vout.size());
        if (fMergeset)
        {
            std::vector<CTxOut> vSpentOuts;
            if (!GetSpentOutputs(tx, &mapInputs, NULL, vSpentOuts))
                return TransientFailure(error("ConnectBlock() : UTXO hash inputs unreadable"));
            ApplyTxToUtxoMuHash(utxoBlockDelta, tx, vSpentOuts, true);
        }

        vPos.push_back(std::make_pair(tx.GetHash(), pos));
        // pos.nTxOffset += ::GetSerializeSize(tx, SER_DISK, CLIENT_VERSION);
        pos.nTxPos += nTxSize;
    }

    //int64_t nTime1 = GetTimeMicros(); nTimeConnect += nTime1 - nTimeStart;
    //LogPrint("bench", "      - Connect %u transactions: %.2fms (%.3fms/tx, %.3fms/txin) [%.2fs]\n", (unsigned)vtx.size(), 0.001 * (nTime1 - nTimeStart), 0.001 * (nTime1 - nTimeStart) / vtx.size(), nInputs <= 1 ? 0 : 0.001 * (nTime1 - nTimeStart) / (nInputs-1), nTimeConnect * 0.000001);

    // if (!control.Wait())
    //     return state.DoS(100, false);
    // int64_t nTime2 = GetTimeMicros(); nTimeVerify += nTime2 - nTimeStart;
    // LogPrint("bench", "    - Verify %u txins: %.2fms (%.3fms/txin) [%.2fs]\n", nInputs - 1, 0.001 * (nTime2 - nTimeStart), nInputs <= 1 ? 0 : 0.001 * (nTime2 - nTimeStart) / (nInputs-1), nTimeVerify * 0.000001);


    // Extra coinbase money this block is allowed to mint on top of the block subsidy.
    // Non-zero on exactly one block per epoch -- the settlement block below.
    int64_t nFinalityRewardOut = 0;
    std::vector<CTxOut> vPayeeReserved;
    if (!vFinalityVotes.empty())
    {
        if (!CheckFinalityStakeProofsNotSpentInBlock(activeBlock, vFinalityVotes))
            return DoS(100, error("ConnectBlock() : finality stake proof spent in including block"));
        for (const CFinalityVote& vote : vFinalityVotes)
            for (const COutPoint& proof : vote.vStakeProof)
                if (mergeset.setSpent.count(proof))
                    return DoS(100, error("ConnectBlock() : finality stake proof spent by a merged tx"));
        std::string strVoteCommitError;
        if (!CheckFinalityVoteCommitments(activeBlock, vFinalityVotes, &strVoteCommitError))
            return DoS(100, error("ConnectBlock() : finality vote commitments invalid: %s", strVoteCommitError.c_str()));
        for (const CFinalityVote& vote : vFinalityVotes)
        {
            std::string strVoteError;
            FinalityResult voteResult = FINALITY_RESULT_INVALID;
            if (!g_finalityTracker.CheckVote(vote, txdb, &strVoteError,
                                             CFinalityVoteContext::Connect(pindex),
                                             &voteResult))
            {
                if (voteResult == FINALITY_RESULT_LOCAL_STATE)
                    return TransientFailure(error(
                        "ConnectBlock() : finality vote local state unavailable: %s",
                        strVoteError.c_str()));
                return DoS(100, error("ConnectBlock() : finality vote invalid: %s",
                                      strVoteError.c_str()));
            }
        }
    }

    // Per-epoch finality-reward settlement at H_E + GetFinalityVoteSetCloseOffset(H_E): each
    // counted vote from the ancestor chain is paid once, deduped by nullifier.
    {
        int nSettlementEpoch = -1;
        if (IsFinalitySettlementHeight(pindex->nHeight, &nSettlementEpoch))
        {
            std::vector<CFinalityVote> vSettlementVotes;
            std::string strSettleError;
            bool fSettleLocalFailure = false;
            if (!GatherFinalitySettlementVotes(pindex->pprev, nSettlementEpoch, vSettlementVotes,
                                               &strSettleError, &fSettleLocalFailure))
            {
                // An unreadable window block is this node's block file; every other
                // refusal is a property of the ancestor chain.
                if (fSettleLocalFailure)
                    return TransientFailure(error("ConnectBlock() : finality settlement set unreadable: %s",
                                                  strSettleError.c_str()));
                return DoS(100, error("ConnectBlock() : finality settlement set unavailable: %s", strSettleError.c_str()));
            }
            // The note lane paid itself at its own blocks. Its total comes off the
            // transparent budget here, so the epoch still issues at most the reserve it
            // withheld and total emission telescopes back to the schedule.
            int64_t nNoteVoteMintTotal = 0;
            bool fMintLocalFailure = false;
            if (!GetPrivacyVNextNoteVoteMintTotal(pindex->pprev, nSettlementEpoch,
                                                  nNoteVoteMintTotal, fMintLocalFailure,
                                                  strSettleError))
            {
                if (fMintLocalFailure)
                    return TransientFailure(error(
                        "ConnectBlock() : IV5 note vote mint total unreadable: %s",
                        strSettleError.c_str()));
                return DoS(100, error("ConnectBlock() : IV5 note vote mint total invalid: %s",
                                      strSettleError.c_str()));
            }
            int64_t nWithheldCN = 0;
            if (!GetMergesetWithheldCNForEpoch(txdb, pindex->pprev, nSettlementEpoch, nWithheldCN))
                return TransientFailure(error("ConnectBlock() : withheld CN records unreadable"));
            const int64_t nSettlementBudget =
                GetClampedFinalitySettlementBudget(pindex->pprev, nSettlementEpoch,
                                                   nNoteVoteMintTotal, nWithheldCN);
            if (!CheckFinalitySettlementOutputs(activeBlock, vSettlementVotes, nSettlementBudget,
                                                nFinalityRewardOut, &strSettleError))
                return DoS(100, error("ConnectBlock() : finality settlement outputs invalid: %s", strSettleError.c_str()));
            if (fCNPayee &&
                !BuildFinalitySettlementOutputs(vSettlementVotes, nSettlementBudget,
                                                vPayeeReserved, nFinalityRewardOut, &strSettleError))
                return TransientFailure(error("ConnectBlock() : settlement outputs unavailable"));
        }
    }

    for (const CFinalityTallyCertificate& cert : vFinalityCerts)
    {
        BLOCK_PHASE(BP_CB_FINALITY);
        std::string strCertError;
        if (!cert.IsValidBasic(&strCertError))
            return DoS(100, error("ConnectBlock() : finality tally certificate invalid: %s", strCertError.c_str()));
        if (GetEpochForHeight(cert.nHeight) != cert.nEpoch ||
            GetEpochBoundaryHeight(cert.nEpoch, cert.nHeight) != cert.nHeight)
            return DoS(100, error("ConnectBlock() : finality tally certificate has wrong epoch boundary"));
    }
    for (const CFinalityTallyShare& share : vFinalityShares)
    {
        BLOCK_PHASE(BP_CB_FINALITY);
        // Strict vote resolution (connected votes or this block's votes only):
        // pending relay state differs between nodes, so consulting it here
        // would make block validity node-dependent and allow chain splits.
        std::string strShareError;
        if (!g_finalityTracker.CheckTallyShare(share, &strShareError, &vFinalityVotes, false, pindex->nHeight))
            return DoS(100, error("ConnectBlock() : finality tally share invalid: %s", strShareError.c_str()));
    }

    // From the fee-note fork the coinbase may carry one note worth exactly the declared IV5
    // fees, and the transparent allowance drops the same sum. This equality is the only
    // thing backing the note.
    const bool fIV5FeeNoteFork = IsIV5FeeNoteActiveAtHeight(pindex->nHeight);
    PrivacyVNextStateEffects coinbaseEffects;
    if (vtx[0].IsPrivacyVNext())
    {
        if (!fIV5FeeNoteFork)
            return DoS(100, error("ConnectBlock() : coinbase IV5 payload before height %d",
                                  FORK_HEIGHT_IV5_FEE_NOTE));

        // The fee note's mask is pinned: its amount is public via the block equality, and a
        // free choice would fingerprint the producer.
        uint8_t nCoinbaseMask = 0;
        if (vtx[0].privacyVNext.vchPayload.empty() ||
            !iv5::CoinbaseFeeNoteEnvelopeAllows(&vtx[0].privacyVNext.vchPayload[0],
                                                vtx[0].privacyVNext.vchPayload.size(),
                                                nCoinbaseMask))
            return DoS(100, error("ConnectBlock() : coinbase IV5 note does not declare the "
                                  "fee note's disclosure mask %d",
                                  (int)iv5::COINBASE_FEE_NOTE_DISCLOSURE_MASK));

        const PrivacyVNextPayloadValidation coinbaseValidation =
            ExtractPrivacyVNextPayloadEffects(
                static_cast<uint32_t>(vtx[0].nVersion),
                vtx[0].privacyVNext.vchPayload, coinbaseEffects);
        if (coinbaseValidation.fLocalFailure)
        {
            StartShutdown();
            return TransientFailure(error(
                "ConnectBlock() : local IV5 payload-effects failure for the coinbase: %s",
                coinbaseValidation.strError.c_str()));
        }
        if (!coinbaseValidation.IsValid())
            return DoS(100, error("ConnectBlock() : invalid coinbase IV5 payload effects: %s",
                                  coinbaseValidation.strError.c_str()));

        if (!coinbaseEffects.keyImages.empty())
            return DoS(100, error("ConnectBlock() : coinbase IV5 payload spends notes"));
        if (coinbaseEffects.nFee != 0)
            return DoS(100, error("ConnectBlock() : coinbase IV5 payload charges a fee"));
        // A capsule winner's payload is judged once its payment is known.
        if (!fCNCapsule || !IsProofOfWork())
        {
            if (nIV5FeeSum <= 0)
                return DoS(100, error("ConnectBlock() : coinbase IV5 note in a block with no IV5 fees"));
            if (coinbaseEffects.nTransparentValueBalance != nIV5FeeSum)
                return DoS(100, error("ConnectBlock() : coinbase IV5 note declares %" PRId64
                                      " against a block IV5 fee sum of %" PRId64,
                                      coinbaseEffects.nTransparentValueBalance, nIV5FeeSum));
        }
    }

    if (IsProofOfWork())
    {
        // Historical compatibility: the original code used pindexBest->nHeight
        // (which equals pindex->nHeight - 1 during sequential block connection)
        // instead of the block's own height. The entire reward schedule was built
        // with this off-by-one behavior. Preserve it for historical blocks.
        const int nRewardHeight = PoWRewardHeight(pindex->nHeight);
        int64_t nAllowedFees = nFees;
        if (fIV5FeeNoteFork)
        {
            // ConnectInputs holds every payload's declared fee at or below what its
            // transparent side actually handed over, so this subtraction cannot go
            // negative on a block whose transactions all connected.
            if (nIV5FeeSum > nFees)
                return DoS(100, error("ConnectBlock() : block IV5 fee sum %" PRId64
                                      " exceeds the fees it collected %" PRId64,
                                      nIV5FeeSum, nFees));
            nAllowedFees -= nIV5FeeSum;
        }
        // One subsidy, split at payment; the settlement is netted off the headroom first.
        int64_t nSubsidy = GetProofOfWorkReward(nRewardHeight, 0, pindex->pprev, nFinalityRewardOut);

        CMergesetReward mergesetReward;
        unsigned int nPenaltyBytes = ::GetSerializeSize(*this, SER_NETWORK, PROTOCOL_VERSION);
        if (fMergeset)
        {
            std::set<CScript> setPayees;
            for (const std::pair<uint256, bool>& merged : vMergeSet)
            {
                std::map<uint256, CScript>::const_iterator pi = mergeset.mapPayee.find(merged.first);
                if (merged.second && pi != mergeset.mapPayee.end())
                    setPayees.insert(pi->second);
            }
            const unsigned int nExempt = GetMergesetExemptBytes(vtx[0], setPayees);
            nPenaltyBytes = nPenaltyBytes > nExempt ? nPenaltyBytes - nExempt : 0;

            std::string strRewardError;
            if (!ComputeMergesetReward(txdb, pindex->pprev, pindex->nHeight, nSubsidy,
                                       ApplyBlockSizePenaltyBytes(nSubsidy, nPenaltyBytes, pindex->pprev),
                                       nFinalityRewardOut, vMergeSet, mergeset.mapFeesByBlock,
                                       mergeset.mapPayee, mergeset.mapBlockBytes, mergesetReward,
                                       strRewardError))
                return TransientFailure(error("ConnectBlock() : mergeset reward: %s",
                                              strRewardError.c_str()));
            nAllowedFees -= mergesetReward.nBlueFees;
            mergeset.rec.nCumTarget = mergesetReward.nCumTarget;
            mergeset.rec.nCumBase = mergesetReward.nCumBase;
            mergeset.rec.nCumPaid = mergesetReward.nCumPaid;
        }

        // Adaptive block size penalty (post-DAG): applied to the whole allowance and to the
        // issuance leg; truncation lands in the fee leg.
        int64_t nBlockValue = ApplyBlockSizePenaltyBytes(nSubsidy + nAllowedFees, nPenaltyBytes, pindex->pprev);
        int64_t nIssuance = ApplyBlockSizePenaltyBytes(nSubsidy, nPenaltyBytes, pindex->pprev);
        if (nIssuance > nBlockValue)
            nIssuance = nBlockValue;

        // PaidToBlock() is Producer() + Collateralnode(), which is the same number
        // whichever collateralnode mode is asked for -- the mode only decides how
        // that number is divided, and this check is on the total.
        const CBlockSubsidySplit subsidySplit =
            CBlockSubsidySplit::ForBlock(pindex->nHeight,
                                         fMergeset ? mergesetReward.nOwnIssuance : nIssuance,
                                         nBlockValue - nIssuance, CollateralnodeShare::Paid);

        // Check coinbase reward. The finality reserve is withheld, so the allowance is the
        // block's own paid shares plus the settlement leg.
        if (subsidySplit.PaidToBlock() > MAX_MONEY - nFinalityRewardOut)
            return DoS(50, error("ConnectBlock() : finality reward overflow"));
        int64_t nAllowedCoinbase = subsidySplit.PaidToBlock() + nFinalityRewardOut;
        if (fMergeset)
        {
            nAllowedCoinbase += mergesetReward.nExtraCollateralnode + mergesetReward.PayoutTotal();
            std::multiset<std::pair<CScript, int64_t> > setOutputs;
            for (const CTxOut& out : vtx[0].vout)
                setOutputs.insert(std::make_pair(out.scriptPubKey, out.nValue));
            for (const std::pair<CScript, int64_t>& payout : mergesetReward.vPayouts)
            {
                if (fCNPayee) vPayeeReserved.push_back(CTxOut(payout.second, payout.first));
                std::multiset<std::pair<CScript, int64_t> >::iterator it = setOutputs.find(payout);
                if (it == setOutputs.end())
                    return DoS(100, error("ConnectBlock() : coinbase omits a merged block's payout"));
                setOutputs.erase(it);
            }

            // The burn fallback is no longer a payment.
            for (const CTxOut& out : vtx[0].vout)
                if (out.nValue > 0 && out.scriptPubKey.empty())
                    return DoS(100, error("ConnectBlock() : coinbase pays an empty script"));

            // An unpaid CN share goes to finality voters.
            const int64_t nCNShare = subsidySplit.Collateralnode() + mergesetReward.nExtraCollateralnode;
            if (!fCNPayee && vtx[0].GetValueOut() <= nAllowedCoinbase - nCNShare)
            {
                mergeset.rec.nWithheldCN = nCNShare;
                fCNSharedToStakers = true;
            }
        }

        const int64_t nCNPayment = fCNPayee
            ? CBlockSubsidySplit::CollateralnodeShareOfBase(
                  FinalityCollateralnodePaymentBase(nAllowedCoinbase, nFinalityRewardOut))
            : 0;
        int64_t nTransparentCoinbaseCap = nAllowedCoinbase;
        if (fCNCapsule && nCNPayment > 0)
        {
            if (!MoneyRange(nCNPayment) || nCNPayment > nAllowedCoinbase)
                return DoS(100, error("ConnectBlock() : shielded CN payment %" PRId64 " exceeds the allowance %" PRId64,
                                      nCNPayment, nAllowedCoinbase));
            if (!vtx[0].IsPrivacyVNext())
                return DoS(100, error("ConnectBlock() : coinbase omits the shielded CN payment"));
            std::string strCNError;
            bool fCNLocalFailure = false;
            if (!CheckCNCapsulePayment(vtx[0], coinbaseEffects, cnWinner, pindex->pprev->GetBlockHash(),
                                       pindex->nHeight, nCNPayment, nIV5FeeSum, fCNLocalFailure,
                                       strCNError))
            {
                if (fCNLocalFailure)
                    return TransientFailure(error("ConnectBlock() : shielded CN payment check failed locally: %s",
                                                  strCNError.c_str()));
                return DoS(100, error("ConnectBlock() : shielded CN payment invalid: %s", strCNError.c_str()));
            }
            // The pool output is the payment; the transparent claim shrinks by it.
            nTransparentCoinbaseCap = nAllowedCoinbase - nCNPayment;
        }
        else if (fCNCapsule && vtx[0].IsPrivacyVNext())
        {
            if (nIV5FeeSum <= 0)
                return DoS(100, error("ConnectBlock() : coinbase IV5 note in a block with no IV5 fees"));
            if (coinbaseEffects.nTransparentValueBalance != nIV5FeeSum)
                return DoS(100, error("ConnectBlock() : coinbase IV5 note declares %" PRId64
                                      " against a block IV5 fee sum of %" PRId64,
                                      coinbaseEffects.nTransparentValueBalance, nIV5FeeSum));
        }
        if (fCNPayee && cnWinner.kind == CN_PAYEE_TRANSPARENT &&
            !CheckCNPayeePayment(pindex->nHeight, vtx[0], cnWinner.script, nCNPayment, vPayeeReserved))
            return DoS(100, error("ConnectBlock() : deterministic collateralnode payment missing or wrong"));

        if (vtx[0].GetValueOut() > nTransparentCoinbaseCap)
            return DoS(50, error("ConnectBlock() : coinbase reward exceeded (actual=%" PRId64" vs calculated=%" PRId64")",
                   vtx[0].GetValueOut(),
                   nTransparentCoinbaseCap));

        // Block-level value conservation: no combination of per-tx exemptions
        // may create value beyond the coinbase allowance. nValueIn/nValueOut
        // already include the shielded value-balance flows of every active tx.
        if (pindex->nHeight >= FORK_HEIGHT_DAG)
        {
            int64_t nValueOutCeiling = 0;
            if (!GetBlockValueOutCeiling(nValueIn,
                                         nAllowedCoinbase - (fCNSharedToStakers ? mergeset.rec.nWithheldCN : 0),
                                         nNoteVoteMintBlock,
                                         nValueOutCeiling))
                return DoS(100, error("ConnectBlock() : block value conservation overflow"));
            if (nValueOut > nValueOutCeiling)
                return DoS(100, error("ConnectBlock() : block mints value (out=%" PRId64 " in=%" PRId64 " allowed_coinbase=%" PRId64 " note_vote_mint=%" PRId64 ")",
                                      nValueOut, nValueIn, nAllowedCoinbase, nNoteVoteMintBlock));
        }
    }
    if (IsProofOfStake())
    {
        if (nStakeReward == 0 && !vtx[1].IsCoinStake())
            return DoS(100, error("ConnectBlock() : PoS block but vtx[1] is not coinstake"));

        if (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_V2)
        {
            if (pindex->nHeight < FORK_HEIGHT_NULLSTAKE_V2)
                return DoS(100, error("ConnectBlock() : NullStake V2 coinstake before fork height"));

            if (vtx[1].nullstakeProofV2.IsNull())
                return DoS(100, error("ConnectBlock() : NullStake V2 kernel proof missing"));

            if (vtx[1].vShieldedSpend.empty())
                return DoS(100, error("ConnectBlock() : NullStake V2 coinstake has no shielded spends"));

            if (vtx[1].nullstakeProofV2.nTimeTx != nTime)
                return DoS(100, error("ConnectBlock() : NullStake V2 nTimeTx %" PRId64 " != block time %" PRId64,
                                       (int64_t)vtx[1].nullstakeProofV2.nTimeTx, (int64_t)nTime));

            if (pindex->pprev)
            {
                if (vtx[1].nullstakeProofV2.nStakeModifier != pindex->pprev->nStakeModifier)
                    return DoS(100, error("ConnectBlock() : NullStake V2 stake modifier mismatch (proof=0x%016" PRIx64 " chain=0x%016" PRIx64 ")",
                                           vtx[1].nullstakeProofV2.nStakeModifier, pindex->pprev->nStakeModifier));
            }

            // Pinned kernel metadata: the circuit takes these as free public
            // inputs and the curve tree carries no age data, so unpinned values
            // allow coin-age forgery / kernel grinding and leak the staked
            // note's origin block + position.
            if (pindex->nHeight >= FORK_HEIGHT_KERNEL_PINNING &&
                !CheckNullStakeKernelPinning(vtx[1].nullstakeProofV2.nBlockTimeFrom,
                                             vtx[1].nullstakeProofV2.nTxPrevOffset,
                                             vtx[1].nullstakeProofV2.nTxTimePrev,
                                             vtx[1].nullstakeProofV2.nVoutN,
                                             vtx[1].nullstakeProofV2.nTimeTx))
                return DoS(100, error("ConnectBlock() : NullStake V2 kernel metadata not pinned"));

            if (!VerifyNullStakeKernelProofV2(vtx[1].nullstakeProofV2,
                                              vtx[1].vShieldedSpend[0].cv,
                                              nBits, pindex->nHeight))
                return DoS(100, error("ConnectBlock() : NullStake V2 kernel proof invalid"));

            // FCMP path proofs are unverifiable, so this encoding is never valid. The stake-reward
            // bound below is unreachable while this return stands.
            return DoS(100, error("ConnectBlock() : NullStake V2 stake note membership is unverifiable; the coinstake encoding is permanently invalid"));

            uint64_t nCoinAge = 1;  // Minimum coin-day for V2
            int64_t nCalculatedStakeReward = GetCoinStakeSubsidySplit(nCoinAge, nFees, *this, pindex).PaidToBlock();
            if (nStakeReward > nCalculatedStakeReward)
                return DoS(100, error("ConnectBlock() : NullStake V2 coinstake pays too much(actual=%" PRId64" vs calculated=%" PRId64")", nStakeReward, nCalculatedStakeReward));
        }
        else if (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_COLD)
        {
            if (pindex->nHeight < FORK_HEIGHT_NULLSTAKE_V3)
                return DoS(100, error("ConnectBlock() : NullStake V3 cold stake coinstake before fork height"));

            if (vtx[1].nullstakeProofV3.nThresholdM != 0)
                return DoS(100, error("ConnectBlock() : retired NullStake encoding"));

            if (vtx[1].nullstakeProofV3.IsNull())
                return DoS(100, error("ConnectBlock() : NullStake V3 kernel proof missing"));

            if (vtx[1].vShieldedSpend.empty())
                return DoS(100, error("ConnectBlock() : NullStake V3 coinstake has no shielded spends"));

            if (vtx[1].nullstakeProofV3.acProof.GetProofSize() > BPAC_V3_MAX_PROOF_SIZE)
                return DoS(100, error("ConnectBlock() : NullStake V3 proof exceeds size limit (%u > %u)",
                                       (unsigned int)vtx[1].nullstakeProofV3.acProof.GetProofSize(),
                                       (unsigned int)BPAC_V3_MAX_PROOF_SIZE));

            if (vtx[1].nullstakeProofV3.nTimeTx != nTime)
                return DoS(100, error("ConnectBlock() : NullStake V3 nTimeTx %" PRId64 " != block time %" PRId64,
                                       (int64_t)vtx[1].nullstakeProofV3.nTimeTx, (int64_t)nTime));

            {
                uint256 zeroHash;
                memset(zeroHash.begin(), 0, 32);
                if (vtx[1].nullstakeProofV3.delegationHash == zeroHash)
                    return DoS(100, error("ConnectBlock() : NullStake V3 delegation hash is zero"));
            }

            if (vtx[1].nullstakeProofV3.vchPkStake.size() != 33)
                return DoS(100, error("ConnectBlock() : NullStake V3 pk_stake invalid size"));
            if (vtx[1].nullstakeProofV3.vchPkOwner.size() != 33)
                return DoS(100, error("ConnectBlock() : NullStake V3 pk_owner invalid size"));

            if (pindex->pprev)
            {
                if (vtx[1].nullstakeProofV3.nStakeModifier != pindex->pprev->nStakeModifier)
                    return DoS(100, error("ConnectBlock() : NullStake V3 stake modifier mismatch (proof=0x%016" PRIx64 " chain=0x%016" PRIx64 ")",
                                           vtx[1].nullstakeProofV3.nStakeModifier, pindex->pprev->nStakeModifier));
            }

            // Pinned kernel metadata (same rationale as V2).
            if (pindex->nHeight >= FORK_HEIGHT_KERNEL_PINNING &&
                !CheckNullStakeKernelPinning(vtx[1].nullstakeProofV3.nBlockTimeFrom,
                                             vtx[1].nullstakeProofV3.nTxPrevOffset,
                                             vtx[1].nullstakeProofV3.nTxTimePrev,
                                             vtx[1].nullstakeProofV3.nVoutN,
                                             vtx[1].nullstakeProofV3.nTimeTx))
                return DoS(100, error("ConnectBlock() : NullStake V3 kernel metadata not pinned"));

            if (!VerifyNullStakeKernelProofV3(vtx[1].nullstakeProofV3,
                                              vtx[1].vShieldedSpend[0].cv,
                                              nBits, pindex->nHeight))
                return DoS(100, error("ConnectBlock() : NullStake V3 kernel proof invalid"));

            // FCMP path proofs are unverifiable, so this encoding is never valid. The stake-reward
            // bound below is unreachable while this return stands.
            return DoS(100, error("ConnectBlock() : NullStake V3 stake note membership is unverifiable; the coinstake encoding is permanently invalid"));

            // V3 reward: same conservative approach as V2
            uint64_t nCoinAge = 1;
            int64_t nCalculatedStakeReward = GetCoinStakeSubsidySplit(nCoinAge, nFees, *this, pindex).PaidToBlock();
            if (nStakeReward > nCalculatedStakeReward)
                return DoS(100, error("ConnectBlock() : NullStake V3 coinstake pays too much(actual=%" PRId64" vs calculated=%" PRId64")", nStakeReward, nCalculatedStakeReward));
        }
        else if (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE)
        {
            if (pindex->nHeight < FORK_HEIGHT_NULLSTAKE)
                return DoS(100, error("ConnectBlock() : NullStake coinstake before fork height"));

            if (vtx[1].nullstakeProof.IsNull())
                return DoS(100, error("ConnectBlock() : NullStake kernel proof missing"));

            if (vtx[1].vShieldedSpend.empty())
                return DoS(100, error("ConnectBlock() : NullStake coinstake has no shielded spends"));

            if (vtx[1].nullstakeProof.nTimeTx != nTime)
                return DoS(100, error("ConnectBlock() : NullStake nTimeTx %" PRId64 " != block time %" PRId64,
                                       (int64_t)vtx[1].nullstakeProof.nTimeTx, (int64_t)nTime));

            if (vtx[1].nullstakeProof.nBlockTimeFrom >= vtx[1].nullstakeProof.nTimeTx)
                return DoS(100, error("ConnectBlock() : NullStake nBlockTimeFrom >= nTimeTx"));

            {
                int64_t nStakeAge = (int64_t)vtx[1].nullstakeProof.nTimeTx - (int64_t)vtx[1].nullstakeProof.nBlockTimeFrom;
                if (nStakeAge < nStakeMinAge)
                    return DoS(100, error("ConnectBlock() : NullStake stake age %" PRId64 " < minimum %" PRId64, nStakeAge, (int64_t)nStakeMinAge));
                if (nStakeAge > 365 * 24 * 60 * 60)
                    return DoS(50, error("ConnectBlock() : NullStake stake age %" PRId64 " exceeds 1 year", nStakeAge));
            }

            {
                bool fFoundBlockTime = false;
                CBlockIndex* pBlockFrom = NULL;
                CBlockIndex* pWalk = pindex->pprev;
                // increase lookback to cover nStakeMaxAge (90 days)
                // With 15s blocks: 90 days = 518,400 blocks. Use 600,000 for margin.
                // Was 1000 which only covered ~4.2 hours -- far less than 10-hour nStakeMinAge
                for (int i = 0; i < 600000 && pWalk != NULL; i++, pWalk = pWalk->pprev)
                {
                    if ((int64_t)pWalk->nTime == (int64_t)vtx[1].nullstakeProof.nBlockTimeFrom)
                    {
                        fFoundBlockTime = true;
                        pBlockFrom = pWalk;
                        break;
                    }
                }
                if (!fFoundBlockTime || pBlockFrom == NULL)
                    return DoS(100, error("ConnectBlock() : NullStake nBlockTimeFrom does not match any recent block"));

                // verify stake modifier matches chain state
                uint64_t nExpectedStakeModifier = 0;
                int nStakeModifierHeight = 0;
                int64_t nStakeModifierTime = 0;
                // Walks pnext, which a reorg sets only after its connect loop, and reads the
                // wall clock: a miss is this node's position, not the block's.
                if (!GetKernelStakeModifier(pBlockFrom->GetBlockHash(), nExpectedStakeModifier,
                                            nStakeModifierHeight, nStakeModifierTime, false))
                    return TransientFailure(error("ConnectBlock() : Failed to get stake modifier for NullStake proof"));

                if (vtx[1].nullstakeProof.nStakeModifier != nExpectedStakeModifier)
                    return DoS(100, error("ConnectBlock() : NullStake stake modifier mismatch (proof=0x%016" PRIx64 " chain=0x%016" PRIx64 ")",
                                          vtx[1].nullstakeProof.nStakeModifier, nExpectedStakeModifier));
            }

            int64_t nWeight = GetWeight((int64_t)vtx[1].nullstakeProof.nBlockTimeFrom,
                                         (int64_t)vtx[1].nullstakeProof.nTimeTx);

            if (!VerifyNullStakeKernelProof(vtx[1].nullstakeProof,
                                            vtx[1].vShieldedSpend[0].cv,
                                            nBits, nWeight))
                return DoS(100, error("ConnectBlock() : NullStake kernel proof invalid"));

            // FCMP path proofs are unverifiable, so this encoding is never valid. The stake-reward
            // bound below is unreachable while this return stands.
            return DoS(100, error("ConnectBlock() : NullStake stake note membership is unverifiable; the coinstake encoding is permanently invalid"));

            uint64_t nCoinAge = nWeight > 0 ? (uint64_t)nWeight : 1;
            int64_t nCalculatedStakeReward = GetCoinStakeSubsidySplit(nCoinAge, nFees, *this, pindex).PaidToBlock();
            if (nStakeReward > nCalculatedStakeReward)
                return DoS(100, error("ConnectBlock() : NullStake coinstake pays too much(actual=%" PRId64" vs calculated=%" PRId64")", nStakeReward, nCalculatedStakeReward));
        }
        else
        {
            uint64_t nCoinAge;
            if (!vtx[1].GetCoinAge(txdb, nCoinAge, pindex->nHeight))
                return TransientFailure(error("ConnectBlock() : %s unable to get coin age for coinstake",
                                              vtx[1].GetHash().ToString().substr(0,10).c_str()));

            int64_t nCalculatedStakeReward = GetCoinStakeSubsidySplit(nCoinAge, nFees, *this, pindex).PaidToBlock();

            if (nStakeReward > nCalculatedStakeReward)
                return DoS(100, error("ConnectBlock() : coinstake pays too much(actual=%" PRId64" vs calculated=%" PRId64")", nStakeReward, nCalculatedStakeReward));
        }

        // Reject shielded coinstake unless NullStake version is allowed
        if (pindex->nHeight >= FORK_HEIGHT_SHIELDED)
        {
            if (vtx[1].IsShielded())
            {
                // Post-IDAG NullStake votes for finality and does not produce blocks. Already refused
                // by CheckTransaction, AcceptBlock and ConnectInputs; this restates it.
                if (!IsNullStakeBlockProductionReachableAtHeight(pindex->nHeight))
                    return DoS(100, error("ConnectBlock() : NullStake block production is unreachable at height %d (private stake is finality-voting only)", pindex->nHeight));

                // After the V2 fork, reject V1 proofs (they leak UTXO identity)
                bool fNullStakeAllowed = (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE && pindex->nHeight >= FORK_HEIGHT_NULLSTAKE && pindex->nHeight < FORK_HEIGHT_NULLSTAKE_V2)
                    || (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_V2 && pindex->nHeight >= FORK_HEIGHT_NULLSTAKE_V2)
                    || (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_COLD && pindex->nHeight >= FORK_HEIGHT_NULLSTAKE_V3);
                if (!fNullStakeAllowed)
                    return DoS(100, error("ConnectBlock() : shielded transaction cannot be coinstake (Layer 2)"));
            }

            // The vNext envelope carries NullStake only as finality votes; a coinstake-shaped v2008
            // is refused by height so no builder can restore block production through it.
            if (vtx[1].IsPrivacyVNext() &&
                !IsPrivacyVNextCoinStakeReachableAtHeight(pindex->nHeight))
                return DoS(100, error("ConnectBlock() : privacy-vNext transaction cannot be coinstake at height %d (private stake is finality-voting only)", pindex->nHeight));

            // Reject coinstake inputs from shielded transactions
            if (vtx[1].nVersion != SHIELDED_TX_VERSION_NULLSTAKE && vtx[1].nVersion != SHIELDED_TX_VERSION_NULLSTAKE_V2 && vtx[1].nVersion != SHIELDED_TX_VERSION_NULLSTAKE_COLD)
            {
                MapPrevTx mapShieldedCheck;
                bool fShieldedInvalid = false;
                if (vtx[1].FetchInputs(txdb, mapQueuedChanges, true, false, mapShieldedCheck, fShieldedInvalid))
                {
                    for (unsigned int j = 0; j < vtx[1].vin.size(); j++)
                    {
                        const COutPoint& prevout = vtx[1].vin[j].prevout;
                        if (mapShieldedCheck.count(prevout.hash))
                        {
                            const CTransaction& txPrev = mapShieldedCheck[prevout.hash].second;
                            if (txPrev.IsShielded())
                                return DoS(100, error("ConnectBlock() : coinstake input from shielded transaction (Layer 3)"));
                        }
                    }
                }
            }
        }

        if (pindex->nHeight >= FORK_HEIGHT_COLD_STAKING)
        {
            CTransaction& coinstake = vtx[1];

            bool fHasColdStakeInput = false;
            CScript coldStakeScript;
            int64_t nP2CSInputValue = 0;

            MapPrevTx mapColdInputs;
            bool fInvalid = false;
            if (coinstake.FetchInputs(txdb, mapQueuedChanges, true, false, mapColdInputs, fInvalid))
            {
                for (unsigned int j = 0; j < coinstake.vin.size(); j++)
                {
                    const COutPoint& prevout = coinstake.vin[j].prevout;
                    if (mapColdInputs.count(prevout.hash))
                    {
                        const CTransaction& txPrev = mapColdInputs[prevout.hash].second;
                        if (prevout.n < txPrev.vout.size())
                        {
                            const CScript& prevScript = txPrev.vout[prevout.n].scriptPubKey;
                            if (IsPayToColdStaking(prevScript))
                            {
                                if (!fHasColdStakeInput)
                                {
                                    fHasColdStakeInput = true;
                                    coldStakeScript = prevScript;
                                }
                                else if (prevScript != coldStakeScript)
                                {
                                    return DoS(100, error("ConnectBlock() : cold stake inputs use different P2CS scripts"));
                                }
                                if (txPrev.vout[prevout.n].nValue < 0 || nP2CSInputValue + txPrev.vout[prevout.n].nValue < nP2CSInputValue)
                                    return DoS(100, error("ConnectBlock() : cold stake input value overflow"));
                                nP2CSInputValue += txPrev.vout[prevout.n].nValue;
                            }
                        }
                    }
                }
            }

            if (fHasColdStakeInput)
            {
                int64_t nP2CSOutputValue = 0;

                for (unsigned int i = 1; i < coinstake.vout.size(); i++)
                {
                    if (coinstake.vout[i].IsEmpty())
                        continue;

                    if (coinstake.vout[i].scriptPubKey == coldStakeScript)
                    {
                        if (coinstake.vout[i].nValue < 0 || nP2CSOutputValue + coinstake.vout[i].nValue < nP2CSOutputValue)
                            return DoS(100, error("ConnectBlock() : cold stake output value overflow"));
                        nP2CSOutputValue += coinstake.vout[i].nValue;
                        continue;
                    }

                    if (i == coinstake.vout.size() - 1 && !IsPayToColdStaking(coinstake.vout[i].scriptPubKey))
                    {
                        int64_t nCNPayment = coinstake.vout[i].nValue;
                        if (nCNPayment < 0 || !MoneyRange(nCNPayment))
                            return DoS(100, error("ConnectBlock() : cold stake CN payment out of range"));
                        if (nP2CSOutputValue > MAX_MONEY - nCNPayment)
                            return DoS(100, error("ConnectBlock() : cold stake total output overflow"));
                        int64_t nTotalOutput = nP2CSOutputValue + nCNPayment;
                        if (nTotalOutput < nP2CSInputValue)
                            return DoS(100, error("ConnectBlock() : cold stake output less than input"));
                        int64_t nReward = nTotalOutput - nP2CSInputValue;
                        if (!MoneyRange(nReward))
                            return DoS(100, error("ConnectBlock() : cold stake reward out of range"));

                        if (nReward > 0 && nCNPayment > 0 && (nCNPayment / 3 > nReward / 10 + 1))
                            return DoS(100, error("ConnectBlock() : cold stake CN payment %" PRId64 " exceeds 30%% of reward %" PRId64,
                                                  nCNPayment, nReward));

                        // The payee comes from gossiped state, so it has the same node-local gate as the
                        // payment rule and its refusal is never written into the block index.
                        if (!fCNPayee && ColdStakeCNPayeeRuleApplies(fJustCheck, pindex->nHeight, nCNPayment,
                                                        pindex->GetBlockTime(), GetTime()) &&
                            !ColdStakeCNPayeeIsRegistered(pindex->nHeight,
                                                          coinstake.vout[i].scriptPubKey))
                        {
                            return TransientFailure(error("ConnectBlock() : cold stake CN payment to invalid payee (not a registered collateralnode)"));
                        }
                        continue;
                    }

                    return DoS(100, error("ConnectBlock() : cold stake output %u does not match P2CS input script", i));
                }

                if (nP2CSOutputValue < nP2CSInputValue)
                    return DoS(100, error("ConnectBlock() : cold stake P2CS output value (%" PRId64 ") less than input value (%" PRId64 ")",
                                          nP2CSOutputValue, nP2CSInputValue));
            }
        }
        else
        {
            const CTransaction& coinstake = vtx[1];
            for (unsigned int i = 0; i < coinstake.vout.size(); i++)
            {
                if (IsPayToColdStaking(coinstake.vout[i].scriptPubKey))
                    return DoS(100, error("ConnectBlock() : cold staking output not allowed before fork height %d", FORK_HEIGHT_COLD_STAKING));
            }
        }
    }

    const bool CollateralnodePayments =
        CollateralnodePaymentsEnabledAtHeight(pindex->nHeight);
    bool fIsInitialDownload = IsInitialBlockDownload();

    if(fDebug) { printf("CheckBlock() : Collateralnode payments %s\n",
                        CollateralnodePayments ? "enabled" : "disabled"); }

    if (!fCNPayee && CollateralnodePaymentRuleApplies(fJustCheck, pindex->GetBlockTime(), GetTime(),
                                         CollateralnodePayments, fIsInitialDownload))
    {
        BLOCK_PHASE(BP_CB_CNPAY);
        LOCK2(cs_main, mempool.cs);

        CScript burnPayee;
        CBitcoinAddress burnDestination;
        burnDestination.SetString(fTestNet ? "8TestXXXXXXXXXXXXXXXXXXXXXXXXbCvpq" : "INNXXXXXXXXXXXXXXXXXXXXXXXXXZeeDTw");
        burnPayee = GetScriptForDestination(burnDestination.Get());

        const int nCNEnforcementHeight = CollateralnodeEnforcementHeight();

        if(IsProofOfStake() && pindexBest != NULL){
            // (reward goes entirely to shielded pool, no MN payment)
            if (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE || vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_V2 || vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_COLD)
            {
                // NullStake/V3: no collateralnode payments
            }
            else if(pindexBest->GetBlockHash() == hashPrevBlock){

                // Calculate Coin Age for Collateralnode Reward Calculation
                uint64_t nCoinAge;
                if (!vtx[1].GetCoinAge(txdb, nCoinAge, pindex->nHeight))
                    return TransientFailure(error("CheckBlock-POS : %s unable to get coin age for coinstake, Can't Calculate Collateralnode Reward\n",
                                                  vtx[1].GetHash().ToString().substr(0,10).c_str()));
                const CBlockSubsidySplit stakeSplit = GetCoinStakeSubsidySplit(nCoinAge, nFees, *this, pindex);
                int64_t nCalculatedStakeReward = stakeSplit.PaidToBlock();

                // Expected collateralnode payment: the split's own leg, never a share
                // this site sized against a base it picked itself.
                int64_t collateralnodePaymentAmount = stakeSplit.Collateralnode();

                // If we don't already have its previous block, skip collateralnode payment step
                if (pindex != NULL)
                {
                    bool foundPaymentAmount = false;
                    bool foundPayee = false;
                    bool paymentOK = false;

                    CScript payee;
                    if(fDebug) { printf("CheckBlock-POS() : Using collateralnode payments for block %d\n", pindex->nHeight); }

                    // Check transaction for payee and if contains collateralnode reward payment
                    if(fDebug) { printf("CheckBlock-POS(): Transaction 1 Size : %zu\n", vtx[1].vout.size()); }
                    if(fDebug) { printf("CheckBlock-POS() : Expected Collateralnode reward of: %" PRId64 "\n", collateralnodePaymentAmount); }
                    for (unsigned int i = 0; i < vtx[1].vout.size(); i++) {
                        if(fDebug) { printf("CheckBlock-POS() : Payment vout number: %u , Amount: %" PRId64 "\n", i, vtx[1].vout[i].nValue); }
                        if(vtx[1].vout[i].nValue == collateralnodePaymentAmount )
                        {
                            foundPaymentAmount = true;
                            payee = vtx[1].vout[i].scriptPubKey;
                            CScript pubScript;

                            if (pubScript == payee) {
                                printf("CheckBlock-POS() : Found collateralnode payment: %s INN to anonymous payee.\n", FormatMoney(vtx[1].vout[i].nValue).c_str());
                                foundPayee = true;
                            } else if (payee == burnPayee) {
                                printf("CheckBlock-POS() : Found collateralnode payment: %s INN to burn address.\n", FormatMoney(vtx[1].vout[i].nValue).c_str());
                                foundPayee = true;
                            } else {
                                CTxDestination mnDest;
                                ExtractDestination(vtx[1].vout[i].scriptPubKey, mnDest);
                                CBitcoinAddress mnAddress(mnDest);
                                if (fDebug) printf("CheckBlock-POS() : Found collateralnode payment: %s INN to %s.\n",FormatMoney(vtx[1].vout[i].nValue).c_str(), mnAddress.ToString().c_str());
                                for (CCollateralNode& mn : vecCollateralnodes)
                                {
                                    pubScript = GetScriptForDestination(mn.pubkey.GetID());
                                    CTxDestination address1;
                                    ExtractDestination(pubScript, address1);
                                    CBitcoinAddress address2(address1);

                                    if (vtx[1].vout[i].scriptPubKey == pubScript)
                                    {
                                        int64_t value = vtx[1].vout[i].nValue;
                                        if (fDebug) printf("CheckBlock-POS() : Collateralnode PoS payee found at block %d: %s who got paid %s INN rate:%" PRId64" rank:%d lastpaid:%d\n", pindex->nHeight, address2.ToString().c_str(), FormatMoney(value).c_str(), mn.payRate, mn.nRank, mn.nBlockLastPaid);

                                        if (!fIsInitialDownload) {
                                            if (!CheckPoSCNPayment(pindex, vtx[1].vout[i].nValue, mn)) // CheckPoSCNPayment()
                                            {
                                                if (pindex->nHeight >= nCNEnforcementHeight) {
                                                    printf("CheckBlock-POS() : Out-of-cycle CollateralNode payment detected, rejecting block. rank:%d value:%s avg:%s payRate:%s payCount:%d\n",mn.nRank,FormatMoney(mn.payValue).c_str(),FormatMoney(nAverageCNIncome).c_str(),FormatMoney(mn.payRate).c_str(), mn.payCount);
                                                } else {
                                                    printf("CheckBlock-POS(): This collateralnode payment is too aggressive and will be accepted after block %d\n", nCNEnforcementHeight);
                                                }
                                                //break;
                                            } else {
                                                if (fDebug) printf("CheckBlock-POS() : Payment meets rate requirement: payee has earnt %s against average %s\n",FormatMoney(mn.payValue).c_str(),FormatMoney(nAverageCNIncome).c_str());
                                            }
                                        } else {
                                            if (fDebug) printf("CheckBlock-POS() : Wallet currently in startup mode, ignoring rate requirements.");
                                        }
                                        // add mn payment data
                                        mn.nBlockLastPaid = pindex->nHeight;
                                        CCollateralNPayData data;
                                        data.height = pindex->nHeight;
                                        data.amount = value;
                                        data.hash = pindex->GetBlockHash();
                                        mn.payData.push_back(data);
                                        mn.SetPayRate(pindex->nHeight);
                                        foundPayee = true;
                                        paymentOK = true;
                                        break;
                                    }
                                }
                                // if payee not found in mn list, check if the pubkey holds a 5K transaction
                                if (!foundPayee) {
                                    if (FindCNPayment(payee, pindex)) {
                                        if (fDebug) printf("CheckBlock-POS() : WARNING: Payee was not found in MN list, but confirmed to hold collateral.\n");
                                        foundPayee = true;
                                    }
                                }
                            }
                        }
                    }



                    if (!foundPayee) {
                        if (pindex->nHeight >= nCNEnforcementHeight) {
                                    LOCK(cs_vNodes);
                                    for (CNode* pnode : vNodes)
                                    {
                                        if (pnode->nVersion >= COLLATERALN_LIST_MIN_PEER_VERSION) {
                                                printf("Asking for Collateralnode list from %s\n",pnode->addr.ToStringIPPort().c_str());
                                                PushCollateralnodeListRequest(pnode); //request full mn list
                                        }
                                    }
                            return TransientFailure(error("CheckBlock-POS() : collateralnode payee is not present in the local list yet"));
                        } else {
                            if (fDebug) printf("WARNING: Did not find this payee in the collateralnode list, this block will not be accepted after block %d\n", nCNEnforcementHeight);
                            foundPayee = true;
                        }
                    } else if (paymentOK) {
                        if (pindex->nHeight >= nCNEnforcementHeight) {
                            if (fDebug) printf("CheckBlock-POS() : This payment has been determined as legitimate, and will be allowed.\n");
                        } else {
                            if (fDebug) printf("CheckBlock-POS() : This payment has been determined as legitimate, and will be allowed after block %d.\n", nCNEnforcementHeight);
                        }
                    }

                    if(!(foundPaymentAmount && foundPayee)) {
                        CTxDestination address1;
                        ExtractDestination(payee, address1);
                        CBitcoinAddress address2(address1);
                        if(fDebug) { printf("CheckBlock-POS() : Couldn't find collateralnode payment(%d|%" PRId64 ") or payee(%d|%s) nHeight %d. \n", foundPaymentAmount, collateralnodePaymentAmount, foundPayee, address2.ToString().c_str(), pindex->nHeight+1); }
                        // Node-local verdict: refuse this attempt without writing it down.
                        return TransientFailure(error("CheckBlock-POS() : Couldn't find collateralnode payment or payee"));
                    } else {
                        if(fDebug) { printf("CheckBlock-POS() : Found collateralnode payment %d\n", pindex->nHeight+1); }
                    }
                } else {
                    if(fDebug) { printf("CheckBlock-POS() : Is initial download, skipping collateralnode payment check %d\n", pindexBest->nHeight+1); }
                }
            } else {
                if(fDebug) { printf("CheckBlock-POS() : Skipping collateralnode payment check - nHeight %d Hash %s\n", pindex->nHeight, GetHash().ToString().c_str()); }
            }
        }else if(IsProofOfWork() && pindexBest != NULL && !fCNSharedToStakers){
            if(pindexBest->GetBlockHash() == hashPrevBlock){

                // Subsidy only: the finality settlement in the coinbase is owed to voters. Uses the
                // same nFinalityRewardOut as the coinbase cap so miner and validator agree.
                int64_t nCNPaymentBase =
                    FinalityCollateralnodePaymentBase(vtx[0].GetValueOut(), nFinalityRewardOut);
                int64_t collateralnodePaymentAmount =
                    CBlockSubsidySplit::CollateralnodeShareOfBase(nCNPaymentBase);

                // If we don't already have its previous block, skip collateralnode payment step
                if (pindex != NULL)
                {
                    bool foundPaymentAmount = false;
                    bool foundPayee = false;
                    bool paymentOK = true;
                    CScript payee;

                    if(fDebug) { printf("CheckBlock-POW() : Using non-specific collateralnode payments %d\n", pindex->nHeight); }

                    // Check transaction for payee and if contains collateralnode reward payment
                    if (fDebug) { printf("CheckBlock-POW(): Transaction 0 Size : %zu\n", vtx[0].vout.size()); }
                    if (fDebug) { printf("CheckBlock-POW() : Expected Collateralnode reward of: %" PRId64 "\n", collateralnodePaymentAmount); }
                    for (unsigned int i = 0; i < vtx[0].vout.size(); i++) {
                        if(fDebug) { printf("CheckBlock-POW() : Payment vout number: %u , Amount: %lld\n",
                                             i, (long long)vtx[0].vout[i].nValue); }
                        if(vtx[0].vout[i].nValue == collateralnodePaymentAmount )
                        {
                            CTxDestination mnDest;
                            payee = vtx[0].vout[i].scriptPubKey;
                            ExtractDestination(payee, mnDest);
                            CBitcoinAddress mnAddress(mnDest);
                            if (fDebug) printf("CheckBlock-POW() : Found collateralnode payment: %s INN to %s.\n",FormatMoney(vtx[0].vout[i].nValue).c_str(), mnAddress.ToString().c_str());

                            foundPaymentAmount = true;

                            CScript pubScript;

                            // Checked before the list walk: an empty local list
                            // must not push a burn payment onto the chain scan.
                            if (payee == burnPayee) {
                                printf("CheckBlock-POW() : Found collateralnode payment: %s INN to burn address.\n", FormatMoney(vtx[0].vout[i].nValue).c_str());
                                foundPayee = true;
                                continue;
                            }

                            for (CCollateralNode& mn : vecCollateralnodes)
                            {
                                pubScript = GetScriptForDestination(mn.pubkey.GetID());
                                CTxDestination address1;
                                ExtractDestination(pubScript, address1);
                                CBitcoinAddress address2(address1);

                                if (payee == pubScript)
                                {
                                    if (fDebug) printf("CheckBlock-POW() : Collateralnode PoW payee found at block %d: %s who got paid %s INN rate:%s rank:%d lastpaid:%d\n", pindex->nHeight, address2.ToString().c_str(), FormatMoney(vtx[0].vout[i].nValue).c_str(), FormatMoney(mn.payRate).c_str(), mn.nRank, mn.nBlockLastPaid);
                                    if (!fIsInitialDownload) {
                                        if (!CheckCNPayment(pindex, vtx[0].vout[i].nValue, mn)) // if MN is being paid and it's bottom 50% ranked, don't let it be paid.
                                        {
                                            if (pindex->nHeight >= nCNEnforcementHeight)
                                            {
                                                printf("CheckBlock-POW() : Collateralnode overpayment detected, rejecting block. rank:%d value:%s avg:%s payRate:%s payCount:%d\n",mn.nRank,FormatMoney(mn.payValue).c_str(),FormatMoney(nAverageCNIncome).c_str(),FormatMoney(mn.payRate).c_str(), mn.payCount);
                                            } else {
                                                printf("WARNING: This collateralnode payment is too aggressive and will not be accepted after block %d\n", nCNEnforcementHeight);
                                            }
                                            //break;
                                        } else {
                                            if (fDebug) printf("CheckBlock-POW() : Payment meets rate requirement: payee has earnt %s against average %s\n",FormatMoney(mn.payValue).c_str(),FormatMoney(nAverageCNIncome).c_str());
                                        }
                                    } else {
                                        if (fDebug) printf("CheckBlock-POW() : Wallet currently in startup mode, ignoring rate requirements.");
                                    }

                                    mn.nBlockLastPaid = pindex->nHeight;
                                    CCollateralNPayData data;
                                    data.height = pindex->nHeight;
                                    data.amount = vtx[0].vout[i].nValue;
                                    data.hash = pindex->GetBlockHash();
                                    mn.payData.push_back(data);
                                    mn.SetPayRate(pindex->nHeight);
                                    foundPayee = true;
                                    paymentOK = true;
                                    break;
                                }
                            }

                            // if payee not found in mn list, check if the pubkey holds a 5K transaction
                            if (!foundPayee) {
                                if (FindCNPayment(payee, pindex)) {
                                    if (fDebug) printf("CheckBlock-POW() : WARNING: Payee was not found in MN list, but confirmed to hold collateral.\n");
                                    foundPayee = true;
                                }
                            }
                        }
                    }

                    if (!foundPayee) {
                        if (pindex->nHeight >= nCNEnforcementHeight) {
                                LOCK(cs_vNodes);
                                for (CNode* pnode : vNodes)
                                {
                                    if (pnode->nVersion >= COLLATERALN_LIST_MIN_PEER_VERSION) {
                                            printf("Asking for Collateralnode list from %s\n",pnode->addr.ToStringIPPort().c_str());
                                            PushCollateralnodeListRequest(pnode); //request full mn list
                                    }
                                }
                                return TransientFailure(error("CheckBlock-POW() : collateralnode payee is not present in the local list yet"));
                        } else {
                            if (fDebug) printf("WARNING: Did not find this payee in  the collateralnode list, this block will not be accepted after block %d\n", nCNEnforcementHeight);
                            foundPayee = true;
                        }
                    } else if (paymentOK) {
                        if (pindex->nHeight >= nCNEnforcementHeight) {
                            if (fDebug) printf("CheckBlock-POW() : This payment has been determined as legitimate, and will be allowed.\n");
                        } else {
                            if (fDebug) printf("CheckBlock-POW() : This payment has been determined as legitimate, and will be allowed after block %d.\n", nCNEnforcementHeight);
                        }
                    }

                    if(fDebug) {printf("CheckBlock-POW(): foundPaymentAmount= %i ; foundPayee = %i\n", foundPaymentAmount, foundPayee); }
                    if(!(foundPaymentAmount && foundPayee)) {
                        CScript payee;
                        CTxDestination address1;
                        ExtractDestination(payee, address1);
                        CBitcoinAddress address2(address1);
                        if(fDebug) { printf("CheckBlock-POW() : Couldn't find collateralnode payment(%d|%" PRId64 ") or payee(%d|%s) nHeight %d. \n", foundPaymentAmount, collateralnodePaymentAmount, foundPayee, address2.ToString().c_str(), pindex->nHeight+1); }
                        // Node-local verdict: refuse this attempt without writing it down.
                        return TransientFailure(error("CheckBlock-POW() : Couldn't find collateralnode payment or payee"));
                    } else {
                        if(fDebug) { printf("CheckBlock-POW() : Found collateralnode payment %d\n", pindex->nHeight+1); }
                    }
                } else {
                    if(fDebug) { printf("CheckBlock-POW() : Is initial download, skipping collateralnode payment check %d\n", pindex->nHeight+1); }
                }
            } else {
                if(fDebug) { printf("CheckBlock-POW() : Skipping collateralnode payment check - nHeight %d Hash %s\n", pindex->nHeight+1, GetHash().ToString().c_str()); }
            }
        }

         else {
            if(fDebug) { printf("CheckBlock() : pindex is null, skipping collateralnode payment check\n"); }
        }
    } else {
        if(fDebug) {
                printf("CheckBlock() : skipping collateralnode payment checks\n");
        }
    }

    if (IsBoundaryBActiveAtHeight(pindex->nHeight))
    {
        BLOCK_PHASE(BP_CB_POOL);
        // Payloads are warmed concurrently in CheckBlock; no warm pass here.

        // Enforce the pool balance where released value is credited, so the offending block is
        // rejected rather than the later epoch build failing.
        int64_t nPrivacyVNextPool = 0;
        {
            const TxDBReadStatus poolStatus =
                txdb.ReadPrivacyVNextPoolValueStatus(nPrivacyVNextPool);
            if (poolStatus == TXDB_READ_ERROR ||
                (poolStatus == TXDB_READ_NOT_FOUND &&
                 pindex->nHeight != FORK_HEIGHT_BOUNDARY_B))
                return TransientFailure(error(
                    "ConnectBlock() : IV5 pool balance record is %s; "
                    "-reindex/resync required",
                    poolStatus == TXDB_READ_ERROR ? "corrupt" : "missing"));
            if (poolStatus == TXDB_READ_NOT_FOUND)
                nPrivacyVNextPool = 0;
        }

        std::set<uint256> setBlockPrivacyVNextNullifiers;
        std::set<uint256> setBlockPrivacyVNextAttestations;
        unsigned int nBlockNoteVotes = 0;
        unsigned int nPriorNoteVotes = 0;
        bool fHavePriorNoteVotes = false;
        // Coinbase, merged, own: the epoch build's order.
        std::vector<const CTransaction*> vEffectOrder;
        for (size_t i = 0; i < activeBlock.vtx.size(); i++)
        {
            vEffectOrder.push_back(&activeBlock.vtx[i]);
            if (i == 0)
                for (const CTransaction& tx : mergeset.vAcceptedTx)
                    vEffectOrder.push_back(&tx);
        }
        for (const CTransaction* ptx : vEffectOrder)
        {
            const CTransaction& tx = *ptx;
            if (!tx.IsPrivacyVNext())
                continue;

            PrivacyVNextStateEffects effects;
            // Below the assume-valid hash the proof verdicts are skipped. The state is
            // identical either way, so a node that skipped and one that did not connect
            // the same block to the same chain.
            const PrivacyVNextPayloadValidation validation =
                fAssumeValidBlock
                    ? ExtractPrivacyVNextPayloadEffectsAssumeValid(
                          static_cast<uint32_t>(tx.nVersion),
                          tx.privacyVNext.vchPayload, effects)
                    : ExtractPrivacyVNextPayloadEffects(
                          static_cast<uint32_t>(tx.nVersion),
                          tx.privacyVNext.vchPayload, effects);
            if (validation.fLocalFailure)
            {
                StartShutdown();
                return TransientFailure(error(
                    "ConnectBlock() : local IV5 payload-effects failure: %s",
                    validation.strError.c_str()));
            }
            if (!validation.IsValid())
                return DoS(100, error("ConnectBlock() : invalid IV5 payload effects: %s",
                                      validation.strError.c_str()));

            // Ahead of anything that consumes the payload's value: a rewritten
            // transparent side makes every number below describe a different
            // transaction from the one the proofs cover.
            std::string strBindingError;
            if (!CheckPrivacyVNextTransparentBinding(tx, effects, strBindingError))
                return DoS(100, error("ConnectBlock() : %s for %s",
                                      strBindingError.c_str(),
                                      tx.GetHash().ToString().substr(0,10).c_str()));

            std::string strRetiredError;
            if (!CheckPrivacyVNextUnshieldRetired(
                    effects.nTransparentValueBalance, pindex->nHeight,
                    strRetiredError))
                return DoS(100, error("ConnectBlock() : %s for %s",
                                      strRetiredError.c_str(),
                                      tx.GetHash().ToString().substr(0,10).c_str()));

            bool fContextLocalFailure = false;
            bool fContextUnavailable = false;
            std::string strContextError;
            if (!ValidatePrivacyVNextFinalizedContext(
                    txdb, pindex, pindex->nHeight, effects,
                    fContextLocalFailure, fContextUnavailable, strContextError))
            {
                if (fContextLocalFailure)
                {
                    StartShutdown();
                    return TransientFailure(error(
                        "ConnectBlock() : local IV5 finalized-context failure: %s",
                        strContextError.c_str()));
                }
                // The epoch record a vote anchors to is not this chain's on this node
                // yet: retried once it is, never written down as a verdict.
                if (fContextUnavailable)
                    return TransientFailure(error(
                        "ConnectBlock() : IV5 context unavailable: %s",
                        strContextError.c_str()));
                return DoS(100, error(
                    "ConnectBlock() : IV5 finalized context rejected: %s",
                    strContextError.c_str()));
            }

            if (effects.HasVoteBoundary())
            {
                std::string strVoteError;
                if (!CheckPrivacyVNextNoteVoteCarrier(tx, effects, strVoteError))
                    return DoS(100, error("ConnectBlock() : %s for %s",
                                          strVoteError.c_str(),
                                          tx.GetHash().ToString().substr(0,10).c_str()));
                ++nBlockNoteVotes;
                // Every vote this block can carry names the one boundary whose window
                // holds this height, so the ancestors are read once per block.
                if (!fHavePriorNoteVotes)
                {
                    if (!CountConnectedPrivacyVNextNoteVotes(
                            pindex->pprev, static_cast<int>(effects.nVoteBoundaryHeight),
                            FINALITY_MAX_EPOCH_NOTE_VOTES,
                            nPriorNoteVotes, strVoteError))
                        return TransientFailure(error("ConnectBlock() : %s",
                                                      strVoteError.c_str()));
                    fHavePriorNoteVotes = true;
                }
                if (!CheckPrivacyVNextNoteVoteCaps(
                        nBlockNoteVotes, nPriorNoteVotes, strVoteError,
                        GetEpochForHeight(static_cast<int>(effects.nVoteBoundaryHeight))))
                    return DoS(100, error("ConnectBlock() : %s", strVoteError.c_str()));
            }

            // Bound the note-vote mint immediately before the pool absorbs it. The persisted pool
            // balance and the epoch build each bound it independently.
            {
                int64_t nVoteMint = 0;
                std::string strMintError;
                if (!GetPrivacyVNextNoteVoteMint(effects, nVoteMint, strMintError))
                    return DoS(100, error("ConnectBlock() : %s for %s",
                                          strMintError.c_str(),
                                          tx.GetHash().ToString().substr(0,10).c_str()));
            }

            int64_t nPoolDelta = 0;
            std::string strPoolError;
            if (!GetPrivacyVNextPoolDelta(effects, nPoolDelta, strPoolError) ||
                !ApplyPrivacyVNextPoolDelta(nPrivacyVNextPool, nPoolDelta,
                                            strPoolError))
                return DoS(100, error("ConnectBlock() : IV5 transaction %s %s",
                                      tx.GetHash().ToString().substr(0,10).c_str(),
                                      strPoolError.c_str()));

            // Every spend, a note finality vote's included, goes through one path: the
            // in-block and cross-block double-spend checks, then the height-stamped write.
            {
                std::string strSpendError;
                switch (ConnectPrivacyVNextSpentKeys(
                            txdb, tx, effects, pindex->nHeight, fJustCheck,
                            setBlockPrivacyVNextNullifiers, strSpendError))
                {
                case PRIVACY_VNEXT_SPEND_OK:
                    break;
                case PRIVACY_VNEXT_SPEND_INDEX_CORRUPT:
                    StartShutdown();
                    return TransientFailure(error("ConnectBlock() : %s",
                                                  strSpendError.c_str()));
                case PRIVACY_VNEXT_SPEND_WRITE_FAILED:
                    return TransientFailure(error("ConnectBlock() : %s",
                                                  strSpendError.c_str()));
                case PRIVACY_VNEXT_SPEND_INVALID:
                default:
                    return DoS(100, error("ConnectBlock() : %s", strSpendError.c_str()));
                }
            }

            // A collateral attestation names a note without consuming it, so its
            // key image goes to the watch set and never to the spent-key index
            // above; a note recorded there can never move again.
            {
                bool fAttestLocalFailure = false;
                std::string strAttestError;
                if (!ConnectPrivacyVNextAttestations(
                        txdb, tx, effects, pindex->nHeight, fJustCheck,
                        setBlockPrivacyVNextAttestations, setBlockPrivacyVNextNullifiers,
                        fAttestLocalFailure, strAttestError))
                {
                    if (fAttestLocalFailure)
                    {
                        StartShutdown();
                        return TransientFailure(error(
                            "ConnectBlock() : %s", strAttestError.c_str()));
                    }
                    return DoS(100, error("ConnectBlock() : %s",
                                          strAttestError.c_str()));
                }
            }

        }

        // Written on every Boundary-B block, so a later block can tell a pool that
        // is genuinely empty from a record this node never had.
        if (!fJustCheck && !txdb.WritePrivacyVNextPoolValue(nPrivacyVNextPool))
            return TransientFailure(error(
                "ConnectBlock() : IV5 pool balance write failed"));
    }

    if (pindex->nHeight >= FORK_HEIGHT_SHIELDED && !fJustCheck)
    {
        CIncrementalMerkleTree shieldedTree;
        if (pindex->pprev && !txdb.ReadShieldedTree(shieldedTree) &&
            pindex->nHeight != FORK_HEIGHT_SHIELDED)
            return TransientFailure(error("ConnectBlock() : missing predecessor shielded tree; "
                                          "-reindex/resync required"));

        if (pindex->nHeight == FORK_HEIGHT_EPOCH_STATE_V3)
        {
            const uint256 predecessorRoot = shieldedTree.Root();
            int nPredecessorRootHeight = -1;
            if (!pindex->pprev ||
                txdb.ReadShieldedAnchorStatus(predecessorRoot) !=
                    TXDB_READ_FOUND ||
                txdb.ReadShieldedAnchorHeightStatus(
                    predecessorRoot, nPredecessorRootHeight) !=
                    TXDB_READ_FOUND ||
                nPredecessorRootHeight < FORK_HEIGHT_SHIELDED ||
                nPredecessorRootHeight > pindex->pprev->nHeight)
                return TransientFailure(error("ConnectBlock() : V3 activation predecessor shielded anchor pair missing/corrupt; -reindex/resync required"));

            std::string strIndexError;
            if (!txdb.InitializeShieldedCommitmentIndexV3(
                    pindex->GetBlockHash(), strIndexError))
                return TransientFailure(error("ConnectBlock() : V3 shielded reverse-index activation failed: %s",
                                              strIndexError.c_str()));
        }

        bool fV3ShieldedPersistence = false;
        std::string strIndexModeError;
        if (!txdb.ResolveShieldedCommitmentIndexV3Mode(
                pindex->nHeight, FORK_HEIGHT_EPOCH_STATE_V3,
                fV3ShieldedPersistence, strIndexModeError))
            return TransientFailure(error("ConnectBlock() : %s; -reindex/resync required",
                                          strIndexModeError.c_str()));

        if (!txdb.WriteShieldedTreeAtBlock(pindex->GetBlockHash(), shieldedTree))
            return TransientFailure(error("ConnectBlock() : WriteShieldedTreeAtBlock failed"));

        CCurveTree curveTree;
        bool fMutableCurveTree = (pindex->nHeight >= FORK_HEIGHT_FCMP &&
                                  pindex->nHeight < FORK_HEIGHT_EPOCH_ROOT_FCMP);
        if (fMutableCurveTree && pindex->pprev &&
            !txdb.ReadCurveTree(curveTree) && pindex->nHeight != FORK_HEIGHT_FCMP)
            return TransientFailure(error("ConnectBlock() : missing predecessor curve tree; "
                                          "-reindex/resync required"));

        if (fMutableCurveTree &&
            !txdb.WriteCurveTreeAtBlock(pindex->GetBlockHash(), curveTree))
            return TransientFailure(error("ConnectBlock() : WriteCurveTreeAtBlock failed"));

        // Seed genesis commitments at the fork activation block
        // These provide the initial Lelantus anonymity set (16 unspendable decoys)
        if (pindex->nHeight == FORK_HEIGHT_SHIELDED)
        {
            CCurveTree* pCurveTreePtr = fMutableCurveTree ? &curveTree : nullptr;
            if (!SeedGenesisCommitments(txdb, shieldedTree, pCurveTreePtr,
                                        fV3ShieldedPersistence))
                return TransientFailure(error("ConnectBlock() : SeedGenesisCommitments failed"));
        }

        int64_t nShieldedPool = 0;
        if (!txdb.ReadShieldedPoolValue(nShieldedPool) &&
            pindex->nHeight != FORK_HEIGHT_SHIELDED)
            return TransientFailure(error("ConnectBlock() : missing predecessor shielded pool value; "
                                          "-reindex/resync required"));

        // Catch cross-tx nullifier duplicates within this block
        std::set<uint256> setBlockNullifiers;

        for (const CTransaction& tx : activeBlock.vtx)
        {
            if (!tx.IsShielded())
                continue;

            for (unsigned int i = 0; i < tx.vShieldedSpend.size(); i++)
            {
                if (!setBlockNullifiers.insert(tx.vShieldedSpend[i].nullifier).second)
                    return DoS(100, error("ConnectBlock() : duplicate nullifier %s across transactions in block",
                                          tx.vShieldedSpend[i].nullifier.ToString().substr(0,10).c_str()));

                CShieldedNullifierSpent nfs;
                nfs.txnHash = tx.GetHash();
                nfs.nIndex = i;
                if (!txdb.WriteShieldedNullifier(tx.vShieldedSpend[i].nullifier, nfs))
                    return TransientFailure(error("ConnectBlock() : WriteShieldedNullifier failed"));
            }

            // Append note commitments to the Merkle tree and commitment index
            for (const CShieldedOutputDescription& output : tx.vShieldedOutput)
            {
                if (!shieldedTree.Append(output.cmu))
                    return DoS(100, error("ConnectBlock() : shielded Merkle tree capacity exhausted"));

                // Index Pedersen commitment for Lelantus anonymity set construction
                uint64_t nCommitIdx = shieldedTree.Size() - 1;
                if (!txdb.WriteShieldedCommitment(nCommitIdx, output.cv))
                    return TransientFailure(error("ConnectBlock() : WriteShieldedCommitment failed"));

                if (!txdb.WriteShieldedCommitmentHeight(nCommitIdx, pindex->nHeight))
                    return TransientFailure(error("ConnectBlock() : WriteShieldedCommitmentHeight failed"));
                if (fV3ShieldedPersistence)
                {
                    std::string strIndexError;
                    if (!txdb.PushShieldedCommitmentIndexV3(
                            nCommitIdx, output.cv, strIndexError))
                        return TransientFailure(error("ConnectBlock() : V3 shielded reverse-index push failed: %s",
                                                      strIndexError.c_str()));
                }
                else if (!txdb.WriteShieldedCommitmentIndex(
                             output.cv.vchCommitment, nCommitIdx))
                {
                    return TransientFailure(error("ConnectBlock() : WriteShieldedCommitmentIndex failed"));
                }

                if (fMutableCurveTree && !curveTree.InsertLeaf(output.cv))
                    return TransientFailure(error("ConnectBlock() : curve-tree leaf insertion failed after proof validation"));
            }

            if (tx.nValueBalance == std::numeric_limits<int64_t>::min() ||
                (tx.nValueBalance > 0 && nShieldedPool < tx.nValueBalance) ||
                (tx.nValueBalance < 0 &&
                 nShieldedPool > MAX_MONEY + tx.nValueBalance))
                return DoS(100, error("ConnectBlock() : shielded pool balance overflow/"
                                      "underflow, inflation detected"));
            nShieldedPool -= tx.nValueBalance;
            if (!MoneyRange(nShieldedPool))
                return DoS(100, error("ConnectBlock() : shielded pool out of range (%" PRId64
                                      "), inflation detected", nShieldedPool));
        }

        if (!txdb.WriteShieldedTree(shieldedTree))
            return TransientFailure(error("ConnectBlock() : WriteShieldedTree failed"));
        if (!txdb.WriteShieldedCommitmentCount(shieldedTree.Size()))
            return TransientFailure(error("ConnectBlock() : WriteShieldedCommitmentCount failed"));

        if (fMutableCurveTree)
        {
            if (!txdb.WriteCurveTree(curveTree))
                return TransientFailure(error("ConnectBlock() : WriteCurveTree failed"));
        }

        uint256 treeRoot = shieldedTree.Root();
        if (fV3ShieldedPersistence)
        {
            const TxDBReadStatus anchorStatus =
                txdb.ReadShieldedAnchorStatus(treeRoot);
            if (anchorStatus == TXDB_READ_ERROR)
                return TransientFailure(error("ConnectBlock() : shielded anchor record corrupt/unreadable; -reindex/resync required"));
            if (anchorStatus == TXDB_READ_FOUND)
            {
                int nExistingHeight = -1;
                if (txdb.ReadShieldedAnchorHeightStatus(
                        treeRoot, nExistingHeight) != TXDB_READ_FOUND ||
                    nExistingHeight < FORK_HEIGHT_SHIELDED ||
                    nExistingHeight > pindex->nHeight)
                    return TransientFailure(error("ConnectBlock() : existing V3 shielded anchor height missing/corrupt; -reindex/resync required"));
            }
            else
            {
                // Overwrite any height-only residue from a disconnected legacy
                // branch; a newly active anchor starts aging at this block.
                if (!txdb.WriteShieldedAnchor(treeRoot) ||
                    !txdb.WriteShieldedAnchorHeight(treeRoot,
                                                     pindex->nHeight))
                    return TransientFailure(error("ConnectBlock() : WriteShieldedAnchor pair failed"));
            }
        }
        else
        {
            if (!txdb.WriteShieldedAnchor(treeRoot))
                return TransientFailure(error("ConnectBlock() : WriteShieldedAnchor failed"));
            // Only write anchor height for NEW anchors (don't reset age each block)
            int nExistingHeight = 0;
            if (!txdb.ReadShieldedAnchorHeight(treeRoot, nExistingHeight) &&
                !txdb.WriteShieldedAnchorHeight(treeRoot, pindex->nHeight))
                return TransientFailure(error("ConnectBlock() : WriteShieldedAnchorHeight failed"));
        }

        if (!txdb.WriteShieldedPoolValue(nShieldedPool))
            return TransientFailure(error("ConnectBlock() : WriteShieldedPoolValue failed"));


        if (fDebug)
            printf("ConnectBlock() : shielded tree root=%s, pool=%" PRId64 "\n",
                   treeRoot.ToString().substr(0,10).c_str(), nShieldedPool);
    }

    // ppcoin: track money supply and mint amount info
    pindex->nMint = nValueOut - nValueIn + nFees;
    pindex->nMoneySupply = (pindex->pprev? pindex->pprev->nMoneySupply : 0) + nValueOut - nValueIn;
    pindex->nMoneySupply -= nAmountBurned;
    if (pindex->nMoneySupply < 0)
        return DoS(100, error("ConnectBlock() : negative money supply at height %d", pindex->nHeight));

    if (!fJustCheck && !vFinalityVotes.empty())
    {
        FinalityResult finalityResult = FINALITY_RESULT_INVALID;
        if (!g_finalityTracker.ConnectBlockVotes(
                txdb, pindex->GetBlockHash(), vFinalityVotes,
                CFinalityVoteContext::Connect(pindex), &finalityResult))
        {
            if (finalityResult == FINALITY_RESULT_LOCAL_STATE)
                return TransientFailure(error(
                    "ConnectBlock() : ConnectBlockVotes local state/persistence failure"));
            return DoS(100, error(
                "ConnectBlock() : ConnectBlockVotes deterministic validation failure"));
        }
    }
    if (!fJustCheck && !vNoteFinalityVotes.empty())
    {
        FinalityResult finalityResult = FINALITY_RESULT_INVALID;
        if (!g_finalityTracker.ConnectBlockNoteVotes(
                txdb, pindex->GetBlockHash(), vNoteFinalityVotes,
                CFinalityVoteContext::Connect(pindex), &finalityResult))
        {
            if (finalityResult == FINALITY_RESULT_LOCAL_STATE)
                return TransientFailure(error(
                    "ConnectBlock() : ConnectBlockNoteVotes local state/persistence failure"));
            return DoS(100, error(
                "ConnectBlock() : ConnectBlockNoteVotes deterministic validation failure"));
        }
    }
    if (!fJustCheck && !vFinalityShares.empty())
    {
        FinalityResult finalityResult = FINALITY_RESULT_INVALID;
        if (!g_finalityTracker.ConnectBlockTallyShares(
                txdb, pindex->GetBlockHash(), vFinalityShares,
                pindex->nHeight, &finalityResult))
        {
            if (finalityResult == FINALITY_RESULT_LOCAL_STATE)
                return TransientFailure(error(
                    "ConnectBlock() : ConnectBlockTallyShares local state/persistence failure"));
            return DoS(100, error(
                "ConnectBlock() : ConnectBlockTallyShares deterministic validation failure"));
        }
    }
    if (!fJustCheck && !vEquivocationEvidence.empty())
        g_finalityTracker.MarkEquivocationEvidenceCarried(vEquivocationEvidence,
                                                          pindex->GetBlockHash());
    if (!fJustCheck && !vFinalityCerts.empty())
    {
        FinalityResult finalityResult = FINALITY_RESULT_INVALID;
        if (!g_finalityTracker.ConnectBlockTallyCertificates(
                txdb, pindex->GetBlockHash(), vFinalityCerts,
                pindex->nHeight, &finalityResult))
        {
            if (finalityResult == FINALITY_RESULT_LOCAL_STATE)
                return TransientFailure(error(
                    "ConnectBlock() : ConnectBlockTallyCertificates local state/persistence failure"));
            return DoS(100, error(
                "ConnectBlock() : ConnectBlockTallyCertificates deterministic validation failure"));
        }
    }

    // innova: collect valid name tx
    // NOTE: tx.UpdateCoins should not affect this loop, probably...
    // vector<nameTempProxy> vName;
    // for (unsigned int i=0; i<vtx.size(); i++)
    // {
    //     if (fDebug) printf("ConnectBlock() for Name Index\n");
    //     const CTransaction &tx = vtx[i];
    //     //if (!tx.IsCoinBase()) //|| !tx.IsCoinStake()
    //     //hooks->CheckInputs(tx, pindex, vName, vPos[i].second, vFees[i]); // collect valid name tx to vName
    //     // hooks->CheckInputs(txdb, mapTestPool, tx, vPos[i].second, pindexBlock)
    // }

    if (!txdb.WriteBlockIndex(CDiskBlockIndex(pindex)))
        return TransientFailure(error("Connect() : WriteBlockIndex for pindex failed"));

    // Records, in the block's own batch, that these rules connected the post-fork chain.
    if (!fJustCheck && GetRules5205Height() != PRIVACY_VNEXT_HEIGHT_UNSET &&
        pindex->nHeight >= GetRules5205Height() &&
        ((!txdb.HaveRules5205Marker() && !txdb.WriteRules5205Marker()) ||
         !txdb.WriteRules5205Tip(pindex->GetBlockHash())))
        return TransientFailure(error("Connect() : rules5205 marker write failed"));

    if (fJustCheck)
    {
        if (fDebug && GetBoolArg("-showtimers", false))
            printf("ConnectBlock: height=%d justcheck total=%" PRId64"ms check=%" PRId64"ms tx_transparent=%u/%" PRId64"us tx_shielded=%u/%" PRId64"us tx_anon=%u/%" PRId64"us tx_privstake=%u/%" PRId64"us\n",
                   pindex->nHeight, GetTimeMillis() - nConnectBlockStart, nConnectCheckMs,
                   nTransparentValidateCount, nTransparentValidateMicros,
                   nShieldedValidateCount, nShieldedValidateMicros,
                   nAnonValidateCount, nAnonValidateMicros,
                   nPrivateStakeValidateCount, nPrivateStakeValidateMicros);
        return Connected();
    }

    if (fCNPayee)
    {
        CCNPayeeUndo undo;
        for (const CTransaction& tx : mergeset.vAcceptedTx)
            if (!ApplyCNPayeeTx(payeeState, tx, pindex->nHeight, &undo))
                return TransientFailure(error("ConnectBlock() : collateral payload undecodable"));
        for (const CTransaction& tx : activeBlock.vtx)
            if (!ApplyCNPayeeTx(payeeState, tx, pindex->nHeight, &undo))
                return TransientFailure(error("ConnectBlock() : collateral payload undecodable"));
        FinishCNPayeeBlock(payeeState, pindex->nHeight, &undo);
        payeeState.hashTip = pindex->GetBlockHash();
        if (!txdb.WriteCNPayeeState(payeeState) ||
            !txdb.WriteCNPayeeUndo(payeeState.hashTip, undo))
            return TransientFailure(error("ConnectBlock() : CN payee state write failed"));
    }

    // Write queued txindex changes
    {
        BLOCK_PHASE(BP_TXINDEX_WRITE);
        for (map<uint256, CTxIndex>::iterator mi = mapQueuedChanges.begin(); mi != mapQueuedChanges.end(); ++mi)
        {
            if (!txdb.UpdateTxIndex((*mi).first, (*mi).second))
                return TransientFailure(error("ConnectBlock() : UpdateTxIndex failed"));
        }
    }
    if(GetBoolArg("-addrindex", false))
    {
        // Write Address Index
        std::vector<CTransaction> vAddrIndexTxs(vtx.begin(), vtx.end());
        vAddrIndexTxs.insert(vAddrIndexTxs.end(), mergeset.vAcceptedTx.begin(),
                             mergeset.vAcceptedTx.end());
        for (CTransaction& tx : vAddrIndexTxs)
        {
            uint256 hashTx = tx.GetHash();
            if (setDAGSkippedTxs.count(hashTx))
                continue;
        // inputs
        if(!tx.IsCoinBase())
        {
                MapPrevTx mapInputs;
            map<uint256, CTxIndex> mapQueuedChangesT;
            bool fInvalid;
                if (!tx.FetchInputs(txdb, mapQueuedChangesT, true, false, mapInputs, fInvalid))
                    return TransientFailure(error("ConnectBlock() : address-index input read failed"));

            MapPrevTx::const_iterator mi;
            for(MapPrevTx::const_iterator mi = mapInputs.begin(); mi != mapInputs.end(); ++mi)
            {
                for (const CTxOut &atxout : (*mi).second.second.vout)
                {
                std::vector<uint160> addrIds;
                if(BuildAddrIndex(atxout.scriptPubKey, addrIds))
                {
                        for (uint160 addrId : addrIds)
                        {
                        if(!txdb.WriteAddrIndex(addrId, hashTx))
                            return TransientFailure(error("ConnectBlock(): txins WriteAddrIndex failed addrId: %s txhash: %s",
                                                          addrId.ToString().c_str(), hashTx.ToString().c_str()));
                        }
                }
                }
            }

            }

        // outputs
        for (const CTxOut &atxout : tx.vout) {
            std::vector<uint160> addrIds;
                if(BuildAddrIndex(atxout.scriptPubKey, addrIds))
            {
            for (uint160 addrId : addrIds)
            {
                if(!txdb.WriteAddrIndex(addrId, hashTx))
                    return TransientFailure(error("ConnectBlock(): txouts WriteAddrIndex failed addrId: %s txhash: %s",
                                                  addrId.ToString().c_str(), hashTx.ToString().c_str()));
                    }
            }
        }
        }
    }

    if (pindex->nHeight >= FORK_HEIGHT_DAG)
    {
        std::string strActiveSetError;
        if (!txdb.WriteDAGSkippedTxs(
                *this, setDAGSkippedTxs, strActiveSetError))
            return TransientFailure(error(
                "ConnectBlock() : could not persist exact DAG active set: %s",
                strActiveSetError.c_str()));
    }
    if (fMergeset)
    {
        const uint256 hashThis = pindex->GetBlockHash();
        utxoState *= mergeset.utxoDelta;
        utxoState *= utxoBlockDelta;
        bool fMergesetWritten = txdb.WriteMergesetAccept(hashThis, mergeset.rec) &&
                                txdb.WriteUtxoMuHash(utxoState);
        for (const uint256& hashMerged : mergeset.rec.vMergedBlocks)
            fMergesetWritten = fMergesetWritten && txdb.WriteDAGMergedBy(hashMerged, hashThis);
        for (const std::pair<uint256, uint256>& accepted : mergeset.rec.vAccepted)
            fMergesetWritten = fMergesetWritten && txdb.WriteTxAccept(accepted.second, hashThis);
        if (!fMergesetWritten)
            return TransientFailure(error("ConnectBlock() : could not persist mergeset acceptance"));
    }

    // Update block index on disk without changing it in memory.
    // The memory index structure will be changed after the db commits.
    if (pindex->pprev)
    {
        CDiskBlockIndex blockindexPrev(pindex->pprev);
        blockindexPrev.hashNext = pindex->GetBlockHash();
        if (!txdb.WriteBlockIndex(blockindexPrev))
            return TransientFailure(error("ConnectBlock() : WriteBlockIndex failed"));
    }

    if (fDebug && GetBoolArg("-showtimers", false))
        printf("ConnectBlock: height=%d total=%" PRId64"ms check=%" PRId64"ms tx_transparent=%u/%" PRId64"us tx_shielded=%u/%" PRId64"us tx_anon=%u/%" PRId64"us tx_privstake=%u/%" PRId64"us\n",
               pindex->nHeight, GetTimeMillis() - nConnectBlockStart, nConnectCheckMs,
               nTransparentValidateCount, nTransparentValidateMicros,
               nShieldedValidateCount, nShieldedValidateMicros,
               nAnonValidateCount, nAnonValidateMicros,
               nPrivateStakeValidateCount, nPrivateStakeValidateMicros);

    return Connected();
}

int GetFirstV3EpochStateRebuildEpoch(int nForkHeight)
{
    const int nMigrationEpoch = GetEpochForHeight(FORK_HEIGHT_EPOCH_STATE_V3) - 1;
    const int nFirstChangedEpoch = GetEpochForHeight(nForkHeight + 1);
    return std::max(nMigrationEpoch, nFirstChangedEpoch);
}

int GetFirstV2EpochStateRebuildEpoch(int nForkHeight)
{
    return std::max(GetEpochForHeight(FORK_HEIGHT_EPOCH_STATE_V2),
                    GetEpochForHeight(nForkHeight));
}

// Legacy schema-V2 builder reachability. See the block comment in main.h: each of the
// three call sites gates on the matching predicate here so there is one definition of
// which epochs the fBlue-ordered builder may own.

static bool IsEpochCrossingHeight(int nHeight, int& nCompletedEpochOut, int& nEpochEndOut)
{
    nCompletedEpochOut = -1;
    nEpochEndOut = -1;
    if (nHeight <= 0)
        return false;
    const int nCurrentEpoch = GetEpochForHeight(nHeight);
    const int nPreviousEpoch = GetEpochForHeight(nHeight - 1);
    if (nCurrentEpoch <= nPreviousEpoch)
        return false;
    nCompletedEpochOut = nPreviousEpoch;
    nEpochEndOut = GetEpochBoundaryHeight(nPreviousEpoch + 1, nHeight) - 1;
    return true;
}

bool V2CompatEpochBuildsAtIndexCrossing(int nHeight, int& nEpochOut)
{
    nEpochOut = -1;
    if (nHeight >= FORK_HEIGHT_EPOCH_STATE_V3)
        return false;
    int nCompletedEpoch = -1;
    int nEpochEnd = -1;
    if (!IsEpochCrossingHeight(nHeight, nCompletedEpoch, nEpochEnd))
        return false;
    // V2-range epochs are staged by the best-chain / reorg paths instead, so that
    // their state, tree and schema share the best-chain transaction.
    if (nEpochEnd >= FORK_HEIGHT_EPOCH_STATE_V2)
        return false;
    nEpochOut = nCompletedEpoch;
    return true;
}

bool V2CompatEpochStagesAtBestChainCrossing(int nHeight, int& nEpochOut)
{
    nEpochOut = -1;
    if (nHeight >= FORK_HEIGHT_EPOCH_STATE_V3)
        return false;
    int nCompletedEpoch = -1;
    int nEpochEnd = -1;
    if (!IsEpochCrossingHeight(nHeight, nCompletedEpoch, nEpochEnd))
        return false;
    if (nEpochEnd < FORK_HEIGHT_EPOCH_STATE_V2)
        return false;
    nEpochOut = nCompletedEpoch;
    return true;
}

bool V2CompatReorgStagesEpochRange(int nOldTipHeight, int nNewTipHeight, int nForkHeight,
                                   int& nFirstEpochOut, int& nLastEpochOut)
{
    nFirstEpochOut = -1;
    nLastEpochOut = -1;
    const bool fV3EpochReorg =
        (nOldTipHeight >= FORK_HEIGHT_EPOCH_STATE_V3) ||
        (nNewTipHeight >= FORK_HEIGHT_EPOCH_STATE_V3);
    const bool fV2EpochReorg = !fV3EpochReorg &&
        ((nOldTipHeight >= FORK_HEIGHT_EPOCH_STATE_V2) ||
         (nNewTipHeight >= FORK_HEIGHT_EPOCH_STATE_V2));
    if (!fV2EpochReorg)
        return false;
    // V2 commits an epoch when the first block of the next epoch arrives. The exact
    // crossing block is part of the V2 anchor, so an epoch whose final block is the
    // fork point is affected as well.
    nFirstEpochOut = GetFirstV2EpochStateRebuildEpoch(nForkHeight);
    nLastEpochOut = GetEpochForHeight(nNewTipHeight) - 1;
    return true;
}

bool V2CompatEpochStagesAtReorgCrossing(int nHeight, int nFirstStagedEpoch,
                                        int nLastV2EpochToStage, int& nEpochOut)
{
    nEpochOut = -1;
    int nCompletedEpoch = -1;
    int nEpochEnd = -1;
    if (!IsEpochCrossingHeight(nHeight, nCompletedEpoch, nEpochEnd))
        return false;
    if (nCompletedEpoch < nFirstStagedEpoch || nCompletedEpoch > nLastV2EpochToStage)
        return false;
    nEpochOut = nCompletedEpoch;
    return true;
}

static bool StageV2EpochStateAtCrossing(
    CTxDB& txdb, CBlockIndex* pCrossing, int nEpoch, int nFirstEpoch,
    std::map<int, CEpochState>& mapStagedEpochStates,
    std::map<int, CCurveTree>& mapStagedEpochTrees,
    std::string& strError)
{
    strError.clear();
    if (!pCrossing || !pCrossing->phashBlock || nEpoch < nFirstEpoch)
    {
        strError = "invalid V2 boundary-crossing stage request";
        return false;
    }

    const int nEpochStart = GetEpochBoundaryHeight(nEpoch, pCrossing->nHeight);
    const int nEpochEnd = GetEpochBoundaryHeight(nEpoch + 1, pCrossing->nHeight) - 1;
    if (pCrossing->nHeight != nEpochEnd + 1 ||
        GetEpochForHeight(pCrossing->nHeight) <= nEpoch)
    {
        strError = strprintf("V2 epoch %d requires canonical crossing height %d (got %d)",
                             nEpoch, nEpochEnd + 1, pCrossing->nHeight);
        return false;
    }

    const CEpochState* pPrevState = NULL;
    const CCurveTree* pPrevTree = NULL;
    if (nEpoch > nFirstEpoch)
    {
        std::map<int, CEpochState>::const_iterator itState =
            mapStagedEpochStates.find(nEpoch - 1);
        std::map<int, CCurveTree>::const_iterator itTree =
            mapStagedEpochTrees.find(nEpoch - 1);
        if (itState == mapStagedEpochStates.end() ||
            itTree == mapStagedEpochTrees.end())
        {
            strError = strprintf("V2 staged predecessor pair missing for epoch %d", nEpoch);
            return false;
        }
        pPrevState = &itState->second;
        pPrevTree = &itTree->second;
    }

    CEpochState state;
    CCurveTree tree;
    if (!g_dagManager.BuildEpochStateV2Compat(
            nEpoch, nEpochEnd - nEpochStart + 1, pCrossing,
            state, tree, strError, pPrevState, pPrevTree))
        return false;
    if (!g_dagManager.WriteEpochState(txdb, state, tree))
    {
        strError = strprintf("V2 state/tree write failed for epoch %d", nEpoch);
        return false;
    }

    mapStagedEpochStates[nEpoch] = state;
    mapStagedEpochTrees[nEpoch] = tree;
    return true;
}

static bool StageEpochStateRange(CTxDB& txdb, CBlockIndex* pTip,
                                 int nFirstEpoch, int nLastEpoch,
                                 std::map<int, CEpochState>& mapStagedEpochStates,
                                 std::map<int, CCurveTree>& mapStagedEpochTrees,
                                 std::string& strError)
{
    strError.clear();
    if (!pTip || !pTip->phashBlock || nFirstEpoch < 0 || nLastEpoch < nFirstEpoch)
    {
        strError = "invalid staged epoch range";
        return false;
    }

    for (int nEpoch = nFirstEpoch; nEpoch <= nLastEpoch; ++nEpoch)
    {
        const int nEpochStart = GetEpochBoundaryHeight(nEpoch, pTip->nHeight);
        const int nEpochEnd = GetEpochBoundaryHeight(nEpoch + 1, pTip->nHeight) - 1;
        CBlockIndex* pBoundary = pTip;
        while (pBoundary && pBoundary->nHeight > nEpochEnd)
            pBoundary = pBoundary->pprev;
        if (!pBoundary || pBoundary->nHeight != nEpochEnd)
        {
            strError = strprintf("missing canonical boundary at height %d for epoch %d",
                                 nEpochEnd, nEpoch);
            return false;
        }

        const CEpochState* pPrevState = NULL;
        const CCurveTree* pPrevTree = NULL;
        if (nEpoch > nFirstEpoch)
        {
            std::map<int, CEpochState>::const_iterator itPrevState =
                mapStagedEpochStates.find(nEpoch - 1);
            std::map<int, CCurveTree>::const_iterator itPrevTree =
                mapStagedEpochTrees.find(nEpoch - 1);
            if (itPrevState == mapStagedEpochStates.end() ||
                itPrevTree == mapStagedEpochTrees.end())
            {
                strError = strprintf("staged predecessor pair missing for epoch %d", nEpoch);
                return false;
            }
            pPrevState = &itPrevState->second;
            pPrevTree = &itPrevTree->second;
        }

        CEpochState state;
        CCurveTree tree;
        if (!g_dagManager.BuildEpochState(nEpoch, nEpochEnd - nEpochStart + 1,
                                          pBoundary, state, tree, strError,
                                          pPrevState, pPrevTree, &txdb))
            return false;
        if (!g_dagManager.WriteEpochState(txdb, state, tree))
        {
            strError = strprintf("state/tree write failed for epoch %d", nEpoch);
            return false;
        }
        mapStagedEpochStates[nEpoch] = state;
        mapStagedEpochTrees[nEpoch] = tree;
    }
    return true;
}

// Builds one epoch at its boundary during a reorg.
static bool StageEpochStateAtBoundary(CTxDB& txdb, CBlockIndex* pBoundary, int nEpoch,
                                      std::map<int, CEpochState>& mapStagedEpochStates,
                                      std::map<int, CCurveTree>& mapStagedEpochTrees,
                                      std::string& strError)
{
    const int nEpochStart = GetEpochBoundaryHeight(nEpoch, pBoundary->nHeight);
    const CEpochState* pPrevState = NULL;
    const CCurveTree* pPrevTree = NULL;
    std::map<int, CEpochState>::const_iterator itPrevState = mapStagedEpochStates.find(nEpoch - 1);
    std::map<int, CCurveTree>::const_iterator itPrevTree = mapStagedEpochTrees.find(nEpoch - 1);
    if (itPrevState != mapStagedEpochStates.end() && itPrevTree != mapStagedEpochTrees.end())
    {
        pPrevState = &itPrevState->second;
        pPrevTree = &itPrevTree->second;
    }
    CEpochState state;
    CCurveTree tree;
    if (!g_dagManager.BuildEpochState(nEpoch, pBoundary->nHeight - nEpochStart + 1, pBoundary,
                                      state, tree, strError, pPrevState, pPrevTree, &txdb))
        return false;
    if (!g_dagManager.WriteEpochState(txdb, state, tree))
    {
        strError = strprintf("state/tree write failed for epoch %d", nEpoch);
        return false;
    }
    mapStagedEpochStates[nEpoch] = state;
    mapStagedEpochTrees[nEpoch] = tree;
    return true;
}

// After a reorg, drop tracked migrations whose inputs no longer qualify on the new chain.
void PruneIneligibleMigrationExempt()
{
    std::vector<uint256> vHashes;
    mempool.GetMigrationExemptHashes(vHashes);
    std::set<uint256> setDrop;
    CTxDB txdb("r");
    for (size_t i = 0; i < vHashes.size(); ++i)
    {
        CTransaction tx;
        if (!mempool.lookup(vHashes[i], tx))
            continue;
        MapPrevTx mapInputs;
        std::map<uint256, CTxIndex> mapUnused;
        bool fInvalid = false;
        std::string strReason;
        if (!tx.FetchInputs(txdb, mapUnused, false, false, mapInputs, fInvalid) ||
            !CheckMigrationInputs(tx, mapInputs, pindexBest, strReason))
            setDrop.insert(vHashes[i]);
    }
    if (!setDrop.empty())
        mempool.RemoveSet(setDrop);
}

static void PublishDurablyCommittedBest(CBlockIndex* pindexCommitted)
{
    if (!pindexCommitted || !pindexCommitted->phashBlock)
        return;
    hashBestChain = pindexCommitted->GetBlockHash();
    pindexBest = pindexCommitted;
    pblockindexFBBHLast = NULL;
    nBestHeight = pindexCommitted->nHeight;
    nBestChainTrust = pindexCommitted->nChainTrust;
    nTimeBestReceived = GetTime();
    DAGKnightShadowOnBestTip(hashBestChain);

    // Every durable tip is reported to the vote producers here, the one place all tip
    // paths publish, so no epoch boundary goes unobserved.
    NotifyFinalityTipChanged(pindexCommitted->nHeight);
    g_finalityTracker.PrunePendingTallyCertificates(pindexCommitted->nHeight + 1);
    static const CBlockIndex* pindexMigrationLast = NULL;
    const bool fReorg = pindexMigrationLast != NULL &&
                        pindexCommitted->pprev != pindexMigrationLast;
    pindexMigrationLast = pindexCommitted;
    mempool.PruneMigrationExempt(pindexCommitted->nHeight + 1);
    if (fReorg && mempool.MigrationExemptCount() > 0)
        PruneIneligibleMigrationExempt();
}

static void RestoreCommittedFinalityOrShutdown(const char* pszContext)
{
    if (g_finalityTracker.RestoreCommittedStateAfterAbort())
        return;
    printf("%s: FATAL could not restore committed finality state after transaction "
           "failure; shutting down for -reindex/resync\n", pszContext);
    StartShutdown();
}

static void RefreshCommittedShieldedPoolOrShutdown(CTxDB& txdb,
                                                    CBlockIndex* pindexCommitted,
                                                    const char* pszContext)
{
    if (!pindexCommitted || pindexCommitted->nHeight < FORK_HEIGHT_SHIELDED)
    {
        nShieldedPoolValue = 0;
        return;
    }
    int64_t nCommittedPool = 0;
    if (!txdb.ReadShieldedPoolValue(nCommittedPool) || !MoneyRange(nCommittedPool))
    {
        printf("%s: FATAL committed shielded pool value is missing/out of range; "
               "publishing durable best and shutting down for -reindex/resync\n",
               pszContext);
        PublishDurablyCommittedBest(pindexCommitted);
        StartShutdown();
        return;
    }
    nShieldedPoolValue = nCommittedPool;
}

/** Ordered effects and recovery locator for one chain transaction, all prepared before
 *  TxnCommit; replayed before any later postponed reconnect transaction begins. */
class CBestChainEffectJournal
{
private:
    struct Entry
    {
        CBlockIndex* pindex;
        bool fConnect;
        CBlock block;
        std::set<uint256> setDAGSkippedTxs;

        Entry(CBlockIndex* pindexIn, bool fConnectIn,
              const CBlock& blockIn,
              const std::set<uint256>& setDAGSkippedTxsIn)
            : pindex(pindexIn), fConnect(fConnectIn), block(blockIn),
              setDAGSkippedTxs(setDAGSkippedTxsIn) {}
    };

    std::vector<Entry> vEntries;
    CBlockLocator locator;
    CShieldedWalletRecoveryRecord recoveryRecord;
    bool fPrepared;
    bool fCommitted;

    bool PrepareEntry(CTxDB& txdb, CBlockIndex* pindex, bool fConnect)
    {
        if (!pindex || !pindex->phashBlock)
            return false;
        CBlock block;
        if (!block.ReadFromDisk(pindex, true) ||
            block.GetHash() != pindex->GetBlockHash())
            return false;
        std::set<uint256> setDAGSkippedTxs;
        if (pindex->nHeight >= FORK_HEIGHT_DAG)
        {
            std::string strActiveSetError;
            const TxDBReadStatus status = txdb.ReadDAGSkippedTxsStatus(
                block, setDAGSkippedTxs, strActiveSetError);
            if (status != TXDB_READ_FOUND)
            {
                printf("PrepareBestChainEffects: exact DAG active set is %s "
                       "at height %d%s%s\n",
                       status == TXDB_READ_NOT_FOUND ? "missing" : "corrupt",
                       pindex->nHeight,
                       strActiveSetError.empty() ? "" : ": ",
                       strActiveSetError.c_str());
                return false;
            }
        }
        vEntries.push_back(Entry(pindex, fConnect, block,
                                 setDAGSkippedTxs));
        return true;
    }

    bool PrepareRecoveryRecord(CBlockIndex* pindexOldTip,
                               CBlockIndex* pindexFork,
                               CBlockIndex* pindexNewTip,
                               size_t nDisconnect,
                               size_t nConnect)
    {
        if (!pindexNewTip || !pindexNewTip->phashBlock ||
            (pindexOldTip && !pindexOldTip->phashBlock) ||
            (pindexFork && !pindexFork->phashBlock) ||
            (nDisconnect == 0 && nConnect == 0) ||
            nDisconnect > std::numeric_limits<uint32_t>::max() ||
            nConnect > std::numeric_limits<uint32_t>::max())
            return false;

        std::vector<CShieldedWalletEffectDigestEntry> vDigestEntries;
        vDigestEntries.reserve(vEntries.size());
        for (std::vector<Entry>::const_iterator it = vEntries.begin();
             it != vEntries.end(); ++it)
        {
            if (!it->pindex || !it->pindex->phashBlock)
                return false;
            vDigestEntries.push_back(CShieldedWalletEffectDigestEntry(
                it->fConnect, it->pindex->GetBlockHash(),
                it->setDAGSkippedTxs));
        }

        recoveryRecord = CShieldedWalletRecoveryRecord();
        recoveryRecord.nSchema = SHIELDED_WALLET_RECOVERY_SCHEMA;
        recoveryRecord.hashOldTip = pindexOldTip
            ? pindexOldTip->GetBlockHash() : uint256(0);
        recoveryRecord.hashFork = pindexFork
            ? pindexFork->GetBlockHash() : uint256(0);
        recoveryRecord.hashNewTip = pindexNewTip->GetBlockHash();
        recoveryRecord.nDisconnect = (uint32_t)nDisconnect;
        recoveryRecord.nConnect = (uint32_t)nConnect;
        recoveryRecord.hashEffectPlan =
            ComputeShieldedWalletEffectPlanDigest(vDigestEntries);
        return recoveryRecord.IsValid();
    }

    // A shielded scan failure is recorded for rescan and never stops the node: its inputs
    // are peer-published bytes.
    static void WalletScanDegraded(const Entry& entry, CWallet* pwallet,
                                   const char* pszReason)
    {
        const int nHeight = entry.pindex ? entry.pindex->nHeight : -1;
        printf("ReplayBestChainEffects: shielded wallet %s scan failed for block at "
               "height %d: %s. The chain transition stands; this wallet's view of "
               "that block is incomplete. Run z_rescaniv5 to reprocess it.\n",
               entry.fConnect ? "connect" : "disconnect", nHeight, pszReason);
        if (pwallet && nHeight >= 0 && !pwallet->MarkPrivacyVNextScanGap(nHeight))
        {
            // An unpersisted scan gap is lost on restart and the wallet would report a complete
            // view it does not have; warn loudly.
            printf("ReplayBestChainEffects: WARNING the scan gap at height %d was NOT "
                   "persisted. This wallet will forget the gap on restart and report a "
                   "complete view it does not have. Run z_rescaniv5 BEFORE restarting, "
                   "and check the wallet file is writable.\n", nHeight);
        }
    }

    bool FailClosed(const Entry& entry, const char* pszReason) const
    {
        const int nHeight = entry.pindex ? entry.pindex->nHeight : -1;
        printf("ReplayBestChainEffects: FATAL post-commit %s effect failed for "
               "block at height %d: %s. The chain transition is already "
               "durable and will NOT be rolled back; shutting down. Rebuild "
               "innovanamesindex.dat/wallet state from the committed chain or "
               "restart with -reindex/resync.\n",
               entry.fConnect ? "connect" : "disconnect",
               nHeight, pszReason);
        StartShutdown();
        return false;
    }

public:
    CBestChainEffectJournal()
        : fPrepared(false), fCommitted(false) {}

    bool PrepareConnect(CTxDB& txdb, CBlockIndex* pindex)
    {
        Clear();
        try
        {
            vEntries.reserve(1);
            locator.Set(pindex);
            if (!PrepareEntry(txdb, pindex, true))
            {
                Clear();
                return false;
            }
            if (!PrepareRecoveryRecord(pindex ? pindex->pprev : NULL,
                                       pindex ? pindex->pprev : NULL,
                                       pindex, 0, 1))
            {
                Clear();
                return false;
            }
            fPrepared = true;
            return true;
        }
        catch (...)
        {
            Clear();
            return false;
        }
    }

    bool PrepareReorg(CTxDB& txdb,
                      const std::vector<CBlockIndex*>& vDisconnect,
                      const std::vector<CBlockIndex*>& vConnect,
                      CBlockIndex* pindexTip)
    {
        Clear();
        try
        {
            if (vConnect.size() > vEntries.max_size() ||
                vDisconnect.size() > vEntries.max_size() - vConnect.size())
                return false;
            vEntries.reserve(vDisconnect.size() + vConnect.size());
            locator.Set(pindexTip);
            for (std::vector<CBlockIndex*>::const_iterator it =
                     vDisconnect.begin(); it != vDisconnect.end(); ++it)
            {
                if (!PrepareEntry(txdb, *it, false))
                {
                    Clear();
                    return false;
                }
            }
            for (std::vector<CBlockIndex*>::const_iterator it =
                     vConnect.begin(); it != vConnect.end(); ++it)
            {
                if (!PrepareEntry(txdb, *it, true))
                {
                    Clear();
                    return false;
                }
            }
            CBlockIndex* pindexFork = NULL;
            if (!vDisconnect.empty())
                pindexFork = vDisconnect.back()->pprev;
            else if (!vConnect.empty())
                pindexFork = vConnect.front()->pprev;
            CBlockIndex* pindexOldTip = !vDisconnect.empty()
                ? vDisconnect.front() : pindexFork;
            if (!PrepareRecoveryRecord(pindexOldTip, pindexFork, pindexTip,
                                       vDisconnect.size(), vConnect.size()))
            {
                Clear();
                return false;
            }
            fPrepared = true;
            return true;
        }
        catch (...)
        {
            Clear();
            return false;
        }
    }

    void MarkCommitted()
    {
        if (fPrepared)
            fCommitted = true;
    }

    bool IsEmpty() const
    {
        return vEntries.empty() && !fPrepared && !fCommitted;
    }

    const CBlockLocator& GetLocator() const
    {
        return locator;
    }

    const CShieldedWalletRecoveryRecord& GetRecoveryRecord() const
    {
        return recoveryRecord;
    }

    void Clear()
    {
        vEntries.clear();
        locator.SetNull();
        recoveryRecord = CShieldedWalletRecoveryRecord();
        fPrepared = false;
        fCommitted = false;
    }

    bool Replay(CTxDB& txdb) const
    {
        if (!fPrepared || !fCommitted)
        {
            printf("ReplayBestChainEffects: FATAL attempted to replay an "
                   "uncommitted effect batch; shutting down\n");
            StartShutdown();
            return false;
        }

        bool fTouchedShieldedWallet = false;
        for (std::vector<Entry>::const_iterator it = vEntries.begin();
             it != vEntries.end(); ++it)
        {
            const Entry& entry = *it;
            if (!entry.pindex || !entry.pindex->phashBlock)
                return FailClosed(entry, "missing committed block index");

            try
            {
                if (!entry.fConnect &&
                    entry.pindex->nHeight >= FORK_HEIGHT_SHIELDED)
                    fTouchedShieldedWallet = true;
                if (entry.fConnect)
                {
                    std::string strNameError;
                    // The name index has its own Berkeley DB transaction. Replay the exact block transition
                    // (with the persisted DAG skip set) so mutations, cursor and progress commit together.
                    if (entry.pindex->nHeight >= RELEASE_HEIGHT)
                    {
                        BLOCK_PHASE(BP_NAME_INDEX);
                        // A block with no name operation writes only the cursor and progress marker; defer
                        // them to one flush. A block with one flushes first and takes the per-block path.
                        if (NameIndexBatchingEnabled() &&
                            BlockHasNoNameEffects(entry.block,
                                                  entry.setDAGSkippedTxs))
                        {
                            if (!DeferNameIndexCursor(
                                    entry.block, entry.pindex,
                                    entry.setDAGSkippedTxs, strNameError))
                                return FailClosed(entry, strNameError.c_str());
                        }
                        else
                        {
                            if (!FlushNameIndexCursorBatch(strNameError))
                                return FailClosed(entry, strNameError.c_str());
                            if (!ApplyNameIndexConnectBlock(
                                    txdb, entry.pindex,
                                    entry.setDAGSkippedTxs, strNameError))
                                return FailClosed(entry, strNameError.c_str());
                        }
                    }
                    else
                    {
                        BLOCK_PHASE(BP_NAME_INDEX);
                        if (NameIndexBatchingEnabled())
                        {
                            if (!DeferNameIndexTip(entry.pindex, strNameError))
                                return FailClosed(entry, strNameError.c_str());
                        }
                        else
                        {
                            if (!FlushNameIndexCursorBatch(strNameError))
                                return FailClosed(entry, strNameError.c_str());
                            if (!CommitNameIndexTip(entry.pindex, strNameError))
                                return FailClosed(entry, strNameError.c_str());
                        }
                    }

                    {
                        BLOCK_PHASE(BP_WALLET_SYNC);
                        for (std::vector<CTransaction>::const_iterator txIt =
                                 entry.block.vtx.begin();
                             txIt != entry.block.vtx.end(); ++txIt)
                        {
                            if (entry.setDAGSkippedTxs.count(txIt->GetHash()))
                                continue;
                            std::string strWalletError;
                            if (!SyncWithWalletsChecked(*txIt, &entry.block, true,
                                                        true, strWalletError,
                                                        &entry.setDAGSkippedTxs))
                                return FailClosed(entry, strWalletError.c_str());
                        }

                        CMergesetAcceptRecord rec;
                        if (IsMergesetActiveAtHeight(entry.pindex->nHeight) &&
                            txdb.ReadMergesetAccept(entry.pindex->GetBlockHash(), rec))
                        {
                            std::map<uint256, CBlock> mapCarrying;
                            for (const std::pair<uint256, uint256>& accepted : rec.vAccepted)
                            {
                                std::map<uint256, CBlock>::iterator ci = mapCarrying.find(accepted.first);
                                if (ci == mapCarrying.end())
                                {
                                    std::map<uint256, CBlockIndex*>::iterator mi =
                                        mapBlockIndex.find(accepted.first);
                                    CBlock blockCarrying;
                                    if (mi == mapBlockIndex.end() ||
                                        !blockCarrying.ReadFromDisk(mi->second))
                                        return FailClosed(entry, "merged carrying block unreadable");
                                    ci = mapCarrying.insert(std::make_pair(accepted.first, blockCarrying)).first;
                                }
                                for (const CTransaction& tx : ci->second.vtx)
                                {
                                    if (tx.GetHash() != accepted.second)
                                        continue;
                                    std::string strWalletError;
                                    if (!SyncWithWalletsChecked(tx, &ci->second, true, true,
                                                                strWalletError))
                                        return FailClosed(entry, strWalletError.c_str());
                                    break;
                                }
                            }
                        }
                    }
                    NoteMixRendezvousBlock(entry.block, entry.setDAGSkippedTxs, true);
                    NoteMergedMixRendezvous(txdb, entry.block, entry.pindex, true);

                    // Shielded outputs are found by trial-decrypting the block's payloads, which the
                    // per-transaction sync above does not do. Mirrors the disconnect side.
                    if (entry.pindex->nHeight >= FORK_HEIGHT_SHIELDED)
                    {
                        BLOCK_PHASE(BP_SHIELD_SCAN);
                        for (CWallet* pwallet : setpwalletRegistered)
                        {
                            std::string strWalletError;
                            if (!pwallet->ScanBlockForShieldedNotesChecked(
                                    entry.block, entry.pindex, strWalletError))
                                WalletScanDegraded(entry, pwallet,
                                                   strWalletError.c_str());
                        }
                    }

                    uiInterface.NotifyRanksUpdated();
                }
                else
                {
                    // Commits the disconnect's mutations, predecessor cursor and progress in one Berkeley DB
                    // transaction, bound to the same connect-time DAG skip set.
                    std::string strNameError;
                    // A disconnect reads the index it is undoing, so any
                    // deferred cursor must be durable before it runs.
                    if (!FlushNameIndexCursorBatch(strNameError))
                        return FailClosed(entry, strNameError.c_str());
                    if (entry.pindex->nHeight >= RELEASE_HEIGHT)
                    {
                        if (!ApplyNameIndexDisconnectBlock(
                                entry.block, entry.pindex,
                                entry.setDAGSkippedTxs, strNameError))
                            return FailClosed(entry, strNameError.c_str());
                    }
                    else if (!CommitNameIndexTip(entry.pindex->pprev,
                                                 strNameError))
                        return FailClosed(entry, strNameError.c_str());

                    if (entry.pindex->nHeight >= FORK_HEIGHT_SHIELDED)
                    {
                        for (CWallet* pwallet : setpwalletRegistered)
                        {
                            std::string strWalletError;
                            if (!pwallet->DisconnectShieldedBlockRecoveryChecked(
                                    entry.block, entry.setDAGSkippedTxs,
                                    entry.pindex, strWalletError))
                                WalletScanDegraded(entry, pwallet,
                                                   strWalletError.c_str());
                        }
                    }

                    for (std::vector<CTransaction>::const_iterator txIt =
                             entry.block.vtx.begin();
                         txIt != entry.block.vtx.end(); ++txIt)
                    {
                        if (entry.setDAGSkippedTxs.count(txIt->GetHash()))
                            continue;
                        std::string strWalletError;
                        if (!SyncWithWalletsChecked(*txIt, &entry.block, false,
                                                    false, strWalletError))
                            return FailClosed(entry, strWalletError.c_str());
                    }
                    NoteMixRendezvousBlock(entry.block, entry.setDAGSkippedTxs, false);
                    NoteMergedMixRendezvous(txdb, entry.block, entry.pindex, false);
                }
            }
            catch (const std::exception& e)
            {
                return FailClosed(entry, e.what());
            }
            catch (...)
            {
                return FailClosed(entry, "unknown post-commit exception");
            }
        }

        if (fTouchedShieldedWallet)
        {
            const Entry& context = vEntries.back();
            try
            {
                if (!pindexBest || !pindexBest->phashBlock)
                    return FailClosed(context, "missing canonical tip during shielded wallet reconciliation");
                for (CWallet* pwallet : setpwalletRegistered)
                {
                    std::string strWalletError;
                    if (!pwallet->ReconcileShieldedNoteSpentStateChecked(
                            txdb, pindexBest->nHeight, strWalletError))
                        return FailClosed(context, strWalletError.c_str());
                }
            }
            catch (const std::exception& e)
            {
                return FailClosed(context, e.what());
            }
            catch (...)
            {
                return FailClosed(context, "unknown shielded wallet reconciliation exception");
            }
        }
        return true;
    }
};

static bool SameShieldedWalletRecoveryRecord(
    const CShieldedWalletRecoveryRecord& a,
    const CShieldedWalletRecoveryRecord& b)
{
    return a.nSchema == b.nSchema &&
           a.hashOldTip == b.hashOldTip &&
           a.hashFork == b.hashFork &&
           a.hashNewTip == b.hashNewTip &&
           a.nDisconnect == b.nDisconnect &&
           a.nConnect == b.nConnect &&
           a.hashEffectPlan == b.hashEffectPlan;
}

static bool ClearCommittedShieldedWalletRecovery(
    CTxDB& txdb, const CShieldedWalletRecoveryRecord& expected,
    const char* pszContext)
{
    // Wallet/name Berkeley DB uses DB_TXN_WRITE_NOSYNC.  Force its committed
    // log records durable before deleting the LevelDB outbox; otherwise a
    // power loss could retain the acknowledgement but lose wallet mutations.
    bool fLogFlushed;
    {
        BLOCK_PHASE(BP_RECOVERY_FLUSH);
        fLogFlushed = bitdb.FlushLog();
    }
    if (!fLogFlushed)
    {
        printf("%s: FATAL could not flush auxiliary Berkeley DB logs before "
               "shielded-wallet recovery acknowledgement; shutting down\n",
               pszContext);
        StartShutdown();
        return false;
    }

    // Regtest fault injection: leave the outbox so a restart must recover a transition
    // whose wallet effects are already durable.
    if (fRegTest && GetBoolArg("-regtestholdoutboxack", false))
    {
        printf("%s: holding the shielded-wallet recovery outbox for the next restart\n",
               pszContext);
        return true;
    }
    BLOCK_PHASE(BP_RECOVERY_ERASE);
    CShieldedWalletRecoveryRecord persisted;
    if (txdb.ReadShieldedWalletRecoveryStatus(persisted) !=
            TXDB_READ_FOUND ||
        !SameShieldedWalletRecoveryRecord(persisted, expected))
    {
        printf("%s: FATAL shielded-wallet recovery outbox is missing, corrupt, "
               "or does not match the committed transition; shutting down\n",
               pszContext);
        StartShutdown();
        return false;
    }
    if (!txdb.TxnBegin())
    {
        printf("%s: FATAL could not begin shielded-wallet recovery outbox "
               "clear transaction; shutting down\n", pszContext);
        StartShutdown();
        return false;
    }
    if (!txdb.EraseShieldedWalletRecovery())
    {
        txdb.TxnAbort();
        printf("%s: FATAL could not stage shielded-wallet recovery outbox "
               "clear; shutting down\n", pszContext);
        StartShutdown();
        return false;
    }
    // Unsynced: the erase acknowledges wallet effects already durable, and recovery handles
    // a surviving outbox. The commit that writes an outbox stays synced.
    if (!txdb.TxnCommit(false))
    {
        printf("%s: FATAL could not commit shielded-wallet recovery outbox "
               "clear; shutting down\n", pszContext);
        StartShutdown();
        return false;
    }
    return true;
}

static bool PublishAndReplayCommittedEffects(CTxDB& txdb,
                                             CBlockIndex* pindexCommitted,
                                             CBestChainEffectJournal& effects,
                                             const char* pszContext)
{
    // The chain transaction is already durable.  Publish exactly that tip
    // before callbacks inspect globals, but never report a callback failure as
    // block invalidity or try to roll the transaction back.
    PublishDurablyCommittedBest(pindexCommitted);
    mempool.AddTransactionsUpdated(1);

    if (fShutdown)
    {
        printf("%s: shutdown requested after chain commit; leaving auxiliary "
               "recovery markers behind the durable tip\n", pszContext);
        effects.Clear();
        return false;
    }

    if (!effects.Replay(txdb))
    {
        effects.Clear();
        return false;
    }

    // Flush once the batch reaches its block count or its age bound, for catch-up and tip
    // following alike.
    if (NameIndexCursorBatchDue())
    {
        BLOCK_PHASE(BP_NAME_INDEX);
        std::string strNameError;
        if (!FlushNameIndexCursorBatch(strNameError))
        {
            printf("%s: FATAL could not flush the deferred name-index cursor "
                   "after a durable chain commit: %s; shutting down. The "
                   "index rebuilds from the committed chain on restart\n",
                   pszContext, strNameError.c_str());
            StartShutdown();
            effects.Clear();
            return false;
        }
    }

    try
    {
        BLOCK_PHASE(BP_WALLET_LOCATOR);
        std::string strWalletError;
        DeferWalletBestChain(effects.GetLocator());
        if (WalletLocatorBatchDue() &&
            !FlushWalletBestChainLocator(strWalletError))
        {
            printf("%s: FATAL %s after durable chain commit; shutting down "
                   "with the prior wallet locator retained for rescan\n",
                   pszContext, strWalletError.c_str());
            StartShutdown();
            effects.Clear();
            return false;
        }
    }
    catch (const std::exception& e)
    {
        printf("%s: FATAL wallet locator exception after durable chain "
               "commit: %s; shutting down for rescan\n",
               pszContext, e.what());
        StartShutdown();
        effects.Clear();
        return false;
    }
    catch (...)
    {
        printf("%s: FATAL unknown wallet locator exception after durable "
               "chain commit; shutting down for rescan\n", pszContext);
        StartShutdown();
        effects.Clear();
        return false;
    }

    bool fRecoveryCleared;
    {
        BLOCK_PHASE(BP_RECOVERY_CLEAR);
        fRecoveryCleared = ClearCommittedShieldedWalletRecovery(
            txdb, effects.GetRecoveryRecord(), pszContext);
    }
    if (!fRecoveryCleared)
    {
        effects.Clear();
        return false;
    }

    effects.Clear();
    return true;
}

// Reorg finality guard for Reorganize and SetBestChain: refuse a candidate
// lacking the as-of-epoch(tip)-1 attested block; permanent if it also lacks the anchor
// REORG_LATCH_ANCHOR_LAG_EPOCHS-1 older. Nothing is persisted.

// The finalized height and attested block as of one completed epoch. The rejection
// anchor's record must exist; the lagged record may be the bottom edge of history.
static bool ReadReorgFinalityAnchor(const CDAGManager& dag, int nBestHeight, int nEpoch,
                                    bool fRequired, int& nHeightOut, uint256& hashOut)
{
    nHeightOut = 0;
    hashOut = 0;
    if (nBestHeight >= FORK_HEIGHT_EPOCH_STATE_V3)
    {
        if (dag.TryGetDeterministicFinalizedAnchor(nEpoch, nHeightOut, hashOut))
            return true;
        // A missing lagged record is the bottom of epoch-state history (interior holes fail at
        // load): report nothing gradable rather than failing closed.
        nHeightOut = 0;
        hashOut = 0;
        return !fRequired;
    }
    dag.GetDeterministicFinalizedAnchor(nEpoch, nHeightOut, hashOut);
    return true;
}

// The block an anchor names, or NULL when the record names none, this node does not
// hold it, or it is not at the recorded height.
static const CBlockIndex* ResolveAttestedBlock(const uint256& hash, int nHeight)
{
    if (hash == 0 || nHeight <= 0)
        return NULL;
    std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hash);
    if (mi == mapBlockIndex.end() || !mi->second || mi->second->nHeight != nHeight)
        return NULL;
    return mi->second;
}

ReorgFinalityVerdict CheckReorgAgainstFinality(const CDAGManager& dag,
                                               int nBestHeight, const CBlockIndex* pCandidate,
                                               int& nFinalCurOut, int& nFinalLatchOut,
                                               int& nAsOfEpochOut,
                                               uint256* phashFinalCurOut,
                                               uint256* phashFinalLatchOut)
{
    nFinalCurOut = 0;
    nFinalLatchOut = 0;
    nAsOfEpochOut = GetEpochForHeight(nBestHeight) - 1;
    if (phashFinalCurOut)
        *phashFinalCurOut = 0;
    if (phashFinalLatchOut)
        *phashFinalLatchOut = 0;

    if (nBestHeight < FORK_HEIGHT_FINALITY || fReorgGuardRepairBypass)
        return REORG_FINALITY_ALLOW;

    // One expression for the latch epoch, so the two lookup paths cannot drift apart.
    const int nLatchEpoch = nAsOfEpochOut - (REORG_LATCH_ANCHOR_LAG_EPOCHS - 1);

    uint256 hashCur = 0;
    uint256 hashLatch = 0;
    if (!ReadReorgFinalityAnchor(dag, nBestHeight, nAsOfEpochOut, true, nFinalCurOut, hashCur))
        return REORG_FINALITY_STATE_MISSING;
    ReadReorgFinalityAnchor(dag, nBestHeight, nLatchEpoch, false, nFinalLatchOut, hashLatch);

    // Monotone by the loader's regression check; clamp so the lagged anchor can never
    // outrun the one that decides refusal.
    if (nFinalLatchOut > nFinalCurOut)
    {
        nFinalLatchOut = nFinalCurOut;
        hashLatch = hashCur;
    }
    if (phashFinalCurOut)
        *phashFinalCurOut = hashCur;
    if (phashFinalLatchOut)
        *phashFinalLatchOut = hashLatch;

    if (nFinalCurOut <= 0)
        return REORG_FINALITY_ALLOW;

    const CBlockIndex* pAttested = ResolveAttestedBlock(hashCur, nFinalCurOut);
    if (!pAttested || !pCandidate)
        return REORG_FINALITY_STATE_MISSING;
    if (pCandidate->GetAncestor(nFinalCurOut) == pAttested)
        return REORG_FINALITY_ALLOW;

    const CBlockIndex* pLatch = ResolveAttestedBlock(hashLatch, nFinalLatchOut);
    if (pLatch && pCandidate->GetAncestor(nFinalLatchOut) != pLatch)
        return REORG_FINALITY_REJECT_PERMANENT;
    return REORG_FINALITY_REJECT_TRANSIENT;
}

ReorgFinalityVerdict CheckReorgAgainstFinality(int nBestHeight, const CBlockIndex* pCandidate,
                                               int& nFinalCurOut, int& nFinalLatchOut,
                                               int& nAsOfEpochOut,
                                               uint256* phashFinalCurOut,
                                               uint256* phashFinalLatchOut)
{
    return CheckReorgAgainstFinality(g_dagManager, nBestHeight, pCandidate,
                                     nFinalCurOut, nFinalLatchOut, nAsOfEpochOut,
                                     phashFinalCurOut, phashFinalLatchOut);
}

// Nothing persists: the verdict is relative to this node's tip and epoch records, and
// BLOCK_FAILED_VALID would outlive them. pfPermanentInvalid is left untouched.
ReorgFinalityVerdict ApplyReorgFinalityGuard(const CDAGManager& dag,
                                             int nBestHeight, const CBlockIndex* pCandidate,
                                             bool* pfPermanentInvalid,
                                             int& nFinalCurOut, int& nFinalLatchOut,
                                             int& nAsOfEpochOut)
{
    (void)pfPermanentInvalid;
    return CheckReorgAgainstFinality(dag, nBestHeight, pCandidate,
                                     nFinalCurOut, nFinalLatchOut, nAsOfEpochOut);
}

ReorgFinalityVerdict ApplyReorgFinalityGuard(int nBestHeight, const CBlockIndex* pCandidate,
                                             bool* pfPermanentInvalid,
                                             int& nFinalCurOut, int& nFinalLatchOut,
                                             int& nAsOfEpochOut)
{
    return ApplyReorgFinalityGuard(g_dagManager, nBestHeight, pCandidate, pfPermanentInvalid,
                                   nFinalCurOut, nFinalLatchOut, nAsOfEpochOut);
}

// The fork point of a candidate tip with the current best chain: the common ancestor of
// pCandidate and pindexBest, NULL when there is none. One walk for every reorg verdict.
static const CBlockIndex* ForkPointWithBestChain(const CBlockIndex* pCandidate)
{
    const CBlockIndex* pa = pCandidate;
    const CBlockIndex* pb = pindexBest;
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
    return (pa && pa == pb) ? pa : NULL;
}

// No common ancestor is unreachable with a single genesis; the value then cannot be
// rejected, so a caller's missing-state fail-closed still runs.
static int ForkHeightWithBestChain(const CBlockIndex* pCandidate)
{
    const CBlockIndex* pFork = ForkPointWithBestChain(pCandidate);
    return pFork ? pFork->nHeight : std::numeric_limits<int>::max();
}

// The finality verdict for switching the best chain to pCandidate, against the current tip
// and never persisted. Extending the tip, or a tip below the gate, is switchable outright.
ReorgFinalityVerdict BestChainSwitchVerdict(const CBlockIndex* pCandidate, int& nForkHeightOut,
                                            int& nFinalCurOut, int& nFinalLatchOut,
                                            int& nAsOfEpochOut)
{
    nForkHeightOut = std::numeric_limits<int>::max();
    nFinalCurOut = 0;
    nFinalLatchOut = 0;
    nAsOfEpochOut = 0;
    if (!pindexBest || !pCandidate || pCandidate->pprev == pindexBest ||
        pindexBest->nHeight < FORK_HEIGHT_FINALITY)
        return REORG_FINALITY_ALLOW;
    nForkHeightOut = ForkHeightWithBestChain(pCandidate);
    return CheckReorgAgainstFinality(pindexBest->nHeight, pCandidate,
                                     nFinalCurOut, nFinalLatchOut, nAsOfEpochOut);
}

// Accepted merged txs leave the mempool.
static void RemoveMergesetAcceptedFromMempool(CTxDB& txdb, const CBlockIndex* pindex)
{
    if (!pindex || !IsMergesetActiveAtHeight(pindex->nHeight))
        return;
    CMergesetAcceptRecord rec;
    std::vector<CTransaction> vMergedTxs;
    if (!txdb.ReadMergesetAccept(pindex->GetBlockHash(), rec) ||
        !ReadMergesetAcceptedTxs(rec, vMergedTxs))
        return;
    for (CTransaction& tx : vMergedTxs)
    {
        mempool.remove(tx);
        mempool.removeConflicts(tx);
    }
}

// A connected block's skipped txs and its side siblings' txs were applied nowhere, so
// they must not stay barred from the mempool once the race is decided. accept() refuses
// any already applied or conflicting. Skips need siblings, so most blocks cost nothing.
// Skipped, not-yet-indexed txs of one merged block, within the count and byte caps.
void SelectMergedReofferTxs(const std::vector<CTransaction>& vtx,
                            const std::set<uint256>& setSkipped,
                            const std::function<bool(const uint256&)>& fIndexed,
                            size_t nMaxTxs, size_t& nBytes, std::vector<CTransaction>& vOut)
{
    for (const CTransaction& tx : vtx)
    {
        if (vOut.size() >= nMaxTxs)
            return;
        const uint256 hashTx = tx.GetHash();
        if (tx.IsCoinBase() || tx.IsCoinStake() || !setSkipped.count(hashTx) || fIndexed(hashTx))
            continue;
        const size_t nSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
        if (nBytes + nSize > MAX_BLOCK_SIZE)
            continue;
        nBytes += nSize;
        vOut.push_back(tx);
    }
}

static void ReofferDAGUnappliedTxs(CTxDB& txdb, CBlockIndex* pindex,
                                   const std::set<uint256>& siblings)
{
    if (!pindex || pindex->nHeight < FORK_HEIGHT_DAG || IsInitialBlockDownload())
        return;
    // Merged txs skipped by this block go back to the pool and are relayed.
    // Re-offer is best effort; bound the work done under cs_main per block.
    const size_t nMaxReofferTxs = 32;
    size_t nReofferBytes = 0;
    const auto WithinBudget = [&](const CTransaction& tx) {
        const size_t nSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
        if (nReofferBytes + nSize > MAX_BLOCK_SIZE)
            return false;
        nReofferBytes += nSize;
        return true;
    };
    std::vector<CTransaction> vRelay;
    CMergesetAcceptRecord rec;
    if (IsMergesetActiveAtHeight(pindex->nHeight) && pindex->phashBlock &&
        txdb.ReadMergesetAccept(pindex->GetBlockHash(), rec) && !rec.vSkipped.empty())
    {
        const std::set<uint256> setRecSkipped(rec.vSkipped.begin(), rec.vSkipped.end());
        for (const uint256& hashMerged : rec.vMergedBlocks)
        {
            if (vRelay.size() >= nMaxReofferTxs)
                break;
            std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashMerged);
            CBlock mergedBlock;
            if (mi == mapBlockIndex.end() || !mi->second || !mergedBlock.ReadFromDisk(mi->second))
                continue;
            SelectMergedReofferTxs(mergedBlock.vtx, setRecSkipped,
                                   [&](const uint256& h) { return txdb.ContainsTx(h); },
                                   nMaxReofferTxs, nReofferBytes, vRelay);
        }
    }
    if (siblings.empty() && vRelay.empty())
        return;
    std::vector<CTransaction> vReoffer;
    CBlock block;
    std::set<uint256> setSkipped;
    std::string strSkipError;
    if (block.ReadFromDisk(pindex) &&
        txdb.ReadDAGSkippedTxsStatus(block, setSkipped, strSkipError) == TXDB_READ_FOUND)
        for (const CTransaction& tx : block.vtx)
            if (setSkipped.count(tx.GetHash()) && vReoffer.size() < nMaxReofferTxs && WithinBudget(tx))
                vReoffer.push_back(tx);
    for (const uint256& hashSibling : siblings)
    {
        if (vReoffer.size() >= nMaxReofferTxs)
            break;
        std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashSibling);
        CBlock sibBlock;
        if (mi == mapBlockIndex.end() || mi->second->IsInMainChain() ||
            !sibBlock.ReadFromDisk(mi->second))
            continue;
        for (const CTransaction& tx : sibBlock.vtx)
            if (!tx.IsCoinBase() && !tx.IsCoinStake() && vReoffer.size() < nMaxReofferTxs &&
                WithinBudget(tx))
                vReoffer.push_back(tx);
    }
    {
        LOCK(mempool.cs);
        for (const CTransaction& tx : vReoffer)
            mempool.setDAGSeenTxids.erase(tx.GetHash());
    }
    for (CTransaction& tx : vReoffer)
        tx.AcceptToMemoryPool(txdb);
    for (CTransaction& tx : vRelay)
    {
        const uint256 hashTx = tx.GetHash();
        {
            LOCK(mempool.cs);
            mempool.setDAGSeenTxids.erase(hashTx);
        }
        if (tx.AcceptToMemoryPool(txdb))
            RelayTransaction(tx, hashTx);
    }
}

CSupplyStage::CSupplyStage()
    : fCommitted(false), nShieldedPoolBefore(nShieldedPoolValue) {}

void CSupplyStage::Note(CBlockIndex* pindex)
{
    Entry e = { pindex, pindex->nMint, pindex->nMoneySupply };
    vEntries.push_back(e);
}

void CSupplyStage::Restore()
{
    for (std::vector<Entry>::reverse_iterator it = vEntries.rbegin(); it != vEntries.rend(); ++it)
    {
        it->pindex->nMint = it->nMint;
        it->pindex->nMoneySupply = it->nMoneySupply;
    }
    vEntries.clear();
    nShieldedPoolValue = nShieldedPoolBefore;
}

bool IsReorgResurrectable(const CTransaction& tx)
{
    return !(tx.IsCoinBase() || tx.IsCoinStake());
}

bool static Reorganize(CTxDB& txdb, CBlockIndex* pindexNew,
                       bool* pfPermanentInvalid, bool* pfChainStateMutated,
                       CBestChainEffectJournal* pCommittedEffects,
                       CBlockFailReason* pFailReason)
{
    if (pfPermanentInvalid)
        *pfPermanentInvalid = false;
    if (pfChainStateMutated)
        *pfChainStateMutated = false;
    printf("REORGANIZE\n");
    CSupplyStage supplyStage;

    {
        // Deterministic anchor only: the node-local GetFinalizedHeight() streak must not enter
        // this decision. The verdict is never persisted.
        if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_FINALITY)
        {
            const int nForkHeight = ForkHeightWithBestChain(pindexNew);
            int nFinalCur = 0, nFinalLatch = 0, nAsOfEpoch = 0;
            const ReorgFinalityVerdict verdict = ApplyReorgFinalityGuard(
                pindexBest->nHeight, pindexNew, pfPermanentInvalid,
                nFinalCur, nFinalLatch, nAsOfEpoch);
            if (verdict == REORG_FINALITY_STATE_MISSING)
                return error("Reorganize() : missing or unresolvable finalized-block state for "
                             "epoch %d; -reindex/resync required", nAsOfEpoch);
            if (verdict != REORG_FINALITY_ALLOW)
            {
                return error("Reorganize() : rejected - candidate %s at height %d does not carry "
                             "the block finalized at height %d (fork point %d, latch anchor %d, %s)",
                             pindexNew->GetBlockHash().ToString().substr(0,20).c_str(),
                             pindexNew->nHeight, nFinalCur, nForkHeight, nFinalLatch,
                             verdict == REORG_FINALITY_REJECT_PERMANENT ? "permanent"
                                                                        : "retryable");
            }
        }
    }

    // Find the fork
    CBlockIndex* pfork = pindexBest;
    CBlockIndex* plonger = pindexNew;
    while (pfork != plonger)
    {
        while (plonger->nHeight > pfork->nHeight)
            if (!(plonger = plonger->pprev))
                return error("Reorganize() : plonger->pprev is null");
        if (pfork == plonger)
            break;
        if (!(pfork = pfork->pprev))
            return error("Reorganize() : pfork->pprev is null");
    }

    // List of what to disconnect
    vector<CBlockIndex*> vDisconnect;
    for (CBlockIndex* pindex = pindexBest; pindex != pfork; pindex = pindex->pprev)
        vDisconnect.push_back(pindex);

    // List of what to connect
    vector<CBlockIndex*> vConnect;
    for (CBlockIndex* pindex = pindexNew; pindex != pfork; pindex = pindex->pprev)
        vConnect.push_back(pindex);
    reverse(vConnect.begin(), vConnect.end());

    // Snapshot the whole batch before either branch changes.
    for (CBlockIndex* pindex : vDisconnect)
        supplyStage.Note(pindex);
    for (CBlockIndex* pindex : vConnect)
        supplyStage.Note(pindex);

    printf("REORGANIZE: Disconnect %" PRIszu" blocks; %s..%s\n", vDisconnect.size(), pfork->GetBlockHash().ToString().substr(0,20).c_str(), pindexBest->GetBlockHash().ToString().substr(0,20).c_str());
    printf("REORGANIZE: Connect %" PRIszu" blocks; %s..%s\n", vConnect.size(), pfork->GetBlockHash().ToString().substr(0,20).c_str(), pindexNew->GetBlockHash().ToString().substr(0,20).c_str());

    // Stage the affected V3 suffix before ConnectBlock; reads through this CTxDB see the
    // active WriteBatch without exposing uncommitted epoch state in the global cache.
    std::map<int, CEpochState> mapStagedEpochStates;
    std::map<int, CCurveTree> mapStagedEpochTrees;
    int nFirstStagedEpoch = -1;
    int nLastV2EpochToStage = -1;
    int nLastV3PreStagedEpoch = -1;
    int nLastV3CompleteEpoch = -1;
    const int nOldTipHeight = pindexBest ? pindexBest->nHeight : -1;
    const bool fV3EpochReorg =
        nOldTipHeight >= FORK_HEIGHT_EPOCH_STATE_V3 ||
        pindexNew->nHeight >= FORK_HEIGHT_EPOCH_STATE_V3;
    const bool fV2EpochReorg = !fV3EpochReorg &&
        (nOldTipHeight >= FORK_HEIGHT_EPOCH_STATE_V2 ||
         pindexNew->nHeight >= FORK_HEIGHT_EPOCH_STATE_V2);
    if (fV3EpochReorg)
    {
        nFirstStagedEpoch = GetFirstV3EpochStateRebuildEpoch(pfork->nHeight);
        const int nTipEpoch = GetEpochForHeight(pindexNew->nHeight);
        const int nTipEpochEnd =
            GetEpochBoundaryHeight(nTipEpoch + 1, pindexNew->nHeight) - 1;
        const int nLastCompleteEpoch =
            (pindexNew->nHeight >= nTipEpochEnd) ? nTipEpoch : nTipEpoch - 1;

        if (!g_dagManager.EraseEpochStateSuffix(txdb, nFirstStagedEpoch))
            return error("Reorganize() : failed to erase stale epoch-state suffix from epoch %d",
                         nFirstStagedEpoch);
        // Mergeset-era epochs are staged at their boundary below.
        nLastV3PreStagedEpoch = nLastCompleteEpoch;
        nLastV3CompleteEpoch = nLastCompleteEpoch;
        if (IsMergesetConfigured())
            nLastV3PreStagedEpoch = std::min(nLastCompleteEpoch,
                                             GetEpochForHeight(FORK_HEIGHT_MERGESET) - 1);
        if (nFirstStagedEpoch <= nLastV3PreStagedEpoch)
        {
            std::string strEpochError;
            if (!StageEpochStateRange(txdb, pindexNew, nFirstStagedEpoch,
                                      nLastV3PreStagedEpoch, mapStagedEpochStates,
                                      mapStagedEpochTrees, strEpochError))
                return error("Reorganize() : V3 epoch suffix build failed: %s",
                             strEpochError.c_str());
        }
        if (!txdb.WriteEpochStateSchema(EPOCHSTATE_SCHEMA_V5))
            return error("Reorganize() : V3 epoch schema write failed");
    }
    else if (fV2EpochReorg)
    {
        if (!V2CompatReorgStagesEpochRange(nOldTipHeight, pindexNew->nHeight,
                                           pfork->nHeight, nFirstStagedEpoch,
                                           nLastV2EpochToStage))
            return error("Reorganize() : V2 epoch staging range disagreed with the reorg gate");
    }

    // Disconnect shorter branch
    list<CTransaction> vResurrect;
    for (CBlockIndex* pindex : vDisconnect)
    {
        CBlock block;
        if (!block.ReadFromDisk(pindex))
            return error("Reorganize() : ReadFromDisk for disconnect failed");
        if (pfChainStateMutated)
            *pfChainStateMutated = true;
        if (!block.DisconnectBlock(txdb, pindex))
            return error("Reorganize() : DisconnectBlock %s failed", pindex->GetBlockHash().ToString().substr(0,20).c_str());

        BOOST_REVERSE_FOREACH(const CTransaction& tx, block.vtx)
            if (IsReorgResurrectable(tx))
                vResurrect.push_front(tx);
        CMergesetAcceptRecord recMerged;
        std::vector<CTransaction> vMergedTxs;
        if (IsMergesetActiveAtHeight(pindex->nHeight) &&
            txdb.ReadMergesetAccept(pindex->GetBlockHash(), recMerged) &&
            ReadMergesetAcceptedTxs(recMerged, vMergedTxs))
            BOOST_REVERSE_FOREACH(const CTransaction& tx, vMergedTxs)
                vResurrect.push_front(tx);
    }

    // Connect longer branch
    vector<CTransaction> vDelete;
    for (unsigned int i = 0; i < vConnect.size(); i++)
    {
        CBlockIndex* pindex = vConnect[i];
        CBlock block;
        if (!block.ReadFromDisk(pindex))
            return error("Reorganize() : ReadFromDisk for connect failed");


        int nReorgV2Epoch = -1;
        if (fV2EpochReorg &&
            V2CompatEpochStagesAtReorgCrossing(pindex->nHeight, nFirstStagedEpoch,
                                               nLastV2EpochToStage, nReorgV2Epoch))
        {
            std::string strEpochError;
            if (!StageV2EpochStateAtCrossing(
                    txdb, pindex, nReorgV2Epoch, nFirstStagedEpoch,
                    mapStagedEpochStates, mapStagedEpochTrees, strEpochError))
                return error("Reorganize() : V2 epoch %d build failed: %s",
                             nReorgV2Epoch, strEpochError.c_str());
        }

        if (pindex->nHeight >= FORK_HEIGHT_EPOCH_STATE_V2)
        {
            const int nAsOfEpoch = GetEpochForHeight(pindex->nHeight) - 1;
            if (!g_dagManager.TryGetDeterministicFinalizedHeight(
                    txdb, nAsOfEpoch, pindex->nFinalizedHeight))
                return error("Reorganize() : staged deterministic finalized-height state "
                             "missing for epoch %d", nAsOfEpoch);
        }

        if (pfChainStateMutated)
            *pfChainStateMutated = true;
        CBlock::ConnectResult connectResult = CBlock::CONNECT_RESULT_INVALID;
        if (!block.ConnectBlock(txdb, pindex, false, true, &connectResult))
        {
            if (ConnectResultMayPersistVerdict(connectResult))
            {
                if (pfPermanentInvalid)
                    *pfPermanentInvalid = true;
                if (pFailReason)
                {
                    pFailReason->hashFailedBlock = pindex->GetBlockHash();
                    pFailReason->nFailedHeight = pindex->nHeight;
                    pFailReason->strReason = GetLastErrorString();
                    pFailReason->nTime = GetTime();
                }
            }
            return error("Reorganize() : ConnectBlock %s failed (%s)",
                         pindex->GetBlockHash().ToString().substr(0,20).c_str(),
                         connectResult == CBlock::CONNECT_RESULT_TRANSIENT
                             ? "local/transient" : "consensus-invalid");
        }

        // Queue memory transactions to delete
        for (const CTransaction& tx : block.vtx)
            vDelete.push_back(tx);

        if (fV3EpochReorg && IsMergesetActiveAtHeight(pindex->nHeight))
        {
            const int nEpoch = GetEpochForHeight(pindex->nHeight);
            const int nEpochEnd = GetEpochBoundaryHeight(nEpoch + 1, pindex->nHeight) - 1;
            if (pindex->nHeight == nEpochEnd && nEpoch >= nFirstStagedEpoch &&
                nEpoch > nLastV3PreStagedEpoch && nEpoch <= nLastV3CompleteEpoch)
            {
                std::string strEpochError;
                if (!StageEpochStateAtBoundary(txdb, pindex, nEpoch, mapStagedEpochStates,
                                               mapStagedEpochTrees, strEpochError))
                    return error("Reorganize() : mergeset-era epoch %d build failed: %s",
                                 nEpoch, strEpochError.c_str());
            }
        }
    }

    if (fV2EpochReorg)
    {
        const size_t nExpectedStates = nFirstStagedEpoch <= nLastV2EpochToStage
            ? (size_t)(nLastV2EpochToStage - nFirstStagedEpoch + 1) : 0;
        if (mapStagedEpochStates.size() != nExpectedStates ||
            mapStagedEpochTrees.size() != nExpectedStates)
            return error("Reorganize() : V2 staged suffix is incomplete (%d/%d, expected %d)",
                         (int)mapStagedEpochStates.size(),
                         (int)mapStagedEpochTrees.size(), (int)nExpectedStates);

        // Delete the whole old suffix, then re-append the canonical staged pairs, so a
        // shortening reorg leaves no stale records.
        if (!g_dagManager.EraseEpochStateSuffix(txdb, nFirstStagedEpoch))
            return error("Reorganize() : failed to erase stale V2 suffix from epoch %d",
                         nFirstStagedEpoch);
        for (std::map<int, CEpochState>::const_iterator it =
                 mapStagedEpochStates.begin();
             it != mapStagedEpochStates.end(); ++it)
        {
            std::map<int, CCurveTree>::const_iterator itTree =
                mapStagedEpochTrees.find(it->first);
            if (itTree == mapStagedEpochTrees.end() ||
                !g_dagManager.WriteEpochState(txdb, it->second, itTree->second))
                return error("Reorganize() : V2 suffix rewrite failed for epoch %d",
                             it->first);
        }
        if (!txdb.WriteEpochStateSchema(EPOCHSTATE_SCHEMA_V2))
            return error("Reorganize() : V2 epoch schema write failed");
    }

    // The new branch's DAG vertices and all changed parent child-lists share the
    // disconnect/connect/best-chain transaction. This also covers the newest block,
    // whose eager AddToBlockIndex DAG write is deferred when it can become best.
    for (std::vector<CBlockIndex*>::const_iterator bit = vConnect.begin();
         bit != vConnect.end(); ++bit)
    {
        CBlockIndex* pindex = *bit;
        if (!pindex || pindex->nHeight < FORK_HEIGHT_DAG || !pindex->phashBlock)
            continue;
        CBlockDAGData dagData;
        const uint256 hashBlock = pindex->GetBlockHash();
        if (!g_dagManager.GetDAGData(hashBlock, dagData) ||
            !g_dagManager.WriteDAGLinks(txdb, hashBlock))
            return error("Reorganize() : DAG link write failed for %s",
                         hashBlock.ToString().substr(0,20).c_str());
        for (std::vector<uint256>::const_iterator pit = dagData.vDAGParents.begin();
             pit != dagData.vDAGParents.end(); ++pit)
        {
            if (g_dagManager.HasDAGData(*pit) && !g_dagManager.WriteDAGLinks(txdb, *pit))
                return error("Reorganize() : parent DAG link write failed for %s",
                             pit->ToString().substr(0,20).c_str());
        }
    }

    if (nFirstStagedEpoch >= 0 &&
        !g_dagManager.ValidateEpochStateBatch(nFirstStagedEpoch,
                                              mapStagedEpochStates,
                                              mapStagedEpochTrees))
        return error("Reorganize() : staged epoch suffix failed pre-commit validation");
    if (!pCommittedEffects || !pCommittedEffects->IsEmpty() ||
        !pCommittedEffects->PrepareReorg(txdb, vDisconnect, vConnect,
                                         pindexNew))
        return error("Reorganize() : could not prebuild committed effect batch");
    if (!txdb.WriteShieldedWalletRecovery(
            pCommittedEffects->GetRecoveryRecord()))
    {
        pCommittedEffects->Clear();
        return error("Reorganize() : shielded-wallet recovery outbox write failed");
    }
    if (!txdb.WriteDAGActiveSetBest(pindexNew->GetBlockHash()))
    {
        pCommittedEffects->Clear();
        return error("Reorganize() : DAG active-set best-tip write failed");
    }
    if (!txdb.WriteHashBestChain(pindexNew->GetBlockHash()))
    {
        pCommittedEffects->Clear();
        return error("Reorganize() : WriteHashBestChain failed");
    }

    // Make sure it's successfully written to disk before changing memory structure
    if (!txdb.TxnCommit(true))
    {
        pCommittedEffects->Clear();
        return error("Reorganize() : TxnCommit failed");
    }
    supplyStage.Commit();

    // The effect batch and its final wallet locator were fully allocated before
    // commit.  Marking it durable cannot allocate or throw.
    pCommittedEffects->MarkCommitted();

    RefreshCommittedShieldedPoolOrShutdown(txdb, pindexNew, "Reorganize()");

    if (nFirstStagedEpoch >= 0 &&
        !g_dagManager.InstallEpochStateBatch(nFirstStagedEpoch, mapStagedEpochStates,
                                             mapStagedEpochTrees))
    {
        printf("Reorganize() : FATAL committed epoch suffix failed impossible "
               "post-commit install; publishing durable best and shutting down for restart\n");
        PublishDurablyCommittedBest(pindexNew);
        StartShutdown();
    }

    // Clear setStakeSeen so disconnected stakes don't block the new branch
    for (CBlockIndex* pindex : vDisconnect)
    {
        if (pindex->IsProofOfStake())
            setStakeSeen.erase(make_pair(pindex->prevoutStake, pindex->nStakeTime));
    }

    // Accepted DAG blocks remain part of the DAG across a best-chain reorg. Erasing the
    // disconnected branch made restart/order depend on which branch happened to be best first.

    // Disconnect shorter branch
    for (CBlockIndex* pindex : vDisconnect)
        if (pindex->pprev)
            pindex->pprev->pnext = NULL;

    // Connect longer branch
    for (CBlockIndex* pindex : vConnect)
        if (pindex->pprev)
            pindex->pprev->pnext = pindex;

    {
        LOCK(mempool.cs);
        for (const CTransaction& tx : vResurrect)
            mempool.setDAGSeenTxids.erase(tx.GetHash());
    }

    // Resurrect memory transactions, re-validate shielded anchors
    for (CTransaction& tx : vResurrect)
    {
        if (tx.IsShielded())
        {
            bool fValidAnchors = true;
            for (const CShieldedSpendDescription& spend : tx.vShieldedSpend)
            {
                if (!txdb.ReadShieldedAnchor(spend.anchor))
                {
                    fValidAnchors = false;
                    if (fDebug)
                        printf("Reorganize() : dropping shielded tx %s - anchor %s no longer valid\n",
                               tx.GetHash().ToString().substr(0,10).c_str(),
                               spend.anchor.ToString().substr(0,10).c_str());
                    break;
                }
            }
            if (!fValidAnchors)
                continue; // Don't resurrect this tx - anchors are invalid
        }
        tx.AcceptToMemoryPool(txdb);
    }

    // Delete redundant memory transactions that are in the connected branch
    for (CTransaction& tx : vDelete) {
        mempool.remove(tx);
        mempool.removeConflicts(tx);
    }
    for (CBlockIndex* pindex : vConnect)
        RemoveMergesetAcceptedFromMempool(txdb, pindex);

    if (!IsInitialBlockDownload())
        for (CBlockIndex* pindex : vConnect)
            if (pindex->nHeight >= FORK_HEIGHT_DAG)
                ReofferDAGUnappliedTxs(txdb, pindex,
                                       g_dagManager.GetDAGSiblingBlocks(pindex->GetBlockHash()));
    CollateralNReorgBlock = true;
    if (!IsInitialBlockDownload() && !vConnect.empty())
        GetCollateralnodeRanks(vConnect.back());
    printf("REORGANIZE: done\n");

    return true;
}


// Called from inside SetBestChain: attaches a block to the new best chain being built
bool CBlock::SetBestChainInner(CTxDB& txdb, CBlockIndex *pindexNew,
                               bool* pfPermanentInvalid,
                               CBestChainEffectJournal* pCommittedEffects,
                               CBlockFailReason* pFailReason)
{
    uint256 hash = GetHash();
    std::map<int, CEpochState> mapStagedEpochStates;
    std::map<int, CCurveTree> mapStagedEpochTrees;
    int nFirstStagedEpoch = -1;

    // V2 commits the completed epoch at the first block of the next epoch, inside this
    // best-chain transaction; the cache is published only after commit.
    int nBestChainV2Epoch = -1;
    if (V2CompatEpochStagesAtBestChainCrossing(pindexNew->nHeight, nBestChainV2Epoch))
    {
        if (!g_dagManager.EraseEpochStateSuffix(txdb, nBestChainV2Epoch))
        {
            txdb.TxnAbort();
            return error("SetBestChainInner() : failed to erase stale V2 suffix at epoch %d",
                         nBestChainV2Epoch);
        }
        std::string strEpochError;
        if (!StageV2EpochStateAtCrossing(
                txdb, pindexNew, nBestChainV2Epoch, nBestChainV2Epoch,
                mapStagedEpochStates, mapStagedEpochTrees, strEpochError))
        {
            txdb.TxnAbort();
            return error("SetBestChainInner() : V2 epoch %d build failed: %s",
                         nBestChainV2Epoch, strEpochError.c_str());
        }
        if (!txdb.WriteEpochStateSchema(EPOCHSTATE_SCHEMA_V2))
        {
            txdb.TxnAbort();
            return error("SetBestChainInner() : V2 epoch schema write failed");
        }
        nFirstStagedEpoch = nBestChainV2Epoch;
    }

    // At the activation block, build the V3 migration base for the preceding epoch with the
    // exact-boundary builder into this WriteBatch; the global cache changes only on commit.
    if (pindexNew->nHeight == FORK_HEIGHT_EPOCH_STATE_V3)
    {
        const int nMigrationEpoch = GetEpochForHeight(pindexNew->nHeight) - 1;
        const int nMigrationEnd =
            GetEpochBoundaryHeight(nMigrationEpoch + 1, pindexNew->nHeight) - 1;
        if (!pindexNew->pprev || pindexNew->pprev->nHeight != nMigrationEnd)
        {
            txdb.TxnAbort();
            return error("SetBestChainInner() : missing exact V3 migration boundary at height %d",
                         nMigrationEnd);
        }
        if (!g_dagManager.EraseEpochStateSuffix(txdb, nMigrationEpoch))
        {
            txdb.TxnAbort();
            return error("SetBestChainInner() : failed to erase migration-base suffix");
        }
        std::string strEpochError;
        if (!StageEpochStateRange(txdb, pindexNew->pprev, nMigrationEpoch,
                                  nMigrationEpoch, mapStagedEpochStates,
                                  mapStagedEpochTrees, strEpochError))
        {
            txdb.TxnAbort();
            return error("SetBestChainInner() : V3 migration-base build failed: %s",
                         strEpochError.c_str());
        }
        nFirstStagedEpoch = nMigrationEpoch;
    }

    if (pindexNew->nHeight >= FORK_HEIGHT_EPOCH_STATE_V2)
    {
        const int nAsOfEpoch = GetEpochForHeight(pindexNew->nHeight) - 1;
        if (!g_dagManager.TryGetDeterministicFinalizedHeight(
                txdb, nAsOfEpoch, pindexNew->nFinalizedHeight))
        {
            txdb.TxnAbort();
            return error("SetBestChainInner() : missing staged deterministic finalized-height "
                         "state for epoch %d", nAsOfEpoch);
        }
    }

    // ConnectBlock classifies deterministic invalidity separately from local
    // read/write/resource failure.  Only the former may poison the block index.
    ConnectResult connectResult = CONNECT_RESULT_INVALID;
    CSupplyStage supplyStage;
    supplyStage.Note(pindexNew);
    if (!ConnectBlock(txdb, pindexNew, false, true, &connectResult))
    {
        // Read the verdict's text before the abort and the restore can log over it.
        const std::string strConnectError = GetLastErrorString();
        txdb.TxnAbort();
        RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
        if (ConnectResultMayPersistVerdict(connectResult))
        {
            InvalidChainFound(pindexNew);
            if (pfPermanentInvalid)
                *pfPermanentInvalid = true;
            if (pFailReason)
            {
                pFailReason->hashFailedBlock = pindexNew->GetBlockHash();
                pFailReason->nFailedHeight = pindexNew->nHeight;
                pFailReason->strReason = strConnectError;
                pFailReason->nTime = GetTime();
            }
        }
        return false;
    }

    // Persist the accepted DAG vertex and changed parent child-lists in the same
    // transaction as the best-chain pointer. AddToBlockIndex deliberately defers
    // these writes for a candidate that is about to become best.
    if (pindexNew->nHeight >= FORK_HEIGHT_DAG)
    {
        CBlockDAGData dagData;
        if (!g_dagManager.GetDAGData(hash, dagData) ||
            !g_dagManager.WriteDAGLinks(txdb, hash))
        {
            txdb.TxnAbort();
            RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
            return error("SetBestChainInner() : DAG link write failed for %s",
                         hash.ToString().substr(0,20).c_str());
        }
        for (std::vector<uint256>::const_iterator it = dagData.vDAGParents.begin();
             it != dagData.vDAGParents.end(); ++it)
        {
            if (g_dagManager.HasDAGData(*it) && !g_dagManager.WriteDAGLinks(txdb, *it))
            {
                txdb.TxnAbort();
                RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
                return error("SetBestChainInner() : parent DAG link write failed for %s",
                             it->ToString().substr(0,20).c_str());
            }
        }
    }

    // Complete a V3 epoch on its exact final block. Build into locals, write the
    // state/tree/schema into this active best-chain batch, and expose it in memory
    // only after TxnCommit succeeds below.
    if (pindexNew->nHeight >= FORK_HEIGHT_EPOCH_STATE_V3)
    {
        const int nEpoch = GetEpochForHeight(pindexNew->nHeight);
        const int nEpochEnd = GetEpochBoundaryHeight(nEpoch + 1, pindexNew->nHeight) - 1;
        if (pindexNew->nHeight == nEpochEnd)
        {
            if (!g_dagManager.EraseEpochStateSuffix(txdb, nEpoch))
            {
                txdb.TxnAbort();
                RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
                return error("SetBestChainInner() : failed to erase stale V3 suffix at epoch %d",
                             nEpoch);
            }
            std::string strEpochError;
            bool fEpochOk;
            {
                BLOCK_PHASE(BP_EPOCH_BUILD);
                fEpochOk = StageEpochStateRange(txdb, pindexNew, nEpoch, nEpoch,
                                                mapStagedEpochStates, mapStagedEpochTrees,
                                                strEpochError);
            }
            if (!fEpochOk)
            {
                txdb.TxnAbort();
                RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
                return error("SetBestChainInner() : V3 epoch %d build failed: %s",
                             nEpoch, strEpochError.c_str());
            }
            nFirstStagedEpoch = nEpoch;
        }
        if (!txdb.WriteEpochStateSchema(EPOCHSTATE_SCHEMA_V5))
        {
            txdb.TxnAbort();
            RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
            return error("SetBestChainInner() : V3 epoch schema write failed");
        }
    }
    if (nFirstStagedEpoch >= 0 &&
        !g_dagManager.ValidateEpochStateBatch(nFirstStagedEpoch,
                                              mapStagedEpochStates,
                                              mapStagedEpochTrees))
    {
        txdb.TxnAbort();
        RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
        return error("SetBestChainInner() : staged epoch suffix failed pre-commit validation");
    }
    if (!pCommittedEffects || !pCommittedEffects->IsEmpty() ||
        !pCommittedEffects->PrepareConnect(txdb, pindexNew))
    {
        txdb.TxnAbort();
        RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
        return error("SetBestChainInner() : could not prebuild committed effect batch");
    }
    if (!txdb.WriteShieldedWalletRecovery(
            pCommittedEffects->GetRecoveryRecord()))
    {
        pCommittedEffects->Clear();
        txdb.TxnAbort();
        RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
        return error("SetBestChainInner() : shielded-wallet recovery outbox write failed");
    }
    if (!txdb.WriteDAGActiveSetBest(hash))
    {
        pCommittedEffects->Clear();
        txdb.TxnAbort();
        RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
        return error("SetBestChainInner() : DAG active-set best-tip write failed");
    }
    if (!txdb.WriteHashBestChain(hash))
    {
        pCommittedEffects->Clear();
        txdb.TxnAbort();
        RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
        return error("SetBestChainInner() : WriteHashBestChain failed");
    }
    bool fCommitOk;
    {
        BLOCK_PHASE(BP_DB_COMMIT);
        const bool fSync = IBDBlockCommitSync();
        fCommitOk = txdb.TxnCommit(fSync);
        if (fCommitOk && !fSync)
            NoteUnsyncedIBDCommit();
    }
    if (!fCommitOk)
    {
        pCommittedEffects->Clear();
        RestoreCommittedFinalityOrShutdown("SetBestChainInner()");
        return error("SetBestChain() : TxnCommit failed");
    }

    supplyStage.Commit();
    pCommittedEffects->MarkCommitted();

    RefreshCommittedShieldedPoolOrShutdown(txdb, pindexNew,
                                            "SetBestChainInner()");

    if (nFirstStagedEpoch >= 0 &&
        !g_dagManager.InstallEpochStateBatch(nFirstStagedEpoch, mapStagedEpochStates,
                                             mapStagedEpochTrees))
    {
        printf("SetBestChainInner() : FATAL committed epoch suffix failed impossible "
               "post-commit install; publishing durable best and shutting down for restart\n");
        PublishDurablyCommittedBest(pindexNew);
        StartShutdown();
    }

    if (pindexNew->pprev)
        pindexNew->pprev->pnext = pindexNew;

    // Delete redundant memory transactions
    for (CTransaction& tx : vtx)
        mempool.remove(tx);
    RemoveMergesetAcceptedFromMempool(txdb, pindexNew);

    // Remove txs from DAG sibling blocks
    if (pindexNew->nHeight >= FORK_HEIGHT_DAG)
    {
        std::set<uint256> siblings = g_dagManager.GetDAGSiblingBlocks(hash);
        for (const uint256& hashSibling : siblings)
            mempool.RemoveDAGConflicts(hashSibling);

        ReofferDAGUnappliedTxs(txdb, pindexNew, siblings);
    }

    return true;
}

bool CBlock::SetBestChain(CTxDB& txdb, CBlockIndex* pindexNew, bool* pfPermanentInvalid,
                          CBlockFailReason* pFailReason, bool* pfReorgPolicyRefused)
{
    BLOCK_PHASE(BP_SETBESTCHAIN);
    if (pfPermanentInvalid) *pfPermanentInvalid = false;
    if (pfReorgPolicyRefused) *pfReorgPolicyRefused = false;
    if (IsDAGWorkActiveAtHeight(pindexNew->nHeight) && pindexNew->nChainTrust < DAG_WORK_BASE)
        return error("SetBestChain() : post-fork block %d carries legacy trust", pindexNew->nHeight);
    if (!AllowReorgByPolicy(pindexBest, pindexNew))
    {
        if (pfReorgPolicyRefused) *pfReorgPolicyRefused = true;
        return false;
    }
    const bool fIsInitialDownload = IsInitialBlockDownload();
    uint256 hash = GetHash();
    CBestChainEffectJournal committedEffects;
    CShieldedWalletRecoveryRecord pendingRecovery;
    const TxDBReadStatus pendingRecoveryStatus =
        txdb.ReadShieldedWalletRecoveryStatus(pendingRecovery);
    if (pendingRecoveryStatus == TXDB_READ_ERROR)
        return error("SetBestChain() : shielded-wallet recovery outbox is corrupt; restart for recovery or -reindex/resync");
    if (pendingRecoveryStatus == TXDB_READ_FOUND)
        return error("SetBestChain() : shielded-wallet recovery is still pending; refusing a later chain transition");
    if (!PrepareConnectBlock(txdb, pindexNew))
        return false;
    if (!txdb.TxnBegin())
        return error("SetBestChain() : TxnBegin failed");

    if (pindexGenesisBlock == NULL && hash == GetGenesisBlockHash())
    {
        if (!committedEffects.PrepareConnect(txdb, pindexNew))
        {
            txdb.TxnAbort();
            return error("SetBestChain() : could not prebuild genesis effect batch");
        }
        if (!txdb.WriteShieldedWalletRecovery(
                committedEffects.GetRecoveryRecord()))
        {
            committedEffects.Clear();
            txdb.TxnAbort();
            return error("SetBestChain() : genesis shielded-wallet recovery outbox write failed");
        }
        if (!txdb.WriteDAGActiveSetBest(hash))
        {
            committedEffects.Clear();
            txdb.TxnAbort();
            return error("SetBestChain() : genesis DAG active-set best-tip write failed");
        }
        if (!txdb.WriteHashBestChain(hash))
        {
            committedEffects.Clear();
            txdb.TxnAbort();
            return error("SetBestChain() : genesis WriteHashBestChain failed");
        }
        if (!txdb.TxnCommit(true))
        {
            committedEffects.Clear();
            return error("SetBestChain() : genesis TxnCommit failed");
        }
        committedEffects.MarkCommitted();
        RefreshCommittedShieldedPoolOrShutdown(txdb, pindexNew,
                                                "SetBestChain(genesis)");
        pindexGenesisBlock = pindexNew;
    }
    else if (hashPrevBlock == hashBestChain)
    {
        if (!SetBestChainInner(txdb, pindexNew, pfPermanentInvalid,
                               &committedEffects, pFailReason))
            return error("SetBestChain() : SetBestChainInner failed");
    }
    else
    {
        {
            // Same deterministic guard as Reorganize (never the live finalized height). Nothing is
            // persisted; a refused block stays indexed and is judged again on the next tip.
            if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_FINALITY)
            {
                {
                    const int nForkHeight = ForkHeightWithBestChain(pindexNew);
                    int nFinalCur = 0, nFinalLatch = 0, nAsOfEpoch = 0;
                    const ReorgFinalityVerdict verdict = ApplyReorgFinalityGuard(
                        pindexBest->nHeight, pindexNew, pfPermanentInvalid,
                        nFinalCur, nFinalLatch, nAsOfEpoch);
                    if (verdict == REORG_FINALITY_STATE_MISSING)
                    {
                        txdb.TxnAbort();
                        return error("SetBestChain() : missing or unresolvable finalized-block "
                                     "state for epoch %d; -reindex/resync required", nAsOfEpoch);
                    }
                    if (verdict != REORG_FINALITY_ALLOW)
                    {
                        txdb.TxnAbort();
                        return error("SetBestChain() : rejected reorg - candidate %s at height %d "
                                     "does not carry the block finalized at height %d (fork "
                                     "point %d, latch anchor %d, %s)",
                                     pindexNew->GetBlockHash().ToString().substr(0,20).c_str(),
                                     pindexNew->nHeight, nFinalCur, nForkHeight, nFinalLatch,
                                     verdict == REORG_FINALITY_REJECT_PERMANENT ? "permanent"
                                                                                : "retryable");
                    }
                }
            }
        }

        // the first block in the new chain that will cause it to become the new best chain
        CBlockIndex *pindexIntermediate = pindexNew;

        // list of blocks that need to be connected afterwards
        std::vector<CBlockIndex*> vpindexSecondary;

        // Reorganize is costly in terms of db load, as it works in a single db transaction.
        // Try to limit how much needs to be done inside
        while (pindexIntermediate->pprev && pindexIntermediate->pprev->nChainTrust > pindexBest->nChainTrust)
        {
            vpindexSecondary.push_back(pindexIntermediate);
            pindexIntermediate = pindexIntermediate->pprev;
        }

        if (!vpindexSecondary.empty())
            printf("Postponing %" PRIszu" reconnects\n", vpindexSecondary.size());

        // Switch to new best branch
        bool fReorgPermanentInvalid = false;
        bool fReorgChainStateMutated = false;
        if (!Reorganize(txdb, pindexIntermediate, &fReorgPermanentInvalid,
                        &fReorgChainStateMutated, &committedEffects, pFailReason))
        {
            txdb.TxnAbort();
            if (fReorgChainStateMutated)
                RestoreCommittedFinalityOrShutdown("SetBestChain()/Reorganize");
            if (fReorgPermanentInvalid)
            {
                InvalidChainFound(pindexNew);
                if (pfPermanentInvalid) *pfPermanentInvalid = true;
            }
            return error("SetBestChain() : Reorganize failed");
        }

        CBlockIndex* pindexCommittedBest = pindexIntermediate;
        if (!PublishAndReplayCommittedEffects(
                txdb, pindexCommittedBest, committedEffects,
                "SetBestChain()/Reorganize"))
        {
            printf("SetBestChain: reorganization is durable at height %d, but "
                   "post-commit recovery is required; suppressing later reconnects\n",
                   pindexCommittedBest->nHeight);
            return true;
        }

        // Connect further blocks
        BOOST_REVERSE_FOREACH(CBlockIndex *pindex, vpindexSecondary)
        {
            CBlock block;
            if (!block.ReadFromDisk(pindex))
            {
                printf("SetBestChain() : ReadFromDisk failed\n");
                break;
            }
            if (!block.PrepareConnectBlock(txdb, pindex))
                break;
            if (!txdb.TxnBegin()) {
                printf("SetBestChain() : TxnBegin 2 failed\n");
                break;
            }
            // errors now are not fatal, we still did a reorganisation to a new chain in a valid way
            if (!block.SetBestChainInner(txdb, pindex, NULL,
                                         &committedEffects, pFailReason))
                break;
            pindexCommittedBest = pindex;
            if (!PublishAndReplayCommittedEffects(
                    txdb, pindexCommittedBest, committedEffects,
                    "SetBestChain()/postponed reconnect"))
            {
                printf("SetBestChain: postponed reconnect is durable at height %d, "
                       "but post-commit recovery is required; suppressing later reconnects\n",
                       pindexCommittedBest->nHeight);
                return true;
            }
        }

        // A postponed reconnect may fail after the reorg transaction has already
        // committed. Publish only the last actually committed tip; advertising the
        // original pindexNew here made memory/wallet state outrun hashBestChain on disk.
        if (pindexCommittedBest != pindexNew)
        {
            printf("SetBestChain() : stopped postponed reconnects at committed height %d\n",
                   pindexCommittedBest->nHeight);
            pindexNew = pindexCommittedBest;
            hash = pindexNew->GetBlockHash();
        }


    }

    // Linear and genesis paths still have their single prebuilt batch here.
    // Reorg and postponed-reconnect batches were applied immediately above.
    {
        BLOCK_PHASE(BP_EFFECTS);
        if (!committedEffects.IsEmpty() &&
            !PublishAndReplayCommittedEffects(txdb, pindexNew, committedEffects,
                                              "SetBestChain()"))
        {
            printf("SetBestChain: durable tip published, but auxiliary post-commit "
                   "effects are incomplete; suppressing further notifications while "
                   "shutdown proceeds\n");
            return true;
        }
    }

    uint256 nBestBlockTrust = (pindexBest->nHeight != 0 && pindexBest->pprev != NULL) ? (pindexBest->nChainTrust - pindexBest->pprev->nChainTrust) : pindexBest->nChainTrust;

    printf("SetBestChain: new best=%s  height=%d  trust=%s  blocktrust=%" PRId64"  date=%s\n",
      hashBestChain.ToString().substr(0,20).c_str(), nBestHeight,
      CBigNum(nBestChainTrust).ToString().c_str(),
      nBestBlockTrust.Get64(),
      DateTimeStrFormat("%x %H:%M:%S", pindexBest->GetBlockTime()).c_str());

    nTimeBestReceived = GetTime();
    AppendStateDigest(false);

    if (IsBoundaryBActiveAtHeight(nBestHeight))
    {
      const int nStoreEpoch = GetEpochForHeight(nBestHeight) - 1;

      // Keep the derived IV5 tree store level with the epoch chain; a failure is reported and
      // retried on the next block, never failing the tip.
      if (!fIsInitialDownload)
      {
        // An anchor that has aged out of the window can never come back, so the
        // transaction holding it is unminable and only occupies the pool.
        {
            std::vector<CTransaction> vStaleAnchors;
            {
                LOCK(mempool.cs);
                for (std::map<uint256, CTransaction>::const_iterator it =
                         mempool.mapTx.begin();
                     it != mempool.mapTx.end(); ++it)
                {
                    if (!it->second.IsPrivacyVNext())
                        continue;
                    std::string strAnchorError;
                    if (!CheckPrivacyVNextFinalizedAnchor(
                            txdb, pindexBest, nBestHeight + 1, it->second,
                            strAnchorError, true))
                        vStaleAnchors.push_back(it->second);
                }
            }
            for (size_t i = 0; i < vStaleAnchors.size(); ++i)
            {
                printf("SetBestChain: evicting IV5 tx %s, anchor is outside the "
                       "window at height %d\n",
                       vStaleAnchors[i].GetHash().ToString().substr(0,10).c_str(),
                       nBestHeight + 1);
                mempool.remove(vStaleAnchors[i]);
            }
        }

        // A capsule indexed after an attestation was pooled can name another collateral.
        if (IsCNPayeeActiveAtHeight(nBestHeight + 1))
        {
            std::vector<CTransaction> vAttestations, vMismatched;
            {
                LOCK(mempool.cs);
                for (std::map<uint256, std::vector<uint256> >::const_iterator att =
                         mempool.mapPrivacyVNextTxAttestations.begin();
                     att != mempool.mapPrivacyVNextTxAttestations.end(); ++att)
                {
                    const std::map<uint256, CTransaction>::const_iterator it =
                        mempool.mapTx.find(att->first);
                    if (it != mempool.mapTx.end() && !att->second.empty())
                        vAttestations.push_back(it->second);
                }
            }
            // cs_main is held, so the pool gains no entries while these are judged unlocked.
            const std::shared_ptr<const CCNPayeeState> pPayeeState =
                vAttestations.empty() ? std::shared_ptr<const CCNPayeeState>()
                                      : GetMempoolCNPayeeState(txdb, pindexBest);
            for (size_t i = 0; pPayeeState && i < vAttestations.size(); ++i)
            {
                // A publication still pooled keeps its attestation waiting.
                std::string strBindingError;
                if (ClassifyCNPayoutAttestationTx(*pPayeeState, vAttestations[i], nBestHeight + 1,
                                                  strBindingError) == CN_ATTEST_POOL_REFUSE)
                    vMismatched.push_back(vAttestations[i]);
            }
            for (size_t i = 0; i < vMismatched.size(); ++i)
            {
                printf("SetBestChain: evicting IV5 attestation %s, its capsule is not "
                       "live or names another collateral\n",
                       vMismatched[i].GetHash().ToString().substr(0,10).c_str());
                mempool.remove(vMismatched[i]);
            }
        }

        std::string strStoreError;
        BLOCK_PHASE(BP_IV5_TREE);
        if (!SyncPrivacyVNextTreeStore(txdb, nStoreEpoch, strStoreError))
            printf("SetBestChain: IV5 tree store did not reach epoch %d: %s\n",
                   nStoreEpoch, strStoreError.c_str());
      }

      // Assign leaf indices even during initial download: an epoch passed unassigned is never
      // revisited. Wallet bookkeeping must not fail the tip.
      if (!IsPrivacyVNextLeafIndexAssignmentHeld())
      {
        LOCK(cs_setpwalletRegistered);
        for (CWallet* pwallet : setpwalletRegistered)
        {
            std::string strWalletError;
            if (!pwallet->AssignPrivacyVNextLeafIndices(nStoreEpoch, strWalletError))
                printf("SetBestChain: IV5 wallet leaf indices through epoch %d: %s\n",
                       nStoreEpoch, strWalletError.c_str());
        }
      }
    }

    // Check the version of the last 100 blocks to see if we need to upgrade:
    if (!fIsInitialDownload)
    {
        int nUpgraded = 0;
        const CBlockIndex* pindex = pindexBest;
        for (int i = 0; i < 100 && pindex != NULL; i++)
        {
            if (pindex->nVersion > CBlock::CURRENT_VERSION)
                ++nUpgraded;
            pindex = pindex->pprev;
        }
        if (nUpgraded > 0)
            printf("SetBestChain: %d of last 100 blocks above version %d\n", nUpgraded, CBlock::CURRENT_VERSION);
        if (nUpgraded > 100/2)
            // strMiscWarning is read by GetWarnings(), called by Qt and the JSON-RPC code to warn the user:
            strMiscWarning = _("Warning: This version is obsolete, upgrade required!");
    }

    std::string strCmd = GetArg("-blocknotify", "");

    if (!fIsInitialDownload && !strCmd.empty())
    {
        boost::replace_all(strCmd, "%s", hashBestChain.GetHex());
        boost::thread t(runCommand, strCmd); // thread runs free
    }

    return true;
}

// ppcoin: total coin age spent in transaction, in the unit of coin-days.
// Only those coins meeting minimum age requirement counts. As those
// transactions not in main chain are not currently indexed so we
// might not find out about their coin age. Older transactions are
// guaranteed to be in main chain by sync-checkpoint. This rule is
// introduced to help nodes establish a consistent view of the coin
// age (trust score) of competing branches.
bool CTransaction::GetCoinAge(CTxDB& txdb, uint64_t& nCoinAge, int nEvalHeight) const
{
    CBigNum bnCentSecond = 0;  // coin age in the unit of cent-seconds
    nCoinAge = 0;

    if (IsCoinBase())
        return true;

    for (const CTxIn& txin : vin)
    {
        // First try finding the previous transaction in database
        CTransaction txPrev;
        CTxIndex txindex;
        if (!txPrev.ReadFromDisk(txdb, txin.prevout, txindex))
            continue;  // previous transaction not in main chain
        if (nTime < txPrev.nTime)
            return false;  // Transaction timestamp violation

        // Read block header
        CBlock block;
        if (!block.ReadFromDisk(txindex.pos.nFile, txindex.pos.nBlockPos, false))
            return false; // unable to read block of previous transaction
        if (block.GetBlockTime() + nStakeMinAge > nTime)
            continue; // only count coins meeting min age requirement

        int64_t nValueIn = txPrev.vout[txin.prevout.n].nValue;
        // Cap coin age to 1 year (post-fork only)
        int64_t nTimeDiff = nTime - txPrev.nTime;
        if (nEvalHeight >= FORK_HEIGHT_TIGHTER_DRIFT && nTimeDiff > 365 * 24 * 60 * 60)
            nTimeDiff = 365 * 24 * 60 * 60;
        bnCentSecond += CBigNum(nValueIn) * nTimeDiff / CENT;

        if (fDebug && GetBoolArg("-printcoinage"))
            printf("coin age nValueIn=%" PRId64" nTimeDiff=%d bnCentSecond=%s\n", nValueIn, nTime - txPrev.nTime, bnCentSecond.ToString().c_str());
    }

    CBigNum bnCoinDay = bnCentSecond * CENT / COIN / (24 * 60 * 60);
    if (fDebug && GetBoolArg("-printcoinage"))
        printf("coin age bnCoinDay=%s\n", bnCoinDay.ToString().c_str());
    nCoinAge = bnCoinDay.getuint64();
    return true;
}

// ppcoin: total coin age spent in block, in the unit of coin-days.
bool CBlock::GetCoinAge(uint64_t& nCoinAge, int nEvalHeight) const
{
    nCoinAge = 0;

    CTxDB txdb("r");
    for (const CTransaction& tx : vtx)
    {
        uint64_t nTxCoinAge;
        if (tx.GetCoinAge(txdb, nTxCoinAge, nEvalHeight))
            nCoinAge += nTxCoinAge;
        else
            return false;
    }

    if (nCoinAge == 0) // block coin age minimum 1 coin-day
        nCoinAge = 1;
    if (fDebug && GetBoolArg("-printcoinage"))
        printf("block coin age total nCoinDays=%" PRId64"\n", nCoinAge);
    return true;
}

// ---------------------------------------------------------------------------
// Block-index invalidation / best-valid-chain reselection (invalidateblock RPC).
// All three assume cs_main is held (the RPCs run unlocked=false -> LOCK2(cs_main, wallet)).
// ---------------------------------------------------------------------------

static void MarkFailedSubtree(CBlockIndex* pindex, bool fInvalidate, std::vector<CBlockIndex*>& vChanged);

// Switch to the highest-trust non-invalid block that has block data on disk, if it beats the current
// tip. Mirrors the native selection rule (nChainTrust > nBestChainTrust), which also excludes interior
// best-chain nodes. Used by both invalidateblock (after rollback) and reconsiderblock.
static bool ReselectBestValidChain(CTxDB& txdb)
{
    // Every index that beats the tip, heaviest first, with the same tie-break as the
    // DAG tip selection. The first one this node may switch to is taken; a heavier
    // index whose fork lies below the finality anchor is passed over, not attempted.
    std::vector<CBlockIndex*> vCandidates;
    for (map<uint256, CBlockIndex*>::iterator it = mapBlockIndex.begin(); it != mapBlockIndex.end(); ++it)
    {
        CBlockIndex* p = it->second;
        if (!p || p->IsInvalid() || !BeatsBestTip(p))
            continue;
        if (p->nFile == 0 && p->nBlockPos == 0 && p != pindexGenesisBlock)
            continue; // header-only / no block data -> cannot be connected
        if (p->nHeight >= FORK_HEIGHT_DAG && !p->IsProofOfStake() &&
            !g_dagManager.HasDAGData(p->GetBlockHash()))
            continue; // no vertex: its trust is not comparable to the DAG-scored tips
        vCandidates.push_back(p);
    }
    std::sort(vCandidates.begin(), vCandidates.end(),
              BetterTip);
    for (size_t i = 0; i < vCandidates.size(); i++)
    {
        CBlockIndex* pbest = vCandidates[i];
        if (pbest->IsInvalid())
            continue; // flagged by an earlier candidate's failure below
        if (!AllowReorgByPolicy(pindexBest, pbest))
            continue;
        int nForkHeight = 0, nFinalCur = 0, nFinalLatch = 0, nAsOfEpoch = 0;
        const ReorgFinalityVerdict switchVerdict = BestChainSwitchVerdict(
            pbest, nForkHeight, nFinalCur, nFinalLatch, nAsOfEpoch);
        if (switchVerdict == REORG_FINALITY_STATE_MISSING)
            return error("ReselectBestValidChain() : missing deterministic finalized-height state "
                         "for epoch %d; resync required", nAsOfEpoch);
        if (switchVerdict != REORG_FINALITY_ALLOW)
        {
            printf("ReselectBestValidChain() : %s at height %d outweighs the tip but does not "
                   "carry the block finalized at height %d (fork point %d, latch anchor %d, "
                   "%s); passed over\n",
                   pbest->GetBlockHash().ToString().substr(0,20).c_str(), pbest->nHeight,
                   nFinalCur, nForkHeight, nFinalLatch,
                   switchVerdict == REORG_FINALITY_REJECT_PERMANENT ? "permanent" : "retryable");
            continue;
        }
        CBlock block;
        if (!block.ReadFromDisk(pbest))
            return error("ReselectBestValidChain() : ReadFromDisk failed for %s",
                         pbest->GetBlockHash().ToString().substr(0,20).c_str());
        bool fPermanentInvalid = false;
        CBlockFailReason failReason;
        bool fPolicyRefused = false;
        if (block.SetBestChain(txdb, pbest, &fPermanentInvalid, &failReason, &fPolicyRefused))
            return true;
        if (fPolicyRefused)
            continue;
        if (!fPermanentInvalid)
            return error("ReselectBestValidChain() : switching to %s failed transiently",
                         pbest->GetBlockHash().ToString().substr(0,20).c_str());
        // Flag the block that actually failed and its descendants (vertices stay), then try
        // the next candidate.
        CBlockIndex* pFailed = pbest;
        if (failReason.hashFailedBlock != 0)
        {
            std::map<uint256, CBlockIndex*>::iterator miFailed = mapBlockIndex.find(failReason.hashFailedBlock);
            if (miFailed != mapBlockIndex.end() && miFailed->second)
                pFailed = miFailed->second;
        }
        std::vector<CBlockIndex*> vFlagged;
        MarkFailedSubtree(pFailed, true, vFlagged);
        bool fFlagCommitted = false;
        if (txdb.TxnBegin())
        {
            bool fWritesOK = txdb.WriteBlockFailReason(pFailed->GetBlockHash(), failReason);
            for (size_t j = 0; j < vFlagged.size(); j++)
                fWritesOK = txdb.WriteBlockIndex(CDiskBlockIndex(vFlagged[j])) && fWritesOK;
            if (fWritesOK)
                fFlagCommitted = txdb.TxnCommit();
            else
                txdb.TxnAbort();
        }
        printf("ReselectBestValidChain() : %s at height %d rejected by ConnectBlock; flagged with "
               "%d descendants%s\n",
               pFailed->GetBlockHash().ToString().substr(0,20).c_str(), pFailed->nHeight,
               (int)vFlagged.size() - 1, fFlagCommitted ? "" : " (flag write FAILED)");
    }
    return true; // nothing switchable beats the current tip -> no-op
}

// pindex first, then every descendant whose flag state an invalidate (unflagged) or a
// reconsider (flagged) would change. O(N * depth-from-target); fine for an admin RPC.
static void CollectFailedSubtree(CBlockIndex* pindex, bool fInvalidate, std::vector<CBlockIndex*>& vOut)
{
    vOut.push_back(pindex);
    for (map<uint256, CBlockIndex*>::iterator it = mapBlockIndex.begin(); it != mapBlockIndex.end(); ++it)
    {
        CBlockIndex* p = it->second;
        if (!p || p == pindex)
            continue;
        if (fInvalidate ? p->IsInvalid() : !p->IsInvalid())
            continue;
        for (CBlockIndex* q = p->pprev; q && q->nHeight >= pindex->nHeight; q = q->pprev)
        {
            if (q == pindex)
            {
                vOut.push_back(p);
                break;
            }
        }
    }
}

// Taint pindex (BLOCK_FAILED_VALID) and every descendant (BLOCK_FAILED_CHILD), or clear both.
// Collects the changed indexes for persistence.
static void MarkFailedSubtree(CBlockIndex* pindex, bool fInvalidate, std::vector<CBlockIndex*>& vChanged)
{
    CollectFailedSubtree(pindex, fInvalidate, vChanged);
    for (size_t i = 0; i < vChanged.size(); i++)
    {
        if (!fInvalidate)
            vChanged[i]->ClearFailed();
        else if (i == 0)
            vChanged[i]->SetFailedValid();
        else
            vChanged[i]->SetFailedChild();
    }
}

int GetMaxReorgDepth()
{
    return (int)GetArg("-maxreorgdepth", MAX_REORG_DEPTH);
}

// A peer's advertised headers never waive the policy; IBD is judged from the own tip time.
bool ReorgPolicySyncExempt(const CBlockIndex* pTip, const CBlockIndex* pCandidate)
{
    if (fImporting || fReindex)
        return true;
    if (fRegTest)
    {
        const int nHeaderHeight = std::max(pCandidate->nHeight,
            std::max(nBestHeaderHeight, DAGHeaderSkeleton().TopHeight()));
        return IsInitialBlockDownload() ||
               (int64_t)nHeaderHeight - pTip->nHeight > MAX_REORG_DEPTH;
    }
    return pTip->GetBlockTime() < GetTime() - REORG_POLICY_STALE_TIP_SECONDS &&
           pTip->nHeight < Checkpoints::GetTotalBlocksEstimate();
}

bool AllowReorgByFinalityPolicy(const CBlockIndex* pTip, const CBlockIndex* pCandidate)
{
    if (!pTip || !pCandidate || pTip->nHeight < FORK_HEIGHT_EPOCH_STATE_V3 ||
        pCandidate == pTip || pCandidate->pprev == pTip)
        return true;

    const CBlockIndex* pa = pTip;
    const CBlockIndex* pb = pCandidate;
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
    const int nBoundary = pTip->nFinalizedHeight;
    if (!pa || !pb || pa->nHeight >= nBoundary || fImporting || fReindex ||
        (fRegTest && ReorgPolicySyncExempt(pTip, pCandidate)))
        return true;

    printf("Reorg finality policy: refused candidate %s at height %d, fork %d, "
           "tip %d, boundary %d; kept as a valid side branch\n",
           pCandidate->GetBlockHash().ToString().substr(0,20).c_str(),
           pCandidate->nHeight, pa->nHeight, pTip->nHeight, nBoundary);
    return false;
}

bool AllowReorgByPolicy(const CBlockIndex* pTip, const CBlockIndex* pCandidate)
{
    if (fReorgGuardRepairBypass)
        return true;
    return AllowReorgByFinalityPolicy(pTip, pCandidate) &&
           AllowReorgByDepthPolicy(pTip, pCandidate);
}

bool AllowReorgByDepthPolicy(const CBlockIndex* pTip, const CBlockIndex* pCandidate)
{
    const int nMaxDepth = GetMaxReorgDepth();
    if (nMaxDepth == 0 || !pTip || !pCandidate || pCandidate == pTip ||
        pCandidate->pprev == pTip)
        return true;

    const CBlockIndex* pa = pTip;
    const CBlockIndex* pb = pCandidate;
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
    // Extensions and administrative rollbacks do not switch branches.
    if (!pa || !pb || pa == pTip || pb == pCandidate ||
        pa->nHeight < FORK_HEIGHT_DAG || pTip->nHeight - pa->nHeight <= nMaxDepth)
        return true;

    // Header lag also exempts regtest, whose IBD check ends at the first block.
    if (ReorgPolicySyncExempt(pTip, pCandidate))
        return true;

    printf("Reorg depth policy: refused candidate %s at height %d, fork %d, tip %d, "
           "maximum depth %d; kept as a valid side branch (-maxreorgdepth=0 disables)\n",
           pCandidate->GetBlockHash().ToString().substr(0,20).c_str(),
           pCandidate->nHeight, pa->nHeight, pTip->nHeight, nMaxDepth);
    return false;
}

// A retained post-DAG PoW index must carry its DAG vertex; clearing the flag of one
// without it would leave a state LoadDAGLinks refuses, so refuse with nothing changed.
static bool SubtreeHasDAGVertices(const std::vector<CBlockIndex*>& vIndexes, std::string& strError)
{
    const int nPrunedBelow = g_dagManager.GetPrunedBelowHeight();
    for (size_t i = 0; i < vIndexes.size(); i++)
    {
        const CBlockIndex* p = vIndexes[i];
        if (p->nHeight < FORK_HEIGHT_DAG || p->nHeight < nPrunedBelow || p->IsProofOfStake())
            continue;
        if (!g_dagManager.HasDAGData(p->GetBlockHash()))
        {
            strError = strprintf("block %s at height %d has no DAG vertex; restart the node to "
                                 "rebuild it from disk, then retry",
                                 p->GetBlockHash().ToString().c_str(), p->nHeight);
            return false;
        }
    }
    return true;
}

// Mark a block permanently invalid, roll the active chain back off it if present, re-select the best
// valid chain. Returns false (with strError) if a finality guard forbids the rollback.
bool InvalidateBlock(CTxDB& txdb, CBlockIndex* pindex, std::string& strError)
{
    VerifyProofCacheClear();
    ClearPrivacyVNextEffectsCache();
    if (!pindex)
        { strError = "null block index"; return false; }
    if (pindex == pindexGenesisBlock)
        { strError = "cannot invalidate the genesis block"; return false; }

    std::vector<CBlockIndex*> vChanged;
    MarkFailedSubtree(pindex, true, vChanged);

    // If it is on the active chain, roll the tip back to its parent (ancestor target -> Reorganize
    // pure-rollback, exactly as setbestblockbyheight relies on). Finality guards may reject this.
    if (pindex->IsInMainChain() && pindex->pprev)
    {
        CBlock block;
        if (!block.ReadFromDisk(pindex->pprev))
            { strError = "ReadFromDisk failed for parent of invalidated block"; return false; }
        if (!block.SetBestChain(txdb, pindex->pprev))
            { strError = "rollback rejected (a finality guard may forbid invalidating a finalized-or-lower block)"; return false; }
    }

    InvalidChainFound(pindex);

    bool fCommitted = false;
    if (txdb.TxnBegin())
    {
        CBlockFailReason reason;
        reason.hashFailedBlock = pindex->GetBlockHash();
        reason.nFailedHeight = pindex->nHeight;
        reason.strReason = "invalidateblock";
        reason.nTime = GetTime();
        bool fWritesOK = txdb.WriteBlockFailReason(pindex->GetBlockHash(), reason);
        for (size_t i = 0; i < vChanged.size(); i++)
            fWritesOK = txdb.WriteBlockIndex(CDiskBlockIndex(vChanged[i])) && fWritesOK;
        if (fWritesOK)
            fCommitted = txdb.TxnCommit();
        else
            txdb.TxnAbort();
    }
    if (!fCommitted)
        { strError = "could not persist the invalid marks"; return false; }

    if (!ReselectBestValidChain(txdb))
        { strError = "reselection of best valid chain failed"; return false; }
    return true;
}

bool fReorgGuardRepairBypass = false;

// Highest ancestor of the tip known to have been connected under 5.2.0.5 rules, never
// below fork - 1; NULL when the tip needs no rewind.
CBlockIndex* GetRules5205RewindTarget(CTxDB& txdb)
{
    const int nFork = GetRules5205Height();
    if (nFork == PRIVACY_VNEXT_HEIGHT_UNSET || nFork < 1 || !pindexBest ||
        pindexBest->nHeight < nFork)
        return NULL;
    int nKeep = nFork - 1;
    if (txdb.HaveRules5205Marker())
    {
        uint256 hashRecorded;
        // A marker without a tip record predates the record; it is trusted as before.
        if (!txdb.ReadRules5205Tip(hashRecorded))
            return NULL;
        if (hashRecorded == pindexBest->GetBlockHash())
            return NULL;
        const std::map<uint256, CBlockIndex*>::const_iterator it = mapBlockIndex.find(hashRecorded);
        if (it != mapBlockIndex.end() && it->second)
        {
            const CBlockIndex* pRecorded = it->second;
            const int nCommon = std::min(pRecorded->nHeight, pindexBest->nHeight);
            const CBlockIndex* a = pRecorded->GetAncestor(nCommon);
            const CBlockIndex* b = pindexBest->GetAncestor(nCommon);
            while (a && b && a != b)
            {
                a = a->pprev;
                b = b->pprev;
            }
            // Only disconnected since the record: nothing an older binary connected.
            if (b == pindexBest)
                return NULL;
            if (b)
                nKeep = std::max(nKeep, b->nHeight);
        }
    }
    return pindexBest->GetAncestor(nKeep);
}

bool IsRules5205LateUpgradePending(CTxDB& txdb)
{
    return GetRules5205RewindTarget(txdb) != NULL;
}

std::vector<int> GetRules5205RewindSteps(int nTip, int nTarget, int nChunk)
{
    std::vector<int> vSteps;
    if (nChunk < 1)
        nChunk = 1;
    for (int64_t h = (int64_t)nTip - nChunk; h > nTarget; h -= nChunk)
        vSteps.push_back((int)h);
    if (nTip > nTarget)
        vSteps.push_back(nTarget);
    return vSteps;
}

bool ApplyRules5205LateUpgrade(std::string& strError)
{
    strError.clear();
    LOCK(cs_main);
    CTxDB txdb;
    CBlockIndex* pTarget = GetRules5205RewindTarget(txdb);
    if (!pTarget)
        return true;
    const int nFork = GetRules5205Height();
    printf("Late upgrade: tip %d is past the 5.2.0.5 fork %d but was connected by another "
           "binary; rewinding to %d and reconnecting from disk\n",
           pindexBest->nHeight, nFork, pTarget->nHeight);

    // Committed steps bound each rewind; an interrupted run resumes from the remaining tip.
    bool fOK = true;
    {
        // Only the rewind bypasses the guards; the reconnect runs under the normal reorg policy.
        ReorgGuardRepairBypassScope bypass;
        const std::vector<int> vSteps = GetRules5205RewindSteps(
            pindexBest->nHeight, pTarget->nHeight,
            (int)GetArg("-lateupgradestep", RULES5205_REWIND_STEP));
        for (size_t i = 0; fOK && i < vSteps.size(); i++)
        {
            CBlockIndex* pStep = pTarget->nHeight == vSteps[i]
                ? pTarget : pindexBest->GetAncestor(vSteps[i]);
            CBlock block;
            if (!pStep || !block.ReadFromDisk(pStep) || !block.SetBestChain(txdb, pStep))
            {
                strError = "the rewind below the fork failed";
                fOK = false;
                break;
            }
            printf("Late upgrade: rewound to %d (%u of %u)\n", pStep->nHeight,
                   (unsigned int)(i + 1), (unsigned int)vSteps.size());
        }
    }
    if (fOK && !g_finalityTracker.RestoreCommittedStateAfterAbort())
    {
        strError = "finality state could not be reloaded after the rewind";
        fOK = false;
    }
    if (fOK && !ReselectBestValidChain(txdb))
    {
        strError = "reconnecting the chain past the fork failed";
        fOK = false;
    }
    if (!fOK)
        return false;
    if (!txdb.HaveRules5205Marker())
        txdb.WriteRules5205Marker();
    if (pindexBest && pindexBest->nHeight >= nFork)
        txdb.WriteRules5205Tip(pindexBest->GetBlockHash());
    printf("Late upgrade: reconnected to height %d\n", pindexBest ? pindexBest->nHeight : -1);
    return true;
}

// Clear the invalid marks on a block and its descendant subtree, then re-select the best valid chain.
// Nothing changes when the subtree is refused; *pfFlagsCleared tells a caller whether the flags
// were committed when the reselection afterwards fails.
bool ReconsiderBlock(CTxDB& txdb, CBlockIndex* pindex, std::string& strError, bool* pfFlagsCleared)
{
    if (pfFlagsCleared)
        *pfFlagsCleared = false;
    VerifyProofCacheClear();
    ClearPrivacyVNextEffectsCache();
    if (!pindex)
        { strError = "null block index"; return false; }

    std::vector<CBlockIndex*> vChanged;
    CollectFailedSubtree(pindex, false, vChanged);
    if (!SubtreeHasDAGVertices(vChanged, strError))
        return false;
    for (size_t i = 0; i < vChanged.size(); i++)
        vChanged[i]->ClearFailed();

    bool fCommitted = false;
    if (txdb.TxnBegin())
    {
        bool fWritesOK = true;
        for (size_t i = 0; i < vChanged.size(); i++)
        {
            fWritesOK = txdb.WriteBlockIndex(CDiskBlockIndex(vChanged[i])) && fWritesOK;
            txdb.EraseBlockFailReason(vChanged[i]->GetBlockHash());
        }
        if (fWritesOK)
            fCommitted = txdb.TxnCommit();
        else
            txdb.TxnAbort();
    }
    if (!fCommitted)
        { strError = "could not persist the cleared marks"; return false; }
    if (pfFlagsCleared)
        *pfFlagsCleared = true;

    if (!ReselectBestValidChain(txdb))
        { strError = "reselection of best valid chain failed"; return false; }
    return true;
}

// Blocks refused transiently (local read or resource condition). A retry reuses the
// on-disk position, and repeated refusals back off.
struct CTransientRefusal
{
    unsigned int nFile;
    unsigned int nBlockPos;
    int nAttempts;
    int64_t nLast;
};
static std::map<uint256, CTransientRefusal> mapTransientRefusals; // cs_main
static const int TRANSIENT_REFUSAL_LOUD_AT = 8;

static bool IsTransientlyHeld(const uint256& hash)
{
    std::map<uint256, CTransientRefusal>::const_iterator it = mapTransientRefusals.find(hash);
    if (it == mapTransientRefusals.end() || it->second.nAttempts < 2)
        return false;
    const int64_t nHold = std::min<int64_t>(600, (int64_t)1 << std::min(it->second.nAttempts, 10));
    return GetTime() - it->second.nLast < nHold;
}

static void NoteTransientRefusal(const uint256& hash, unsigned int nFile, unsigned int nBlockPos)
{
    if (mapTransientRefusals.size() > 5000)
    {
        const int64_t nCutoff = GetTime() - 3600;
        for (std::map<uint256, CTransientRefusal>::iterator it = mapTransientRefusals.begin();
             it != mapTransientRefusals.end();)
        {
            if (it->second.nLast < nCutoff)
                mapTransientRefusals.erase(it++);
            else
                ++it;
        }
    }
    CTransientRefusal& r = mapTransientRefusals[hash];
    r.nFile = nFile;
    r.nBlockPos = nBlockPos;
    r.nAttempts++;
    r.nLast = GetTime();
    if (r.nAttempts == TRANSIENT_REFUSAL_LOUD_AT)
        printf("AddToBlockIndex() : %s has been refused transiently %d times (last: %s); this "
               "node's local state may need repair, retries are backing off\n",
               hash.ToString().substr(0,20).c_str(), r.nAttempts, GetLastErrorString().c_str());
}

bool CBlock::AddToBlockIndex(unsigned int nFile, unsigned int nBlockPos, const uint256& hashProof)
{
    BLOCK_PHASE(BP_ADDINDEX);
    int64_t nAddStart = GetTimeMillis();
    int64_t nDAGInitMs = 0;
    int64_t nDAGColorMs = 0;
    int64_t nDAGWriteMs = 0;

    // Check for duplicate
    uint256 hash = GetHash();
    if (mapBlockIndex.count(hash))
        return error("AddToBlockIndex() : %s already exists", hash.ToString().substr(0,20).c_str());

    // Construct new block index object; owned here until mapBlockIndex takes it.
    std::unique_ptr<CBlockIndex> indexOwner(new CBlockIndex(nFile, nBlockPos, *this));
    CBlockIndex* pindexNew = indexOwner.get();
    if (!pindexNew)
        return error("AddToBlockIndex() : new CBlockIndex failed");
    pindexNew->phashBlock = &hash;
    map<uint256, CBlockIndex*>::iterator miPrev = mapBlockIndex.find(hashPrevBlock);
    if (miPrev != mapBlockIndex.end())
    {
        pindexNew->pprev = (*miPrev).second;
        if (pindexNew->pprev->nHeight < 0)
            return error("AddToBlockIndex() : pprev has invalid height %d", pindexNew->pprev->nHeight);
        pindexNew->nHeight = pindexNew->pprev->nHeight + 1;
    }

    if (pindexNew->nHeight >= FORK_HEIGHT_DAG && pindexNew->IsProofOfStake())
        return error("AddToBlockIndex() : proof-of-stake block at post-DAG height %d", pindexNew->nHeight);

    // ppcoin: compute chain trust score
    pindexNew->nChainTrust = GetIndexOnlyChainTrust(pindexNew);

    // ppcoin: compute stake entropy bit for stake modifier
    if (!pindexNew->SetStakeEntropyBit(GetStakeEntropyBit()))
        return error("AddToBlockIndex() : SetStakeEntropyBit() failed");

    // Record proof hash value
    pindexNew->hashProof = hashProof;

    // ppcoin: compute stake modifier
    uint64_t nStakeModifier = 0;
    bool fGeneratedStakeModifier = false;
    if (!ComputeNextStakeModifier(pindexNew->pprev, nStakeModifier, fGeneratedStakeModifier))
        return error("AddToBlockIndex() : ComputeNextStakeModifier() failed");
    pindexNew->SetStakeModifier(nStakeModifier, fGeneratedStakeModifier);
    pindexNew->nStakeModifierChecksum = GetStakeModifierChecksum(pindexNew);
    if (!CheckStakeModifierCheckpoints(pindexNew->nHeight, pindexNew->nStakeModifierChecksum))
        return error("AddToBlockIndex() : Rejected by stake modifier checkpoint height=%d, modifier=0x%016" PRIx64, pindexNew->nHeight, nStakeModifier);

    // Add to mapBlockIndex, which owns it from here; the index lives as long as the
    // process, so this is the hand-off, not a transfer to another owner.
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.insert(make_pair(hash, pindexNew)).first;
    indexOwner.release();
    if (pindexNew->IsProofOfStake())
        setStakeSeen.insert(make_pair(pindexNew->prevoutStake, pindexNew->nStakeTime));
    pindexNew->phashBlock = &((*mi).first);
    pindexNew->BuildSkip();
    BlockIndexLeavesInsert(pindexNew);

    // Persistence waits for DAG init and score selection, so the index commits with its DAG
    // records (here for a side block, in SetBestChain's batch for a best-block candidate).
    CTxDB txdb;
    bool fDAGDataInitialized = false;
    bool fBlockIndexPersisted = false;
    // Whether this block is attempted as the new tip. A heavier index forking below the
    // finality anchor is kept as a side block, never flagged or erased.
    bool fAttemptBestChain = false;
    int nSwitchAsOfEpoch = 0;
    const auto EvaluateBestChainSwitch = [&]() {
        fAttemptBestChain = BeatsBestTip(pindexNew);
        if (!fAttemptBestChain || hashPrevBlock == hashBestChain)
            return true;
        if (!AllowReorgByPolicy(pindexBest, pindexNew))
        {
            fAttemptBestChain = false;
            return true;
        }
        int nForkHeight = 0, nFinalCur = 0, nFinalLatch = 0, nAsOfEpoch = 0;
        const ReorgFinalityVerdict switchVerdict = BestChainSwitchVerdict(
            pindexNew, nForkHeight, nFinalCur, nFinalLatch, nAsOfEpoch);
        if (switchVerdict == REORG_FINALITY_STATE_MISSING)
        {
            nSwitchAsOfEpoch = nAsOfEpoch;
            return false;
        }
        if (switchVerdict != REORG_FINALITY_ALLOW)
        {
            fAttemptBestChain = false;
            printf("AddToBlockIndex() : %s at height %d outweighs the tip but does not carry "
                   "the block finalized at height %d (fork point %d, latch anchor %d, %s); "
                   "kept as a side block\n",
                   hash.ToString().substr(0,20).c_str(), pindexNew->nHeight, nFinalCur,
                   nForkHeight, nFinalLatch,
                   switchVerdict == REORG_FINALITY_REJECT_PERMANENT ? "permanent" : "retryable");
        }
        return true;
    };
    bool fResolvedLateDAGChildren = false;
    std::vector<uint256> vDAGParents;

    const auto CleanupUncommittedIndex = [&]() {
        if (fDAGDataInitialized)
            g_dagManager.RemoveBlockDAGData(hash);
        BlockIndexLeavesErase(pindexNew);
        mapBlockIndex.erase(hash);
        if (pindexNew->IsProofOfStake())
            setStakeSeen.erase(make_pair(pindexNew->prevoutStake,
                                         pindexNew->nStakeTime));
        delete pindexNew;
    };

    // Cache the millisecond offset AcceptBlock validated through the same reader; below
    // the gate it stays 0.
    if (pindexNew->nHeight >= FORK_HEIGHT_MS_TIMESTAMP)
    {
        std::vector<CScript> vMsScripts;
        for (std::vector<CTxOut>::const_iterator it = vtx[0].vout.begin();
             it != vtx[0].vout.end(); ++it)
            vMsScripts.push_back(it->scriptPubKey);
        uint16_t nMs = 0;
        std::string strMsError;
        if (!ExtractCanonicalMsTimestampCommitment(vMsScripts, nMs, strMsError))
        {
            CleanupUncommittedIndex();
            return error("AddToBlockIndex() : %s", strMsError.c_str());
        }
        pindexNew->nTimeMs = nMs;
    }

    // Initialize DAG data for post-fork blocks
    if (pindexNew->nHeight >= FORK_HEIGHT_DAG && pindexNew->IsProofOfWork())
    {
        // Read the commitment with the decoder this height selects, the same one AcceptBlock
        // validated with.
        std::vector<CScript> vScripts;
        for (std::vector<CTxOut>::const_iterator it = vtx[0].vout.begin();
             it != vtx[0].vout.end(); ++it)
            vScripts.push_back(it->scriptPubKey);
        std::string strDAGError;
        if (!ReadDAGParentCommitmentAtHeight(vScripts, pindexNew->nHeight,
                                             vDAGParents, strDAGError))
        {
            CleanupUncommittedIndex();
            return error("AddToBlockIndex() : %s", strDAGError.c_str());
        }
        else
        {
            int64_t nDAGTimer = GetTimeMillis();
            {
            BLOCK_PHASE(BP_DAG_INIT);
            if (!g_dagManager.InitBlockDAGData(pindexNew, vDAGParents))
            {
                CleanupUncommittedIndex();
                return error("AddToBlockIndex() : InitBlockDAGData failed");
            }
            fDAGDataInitialized = true;
            {
                CBlockDAGData initializedData;
                fResolvedLateDAGChildren =
                    g_dagManager.GetDAGData(hash, initializedData) &&
                    !initializedData.vDAGChildren.empty();
            }
            }
            nDAGInitMs = GetTimeMillis() - nDAGTimer;

            nDAGTimer = GetTimeMillis();
            {
            BLOCK_PHASE(BP_DAG_COLOR);
            if (pindexNew->nHeight >= FORK_HEIGHT_DAGKNIGHT)
            {
                if (!g_dagManager.ColorBlockDAGKnight(pindexNew))
                {
                    CleanupUncommittedIndex();
                    return error("AddToBlockIndex() : anchor-pure DAGKNIGHT coloring failed");
                }
            }
            else
                g_dagManager.ColorBlock(pindexNew);
            }
            nDAGColorMs = GetTimeMillis() - nDAGTimer;
            DAGKnightShadowOnBlock(hash, pindexNew->nHeight, vDAGParents);

            // Use DAG score for best-chain comparison
            uint256 nDAGScore = g_dagManager.ComputeDAGScore(pindexNew);
            pindexNew->nChainTrust = nDAGScore;
            if (fResolvedLateDAGChildren &&
                pindexNew->nHeight >= FORK_HEIGHT_EPOCH_STATE_V3)
            {
                {
                    BLOCK_PHASE(BP_DAG_ORDER);
                    // Post-fork records are final: only pre-fork vertices are recoloured.
                    const std::vector<uint256> vRecolour =
                        g_dagManager.DropPreForkRecordsAbove(pindexNew->nHeight - 1);
                    if (!g_dagManager.RebuildDAGOrderIncremental(pindexNew->nHeight - 1))
                    {
                        CleanupUncommittedIndex();
                        return error("AddToBlockIndex() : late-child DAG rebuild failed on the best chain");
                    }
                    if (!vRecolour.empty())
                    {
                        CTxDB txdbRecolour;
                        bool fOK = txdbRecolour.TxnBegin();
                        for (size_t i = 0; fOK && i < vRecolour.size(); ++i)
                            if (vRecolour[i] != hash && g_dagManager.HasDAGData(vRecolour[i]))
                                fOK = g_dagManager.WriteDAGLinks(txdbRecolour, vRecolour[i]);
                        if (fOK)
                            fOK = txdbRecolour.TxnCommit();
                        else
                            txdbRecolour.TxnAbort();
                        if (!fOK)
                        {
                            CleanupUncommittedIndex();
                            return error("AddToBlockIndex() : late-child record write failed");
                        }
                    }
                }
                pindexNew->nChainTrust = g_dagManager.ComputeDAGScore(pindexNew);
            }

            if (!EvaluateBestChainSwitch())
            {
                CleanupUncommittedIndex();
                return error("AddToBlockIndex() : missing deterministic finalized-height state "
                             "for epoch %d; resync required", nSwitchAsOfEpoch);
            }

            // Remove DAG sibling txs from mempool
            std::set<uint256> siblings = g_dagManager.GetDAGSiblingBlocks(hash);
            for (const uint256& hashSibling : siblings)
                mempool.RemoveDAGConflicts(hashSibling);

            // Epoch state computation and pruning at epoch boundaries
            if (pindexNew->nHeight > 0)
            {
                // Epochs predating V2 keep AddToBlockIndex timing; V2-range epochs are staged by
                // SetBestChainInner/Reorganize inside the best-chain transaction.
                int nCompletedEpoch = -1;
                if (V2CompatEpochBuildsAtIndexCrossing(pindexNew->nHeight, nCompletedEpoch))
                {
                    int nEpochStart = GetEpochBoundaryHeight(nCompletedEpoch, pindexNew->nHeight);
                    int nEpochEnd = GetEpochBoundaryHeight(nCompletedEpoch + 1, pindexNew->nHeight) - 1;
                    int nEpochInterval = (nEpochEnd >= nEpochStart) ? (nEpochEnd - nEpochStart + 1) : GetEpochInterval(nEpochStart);

                    bool fEpochV2 =
                        (pindexNew->nHeight >= FORK_HEIGHT_EPOCH_STATE_V2);
                    if (!fEpochV2 ||
                        (hashPrevBlock == hashBestChain && fAttemptBestChain))
                    {
                        const CBlockIndex* pV2Anchor = fEpochV2 ? pindexNew : NULL;
                        if (!g_dagManager.ComputeEpochState(
                                nCompletedEpoch, nEpochInterval, pV2Anchor))
                        {
                            CleanupUncommittedIndex();
                            return error("AddToBlockIndex() : V2 epoch %d build failed",
                                         nCompletedEpoch);
                        }

                        CTxDB txdbEpoch;
                        if (!txdbEpoch.TxnBegin())
                        {
                            CleanupUncommittedIndex();
                            return error("AddToBlockIndex() : V2 epoch TxnBegin failed");
                        }
                        if (!g_dagManager.WriteEpochState(txdbEpoch, nCompletedEpoch) ||
                            (fEpochV2 &&
                             !txdbEpoch.WriteEpochStateSchema(EPOCHSTATE_SCHEMA_V2)))
                        {
                            txdbEpoch.TxnAbort();
                            CleanupUncommittedIndex();
                            return error("AddToBlockIndex() : V2 epoch state/schema write failed");
                        }
                        if (!txdbEpoch.TxnCommit())
                        {
                            CleanupUncommittedIndex();
                            return error("AddToBlockIndex() : V2 epoch TxnCommit failed");
                        }
                    }
                }

                // Cache the deterministic finalized height as of this block. The
                // consensus source for anchoring is GetDeterministicFinalizedHeight();
                // this per-index value mirrors it for RPC/observability and reorg-safe
                // pprev lookups.
                const int nAsOfEpoch = GetEpochForHeight(pindexNew->nHeight) - 1;
                if (pindexNew->nHeight >= FORK_HEIGHT_EPOCH_STATE_V3)
                {
                    // The activation block's migration base is staged inside
                    // SetBestChainInner/Reorganize and is not globally visible yet.
                    if (pindexNew->nHeight == FORK_HEIGHT_EPOCH_STATE_V3)
                        pindexNew->nFinalizedHeight = 0;
                    else if (!g_dagManager.TryGetDeterministicFinalizedHeight(
                                 nAsOfEpoch, pindexNew->nFinalizedHeight))
                    {
                        if (fAttemptBestChain)
                        {
                            CleanupUncommittedIndex();
                            return error("AddToBlockIndex() : missing deterministic finalized-height "
                                         "state for epoch %d; resync required", nAsOfEpoch);
                        }
                        pindexNew->nFinalizedHeight = 0;
                    }
                }
                else
                    pindexNew->nFinalizedHeight =
                        g_dagManager.GetDeterministicFinalizedHeight(nAsOfEpoch);
            }
        }
    }

    LOCK(cs_main);

    if (!fDAGDataInitialized && !EvaluateBestChainSwitch())
    {
        CleanupUncommittedIndex();
        return error("AddToBlockIndex() : missing deterministic finalized-height state for "
                     "epoch %d; resync required", nSwitchAsOfEpoch);
    }

    const auto PersistSideDAGBlock = [&]() {
        // A side branch must survive restart immediately, but its index and
        // DAG graph are one invariant and therefore one transaction.
        const int64_t nDAGTimer = GetTimeMillis();
        BLOCK_PHASE(BP_DAG_WRITE);
        CTxDB txdbDAG;
        if (!txdbDAG.TxnBegin())
        {
            CleanupUncommittedIndex();
            return error("AddToBlockIndex() : side-index/DAG TxnBegin failed");
        }
        if (!txdbDAG.WriteBlockIndex(CDiskBlockIndex(pindexNew)) ||
            !g_dagManager.WriteDAGLinks(txdbDAG, hash))
        {
            txdbDAG.TxnAbort();
            CleanupUncommittedIndex();
            return error("AddToBlockIndex() : side-index/DAG write failed");
        }
        for (std::vector<uint256>::const_iterator it = vDAGParents.begin();
             it != vDAGParents.end(); ++it)
        {
            if (g_dagManager.HasDAGData(*it) &&
                !g_dagManager.WriteDAGLinks(txdbDAG, *it))
            {
                txdbDAG.TxnAbort();
                CleanupUncommittedIndex();
                return error("AddToBlockIndex() : parent DAG link write failed");
            }
        }
        if (!txdbDAG.TxnCommit())
        {
            CleanupUncommittedIndex();
            return error("AddToBlockIndex() : side-index/DAG TxnCommit failed");
        }
        fBlockIndexPersisted = true;
        nDAGWriteMs = GetTimeMillis() - nDAGTimer;
        return true;
    };

    if (fDAGDataInitialized && !fAttemptBestChain)
    {
        if (!PersistSideDAGBlock())
            return false;
    }
    else if (!fDAGDataInitialized)
    {
        // Preserve the legacy pre-DAG persistence timing.  Best-candidate DAG
        // blocks intentionally fall through so ConnectBlock, DAG links and the
        // best-chain pointer share SetBestChain's transaction.
        CTxDB txdbIndex;
        if (!txdbIndex.TxnBegin())
        {
            CleanupUncommittedIndex();
            return error("AddToBlockIndex() : block-index TxnBegin failed");
        }
        if (!txdbIndex.WriteBlockIndex(CDiskBlockIndex(pindexNew)))
        {
            txdbIndex.TxnAbort();
            CleanupUncommittedIndex();
            return error("AddToBlockIndex() : WriteBlockIndex failed");
        }
        if (!txdbIndex.TxnCommit())
        {
            CleanupUncommittedIndex();
            return error("AddToBlockIndex() : block-index TxnCommit failed");
        }
        fBlockIndexPersisted = true;
    }

    // New best
    if (fAttemptBestChain)
    {
        bool fPermanentInvalid = false;
        CBlockFailReason failReason;
        bool fPolicyRefused = false;
        if (!SetBestChain(txdb, pindexNew, &fPermanentInvalid, &failReason, &fPolicyRefused) &&
            !fPolicyRefused)
        {
            if (fPermanentInvalid)
            {
                // Permanent consensus invalidity: KEEP the index in mapBlockIndex flagged failed --
                // deleting it flips AlreadyHave() back to "don't have it" so the block is re-inv'd,
                // re-downloaded and re-validated forever (the stuck-node re-request loop). The index was
                // possibly persisted WITHOUT the failed bit, so re-write it WITH the bit so the mark
                // survives restart. Do NOT erase setStakeSeen (retain duplicate-stake detection); leave
                // the index in mapBlockIndex (AlreadyHave stays true; children are rejected in AcceptBlock).
                pindexNew->SetFailedValid();
                CTxDB txdbFail;
                bool fFailedIndexCommitted = false;
                if (txdbFail.TxnBegin())
                {
                    bool fWritesOK =
                        txdbFail.WriteBlockIndex(CDiskBlockIndex(pindexNew)) &&
                        txdbFail.WriteBlockFailReason(hash, failReason);
                    if (fDAGDataInitialized)
                    {
                        fWritesOK = g_dagManager.WriteDAGLinks(txdbFail, hash) && fWritesOK;
                        for (std::vector<uint256>::const_iterator it = vDAGParents.begin();
                             it != vDAGParents.end(); ++it)
                            if (g_dagManager.HasDAGData(*it))
                                fWritesOK = g_dagManager.WriteDAGLinks(txdbFail, *it) &&
                                            fWritesOK;
                    }
                    if (fWritesOK)
                        fFailedIndexCommitted = txdbFail.TxnCommit();
                    else
                        txdbFail.TxnAbort();
                }
                if (!fFailedIndexCommitted)
                {
                    printf("AddToBlockIndex() : FATAL could not persist the permanent-invalid "
                           "index/DAG vertex for %s; shutting down\n",
                           hash.ToString().substr(0,20).c_str());
                    StartShutdown();
                }
                return false;
            }

            // Transient (DB / resource) failure: preserve the original delete-based retry path so a later
            // attempt can re-accept the block cleanly (A1 / resource recovery). The block's bytes stay
            // where they are; the next attempt reuses them and backs off after repeated refusals.
            NoteTransientRefusal(hash, nFile, nBlockPos);
            if (fDAGDataInitialized)
                g_dagManager.RemoveBlockDAGData(hash);

            if (fBlockIndexPersisted)
            {
                CTxDB txdbIndexClean;
                if (!txdbIndexClean.EraseBlockIndex(hash))
                {
                    printf("AddToBlockIndex() : FATAL could not erase transient block index %s; "
                           "shutting down\n", hash.ToString().substr(0,20).c_str());
                    StartShutdown();
                }
            }
            BlockIndexLeavesErase(pindexNew);
            mapBlockIndex.erase(hash);
            if (pindexNew->IsProofOfStake())
                setStakeSeen.erase(make_pair(pindexNew->prevoutStake, pindexNew->nStakeTime));
            delete pindexNew;
            return false;
        }
        // A changed sync exemption may defer selection at the final check.
        if (fPolicyRefused && fDAGDataInitialized && !fBlockIndexPersisted &&
            !PersistSideDAGBlock())
            return false;
    }

    // A late merge parent repairs its children's V3 scores; re-run selection now so arrival
    // order and restart converge on the same tip.
    if (fResolvedLateDAGChildren && pindexNew->nHeight >= FORK_HEIGHT_EPOCH_STATE_V3)
    {
        CBlockIndex* pLateBest = g_dagManager.SelectBestDAGTip();
        bool fLateSwitchable = pLateBest && pLateBest != pindexBest &&
                               !pLateBest->IsInvalid() &&
                               BeatsBestTip(pLateBest);
        if (fLateSwitchable)
            fLateSwitchable = AllowReorgByPolicy(pindexBest, pLateBest);
        if (fLateSwitchable)
        {
            // Same decision as above: a late best tip this node may not follow is left
            // where it is, never flagged for the verdict.
            int nForkHeight = 0, nFinalCur = 0, nFinalLatch = 0, nAsOfEpoch = 0;
            const ReorgFinalityVerdict lateVerdict = BestChainSwitchVerdict(
                pLateBest, nForkHeight, nFinalCur, nFinalLatch, nAsOfEpoch);
            if (lateVerdict != REORG_FINALITY_ALLOW)
            {
                fLateSwitchable = false;
                printf("AddToBlockIndex() : late best tip %s at height %d is not switchable "
                       "(fork %d, finalized %d, latch %d, %s); staying on the current tip\n",
                       pLateBest->GetBlockHash().ToString().substr(0,20).c_str(),
                       pLateBest->nHeight, nForkHeight, nFinalCur, nFinalLatch,
                       lateVerdict == REORG_FINALITY_STATE_MISSING ? "finalized-height state missing"
                       : lateVerdict == REORG_FINALITY_REJECT_PERMANENT ? "permanent" : "retryable");
            }
        }
        if (fLateSwitchable)
        {
            CBlock lateBestBlock;
            bool fLatePermanentInvalid = false;
            bool fLatePolicyRefused = false;
            CBlockFailReason lateFailReason;
            if (!lateBestBlock.ReadFromDisk(pLateBest) ||
                !lateBestBlock.SetBestChain(txdb, pLateBest, &fLatePermanentInvalid,
                                            &lateFailReason, &fLatePolicyRefused))
            {
                if (fLatePermanentInvalid)
                {
                    const uint256 hashLate = pLateBest->GetBlockHash();
                    // Vertex and parent links were persisted by the side-block commit;
                    // only the flag changes.
                    pLateBest->SetFailedValid();
                    CTxDB txdbLateFail;
                    bool fLateFailureCommitted = false;
                    if (txdbLateFail.TxnBegin())
                    {
                        bool fWritesOK =
                            txdbLateFail.WriteBlockIndex(CDiskBlockIndex(pLateBest)) &&
                            txdbLateFail.WriteBlockFailReason(hashLate, lateFailReason);
                        if (fWritesOK)
                            fLateFailureCommitted = txdbLateFail.TxnCommit();
                        else
                            txdbLateFail.TxnAbort();
                    }
                    if (!fLateFailureCommitted)
                    {
                        printf("AddToBlockIndex() : FATAL could not persist late-parent "
                               "invalid-index/DAG cleanup for %s; shutting down\n",
                               hashLate.ToString().substr(0,20).c_str());
                        StartShutdown();
                    }
                }
                else if (!fLatePolicyRefused)
                    printf("AddToBlockIndex() : late-parent best-tip reselection deferred after "
                           "transient read/DB failure\n");
            }
        }
    }

    // Pruning keeps hostile DAG growth bounded under V3; it runs only after a successful
    // boundary crossing.
    if (pindexNew == pindexBest && pindexNew->nHeight > 0 &&
        GetEpochForHeight(pindexNew->nHeight) >
            GetEpochForHeight(pindexNew->nHeight - 1))
    {
        CTxDB txdbPrune;
        if (!g_dagManager.PruneDAGData(txdbPrune, pindexNew->nHeight))
        {
            printf("AddToBlockIndex() : FATAL DAG prune persistence failed at height %d; "
                   "shutting down to avoid unbounded DAG growth\n", pindexNew->nHeight);
            StartShutdown();
        }
    }

    if (pindexNew == pindexBest)
    {
        // Notify UI to display prev block's coinbase if it was ours
        static uint256 hashPrevBestCoinBase;
        UpdatedTransaction(hashPrevBestCoinBase);
        hashPrevBestCoinBase = vtx[0].GetHash();
    }

    {
        static int64_t nLastNotifyTime = 0;
        static int nLastNotifyHeight = 0;
        int64_t nNow = GetTimeMillis();
        int nHeight = pindexNew->nHeight;
        bool fNotify = !IsInitialBlockDownload()
                       || (nNow - nLastNotifyTime > 2000)   // at least every 2 seconds
                       || (nHeight - nLastNotifyHeight >= 500); // or every 500 blocks
        if (fNotify)
        {
            uiInterface.NotifyBlocksChanged(nHeight, GetNumBlocksOfPeers());
            nLastNotifyTime = nNow;
            nLastNotifyHeight = nHeight;
        }
    }

    if (fDebug && GetBoolArg("-showtimers", false))
        printf("AddToBlockIndex: height=%d total=%" PRId64"ms dag_init=%" PRId64"ms dag_color=%" PRId64"ms dag_write=%" PRId64"ms\n",
               pindexNew->nHeight, GetTimeMillis() - nAddStart, nDAGInitMs, nDAGColorMs, nDAGWriteMs);

    return true;
}




namespace
{
CCriticalSection cs_checkedTxBlocks;
std::set<uint256> setCheckedTxBlocks;
const size_t MAX_CHECKED_TX_BLOCKS = 4096;
}

bool CheckedTxBlockSeen(const uint256& hash)
{
    LOCK(cs_checkedTxBlocks);
    return setCheckedTxBlocks.count(hash) != 0;
}

void RecordCheckedTxBlock(const uint256& hash)
{
    LOCK(cs_checkedTxBlocks);
    if (setCheckedTxBlocks.size() >= MAX_CHECKED_TX_BLOCKS)
        setCheckedTxBlocks.clear();
    setCheckedTxBlocks.insert(hash);
}

bool CBlock::CheckLegacyPoSShape(bool fCheckSig) const
{
    // Caller guarantees vtx[0] is a coinbase.
    // Coinbase output should be empty if proof-of-stake block
    // Post-DAG: allow additional zero-value OP_RETURN outputs for DAG parent commitment
    if (!vtx[0].vout[0].IsEmpty())
        return DoS(100, error("CheckBlock() : coinbase vout[0] not empty for proof-of-stake block"));
    // Cap extra outputs (1 empty + up to 2 OP_RETURN for DAG/data)
    if (vtx[0].vout.size() > 3)
        return DoS(100, error("CheckBlock() : too many coinbase outputs (%d) for proof-of-stake block", (int)vtx[0].vout.size()));
    if (vtx[0].vout.size() > 1)
    {
        for (unsigned int i = 1; i < vtx[0].vout.size(); i++)
        {
            if (vtx[0].vout[i].nValue != 0)
                return DoS(100, error("CheckBlock() : non-zero coinbase output[%d] in proof-of-stake block", i));
            // Must be OP_RETURN (DAG commitment or similar data-carrying output)
            if (vtx[0].vout[i].scriptPubKey.size() < 1 || vtx[0].vout[i].scriptPubKey[0] != OP_RETURN)
                return DoS(100, error("CheckBlock() : non-OP_RETURN extra coinbase output[%d] in proof-of-stake block", i));
        }
    }

    // Second transaction must be coinstake, the rest must not be
    if (vtx.size() < 2 || !vtx[1].IsCoinStake())
        return DoS(100, error("CheckBlock() : second tx is not coinstake"));

    // Check coinstake timestamp
    if (!CheckCoinStakeTimestamp(GetBlockTime(), (int64_t)vtx[1].nTime))
        return DoS(50, error("CheckBlock() : coinstake timestamp violation nTimeBlock=%" PRId64" nTimeTx=%u", GetBlockTime(), vtx[1].nTime));

    // Check proof-of-stake block signature
    if (fCheckSig && !CheckBlockSignature())
        return DoS(100, error("CheckBlock() : bad proof-of-stake block signature"));
    return true;
}

bool CBlock::CheckBlock(bool fCheckPOW, bool fCheckMerkleRoot, bool fCheckSig) const
{
    BLOCK_PHASE(BP_CHECKBLOCK);
    // These are checks that are independent of context
    // that can be verified before saving an orphan block.

    // Size limits (ceiling as sanity check; height-aware limit enforced in AcceptBlock)
    if (vtx.empty() || vtx.size() > ADAPTIVE_BLOCK_CEILING || ::GetSerializeSize(*this, SER_NETWORK, PROTOCOL_VERSION) > ADAPTIVE_BLOCK_CEILING)
        return DoS(100, error("CheckBlock() : size limits failed"));

    // Check proof of work matches claimed amount
    if (fCheckPOW && IsProofOfWork())
    {
        BLOCK_PHASE(BP_POW);
        if (!CheckProofOfWork(GetPoWHash(), nBits))
            return DoS(50, error("CheckBlock() : proof of work failed"));
    }

    // Check timestamp
    int64_t nMaxFuture = FutureDrift(GetAdjustedTime());
    {
        // An unknown parent is judged at the local tip, so an orphan cannot dodge the limit.
        std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hashPrevBlock);
        const int nNextHeight = (mi != mapBlockIndex.end() && mi->second) ? mi->second->nHeight + 1
                                                                          : nBestHeight + 1;
        if (IsMergesetActiveAtHeight(nNextHeight))
            nMaxFuture = GetAdjustedTime() + MERGESET_MAX_FUTURE_DRIFT;
    }
    if (GetBlockTime() > nMaxFuture)
        return error("CheckBlock() : block timestamp too far in the future");

    // First transaction must be coinbase, the rest must not be
    if (vtx.empty() || !vtx[0].IsCoinBase())
        return DoS(100, error("CheckBlock() : first tx is not coinbase"));
    for (unsigned int i = 1; i < vtx.size(); i++)
        if (vtx[i].IsCoinBase())
            return DoS(100, error("CheckBlock() : more than one coinbase"));

    // Check coinbase timestamp
    if (GetBlockTime() > FutureDrift((int64_t)vtx[0].nTime))
        return DoS(50, error("CheckBlock() : coinbase timestamp is too early"));

    // A coinstake may only ever appear as vtx[1] (which is what makes the block
    // proof-of-stake). This scan must NOT be gated on IsProofOfStake(): a
    // coinstake-shaped tx at index >= 2 of a proof-of-WORK block would otherwise
    // skip every coinstake validation path while still claiming the coinstake
    // exemptions in ConnectInputs (value conservation, shielded value balance,
    // nullifier binding) — i.e. the supply could increase beyond the subsidy.
    // NullStake-shaped coinstakes are rejected at any height (none exist in valid
    // history outside vtx[1]); the classic shape is additionally height-gated in
    // AcceptBlock/ConnectBlock.
    for (unsigned int i = 2; i < vtx.size(); i++)
    {
        if (!vtx[i].IsCoinStake())
            continue;
        if (vtx[i].nVersion == SHIELDED_TX_VERSION_NULLSTAKE ||
            vtx[i].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_V2 ||
            vtx[i].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_COLD)
            return DoS(100, error("CheckBlock() : NullStake coinstake at tx index %u (only vtx[1] of a proof-of-stake block may be a coinstake)", i));
        if (IsProofOfStake())
            return DoS(100, error("CheckBlock() : more than one coinstake"));
    }

    if (IsProofOfStake() && !CheckLegacyPoSShape(fCheckSig))
        return false;

    // Warm payload verdicts concurrently before the serial loop. This is the first cold
    // verification of a block's proofs; later passes hit the cache. Only successes are
    // cached, so verdicts are unchanged.
    {
        std::vector<std::pair<uint32_t, const std::vector<unsigned char>*> > vWarm;
        vWarm.reserve(vtx.size());
        for (const CTransaction& tx : vtx)
        {
            if (tx.IsPrivacyVNext() && tx.privacyVNext.IsPresent())
                vWarm.push_back(std::make_pair(
                    static_cast<uint32_t>(tx.nVersion), &tx.privacyVNext.vchPayload));
        }
        if (vWarm.size() > 1)
        {
            BLOCK_PHASE(BP_CHECKTX_VNEXT);
            WarmPrivacyVNextEffectsCache(vWarm, (int)GetArg("-parverify", 0));
        }
    }

    // Check transactions. Plain txs of a block that already passed with a checked merkle root
    // skip the context-free re-run; the merkle check below still binds the bytes.
    const uint256 hashBlock = GetHash();
    const bool fTxChecked = fCheckMerkleRoot && CheckedTxBlockSeen(hashBlock);
    {
    BLOCK_PHASE(BP_CHECKTX);
    for (const CTransaction& tx : vtx)
    {
        if (fTxChecked && !tx.IsPrivacyVNext() && !tx.IsShielded())
        {
            if (GetBlockTime() < (int64_t)tx.nTime)
                return DoS(50, error("CheckBlock() : block timestamp earlier than transaction timestamp"));
            continue;
        }
        if (!tx.CheckTransaction())
            return DoS(tx.nDoS, error("CheckBlock() : CheckTransaction failed"));

        // ppcoin: check transaction timestamp
        if (GetBlockTime() < (int64_t)tx.nTime)
            return DoS(50, error("CheckBlock() : block timestamp earlier than transaction timestamp"));
    }
    }

    // Check for duplicate txids. This is caught by ConnectInputs(),
    // but catching it earlier avoids a potential DoS attack:
    set<uint256> uniqueTx;
    for (const CTransaction& tx : vtx)
    {
        uniqueTx.insert(tx.GetHash());
    }
    if (uniqueTx.size() != vtx.size())
        return DoS(100, error("CheckBlock() : duplicate transaction"));

    unsigned int nSigOps = 0;
    for (const CTransaction& tx : vtx)
    {
        nSigOps += tx.GetLegacySigOpCount();
    }
    if (nSigOps > MAX_BLOCK_SIGOPS_ADAPTIVE)
        return DoS(100, error("CheckBlock() : out-of-bounds SigOpCount"));

    // Check merkle root
    if (fCheckMerkleRoot)
    {
        BLOCK_PHASE(BP_MERKLE);
        if (hashMerkleRoot != BuildMerkleTree())
            return DoS(100, error("CheckBlock() : hashMerkleRoot mismatch"));
        RecordCheckedTxBlock(hashBlock);
    }

    return true;
}

bool CBlock::AcceptBlock()
{
    AssertLockHeld(cs_main);
    BLOCK_PHASE(BP_ACCEPTBLOCK);
    int64_t nAcceptStart = GetTimeMillis();

    if (nVersion > CURRENT_VERSION)
        return DoS(100, error("AcceptBlock() : reject unknown block version %d", nVersion));

    // Check for duplicate
    uint256 hash = GetHash();
    if (mapBlockIndex.count(hash))
        return error("AcceptBlock() : block already in mapBlockIndex");

    // Get prev block index
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashPrevBlock);
    if (mi == mapBlockIndex.end())
        return DoS(10, error("AcceptBlock() : prev block not found"));
    CBlockIndex* pindexPrev = (*mi).second;
    // Reject any block that builds on a permanently-invalid parent. Previously a connect-failed block was
    // DELETED, so a child's prev was "not found" and the child orphaned. Now the failed parent stays in
    // mapBlockIndex (to stop the re-request loop / support invalidateblock), so a child would find its
    // prev -- guard here or a peer could re-feed the invalidated chain and re-connect on top of it.
    if (pindexPrev->IsInvalid()) // node-local flag: the relayer is not scored
        return error("AcceptBlock() : prev block %s is marked failed/invalid",
                     hashPrevBlock.ToString().substr(0,20).c_str());
    int nHeight = pindexPrev->nHeight+1;

    if (nHeight >= FORK_HEIGHT_DAG && IsProofOfStake())
        return DoS(100, error("AcceptBlock() : proof-of-stake blocks are not allowed after DAG fork height %d", FORK_HEIGHT_DAG));

    // v4.3.9.x: a proof-of-stake coinbase is exactly one empty output. The
    // extra zero-value outputs CheckBlock admits start at the ms-timestamp gate.
    if (IsProofOfStake() && nHeight < FORK_HEIGHT_MS_TIMESTAMP && vtx[0].vout.size() != 1)
        return DoS(100, error("AcceptBlock() : proof-of-stake coinbase has %u outputs below height %d",
                              (unsigned int)vtx[0].vout.size(), FORK_HEIGHT_MS_TIMESTAMP));

    // No coinstake of ANY shape may appear outside vtx[1] of a proof-of-stake
    // block (see CheckBlock; the classic shape needs the height gate because
    // pre-v5 history was never validated under this rule).
    if (nHeight >= FORK_HEIGHT_SHIELDED)
    {
        for (unsigned int i = 2; i < vtx.size(); i++)
            if (vtx[i].IsCoinStake())
                return DoS(100, error("AcceptBlock() : coinstake at tx index %u (only vtx[1] of a proof-of-stake block may be a coinstake)", i));
    }

    // Block size enforcement (height-aware)
    {
        unsigned int nBlockBytes = ::GetSerializeSize(*this, SER_NETWORK, PROTOCOL_VERSION);
        if (nHeight < FORK_HEIGHT_DAG)
        {
            // Pre-fork: strict 1MB limit (matches old wallet consensus)
            if (nBlockBytes > MAX_BLOCK_SIZE_LEGACY)
                return DoS(100, error("AcceptBlock() : block size %u exceeds legacy limit %u at height %d",
                                      nBlockBytes, MAX_BLOCK_SIZE_LEGACY, nHeight));
        }
        else
        {
            // Post-fork: adaptive limit
            unsigned int nAdaptiveLimit = GetAdaptiveBlockSizeLimit(pindexPrev);
            if (nBlockBytes > nAdaptiveLimit)
                return DoS(50, error("AcceptBlock() : block size %u exceeds adaptive limit %u at height %d",
                                      nBlockBytes, nAdaptiveLimit, nHeight));
            if (IsMergesetActiveAtHeight(nHeight))
            {
                uint64_t nMass = 0;
                for (size_t i = 1; i < vtx.size(); i++)
                    nMass += GetTxMass(vtx[i]);
                if (nMass > MERGESET_MAX_BLOCK_MASS)
                    return DoS(100, error("AcceptBlock() : block mass %u exceeds %u",
                                          (unsigned int)nMass, MERGESET_MAX_BLOCK_MASS));
            }
        }
    }

    // Check proof-of-work or proof-of-stake
    unsigned int nComputedBits = GetNextTargetRequired(pindexPrev, IsProofOfStake());
    if (nBits != nComputedBits)
        return DoS(100, error("AcceptBlock() : incorrect %s", IsProofOfWork() ? "proof-of-work" : "proof-of-stake"));

    if (GetBlockTime() <= pindexPrev->GetPastTimeLimit() || FutureDrift(GetBlockTime(), nHeight) < pindexPrev->GetBlockTime())
        return error("AcceptBlock() : block's timestamp is too early");

    if (IsMergesetActiveAtHeight(nHeight) && GetBlockTime() > GetAdjustedTime() + MERGESET_MAX_FUTURE_DRIFT)
        return error("AcceptBlock() : block timestamp too far in the future");

    // Check that all transactions are finalized
    for (const CTransaction& tx : vtx)
        //if (!tx.IsFinal(nHeight, GetBlockTime()))
		  if (!tx.IsFinal(nHeight, GetBlockTime()))
            return DoS(10, error("AcceptBlock() : contains a non-final transaction"));

    // Check that the block chain matches the known block chain up to a checkpoint
    if (!Checkpoints::CheckHardenedChain(pindexPrev, nHeight, hash))
        return DoS(100, error("AcceptBlock() : rejected by hardened checkpoint lock-in at %d", nHeight));

    uint256 hashProof;
    // Verify hash target and signature of coinstake tx
    if (IsProofOfStake())
    {
        uint256 targetProofOfStake;
        //if (!CheckProofOfStake(pindexPrev, vtx[1], nBits, hashProof, targetProofOfStake))
		if (!CheckProofOfStake(vtx[1], nBits, hashProof, targetProofOfStake, nHeight))
        {
            // Only penalize outside IBD (PoS verification needs UTXOs)
            if (!IsInitialBlockDownload())
            {
                return DoS(50, error("AcceptBlock() : check proof-of-stake failed for block %s (peer penalized)",
                                     hash.ToString().c_str()));
            }
			printf("WARNING: AcceptBlock(): check proof-of-stake failed for block %s (IBD - no penalty)\n", hash.ToString().c_str());
			return false;
        }
    }
    // PoW is checked in CheckBlock()
    if (IsProofOfWork())
    {
        hashProof = GetPoWHash();
    }

    // Boundary A permanently freezes all legacy privacy/proof transaction
    // formats.  Keep pre-A blocks byte-compatible for historical replay, but
    // reject the old identifiers in every newly connected A-or-later block.
    if (nHeight >= FORK_HEIGHT_RINGSIG_DEPRECATION ||
        IsLegacyPrivacyPolicyDisabled() ||
        IsBoundaryAActiveAtHeight(nHeight))
    {
        for (unsigned int i = 0; i < vtx.size(); i++)
        {
            if (vtx[i].nVersion == ANON_TXN_VERSION &&
                nHeight >= FORK_HEIGHT_RINGSIG_DEPRECATION)
                return DoS(100, error("AcceptBlock() : ring signature transaction (ANON_TXN_VERSION) in block at height %d after deprecation height %d",
                                       nHeight, FORK_HEIGHT_RINGSIG_DEPRECATION));
            if (vtx[i].IsShielded() &&
                (IsLegacyPrivacyPolicyDisabled() ||
                 IsBoundaryAActiveAtHeight(nHeight)))
                return DoS(100, error("AcceptBlock() : legacy shielded transaction version %d is disabled in this network/era at height %d",
                                      vtx[i].nVersion, nHeight));
        }
    }

    for (unsigned int i = 0; i < vtx.size(); ++i)
        if (vtx[i].IsPrivacyVNext() &&
            (!IsBoundaryBActiveAtHeight(nHeight) ||
             !IsShieldedVNextConsensusReady()))
            return DoS(100, error("AcceptBlock() : privacy-vNext is inactive before Boundary B"));

    bool cpSatisfies = Checkpoints::CheckSync(hash, pindexPrev);

    if (!cpSatisfies)
        return error("AcceptBlock() : rejected by checkpoint");

    // Enforce rule that the coinbase starts with serialized block height
    CScript expect = CScript() << nHeight;
    if (vtx[0].vin[0].scriptSig.size() < expect.size() ||
        !std::equal(expect.begin(), expect.end(), vtx[0].vin[0].scriptSig.begin()))
        return DoS(100, error("AcceptBlock() : block height mismatch in coinbase (height=%d prev=%s expected=%s actual=%s)",
                              nHeight,
                              hashPrevBlock.ToString().substr(0, 20).c_str(),
                              HexStr(expect).c_str(),
                              HexStr(vtx[0].vin[0].scriptSig).c_str()));

    // Validate the millisecond-timestamp commitment in the coinbase OP_RETURN.
    // Presence, uniqueness and range only: nothing downstream consumes the
    // offset, and no second-resolution rule is relaxed by it.
    {
        std::vector<CScript> vMsScripts;
        for (std::vector<CTxOut>::const_iterator it = vtx[0].vout.begin();
             it != vtx[0].vout.end(); ++it)
            vMsScripts.push_back(it->scriptPubKey);

        if (nHeight >= FORK_HEIGHT_MS_TIMESTAMP)
        {
            uint16_t nMs = 0;
            std::string strMsError;
            if (!ExtractCanonicalMsTimestampCommitment(vMsScripts, nMs, strMsError))
                return DoS(100, error("AcceptBlock() : %s", strMsError.c_str()));
        }
        else if (nHeight >= GetMsTimestampAbsenceFloor() &&
                 MsTimestampCommitmentPresent(vMsScripts))
        {
            return DoS(100, error("AcceptBlock() : IMTS commitment at height %d, below the millisecond-timestamp fork height %d",
                                  nHeight, FORK_HEIGHT_MS_TIMESTAMP));
        }
    }

    // Validate DAG parent commitment in coinbase OP_RETURN
    if (nHeight >= FORK_HEIGHT_DAG)
    {
        std::vector<uint256> vDAGParents;
        {
            std::vector<CScript> vScripts;
            for (std::vector<CTxOut>::const_iterator it = vtx[0].vout.begin();
                 it != vtx[0].vout.end(); ++it)
                vScripts.push_back(it->scriptPubKey);
            std::string strDAGError;
            if (!ReadDAGParentCommitmentAtHeight(vScripts, nHeight, vDAGParents,
                                                 strDAGError))
                return DoS(100, error("AcceptBlock() : %s", strDAGError.c_str()));
        }

        if (vDAGParents.size() > (unsigned int)MAX_DAG_PARENTS)
            return DoS(100, error("AcceptBlock() : too many DAG parents (%d > %d)", (int)vDAGParents.size(), MAX_DAG_PARENTS));

        // Primary parent (index 0) must match hashPrevBlock
        if (vDAGParents[0] != hashPrevBlock)
            return DoS(100, error("AcceptBlock() : DAG primary parent %s != hashPrevBlock %s",
                                   vDAGParents[0].ToString().substr(0, 20).c_str(),
                                   hashPrevBlock.ToString().substr(0, 20).c_str()));

        // Validate merge parents
        CDAGMergeSetWalk mergeSetWalk(pindexPrev);
        for (unsigned int i = 1; i < vDAGParents.size(); i++)
        {
            // No self-reference
            if (vDAGParents[i] == hash)
                return DoS(100, error("AcceptBlock() : DAG parent[%d] is self-reference", i));

            // Must exist in block index
            // Defer a child whose committed parent is absent at every post-DAG height: it would be
            // coloured against an incomplete parent set and never recoloured below V3. Not scored.
            if (!mapBlockIndex.count(vDAGParents[i]))
                return error("AcceptBlock() : DAG merge parent[%d] %s is not available; "
                             "defer the child until every committed parent is present",
                             i, vDAGParents[i].ToString().substr(0, 20).c_str());
            // From the work fork a record is frozen at colouring, so the parent's vertex must be present too.
            if (IsDAGWorkActiveAtHeight(nHeight) && !g_dagManager.HasDAGData(vDAGParents[i]))
                return error("AcceptBlock() : DAG merge parent[%d] %s has no vertex yet; defer the child",
                             i, vDAGParents[i].ToString().substr(0, 20).c_str());

            // Merge parent must have lower height
            CBlockIndex* pMergeParent = mapBlockIndex[vDAGParents[i]];
            if (pMergeParent->nHeight >= nHeight)
                return DoS(100, error("AcceptBlock() : DAG merge parent[%d] height %d >= block height %d",
                                       i, pMergeParent->nHeight, nHeight));
            if (pMergeParent->nHeight >= FORK_HEIGHT_DAG && pMergeParent->IsProofOfStake())
                return DoS(100, error("AcceptBlock() : DAG merge parent[%d] is proof-of-stake", i));

            // Merge parent within DAG_MERGE_DEPTH of primary parent
            if (pindexPrev->nHeight - pMergeParent->nHeight > DAG_MERGE_DEPTH)
                return DoS(50, error("AcceptBlock() : DAG merge parent[%d] too deep (%d below primary)",
                                      i, pindexPrev->nHeight - pMergeParent->nHeight));

            // Merge set bounded by DAG_MERGE_SET_BOUND in depth and count, refused before the block
            // is written, so every served merge set fits a joiner's orphan allowance.
            {
                std::string strMergeSetError;
                if (!mergeSetWalk.AddMergeParent(vDAGParents[i], strMergeSetError))
                    return DoS(50, error("AcceptBlock() : DAG merge parent[%d] %s",
                                          i, strMergeSetError.c_str()));
            }

            // No duplicate parents
            for (unsigned int j = 0; j < i; j++)
            {
                if (vDAGParents[j] == vDAGParents[i])
                    return DoS(100, error("AcceptBlock() : duplicate DAG parent at index %d and %d", j, i));
            }
        }

        if (IsBoundaryAActiveAtHeight(nHeight))
        {
            std::string strDAGKnightError;
            if (!g_dagManager.CheckDAGKnightParentSet(
                    vDAGParents, nHeight, strDAGKnightError))
                return DoS(100, error("AcceptBlock() : %s",
                                      strDAGKnightError.c_str()));
        }
        if (IsMergesetActiveAtHeight(nHeight))
        {
            std::string strMergesetError;
            if (!g_dagManager.CheckMergesetParentSet(vDAGParents, nHeight, strMergesetError))
                return DoS(100, error("AcceptBlock() : %s", strMergesetError.c_str()));
        }
        if (IsDAGKnightConsensusActiveAtHeight(nHeight))
        {
            std::string strDKError;
            if (!CheckDAGKnightConsensusParents(vDAGParents, nHeight, strDKError))
                return DoS(100, error("AcceptBlock() : %s", strDKError.c_str()));
        }
    }

    // Write block to history file
    if (!CheckDiskSpace(::GetSerializeSize(*this, SER_DISK, CLIENT_VERSION)))
        return error("AcceptBlock() : out of disk space");
    unsigned int nFile = -1;
    unsigned int nBlockPos = 0;
    int64_t nWriteDiskStart = GetTimeMillis();
    {
        BLOCK_PHASE(BP_WRITEDISK);
        std::map<uint256, CTransientRefusal>::const_iterator itRefused = mapTransientRefusals.find(hash);
        if (itRefused != mapTransientRefusals.end())
        {
            if (IsTransientlyHeld(hash))
                return error("AcceptBlock() : %s was refused transiently %d times; not retrying yet",
                             hash.ToString().substr(0,20).c_str(), itRefused->second.nAttempts);
            nFile = itRefused->second.nFile;
            nBlockPos = itRefused->second.nBlockPos;
        }
        else if (!WriteToDisk(nFile, nBlockPos))
            return error("AcceptBlock() : WriteToDisk failed");
    }
    int64_t nWriteDiskMs = GetTimeMillis() - nWriteDiskStart;
    int64_t nAddIndexStart = GetTimeMillis();
    if (!AddToBlockIndex(nFile, nBlockPos, hashProof))
        return error("AcceptBlock() : AddToBlockIndex failed");
    int64_t nAddIndexMs = GetTimeMillis() - nAddIndexStart;

    // Relay inventory, but don't relay old inventory during initial block download
    int nBlockEstimate = Checkpoints::GetTotalBlocksEstimate();
    if (hashBestChain == hash)
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
        {
            int nPeerHeight = pnode->nBestKnownHeight >= 0 ? pnode->nBestKnownHeight : pnode->nChainHeight;
            if (nBestHeight <= (nPeerHeight != -1 ? nPeerHeight - 2000 : nBlockEstimate))
                continue;

            CBlock header;
            header.nVersion = nVersion;
            header.hashPrevBlock = hashPrevBlock;
            header.hashMerkleRoot = hashMerkleRoot;
            header.nTime = nTime;
            header.nBits = nBits;
            header.nNonce = nNonce;
            PushBlockAnnouncement(pnode, header, false);
        }
    }

    if (fDebug && GetBoolArg("-showtimers", false))
        printf("AcceptBlock: height=%d total=%" PRId64"ms write_disk=%" PRId64"ms add_index=%" PRId64"ms\n",
               nHeight, GetTimeMillis() - nAcceptStart, nWriteDiskMs, nAddIndexMs);

    return true;
}

uint256 CBlockIndex::GetBlockTrust() const
{
    CBigNum bnTarget;
    bnTarget.SetCompact(nBits);

    if (bnTarget <= 0)
        return 0;

    if (nHeight >= FORK_HEIGHT_DAG && IsProofOfStake())
        return 0;

    if (IsDAGWorkActiveAtHeight(nHeight) && IsProofOfWork())
        return ((CBigNum(1)<<256) / (bnTarget+1)).getuint256();

    if (nHeight >= FORK_HEIGHT_POEM)
        return GetBlockEntropy((IsProofOfStake() && nHeight < FORK_HEIGHT_DAG) ? hashProof : *phashBlock);

    return ((CBigNum(1)<<256) / (bnTarget+1)).getuint256();
}

uint256 CBlockIndex::GetDAGBlockWork() const
{
    CBigNum bnTarget;
    bnTarget.SetCompact(nBits);
    if (bnTarget <= 0 || (nHeight >= FORK_HEIGHT_DAG && IsProofOfStake()))
        return 0;
    return ((CBigNum(1)<<256) / (bnTarget+1)).getuint256();
}

// Trust of an index with no DAG record: post-fork blue work along pprev only.
uint256 GetIndexOnlyChainTrust(const CBlockIndex* pindex)
{
    const CBlockIndex* pprev = pindex->pprev;
    if (!IsDAGWorkActiveAtHeight(pindex->nHeight))
        return (pprev ? pprev->nChainTrust : 0) + pindex->GetBlockTrust();
    const uint256 nBase = (pprev && IsDAGWorkActiveAtHeight(pprev->nHeight))
                              ? pprev->nChainTrust : DAG_WORK_BASE;
    return nBase + pindex->GetDAGBlockWork();
}

// Load-time trust of a post-fork index: its anchor record's blue score (the arrival value),
// else the index-only value for an index without a vertex.
uint256 GetLoadedChainTrust(CBlockIndex* pindex)
{
    if (!IsDAGWorkActiveAtHeight(pindex->nHeight))
        return GetIndexOnlyChainTrust(pindex);
    CDAGAnchorRecord rec;
    const uint256 nScore = g_dagManager.GetAnchorRecord(pindex->GetBlockHash(), rec)
                               ? rec.nScore : g_dagManager.ComputeDAGScore(pindex);
    return nScore >= DAG_WORK_BASE ? nScore : GetIndexOnlyChainTrust(pindex);
}

// Strictly beats the current tip; equal post-fork trust breaks on the lower hash.
bool BeatsBestTip(const CBlockIndex* pindex)
{
    if (DAGKnightForkChoiceActive(pindex))
    {
        const CBlockIndex* pVirtual = DAGKnightVirtualTip(pindex);
        if (pVirtual)
            return pindex == pVirtual && pindex != pindexBest;
    }
    if (pindex->nChainTrust != nBestChainTrust || !pindexBest || pindex == pindexBest)
        return pindex->nChainTrust > nBestChainTrust;
    return IsDAGWorkActiveAtHeight(pindex->nHeight) &&
           IsDAGWorkActiveAtHeight(pindexBest->nHeight) &&
           pindex->GetBlockHash() < pindexBest->GetBlockHash();
}

// Tip order: trust, then lower hash when both are post-fork, else height then hash.
bool BetterTip(const CBlockIndex* a, const CBlockIndex* b)
{
    if (a->nChainTrust != b->nChainTrust)
        return a->nChainTrust > b->nChainTrust;
    if (!(IsDAGWorkActiveAtHeight(a->nHeight) && IsDAGWorkActiveAtHeight(b->nHeight)) &&
        a->nHeight != b->nHeight)
        return a->nHeight > b->nHeight;
    return a->GetBlockHash() < b->GetBlockHash();
}

bool CBlockIndex::IsSuperMajority(int minVersion, const CBlockIndex* pstart, unsigned int nRequired, unsigned int nToCheck)
{
    unsigned int nFound = 0;
    for (unsigned int i = 0; i < nToCheck && nFound < nRequired && pstart != NULL; i++)
    {
        if (pstart->nVersion >= minVersion)
            ++nFound;
        pstart = pstart->pprev;
    }
    return (nFound >= nRequired);
}

// Guarded by cs_main. Rebuilt when mapBlockIndex changed outside the two hooks below.
static std::set<CBlockIndex*> setBlockIndexLeaves;
static size_t nBlockIndexLeavesMapSize = 0;
static bool fBlockIndexLeavesDirty = true;

void BlockIndexLeavesInsert(CBlockIndex* pindex)
{
    if (fBlockIndexLeavesDirty || nBlockIndexLeavesMapSize + 1 != mapBlockIndex.size())
    {
        fBlockIndexLeavesDirty = true;
        return;
    }
    pindex->nChildren = 0;
    setBlockIndexLeaves.insert(pindex);
    if (pindex->pprev && pindex->pprev->nChildren++ == 0)
        setBlockIndexLeaves.erase(pindex->pprev);
    nBlockIndexLeavesMapSize = mapBlockIndex.size();
}

void BlockIndexLeavesErase(CBlockIndex* pindex)
{
    if (fBlockIndexLeavesDirty || nBlockIndexLeavesMapSize != mapBlockIndex.size())
    {
        fBlockIndexLeavesDirty = true;
        return;
    }
    setBlockIndexLeaves.erase(pindex);
    if (pindex->pprev && pindex->pprev->nChildren > 0 && --pindex->pprev->nChildren == 0)
        setBlockIndexLeaves.insert(pindex->pprev);
    nBlockIndexLeavesMapSize = mapBlockIndex.size() - 1;
}

const std::set<CBlockIndex*>& GetBlockIndexLeaves()
{
    if (fBlockIndexLeavesDirty || nBlockIndexLeavesMapSize != mapBlockIndex.size())
    {
        setBlockIndexLeaves.clear();
        for (const auto& item : mapBlockIndex)
            item.second->nChildren = 0;
        for (const auto& item : mapBlockIndex)
            if (item.second->pprev)
                item.second->pprev->nChildren++;
        for (const auto& item : mapBlockIndex)
            if (item.second->nChildren == 0)
                setBlockIndexLeaves.insert(item.second);
        nBlockIndexLeavesMapSize = mapBlockIndex.size();
        fBlockIndexLeavesDirty = false;
    }
    return setBlockIndexLeaves;
}

CBlockIndex* SelectBestIndexFromLeaves(CBlockIndex* pBest,
    const std::function<bool(CBlockIndex*, const CBlockIndex*)>& fBetter)
{
    // Chain trust never falls along pprev, so walking back from each leaf while a block
    // can still beat pBest visits every candidate a full mapBlockIndex scan could pick.
    for (CBlockIndex* pLeaf : GetBlockIndexLeaves())
    {
        for (CBlockIndex* p = pLeaf; p && p->nChainTrust >= pBest->nChainTrust; p = p->pprev)
        {
            if (fBetter(p, pBest))
                pBest = p;
        }
    }
    return pBest;
}

// Guarded by cs_main.
static std::map<uint256, CBlockIndex*> mapBlockDataRepair;
static int64_t nLastBlockDataRepairAsk = 0;
static std::atomic<bool> fStartupRecoveryActive(false);
// Retain target tips until they are committed on the active chain.
static std::map<uint256, CBlockIndex*> mapStartupReconnectTips;
static std::map<uint256, CBlockIndex*> mapStartupReconnect;
static uint256 hashStartupReconnectBest;

bool StartupRecoveryActive() { return fStartupRecoveryActive.load(); }
void SetStartupRecoveryActive(bool active) { fStartupRecoveryActive.store(active); }

static void RebuildStartupReconnect()
{
    AssertLockHeld(cs_main);
    mapStartupReconnect.clear();
    for (const auto& item : mapStartupReconnectTips)
        for (CBlockIndex* p = item.second; p && !p->IsInMainChain(); p = p->pprev)
            if (!mapStartupReconnect.insert(std::make_pair(p->GetBlockHash(), p)).second)
                break;
    hashStartupReconnectBest = hashBestChain;
}

bool ReadStartupBlock(CBlock& block, const CBlockIndex* pindex)
{
    if (!pindex || pindex->nBlockPos < 8)
        return false;
    try
    {
        CAutoFile file(OpenBlockFile(pindex->nFile, pindex->nBlockPos - 8, "rb"),
                       SER_DISK, CLIENT_VERSION);
        if (!file)
            return false;
        unsigned char magic[4];
        unsigned int size = 0;
        file >> FLATDATA(magic) >> size;
        if (memcmp(magic, pchMessageStart, sizeof(magic)) != 0 ||
            size == 0 || size > ADAPTIVE_BLOCK_CEILING)
            return false;
        std::vector<unsigned char> bytes(size);
        file.read(reinterpret_cast<char*>(&bytes[0]), size);
        CDataStream data(bytes, SER_DISK, CLIENT_VERSION);
        data >> block;
        return data.empty() && block.GetHash() == pindex->GetBlockHash();
    }
    catch (const std::exception&)
    {
        return false;
    }
}

bool PlanStartupRollback(CTxDB& txdb, const CBlockIndex* target)
{
    if (!target || target->nHeight < 0 || txdb.IsReadOnly() || txdb.IsTxnActive())
        return error("Startup recovery : cannot record rollback target");
    int height = -1;
    const TxDBReadStatus status = txdb.ReadStartupRollback(height);
    if (status == TXDB_READ_ERROR)
        return error("Startup recovery : unreadable rollback target");
    if (status == TXDB_READ_FOUND && height <= target->nHeight)
        return true;
    if (!txdb.TxnBegin())
        return false;
    if (!txdb.WriteStartupRollback(target->nHeight))
    {
        txdb.TxnAbort();
        return false;
    }
    return txdb.TxnCommit(true);
}

bool VerifyAndRecoverStartupChain(std::string& strError)
{
    strError.clear();
    LOCK(cs_main);
    CTxDB txdb;
    if (!pindexBest || IsBlockDataRepairPending() || txdb.IsTxnActive())
    {
        strError = "startup recovery requires readable block data";
        return false;
    }
    CBlockIndex* target = NULL;
    int height = -1;
    const TxDBReadStatus status = txdb.ReadStartupRollback(height);
    if (status == TXDB_READ_ERROR ||
        (status == TXDB_READ_FOUND && (height < 0 || height > nBestHeight)))
    {
        strError = "invalid startup rollback target";
        return false;
    }
    if (status == TXDB_READ_FOUND)
        target = pindexBest->GetAncestor(height);

    std::set<uint256> reconnectTips;
    const TxDBReadStatus reconnectStatus = txdb.ReadStartupReconnect(reconnectTips);
    if (reconnectStatus == TXDB_READ_ERROR)
    {
        strError = "unreadable startup reconnect record";
        return false;
    }
    std::map<uint256, CBlockIndex*> reconnect;
    for (const uint256& hash : reconnectTips)
    {
        const auto saved = mapBlockIndex.find(hash);
        if (saved == mapBlockIndex.end() || !saved->second)
        {
            strError = "unreadable startup reconnect record";
            return false;
        }
        reconnect.insert(*saved);
    }

    // Exercise the actual undo path in an aborted batch; restore its memory effects.
    if (!txdb.TxnBegin())
        return false;
    bool ok = true;
    CBlockIndex* inconsistent = NULL;
    const int nVerifyFloor = std::max(1, std::min(nBestHeight - DEFAULT_CHECKBLOCKS + 1,
                                               target ? target->nHeight : nBestHeight));
    try
    {
        for (CBlockIndex* p = pindexBest; p && p->pprev &&
             p->nHeight >= nVerifyFloor; p = p->pprev)
        {
            if (fRequestShutdown || fShutdown)
            {
                ok = false;
                break;
            }
            CBlock block;
            if (!ReadStartupBlock(block, p))
            {
                ok = false;
                break;
            }
            std::set<uint256> skipped;
            if (p->nHeight >= FORK_HEIGHT_DAG)
            {
                std::string reason;
                if (txdb.ReadDAGSkippedTxsStatus(block, skipped, reason) != TXDB_READ_FOUND)
                {
                    ok = false;
                    break;
                }
            }
            unsigned int txPos = p->nBlockPos +
                ::GetSerializeSize(CBlock(), SER_DISK, CLIENT_VERSION) -
                2 * GetSizeOfCompactSize(0) + GetSizeOfCompactSize(block.vtx.size());
            for (const CTransaction& tx : block.vtx)
            {
                const CDiskTxPos pos(p->nFile, p->nBlockPos, txPos);
                txPos += ::GetSerializeSize(tx, SER_DISK, CLIENT_VERSION);
                if (skipped.count(tx.GetHash()))
                    continue;
                CTxIndex index;
                if (txdb.ReadTxIndexStatus(tx.GetHash(), index) != TXDB_READ_FOUND ||
                    index.pos != pos ||
                    index.vSpent.size() != tx.vout.size())
                    inconsistent = p;
                if (!tx.IsCoinBase())
                {
                    for (const CTxIn& input : tx.vin)
                    {
                        if (input.prevout.IsNull() ||
                            (tx.nVersion == ANON_TXN_VERSION && input.IsAnonInput()))
                            continue;
                        CTxIndex prev;
                        if (txdb.ReadTxIndexStatus(input.prevout.hash, prev) != TXDB_READ_FOUND ||
                            input.prevout.n >= prev.vSpent.size() ||
                            prev.vSpent[input.prevout.n] != pos)
                            inconsistent = p;
                    }
                }
            }
            if (!block.DisconnectBlock(txdb, p, false))
            {
                ok = false;
                break;
            }
        }
    }
    catch (const std::exception& e)
    {
        strError = strprintf("startup undo/state read failed: %s", e.what());
        ok = false;
    }
    catch (...)
    {
        strError = "startup undo/state read failed";
        ok = false;
    }
    txdb.TxnAbort();
    if (!g_finalityTracker.RestoreCommittedStateAfterAbort())
        ok = false;
    if (!ok)
    {
        if (strError.empty())
            strError = "startup undo/state verification failed; retained state cannot be safely disconnected";
        return false;
    }
    if (inconsistent && (!target || inconsistent->pprev->nHeight < target->nHeight))
    {
        target = inconsistent->pprev;
        if (!PlanStartupRollback(txdb, target))
            return false;
    }
    if (target && pindexBest->nHeight >= FORK_HEIGHT_FINALITY)
    {
        int nFinal = 0, nLatch = 0, nEpoch = 0;
        if (CheckReorgAgainstFinality(pindexBest->nHeight, pindexBest,
                                      nFinal, nLatch, nEpoch) != REORG_FINALITY_ALLOW)
        {
            strError = "startup recovery cannot resolve the finalized anchor";
            return false;
        }
        if (target->nHeight < nFinal)
        {
            if (inconsistent && inconsistent->nHeight <= nFinal)
            {
                strError = "startup state is inconsistent at or below the finalized anchor; resync required";
                return false;
            }
            // Repaired bodies with consistent retained state need no finalized rollback.
            target = pindexBest->GetAncestor(nFinal);
        }
    }
    if (!target)
    {
        mapStartupReconnectTips.swap(reconnect);
        RebuildStartupReconnect();
        nLastBlockDataRepairAsk = 0;
        return true;
    }
    if (target != pindexBest)
    {
        reconnectTips.insert(pindexBest->GetBlockHash());
        reconnect.insert(std::make_pair(pindexBest->GetBlockHash(), pindexBest));
    }

    CBlock block;
    if (!ReadStartupBlock(block, target) || !block.CheckBlock(true, true, false))
    {
        strError = "startup rollback boundary is unreadable";
        return false;
    }
    // Keep the peer-fetch plan across another crash or an offline clean stop.
    if (!txdb.TxnBegin())
        return false;
    if (!txdb.WriteStartupRollback(target->nHeight) ||
        !txdb.WriteStartupReconnect(reconnectTips))
    {
        txdb.TxnAbort();
        return false;
    }
    if (!txdb.TxnCommit(true))
        return false;
    if (target != pindexBest && !block.SetBestChain(txdb, target))
    {
        strError = "startup rollback could not commit";
        return false;
    }
    if (!txdb.TxnBegin())
        return false;
    if (!txdb.EraseStartupRollback())
    {
        txdb.TxnAbort();
        return false;
    }
    if (!txdb.TxnCommit(true))
        return false;
    mapStartupReconnectTips.swap(reconnect);
    RebuildStartupReconnect();
    nLastBlockDataRepairAsk = 0;
    printf("Startup recovery : rolled back to height %d\n", nBestHeight);
    return true;
}

bool BlockDataPresent(const CBlockIndex* pindex)
{
    if (pindex->nBlockPos < 8)
        return false;
    CAutoFile filein = CAutoFile(OpenBlockFile(pindex->nFile, pindex->nBlockPos - 8, "rb"),
                                 SER_DISK, CLIENT_VERSION);
    if (!filein)
        return false;
    unsigned char pchMagic[4];
    unsigned int nSize = 0;
    try {
        filein >> FLATDATA(pchMagic) >> nSize;
    }
    catch (std::exception& e) {
        return false;
    }
    return memcmp(pchMagic, pchMessageStart, sizeof(pchMagic)) == 0 && nSize > 0;
}

void QueueBlockDataRepair(CBlockIndex* pindex)
{
    LOCK(cs_main);
    if (mapBlockDataRepair.insert(std::make_pair(pindex->GetBlockHash(), pindex)).second)
        printf("Block %d %s has no data on disk; fetching it again\n",
               pindex->nHeight, pindex->GetBlockHash().ToString().substr(0,20).c_str());
}

bool IsBlockDataRepairQueued(const uint256& hash)
{
    LOCK(cs_main);
    return mapBlockDataRepair.count(hash) != 0;
}

bool IsBlockDataRepairPending()
{
    LOCK(cs_main);
    return !mapBlockDataRepair.empty();
}



void RequestBlockDataRepair(CNode* pto)
{
    TRY_LOCK(cs_main, lockMain);
    if (!lockMain || !pto->fSuccessfullyConnected)
        return;
    if (!StartupRecoveryActive())
    {
        std::set<uint256> pending;
        for (const auto& item : mapStartupReconnectTips)
            if (!item.second->IsInMainChain())
                pending.insert(item.first);
        if (pending.size() != mapStartupReconnectTips.size())
        {
            CTxDB txdb;
            if (txdb.TxnBegin())
            {
                if (!txdb.WriteStartupReconnect(pending))
                    txdb.TxnAbort();
                else if (txdb.TxnCommit(true))
                {
                    for (auto it = mapStartupReconnectTips.begin(); it != mapStartupReconnectTips.end(); )
                        if (!pending.count(it->first))
                            it = mapStartupReconnectTips.erase(it);
                        else
                            ++it;
                    RebuildStartupReconnect();
                }
            }
        }
        if (hashStartupReconnectBest != hashBestChain)
            RebuildStartupReconnect();
    }
    const auto& requests = mapBlockDataRepair.empty() ? mapStartupReconnectTips : mapBlockDataRepair;
    if (requests.empty() || (StartupRecoveryActive() && mapBlockDataRepair.empty()))
        return;
    // One peer every 30 s.
    if (GetTime() - nLastBlockDataRepairAsk < 30)
        return;
    nLastBlockDataRepairAsk = GetTime();
    std::vector<CInv> vInv;
    for (const auto& item : requests)
    {
        if (mapBlockDataRepair.empty() &&
            (item.second->IsInMainChain() || !BeatsBestTip(item.second)))
            continue;
        vInv.push_back(CInv(MSG_BLOCK, item.first));
        if (vInv.size() >= 1000)
            break;
    }
    if (vInv.empty())
        return;
    printf("Requesting %u blocks for data repair from %s\n",
           (unsigned int)vInv.size(), pto->addrName.c_str());
    pto->PushMessage("getdata", vInv);
}

// Writes refetched block data back at its recorded position.
static bool RepairBlockData(const CBlock& block, CBlockIndex* pindex)
{
    AssertLockHeld(cs_main);
    if (pindex->nBlockPos < 8)
        return error("RepairBlockData() : invalid block position");
    const uint256 hash = pindex->GetBlockHash();
    if (block.GetHash() != hash || !block.CheckBlock(true, true, false))
        return error("RepairBlockData() : merkle root mismatch for %s", hash.ToString().substr(0,20).c_str());
    // nSize is the network serialization.
    const unsigned int nNetSize = ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
    if (pindex->nSize != 0 && nNetSize != pindex->nSize)
        return error("RepairBlockData() : %s is %u bytes, its slot holds %u",
                     hash.ToString().substr(0,20).c_str(), nNetSize, pindex->nSize);
    const unsigned int nSize = ::GetSerializeSize(block, SER_DISK, CLIENT_VERSION);
    {
        FILE* output = OpenBlockFile(pindex->nFile, 0, "rb+");
        if (!output && !fs::exists(GetDataDir() / strprintf("blk%04u.dat", pindex->nFile)))
            output = OpenBlockFile(pindex->nFile, 0, "wb+");
        CAutoFile fileout(output, SER_DISK, CLIENT_VERSION);
        if (!fileout)
            return error("RepairBlockData() : cannot open block file %u", pindex->nFile);
        if (fseek(fileout, pindex->nBlockPos - 8, SEEK_SET) != 0)
            return error("RepairBlockData() : seek failed in block file %u", pindex->nFile);
        fileout << FLATDATA(pchMessageStart) << nSize;
        fileout << block;
        NoteBlockFileWrite(pindex->nFile, FileCommit(fileout));
    }
    CBlock check;
    if (!ReadStartupBlock(check, pindex))
        return error("RepairBlockData() : %s is still unreadable after the rewrite", hash.ToString().substr(0,20).c_str());
    mapBlockDataRepair.erase(hash);
    printf("Repaired block data at height %d; %u left\n",
           pindex->nHeight, (unsigned int)mapBlockDataRepair.size());
    if (mapBlockDataRepair.empty())
        printf("Block data repair complete; continuing startup\n");
    return true;
}

bool ProcessBlock(CNode* pfrom, CBlock* pblock)
{
    AssertLockHeld(cs_main);

    // Every path out of here can move the pool: the two park sites, the pruning
    // they run first, and the drain below. The gap snapshot is derived rather
    // than maintained, so it is republished on all of them.
    struct CGapSnapshotOnReturn
    {
        ~CGapSnapshotOnReturn() { RecomputeOrphanGaps(); }
    } gapSnapshotOnReturn;

    BLOCK_PHASE(BP_PROCESSBLOCK);
    int64_t nStartTime = GetTimeMillis();
    // Check for duplicate
    uint256 hash = pblock->GetHash();
    if (pfrom != NULL && pindexBest != NULL && pindexBest->GetBlockTime() < GetTime() - 300 && fDebug)
        printf("sync: ProcessBlock %s from %s (height %d)\n", hash.ToString().substr(0,20).c_str(), pfrom->addrName.c_str(), nBestHeight);
    if (!mapBlockDataRepair.empty())
    {
        std::map<uint256, CBlockIndex*>::iterator itRepair = mapBlockDataRepair.find(hash);
        if (itRepair != mapBlockDataRepair.end())
            return RepairBlockData(*pblock, itRepair->second);
        // Hold new blocks until the repair is done.
        return error("ProcessBlock() : block data repair pending, deferring %s", hash.ToString().substr(0,20).c_str());
    }
    if (StartupRecoveryActive() && pfrom != NULL)
        return false;
    if (!mapStartupReconnectTips.empty() && hashStartupReconnectBest != hashBestChain)
        RebuildStartupReconnect();
    auto reconnect = mapStartupReconnect.find(hash);
    if (reconnect != mapStartupReconnect.end())
    {
        CBlockIndex* p = reconnect->second;
        if (p->IsInvalid())
            return error("ProcessBlock() : startup reconnect block %s is marked failed/invalid",
                         hash.ToString().substr(0,20).c_str());
        if (p->IsInMainChain() || !BeatsBestTip(p))
            return true;
        CTxDB txdb;
        if (!pblock->CheckBlock(true, true, false) || !pblock->SetBestChain(txdb, p))
            return false;
        return true;
    }
    if (mapBlockIndex.count(hash))
        return error("ProcessBlock() : already have block %d %s", mapBlockIndex[hash]->nHeight, hash.ToString().substr(0,20).c_str());
    if (mapOrphanBlocks.count(hash))
        return error("ProcessBlock() : already have block (orphan) %s", hash.ToString().substr(0,20).c_str());

    // ppcoin: check proof-of-stake
    // Limited duplicity on stake: prevents block flood attack
    // Duplicate stake allowed only when there is orphan child block
    if (pblock->IsProofOfStake() && setStakeSeen.count(pblock->GetProofOfStake()) && !mapOrphanBlocksByPrev.count(hash))
        return error("ProcessBlock() : duplicate proof-of-stake (%s, %d) for block %s", pblock->GetProofOfStake().first.ToString().c_str(), pblock->GetProofOfStake().second, hash.ToString().c_str());

    if (pblock->IsProofOfStake() && mapBlockIndex.count(pblock->hashPrevBlock))
    {
        CBlockIndex* pindexPrev = mapBlockIndex[pblock->hashPrevBlock];
        if (pindexPrev && pindexPrev->nHeight + 1 >= FORK_HEIGHT_DAG)
        {
            if (pfrom)
                pfrom->Misbehaving(100, "proof-of-stake block after DAG fork");
            return error("ProcessBlock() : proof-of-stake block after DAG fork");
        }
    }

    // Preliminary checks
    int64_t nCheckStart = GetTimeMillis();
    if (!pblock->CheckBlock())
        return error("ProcessBlock() : CheckBlock FAILED");
    int64_t nCheckMs = GetTimeMillis() - nCheckStart;

    CBlockIndex* pcheckpoint = Checkpoints::GetLastCheckpoint(mapBlockIndex);
    if (pcheckpoint && pblock->hashPrevBlock != hashBestChain)
    {
        // Extra checks to prevent "fill up memory by spamming with bogus blocks"
        int64_t deltaTime = pblock->GetBlockTime() - pcheckpoint->nTime;
        CBigNum bnNewBlock;
        bnNewBlock.SetCompact(pblock->nBits);
        CBigNum bnRequired;

        if (pblock->IsProofOfStake())
            bnRequired.SetCompact(ComputeMinStake(GetLastBlockIndex(pcheckpoint, true)->nBits, deltaTime, pblock->nTime));
        else
            bnRequired.SetCompact(ComputeMinWork(GetLastBlockIndex(pcheckpoint, false)->nBits, deltaTime));

        if (bnNewBlock > bnRequired)
        {
            // A catching-up peer relaying an unattachable block is normal; reject without scoring.
            if (pfrom && !IsInitialBlockDownload())
                pfrom->Misbehaving(100, "block has too little work/stake");
            return error("ProcessBlock() : block with too little %s", pblock->IsProofOfStake()? "proof-of-stake" : "proof-of-work");
        }
    }

    if (!IsInitialBlockDownload()){

        CScript payee;

        if (!fImporting && !fReindex && pindexBest->nHeight > Checkpoints::GetTotalBlocksEstimate()){
            if(collateralnodePayments.GetBlockPayee(pindexBest->nHeight, payee)){
                // MAYBE NEEDS TO BE REWORKED
                //UPDATE COLLATERALNODE LAST PAID TIME
                // CCollateralnode* pmn = mnodeman.Find(vin);
                // if(pmn != NULL) {
                //     pmn->nLastPaid = GetAdjustedTime();
                // }

                printf("ProcessBlock() : Got BlockPayee for block : - %d\n", pindexBest->nHeight);
            }

            collateralnodePayments.ProcessBlock((pindexBest->nHeight)+10);

        }

    }

    // Hold blocks whose primary parent is known but whose DAG
    // merge parents are still in flight. Without this, live DAG sync can
    // incorrectly DoS-score peers for ordinary out-of-order delivery.
    if (pindexBest && pindexBest->nHeight + 1 >= FORK_HEIGHT_DAG && mapBlockIndex.count(pblock->hashPrevBlock))
    {
        std::vector<uint256> vMissingDAGParents = GetMissingDAGMergeParents(*pblock);
        if (!vMissingDAGParents.empty())
        {
            if (fDebug)
                printf("ProcessBlock: DAG ORPHAN BLOCK %s, missing merge parent=%s\n",
                       hash.ToString().substr(0,20).c_str(),
                       vMissingDAGParents[0].ToString().substr(0,20).c_str());

            if (pfrom)
            {
                // Read, do not create: operator[] would leave a zero entry for a
                // peer holding nothing, which is both a growing map keyed on a
                // per-connection id and a count the erase-at-zero rule forbids.
                std::map<NodeId, int>::const_iterator itCount = mapOrphanCountByNode.find(pfrom->GetId());
                int nOrphansFromPeer = OrphanCountTowardCap(pfrom->GetId(),
                    (itCount == mapOrphanCountByNode.end()) ? 0 : itCount->second, GetTime());
                // A gap root draws on the reserve above the cap, because it is the
                // arrival that drains the pool rather than adding to it.
                const bool fGapHash = IsOrphanGapHashForPeer(pfrom->GetId(), hash);
                const int nPeerOrphanCap = MAX_ORPHAN_BLOCKS_PER_PEER +
                                           (fGapHash ? ORPHAN_GAP_RESERVE_PER_PEER : 0);
                if (nOrphansFromPeer >= nPeerOrphanCap)
                {
                    pfrom->PushGetBlocks(pindexBest, uint256(0));

                    // A gap hash this node asked for is refused on the room-refusal terms: deferred, and
                    // unscored.
                    if (fGapHash)
                    {
                        ReAskForRefusedOrphan(pfrom, hash, OrphanBlockFootprint(*pblock),
                                              pfrom->GetId(), vMissingDAGParents);
                        return error("ProcessBlock() : peer %d at the DAG orphan limit, gap block %s deferred", pfrom->GetId(), hash.ToString().substr(0,20).c_str());
                    }

                    if (IsInitialBlockDownload())
                        return error("ProcessBlock() : peer %d exceeded DAG orphan limit (IBD, no penalty) %s", pfrom->GetId(), hash.ToString().substr(0,20).c_str());
                    pfrom->Misbehaving(1, "DAG orphan limit exceeded");
                    return error("ProcessBlock() : peer %d exceeded DAG orphan limit %s", pfrom->GetId(), hash.ToString().substr(0,20).c_str());
                }
            }

            // Measured before the copy is made; room is made last, so a refused block costs no held
            // orphan its place.
            const size_t nFootprint = OrphanBlockFootprint(*pblock);
            const NodeId owner = pfrom ? pfrom->GetId() : (NodeId)-1;

            // Cheap first cut before the room test; AddOrphanBlock holds the binding check.
            if (pfrom && (pfrom->fDisconnect || OrphanOwnerHasDeparted(owner)))
                return error("ProcessBlock() : peer %d disconnecting, %s not parked", pfrom->GetId(), hash.ToString().substr(0,20).c_str());

            if (!PruneOrphanBlocks(nFootprint, owner))
            {
                // Ask for the merge parents even though the block is not held: they are what let a
                // refused orphan connect.
                if (pfrom)
                {
                    for (const uint256& hashMissing : vMissingDAGParents)
                        pfrom->AskFor(CInv(MSG_BLOCK, hashMissing));
                }
                // Unscored, and asked for again unless it could never fit: the
                // block is admissible and the pool has no room for it now.
                ReAskForRefusedOrphan(pfrom, hash, nFootprint, owner, vMissingDAGParents);
                return error("ProcessBlock() : orphan pool cannot hold %s", hash.ToString().substr(0,20).c_str());
            }

            CBlock* pblock2 = new CBlock(*pblock);
            if (!AddOrphanBlock(hash, pblock2, vMissingDAGParents[0], owner, nFootprint))
                return error("ProcessBlock() : orphan pool already holds %s", hash.ToString().substr(0,20).c_str());

            if (pfrom)
            {
                for (const uint256& hashMissing : vMissingDAGParents)
                    pfrom->AskFor(CInv(MSG_BLOCK, hashMissing));
                // Headers toward the merge parent bring its side branch as one forward run.
                RequestOrphanAncestry(pfrom, pindexBest, vMissingDAGParents[0], false);
            }
            return true;
        }
    }

    // If don't already have its previous block, shunt it off to holding area until we get it
    if (!mapBlockIndex.count(pblock->hashPrevBlock)) //pblock->hashPrevBlock != 0 &&
    {
        if (fDebug)
            printf("ProcessBlock: ORPHAN BLOCK, prev=%s\n", pblock->hashPrevBlock.ToString().substr(0,20).c_str());
            //LogPrintf("ProcessBlock: ORPHAN BLOCK %lu, prev=%s\n", (unsigned long)mapOrphanBlocks.size(), pblock->hashPrevBlock.ToString());

        if (IsInitialBlockDownload()) {
            static int64_t nLastOrphanCountClear = 0;
            int64_t nNow = GetTime();
            if (nNow - nLastOrphanCountClear > 30) {
                mapOrphanCountByNode.clear();
                nLastOrphanCountClear = nNow;
                if (fDebug)
                    printf("IBD: Cleared per-peer orphan counts to prevent sync stall\n");
            }
        }

        // Far behind the peer, a block whose parent was never requested is a relayed tip: drop
        // it and clear its ask record; forward getblocks reaches it. A parent in flight parks.
        if (pfrom)
        {
            const int nPeerHeight = pfrom->nBestKnownHeight >= 0 ? pfrom->nBestKnownHeight : pfrom->nChainHeight;
            const bool fBehind = IsInitialBlockDownload() ||
                                 nPeerHeight > nBestHeight + (int)MAX_BLOCKS_IN_FLIGHT_PER_PEER;
            bool fAhead = false;
            // A gap block was asked for by hash and parks; its parent becomes the next gap.
            if (fBehind && !mapOrphanBlocks.count(pblock->hashPrevBlock) &&
                !IsOrphanGapHashForPeer(pfrom->GetId(), hash))
            {
                LOCK(cs_mapAlreadyAskedFor);
                fAhead = !mapAlreadyAskedFor.count(CInv(MSG_BLOCK, pblock->hashPrevBlock));
                if (fAhead)
                    mapAlreadyAskedFor.erase(CInv(MSG_BLOCK, hash));
            }
            if (fAhead)
            {
                if (!pfrom->HeaderFetchActive())
                    pfrom->PushGetBlocks(pindexBest, uint256(0));
                return error("ProcessBlock() : %s is ahead of the sync front, not parked", hash.ToString().substr(0,20).c_str());
            }
        }

        if (pfrom) {
            // Read, do not create (see the DAG park site above).
            std::map<NodeId, int>::const_iterator itCount = mapOrphanCountByNode.find(pfrom->GetId());
            int nOrphansFromPeer = OrphanCountTowardCap(pfrom->GetId(),
                (itCount == mapOrphanCountByNode.end()) ? 0 : itCount->second, GetTime());
            // See the DAG park site: a gap root draws on the reserve above the cap.
            const bool fGapHash = IsOrphanGapHashForPeer(pfrom->GetId(), hash);
            const int nPeerOrphanCap = MAX_ORPHAN_BLOCKS_PER_PEER +
                                       (fGapHash ? ORPHAN_GAP_RESERVE_PER_PEER : 0);
            if (nOrphansFromPeer >= nPeerOrphanCap) {
                pfrom->PushGetBlocks(pindexBest, uint256(0));

                // See the DAG park site: a hash the gate asked this peer for is
                // deferred on the pool's refusal record and not scored.
                if (fGapHash)
                {
                    ReAskForRefusedOrphan(pfrom, hash, OrphanBlockFootprint(*pblock),
                                          pfrom->GetId(),
                                          std::vector<uint256>(1, pblock->hashPrevBlock));
                    return error("ProcessBlock() : peer %d at the orphan limit, gap block %s deferred", pfrom->GetId(), hash.ToString().substr(0,20).c_str());
                }

                if (IsInitialBlockDownload()) {
                    return error("ProcessBlock() : peer %d exceeded orphan limit (IBD, no penalty) %s", pfrom->GetId(), hash.ToString().substr(0,20).c_str());
                }
                pfrom->Misbehaving(1, "orphan block limit exceeded");
                return error("ProcessBlock() : peer %d exceeded orphan limit %s", pfrom->GetId(), hash.ToString().substr(0,20).c_str());
            }
        }

        // ppcoin: check proof-of-stake
        if (pblock->IsProofOfStake())
        {
            // Limited duplicity on stake: prevents block flood attack
            // Duplicate stake allowed only when there is orphan child block
            if (setStakeSeenOrphan.count(pblock->GetProofOfStake()) && !mapOrphanBlocksByPrev.count(hash))
                return error("ProcessBlock() : duplicate proof-of-stake (%s, %d) for orphan block %s", pblock->GetProofOfStake().first.ToString().c_str(), pblock->GetProofOfStake().second, hash.ToString().c_str());
        }

        // Measured before the copy (see the DAG park site); room is made last.
        const size_t nFootprint = OrphanBlockFootprint(*pblock);
        const NodeId owner = pfrom ? pfrom->GetId() : (NodeId)-1;

        // See the DAG park site: a cheap first cut ahead of the room test, with
        // the binding guard in AddOrphanBlock.
        if (pfrom && (pfrom->fDisconnect || OrphanOwnerHasDeparted(owner)))
            return error("ProcessBlock() : peer %d disconnecting, %s not parked", pfrom->GetId(), hash.ToString().substr(0,20).c_str());

        if (!PruneOrphanBlocks(nFootprint, owner))
        {
            // Ancestor requests go out even though the block is not held (see the DAG park site).
            if (pfrom)
            {
                pfrom->PushGetBlocks(pindexBest, GetOrphanRoot(pblock));
                pfrom->AskFor(CInv(MSG_BLOCK, WantedByOrphan(pblock)));
            }
            ReAskForRefusedOrphan(pfrom, hash, nFootprint, owner,
                                  std::vector<uint256>(1, pblock->hashPrevBlock));
            return error("ProcessBlock() : orphan pool cannot hold %s", hash.ToString().substr(0,20).c_str());
        }

        CBlock* pblock2 = new CBlock(*pblock);

        if (!AddOrphanBlock(hash, pblock2, pblock2->hashPrevBlock, owner, nFootprint))
            return error("ProcessBlock() : orphan pool already holds %s", hash.ToString().substr(0,20).c_str());

        // Take the stake marker after the park and eviction, so a refused park leaves no
        // marker to reject the block's later re-delivery.
        if (pblock->IsProofOfStake())
            setStakeSeenOrphan.insert(pblock->GetProofOfStake());

        // Ask this guy to fill in what we're missing
        if (pfrom)
        {
            pfrom->PushGetBlocks(pindexBest, GetOrphanRoot(pblock2));
			//PushGetBlocks(pfrom, pindexBest, GetOrphanRoot(pblock2));
            // ppcoin: getblocks may not obtain the ancestor block rejected
            // earlier by duplicate-stake check so we ask for it again directly
            pfrom->AskFor(CInv(MSG_BLOCK, WantedByOrphan(pblock2)));
            RequestOrphanAncestry(pfrom, pindexBest, WantedByOrphan(pblock2), false);
        }
        return true;
    }

    // Store to disk
    int64_t nAcceptStart = GetTimeMillis();
    if (!pblock->AcceptBlock())
        return error("ProcessBlock() : AcceptBlock FAILED");
    int64_t nAcceptMs = GetTimeMillis() - nAcceptStart;

    // Recursively process any orphan blocks that depended on this one
    vector<uint256> vWorkQueue;
    vWorkQueue.push_back(hash);
    for (unsigned int i = 0; i < vWorkQueue.size(); i++)
    {
        uint256 hashPrev = vWorkQueue[i];

        // Collect the waiters, then drop the whole key range, then process them:
        // a still-incomplete DAG orphan re-parks itself into this multimap, which
        // must not happen while a range of it is being walked.
        std::vector<CBlock*> vWaiting;
        for (multimap<uint256, CBlock*>::iterator mi = mapOrphanBlocksByPrev.lower_bound(hashPrev);
             mi != mapOrphanBlocksByPrev.upper_bound(hashPrev);
             ++mi)
            vWaiting.push_back((*mi).second);
        mapOrphanBlocksByPrev.erase(hashPrev);

        for (unsigned int j = 0; j < vWaiting.size(); j++)
        {
            CBlock* pblockOrphan = vWaiting[j];
            uint256 orphanHash = pblockOrphan->GetHash();
            std::vector<uint256> vMissingDAGParents = GetMissingDAGMergeParents(*pblockOrphan);
            if (!vMissingDAGParents.empty())
            {
                if (fDebug)
                    printf("ProcessBlock: DAG orphan %s still missing merge parent %s\n",
                           orphanHash.ToString().substr(0,20).c_str(),
                           vMissingDAGParents[0].ToString().substr(0,20).c_str());
                mapOrphanBlocksByPrev.insert(make_pair(vMissingDAGParents[0], pblockOrphan));
                // The record follows the block to the hash it now waits on, so a
                // later removal erases the by-prev entry that actually exists.
                std::map<uint256, COrphanBlock>::iterator itRecord = mapOrphanBlocks.find(orphanHash);
                if (itRecord != mapOrphanBlocks.end())
                    itRecord->second.hashWaitedFor = vMissingDAGParents[0];
                if (pfrom)
                {
                    for (const uint256& hashMissing : vMissingDAGParents)
                        pfrom->AskFor(CInv(MSG_BLOCK, hashMissing));
                }
                continue;
            }
            if (pblockOrphan->AcceptBlock())
                vWorkQueue.push_back(orphanHash);
            // The by-prev entries for this key are already gone.
            EraseOrphanBlock(orphanHash, false);
        }
    }

    if (fDebug && GetBoolArg("-showtimers", false)) {
        printf("ProcessBlock: ACCEPTED total=%" PRId64"ms check=%" PRId64"ms accept=%" PRId64"ms\n",
               GetTimeMillis() - nStartTime, nCheckMs, nAcceptMs);
    } else {
        if (fDebug) printf("ProcessBlock: ACCEPTED\n");
    }

    return true;
}

// novacoin: attempt to generate suitable proof-of-stake
bool CBlock::SignBlock(CWallet& wallet, int64_t nFees)
{
    // if we are trying to sign
    //    something except proof-of-stake block template
    if (!vtx[0].vout[0].IsEmpty())
        return false;

    // if we are trying to sign
    //    a complete proof-of-stake block
    if (IsProofOfStake())
        return true;

    // nLastCoinStakeSearchTime = GetAdjustedTime(); // startup timestamp
    // nLastCoinStakeSearchTime = pindexBest->GetBlockTime(); // time of the last block in our index

    CKey key;
    CTransaction txCoinStake; // make a new transaction.
    int64_t nSearchTime = txCoinStake.nTime; // search to current time

    if (fDebug && GetBoolArg("-printcoinstake")) printf ("searchtime %" PRId64 " to %" PRId64 " \n", nSearchTime, nLastCoinStakeSearchTime);
    if (nSearchTime > nLastCoinStakeSearchTime)
    {
        if (fDebug && GetBoolArg("-printcoinstake")) printf ("nSearchTime %" PRId64 " > nLastCoinStakeSearchTime %" PRId64 "\n", nSearchTime, nLastCoinStakeSearchTime);
        if (wallet.CreateCoinStake(wallet, nBits, nSearchTime-nLastCoinStakeSearchTime, nFees, txCoinStake, key))
        {
            if (fDebug && GetBoolArg("-printcoinstake")) printf ("CreateCoinStake succeeded \n");
            if (txCoinStake.nTime >= max(pindexBest->GetPastTimeLimit()+1, PastDrift(pindexBest->GetBlockTime(), pindexBest->nHeight + 1)))
            {
                if (fDebug && GetBoolArg("-printcoinstake")) printf ("txCoinStake.nTime >= max(pindexBest->GetPastTimeLimit()+1, PastDrift(pindexBest->GetBlockTime()))");
                // make sure coinstake would meet timestamp protocol
                //    as it would be the same as the block timestamp
                vtx[0].nTime = nTime = txCoinStake.nTime;
                nTime = max(pindexBest->GetPastTimeLimit()+1, GetMaxTransactionTime());
                nTime = max(GetBlockTime(), PastDrift(pindexBest->GetBlockTime(), pindexBest->nHeight + 1));

                // we have to make sure that we have no future timestamps in
                //    our transactions set
                for (vector<CTransaction>::iterator it = vtx.begin(); it != vtx.end();)
                    if (it->nTime > nTime) { it = vtx.erase(it); } else { ++it; }

                vtx.insert(vtx.begin() + 1, txCoinStake);
                // The kernel moved nTime after assembly; re-derive the offset before the merkle root.
                // Skipped for an IV5 coinbase, whose payload binds that output.
                if (vtx[0].IsPrivacyVNext())
                    printf("SignBlock: keeping the template millisecond offset; "
                           "the coinbase carries an IV5 payload\n");
                else
                    StampMsTimestampCommitment(this, pindexBest->nHeight + 1);
                hashMerkleRoot = BuildMerkleTree();

                // append a signature to our block
                return key.Sign(GetHash(), vchBlockSig);
            }
        }
        nLastCoinStakeSearchInterval = nSearchTime - nLastCoinStakeSearchTime;
        nLastCoinStakeSearchTime = nSearchTime;
        if (fDebug && GetBoolArg("-printcoinstake")) printf ("CreateCoinStake failed at %" PRId64 ". Try again in %" PRId64 "\n", nLastCoinStakeSearchTime, nLastCoinStakeSearchInterval);
    }

    return false;
}

bool CBlock::CheckBlockSignature() const
{
    if (IsProofOfWork())
        return vchBlockSig.empty();

    // NullStake V1/V2: verify block signature against rk from the first shielded spend
    if (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE || vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_V2)
    {
        if (vchBlockSig.empty())
            return false;

        if (vtx[1].vShieldedSpend.empty() || vtx[1].vShieldedSpend[0].vchRk.empty())
            return false;

        if (vtx[1].vShieldedSpend[0].vchRk.size() != 33 && vtx[1].vShieldedSpend[0].vchRk.size() != 65)
            return false;

        CPubKey rkPubKey(vtx[1].vShieldedSpend[0].vchRk);
        if (!rkPubKey.IsValid() || !rkPubKey.IsFullyValid())
            return false;

        return rkPubKey.Verify(GetHash(), vchBlockSig);
    }

    // NullStake V3: verify the block signature against the single staking key.
    if (vtx[1].nVersion == SHIELDED_TX_VERSION_NULLSTAKE_COLD)
    {
        if (vchBlockSig.empty())
            return false;

        const CNullStakeKernelProofV3& p = vtx[1].nullstakeProofV3;

        if (p.nThresholdM != 0)
            return false;

        if (p.vchPkStake.size() != 33)
            return false;

        CPubKey pkStake(p.vchPkStake);
        if (!pkStake.IsValid() || !pkStake.IsFullyValid())
            return false;

        return pkStake.Verify(GetHash(), vchBlockSig);
    }

    vector<valtype> vSolutions;
    txnouttype whichType;

    const CTxOut& txout = vtx[1].vout[1];

    if (!Solver(txout.scriptPubKey, whichType, vSolutions))
        return false;

    if (whichType == TX_PUBKEY)
    {
        valtype& vchPubKey = vSolutions[0];
        return CPubKey(vchPubKey).Verify(GetHash(), vchBlockSig);
    }

    if (whichType == TX_COLDSTAKE)
    {
        const CScript& scriptSig = vtx[1].vin[0].scriptSig;
        CScript::const_iterator pc = scriptSig.begin();
        opcodetype opcode;
        valtype vchSig, vchFlag, vchPubKey;

        if (!scriptSig.GetOp(pc, opcode, vchSig))
            return false;
        if (!scriptSig.GetOp(pc, opcode, vchFlag))
            return false;
        if (!scriptSig.GetOp(pc, opcode, vchPubKey))
            return false;

        CPubKey pubkey(vchPubKey);
        if (!pubkey.IsValid())
            return false;

        CKeyID stakerKeyID = CKeyID(uint160(vSolutions[0]));
        if (pubkey.GetID() != stakerKeyID)
            return false;

        return pubkey.Verify(GetHash(), vchBlockSig);
    }

    return false;
}

bool CheckDiskSpace(uint64_t nAdditionalBytes)
{
    uint64_t nFreeBytesAvailable = fs::space(GetDataDir()).available;

    // Check for nMinDiskSpace bytes
    if (nFreeBytesAvailable < nMinDiskSpace + nAdditionalBytes)
    {
        fShutdown = true;
        string strMessage = _("Warning: Disk space is low!");
        strMiscWarning = strMessage;
        printf("*** %s\n", strMessage.c_str());
        uiInterface.ThreadSafeMessageBox(strMessage, "Innova", CClientUIInterface::OK | CClientUIInterface::ICON_EXCLAMATION | CClientUIInterface::MODAL);
        StartShutdown();
        return false;
    }
    return true;
}

static unsigned int nCurrentBlockFile = 1;

static fs::path BlockFilePath(unsigned int nFile)
{
    string strBlockFn = strprintf("blk%04u.dat", nFile);
    return GetDataDir() / strBlockFn;
}

FILE* OpenBlockFile(unsigned int nFile, unsigned int nBlockPos, const char* pszMode)
{
    if ((nFile < 1) || (nFile == (unsigned int) -1))
        return NULL;
    FILE* file = fopen(BlockFilePath(nFile).string().c_str(), pszMode);
    if (!file)
        return NULL;
    if (nBlockPos != 0 && !strchr(pszMode, 'a') && !strchr(pszMode, 'w'))
    {
        if (fseek(file, nBlockPos, SEEK_SET) != 0)
        {
            fclose(file);
            return NULL;
        }
    }
    return file;
}

FILE* AppendBlockFile(unsigned int& nFileRet)
{
    nFileRet = 0;
    while (true)
    {
        FILE* file = OpenBlockFile(nCurrentBlockFile, 0, "ab");
        if (!file)
            return NULL;
        if (fseek(file, 0, SEEK_END) != 0)
            return NULL;
        // FAT32 file size max 4GB, fseek and ftell max 2GB, so we must stay under 2GB
        if (ftell(file) < (long)(0x7F000000 - MAX_SIZE))
        {
            nFileRet = nCurrentBlockFile;
            return file;
        }
        fclose(file);
        nCurrentBlockFile++;
    }
}

static CCriticalSection cs_BlockFilesUnsynced;
CCriticalSection& BlockFilesUnsyncedLock() { return cs_BlockFilesUnsynced; }
static std::set<unsigned int> setBlockFilesUnsynced;
bool fBlockFileSyncFailForTest = false;

void NoteBlockFileWrite(unsigned int nFile, bool fCommitted)
{
    LOCK(cs_BlockFilesUnsynced);
    if (fCommitted)
        setBlockFilesUnsynced.erase(nFile);
    else
        setBlockFilesUnsynced.insert(nFile);
}

unsigned int BlockFilesUnsynced()
{
    LOCK(cs_BlockFilesUnsynced);
    return setBlockFilesUnsynced.size();
}

// A file that fails stays listed, so the next call retries it.
bool SyncBlockFiles()
{
    LOCK(cs_BlockFilesUnsynced);
    for (std::set<unsigned int>::iterator it = setBlockFilesUnsynced.begin(); it != setBlockFilesUnsynced.end(); )
    {
        if (fBlockFileSyncFailForTest)
            return false;
        FILE* file = OpenBlockFile(*it, 0, "rb+");
        if (!file)
            return error("SyncBlockFiles() : cannot open block file %u", *it);
        const bool fOk = FileCommit(file);
        fclose(file);
        if (!fOk)
            return error("SyncBlockFiles() : fsync of block file %u failed", *it);
        setBlockFilesUnsynced.erase(it++);
    }
    return true;
}

bool LoadBlockIndex(bool fAllowNew)
{
    LOCK(cs_main);

    if (fRegTest)
    {
        pchMessageStart[0] = 0xfa;
        pchMessageStart[1] = 0xbf;
        pchMessageStart[2] = 0xb5;
        pchMessageStart[3] = 0xda;

        bnProofOfWorkLimit = CBigNum(~uint256(0) >> 1);
        nStakeMinAge = 0;
        nCoinbaseMaturity = 1;
        nTargetSpacing = 1;
    }
    else if (fTestNet)
    {
        pchMessageStart[0] = 0x9b;
        pchMessageStart[1] = 0x1d;
        pchMessageStart[2] = 0xfc;
        pchMessageStart[3] = 0x26;

        bnProofOfWorkLimit = bnProofOfWorkLimitTestNet; // 16 bits PoW target limit for testnet
        bnProofOfStakeLimit = bnProofOfStakeLimitTestNet; // much easier PoS for testnet
        nStakeMinAge = 1 * 60; // test net min age is 1 minute
        nCoinbaseMaturity = 15; // test maturity is 15 blocks
    };

    //
    // Load block index
    //
    CTxDB txdb("cr+");
    if (!txdb.LoadBlockIndex())
        return false;

    //
    // Init with genesis block
    //
    if (mapBlockIndex.empty())
    {
        if (!fAllowNew)
            return false;

        // With IDNS active from genesis, create the auxiliary database before AddToBlockIndex
        // commits genesis; the chain effect journal opens it read-only.
        if (RELEASE_HEIGHT == 0)
        {
            std::string strNameIndexBootstrapError;
            if (!CommitNameIndexTip(NULL, strNameIndexBootstrapError))
                return error("LoadBlockIndex() : could not initialize the "
                             "genesis name-index cursor: %s",
                             strNameIndexBootstrapError.c_str());
        }

        if(fRegTest)
        {
            const char* pszTimestampRegTest = "Innova RegTest Mode";
            CTransaction txNewRegTest;

            txNewRegTest.nTime = 1296688602;
            txNewRegTest.vin.resize(1);
            txNewRegTest.vout.resize(1);
            txNewRegTest.vin[0].scriptSig = CScript() << 0 << CBigNum(42) << vector<unsigned char>((const unsigned char*)pszTimestampRegTest, (const unsigned char*)pszTimestampRegTest + strlen(pszTimestampRegTest));
            txNewRegTest.vout[0].SetEmpty();

            CBlock blockRegTest;
            blockRegTest.vtx.push_back(txNewRegTest);
            blockRegTest.hashPrevBlock = 0;
            blockRegTest.hashMerkleRoot = blockRegTest.BuildMerkleTree();
            blockRegTest.nTime    = 1296688602;
            blockRegTest.nVersion = 1;
            blockRegTest.nBits    = bnProofOfWorkLimit.GetCompact();
            blockRegTest.nNonce   = 2;

            printf("RegTest blockRegTest.GetHash() == %s\n", blockRegTest.GetHash().ToString().c_str());
            printf("RegTest blockRegTest.hashMerkleRoot == %s\n", blockRegTest.hashMerkleRoot.ToString().c_str());
            printf("RegTest blockRegTest.nBits = 0x%08x\n", blockRegTest.nBits);

            unsigned int nFile;
            unsigned int nBlockPos;
            if (!blockRegTest.WriteToDisk(nFile, nBlockPos))
                return error("RegTestLoadBlockIndex() : writing genesis block to disk failed");

            uint256 hashRegTestGenesis = blockRegTest.GetHash();
            if (!blockRegTest.AddToBlockIndex(nFile, nBlockPos, hashRegTestGenesis))
                return error("RegTestLoadBlockIndex() : genesis block not accepted");

            printf("RegTest genesis block initialized: %s\n", hashRegTestGenesis.ToString().c_str());
        }
        else if(fTestNet)
        {
            const char* pszTimestampTestNet = "Innova Public IDAG Hidden Finality Testnet | May 26 2026 | Epoch-Root FCMP";
            CTransaction txNewTestNet;

            txNewTestNet.nTime = 1779753600;
            txNewTestNet.vin.resize(1);
            txNewTestNet.vout.resize(1);
            txNewTestNet.vin[0].scriptSig = CScript() << 0 << CBigNum(42) << vector<unsigned char>((const unsigned char*)pszTimestampTestNet, (const unsigned char*)pszTimestampTestNet + strlen(pszTimestampTestNet));
            txNewTestNet.vout[0].SetEmpty();

            CBlock blocktest;
            blocktest.vtx.push_back(txNewTestNet);
            blocktest.hashPrevBlock = 0;
            blocktest.hashMerkleRoot = blocktest.BuildMerkleTree();
            blocktest.nTime    = 1779753600;
            blocktest.nVersion = 1;
            blocktest.nBits    = bnProofOfWorkLimit.GetCompact();
            blocktest.nNonce   = 127761;

            if (false && (blocktest.GetHash() != hashGenesisBlockTestNet))
            {
            // This will figure out a valid hash and Nonce if you're
            // creating a different genesis block:
                uint256 hashTarget = CBigNum().SetCompact(blocktest.nBits).getuint256();
                while (blocktest.GetHash() > hashTarget)
                {
                    ++blocktest.nNonce;
                    if (blocktest.nNonce == 0)
                    {
                        printf("NONCE WRAPPED, incrementing time");
                        ++blocktest.nTime;
                    }
                }
            }
            blocktest.print();
            printf("TestNet blocktest.GetHash() == %s\n", blocktest.GetHash().ToString().c_str());
            printf("TestNet blocktest.hashMerkleRoot == %s\n", blocktest.hashMerkleRoot.ToString().c_str());
            printf("TestNet blocktest.nTime = %u \n", blocktest.nTime);
            printf("TestNet blocktest.nNonce = %u \n", blocktest.nNonce);


            //// debug print
            if (blocktest.hashMerkleRoot != uint256("0xa18a28c4cde90e5c637c63715018a466511dd22eccd8f371512eec3074b1b19d"))
                return error("TestNetLoadBlockIndex() : invalid testnet genesis merkle root %s", blocktest.hashMerkleRoot.ToString().c_str());
            blocktest.print();
            if (blocktest.GetHash() != hashGenesisBlockTestNet)
                return error("TestNetLoadBlockIndex() : invalid testnet genesis hash %s", blocktest.GetHash().ToString().c_str());
            if (!blocktest.CheckBlock())
                return error("TestNetLoadBlockIndex() : testnet genesis block validation failed");

            // -- debug print
            if (fDebugChain)
            {
                printf("Initialised Innova TestNet genesis block:\n");
                blocktest.print();
            };

            // Start new block file
            unsigned int nFile;
            unsigned int nBlockPos;
            if (!blocktest.WriteToDisk(nFile, nBlockPos))
                return error("TestNetLoadBlockIndex() : writing genesis block to disk failed");
            if (!blocktest.AddToBlockIndex(nFile, nBlockPos, hashGenesisBlockTestNet))
                return error("TestNetLoadBlockIndex() : Testnet genesis block not accepted");

        } else {

            const char* pszTimestamp = "Innova Blockchain starts on 12/10/2019";
            CTransaction txNew;
            txNew.nTime = 1576002227;
            txNew.vin.resize(1);
            txNew.vout.resize(1);
            txNew.vin[0].scriptSig = CScript() << 0 << CBigNum(42) << vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
            txNew.vout[0].SetEmpty();

            CBlock block;
            block.vtx.push_back(txNew);
            block.hashPrevBlock = 0;
            block.hashMerkleRoot = block.BuildMerkleTree();
            block.nTime    = 1576002227;
            block.nVersion = 1;
            block.nBits    = bnProofOfWorkLimit.GetCompact();
            block.nNonce   = 253080;

            if (false && (block.GetHash() != hashGenesisBlock)) {
            // This will figure out a valid hash and Nonce if you're
            // creating a different genesis block:
                uint256 hashTarget = CBigNum().SetCompact(block.nBits).getuint256();
                while (block.GetHash() > hashTarget)
                {
                    ++block.nNonce;
                    if (block.nNonce == 0)
                    {
                        printf("NONCE WRAPPED, incrementing time");
                        ++block.nTime;
                    }
                }
            }
            block.print();
            printf("block.GetHash() == %s\n", block.GetHash().ToString().c_str());
            printf("block.hashMerkleRoot == %s\n", block.hashMerkleRoot.ToString().c_str());
            printf("block.nTime = %u \n", block.nTime);
            printf("block.nNonce = %u \n", block.nNonce);


            //// debug print
            assert(block.hashMerkleRoot == uint256("0x7fe3177ea86b03a9c8773b32a3db36f32f4011bec4a0724032c36bc1c9d569a0"));
            block.print();
            assert(block.GetHash() == hashGenesisBlock);
            assert(block.CheckBlock());

            // -- debug print
            if (fDebugChain)
            {
                printf("Initialised genesis block:\n");
                block.print();
            };

            // Start new block file
            unsigned int nFile;
            unsigned int nBlockPos;
            if (!block.WriteToDisk(nFile, nBlockPos))
                return error("LoadBlockIndex() : writing genesis block to disk failed");
            if (!block.AddToBlockIndex(nFile, nBlockPos, hashGenesisBlock))
                return error("LoadBlockIndex() : genesis block not accepted");
        }
    }

    return true;
}



void PrintBlockTree()
{
    AssertLockHeld(cs_main);
    // pre-compute tree structure
    map<CBlockIndex*, vector<CBlockIndex*> > mapNext;
    for (map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.begin(); mi != mapBlockIndex.end(); ++mi)
    {
        CBlockIndex* pindex = (*mi).second;
        mapNext[pindex->pprev].push_back(pindex);
        // test
        //while (rand() % 3 == 0)
        //    mapNext[pindex->pprev].push_back(pindex);
    }

    vector<pair<int, CBlockIndex*> > vStack;
    vStack.push_back(make_pair(0, pindexGenesisBlock));

    int nPrevCol = 0;
    while (!vStack.empty())
    {
        int nCol = vStack.back().first;
        CBlockIndex* pindex = vStack.back().second;
        vStack.pop_back();

        // print split or gap
        if (nCol > nPrevCol)
        {
            for (int i = 0; i < nCol-1; i++)
                printf("| ");
            printf("|\\\n");
        }
        else if (nCol < nPrevCol)
        {
            for (int i = 0; i < nCol; i++)
                printf("| ");
            printf("|\n");
       }
        nPrevCol = nCol;

        // print columns
        for (int i = 0; i < nCol; i++)
            printf("| ");

        // print item
        CBlock block;
        block.ReadFromDisk(pindex);
        printf("%d (%u,%u) %s  %08x  %s  mint %7s  tx %" PRIszu"",
            pindex->nHeight,
            pindex->nFile,
            pindex->nBlockPos,
            block.GetHash().ToString().c_str(),
            block.nBits,
            DateTimeStrFormat("%x %H:%M:%S", block.GetBlockTime()).c_str(),
            FormatMoney(pindex->nMint).c_str(),
            block.vtx.size());

        //PrintWallets(block);

        // put the main time-chain first
        vector<CBlockIndex*>& vNext = mapNext[pindex];
        for (unsigned int i = 0; i < vNext.size(); i++)
        {
            if (vNext[i]->pnext)
            {
                swap(vNext[0], vNext[i]);
                break;
            }
        }

        // iterate children
        for (unsigned int i = 0; i < vNext.size(); i++)
            vStack.push_back(make_pair(nCol+i, vNext[i]));
    }
}

// A frame carrying the genesis block is already indexed, so ProcessBlock
// rejects it. That is not an import failure and must not fail the replay gate.
static bool ImportFrameIsIndexedGenesis(const CBlock& block)
{
    return pindexGenesisBlock != NULL &&
           block.GetHash() == GetGenesisBlockHash();
}

bool LoadExternalBlockFile(FILE* fileIn, bool fRepairOnly)
{
    int64_t nStart = GetTimeMillis();

    int nLoaded = 0;
    int nFailed = 0;
    int nSkipped = 0;
    {
        LOCK(cs_main);
        CAutoFile blkdat(fileIn, SER_DISK, CLIENT_VERSION);
        unsigned int nPos = 0;
        while (nPos != (unsigned int)-1 && blkdat.good() && !fRequestShutdown &&
               (!fRepairOnly || IsBlockDataRepairPending()))
        {
            unsigned char pchData[65536];
            do {
                fseek(blkdat, nPos, SEEK_SET);
                int nRead = fread(pchData, 1, sizeof(pchData), blkdat);
                if (nRead <= 8)
                {
                    nPos = (unsigned int)-1;
                    break;
                }
                void* nFind = memchr(pchData, pchMessageStart[0], nRead+1-sizeof(pchMessageStart));
                if (nFind)
                {
                    if (memcmp(nFind, pchMessageStart, sizeof(pchMessageStart))==0)
                    {
                        nPos += ((unsigned char*)nFind - pchData) + sizeof(pchMessageStart);
                        break;
                    }
                    nPos += ((unsigned char*)nFind - pchData) + 1;
                }
                else
                    nPos += sizeof(pchData) - sizeof(pchMessageStart) + 1;
            } while(!fRequestShutdown);
            if (nPos == (unsigned int)-1)
                break;
            // Process each frame inside its own try, and ALWAYS advance nPos past a
            // rejected/corrupt frame, so one bad frame can neither abort the rest of
            // the file nor make the scanner re-walk block content as if it were magic.
            try {
                fseek(blkdat, nPos, SEEK_SET);
                unsigned int nSize = 0;
                blkdat >> nSize;
                if (nSize == 0 || nSize > ADAPTIVE_BLOCK_CEILING)
                {
                    nPos += 4;          // bogus size: skip the field and resync on the next magic
                    nFailed++;
                    continue;
                }
                CBlock block;
                blkdat >> block;
                nPos += 4 + nSize;      // advance regardless of accept/reject
                if (fRepairOnly && !IsBlockDataRepairQueued(block.GetHash()))
                    continue;
                if (ProcessBlock(NULL, &block))
                    nLoaded++;
                else if (ImportFrameIsIndexedGenesis(block))
                    nSkipped++;
                else
                {
                    nFailed++;
                    printf("LoadExternalBlockFile: REJECTED %s (prev %s) -- see the "
                           "preceding error for the failing check\n",
                           block.GetHash().ToString().c_str(),
                           block.hashPrevBlock.ToString().c_str());
                }
            }
            catch (std::exception &e) {
                printf("%s() : frame near pos %u skipped: %s\n", __PRETTY_FUNCTION__, nPos, e.what());
                nPos += 4;              // resync past the bad frame
                nFailed++;
            }
            if (((nLoaded + nFailed) % 10000) == 0 && (nLoaded + nFailed) > 0)
                printf("LoadExternalBlockFile: %d loaded, %d failed (%" PRId64"ms)\n",
                       nLoaded, nFailed, GetTimeMillis() - nStart);
        }
    }
    printf("Loaded %i blocks (%i failed, %i already-indexed genesis) from external file in %" PRId64"ms\n",
           nLoaded, nFailed, nSkipped, GetTimeMillis() - nStart);
    // Import is the only cold connect-from-genesis path, and the node may exit
    // before RPC is reachable, so emit the phase breakdown here as well.
    if (fBlockProfile)
        printf("%s", BlockProfileReport().c_str());
    // A history-replay gate is evidence only when every framed block was
    // accepted.  Partial import with one or more rejected/corrupt frames must
    // never be reported as a successful replay.
    return (nLoaded + nSkipped) > 0 && nFailed == 0 && !fRequestShutdown;
}

//////////////////////////////////////////////////////////////////////////////
//
// Warnings
//

string GetWarnings(string strFor)
{
    int nPriority = 0;
    string strStatusBar;
    string strRPC;

    if (GetBoolArg("-testsafemode"))
        strRPC = "test";

    // Misc warnings like out of disk space and clock is wrong
    if (strMiscWarning != "")
    {
        nPriority = 1000;
        strStatusBar = strMiscWarning;
    }

    if (strFor == "statusbar")
        return strStatusBar;
    else if (strFor == "rpc")
        return strRPC;
    assert(!"GetWarnings() : invalid parameter");
    return "error";
}








//////////////////////////////////////////////////////////////////////////////
//
// Messages
//


bool static AlreadyHave(CTxDB& txdb, const CInv& inv)
{
    switch (inv.type)
    {
    case MSG_TX:
        {
        bool txInMap = false;
        txInMap = mempool.exists(inv.hash);
        return txInMap ||
               mapOrphanTransactions.count(inv.hash) ||
               txdb.ContainsTx(inv.hash);
        }

    case MSG_BLOCK:
        return mapBlockIndex.count(inv.hash) ||
               mapOrphanBlocks.count(inv.hash) ||
               IsTransientlyHeld(inv.hash);
    case MSG_SPORK:
        return true;
    case MSG_COLLATERALNODE_WINNER:
        return mapSeenCollateralnodeVotes.count(inv.hash);
    }
    // Don't know what it is, just say we already got one
    return true;
}

// Called with cs_vRecvMsg, without cs_main or cs_vSend.
void static ProcessGetData(CNode* pfrom)
{
    if (fDebugNet)
        printf("ProcessGetData\n");

    int nBlockBatchLimit = GetArg("-getdatablockbatch", MAX_BLOCKS_IN_FLIGHT_PER_PEER);
    nBlockBatchLimit = std::max(1, std::min(nBlockBatchLimit, (int)MAX_BLOCKS_IN_FLIGHT_PER_PEER));
    int nBlocksServed = 0;
    vector<CInv> vNotFound;
    std::deque<CInv>::iterator it = pfrom->vRecvGetData.begin();

    while (it != pfrom->vRecvGetData.end())
    {
        if (pfrom->SendBufferFull())
            break;
        if (fShutdown)
            break;
        boost::this_thread::interruption_point();
        const CInv inv = *it++;

        if (inv.type == MSG_BLOCK || inv.type == MSG_FILTERED_BLOCK)
        {
            unsigned int nFile = 0, nBlockPos = 0;
            bool fFound = false, fHistorical = false;
            uint256 hashTip;
            {
                LOCK(cs_main);
                map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(inv.hash);
                if (mi != mapBlockIndex.end() && mi->second)
                {
                    // Keep only values: the index may disappear during the read.
                    nFile = mi->second->nFile;
                    nBlockPos = mi->second->nBlockPos;
                    fFound = true;
                    static const int nOneWeek = 7 * 24 * 60 * 60;
                    fHistorical = pindexBest &&
                        pindexBest->GetBlockTime() - mi->second->GetBlockTime() > nOneWeek;
                }
                hashTip = hashBestChain;
            }

            if (fFound && CNode::OutboundTargetReached(true) &&
                (fHistorical || inv.type == MSG_BLOCK) && !pfrom->fWhitelisted)
            {
                printf("net historical block serving limit reached, disconnected peer=%d\n", pfrom->GetId());
                pfrom->MarkDisconnect("historical-block-serving-limit");
                break;
            }

            CBlock block;
            if (!fFound || !block.ReadFromDisk(nFile, nBlockPos) || block.GetHash() != inv.hash)
            {
                vNotFound.push_back(inv);
            }
            else
            {
                const int nVersion = std::min(pfrom->nVersion, PROTOCOL_VERSION);
                bool fSent = false;
                if (inv.type == MSG_FILTERED_BLOCK)
                {
                    CMerkleBlock merkleBlock;
                    bool fHaveFilter = false;
                    {
                        LOCK(pfrom->cs_filter);
                        if (pfrom->pfilter)
                        {
                            merkleBlock = CMerkleBlock(block, *pfrom->pfilter);
                            fHaveFilter = true;
                        }
                    }
                    if (fHaveFilter)
                    {
                        CDataStream ss(SER_NETWORK, nVersion);
                        ss << merkleBlock;
                        pfrom->PushMessage("merkleblock", ss);
                        typedef std::pair<unsigned int, uint256> PairType;
                        for (const PairType& pair : merkleBlock.vMatchedTxn)
                        {
                            bool fKnown;
                            {
                                LOCK(pfrom->cs_inventory);
                                fKnown = pfrom->setInventoryKnown.count(CInv(MSG_TX, pair.second)) != 0;
                            }
                            if (!fKnown)
                            {
                                CDataStream ssTx(SER_NETWORK, nVersion);
                                ssTx << block.vtx[pair.first];
                                pfrom->PushMessage("tx", ssTx);
                            }
                        }
                        fSent = true;
                    }
                }
                else
                {
                    CDataStream ss(SER_NETWORK, nVersion);
                    ss << block;
                    pfrom->PushMessage("block", ss);
                    fSent = true;
                }

                if (fSent && inv.hash == pfrom->hashContinue)
                {
                    // Continue only after the requested block was sent.
                    vector<CInv> vInv(1, CInv(MSG_BLOCK, hashTip));
                    pfrom->PushMessage("inv", vInv);
                    pfrom->hashContinue = 0;
                }
            }
        }
        else if (inv.IsKnownType())
        {
            CDataStream ss(SER_NETWORK, std::min(pfrom->nVersion, PROTOCOL_VERSION));
            bool fFound = false;
            const bool fLogTx = inv.type == MSG_TX && (fDebugNet || GetBoolArg("-debugtxrelay", false));
            if (fLogTx)
                printf("TXRELAY getdata tx=%s peer=%s\n",
                       inv.hash.ToString().substr(0,10).c_str(), pfrom->addr.ToString().c_str());
            const char* pszSource = "notfound";
            const char* pszCommand = inv.GetCommand();
            // A stem-phase tx is served only to its stem peer.
            const bool fStemWithheld = inv.type == MSG_TX && IsDandelionStemPhase(inv.hash) &&
                                       !dandelionRouter.IsStemPeer(pfrom->GetId());
            if (fStemWithheld)
                fFound = false;
            else
            {
                LOCK(cs_mapRelay);
                map<CInv, CDataStream>::const_iterator mi = mapRelay.find(inv);
                if (mi != mapRelay.end())
                {
                    ss = mi->second;
                    fFound = true;
                    pszSource = "serve-relay";
                }
            }
            if (!fFound && !fStemWithheld && inv.type == MSG_TX)
            {
                CTransaction tx;
                if (mempool.lookup(inv.hash, tx))
                {
                    ss << tx;
                    fFound = true;
                    pszSource = "serve-mempool";
                }
            }
            if (!fFound && inv.type == MSG_COLLATERALNODE_WINNER)
            {
                LOCK(cs_main);
                if (mapSeenCollateralnodeVotes.count(inv.hash))
                {
                    ss << mapSeenCollateralnodeVotes[inv.hash] << 0;
                    pszCommand = "mnw";
                    fFound = true;
                }
            }
            if (fFound)
                pfrom->PushMessage(pszCommand, ss);
            else
                vNotFound.push_back(inv);
            if (fLogTx)
                printf("TXRELAY %s tx=%s peer=%s\n", pszSource,
                       inv.hash.ToString().substr(0,10).c_str(), pfrom->addr.ToString().c_str());
        }

        g_signals.Inventory(inv.hash);
        if ((inv.type == MSG_BLOCK || inv.type == MSG_FILTERED_BLOCK) &&
            ++nBlocksServed >= nBlockBatchLimit)
            break;
    }

    pfrom->vRecvGetData.erase(pfrom->vRecvGetData.begin(), it);
    if (!vNotFound.empty())
        pfrom->PushMessage("notfound", vNotFound);
}

// The message start string is designed to be unlikely to occur in normal data.
// The characters are rarely used upper ASCII, not valid as UTF-8, and produce
// a large 4-byte int at any alignment.
unsigned char pchMessageStart[4] = { 0xfa, 0xf4, 0x3f, 0xb7 };

// Headers from the requester's fork toward a stop block off the main chain, oldest first, up to
// nLimit. Index pointers only; stops before the first invalid block. False when not a side branch.
bool CollectSideBranchHeaders(const std::set<uint256>& setHave, CBlockIndex* pindexMainFork,
                              CBlockIndex* pindexStop, unsigned int nLimit, std::vector<CBlockIndex*>& vOut)
{
    static const size_t MAX_SIDE_BRANCH_WALK = 10000;
    vOut.clear();
    if (!pindexStop || pindexStop->IsInMainChain() || nLimit == 0)
        return false;
    std::vector<CBlockIndex*> vBranch;
    CBlockIndex* p = pindexStop;
    for (; p && !p->IsInMainChain() && !setHave.count(p->GetBlockHash()); p = p->pprev)
    {
        if (vBranch.size() >= MAX_SIDE_BRANCH_WALK)
            return false;
        vBranch.push_back(p);
    }
    if (!p)
        return false;
    if (p->IsInMainChain() && !setHave.count(p->GetBlockHash()) &&
        pindexMainFork && pindexMainFork->IsInMainChain() && pindexMainFork->nHeight < p->nHeight)
    {
        for (CBlockIndex* m = pindexMainFork->pnext; m && vOut.size() < nLimit; m = m->pnext)
        {
            vOut.push_back(m);
            if (m == p)
                break;
        }
        if (vOut.empty() || vOut.back() != p)
            return true;
    }
    for (std::vector<CBlockIndex*>::reverse_iterator it = vBranch.rbegin(); it != vBranch.rend() && vOut.size() < nLimit; ++it)
    {
        if ((*it)->IsInvalid())
            break;
        vOut.push_back(*it);
    }
    return true;
}

// The main chain holds the checkpoint, so an unknown header at or below its height is off it.
bool HeaderForksBelowCheckpoint(int nHeaderHeight, int nBestHeight, int nCheckpointHeight)
{
    return nCheckpointHeight > 0 && nBestHeight >= nCheckpointHeight && nHeaderHeight <= nCheckpointHeight;
}

bool HeadersRequestOpen(bool fOutstanding, int64_t nSent, int64_t nNow)
{
    return fOutstanding && nNow - nSent <= HEADERS_REPLY_WAIT;
}

bool HeadersRequestUnanswered(bool fOutstanding, int64_t nSent, int64_t nNow)
{
    return fOutstanding && nNow - nSent > HEADERS_REPLY_WAIT;
}

bool ShouldExtendHeaderFetch(size_t nQueued, size_t nNext, int nTailHeight, int nPeerHeight,
                             bool fRequestOpen, int64_t nLastSent, int64_t nNow)
{
    if (fRequestOpen || nQueued == 0 || nPeerHeight <= nTailHeight)
        return false;
    // At most once a second, so replies that add nothing do not spin.
    if (nNow - nLastSent < 1)
        return false;
    const size_t nLeft = nNext < nQueued ? nQueued - nNext : 0;
    return nLeft < HEADER_FETCH_REFILL;
}

bool MergeHeaderFetchRun(std::vector<uint256>& vQueue, size_t& nNext, int& nTailHeight,
                         const uint256& hashRunParent, bool fParentIndexed,
                         const std::vector<uint256>& vRun, int nRunTailHeight)
{
    if (vRun.empty())
        return true;
    if (!vQueue.empty() && hashRunParent == vQueue.back())
    {
        if (vQueue.size() - std::min(nNext, vQueue.size()) + vRun.size() > HEADER_FETCH_MAX)
            return false;
        vQueue.insert(vQueue.end(), vRun.begin(), vRun.end());
    }
    else if (nNext >= vQueue.size() || (fParentIndexed && nRunTailHeight > nTailHeight))
    {
        // A run from the index reaching past the tail is the peer's current chain and replaces
        // an unlinked queue; a shorter one, such as a side branch, leaves it in place.
        if (vRun.size() > HEADER_FETCH_MAX)
            return false;
        vQueue = vRun;
        nNext = 0;
    }
    else
        return false;
    nTailHeight = nRunTailHeight;
    if (nNext >= HEADER_FETCH_COMPACT)
    {
        vQueue.erase(vQueue.begin(), vQueue.begin() + nNext);
        nNext = 0;
    }
    return true;
}

int64_t SyncRoundInterval(int nIdleRounds)
{
    if (nIdleRounds <= 0)
        return SYNC_ROUND_INTERVAL;
    if (nIdleRounds >= 5)
        return SYNC_ROUND_INTERVAL_MAX;
    return std::min(SYNC_ROUND_INTERVAL << nIdleRounds, SYNC_ROUND_INTERVAL_MAX);
}

int NextSyncRoundIdle(int nIdleRounds, bool fHeightUnchanged, bool fPeerDelivered)
{
    if (fHeightUnchanged || !fPeerDelivered)
        return std::min(nIdleRounds + 1, 16);
    return 0;
}

int SyncRoundPeerHeight(int nBestKnownHeight, int nChainHeight, int nIdleRounds, bool fRecentDelivery)
{
    // A claimed height counts only until rounds go idle with no recent delivery from the peer.
    if (nIdleRounds >= SYNC_ROUND_CLAIM_IDLE && !fRecentDelivery)
        return nBestKnownHeight;
    return std::max(nBestKnownHeight, nChainHeight);
}

bool ShouldStartSyncRound(size_t nPending, int nPeerHeight, int nOurHeight, int64_t nLastRound,
                          int nIdleRounds, int64_t nNow)
{
    if (nPending >= SYNC_ROUND_LOW_WATER)
        return false;
    // Pending requests already cover that much of the gap; the margin keeps a node at the
    // tip from asking on every announced block.
    if ((int64_t)nPeerHeight <= (int64_t)nOurHeight + (int64_t)nPending + SYNC_ROUND_MARGIN)
        return false;
    return nNow - nLastRound >= SyncRoundInterval(nIdleRounds);
}

bool IsSyncStalled(bool fPeerAhead, bool fStaleInFlight, int64_t nSincePeerBlock,
                   int64_t nSinceChainProgress)
{
    if (nSincePeerBlock <= SYNC_STALL_WAIT)
        return false;
    if (fStaleInFlight)
        return true;
    return fPeerAhead && nSinceChainProgress > SYNC_STALL_WAIT;
}

CNode* SelectBlockReassignPeer(const std::vector<CNode*>& vPeers, const CNode* pnodeStalled,
                               int nHeight)
{
    CNode* pnodeBest = NULL;
    for (CNode* pnode : vPeers)
    {
        if (!pnode || pnode == pnodeStalled || pnode->fClient || pnode->fDisconnect ||
            pnode->nVersion == 0)
            continue;
        if (std::max(pnode->nBestKnownHeight, pnode->nChainHeight) <= nHeight)
            continue;
        if (pnode->setBlocksInFlight.size() >= MAX_BLOCKS_IN_FLIGHT_PER_PEER)
            continue;
        if (pnodeBest == NULL || pnode->nLastBlockDelivered > pnodeBest->nLastBlockDelivered ||
            (pnode->nLastBlockDelivered == pnodeBest->nLastBlockDelivered &&
             pnode->setBlocksInFlight.size() < pnodeBest->setBlocksInFlight.size()))
            pnodeBest = pnode;
    }
    return pnodeBest;
}

// Hands a stalled peer's released requests to another peer. Returns the number queued.
// Runs under pto->cs_vSend, so cs_vNodes is only tried: other threads take it before cs_vSend.
unsigned int ReassignStaleBlockRequests(CNode* pnodeStalled, const std::vector<uint256>& vStale,
                                        int nHeight, int64_t nNow, int& nToPeer)
{
    nToPeer = -1;
    if (vStale.empty())
        return 0;
    TRY_LOCK(cs_vNodes, lockNodes);
    if (!lockNodes)
        return 0;
    CNode* pnodeTo = SelectBlockReassignPeer(vNodes, pnodeStalled, nHeight);
    if (pnodeTo == NULL)
        return 0;
    unsigned int nQueued = 0;
    for (const uint256& hash : vStale)
    {
        if (IsBlockDeclinedByPeer(pnodeTo->GetId(), hash, nNow))
            continue;
        pnodeTo->AskFor(CInv(MSG_BLOCK, hash));
        nQueued++;
    }
    if (nQueued > 0)
        nToPeer = (int)pnodeTo->GetId();
    return nQueued;
}

void ReleaseExpiredBlockRequests(CNode* pnode)
{
    if (pnode->vExpiredBlockRequests.empty())
        return;
    LOCK(cs_mapAlreadyAskedFor);
    for (const std::pair<uint256, int64_t>& expired : pnode->vExpiredBlockRequests)
    {
        std::map<CInv, int64_t>::iterator mi = mapAlreadyAskedFor.find(CInv(MSG_BLOCK, expired.first));
        // Only this peer's own request: a later ask by another peer keeps its entry.
        if (mi != mapAlreadyAskedFor.end() && mi->second < (expired.second + 1) * 1000000)
            mapAlreadyAskedFor.erase(mi);
    }
    pnode->vExpiredBlockRequests.clear();
}

void PruneStaleBlockAskRecords(int64_t nNowUs)
{
    const int64_t nTimeoutUs = CNode::BlockInFlightTimeout() * 1000000;
    const int64_t nCutoff = nNowUs - nTimeoutUs;
    // Asks pushed further ahead than one timeout are repeat announcements, not live requests.
    const int64_t nCeiling = nNowUs + nTimeoutUs;
    LOCK(cs_mapAlreadyAskedFor);
    for (std::map<CInv, int64_t>::iterator it = mapAlreadyAskedFor.begin(); it != mapAlreadyAskedFor.end(); )
    {
        if (it->first.type == MSG_BLOCK && (it->second < nCutoff || it->second > nCeiling))
            mapAlreadyAskedFor.erase(it++);
        else
            ++it;
    }
}

void CNode::PushGetHeaders(const CBlockLocator& locator, const uint256& hashStop)
{
    const int64_t nNow = GetTime();
    if (!fGetHeadersOutstanding)
        nGetHeadersFirstSent = nNow;
    fGetHeadersOutstanding = true;
    nGetHeadersSent = nNow;
    PushMessage("getheaders", locator, hashStop);
}

// Header hashes and PoW verdicts, computed without cs_main. Legacy PoS headers carry nNonce == 0,
// so whether the verdict applies is decided under the lock, where the parent height is known.
void PrecheckHeaders(const std::vector<CBlock>& vHeaders, std::vector<uint256>& vHashOut,
                     std::vector<char>& vPowOkOut)
{
    vHashOut.resize(vHeaders.size());
    vPowOkOut.resize(vHeaders.size());
    for (size_t i = 0; i < vHeaders.size(); i++)
    {
        vHashOut[i] = vHeaders[i].GetHash();
        vPowOkOut[i] = CheckProofOfWork(vHashOut[i], vHeaders[i].nBits) ? 1 : 0;
    }
}

bool static ProcessMessage(CNode* pfrom, string strCommand, CDataStream& vRecv, int64_t nTimeReceived)
{
    if (StartupRecoveryActive())
    {
        if (strCommand == "block")
        {
            if (pfrom->nVersion == 0)
                return false;
            CBlock block;
            vRecv >> block;
            LOCK(cs_main);
            auto it = mapBlockDataRepair.find(block.GetHash());
            return it == mapBlockDataRepair.end() || RepairBlockData(block, it->second);
        }
        if (strCommand != "version" && strCommand != "verack" &&
            strCommand != "ping" && strCommand != "pong" && strCommand != "getdata")
            return true;
    }
    RandAddSeedPerfmon();
    if (fDebugNet)
        printf("received: %s (%" PRIszu" bytes)\n", strCommand.c_str(), vRecv.size());
    if (mapArgs.count("-dropmessagestest") && GetRand(atoi(mapArgs["-dropmessagestest"])) == 0)
    {
        printf("dropmessagestest DROPPING RECV MESSAGE\n");
        return true;
    }

    if (strCommand == "version")
    {
        // Each connection can only send one version message
        if (pfrom->nVersion != 0)
        {
            pfrom->Misbehaving(1, "duplicate version message");
            return false;
        }

        int64_t nTime;
        CAddress addrMe;
        CAddress addrFrom;
        uint64_t nNonce = 1;
        vRecv >> pfrom->nVersion >> pfrom->nServices >> nTime >> addrMe;

        if (pfrom->nVersion < MIN_PEER_PROTO_VERSION)
        {
            printf("peer %s version %d is below %d; disconnecting\n",
                   pfrom->addr.ToString().c_str(), pfrom->nVersion, MIN_PEER_PROTO_VERSION);
            pfrom->MarkDisconnect("proto-version-too-old");
            return false;
        }

        if (!vRecv.empty())
            vRecv >> addrFrom >> nNonce;
        if (!vRecv.empty())
        {
            vRecv >> pfrom->strSubVer;
            if (pfrom->strSubVer.size() > 256)
                pfrom->strSubVer.resize(256);
        }
        if (!vRecv.empty())
        {
            vRecv >> pfrom->nChainHeight;
            pfrom->UpdateBestKnownBlock(pfrom->nChainHeight, uint256(0));
        }

        printf("ProcessMessage(): peer=%s using SubVer=%s\n", pfrom->addr.ToString().c_str(), pfrom->strSubVer.c_str());

        if (pfrom->fInbound && addrMe.IsRoutable())
        {
            pfrom->addrLocal = addrMe;
            SeenLocal(addrMe);
        }

        // Disconnect if we connected to ourself
        if (nNonce == nLocalHostNonce && nNonce > 1)
        {
            printf("connected to self at %s, disconnecting\n", pfrom->addr.ToString().c_str());
            pfrom->MarkDisconnect("connected-to-self");
            return true;
        }

        // record my external IP reported by peer
        if (addrFrom.IsRoutable() && addrMe.IsRoutable())
            addrSeenByPeer = addrMe;


        pfrom->fClient = !(pfrom->nServices & NODE_NETWORK);

        if (GetBoolArg("-synctime", true))
            AddTimeData(pfrom->addr, nTime);

        // BIP155: sent before verack; peers that do not know it ignore it
        pfrom->PushMessage("sendaddrv2");

        // Change version
        pfrom->PushMessage("verack");
        pfrom->ssSend.SetVersion(min(pfrom->nVersion, PROTOCOL_VERSION));

        if (!pfrom->fInbound)
        {
            // Advertise our address
            if (!fNoListen && !IsInitialBlockDownload())
            {
                CAddress addr = GetLocalAddress(&pfrom->addr);
                if (addr.IsRoutable())
                    pfrom->PushAddress(addr);
            }

            pfrom->PushMessage("getaddr");
            pfrom->fGetAddr = true;
            addrman.Good(pfrom->addr);
        } else {
            if (((CNetAddr)pfrom->addr) == (CNetAddr)addrFrom)
            {
                addrman.Add(addrFrom, addrFrom);
                addrman.Good(addrFrom);
            }
        }

        // Ask every node for the collateralnode list straight away. The push
        // stamps nLastDseg, so the first periodic refresh measures from this
        // request and not from the moment the socket was created.
        PushCollateralnodeListRequest(pfrom);
        // And for the current epoch's finality votes: pending votes live in memory only, so
        // a node that restarted inside an inclusion window has none until it asks.
        if (nBestHeight >= FORK_HEIGHT_FINALITY)
            pfrom->PushMessage("fvreq", GetEpochForHeight(nBestHeight));

        // Ask every eligible network peer for catch-up work. Per-peer
        // PushGetBlocks throttling keeps reconnect loops from spamming.
        if (!pfrom->fClient && !pfrom->fOneShot &&
            (pfrom->nBestKnownHeight < 0 || pfrom->nBestKnownHeight > (nBestHeight - 144)))
        {
            pfrom->PushGetHeaders(CBlockLocator(pindexBest), uint256(0));
        }

        pfrom->fSuccessfullyConnected = true;
        pfrom->fRelayTxes = true;

        printf("receive version message: version %d, blocks=%d, us=%s, them=%s, peer=%s\n", pfrom->nVersion, pfrom->nChainHeight, addrMe.ToString().c_str(), addrFrom.ToString().c_str(), pfrom->addr.ToString().c_str());

        cPeerBlockCounts.input(pfrom->nBestKnownHeight >= 0 ? pfrom->nBestKnownHeight : pfrom->nChainHeight);
    }


    else if (pfrom->nVersion == 0)
    {
        // Must have a version message before anything else, as it is sent as soon as the socket opens
        pfrom->Misbehaving(1, "message before version");
        if (fDebug) printf("net: received an out-of-sequence %s from peer at %s\n", strCommand.c_str(), pfrom->addr.ToString().c_str());
        // Do not disconnect when the version is queued but not dispatched: fDisconnect stops
        // ProcessMessages from ever reading it.
        if (pfrom->nMisbehavior > 10 || pfrom->nTimeConnected < GetTime() - 10)
            pfrom->MarkDisconnect("message-before-version");
        return false;
    }


    else if (strCommand == "verack")
    {
        pfrom->SetRecvVersion(min(pfrom->nVersion, PROTOCOL_VERSION));
        printf("net: received verack from peer version %d (recvVersion: %d) at %s\n", pfrom->nVersion, pfrom->nRecvVersion, pfrom->addr.ToString().c_str());

        // -sendheaders=0 (regtest only) keeps the peer announcing by inv, as a
        // peer from before headers announcements does.
        if (!fRegTest || GetBoolArg("-sendheaders", true))
            pfrom->PushMessage("sendheaders");

        if (fSPVMode)
        {
            printf("SPV: Requesting headers from peer %s\n", pfrom->addr.ToString().c_str());
            pfrom->PushMessage("getheaders", CBlockLocator(pindexBest), uint256(0));
        }
    }


    else if (strCommand == "sendheaders")
    {
        LOCK(cs_main);
        pfrom->fPreferHeaders = true;
        if (fDebug)
            printf("peer=%s enabled headers-first announcements\n", pfrom->addr.ToString().c_str());
    }


    else if (strCommand == "sendaddrv2")
    {
        pfrom->fWantsAddrV2 = true;
    }


    else if (strCommand == "addr" || strCommand == "addrv2")
    {
        vector<CAddress> vAddr;
        if (strCommand == "addrv2") {
            CAddrV2Vector wrap(vAddr);
            vRecv >> wrap;
        } else {
            vRecv >> vAddr;
        }

        if (vAddr.size() > 1000)
        {
            pfrom->Misbehaving(20, "addr message too large");
            return error("message addr size() = %" PRIszu"", vAddr.size());
        }

        // Store the new addresses
        vector<CAddress> vAddrOk;
        int64_t nNow = GetAdjustedTime();
        int64_t nSince = nNow - 10 * 60;
        for (CAddress& addr : vAddr)
        {
            if (fShutdown)
                return true;
            if (addr.nTime <= 100000000 || addr.nTime > nNow + 10 * 60)
                addr.nTime = nNow - 5 * 24 * 60 * 60;
            pfrom->AddAddressKnown(addr);
            bool fReachable = IsReachable(addr);
            if (addr.nTime > nSince && !pfrom->fGetAddr && vAddr.size() <= 10 && addr.IsRoutable())
            {
                // Relay to a limited number of other nodes
                {
                    LOCK(cs_vNodes);
                    // Use deterministic randomness to send to the same nodes for 24 hours
                    // at a time so the setAddrKnowns of the chosen nodes prevent repeats
                    static uint256 hashSalt;
                    if (hashSalt == 0)
                        hashSalt = GetRandHash();
                    uint64_t hashAddr = addr.GetHash();
                    uint256 hashRand = hashSalt ^ (hashAddr<<32) ^ ((GetTime()+hashAddr)/(24*60*60));
                    hashRand = Hash(BEGIN(hashRand), END(hashRand));
                    multimap<uint256, CNode*> mapMix;
                    for (CNode* pnode : vNodes)
                    {
                        if (pnode->nVersion < MIN_PEER_PROTO_VERSION)
                            continue;
                        unsigned int nPointer;
                        memcpy(&nPointer, &pnode, sizeof(nPointer));
                        uint256 hashKey = hashRand ^ nPointer;
                        hashKey = Hash(BEGIN(hashKey), END(hashKey));
                        mapMix.insert(make_pair(hashKey, pnode));
                    }
                    int nRelayNodes = fReachable ? 2 : 1; // limited relaying of addresses outside our network(s)
                    for (multimap<uint256, CNode*>::iterator mi = mapMix.begin(); mi != mapMix.end() && nRelayNodes-- > 0; ++mi)
                        ((*mi).second)->PushAddress(addr);
                }
            }
            // Do not store addresses outside our network
            if (fReachable)
                vAddrOk.push_back(addr);
        }
        addrman.Add(vAddrOk, pfrom->addr, 2 * 60 * 60);
        if (vAddr.size() < 1000)
            pfrom->fGetAddr = false;
        if (pfrom->fOneShot) {
            printf("DEBUG-DISCONNECT fOneShot peer=%s\n", pfrom->addr.ToString().c_str());
            pfrom->MarkDisconnect("one-shot-complete");
        }
    }

    else if (strCommand == "inv")
    {
        vector<CInv> vInv;
        vRecv >> vInv;
        if (vInv.size() > MAX_INV_SZ)
        {
            pfrom->Misbehaving(20, "inv message too large");
            return error("message inv size() = %" PRIszu"", vInv.size());
        }

        if (!pfrom->fWhitelisted)
        {
            int64_t nNow = GetTime();
            if (nNow - pfrom->nInvWindowStart >= (int64_t)INV_RATE_LIMIT_WINDOW)
            {
                pfrom->nInvCount = 0;
                pfrom->nInvWindowStart = nNow;
            }
            pfrom->nInvCount += vInv.size();

            bool fSyncing = IsInitialBlockDownload() ||
                            (pindexBest != NULL && pindexBest->GetBlockTime() < GetTime() - 300);
            if (pfrom->nInvCount > INV_RATE_LIMIT_ITEMS && !fSyncing)
            {
                pfrom->Misbehaving(25, "inv rate limit exceeded");
                if (fDebug)
                    printf("inv rate limit exceeded: peer=%s count=%" PRIu64" in %" PRId64"s\n",
                           pfrom->addr.ToString().c_str(), pfrom->nInvCount,
                           nNow - pfrom->nInvWindowStart + INV_RATE_LIMIT_WINDOW);
            }
        }

        unsigned int nLastBlock = (unsigned int)(-1);
        int nBlockCount = 0;
        for (unsigned int nInv = 0; nInv < vInv.size(); nInv++) {
            if (vInv[nInv].type == MSG_BLOCK)
                nBlockCount++;
            if (vInv[vInv.size() - 1 - nInv].type == MSG_BLOCK && nLastBlock == (unsigned int)(-1)) {
                nLastBlock = vInv.size() - 1 - nInv;
            }
        }

        if (nBlockCount > 0)
        {
            pfrom->nBlocksReceivedInBatch = 0;
            pfrom->nExpectedBatchSize = nBlockCount;
            pfrom->fPrefetchSent = false;
            if (nLastBlock != (unsigned int)(-1))
                pfrom->hashLastBlockInBatch = vInv[nLastBlock].hash;
            if (fDebug)
                printf("Prefetch: New batch of %d blocks, last=%s\n", nBlockCount,
                       pfrom->hashLastBlockInBatch.ToString().substr(0,20).c_str());
        }

        LOCK(cs_main);
        CTxDB txdb("r");

        for (unsigned int nInv = 0; nInv < vInv.size(); nInv++)
        {
            const CInv &inv = vInv[nInv];

            if (fShutdown)
                return true;

            boost::this_thread::interruption_point();
            pfrom->AddInventoryKnown(inv);

            bool fAlreadyHave = AlreadyHave(txdb, inv);
            if (inv.type == MSG_BLOCK)
            {
                std::map<uint256, CBlockIndex*>::iterator miKnown = mapBlockIndex.find(inv.hash);
                if (miKnown != mapBlockIndex.end())
                    pfrom->UpdateBestKnownBlock(miKnown->second->nHeight, inv.hash);
            }
            if (fDebugNet)
                printf("  got inventory: %s  %s\n", inv.ToString().c_str(), fAlreadyHave ? "have" : "new");
            if (inv.type == MSG_TX && (fDebugNet || GetBoolArg("-debugtxrelay", false)))
                printf("TXRELAY inv tx=%s peer=%s have=%d\n",
                       inv.hash.ToString().substr(0,10).c_str(),
                       pfrom->addr.ToString().c_str(),
                       fAlreadyHave);
            if (inv.type == MSG_BLOCK && pindexBest != NULL && pindexBest->GetBlockTime() < GetTime() - 300 && fDebug)
                printf("sync inv: %s %s from %s\n", inv.ToString().c_str(), fAlreadyHave ? "HAVE" : "NEW", pfrom->addrName.c_str());

            // The same lift the headers path applies, so a block learned of
            // by inv alone does not wait out the suppression window.
            if (inv.type == MSG_BLOCK && !fAlreadyHave)
                LiftOrphanBlockRequestSuppressionIfConnectable(inv.hash);
            if (!fAlreadyHave)
                pfrom->AskFor(inv);
            else if (inv.type == MSG_BLOCK && mapOrphanBlocks.count(inv.hash)) {
                pfrom->PushGetBlocks(pindexBest, GetOrphanRoot(mapOrphanBlocks[inv.hash].pblock));
				//PushGetBlocks(pfrom, pindexBest, GetOrphanRoot(mapOrphanBlocks[inv.hash]));
            } else if (nInv == nLastBlock && !pfrom->HeaderFetchActive()) {
                // In case we are on a very long side-chain, it is possible that we already have
                // the last block in an inv bundle sent in response to getblocks. Try to detect
                // this situation and push another getblocks to continue.
                pfrom->PushGetBlocks(mapBlockIndex[inv.hash], uint256(0));
				//PushGetBlocks(pfrom, mapBlockIndex[inv.hash], uint256(0));
                if (fDebugNet)
                    printf("force request: %s\n", inv.ToString().c_str());
            }

            // Queue pressure is local backpressure, not peer misbehavior.
            if (pfrom->nSendSize >= SendBufferSize()) {
                if (fDebugNet)
                    printf("inv processing paused: send buffer size() = %" PRIszu" peer=%s\n",
                           pfrom->nSendSize, pfrom->addrName.c_str());
                break;
            }

            // Track requests for our stuff
            g_signals.Inventory(inv.hash);
        }
    }


    else if (strCommand == "getdata")
    {
        vector<CInv> vInv;
        vRecv >> vInv;
        printf("received getdata (%" PRIszu" invsz)\n", vInv.size());
        if (vInv.size() > MAX_INV_SZ)
        {
            pfrom->Misbehaving(20, "getdata message too large");
            return error("message getdata size() = %" PRIszu"", vInv.size());
        }

        if (fDebugNet || (vInv.size() != 1))
            printf("received getdata (%" PRIszu" invsz)\n", vInv.size());

        pfrom->vRecvGetData.insert(pfrom->vRecvGetData.end(), vInv.begin(), vInv.end());
        ProcessGetData(pfrom);
    }


    else if (strCommand == "notfound")
    {
        vector<CInv> vInv;
        vRecv >> vInv;
        // The inv and getdata cap, without the score: a peer that lacks a block
        // is not misbehaving. Past the cap the message is dropped whole.
        if (vInv.size() > MAX_INV_SZ)
            return error("message notfound size() = %" PRIszu"", vInv.size());

        // Only a hash this peer was asked for frees anything, so the work past
        // the size check is bounded by one in-flight window.
        const int64_t nNow = GetTime();
        std::vector<CInv> vFreed;
        for (const CInv& inv : vInv)
        {
            if (inv.type != MSG_BLOCK && inv.type != MSG_FILTERED_BLOCK)
                continue;
            if (!pfrom->setBlocksInFlight.count(inv.hash))
                continue;
            pfrom->ClearBlockInFlight(inv.hash);
            MarkBlockDeclinedByPeer(pfrom->GetId(), inv.hash, nNow);
            vFreed.push_back(inv);
        }
        if (fDebugNet)
            printf("notfound: peer=%s items=%u freed=%u\n", pfrom->addrName.c_str(),
                   (unsigned int)vInv.size(), (unsigned int)vFreed.size());

        if (!vFreed.empty())
        {
            // The ask record dated the request to this peer; dropping it lets
            // the next ask go out now rather than a second later.
            {
                LOCK(cs_mapAlreadyAskedFor);
                for (const CInv& inv : vFreed)
                    mapAlreadyAskedFor.erase(inv);
            }
            // Re-queue each freed hash on every peer that announced it and has
            // not declined it within the timeout. The declining peer fails the
            // second test, so two peers cannot pass a hash back and forth.
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
            {
                if (pnode->nVersion == 0 || pnode->fDisconnect)
                    continue;
                for (const CInv& inv : vFreed)
                {
                    if (IsBlockDeclinedByPeer(pnode->GetId(), inv.hash, nNow))
                        continue;
                    bool fAnnounced;
                    {
                        LOCK(pnode->cs_inventory);
                        fAnnounced = pnode->setInventoryKnown.count(CInv(MSG_BLOCK, inv.hash)) != 0;
                    }
                    if (fAnnounced)
                        pnode->AskFor(inv);
                }
            }
        }
    }


    else if (strCommand == "getblocks")
    {
        CBlockLocator locator;
        uint256 hashStop;
        vRecv >> locator >> hashStop;

        LOCK(cs_main);

        // Find the last block the caller has in the main chain
        CBlockIndex* pindex = locator.GetBlockIndex();

        // Send the rest of the chain
        if (pindex)
            pindex = pindex->pnext;
        int nLimit = MAX_GETBLOCKS_RESULTS;
        std::set<uint256> setQueuedDAGParents;
        if (fDebugNet) printf("getblocks %d to %s limit %d\n", (pindex ? pindex->nHeight : -1), hashStop.ToString().substr(0,20).c_str(), nLimit);
        for (; pindex; pindex = pindex->pnext)
        {
            if (pindex->GetBlockHash() == hashStop)
            {
                if (fDebugNet) printf("  getblocks stopping at %d %s\n", pindex->nHeight, pindex->GetBlockHash().ToString().substr(0,20).c_str());
                // ppcoin: tell downloading node about the latest block if it's
                // without risk being rejected due to stake connection check
                if (hashStop != hashBestChain && pindex->GetBlockTime() + nStakeMinAge > pindexBest->GetBlockTime())
                    pfrom->PushInventory(CInv(MSG_BLOCK, hashBestChain));
                break;
            }
            const size_t nSideBefore = setQueuedDAGParents.size();
            QueueDAGMergeParentInventories(pfrom, pindex, setQueuedDAGParents,
                                          nSideBefore + nLimit - 1);
            nLimit -= (int)(setQueuedDAGParents.size() - nSideBefore);
            {
                CInv inv(MSG_BLOCK, pindex->GetBlockHash());
                LOCK(pfrom->cs_inventory);
                pfrom->vInventoryToSend.push_back(inv);
            }
            if (--nLimit <= 0)
            {
                // When this block is requested, we'll send an inv that'll make them
                // getblocks the next batch of inventory.
                if (fDebugNet) printf("  getblocks stopping at limit %d %s\n", pindex->nHeight, pindex->GetBlockHash().ToString().substr(0,20).c_str());
                pfrom->hashContinue = pindex->GetBlockHash();
                break;
            }
        }
    }

    else if (strCommand == "getheaders")
    {
        CBlockLocator locator;
        uint256 hashStop;
        vRecv >> locator >> hashStop;

        vector<CBlock> vHeaders;
        vHeaders.reserve(MAX_HEADERS_RESULTS);
        {
            LOCK(cs_main);
            CBlockIndex* pindex = NULL;
            if (locator.IsNull())
            {
                // If locator is null, return the hashStop block.
                map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashStop);
                if (mi == mapBlockIndex.end())
                    return true;
                pindex = mi->second;
            }
            else
            {
                pindex = locator.GetBlockIndex();
                if (pindex)
                    pindex = pindex->pnext;
            }

            bool fSideBranch = false;
            if (!locator.IsNull() && hashStop != 0)
            {
                map<uint256, CBlockIndex*>::iterator miStop = mapBlockIndex.find(hashStop);
                std::vector<CBlockIndex*> vSide;
                const std::set<uint256> setHave(locator.GetHave().begin(), locator.GetHave().end());
                if (miStop != mapBlockIndex.end() &&
                    CollectSideBranchHeaders(setHave, locator.GetBlockIndex(), miStop->second,
                                             MAX_HEADERS_RESULTS, vSide))
                {
                    for (CBlockIndex* pside : vSide)
                        vHeaders.push_back(pside->GetBlockHeader());
                    if (fDebugNet) printf("getheaders: %u side-branch headers toward %s\n", (unsigned int)vHeaders.size(), hashStop.ToString().substr(0,20).c_str());
                    fSideBranch = true;
                }
            }
            if (!fSideBranch)
            {
                int nLimit = MAX_HEADERS_RESULTS;
                if (fDebugNet) printf("getheaders %d to %s\n", (pindex ? pindex->nHeight : -1), hashStop.ToString().substr(0,20).c_str());
                for (; pindex; pindex = pindex->pnext)
                {
                    vHeaders.push_back(pindex->GetBlockHeader());
                    if (--nLimit <= 0 || pindex->GetBlockHash() == hashStop)
                        break;
                }
            }
        }
        pfrom->PushMessage("headers", vHeaders);
    }

    else if (strCommand == "headers")
    {
        std::vector<CBlock> vHeaders;
        vRecv >> vHeaders;
        pfrom->fGetHeadersOutstanding = false;

        if (vHeaders.empty())
            return true;

        if (vHeaders.size() > MAX_HEADERS_RESULTS)
        {
            pfrom->Misbehaving(20, "headers message too large");
            return error("headers message size > %u", MAX_HEADERS_RESULTS);
        }

        std::vector<uint256> vHeaderHash;
        std::vector<char> vHeaderPowOk;
        PrecheckHeaders(vHeaders, vHeaderHash, vHeaderPowOk);

        LOCK(cs_main);

        if (fDebug)
            printf("Received %u headers from peer %s\n", (unsigned int)vHeaders.size(), pfrom->addr.ToString().c_str());

        CBlockIndex* pindexLast = NULL;
        uint256 hashPrevHeader;
        int nPrevHeaderHeight = -1;
        bool fHavePrevHeader = false;
        // Headers above a block still held as an orphan are not requested: a park above the gap
        // spends the entry budget its ancestors need. The set carries the skip down the batch.
        std::set<uint256> setForwardOfHeldOrphan;
        // For a gated peer, the header-linked run rooted in the index and ending
        // below the first held orphan. Each block of it connects on arrival.
        const bool fFillPeer = !fSPVMode && IsOrphanGapGatedPeer(pfrom->GetId());
        std::vector<uint256> vFill;
        bool fFillOpen = fFillPeer;
        // For an ungated peer, the header-linked run rooted in the index or at the tail of its
        // fetch queue. It becomes or extends the queue SendMessages fetches from.
        const bool fQueuePeer = !fSPVMode && !fFillPeer;
        std::vector<uint256> vRun;
        uint256 hashRunParent;
        int nRunTailHeight = -1;
        bool fRunOpen = fQueuePeer;
        for (size_t nHeader = 0; nHeader < vHeaders.size(); nHeader++)
        {
            const CBlock& header = vHeaders[nHeader];
            const uint256& hash = vHeaderHash[nHeader];

            if (mapBlockIndex.count(hash))
            {
                pindexLast = mapBlockIndex[hash];
                pfrom->UpdateBestKnownBlock(pindexLast->nHeight, hash);
                if (!pindexLast->IsInvalid())
                    nBestHeaderHeight = std::max(nBestHeaderHeight, pindexLast->nHeight);
                hashPrevHeader = hash;
                nPrevHeaderHeight = pindexLast->nHeight;
                fHavePrevHeader = true;
                continue;
            }

            CBlockIndex* pindexPrev = NULL;
            int nParentHeight = -1;
            if (mapBlockIndex.count(header.hashPrevBlock))
            {
                pindexPrev = mapBlockIndex[header.hashPrevBlock];
                nParentHeight = pindexPrev->nHeight;
            }
            else if (fHavePrevHeader && header.hashPrevBlock == hashPrevHeader)
            {
                nParentHeight = nPrevHeaderHeight;
            }
            else if (!fHavePrevHeader && fQueuePeer && !pfrom->vHeaderFetch.empty() &&
                     header.hashPrevBlock == pfrom->vHeaderFetch.back())
            {
                nParentHeight = pfrom->nHeaderFetchTailHeight;
            }
            else
            {
                if (fDebug) printf("Header %s has unknown parent %s, waiting for in-flight blocks\n",
                       hash.ToString().substr(0,20).c_str(),
                       header.hashPrevBlock.ToString().substr(0,20).c_str());
                if (fQueuePeer && !pfrom->vHeaderFetch.empty())
                {
                    // A continuation that no longer links: restart from this node's chain.
                    pfrom->vHeaderFetch.clear();
                    pfrom->nHeaderFetchNext = 0;
                    pfrom->nHeaderFetchTailHeight = -1;
                    pfrom->PushGetHeaders(CBlockLocator(pindexBest), uint256(0));
                }
                else
                    pfrom->PushGetBlocks(pindexBest, uint256(0));
                break;
            }

            int nHeaderHeight = nParentHeight + 1;
            if (HeaderForksBelowCheckpoint(nHeaderHeight, nBestHeight, Checkpoints::GetTotalBlocksEstimate()))
            {
                pfrom->Misbehaving(20, "header forks below the last checkpoint");
                return error("header %s at height %d forks below the last checkpoint", hash.ToString().substr(0,20).c_str(), nHeaderHeight);
            }
            pfrom->UpdateBestKnownBlock(nHeaderHeight, hash);

            // PoS blocks have nNonce==0 in legacy headers, but post-DAG all
            // headers must be valid PoW headers.
            if ((nHeaderHeight >= FORK_HEIGHT_DAG || header.nNonce != 0) && !vHeaderPowOk[nHeader])
            {
                pfrom->Misbehaving(100, "header invalid proof of work");
                return error("header %s has invalid proof of work", hash.ToString().c_str());
            }

            if (header.GetBlockTime() > FutureDrift(GetAdjustedTime()))
            {
                pfrom->Misbehaving(10, "header timestamp too far in future");
                return error("header %s timestamp too far in future", hash.ToString().c_str());
            }

            nBestHeaderHeight = std::max(nBestHeaderHeight, nHeaderHeight);

            if (fSPVMode)
            {
                if (!pindexPrev)
                {
                    pfrom->PushGetBlocks(pindexBest, uint256(0));
                    break;
                }
                CBlockIndex* pindexNew = new CBlockIndex();
                pindexNew->phashBlock = &(mapBlockIndex.insert(make_pair(hash, pindexNew)).first->first);
                pindexNew->pprev = pindexPrev;
                BlockIndexLeavesInsert(pindexNew);
                pindexNew->nHeight = nHeaderHeight;
                pindexNew->nVersion = header.nVersion;
                pindexNew->hashMerkleRoot = header.hashMerkleRoot;
                pindexNew->nTime = header.nTime;
                pindexNew->nBits = header.nBits;
                pindexNew->nNonce = header.nNonce;
                pindexNew->nFile = 0;
                pindexNew->nBlockPos = 0;
                // Locators walk this index by skip pointer. Without one here the
                // header chain falls back to a per-block pprev walk.
                pindexNew->BuildSkip();

                pindexNew->nChainTrust = GetIndexOnlyChainTrust(pindexNew);

                if (pindexNew->nChainTrust > nBestChainTrust)
                {
                    pindexPrev->pnext = pindexNew;
                    pindexBest = pindexNew;
                    hashBestChain = hash;
                    nBestHeight = pindexNew->nHeight;
                    nBestChainTrust = pindexNew->nChainTrust;
                    nTimeBestReceived = GetTime();
                }

                pindexLast = pindexNew;

                if (fDebugNet && pindexNew->nHeight % 1000 == 0)
                    printf("SPV: Processed header at height %d\n", pindexNew->nHeight);
            }
            else
            {
                // Held orphans are not re-requested. Requests go through AskFor, within one in-flight
                // window of the tip. A suppressed hash is lifted once its whole wait set is indexed.
                if (pindexPrev)
                    LiftOrphanBlockRequestSuppressionIfConnectable(hash);
                const bool fForwardOfHeldOrphan =
                    mapOrphanBlocks.count(header.hashPrevBlock) ||
                    setForwardOfHeldOrphan.count(header.hashPrevBlock);
                if (fForwardOfHeldOrphan)
                    setForwardOfHeldOrphan.insert(hash);
                if (fFillOpen)
                {
                    if (fForwardOfHeldOrphan || mapOrphanBlocks.count(hash))
                        fFillOpen = false;
                    else if (vFill.empty() ? pindexPrev != NULL : header.hashPrevBlock == vFill.back())
                        vFill.push_back(hash);
                    else if (!vFill.empty())
                        fFillOpen = false;
                }
                // The window part is also asked directly, as before. The run ends at a held orphan, as the window ask does.
                if (fRunOpen)
                {
                    if (fForwardOfHeldOrphan || mapOrphanBlocks.count(hash))
                        fRunOpen = false;
                    else if (vRun.empty() ? (pindexPrev != NULL ||
                                             (!pfrom->vHeaderFetch.empty() &&
                                              header.hashPrevBlock == pfrom->vHeaderFetch.back()))
                                          : header.hashPrevBlock == vRun.back())
                    {
                        if (vRun.empty())
                            hashRunParent = header.hashPrevBlock;
                        vRun.push_back(hash);
                        nRunTailHeight = nHeaderHeight;
                    }
                    else if (!vRun.empty())
                        fRunOpen = false;
                }
                if (!fForwardOfHeldOrphan && !mapOrphanBlocks.count(hash) &&
                    nHeaderHeight <= nBestHeight + (int)MAX_BLOCKS_IN_FLIGHT_PER_PEER)
                    pfrom->AskFor(CInv(MSG_BLOCK, hash));
                if (pindexPrev)
                    pindexLast = pindexPrev;
            }

            hashPrevHeader = hash;
            nPrevHeaderHeight = nHeaderHeight;
            fHavePrevHeader = true;
        }

        if (!vRun.empty() &&
            !MergeHeaderFetchRun(pfrom->vHeaderFetch, pfrom->nHeaderFetchNext,
                                 pfrom->nHeaderFetchTailHeight, hashRunParent,
                                 mapBlockIndex.count(hashRunParent) > 0, vRun, nRunTailHeight))
        {
            if (fDebug)
                printf("header fetch: run of %u not linked to the queue peer=%d\n",
                       (unsigned int)vRun.size(), (int)pfrom->GetId());
        }
        else if (!vRun.empty() && fDebug)
            printf("header fetch: %u queued to height %d peer=%d\n", (unsigned int)vRun.size(),
                   pfrom->nHeaderFetchTailHeight, (int)pfrom->GetId());

        if (!vFill.empty())
        {
            if (fDebug)
                printf("ancestry fill: %u blocks from %s peer=%d\n", (unsigned int)vFill.size(),
                       vFill.front().ToString().substr(0,20).c_str(), (int)pfrom->GetId());
            pfrom->vAncestryFill.swap(vFill);
            pfrom->nAncestryFillNext = 0;
        }

        // Continue header sync only in SPV mode; a stuck full node would be handed the same
        // headers on every reply.
        if (fSPVMode && pindexLast && vHeaders.size() >= MAX_HEADERS_RESULTS)
        {
            pfrom->PushMessage("getheaders", CBlockLocator(pindexBest), uint256(0));
            pfrom->PushGetBlocks(pindexBest, uint256(0));
        }

        if (fSPVMode && pindexLast && pindexLast == pindexBest)
        {
            printf("SPV: Headers synced to height %d, ready to request transactions\n", nBestHeight);
        }
    }

    else if (strCommand == "tx")
    {
        vector<uint256> vWorkQueue;
        vector<uint256> vEraseQueue;
        CTxDB txdb("r");
        CTransaction tx;
        vRecv >> tx;

        CInv inv(MSG_TX, tx.GetHash());
        pfrom->AddInventoryKnown(inv);
        bool fTxRelayDebug = fDebugNet || GetBoolArg("-debugtxrelay", false);
        if (fTxRelayDebug)
            printf("TXRELAY recv tx=%s peer=%s vin=%u vout=%u\n",
                   inv.hash.ToString().substr(0,10).c_str(),
                   pfrom->addr.ToString().c_str(),
                   (unsigned)tx.vin.size(),
                   (unsigned)tx.vout.size());

        // Per-peer limit on zero-fee migrations, before proof verification. Every
        // attempt counts, accepted or not; fee-paying shields are not limited.
        const bool fMigrationShape = IsMigrationActiveAtHeight(nBestHeight + 1) &&
                                     MigrationDeclaresZeroFee(tx);
        if (fMigrationShape)
        {
            const int64_t nNow = GetTime();
            if (nNow - pfrom->nMigrationWindowStart >= 60)
            {
                pfrom->nMigrationWindowStart = nNow;
                pfrom->nMigrationInWindow = 0;
            }
            if (pfrom->nMigrationInWindow >= MIGRATION_RELAY_PER_MINUTE)
            {
                if (fTxRelayDebug)
                    printf("TXRELAY migration rate limit tx=%s peer=%s\n",
                           inv.hash.ToString().substr(0,10).c_str(),
                           pfrom->addr.ToString().c_str());
                // Forget it so a later inv from this peer is fetched again.
                {
                    LOCK(pfrom->cs_inventory);
                    pfrom->setInventoryKnown.erase(inv);
                }
                {
                    LOCK(cs_mapAlreadyAskedFor);
                    mapAlreadyAskedFor.erase(inv);
                }
                return true;
            }
            ++pfrom->nMigrationInWindow;
        }

        // Per-peer bound on private-epoch note votes the mempool refused, checked before
        // any proof runs.
        static CPeerNoteVoteRefusals peerNoteVoteRefusals;
        const int nNoteVoteTipEpoch = GetEpochForHeight(std::max(0, nBestHeight));
        const bool fPeerNoteVote =
            IsPrivateFinalityActiveForEpoch(GetEpochForHeight(std::max(0, nBestHeight) + 1)) &&
            IsPrivacyVNextNoteVoteShape(tx);
        if (fPeerNoteVote && peerNoteVoteRefusals.AtCap(pfrom->addr, nNoteVoteTipEpoch))
        {
            if (fTxRelayDebug)
                printf("TXRELAY note-vote peer limit tx=%s peer=%s\n",
                       inv.hash.ToString().substr(0,10).c_str(),
                       pfrom->addr.ToString().c_str());
            // Forget it so another announcer can still deliver it.
            {
                LOCK(pfrom->cs_inventory);
                pfrom->setInventoryKnown.erase(inv);
            }
            {
                LOCK(cs_mapAlreadyAskedFor);
                mapAlreadyAskedFor.erase(inv);
            }
            return true;
        }

        bool fMissingInputs = false;
        const bool fTxAccepted = tx.AcceptToMemoryPool(txdb, true, &fMissingInputs);
        if (fPeerNoteVote && !fTxAccepted)
            peerNoteVoteRefusals.Record(pfrom->addr, nNoteVoteTipEpoch);
        if (fTxAccepted)
        {
            if (fTxRelayDebug)
                printf("TXRELAY accept tx=%s peer=%s\n",
                       inv.hash.ToString().substr(0,10).c_str(),
                       pfrom->addr.ToString().c_str());
            SyncWithWallets(tx, NULL, true);
            RelayTransaction(tx, inv.hash);
            {
                LOCK(cs_mapAlreadyAskedFor);
                mapAlreadyAskedFor.erase(inv);
            }
            vWorkQueue.push_back(inv.hash);
            vEraseQueue.push_back(inv.hash);

            // Recursively process any orphan transactions that depended on this one
            for (unsigned int i = 0; i < vWorkQueue.size(); i++)
            {
                uint256 hashPrev = vWorkQueue[i];
                for (set<uint256>::iterator mi = mapOrphanTransactionsByPrev[hashPrev].begin();
                     mi != mapOrphanTransactionsByPrev[hashPrev].end();
                     ++mi)
                {
                    const uint256& orphanTxHash = *mi;
                    CTransaction& orphanTx = mapOrphanTransactions[orphanTxHash];
                    bool fMissingInputs2 = false;

                    if (orphanTx.AcceptToMemoryPool(txdb, true, &fMissingInputs2))
                    {
                        printf("   accepted orphan tx %s\n", orphanTxHash.ToString().substr(0,10).c_str());
                        SyncWithWallets(orphanTx, NULL, true);
                        RelayTransaction(orphanTx, orphanTxHash);
                        {
                            LOCK(cs_mapAlreadyAskedFor);
                            mapAlreadyAskedFor.erase(CInv(MSG_TX, orphanTxHash));
                        }
                        vWorkQueue.push_back(orphanTxHash);
                        vEraseQueue.push_back(orphanTxHash);
                    }
                    else if (!fMissingInputs2)
                    {
                        // invalid orphan
                        vEraseQueue.push_back(orphanTxHash);
                        printf("   removed invalid orphan tx %s\n", orphanTxHash.ToString().substr(0,10).c_str());
                    }
                }
            }

            for (uint256 hash : vEraseQueue)
                EraseOrphanTx(hash);
        }
        else if (fMissingInputs)
        {
            if (fTxRelayDebug)
                printf("TXRELAY orphan tx=%s peer=%s\n",
                       inv.hash.ToString().substr(0,10).c_str(),
                       pfrom->addr.ToString().c_str());
            AddOrphanTx(tx);

            // DoS prevention: do not allow mapOrphanTransactions to grow unbounded
            //unsigned int nEvicted = LimitOrphanTxSize(MAX_ORPHAN_TRANSACTIONS);
            unsigned int nMaxOrphanTx = (unsigned int)std::max((int64_t)0, GetArg("-maxorphantx", DEFAULT_MAX_ORPHAN_TRANSACTIONS));
            unsigned int nEvicted = LimitOrphanTxSize(nMaxOrphanTx);

            if (nEvicted > 0)
                printf("mapOrphan overflow, removed %u tx\n", nEvicted);
        }
        else if (fTxRelayDebug)
        {
            printf("TXRELAY reject tx=%s peer=%s dos=%d\n",
                   inv.hash.ToString().substr(0,10).c_str(),
                   pfrom->addr.ToString().c_str(),
                   tx.nDoS);
        }
        if (tx.nDoS) pfrom->Misbehaving(tx.nDoS, "transaction validation DoS score");
    }


    else if (strCommand == "block")
    {
        CBlock block;
        vRecv >> block;
        uint256 hashBlock = block.GetHash();

        if (fDebugNet) printf("received block %s\n", hashBlock.ToString().substr(0,20).c_str());
        // block.print();

        CInv inv(MSG_BLOCK, hashBlock);
        pfrom->AddInventoryKnown(inv);

        pfrom->ClearBlockInFlight(hashBlock);

        LOCK(cs_main);
        bool fAccepted = ProcessBlock(pfrom, &block);
        if (fAccepted)
        {
            pfrom->nLastBlockRecv = GetTime();
            pfrom->nLastBlockDelivered = pfrom->nLastBlockRecv;
            std::map<uint256, CBlockIndex*>::iterator miAccepted = mapBlockIndex.find(hashBlock);
            if (miAccepted != mapBlockIndex.end())
                pfrom->UpdateBestKnownBlock(miAccepted->second->nHeight, hashBlock);
            if (pfrom->nBestKnownHeight > pfrom->nChainHeight)
                pfrom->nChainHeight = pfrom->nBestKnownHeight;
            LOCK(cs_mapAlreadyAskedFor);
            mapAlreadyAskedFor.erase(inv);
        }

        if (block.nDoS)
            pfrom->Misbehaving(block.nDoS, "block validation DoS score");

        // Chain sync forward after accepting a new block, bounded so duplicate
        // orphan/header churn cannot amplify getblocks/getheaders loops.
        // The header queue extends itself; otherwise headers are asked, getblocks only when
        // the last getheaders went unanswered.
        if (fAccepted && !pfrom->HeaderFetchActive() && pfrom->ShouldRequestBlockCatchup())
        {
            const int64_t nCatchupNow = GetTime();
            if (HeadersRequestUnanswered(pfrom->fGetHeadersOutstanding, pfrom->nGetHeadersFirstSent, nCatchupNow))
                pfrom->PushGetBlocks(pindexBest, uint256(0));
            else if (!HeadersRequestOpen(pfrom->fGetHeadersOutstanding, pfrom->nGetHeadersSent, nCatchupNow))
                pfrom->PushGetHeaders(CBlockLocator(pindexBest), uint256(0));
        }

        if (fSecMsgEnabled)
            SecureMsgScanBlock(block);

        if (IsInitialBlockDownload() && pfrom->nExpectedBatchSize > 0 && !pfrom->HeaderFetchActive())
        {
            pfrom->nBlocksReceivedInBatch++;

            int nPrefetchThreshold = (pfrom->nExpectedBatchSize * 3) / 4;

            if (!pfrom->fPrefetchSent && pfrom->nBlocksReceivedInBatch >= nPrefetchThreshold)
            {
                if (pfrom->hashLastBlockInBatch != 0 && mapBlockIndex.count(pfrom->hashLastBlockInBatch))
                {
                    CBlockIndex* pindexLast = mapBlockIndex[pfrom->hashLastBlockInBatch];
                    pfrom->PushGetBlocks(pindexLast, uint256(0));
                    pfrom->fPrefetchSent = true;
                    if (fDebug)
                        printf("Prefetch: Requesting next batch at %d/%d blocks (from height %d)\n",
                               pfrom->nBlocksReceivedInBatch, pfrom->nExpectedBatchSize, pindexLast->nHeight);
                }
                else if (pindexBest)
                {
                    pfrom->PushGetBlocks(pindexBest, uint256(0));
                    pfrom->fPrefetchSent = true;
                    if (fDebug)
                        printf("Prefetch: Requesting next batch at %d/%d blocks (fallback from best height %d)\n",
                               pfrom->nBlocksReceivedInBatch, pfrom->nExpectedBatchSize, pindexBest->nHeight);
                }
            }
        }
    }


    else if (strCommand == "getaddr")
    {
        // Don't return addresses older than nCutOff timestamp
        int64_t nCutOff = GetTime() - (nNodeLifespan * 24 * 60 * 60);
        pfrom->vAddrToSend.clear();
        vector<CAddress> vAddr = addrman.GetAddr();
        for (const CAddress &addr : vAddr)
            if(addr.nTime > nCutOff)
                pfrom->PushAddress(addr);
    }


    else if (strCommand == "mempool")
    {
        std::vector<uint256> vtxid;
        mempool.queryHashes(vtxid);
        vector<CInv> vInv;
        for (unsigned int i = 0; i < vtxid.size(); i++) {
            // A stem-phase tx is not announced: that would name this node as a hop.
            if (IsDandelionStemPhase(vtxid[i]))
                continue;
            CInv inv(MSG_TX, vtxid[i]);
            vInv.push_back(inv);
            if (vInv.size() >= MAX_INV_SZ)
                    break;
        }
        if (vInv.size() > 0)
            pfrom->PushMessage("inv", vInv);
    }


    else if (strCommand == "ping")
    {
        {
            uint64_t nonce = 0;
            vRecv >> nonce;
            // Echo the message back with the nonce. This allows for two useful features:
            //
            // 1) A remote node can quickly check if the connection is operational
            // 2) Remote nodes can measure the latency of the network thread. If this node
            //    is overloaded it won't respond to pings quickly and the remote node can
            //    avoid sending us more work, like chain download requests.
            //
            // The nonce stops the remote getting confused between different pings: without
            // it, if the remote node sends a ping once per second and this node takes 5
            // seconds to respond to each, the 5th ping the remote sends would appear to
            // return very quickly.
            pfrom->PushMessage("pong", nonce);
        }
    }


    else if (strCommand == "pong")
    {
        int64_t pingUsecEnd = nTimeReceived;
        uint64_t nonce = 0;
        size_t nAvail = vRecv.in_avail();
        bool bPingFinished = false;
        std::string sProblem;

        if (nAvail >= sizeof(nonce)) {
            vRecv >> nonce;

            // Only process pong message if there is an outstanding ping (old ping without nonce should never pong)
            if (pfrom->nPingNonceSent != 0) {
                if (nonce == pfrom->nPingNonceSent) {
                    // Matching pong received, this ping is no longer outstanding
                    bPingFinished = true;
                    int64_t pingUsecTime = pingUsecEnd - pfrom->nPingUsecStart;
                    if (pingUsecTime > 0) {
                        // Successful ping time measurement, replace previous
                        pfrom->nPingUsecTime = pingUsecTime;
                        if (fDebug) { printf("Ping time for peer %s: %.1f msec\n", pfrom->addr.ToString().c_str(), ((double)pfrom->nPingUsecTime) / 1000.0); }
                    } else {
                        // This should never happen
                        sProblem = "Timing mishap";
                    }
                } else {
                    // Nonce mismatches are normal when pings are overlapping
                    sProblem = "Nonce mismatch";
                    if (nonce == 0) {
                        // This is most likely a bug in another implementation somewhere, cancel this ping
                        bPingFinished = true;
                        sProblem = "Nonce zero";
                    }
                }
            } else {
                sProblem = "Unsolicited pong without ping";
            }
        } else {
            // This is most likely a bug in another implementation somewhere, cancel this ping
            bPingFinished = true;
            sProblem = "Short payload";
        }

        if (!(sProblem.empty())) {
            printf("pong %s %s: %s, %" PRIx64" expected, %" PRIx64" received, %zu bytes\n"
                , pfrom->addr.ToString().c_str()
                , pfrom->strSubVer.c_str()
                , sProblem.c_str()
                , pfrom->nPingNonceSent
                , nonce
                , nAvail);
        }
        if (bPingFinished) {
            pfrom->nPingNonceSent = 0;
        }
    }


    else if (strCommand == "filterload")
    {
        if (vRecv.size() > MAX_BLOOM_FILTER_SIZE + 100)  // +100 for serialization overhead
        {
            pfrom->Misbehaving(100, "filterload message too large");
            return false;
        }
        CBloomFilter filter;
        vRecv >> filter;

        if (!filter.IsWithinSizeConstraints())
        {
            pfrom->Misbehaving(100, "bloom filter outside size constraints");
        }
        else
        {
            LOCK(pfrom->cs_filter);
            delete pfrom->pfilter;
            pfrom->pfilter = new CBloomFilter(filter);
            pfrom->pfilter->UpdateEmptyFull();
        }
        pfrom->fRelayTxes = true;
    }


    else if (strCommand == "filteradd")
    {
        std::vector<unsigned char> vData;
        vRecv >> vData;

        if (vData.size() > MAX_SCRIPT_ELEMENT_SIZE)
        {
            pfrom->Misbehaving(100, "filteradd element too large");
        }
        else
        {
            LOCK(pfrom->cs_filter);
            if (pfrom->pfilter)
            {
                pfrom->pfilter->insert(vData);
            }
            else
            {
                pfrom->Misbehaving(100, "filteradd without loaded filter");
            }
        }
    }


    else if (strCommand == "filterclear")
    {
        LOCK(pfrom->cs_filter);
        delete pfrom->pfilter;
        pfrom->pfilter = new CBloomFilter();
        pfrom->fRelayTxes = true;
    }


    else if (strCommand == "merkleblock")
    {
        CMerkleBlock merkleBlock;
        vRecv >> merkleBlock;
        std::vector<uint256> vMatch;
        if (merkleBlock.txn.ExtractMatches(vMatch) != merkleBlock.header.hashMerkleRoot)
        {
            pfrom->Misbehaving(100, "merkleblock invalid merkle root");
            return error("merkleblock: Invalid merkle root");
        }

        if (fDebug)
            printf("SPV: Received merkleblock with %u matched transactions\n", (unsigned int)vMatch.size());

        if (fHybridSPV && pwalletMain)
        {
            uint256 hashBlock = Tribus(BEGIN(merkleBlock.header.nVersion), END(merkleBlock.header.nNonce));

            int nHeight = 0;
            bool fBlockInBestChain = false;
            {
                LOCK(cs_main);
                if (mapBlockIndex.count(hashBlock))
                {
                    CBlockIndex* pblockindex = mapBlockIndex[hashBlock];
                    nHeight = pblockindex->nHeight;
                    if (pindexBest && nHeight <= pindexBest->nHeight)
                    {
                        CBlockIndex* pcheck = pindexBest;
                        while (pcheck && pcheck->nHeight > nHeight)
                            pcheck = pcheck->pprev;
                        fBlockInBestChain = (pcheck && pcheck->GetBlockHash() == hashBlock);
                    }
                }
            }

            if (!fBlockInBestChain)
            {
                if (fDebug)
                    printf("SPV: Ignoring merkleblock for block not in best chain: %s\n", hashBlock.ToString().c_str());
            }
            else
            {
                CPartialMerkleTree txnCopy = merkleBlock.txn;
                std::vector<uint256> vMatchCopy;
                txnCopy.ExtractMatches(vMatchCopy);

                for (const uint256& txhash : vMatch)
                {
                    int nTxIndex = -1;
                    for (int i = 0; i < (int)vMatchCopy.size(); i++)
                    {
                        if (vMatchCopy[i] == txhash)
                        {
                            nTxIndex = i;
                            break;
                        }
                    }

                    LOCK(pwalletMain->cs_wallet);
                    std::map<uint256, CWalletTx>::iterator wit = pwalletMain->mapWallet.find(txhash);
                    if (wit != pwalletMain->mapWallet.end())
                    {
                        const CWalletTx& wtx = wit->second;
                        for (unsigned int n = 0; n < wtx.vout.size(); n++)
                        {
                            if (pwalletMain->IsMine(wtx.vout[n]))
                            {
                                COutPoint outpoint(txhash, n);
                                SPVUtxo utxo(txhash, n, wtx.vout[n].nValue,
                                             nHeight, hashBlock, wtx.nTime,
                                             wtx.vout[n].scriptPubKey);
                                utxo.hashMerkleRoot = merkleBlock.header.hashMerkleRoot;
                                utxo.nTxIndex = nTxIndex;
                                utxo.fHaveBlock = true;
                                utxo.fVerified = (nTxIndex >= 0 && nHeight > 0);
                                pwalletMain->UpdateSPVUtxo(outpoint, utxo);
                            }
                        }
                    }
                }
            }
        }
    }


    else
    {
        if (fSecMsgEnabled)
            SecureMsgReceiveData(pfrom, strCommand, vRecv);

        ProcessMessageCollateralnode(pfrom, strCommand, vRecv);
        ProcessMessageFinality(pfrom, strCommand, vRecv);

        ProcessDAGHeadersMessage(pfrom, strCommand, vRecv);

        // DAG tips exchange
        if (strCommand == "getdagtips")
        {
            LOCK(cs_main);
            if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_DAG)
            {
                std::vector<uint256> vTips = g_dagManager.GetDAGTips();
                pfrom->PushMessage("dagtips", vTips);
            }
        }
        else if (strCommand == "dagtips")
        {
            std::vector<uint256> vTips;
            vRecv >> vTips;

            if (vTips.size() > (unsigned int)(MAX_DAG_PARENTS * 3))
            {
                pfrom->Misbehaving(20, "dagtips message too large");
            }
            else
            {
                LOCK(cs_main);
                for (const uint256& hashTip : vTips)
                {
                    if (!mapBlockIndex.count(hashTip))
                        pfrom->AskFor(CInv(MSG_BLOCK, hashTip));
                }
            }
        }

        // Ignore unknown commands for extensibility
    }


    // Update the last seen time for this node's address
    if (pfrom->fNetworkNode)
        if (strCommand == "version" || strCommand == "addr" || strCommand == "addrv2" || strCommand == "inv" || strCommand == "getdata" || strCommand == "ping")
            AddressCurrentlyConnected(pfrom->addr);


    return true;
}

// requires LOCK(cs_vRecvMsg)
bool ProcessMessages(CNode* pfrom)
{
    //if (fDebug)
    //    printf("ProcessMessages(%zu messages)\n", pfrom->vRecvMsg.size());

    //
    // Message format
    //  (4) message start
    //  (12) command
    //  (4) size
    //  (4) checksum
    //  (x) data
    //
    bool fOk = true;

    if (!pfrom->vRecvGetData.empty() && !pfrom->SendBufferFull())
        ProcessGetData(pfrom);

    // Preserve response ordering while getdata can make progress. If the send
    // queue is full, continue processing inbound messages so backpressure does
    // not deadlock block/header relay behind pending getdata.
    if (!pfrom->vRecvGetData.empty() && !pfrom->SendBufferFull())
    {
        // Returning here skips the inbound queue; if vRecvGetData never drains, this peer's
        // version is never handled and its receive queue grows without bound.
        pfrom->nGetDataDeferrals++;
        if (fDebugNet && (pfrom->nGetDataDeferrals % 200) == 0)
            printf("processmsgs: deferred for getdata %" PRId64" times peer=%s version=%d "
                   "getdata=%u recvqueue=%u sendsize=%u\n",
                   pfrom->nGetDataDeferrals, pfrom->addr.ToString().c_str(), pfrom->nVersion,
                   (unsigned int)pfrom->vRecvGetData.size(), (unsigned int)pfrom->vRecvMsg.size(),
                   (unsigned int)pfrom->nSendSize);
        return fOk;
    }
    pfrom->nGetDataDeferrals = 0;

    std::deque<CNetMessage>::iterator it = pfrom->vRecvMsg.begin();
    while (!pfrom->fDisconnect && it != pfrom->vRecvMsg.end()) {
        // get next message
        CNetMessage& msg = *it;

        //if (fDebug)
        //    printf("ProcessMessages(message %u msgsz, %zu bytes, complete:%s)\n",
        //            msg.hdr.nMessageSize, msg.vRecv.size(),
        //            msg.complete() ? "Y" : "N");

        // end, if an incomplete message is found
        if (!msg.complete())
        {
            // The only silent exit, a break: one message that never completes stops every later
            // message from this peer until the 90s timeout.
            if (fDebugNet && it == pfrom->vRecvMsg.begin())
                printf("processmsgs: head incomplete peer=%s cmd=%s hdrpos=%u datapos=%u of %u queued=%u\n",
                       pfrom->addr.ToString().c_str(),
                       msg.in_data ? msg.hdr.GetCommand().c_str() : "<header>",
                       msg.nHdrPos, msg.nDataPos,
                       msg.in_data ? msg.hdr.nMessageSize : 0,
                       (unsigned int)pfrom->vRecvMsg.size());
            break;
        }

        // at this point, any failure means we can delete the current message
        it++;

        // Scan for message start
        if (memcmp(msg.hdr.pchMessageStart, pchMessageStart, sizeof(pchMessageStart)) != 0) {
            printf("\n\nPROCESSMESSAGE: INVALID MESSAGESTART\n\n");
            fOk = false;
            break;
        }

        // Read header
        CMessageHeader& hdr = msg.hdr;
        if (!hdr.IsValid())
        {
            printf("\n\nPROCESSMESSAGE: ERRORS IN HEADER %s\n\n\n", hdr.GetCommand().c_str());
            continue;
        }
        string strCommand = hdr.GetCommand();

        // Message size
        unsigned int nMessageSize = hdr.nMessageSize;

        // Checksum
        CDataStream& vRecv = msg.vRecv;
        uint256 hash = Hash(vRecv.begin(), vRecv.begin() + nMessageSize);
        unsigned int nChecksum = 0;
        memcpy(&nChecksum, &hash, sizeof(nChecksum));
        if (nChecksum != hdr.nChecksum)
        {
            printf("ProcessMessages(%s, %u bytes) : CHECKSUM ERROR nChecksum=%08x hdr.nChecksum=%08x\n",
               strCommand.c_str(), nMessageSize, nChecksum, hdr.nChecksum);
            continue;
        }

        // Process message
        bool fRet = false;
        try
        {
            fRet = ProcessMessage(pfrom, strCommand, vRecv, msg.nTime);
            boost::this_thread::interruption_point();
        }
        catch (std::ios_base::failure& e)
        {
            if (strstr(e.what(), "end of data"))
            {
				if(fDebug)
					// Allow exceptions from under-length message on vRecv
					printf("ProcessMessages(%s, %u bytes) : Exception '%s' caught, normally caused by a message being shorter than its stated length\n", strCommand.c_str(), nMessageSize, e.what());
            }
            else if (strstr(e.what(), "size too large"))
            {
                printf("ProcessMessages(%s, %u bytes) : Oversized data from peer=%s - '%s'\n",
                       strCommand.c_str(), nMessageSize, pfrom->addr.ToString().c_str(), e.what());
                Misbehaving(pfrom->GetId(), 50, "oversized message deserialization");  // Severe penalty for oversized messages
            }
            else if (strstr(e.what(), "non-canonical"))
            {
                printf("ProcessMessages(%s, %u bytes) : Non-canonical encoding from peer=%s - '%s'\n",
                       strCommand.c_str(), nMessageSize, pfrom->addr.ToString().c_str(), e.what());
                Misbehaving(pfrom->GetId(), 20, "non-canonical message encoding");  // Penalty for non-canonical encoding
            }
            else
            {
                PrintExceptionContinue(&e, "ProcessMessages()");
            }
        }
        catch (boost::thread_interrupted) {
            throw;
        }
        catch (std::exception& e) {
            PrintExceptionContinue(&e, "ProcessMessages()");
        } catch (...) {
            PrintExceptionContinue(NULL, "ProcessMessages()");
        }

        if (!fRet)
            printf("ProcessMessage(%s, %u bytes) FAILED\n", strCommand.c_str(), nMessageSize);

        break;
    }

    // In case the connection got shut down, its receive buffer was wiped
    if (!pfrom->fDisconnect)
        pfrom->vRecvMsg.erase(pfrom->vRecvMsg.begin(), it);

    return fOk;
}


// Node-global periodic work fans out to every peer, so it must not run from
// SendMessages under cs_vSend (inverts the cs_vNodes -> cs_vSend order).
void SendMessagesGlobal()
{
    if (StartupRecoveryActive())
        return;
    TRY_LOCK(cs_main, lockMain);
    if (!lockMain)
        return;

    if (dandelionState.IsEnabled())
    {
        std::vector<int> vPeerIds;
        {
            TRY_LOCK(cs_vNodes, lockNodes);
            if (lockNodes)
            {
                for (CNode* pnode : vNodes)
                    vPeerIds.push_back(pnode->GetId());
            }
        }
        if (!vPeerIds.empty())
            dandelionRouter.UpdateEpoch(GetTime(), vPeerIds);

        std::vector<uint256> vFluff = dandelionState.CheckStemTimeouts(GetTime());
        for (const uint256& txHash : vFluff)
        {
            CInv inv(MSG_TX, txHash);
            bool fHaveRelay = false;
            {
                LOCK(cs_mapRelay);
                std::map<CInv, CDataStream>::iterator mi = mapRelay.find(inv);
                if (mi != mapRelay.end())
                    fHaveRelay = true;
            }
            if (fHaveRelay)
                RelayInventory(inv, true);
        }
    }

    // Resend wallet transactions that haven't gotten in a block yet
    // Except during reindex, importing and IBD, when old wallet
    // transactions become unconfirmed and spams other nodes.
    if (!fReindex && !IsInitialBlockDownload())
        ResendWalletTransactions();
}

bool SendMessages(CNode* pto, bool fSendTrickle)
{
    if (pto->nVersion == 0)
        return true;

    RequestBlockDataRepair(pto);
    if (StartupRecoveryActive())
        return true;
    SendDAGHeadersRequest(pto);

    bool pingSend = false;
    if (pto->fPingQueued) {
        pingSend = true;
    }
    if (pto->nPingNonceSent == 0 && pto->nPingUsecStart + PING_INTERVAL * 1000000 < GetTimeMicros()) {
        pingSend = true;
    }
    if (pingSend) {
        uint64_t nonce = 0;
        while (nonce == 0) {
            RAND_bytes((unsigned char*)&nonce, sizeof(nonce));
        }
        pto->fPingQueued = false;
        pto->nPingUsecStart = GetTimeMicros();
        pto->nPingNonceSent = nonce;
        pto->PushMessage("ping", nonce);
    }

    {
        int64_t nNow = GetTime();
        int64_t nTimeSinceBlock = nNow - (pto->nLastBlockRecv > 0 ? pto->nLastBlockRecv : pto->nTimeConnected);
        CBlockIndex* pBest = pindexBest;
        int nHeight = nBestHeight;
        int nPeerHeight = pto->nBestKnownHeight >= 0 ? pto->nBestKnownHeight : pto->nChainHeight;
        bool fPeerAhead = (nPeerHeight > nHeight);
        bool fWeAhead = (nPeerHeight >= 0 && nHeight > nPeerHeight);
        bool fPeerOffChain = false;
        bool fStaleBlockInFlight = false;
        int64_t nOldestBlockInFlight = 0;
        pto->ExpireBlockInFlight(nNow);
        {
            TRY_LOCK(cs_main, lockMain);
            if (lockMain)
            {
                for (std::map<uint256, int64_t>::iterator it = pto->mapBlockInFlightSince.begin();
                     it != pto->mapBlockInFlightSince.end(); )
                {
                    if (mapBlockIndex.count(it->first))
                    {
                        pto->setBlocksInFlight.erase(it->first);
                        it = pto->mapBlockInFlightSince.erase(it);
                        continue;
                    }
                    if (nOldestBlockInFlight == 0 || it->second < nOldestBlockInFlight)
                        nOldestBlockInFlight = it->second;
                    ++it;
                }
                // The peer's best-known block, when held off the main chain and not marked invalid.
                std::map<uint256, CBlockIndex*>::const_iterator miPeerBest =
                    mapBlockIndex.find(pto->hashBestKnownBlock);
                fPeerOffChain = miPeerBest != mapBlockIndex.end() &&
                                !miPeerBest->second->IsInMainChain() &&
                                !miPeerBest->second->IsInvalid();
            }
        }
        if (nOldestBlockInFlight > 0 && nNow - nOldestBlockInFlight > SYNC_STALL_WAIT)
        {
            fStaleBlockInFlight = true;
        }
        // Keyed on progress: a peer that is ahead is not recovered while the chain advances.
        const bool fStalled = IsSyncStalled(fPeerAhead, fStaleBlockInFlight, nTimeSinceBlock,
                                            nNow - nTimeBestReceived);

        static std::map<std::string, int64_t> mapLastStallRecovery;
        bool fThrottle = (mapLastStallRecovery.count(pto->addrName) &&
                          nNow - mapLastStallRecovery[pto->addrName] < 15);

        if (!fImporting && !fReindex && (fStalled || fWeAhead) &&
            nTimeSinceBlock > SYNC_STALL_WAIT && !fThrottle)
        {
            mapLastStallRecovery[pto->addrName] = nNow;
            pto->nLastBlockRecv = nNow;
            // Only this peer's stale requests are released, and handed to another peer that is
            // ahead; other peers keep theirs. Records past the in-flight timeout belong to no
            // live request and are dropped.
            std::vector<uint256> vStale;
            for (std::map<uint256, int64_t>::const_iterator it = pto->mapBlockInFlightSince.begin();
                 it != pto->mapBlockInFlightSince.end(); ++it)
                if (nNow - it->second > SYNC_STALL_WAIT)
                    vStale.push_back(it->first);
            pto->ExpireBlockInFlight(nNow, SYNC_STALL_WAIT);
            ReleaseExpiredBlockRequests(pto);
            PruneStaleBlockAskRecords(nNow * 1000000);
            int nReassignedTo = -1;
            const unsigned int nReassigned =
                ReassignStaleBlockRequests(pto, vStale, nHeight, nNow, nReassignedTo);
            const bool fHeadersUnanswered =
                HeadersRequestUnanswered(pto->fGetHeadersOutstanding, pto->nGetHeadersFirstSent, nNow);
            const bool fNoProgress = pto->nStallRecoveryHeight == nHeight;
            pto->nStallRecoveryHeight = nHeight;
            if (pBest != NULL)
            {
                if (fWeAhead)
                    PushBlockAnnouncement(pto, pBest->GetBlockHeader(), true);
                else if (fHeadersUnanswered || fNoProgress)
                    pto->PushGetBlocks(pBest, uint256(0));
            }

            // Headers are the fetch source: the queue is rebuilt from this node's chain. A peer
            // whose best block is off this node's main chain is asked the same way.
            if ((fPeerAhead || fPeerOffChain) && pBest != NULL &&
                !HeadersRequestOpen(pto->fGetHeadersOutstanding, pto->nGetHeadersSent, nNow))
            {
                pto->vHeaderFetch.clear();
                pto->nHeaderFetchNext = 0;
                pto->nHeaderFetchTailHeight = -1;
                pto->PushGetHeaders(CBlockLocator(pBest), uint256(0));
            }

            // A gated peer is re-asked only for the roots under orphans it delivered, bounded by
            // one in-flight window.
            if (pto->setBlocksInFlight.empty())
            {
                const std::vector<uint256> vGap = GetOrphanGapHashesForPeer(pto->GetId());
                for (unsigned int i = 0;
                     i < vGap.size() && i < MAX_BLOCKS_IN_FLIGHT_PER_PEER; i++)
                    pto->AskFor(CInv(MSG_BLOCK, vGap[i]));
            }
            // One line per recovery of a stalled peer; announcing to a peer behind is debug only.
            if (fStalled || fDebug)
                printf("Sync stall recovery: peer=%s ch=%d our=%d stall=%ds reason=%s in_flight=%u "
                       "stale=%u reassigned=%u to=%d\n",
                       pto->addrName.c_str(), nPeerHeight, nHeight, (int)nTimeSinceBlock,
                       !vStale.empty() ? "stale-block-in-flight" : (fPeerAhead ? "peer-ahead" : "we-ahead"),
                       (unsigned int)pto->setBlocksInFlight.size(), (unsigned int)vStale.size(),
                       nReassigned, nReassignedTo);
        }
        else if (fPeerOffChain && !fImporting && !fReindex && nTimeSinceBlock > 15 && !fThrottle &&
                 pBest != NULL && pto->setBlocksInFlight.empty())
        {
            // Equal height on a different chain: ask for headers from this node's locator, with
            // the same throttle and in-flight gate as above.
            mapLastStallRecovery[pto->addrName] = nNow;
            pto->PushGetHeaders(CBlockLocator(pBest), uint256(0));
            if (fDebug)
                printf("Sync stall recovery: peer=%s ch=%d our=%d stall=%ds reason=peer-off-chain in_flight=0\n",
                       pto->addrName.c_str(), nPeerHeight, nHeight, (int)nTimeSinceBlock);
        }
    }


    //
    // getblocks: handled OUTSIDE cs_main to prevent IBD stall when GUI
    // thread holds cs_main (Qt refreshWallet LOCK2).  CBlockLocator
    // construction only reads pprev pointers — same pattern used by the
    // sync-stall-recovery path above.
    //
    if (pto->fStartSync && !fImporting && !fReindex) {
        pto->fStartSync = false;
        if (!HeadersRequestOpen(pto->fGetHeadersOutstanding, pto->nGetHeadersSent, GetTime()))
            pto->PushGetHeaders(CBlockLocator(pindexBest), uint256(0));
    }

    {
        int n = pto->getBlocksIndex.size();
        for (int i = 0; i < n; i++)
        {
            if (fDebugNet) printf("Pushing getblocks %s to %s\n\n",pto->getBlocksIndex[i]->ToString().c_str(),pto->getBlocksHash[i].ToString().c_str());
            pto->PushMessage("getblocks", CBlockLocator(pto->getBlocksIndex[i]), pto->getBlocksHash[i]);
        }
        pto->getBlocksIndex.clear();
        pto->getBlocksHash.clear();
    }

    TRY_LOCK(cs_main, lockMain);
    // Everything below is skipped when cs_main is busy; count the misses so a starved
    // inventory flush is visible.
    {
        static int64_t nSendLockTries = 0, nSendLockMisses = 0, nLastSendLockLog = 0;
        nSendLockTries++;
        if (!lockMain)
            nSendLockMisses++;
        const int64_t nNowLog = GetTime();
        if (fDebugNet && nSendLockTries >= 20 && nNowLog - nLastSendLockLog >= 10)
        {
            nLastSendLockLog = nNowLog;
            printf("sendmsgs: cs_main unavailable on %" PRId64"/%" PRId64" attempts (%d%%)\n",
                   nSendLockMisses, nSendLockTries,
                   (int)((nSendLockMisses * 100) / nSendLockTries));
            nSendLockTries = 0;
            nSendLockMisses = 0;
        }
    }
    if (lockMain) {

        // Address refresh broadcast
        static int64_t nLastRebroadcast;
        if (!IsInitialBlockDownload() && (GetTime() - nLastRebroadcast > 24 * 60 * 60))
        {
            {
                TRY_LOCK(cs_vNodes, lockNodes);
                if (lockNodes)
                {
                    for (CNode* pnode : vNodes)
                    {
                        // Periodically clear setAddrKnown to allow refresh broadcasts
                        if (nLastRebroadcast)
                            pnode->setAddrKnown.clear();

                        // Rebroadcast our address
                        if (!fNoListen)
                        {
                            CAddress addr = GetLocalAddress(&pnode->addr);
                            if (addr.IsRoutable())
                                pnode->PushAddress(addr);
                        }
                    }
                    nLastRebroadcast = GetTime();
                }
            }
        }

        //
        // Message: addr
        //
        if (fSendTrickle)
        {
            vector<CAddress> vAddr;
            vAddr.reserve(pto->vAddrToSend.size());
            const bool fV2 = pto->fWantsAddrV2;
            for (const CAddress& addr : pto->vAddrToSend)
            {
                // a v1 addr message cannot carry a Tor v3 address
                if (!fV2 && !addr.IsAddrV1Compatible())
                    continue;
                // returns true if wasn't already contained in the set
                if (pto->setAddrKnown.insert(addr).second)
                {
                    vAddr.push_back(addr);
                    // receiver rejects addr messages larger than 1000
                    if (vAddr.size() >= 1000)
                    {
                        if (fV2) pto->PushMessage("addrv2", CAddrV2Vector(vAddr));
                        else pto->PushMessage("addr", vAddr);
                        vAddr.clear();
                    }
                }
            }
            pto->vAddrToSend.clear();
            if (!vAddr.empty()) {
                if (fV2) pto->PushMessage("addrv2", CAddrV2Vector(vAddr));
                else pto->PushMessage("addr", vAddr);
            }
        }

        //
        // Message: inventory
        //
        vector<CInv> vInv; // explicit requests, always sent as inv; tips use PushBlockAnnouncement
        vector<CInv> vInvWait;
        {
            LOCK(pto->cs_inventory);
            vInv.reserve(pto->vInventoryToSend.size());
            vInvWait.reserve(pto->vInventoryToSend.size());
            for (const CInv& inv : pto->vInventoryToSend)
            {
                bool fForceInventory = pto->setInventoryForce.count(inv) != 0;
                if (!fForceInventory && pto->setInventoryKnown.count(inv))
                    continue;

                // trickle out tx inv to protect privacy
                if (!fForceInventory && inv.type == MSG_TX && !fSendTrickle)
                {
                    // 1/4 of tx invs blast to all immediately
                    static uint256 hashSalt;
                    if (hashSalt == 0)
                        hashSalt = GetRandHash();
                    uint256 hashRand = inv.hash ^ hashSalt;
                    hashRand = Hash(BEGIN(hashRand), END(hashRand));
                    bool fTrickleWait = ((hashRand & 3) != 0);

                    // always trickle our own transactions
                    if (!fTrickleWait)
                    {
                        CWalletTx wtx;
                        if (GetTransaction(inv.hash, wtx))
                            if (wtx.fFromMe)
                                fTrickleWait = true;
                    }

                    if (fTrickleWait)
                    {
                        vInvWait.push_back(inv);
                        continue;
                    }
                }

                // returns true if wasn't already contained in the set
                bool fKnownInserted = pto->setInventoryKnown.insert(inv).second;
                if (fForceInventory || fKnownInserted)
                {
                    vInv.push_back(inv);
                    if (vInv.size() >= MAX_GETBLOCKS_RESULTS)
                    {
                        pto->PushMessage("inv", vInv);
                        vInv.clear();
                    }
                }
                if (fForceInventory)
                    pto->setInventoryForce.erase(inv);
            }
            pto->vInventoryToSend = vInvWait;
        }
        if (!vInv.empty())
            pto->PushMessage("inv", vInv);


        // getdata moved outside cs_main (below) for IBD reliability

        if (fSecMsgEnabled)
            SecureMsgSendData(pto, fSendTrickle);
    }

    //
    // getdata: flush pending requests outside cs_main.
    // Uses its own TRY_LOCK for AlreadyHave; if cs_main is unavailable
    // the request is sent anyway (duplicate receipt is harmless).
    //
    {
        vector<CInv> vGetData;
        int64_t nNow = GetTime() * 1000000;
        pto->ExpireBlockInFlight();
        ReleaseExpiredBlockRequests(pto);
        // While this peer holds an orphan whose ancestors are being fetched, ask it only for
        // those ancestors. Deferred entries keep their place. The gate is this peer's own entry.
        const std::vector<uint256> vOwnGap = GetOrphanGapHashesForPeer(pto->GetId());
        const std::set<uint256> setOwnGap(vOwnGap.begin(), vOwnGap.end());
        const bool fGapGated = !setOwnGap.empty();

        // Gap hashes are asked from the snapshot, every pass, bounded by one in-flight window;
        // in-flight and notfound hashes are held off. Pool suppression and refusal deferral
        // still apply.
        const int64_t nTimeNow = GetTime();
        if (fGapGated)
        {
            for (unsigned int i = 0;
                 i < vOwnGap.size() && i < MAX_BLOCKS_IN_FLIGHT_PER_PEER; i++)
            {
                if (pto->setBlocksInFlight.size() >= MAX_BLOCKS_IN_FLIGHT_PER_PEER)
                    break;
                const CInv inv(MSG_BLOCK, vOwnGap[i]);
                if (pto->IsBlockInFlight(inv.hash) || IsOrphanBlockRequestSuppressed(inv.hash) ||
                    IsOrphanRequestDeferred(inv.hash, nTimeNow) ||
                    IsBlockDeclinedByPeer(pto->GetId(), inv.hash, nTimeNow))
                    continue;
                bool fHave = false;
                {
                    TRY_LOCK(cs_main, lockMain);
                    if (lockMain)
                    {
                        CTxDB txdb("r");
                        fHave = AlreadyHave(txdb, inv);
                    }
                }
                if (fHave)
                    continue;
                if (fDebugNet)
                    printf("sending getdata: %s (gap)\n", inv.ToString().c_str());
                vGetData.push_back(inv);
                pto->MarkBlockInFlight(inv.hash);
                LOCK(cs_mapAlreadyAskedFor);
                mapAlreadyAskedFor[inv] = nNow;
            }
        }

        // The ancestry run, ahead of the queue: indexed and header-linked, so each block
        // connects on arrival. Bounded by the in-flight window.
        if (!pto->vAncestryFill.empty())
        {
            TRY_LOCK(cs_main, lockMain);
            if (lockMain)
            {
                while (pto->nAncestryFillNext < pto->vAncestryFill.size() &&
                       pto->setBlocksInFlight.size() < MAX_BLOCKS_IN_FLIGHT_PER_PEER)
                {
                    const CInv inv(MSG_BLOCK, pto->vAncestryFill[pto->nAncestryFillNext++]);
                    if (mapBlockIndex.count(inv.hash) || mapOrphanBlocks.count(inv.hash) ||
                        pto->IsBlockInFlight(inv.hash) || IsOrphanBlockRequestSuppressed(inv.hash) ||
                        IsOrphanRequestDeferred(inv.hash, nTimeNow) ||
                        IsBlockDeclinedByPeer(pto->GetId(), inv.hash, nTimeNow))
                        continue;
                    if (fDebugNet)
                        printf("sending getdata: %s (ancestry)\n", inv.ToString().c_str());
                    vGetData.push_back(inv);
                    pto->MarkBlockInFlight(inv.hash);
                    LOCK(cs_mapAlreadyAskedFor);
                    mapAlreadyAskedFor[inv] = nNow;
                }
                if (pto->nAncestryFillNext >= pto->vAncestryFill.size())
                {
                    std::map<uint256, CBlockIndex*>::iterator miLast =
                        mapBlockIndex.find(pto->vAncestryFill.back());
                    if (miLast != mapBlockIndex.end())
                    {
                        if (fGapGated)
                            RequestOrphanAncestry(pto, miLast->second, uint256(0), true);
                        pto->vAncestryFill.clear();
                        pto->nAncestryFillNext = 0;
                    }
                }
            }
        }

        // Hashes already deferred in this pass. The queue does not drain while
        // the gate holds, so a hash offered again would stack a second entry
        // behind the first and a peer could grow the queue by re-announcing.
        std::set<uint256> setDeferredThisPass;
        // Gated passes step over entries they keep; cap them at MAX_GAP_DEFERRALS_PER_PASS and
        // resume next pass.
        size_t nDeferrals = 0;
        bool fScanCapped = false;
        const int64_t nScanFrom = fGapGated ? pto->nAskForScanFrom : 0;
        if (!fGapGated)
            pto->nAskForScanFrom = 0;
        std::multimap<int64_t, CInv>::iterator itAsk =
            nScanFrom > 0 ? pto->mapAskFor.lower_bound(nScanFrom) : pto->mapAskFor.begin();
        while (itAsk != pto->mapAskFor.end() && itAsk->first <= nNow)
        {
            CInv inv = itAsk->second;
            bool fSkip = false;
            bool fBlockRequest = (inv.type == MSG_BLOCK || inv.type == MSG_FILTERED_BLOCK);
            if (fBlockRequest)
            {
                if (pto->IsBlockInFlight(inv.hash))
                {
                    pto->mapAskFor.erase(itAsk++);
                    continue;
                }
                if (pto->setBlocksInFlight.size() >= MAX_BLOCKS_IN_FLIGHT_PER_PEER)
                {
                    // Preserve queued request order at the inflight cap: the front request stays next
                    // eligible, never re-added with a postponed timestamp.
                    break;
                }
                if (fGapGated && !setOwnGap.count(inv.hash))
                {
                    // Keep the earliest entry for the hash, which carries the
                    // queue order, and drop the later duplicate.
                    if (!setDeferredThisPass.insert(inv.hash).second)
                    {
                        pto->mapAskFor.erase(itAsk++);
                        continue;
                    }
                    ++itAsk;
                    if (++nDeferrals >= MAX_GAP_DEFERRALS_PER_PASS)
                    {
                        fScanCapped = true;
                        break;
                    }
                    continue;
                }
            }
            {
                TRY_LOCK(cs_main, lockMain);
                if (lockMain)
                {
                    CTxDB txdb("r");
                    fSkip = AlreadyHave(txdb, inv);
                }
            }
            if (!fSkip)
            {
                if (fDebugNet)
                    printf("sending getdata: %s\n", inv.ToString().c_str());
                vGetData.push_back(inv);
                if (fBlockRequest)
                    pto->MarkBlockInFlight(inv.hash);
                if (vGetData.size() >= 1000)
                {
                    pto->PushMessage("getdata", vGetData);
                    vGetData.clear();
                }
            }
            {
                LOCK(cs_mapAlreadyAskedFor);
                mapAlreadyAskedFor[inv] = nNow;
            }
            pto->mapAskFor.erase(itAsk++);
        }
        if (fScanCapped)
        {
            // Resume at the first entry not reached; the cursor only moves forward.
            const int64_t nResume =
                itAsk == pto->mapAskFor.end() ? 0 : itAsk->first;
            pto->nAskForScanFrom = nResume > nScanFrom ? nResume : nScanFrom + 1;
        }
        else
        {
            // The pass reached the end of what is eligible: the next one starts
            // at the front again.
            pto->nAskForScanFrom = 0;
        }

        // Header-driven fetch for an ungated peer, oldest first, within the in-flight window. A
        // block another peer was asked for within the in-flight timeout is left to that peer;
        // the cursor moves only over blocks already held.
        if (!fGapGated && pto->HeaderFetchActive())
        {
            TRY_LOCK(cs_main, lockMain);
            if (lockMain)
            {
                const int64_t nAskedSince = nNow - CNode::BlockInFlightTimeout() * 1000000;
                const size_t nEnd = std::min(pto->vHeaderFetch.size(),
                                             pto->nHeaderFetchNext + HEADER_FETCH_LOOKAHEAD);
                bool fPrefix = true;
                for (size_t i = pto->nHeaderFetchNext;
                     i < nEnd && pto->setBlocksInFlight.size() < MAX_BLOCKS_IN_FLIGHT_PER_PEER; i++)
                {
                    const CInv inv(MSG_BLOCK, pto->vHeaderFetch[i]);
                    if (mapBlockIndex.count(inv.hash) || mapOrphanBlocks.count(inv.hash))
                    {
                        if (fPrefix)
                            pto->nHeaderFetchNext = i + 1;
                        continue;
                    }
                    fPrefix = false;
                    if (pto->IsBlockInFlight(inv.hash) || IsOrphanBlockRequestSuppressed(inv.hash) ||
                        IsOrphanRequestDeferred(inv.hash, nTimeNow) ||
                        IsBlockDeclinedByPeer(pto->GetId(), inv.hash, nTimeNow))
                        continue;
                    {
                        LOCK(cs_mapAlreadyAskedFor);
                        std::map<CInv, int64_t>::iterator mi = mapAlreadyAskedFor.find(inv);
                        // A record dated ahead of now is a scheduled ask, not a sent request.
                        if (mi != mapAlreadyAskedFor.end() && mi->second > nAskedSince &&
                            mi->second <= nNow)
                            continue;
                        if (mi == mapAlreadyAskedFor.end() && mapAlreadyAskedFor.size() >= MAX_ASKFOR_SIZE)
                            break;
                        mapAlreadyAskedFor[inv] = nNow;
                    }
                    if (fDebugNet)
                        printf("sending getdata: %s (headers)\n", inv.ToString().c_str());
                    vGetData.push_back(inv);
                    pto->MarkBlockInFlight(inv.hash);
                }
            }
        }

        // Extend the queue from its tail before it runs dry, while the peer is ahead of it.
        if (!fGapGated && !pto->vHeaderFetch.empty())
        {
            const int nPeerBest = std::max(pto->nBestKnownHeight, pto->nChainHeight);
            const int64_t nSecs = nNow / 1000000;
            if (ShouldExtendHeaderFetch(pto->vHeaderFetch.size(), pto->nHeaderFetchNext,
                                        pto->nHeaderFetchTailHeight, nPeerBest,
                                        HeadersRequestOpen(pto->fGetHeadersOutstanding,
                                                           pto->nGetHeadersSent, nSecs),
                                        pto->nGetHeadersSent, nSecs))
            {
                TRY_LOCK(cs_main, lockMain);
                if (lockMain && pindexBest != NULL)
                {
                    std::vector<uint256> vHave(1, pto->vHeaderFetch.back());
                    const CBlockLocator locBest(pindexBest);
                    vHave.insert(vHave.end(), locBest.GetHave().begin(), locBest.GetHave().end());
                    pto->PushGetHeaders(CBlockLocator(vHave), uint256(0));
                }
            }
        }

        // The next round, from this node's best block, once this peer's pending requests fall
        // under half a window. The serving side's continuation inv is not waited on.
        if (!fGapGated && !fImporting && !fReindex && !fSPVMode)
        {
            const int64_t nSecs = nNow / 1000000;
            size_t nPending = pto->setBlocksInFlight.size() +
                              (pto->vHeaderFetch.size() -
                               std::min(pto->nHeaderFetchNext, pto->vHeaderFetch.size()));
            for (std::multimap<int64_t, CInv>::const_iterator it = pto->mapAskFor.begin();
                 nPending < SYNC_ROUND_LOW_WATER && it != pto->mapAskFor.end() && it->first <= nNow; ++it)
                if (it->second.type == MSG_BLOCK || it->second.type == MSG_FILTERED_BLOCK)
                    nPending++;
            const bool fUnanswered = HeadersRequestUnanswered(pto->fGetHeadersOutstanding,
                                                              pto->nGetHeadersFirstSent, nSecs);
            const bool fOpen = HeadersRequestOpen(pto->fGetHeadersOutstanding,
                                                  pto->nGetHeadersSent, nSecs);
            if ((fUnanswered || !fOpen) &&
                ShouldStartSyncRound(nPending,
                                     SyncRoundPeerHeight(pto->nBestKnownHeight, pto->nChainHeight,
                                                         pto->nSyncRoundIdle,
                                                         nSecs - pto->nLastBlockDelivered <=
                                                             SYNC_ROUND_INTERVAL_MAX),
                                     nBestHeight, pto->nSyncRoundSent, pto->nSyncRoundIdle, nSecs))
            {
                TRY_LOCK(cs_main, lockMain);
                if (lockMain && pindexBest != NULL)
                {
                    const bool fFirst = pto->nSyncRoundSent == 0;
                    pto->nSyncRoundIdle = fFirst ? 0 :
                        NextSyncRoundIdle(pto->nSyncRoundIdle,
                                          pto->nSyncRoundHeight == pindexBest->nHeight,
                                          pto->nLastBlockDelivered >= pto->nSyncRoundSent);
                    pto->nSyncRoundHeight = pindexBest->nHeight;
                    pto->nSyncRoundSent = nSecs;
                    if (fDebug)
                        printf("sync round: from %d pending=%u idle=%d %s peer=%d\n",
                               pindexBest->nHeight, (unsigned int)nPending, pto->nSyncRoundIdle,
                               fUnanswered ? "getblocks" : "getheaders", (int)pto->GetId());
                    // getblocks for a peer that leaves getheaders unanswered.
                    if (fUnanswered)
                        pto->PushGetBlocks(pindexBest, uint256(0));
                    if (!fOpen)
                        pto->PushGetHeaders(CBlockLocator(pindexBest), uint256(0));
                }
            }
        }

        if (!vGetData.empty())
            pto->PushMessage("getdata", vGetData);
    }

    // The queued ancestry request. Index entries are never freed and the
    // locator reads pprev only, as the getblocks flush above.
    if (pto->pindexAncestryFrom)
    {
        CBlockIndex* pindexFrom = pto->pindexAncestryFrom;
        const uint256 hashStop = pto->hashAncestryStop;
        pto->pindexAncestryFrom = NULL;
        pto->hashAncestryStop = 0;
        if (fDebug)
            printf("ancestry fill: getheaders from %d toward %s peer=%d\n", pindexFrom->nHeight,
                   hashStop.ToString().substr(0,20).c_str(), (int)pto->GetId());
        pto->PushMessage("getheaders", CBlockLocator(pindexFrom), hashStop);
    }

    return true;
}


static bool DigestTxdbPrefix(leveldb::DB* pdb, const std::string& strPrefix,
                             std::string& strHex, uint64_t& nCount)
{
    CDataStream ssPrefix(SER_DISK, CLIENT_VERSION);
    ssPrefix << strPrefix;
    const std::string strKeyPrefix(ssPrefix.begin(), ssPrefix.end());
    const bool fTxIndex = (strPrefix == "tx");
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    nCount = 0;
    leveldb::Iterator* it = pdb->NewIterator(leveldb::ReadOptions());
    for (it->Seek(strKeyPrefix); it->Valid(); it->Next())
    {
        leveldb::Slice k = it->key();
        if (!k.starts_with(strKeyPrefix))
            break;
        SHA256_Update(&ctx, k.data(), k.size());
        leveldb::Slice v = it->value();
        if (fTxIndex)
        {
            // Disk positions are layout, not state: hash only the spent bitmap.
            CTxIndex txindex;
            try {
                CDataStream ssValue(v.data(), v.data() + v.size(), SER_DISK, CLIENT_VERSION);
                ssValue >> txindex;
            } catch (const std::exception&) {
                delete it;
                return false;
            }
            std::vector<unsigned char> vBits(txindex.vSpent.size());
            for (size_t i = 0; i < txindex.vSpent.size(); i++)
                vBits[i] = txindex.vSpent[i].IsNull() ? 0 : 1;
            uint32_t nOut = vBits.size();
            SHA256_Update(&ctx, &nOut, sizeof(nOut));
            if (!vBits.empty())
                SHA256_Update(&ctx, vBits.data(), vBits.size());
        }
        else
        {
            SHA256_Update(&ctx, v.data(), v.size());
        }
        nCount++;
    }
    bool fOk = it->status().ok();
    delete it;
    unsigned char hash[32];
    SHA256_Final(hash, &ctx);
    strHex = HexStr(hash, hash + 32);
    return fOk;
}

std::string BuildStateDigestJson()
{
    static const char* const vPrefixes[] = {
        "tx", "ki", "sn", "sc", "ao", "iv5nf", "iv5cn", "iv5treeleaf", "iv5treenode",
        "epochstate", "dagaccept", "dagmerged", "dagactiveset",
        "finalitycert", "finalityvote", "finalitynotevote"
    };
    if (!pindexBest)
        return "{}";
    CTxDB txdb("r");
    leveldb::DB* pdb = txdb.GetInstance();
    std::string strOut = strprintf(
        "{\"height\":%d,\"hash\":\"%s\",\"moneysupply\":%" PRId64 ",\"mint\":%" PRId64
        ",\"stakemodifier\":\"%016" PRIx64 "\",\"modifierchecksum\":\"%08x\",\"finalized_height\":%d",
        pindexBest->nHeight, pindexBest->GetBlockHash().GetHex().c_str(),
        pindexBest->nMoneySupply, pindexBest->nMint, pindexBest->nStakeModifier,
        pindexBest->nStakeModifierChecksum, g_finalityTracker.GetFinalizedHeight());
    std::string strRoot;
    int64_t nTreeSize = -1;
    const int nStoreEpoch = GetEpochForHeight(nBestHeight) - 1;
    CEpochState epoch;
    if (nStoreEpoch >= 0 && g_dagManager.GetEpochState(nStoreEpoch, epoch) &&
        epoch.nSerVersion >= EPOCHSTATE_SER_VERSION_V4)
    {
        strRoot = HexStr(epoch.vchVNextRoot);
        nTreeSize = (int64_t)epoch.nVNextTreeSize;
    }
    strOut += strprintf(",\"vnext_root\":\"%s\",\"vnext_tree_size\":%" PRId64 ",\"db\":{",
                        strRoot.c_str(), nTreeSize);
    SHA256_CTX all;
    SHA256_Init(&all);
    for (size_t i = 0; i < sizeof(vPrefixes) / sizeof(vPrefixes[0]); i++)
    {
        std::string strHex;
        uint64_t nCount = 0;
        if (!pdb || !DigestTxdbPrefix(pdb, vPrefixes[i], strHex, nCount))
            strHex = "error";
        SHA256_Update(&all, strHex.data(), strHex.size());
        strOut += strprintf("%s\"%s\":{\"n\":%" PRIu64 ",\"h\":\"%s\"}",
                            i ? "," : "", vPrefixes[i], nCount, strHex.c_str());
    }
    unsigned char hash[32];
    SHA256_Final(hash, &all);
    strOut += strprintf("},\"db_digest\":\"%s\"}", HexStr(hash, hash + 32).c_str());
    return strOut;
}

void AppendStateDigest(bool fForce)
{
    static int nLastBucket = -1;
    const int nInterval = (int)GetArg("-statedigestinterval", 0);
    if (nInterval <= 0 || !pindexBest)
        return;
    const int nBucket = pindexBest->nHeight / nInterval;
    if (!fForce && nBucket == nLastBucket)
        return;
    nLastBucket = nBucket;
    std::string strPath = GetArg("-statedigestfile", (GetDataDir() / "statedigest.jsonl").string());
    FILE* f = fopen(strPath.c_str(), "a");
    if (!f)
        return;
    std::string strLine = BuildStateDigestJson();
    fprintf(f, "%s\n", strLine.c_str());
    fclose(f);
}
