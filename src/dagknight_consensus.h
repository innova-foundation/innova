// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef INN_DAGKNIGHT_CONSENSUS_H
#define INN_DAGKNIGHT_CONSENSUS_H

#include "uint256.h"

#include <stdint.h>
#include <string>
#include <vector>

class CBlockIndex;

// DAGKnight in consensus from height G (GetDAGKnightConsensusHeight). The rule is named once
// here; a rule change swaps DK_CONSENSUS_RULE and its vectors. "innova" = N4 + N10 (spec §19.1);
// "innova_n23" = innova with the certificate rule N23 (§22.4).
#define DK_CONSENSUS_RULE "innova"

static const uint64_t DK_W_MAX = 32768;                 // spec §16.9
static const int DK_Z_MAX = 256;                        // spec §4.1 zone bound, blocks
static const uint64_t DK_VIRTUAL_W_MAX = DK_W_MAX;      // per virtual run; over it the level is a deep contest
static const int DK_VIRTUAL_MAX_RUNS = 8;               // engine runs per fork-choice call; later levels are deep contests
static const int DK_SIDE_WORK_K = DK_Z_MAX + 63;        // spec L24.7: Z_MAX + DAG_MERGE_DEPTH - 1
static const int DK_CANDIDATE_DEPTH = 10000;            // spec §24.15: at least MAX_REORG_DEPTH

struct CDKSelection
{
    uint256 hashSelected;
    uint64_t nW = 0;
    int nWindow = 0;
    int nLevels = 0;
    int nTopRank = -1;
    double dMs = 0;
};

enum DKVerdict
{
    DK_VALID = 0,
    DK_INVALID,     // consensus verdict: zone rule, W or the selected parent
    DK_NO_VERDICT,  // local: missing DAG record or memory; the block is deferred, not flagged or scored
};

// Deterministic, single-threaded: a function of past(parents) only. Caller holds cs_main.
DKVerdict DAGKnightConsensusSelect(const std::vector<uint256>& vParents, uint64_t nWMax,
                                   CDKSelection& out, std::string& strError);

// Validity at nHeight >= G: zone rule, W <= DK_W_MAX and the primary parent is the selected parent.
DKVerdict CheckDAGKnightConsensusParents(const std::vector<uint256>& vParents, int nHeight,
                                         std::string& strError);

// Bounded memory of blocks refused by the DAGKnight check. The verdict depends only on hashPrevBlock and
// the coinbase's parent commitment, both bound by the hash once the merkle root is checked. Caller holds cs_main.
static const size_t DK_REJECTED_MAX = 10000;
void DAGKnightNoteRejected(const uint256& hash);
bool DAGKnightIsRejected(const uint256& hash);
size_t DAGKnightRejectedCount();
void DAGKnightClearRejected();   // tests only

// Fork choice: the DAGKnight virtual over the DAG leaves, from G on.
bool DAGKnightForkChoiceActive(const CBlockIndex* pindex);
// NULL only with no usable leaf. pExtra is added as a candidate leaf when it has no DAG children.
CBlockIndex* DAGKnightVirtualTip(const CBlockIndex* pExtra = NULL);
// The same choice level by level with full-walk side work and no cache (tests).
CBlockIndex* DAGKnightVirtualTipPlain();
void DAGKnightVirtualInvalidate();
bool DAGKnightUsableLeaf(const CBlockIndex* p);
// Side work D(g, t) (spec §24.3); reads no record at or below g. False on a missing record.
bool DAGKnightSideWork(const CBlockIndex* g, const CBlockIndex* t, uint256& out);
void DAGKnightSideWorkCacheClear();
size_t DAGKnightSideWorkCacheSize();

struct CDKVirtualStats
{
    int nLeaves = 0;
    int nOutside = 0;       // leaves that are not candidates (spec §24.15)
    int nStaleDropped = 0;  // candidates more than DAG_MERGE_DEPTH below the tallest
    int nDeepContests = 0;
    int nSideWork = 0;      // deep contests decided by side work
    int nRuns = 0;
    uint64_t nW = 0;
    double dMs = 0;
};
CDKVirtualStats GetDAGKnightVirtualStats();

#endif
