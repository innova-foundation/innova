// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef INN_DAGKNIGHT_SHADOW_H
#define INN_DAGKNIGHT_SHADOW_H

#include "dagknight.h"
#include "uint256.h"

#include <stdint.h>
#include <string>
#include <vector>

// Shadow DAGKnight: runs the rule on a background thread for every new DAG block and the
// virtual, stores results node-locally and logs disagreement. No consensus effect.

static const int DK_SHADOW_WINDOW_DEPTH = 192;      // heights below the newest block kept in a run
static const int DK_SHADOW_WINDOW_MAX = dagknight::MAX_GRAPH_BLOCKS - 1;
static const int DK_SHADOW_ZONE_MAX = 256;          // virtual candidates: npast >= M - this (spec §3.1)
static const int DK_SHADOW_QUEUE_MAX = 20000;
static const int DK_SHADOW_RESULTS_MAX = 50000;
static const int64_t DK_SHADOW_DEFAULT_TIMEOUT_MS = 2000;
static const int64_t DK_SHADOW_DEFAULT_MAX_MB = 64;

struct CDKShadowBlockResult
{
    int nStatus = dagknight::INVALID;
    std::string strError;
    uint256 hashDKParent;        // rule's selected parent
    uint256 hashCurrentParent;   // the node's selected parent for the block
    std::string strCurrentSource;
    bool fAgree = false;
    bool fExact = false;         // every window block had a known past size
    bool fOutOfWindow = false;   // a parent outside the window or store: not compared
    int nParents = 0;
    int nLevels = 0;
    int nTopRank = -1;
    int nWindow = 0;
    int64_t nPast = -1;
    double dMs = 0;
};

struct CDKShadowStats
{
    bool fEnabled = false, fRunning = false;
    std::string strRule;
    int nStartHeight = 0;
    int64_t nTimeoutMs = 0, nMaxBytes = 0;
    uint64_t nQueued = 0, nProcessed = 0, nSingleParent = 0, nAgree = 0, nDisagree = 0;
    uint64_t nTimeout = 0, nMemory = 0, nInvalid = 0, nDropped = 0, nOutOfWindow = 0;
    uint64_t nVirtualRuns = 0, nVirtualAgree = 0, nVirtualDisagree = 0, nVirtualSkipped = 0;
    uint64_t nVirtualAborted = 0;
    int nQueueDepth = 0, nStoreSize = 0, nResults = 0, nMaxTopRank = -1, nMaxWindow = 0;
    double dBlockP50 = 0, dBlockP99 = 0, dBlockMax = 0;
    double dVirtualP50 = 0, dVirtualP99 = 0, dVirtualMax = 0;
    double dEnqueueAvgUs = 0, dEnqueueMaxUs = 0;
    size_t nPeakBytes = 0;
    uint256 hashVirtual, hashVirtualCurrent;
    int nVirtualStatus = dagknight::INVALID;
    int nVirtualTopRank = -1, nVirtualCandidates = 0, nVirtualLevels = 0;
    bool fVirtualAgree = false;
};

int GetDAGKnightShadowHeight();
// Consensus activation height G for DAGKnight parent selection. Unset: no activation.
extern int nRegtestDAGKnightConsensusHeight;
int GetDAGKnightConsensusHeight();
bool IsDAGKnightConsensusActiveAtHeight(int nHeight);

// Reads -dagknightshadow* and starts the worker. False with strError on a bad option.
bool StartDAGKnightShadow(std::string& strError);
void StopDAGKnightShadow();
// Validation thread: O(parents), never waits on the worker.
void DAGKnightShadowOnBlock(const uint256& hash, int nHeight, const std::vector<uint256>& vParents);
// Validation thread: the newly published best tip.
void DAGKnightShadowOnBestTip(const uint256& hash);
bool GetDAGKnightShadowResult(const uint256& hash, CDKShadowBlockResult& out);
CDKShadowStats GetDAGKnightShadowStats();
// Test: block until the queue is drained and the virtual is current, or the timeout passes.
bool DAGKnightShadowWaitIdle(int64_t nTimeoutMs);

#endif
