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
// here; a rule change swaps DK_CONSENSUS_RULE and its vectors.
#define DK_CONSENSUS_RULE "innova"

static const uint64_t DK_W_MAX = 32768;                // spec §16.9
static const int DK_CONSENSUS_WINDOW_DEPTH = 192;      // heights below the highest parent in a run
static const int DK_CONSENSUS_VIRTUAL_TIPS_MAX = 512;

struct CDKSelection
{
    uint256 hashSelected;
    uint64_t nW = 0;
    int nWindow = 0;
    int nLevels = 0;
    int nTopRank = -1;
    double dMs = 0;
};

// Deterministic, single-threaded: a function of past(parents) only. False with strError when the
// parent set is out of the window, too large, over the work budget, or not resolvable.
// Caller holds cs_main.
bool DAGKnightConsensusSelect(const std::vector<uint256>& vParents, uint64_t nWMax,
                              CDKSelection& out, std::string& strError);

// Validity at nHeight >= G: the primary parent is the DAGKnight selected parent and W <= DK_W_MAX.
bool CheckDAGKnightConsensusParents(const std::vector<uint256>& vParents, int nHeight,
                                    std::string& strError);

// Fork choice: the DAGKnight virtual over the DAG leaves, from G on.
bool DAGKnightForkChoiceActive(const CBlockIndex* pindex);
// NULL when the virtual cannot be resolved (caller falls back to trust order). pExtra is
// added as a candidate leaf when it has no DAG children.
CBlockIndex* DAGKnightVirtualTip(const CBlockIndex* pExtra = NULL);
void DAGKnightVirtualInvalidate();

#endif
