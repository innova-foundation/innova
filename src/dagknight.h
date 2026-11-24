// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef INN_DAGKNIGHT_H
#define INN_DAGKNIGHT_H

#include <atomic>
#include <memory>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

// DAGKnight parent selection over a bounded local graph. Node-local; no consensus effect.
namespace dagknight {

// Largest graph a run accepts: memo keys pack block indices in 21 bits and k in 11 bits.
static const int MAX_GRAPH_BLOCKS = 2047;

// Vertex 0 is the root and is in the past of every other vertex. Blocks are in topological order.
struct Block
{
    std::vector<int> vParents;   // indices < own index; empty means {root}
    uint64_t nKey = 0;           // hash tie-break key (order-preserving)
    int64_t nPast = -1;          // |past|; -1 = computed from the graph
    int nSelectedParent = -1;    // -1 = computed by the rule
};

struct Level
{
    int g = 0, k = 0, nGroups = 0, nWinners = 0;
};

struct Limits
{
    int64_t nTimeoutMs = 2000;   // <= 0: no time limit
    size_t nMaxBytes = (size_t)256 << 20;
    int nKMax = 0;               // 0 = graph size (uncapped: rank <= zone)
    bool fOpt = true;            // value-identical reuse across k
    bool fColourings = false;    // fill Result::vLevelBlues
    const std::atomic<bool>* pfAbort = nullptr;  // set: the run ends with TIMEOUT "stopped"
    uint64_t nWMax = 0;          // 0 = no budget; else a run with W > nWMax ends with BUDGET (spec §16.9)
};

enum Status { OK = 0, TIMEOUT, MEMORY, INVALID, BUDGET };
const char* StatusName(Status s);

struct Result
{
    Status status = INVALID;
    std::string strError;
    int nSelected = -1;                          // virtual over the given tips
    std::vector<Level> vTrace;                   // virtual's levels
    std::vector<int> vSelectedParent;            // per block (index 0 unused)
    std::vector<std::vector<Level>> vBlockTrace; // per block, for computed selected parents
    std::vector<std::vector<int>> vLevelBlues;   // per virtual level, with fColourings
    std::vector<int> vPastCount;                 // |past| inside the graph, per block
    double dMs = 0;
    size_t nPeakBytes = 0;
    uint64_t nKEvals = 0, nColourings = 0, nVotes = 0;
    uint64_t nW = 0;                             // spec §16.9 work, all runs of this call
};

class IRule
{
public:
    virtual ~IRule() {}
    virtual const char* Name() const = 0;
    virtual Result Run(const std::vector<Block>& vBlocks, const std::vector<int>& vTips,
                       const Limits& limits) const = 0;
};

// "innova": spec §19.1 (N1-N4 + N10); "innova_n23": innova with rule N23 (§22.4); "innova_n4b": N1-N4; "innova_r5": N1-N3. NULL for an unknown name.
std::unique_ptr<IRule> MakeRule(const std::string& strName);

} // namespace dagknight

#endif
