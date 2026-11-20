// The assume-valid gate lets a block's payloads skip proof verification. It must answer by
// ancestry (selected-parent path to the compiled-in hash), never by height.
// Linked last in TEST_OBJS.

#include <boost/test/unit_test.hpp>

#include "../checkpoints.h"
#include "../main.h"
#include "../uint256.h"
#include "../v5activation.h"
#include "synthetic_chain.h"

BOOST_AUTO_TEST_SUITE(assume_valid_gate_tests)

namespace {

// Two branches from one shared base, so every height above the fork exists on both.
struct ForkedChain
{
    CSyntheticChain chain;
    CBlockIndex* pBase;      // tip of the shared segment
    CBlockIndex* pMainTip;   // branch A
    CBlockIndex* pForkTip;   // branch B, same heights as A

    explicit ForkedChain(unsigned int nTag)
        : chain(nTag), pBase(NULL), pMainTip(NULL), pForkTip(NULL)
    {
        CBlockIndex* pRoot = chain.Add(NULL, 0);
        BOOST_REQUIRE(pRoot != NULL);
        pBase = chain.Extend(pRoot, 20);
        BOOST_REQUIRE(pBase != NULL);
        pMainTip = chain.Extend(pBase, 10);
        pForkTip = chain.Extend(pBase, 10);
        BOOST_REQUIRE(pMainTip != NULL);
        BOOST_REQUIRE(pForkTip != NULL);
        BOOST_REQUIRE_EQUAL(pMainTip->nHeight, pForkTip->nHeight);
    }

    static uint256 HashOf(const CBlockIndex* pindex)
    {
        return pindex->GetBlockHash();
    }
};

const CBlockIndex* AncestorAt(const CBlockIndex* pTip, int nHeight)
{
    const CBlockIndex* p = pTip;
    while (p != NULL && p->nHeight > nHeight)
        p = p->pprev;
    return p;
}

} // namespace

// Both branches have a block at every height above the fork; only ancestry separates them.
BOOST_AUTO_TEST_CASE(a_block_on_another_branch_at_the_same_height_never_qualifies)
{
    ForkedChain fork(0xA5000001U);
    const uint256 hashAssumeValid = ForkedChain::HashOf(fork.pMainTip);

    for (int nHeight = fork.pBase->nHeight + 1; nHeight <= fork.pMainTip->nHeight; ++nHeight)
    {
        const CBlockIndex* pOnMain = AncestorAt(fork.pMainTip, nHeight);
        const CBlockIndex* pOnFork = AncestorAt(fork.pForkTip, nHeight);
        BOOST_REQUIRE(pOnMain != NULL && pOnFork != NULL);
        BOOST_REQUIRE(pOnMain != pOnFork);
        BOOST_REQUIRE_EQUAL(pOnMain->nHeight, pOnFork->nHeight);

        BOOST_CHECK_MESSAGE(
            IsPrivacyVNextAssumeValidAncestorOf(hashAssumeValid, pOnMain),
            "the named chain's own block at height " << nHeight << " must qualify");
        BOOST_CHECK_MESSAGE(
            !IsPrivacyVNextAssumeValidAncestorOf(hashAssumeValid, pOnFork),
            "a sibling branch's block at height " << nHeight << " must NOT qualify");
    }
}

// The shared segment is an ancestor of both tips, so it qualifies on either branch.
BOOST_AUTO_TEST_CASE(the_shared_segment_below_the_fork_qualifies_from_either_branch)
{
    ForkedChain fork(0xA5000002U);
    for (int nHeight = 0; nHeight <= fork.pBase->nHeight; ++nHeight)
    {
        const CBlockIndex* pShared = AncestorAt(fork.pBase, nHeight);
        BOOST_REQUIRE(pShared != NULL);
        BOOST_CHECK(IsPrivacyVNextAssumeValidAncestorOf(
            ForkedChain::HashOf(fork.pMainTip), pShared));
        BOOST_CHECK(IsPrivacyVNextAssumeValidAncestorOf(
            ForkedChain::HashOf(fork.pForkTip), pShared));
    }
}

// Blocks above the named block are never assumed valid.
BOOST_AUTO_TEST_CASE(nothing_above_the_named_block_qualifies)
{
    ForkedChain fork(0xA5000003U);
    const CBlockIndex* pNamed = AncestorAt(fork.pMainTip, fork.pBase->nHeight + 4);
    BOOST_REQUIRE(pNamed != NULL);
    const uint256 hashAssumeValid = ForkedChain::HashOf(pNamed);

    BOOST_CHECK(IsPrivacyVNextAssumeValidAncestorOf(hashAssumeValid, pNamed));
    for (int nHeight = pNamed->nHeight + 1; nHeight <= fork.pMainTip->nHeight; ++nHeight)
    {
        const CBlockIndex* pAbove = AncestorAt(fork.pMainTip, nHeight);
        BOOST_REQUIRE(pAbove != NULL);
        BOOST_CHECK_MESSAGE(
            !IsPrivacyVNextAssumeValidAncestorOf(hashAssumeValid, pAbove),
            "height " << nHeight << " is above the named block and must verify in full");
    }
}

// An unindexed hash, the disabled sentinel, and a null block all keep the gate shut.
BOOST_AUTO_TEST_CASE(an_unknown_or_disabled_hash_keeps_the_gate_shut)
{
    ForkedChain fork(0xA5000004U);
    uint256 hashUnknown;
    hashUnknown.SetHex(
        "0x00000000000000000000000000000000000000000000000000000000deadbeef");

    BOOST_CHECK(!IsPrivacyVNextAssumeValidAncestorOf(hashUnknown, fork.pMainTip));
    BOOST_CHECK(!IsPrivacyVNextAssumeValidAncestorOf(0, fork.pMainTip));
    BOOST_CHECK(!IsPrivacyVNextAssumeValidAncestorOf(
        ForkedChain::HashOf(fork.pMainTip), NULL));
}

// Post-DAG a height holds several valid blocks: a checkpoint at or above FORK_HEIGHT_DAG pins
// only the selected-parent ancestry of later blocks, never the blocks at its own height.
BOOST_AUTO_TEST_CASE(checkpoints_at_or_above_the_dag_fork_pin_ancestry_only)
{
    ForkedChain fork(0xA5000005U);
    const int nCheckpoint = fork.pBase->nHeight + 3;
    const CBlockIndex* pPinned = AncestorAt(fork.pMainTip, nCheckpoint);
    const CBlockIndex* pSibling = AncestorAt(fork.pForkTip, nCheckpoint);
    BOOST_REQUIRE(pPinned && pSibling && pPinned != pSibling);
    Checkpoints::MapCheckpoints checkpoints;
    checkpoints[0] = ForkedChain::HashOf(AncestorAt(fork.pMainTip, 0));
    checkpoints[nCheckpoint] = ForkedChain::HashOf(pPinned);
    const int nDagFork = fork.pBase->nHeight;

    // The pinned block and a sibling at the checkpoint height are both accepted.
    BOOST_CHECK(Checkpoints::CheckHardenedChain(checkpoints, nDagFork, pPinned->pprev, nCheckpoint,
                                                ForkedChain::HashOf(pPinned)));
    BOOST_CHECK(Checkpoints::CheckHardenedChain(checkpoints, nDagFork, pSibling->pprev, nCheckpoint,
                                                ForkedChain::HashOf(pSibling)));
    // A block above it on the pinned chain is accepted; on the conflicting chain it is refused.
    const CBlockIndex* pMainNext = AncestorAt(fork.pMainTip, nCheckpoint + 1);
    const CBlockIndex* pForkNext = AncestorAt(fork.pForkTip, nCheckpoint + 1);
    BOOST_CHECK(Checkpoints::CheckHardenedChain(checkpoints, nDagFork, pMainNext->pprev,
                                                nCheckpoint + 1, ForkedChain::HashOf(pMainNext)));
    BOOST_CHECK(!Checkpoints::CheckHardenedChain(checkpoints, nDagFork, pForkNext->pprev,
                                                 nCheckpoint + 1, ForkedChain::HashOf(pForkNext)));
    BOOST_CHECK(!Checkpoints::CheckHardenedChain(checkpoints, nDagFork, fork.pForkTip,
                                                 fork.pForkTip->nHeight + 1, uint256(7)));
    BOOST_CHECK(Checkpoints::CheckHardenedChain(checkpoints, nDagFork, fork.pMainTip,
                                                fork.pMainTip->nHeight + 1, uint256(7)));

    // Below the DAG fork the exact-height rule is unchanged.
    BOOST_CHECK(!Checkpoints::CheckHardenedChain(checkpoints, nCheckpoint + 1, pSibling->pprev,
                                                 nCheckpoint, ForkedChain::HashOf(pSibling)));
    BOOST_CHECK(Checkpoints::CheckHardenedChain(checkpoints, nCheckpoint + 1, pForkNext->pprev,
                                                nCheckpoint + 1, ForkedChain::HashOf(pForkNext)));
}

BOOST_AUTO_TEST_SUITE_END()
