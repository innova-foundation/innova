// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Relay of valid non-tip blocks within COMPETING_RELAY_DEPTH of the tip from the mergeset fork.

#include <boost/test/unit_test.hpp>

#include "../dag.h"
#include "../dagknight_consensus.h"
#include "../main.h"

extern bool fRegTest;
extern bool fTestNet;

BOOST_AUTO_TEST_SUITE(competing_block_relay_tests)

namespace {

struct Env
{
    bool fOldRegTest, fOldTestNet;
    int nOldMergeset;
    Env() : fOldRegTest(fRegTest), fOldTestNet(fTestNet), nOldMergeset(nRegtestMergesetHeight)
    {
        fRegTest = true;
        fTestNet = false;
        nRegtestMergesetHeight = 1000;
        DAGKnightClearRejected();
        ClearCompetingRelayed();
    }
    ~Env()
    {
        DAGKnightClearRejected();
        ClearCompetingRelayed();
        fRegTest = fOldRegTest;
        fTestNet = fOldTestNet;
        nRegtestMergesetHeight = nOldMergeset;
    }
};

uint256 Hash(unsigned int n)
{
    uint256 h;
    h = n;
    h <<= 64;
    h += 0xc0de;
    return h;
}

}

BOOST_AUTO_TEST_CASE(relay_within_merge_depth_only)
{
    Env env;
    uint256 h = Hash(1);
    CBlockIndex idx;
    idx.phashBlock = &h;
    idx.nHeight = 1100;
    BOOST_CHECK(ShouldRelayCompetingBlock(&idx, 1100));
    BOOST_CHECK(ShouldRelayCompetingBlock(&idx, 1100 + COMPETING_RELAY_DEPTH));
    BOOST_CHECK(!ShouldRelayCompetingBlock(&idx, 1100 + COMPETING_RELAY_DEPTH + 1));
    BOOST_CHECK(ShouldRelayCompetingBlock(&idx, 1050));
}

BOOST_AUTO_TEST_CASE(no_relay_before_mergeset)
{
    Env env;
    uint256 h = Hash(2);
    CBlockIndex idx;
    idx.phashBlock = &h;
    idx.nHeight = 999;
    BOOST_CHECK(!ShouldRelayCompetingBlock(&idx, 1000));
    idx.nHeight = 1000;
    BOOST_CHECK(ShouldRelayCompetingBlock(&idx, 1000));
    nRegtestMergesetHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
    BOOST_CHECK(!ShouldRelayCompetingBlock(&idx, 1000));
}

BOOST_AUTO_TEST_CASE(no_relay_of_invalid_or_rejected)
{
    Env env;
    uint256 h = Hash(3);
    CBlockIndex idx;
    idx.phashBlock = &h;
    idx.nHeight = 1200;
    BOOST_CHECK(ShouldRelayCompetingBlock(&idx, 1201));
    idx.SetFailedValid();
    BOOST_CHECK(!ShouldRelayCompetingBlock(&idx, 1201));
    idx.ClearFailed();
    idx.SetFailedChild();
    BOOST_CHECK(!ShouldRelayCompetingBlock(&idx, 1201));
    idx.ClearFailed();
    DAGKnightNoteRejected(h);
    BOOST_CHECK(!ShouldRelayCompetingBlock(&idx, 1201));
    BOOST_CHECK(!ShouldRelayCompetingBlock(NULL, 1201));
}

BOOST_AUTO_TEST_CASE(each_hash_announced_once_bounded)
{
    Env env;
    const uint256 a = Hash(10), b = Hash(11);
    BOOST_CHECK(NoteCompetingBlockRelayed(a));
    BOOST_CHECK(!NoteCompetingBlockRelayed(a));
    BOOST_CHECK(NoteCompetingBlockRelayed(b));
    for (unsigned int i = 0; i < MAX_COMPETING_RELAYED; i++)
        NoteCompetingBlockRelayed(Hash(100000 + i));
    // a was evicted by the bound; the newest entry is still remembered
    BOOST_CHECK(NoteCompetingBlockRelayed(a));
    BOOST_CHECK(!NoteCompetingBlockRelayed(Hash(100000 + MAX_COMPETING_RELAYED - 1)));
}

BOOST_AUTO_TEST_SUITE_END()
