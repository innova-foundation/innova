// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A dagtips reply is acted on only while our getdagtips to that peer is outstanding,
// and one reply cannot queue more than the per-peer ask cap.

#include <boost/test/unit_test.hpp>

#include "dag.h"
#include "dagheaders.h"
#include "main.h"
#include "net.h"
#include "protocol.h"
#include "util.h"

#include <map>
#include <vector>

BOOST_AUTO_TEST_SUITE(dagtips_solicit_tests)

namespace {

struct TestPeer
{
    CNode node;

    explicit TestPeer(int nPort)
        : node(INVALID_SOCKET, CAddress(CService("203.0.113.9", nPort)), "", false)
    {
        node.nVersion = PROTOCOL_VERSION;
        node.nPingNonceSent = 1;
        node.fStartSync = false;
        node.nLastBlockRecv = GetTime();
    }
};

void Deliver(TestPeer& receiver, const std::vector<uint256>& vTips)
{
    TestPeer scratch(1);
    scratch.node.PushMessage("dagtips", vTips);
    CSerializeData data;
    {
        LOCK(scratch.node.cs_vSend);
        BOOST_REQUIRE(!scratch.node.vSendMsg.empty());
        data = scratch.node.vSendMsg.back();
    }
    BOOST_REQUIRE(receiver.node.ReceiveMsgBytes(&data[0], (unsigned int)data.size()));
    LOCK(receiver.node.cs_vRecvMsg);
    BOOST_REQUIRE(ProcessMessages(&receiver.node));
}

std::vector<uint256> UnknownTips(unsigned int nCount, uint64_t nSeed)
{
    std::vector<uint256> v;
    for (unsigned int i = 0; i < nCount; i++)
        v.push_back(uint256(nSeed + i));
    return v;
}

int Score(CNode& node)
{
    LOCK(node.cs_nMisbehavior);
    return node.nMisbehavior;
}

void Solicit(TestPeer& peer, int64_t nWhen)
{
    peer.node.nDAGTipsAskPending = nWhen;
    ++peer.node.nDAGTipsAsksOutstanding;
}

std::vector<CInv> BlockInvs(unsigned int nCount, uint64_t nSeed)
{
    std::vector<CInv> v;
    for (unsigned int i = 0; i < nCount; i++)
        v.push_back(CInv(MSG_BLOCK, uint256(nSeed + i)));
    return v;
}

void DeliverInv(TestPeer& receiver, const std::vector<CInv>& vInv)
{
    TestPeer scratch(1);
    scratch.node.PushMessage("inv", vInv);
    CSerializeData data;
    {
        LOCK(scratch.node.cs_vSend);
        BOOST_REQUIRE(!scratch.node.vSendMsg.empty());
        data = scratch.node.vSendMsg.back();
    }
    BOOST_REQUIRE(receiver.node.ReceiveMsgBytes(&data[0], (unsigned int)data.size()));
    LOCK(receiver.node.cs_vRecvMsg);
    BOOST_REQUIRE(ProcessMessages(&receiver.node));
}

struct ScopedAskedFor
{
    std::map<CInv, int64_t> saved;
    ScopedAskedFor()
    {
        LOCK(cs_mapAlreadyAskedFor);
        saved = mapAlreadyAskedFor;
        mapAlreadyAskedFor.clear();
    }
    ~ScopedAskedFor()
    {
        LOCK(cs_mapAlreadyAskedFor);
        mapAlreadyAskedFor = saved;
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(unsolicited_dagtips_is_ignored_and_scored_past_one)
{
    ScopedAskedFor scoped;
    TestPeer peer(18901);
    Deliver(peer, UnknownTips(10, 0x7a000000ull));
    BOOST_CHECK(peer.node.mapAskFor.empty());
    BOOST_CHECK_EQUAL(Score(peer.node), 0);
    Deliver(peer, UnknownTips(10, 0x7a010000ull));
    BOOST_CHECK(peer.node.mapAskFor.empty());
    BOOST_CHECK_EQUAL(Score(peer.node), 10);
}

BOOST_AUTO_TEST_CASE(late_replies_are_dropped_unscored)
{
    ScopedAskedFor scoped;
    TestPeer peer(18902);
    // Every ask answered after the timeout, many times over: never scored.
    for (int i = 0; i < 20; i++)
    {
        Solicit(peer, GetTime() - DAG_TIPS_REPLY_TIMEOUT - 1);
        Deliver(peer, UnknownTips(10, 0x7a100000ull + 0x100ull * i));
        BOOST_CHECK_EQUAL(peer.node.nDAGTipsAskPending, 0);
    }
    BOOST_CHECK(peer.node.mapAskFor.empty());
    BOOST_CHECK_EQUAL(Score(peer.node), 0);

    // Out of step: two asks, the first reply after the second ask, then the second.
    Solicit(peer, GetTime() - DAG_TIPS_REPLY_TIMEOUT - 1);
    Solicit(peer, GetTime());
    Deliver(peer, UnknownTips(4, 0x7a180000ull));
    Deliver(peer, UnknownTips(4, 0x7a190000ull));
    BOOST_CHECK_EQUAL(Score(peer.node), 0);

    // A late oversize reply keeps its penalty.
    Solicit(peer, GetTime() - DAG_TIPS_REPLY_TIMEOUT - 1);
    Deliver(peer, UnknownTips(MAX_DAG_PARENTS * 12 + 1, 0x7a1a0000ull));
    BOOST_CHECK(peer.node.mapAskFor.size() <= 4U);
    BOOST_CHECK_EQUAL(Score(peer.node), 10);
}

BOOST_AUTO_TEST_CASE(solicited_dagtips_asks_once)
{
    ScopedAskedFor scoped;
    TestPeer peer(18903);
    Solicit(peer, GetTime());
    Deliver(peer, UnknownTips(10, 0x7a200000ull));
    BOOST_CHECK_EQUAL(peer.node.mapAskFor.size(), 10U);
    BOOST_CHECK_EQUAL(peer.node.nDAGTipsAskPending, 0);
    BOOST_CHECK_EQUAL(Score(peer.node), 0);

    // A second reply to the same ask is dropped; a third is scored.
    Deliver(peer, UnknownTips(10, 0x7a300000ull));
    BOOST_CHECK_EQUAL(peer.node.mapAskFor.size(), 10U);
    BOOST_CHECK_EQUAL(Score(peer.node), 0);
    Deliver(peer, UnknownTips(10, 0x7a310000ull));
    BOOST_CHECK_EQUAL(peer.node.mapAskFor.size(), 10U);
    BOOST_CHECK_EQUAL(Score(peer.node), 10);
}

BOOST_AUTO_TEST_CASE(reply_past_the_cap_is_truncated_and_queue_is_bounded)
{
    ScopedAskedFor scoped;
    TestPeer peer(18904);
    Solicit(peer, GetTime());
    Deliver(peer, UnknownTips(MAX_DAG_PARENTS * 3 + 5, 0x7a400000ull));
    BOOST_CHECK_EQUAL(peer.node.mapAskFor.size(), (size_t)(MAX_DAG_PARENTS * 3));
    BOOST_CHECK_EQUAL(Score(peer.node), 0);

    Solicit(peer, GetTime());
    Deliver(peer, UnknownTips(MAX_DAG_PARENTS * 12 + 1, 0x7a500000ull));
    BOOST_CHECK_EQUAL(Score(peer.node), 10);

    // Repeated solicited replies stop at the per-peer cap.
    for (int i = 0; i < 4; i++)
    {
        Solicit(peer, GetTime());
        Deliver(peer, UnknownTips(MAX_DAG_PARENTS * 3, 0x7b000000ull + 0x10000ull * i));
    }
    BOOST_CHECK(peer.node.mapAskFor.size() <= DAG_TIPS_MAX_QUEUED_ASKS);
}

BOOST_AUTO_TEST_CASE(announced_block_invs_stop_at_the_per_peer_cap)
{
    ScopedAskedFor scoped;
    TestPeer peer(18905);
    for (size_t i = 0; i < MAX_PEER_QUEUED_BLOCK_ASKS - 3; i++)
        peer.node.AskFor(CInv(MSG_BLOCK, uint256(0x7c000000ull + i)));
    BOOST_REQUIRE_EQUAL(peer.node.nQueuedBlockAsks, MAX_PEER_QUEUED_BLOCK_ASKS - 3);

    std::vector<CInv> vInv;
    for (unsigned int i = 0; i < 10; i++)
        vInv.push_back(CInv(MSG_BLOCK, uint256(0x7d000000ull + i)));
    TestPeer scratch(1);
    scratch.node.PushMessage("inv", vInv);
    CSerializeData data;
    {
        LOCK(scratch.node.cs_vSend);
        BOOST_REQUIRE(!scratch.node.vSendMsg.empty());
        data = scratch.node.vSendMsg.back();
    }
    BOOST_REQUIRE(peer.node.ReceiveMsgBytes(&data[0], (unsigned int)data.size()));
    {
        LOCK(peer.node.cs_vRecvMsg);
        BOOST_REQUIRE(ProcessMessages(&peer.node));
    }
    BOOST_CHECK_EQUAL(peer.node.nQueuedBlockAsks, MAX_PEER_QUEUED_BLOCK_ASKS);
    BOOST_CHECK_EQUAL(peer.node.mapAskFor.size(), MAX_PEER_QUEUED_BLOCK_ASKS);

    // Draining an entry frees a slot.
    peer.node.EraseAsk(peer.node.mapAskFor.begin());
    BOOST_CHECK_EQUAL(peer.node.nQueuedBlockAsks, MAX_PEER_QUEUED_BLOCK_ASKS - 1);
}

BOOST_AUTO_TEST_CASE(requeued_block_inv_is_not_counted_twice)
{
    ScopedAskedFor scoped;
    TestPeer peer(18906);
    const std::vector<CInv> vInv = BlockInvs(5, 0x7e000000ull);
    DeliverInv(peer, vInv);
    BOOST_CHECK_EQUAL(peer.node.nQueuedBlockAsks, 5U);
    DeliverInv(peer, vInv);
    peer.node.AskFor(vInv[0]);
    BOOST_CHECK_EQUAL(peer.node.nQueuedBlockAsks, 5U);
    while (!peer.node.mapAskFor.empty())
        peer.node.EraseAsk(peer.node.mapAskFor.begin());
    BOOST_CHECK_EQUAL(peer.node.nQueuedBlockAsks, 0U);
    BOOST_CHECK(peer.node.setQueuedBlockAsks.empty());
}

BOOST_AUTO_TEST_CASE(full_queue_still_takes_a_block_extending_the_tip)
{
    ScopedAskedFor scoped;
    TestPeer peer(18907);
    for (size_t i = 0; i < MAX_PEER_QUEUED_BLOCK_ASKS; i++)
        peer.node.AskFor(CInv(MSG_BLOCK, uint256(0x7f000000ull + i)));
    BOOST_REQUIRE_EQUAL(peer.node.nQueuedBlockAsks, MAX_PEER_QUEUED_BLOCK_ASKS);

    const uint256 hashNext(0x7f800001ull);
    const uint256 hashOther(0x7f800002ull);
    CDAGSkeletonNode node;
    {
        LOCK(cs_main);
        node.hashPrev = hashBestChain;
        node.nHeight = nBestHeight + 1;
        BOOST_REQUIRE(DAGHeaderSkeleton().Add(hashNext, node));
    }
    std::vector<CInv> vInv;
    vInv.push_back(CInv(MSG_BLOCK, hashOther));
    vInv.push_back(CInv(MSG_BLOCK, hashNext));
    DeliverInv(peer, vInv);
    BOOST_CHECK_EQUAL(peer.node.nQueuedBlockAsks, MAX_PEER_QUEUED_BLOCK_ASKS + 1);
    BOOST_CHECK(peer.node.setQueuedBlockAsks.count(hashNext));
    BOOST_CHECK(!peer.node.setQueuedBlockAsks.count(hashOther));
    {
        LOCK(cs_main);
        DAGHeaderSkeleton().Clear();
    }
}

BOOST_AUTO_TEST_SUITE_END()
