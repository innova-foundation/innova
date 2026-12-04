// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A dagtips reply is acted on only while our getdagtips to that peer is outstanding,
// and one reply cannot queue more than the per-peer ask cap.

#include <boost/test/unit_test.hpp>

#include "dag.h"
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

BOOST_AUTO_TEST_CASE(unsolicited_dagtips_is_ignored_and_scored)
{
    ScopedAskedFor scoped;
    TestPeer peer(18901);
    Deliver(peer, UnknownTips(10, 0x7a000000ull));
    BOOST_CHECK(peer.node.mapAskFor.empty());
    BOOST_CHECK_EQUAL(Score(peer.node), 10);
}

BOOST_AUTO_TEST_CASE(stale_reply_is_unsolicited)
{
    ScopedAskedFor scoped;
    TestPeer peer(18902);
    peer.node.nDAGTipsAskPending = GetTime() - DAG_TIPS_REPLY_TIMEOUT - 1;
    Deliver(peer, UnknownTips(10, 0x7a100000ull));
    BOOST_CHECK(peer.node.mapAskFor.empty());
    BOOST_CHECK_EQUAL(peer.node.nDAGTipsAskPending, 0);
    BOOST_CHECK_EQUAL(Score(peer.node), 10);
}

BOOST_AUTO_TEST_CASE(solicited_dagtips_asks_once)
{
    ScopedAskedFor scoped;
    TestPeer peer(18903);
    peer.node.nDAGTipsAskPending = GetTime();
    Deliver(peer, UnknownTips(10, 0x7a200000ull));
    BOOST_CHECK_EQUAL(peer.node.mapAskFor.size(), 10U);
    BOOST_CHECK_EQUAL(peer.node.nDAGTipsAskPending, 0);
    BOOST_CHECK_EQUAL(Score(peer.node), 0);

    // A second reply to the same ask is unsolicited.
    Deliver(peer, UnknownTips(10, 0x7a300000ull));
    BOOST_CHECK_EQUAL(peer.node.mapAskFor.size(), 10U);
    BOOST_CHECK_EQUAL(Score(peer.node), 10);
}

BOOST_AUTO_TEST_CASE(reply_past_the_cap_is_truncated_and_queue_is_bounded)
{
    ScopedAskedFor scoped;
    TestPeer peer(18904);
    peer.node.nDAGTipsAskPending = GetTime();
    Deliver(peer, UnknownTips(MAX_DAG_PARENTS * 3 + 5, 0x7a400000ull));
    BOOST_CHECK_EQUAL(peer.node.mapAskFor.size(), (size_t)(MAX_DAG_PARENTS * 3));
    BOOST_CHECK_EQUAL(Score(peer.node), 0);

    peer.node.nDAGTipsAskPending = GetTime();
    Deliver(peer, UnknownTips(MAX_DAG_PARENTS * 12 + 1, 0x7a500000ull));
    BOOST_CHECK_EQUAL(Score(peer.node), 10);

    // Repeated solicited replies stop at the per-peer cap.
    for (int i = 0; i < 4; i++)
    {
        peer.node.nDAGTipsAskPending = GetTime();
        Deliver(peer, UnknownTips(MAX_DAG_PARENTS * 3, 0x7b000000ull + 0x10000ull * i));
    }
    BOOST_CHECK(peer.node.mapAskFor.size() <= DAG_TIPS_MAX_QUEUED_ASKS);
}

BOOST_AUTO_TEST_SUITE_END()
