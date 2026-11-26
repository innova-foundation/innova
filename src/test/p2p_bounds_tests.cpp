// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// Receive buffer growth, the pre-handshake size cap, ask-record expiry and the getdata queue cap.

#include <boost/test/unit_test.hpp>

#include "main.h"
#include "net.h"
#include "protocol.h"
#include "util.h"
#include "version.h"

BOOST_AUTO_TEST_SUITE(p2p_bounds_tests)

namespace {

struct Peer
{
    CNode node;
    Peer() : node(INVALID_SOCKET, CAddress(CService("203.0.113.17", 14530)), "", false) {}
};

std::vector<char> Header(const char* cmd, unsigned int nSize)
{
    CMessageHeader hdr(cmd, nSize);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << hdr;
    return std::vector<char>(ss.begin(), ss.end());
}

// Swaps the shared ask map out for the test's duration.
struct AskMapGuard
{
    std::map<CInv, int64_t> saved;
    AskMapGuard() { LOCK(cs_mapAlreadyAskedFor); saved.swap(mapAlreadyAskedFor); }
    ~AskMapGuard() { LOCK(cs_mapAlreadyAskedFor); saved.swap(mapAlreadyAskedFor); }
};

} // namespace

BOOST_AUTO_TEST_CASE(receive_buffer_grows_with_arrived_bytes)
{
    CNetMessage msg(SER_NETWORK, PROTOCOL_VERSION);
    const std::vector<char> hdr = Header("block", MAX_SIZE);
    BOOST_REQUIRE_EQUAL(msg.readHeader(&hdr[0], hdr.size()), 24);
    BOOST_CHECK(msg.in_data);
    BOOST_CHECK(msg.vRecv.size() <= RECV_BUFFER_CHUNK);

    std::vector<char> body(1000);
    for (size_t i = 0; i < body.size(); ++i)
        body[i] = (char)i;
    BOOST_REQUIRE_EQUAL(msg.readData(&body[0], body.size()), 1000);
    BOOST_CHECK(msg.vRecv.size() >= 1000 && msg.vRecv.size() <= 1000 + RECV_BUFFER_CHUNK);
    BOOST_CHECK(std::equal(body.begin(), body.end(), msg.vRecv.begin()));
    BOOST_CHECK(!msg.complete());

    // A message delivered in pieces ends at exactly its declared size.
    const unsigned int nSize = 3 * RECV_BUFFER_CHUNK + 17;
    CNetMessage msg2(SER_NETWORK, PROTOCOL_VERSION);
    const std::vector<char> hdr2 = Header("block", nSize);
    BOOST_REQUIRE_EQUAL(msg2.readHeader(&hdr2[0], hdr2.size()), 24);
    std::vector<char> piece(4093, 'z');
    unsigned int nFed = 0;
    while (!msg2.complete())
    {
        const int n = msg2.readData(&piece[0], piece.size());
        BOOST_REQUIRE(n > 0);
        nFed += n;
    }
    BOOST_CHECK_EQUAL(nFed, nSize);
    BOOST_CHECK_EQUAL(msg2.vRecv.size(), nSize);

    CNetMessage empty(SER_NETWORK, PROTOCOL_VERSION);
    const std::vector<char> hdr3 = Header("verack", 0);
    BOOST_REQUIRE_EQUAL(empty.readHeader(&hdr3[0], hdr3.size()), 24);
    BOOST_CHECK(empty.complete());
    BOOST_CHECK_EQUAL(empty.vRecv.size(), 0U);
}

BOOST_AUTO_TEST_CASE(pre_handshake_messages_are_capped)
{
    Peer peer;
    BOOST_REQUIRE_EQUAL(peer.node.nVersion, 0);
    const std::vector<char> big = Header("version", MAX_PREHANDSHAKE_MESSAGE_SIZE + 1);
    BOOST_CHECK(!peer.node.ReceiveMsgBytes(&big[0], big.size()));

    Peer small;
    const std::vector<char> ok = Header("version", MAX_PREHANDSHAKE_MESSAGE_SIZE);
    BOOST_CHECK(small.node.ReceiveMsgBytes(&ok[0], ok.size()));

    Peer done;
    done.node.nVersion = PROTOCOL_VERSION;
    BOOST_CHECK(done.node.ReceiveMsgBytes(&big[0], big.size()));
}

BOOST_AUTO_TEST_CASE(stale_tx_ask_records_expire)
{
    AskMapGuard guard;
    const int64_t nNowUs = GetTime() * 1000000;
    const int64_t nExpiryUs = TX_ASK_EXPIRY_SECONDS * 1000000;
    const CInv txOld(MSG_TX, uint256((uint64_t)0x7a0001ull));
    const CInv txFresh(MSG_TX, uint256((uint64_t)0x7a0002ull));
    const CInv txFar(MSG_TX, uint256((uint64_t)0x7a0003ull));
    const CInv blockOld(MSG_BLOCK, uint256((uint64_t)0x7a0004ull));
    {
        LOCK(cs_mapAlreadyAskedFor);
        mapAlreadyAskedFor[txOld] = nNowUs - nExpiryUs - 1000000;
        mapAlreadyAskedFor[txFresh] = nNowUs - 1000000;
        mapAlreadyAskedFor[txFar] = nNowUs + nExpiryUs + 1000000;
        mapAlreadyAskedFor[blockOld] = nNowUs - nExpiryUs - 1000000;
    }
    PruneStaleTxAskRecords(nNowUs);
    LOCK(cs_mapAlreadyAskedFor);
    BOOST_CHECK(!mapAlreadyAskedFor.count(txOld));
    BOOST_CHECK(mapAlreadyAskedFor.count(txFresh));
    BOOST_CHECK(!mapAlreadyAskedFor.count(txFar));
    BOOST_CHECK(mapAlreadyAskedFor.count(blockOld));
}

BOOST_AUTO_TEST_CASE(a_full_tx_ask_map_recovers_and_leaves_room_for_blocks)
{
    AskMapGuard guard;
    const int64_t nNowUs = GetTime() * 1000000;
    {
        LOCK(cs_mapAlreadyAskedFor);
        for (uint64_t i = 0; i < MAX_ASKFOR_SIZE - MAX_ASKFOR_BLOCK_RESERVE; ++i)
            mapAlreadyAskedFor[CInv(MSG_TX, uint256(0x7b000000ull + i))] = nNowUs - 1000000;
    }
    Peer peer;
    const CInv tx(MSG_TX, uint256((uint64_t)0x7c0001ull));
    const CInv block(MSG_BLOCK, uint256((uint64_t)0x7c0002ull));
    peer.node.AskFor(tx);
    peer.node.AskFor(block);
    {
        LOCK(cs_mapAlreadyAskedFor);
        BOOST_CHECK(!mapAlreadyAskedFor.count(tx));
        BOOST_CHECK(mapAlreadyAskedFor.count(block));
    }
    // Unanswered tx asks age out, so the map does not stay full.
    PruneStaleTxAskRecords(nNowUs + (TX_ASK_EXPIRY_SECONDS + 1) * 1000000);
    {
        LOCK(cs_mapAlreadyAskedFor);
        BOOST_CHECK_EQUAL(mapAlreadyAskedFor.size(), 1U);
    }
    peer.node.AskFor(tx);
    LOCK(cs_mapAlreadyAskedFor);
    BOOST_CHECK(mapAlreadyAskedFor.count(tx));
}

BOOST_AUTO_TEST_CASE(getdata_queue_is_bounded)
{
    Peer peer;
    std::vector<CInv> vInv(MAX_INV_SZ, CInv(MSG_TX, uint256((uint64_t)1)));
    BOOST_CHECK(QueueGetData(&peer.node, vInv));
    BOOST_CHECK(QueueGetData(&peer.node, vInv));
    BOOST_CHECK_EQUAL(peer.node.vRecvGetData.size(), MAX_RECV_GETDATA_SIZE);
    BOOST_CHECK(!QueueGetData(&peer.node, std::vector<CInv>(1, vInv[0])));
    BOOST_CHECK_EQUAL(peer.node.vRecvGetData.size(), MAX_RECV_GETDATA_SIZE);
    peer.node.vRecvGetData.clear();
    BOOST_CHECK(QueueGetData(&peer.node, std::vector<CInv>(1, vInv[0])));
}

BOOST_AUTO_TEST_SUITE_END()
