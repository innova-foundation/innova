// Length bounds on secure-message decode: the header length must be checked before it
// is subtracted from the record or payload size.

#include <boost/test/unit_test.hpp>

#include "../smessage.h"
#include "../util.h"
#include "../net.h"
#include "../version.h"

#include <cstring>
#include <new>
#include <string>
#include <vector>

namespace
{
    // A record shaped like the ones SecureMsgSend writes: SMSG_HDR_LEN of
    // header followed by the AES-CBC ciphertext.
    std::vector<unsigned char> StoredRecord(size_t nTotal)
    {
        std::vector<unsigned char> vch(nTotal, 0);
        if (nTotal > 4)
            vch[4] = 1;         // version[0]
        return vch;
    }
}

BOOST_AUTO_TEST_SUITE(smessage_bounds_tests)

// The five RPC read paths computed vchMessage.size() - SMSG_HDR_LEN with no minimum-length
// check; a short message wrapped it to ~4 GB with the pointer past the buffer end.
BOOST_AUTO_TEST_CASE(split_stored_rejects_short_records)
{
    unsigned char* pHeader = NULL;
    unsigned char* pPayload = NULL;
    uint32_t nPayload = 0;

    const size_t nShort[] = {0, 1, 8, 103, SMSG_HDR_LEN,
                             SMSG_HDR_LEN + 1,
                             SMSG_HDR_LEN + SMSG_MIN_PAYLOAD_LEN - 1};

    for (size_t i = 0; i < sizeof(nShort) / sizeof(nShort[0]); ++i)
    {
        std::vector<unsigned char> vch = StoredRecord(nShort[i]);

        pHeader = reinterpret_cast<unsigned char*>(0x1);
        pPayload = reinterpret_cast<unsigned char*>(0x1);
        nPayload = 0xffffffffU;

        BOOST_CHECK_MESSAGE(
            !SecureMsgSplitStored(vch, pHeader, pPayload, nPayload),
            "record of " << nShort[i] << " bytes must be refused");

        // The out-parameters must be cleared, not left holding the wrapped
        // length a caller would otherwise pass straight to the decoder.
        BOOST_CHECK(pHeader == NULL);
        BOOST_CHECK(pPayload == NULL);
        BOOST_CHECK_EQUAL(nPayload, 0U);
    }
}

BOOST_AUTO_TEST_CASE(split_stored_accepts_and_locates_a_whole_record)
{
    const size_t nPayloadBytes = 64;
    std::vector<unsigned char> vch = StoredRecord(SMSG_HDR_LEN + nPayloadBytes);
    for (size_t i = 0; i < nPayloadBytes; ++i)
        vch[SMSG_HDR_LEN + i] = static_cast<unsigned char>(i);

    unsigned char* pHeader = NULL;
    unsigned char* pPayload = NULL;
    uint32_t nPayload = 0;

    BOOST_REQUIRE(SecureMsgSplitStored(vch, pHeader, pPayload, nPayload));
    BOOST_CHECK(pHeader == &vch[0]);
    BOOST_CHECK(pPayload == &vch[SMSG_HDR_LEN]);
    BOOST_CHECK_EQUAL(nPayload, (uint32_t)nPayloadBytes);

    // The smallest record the encrypt path can produce is one whole block.
    std::vector<unsigned char> vchMin =
        StoredRecord(SMSG_HDR_LEN + SMSG_MIN_PAYLOAD_LEN);
    BOOST_CHECK(SecureMsgSplitStored(vchMin, pHeader, pPayload, nPayload));
    BOOST_CHECK_EQUAL(nPayload, SMSG_MIN_PAYLOAD_LEN);
}

// SecureMsgDecrypt null-checked its pointers and the version byte but never the
// length it was handed, so a caller that computed a wrapped length reached the
// decoder. The guard runs before any wallet or address lookup.
BOOST_AUTO_TEST_CASE(decrypt_rejects_a_payload_shorter_than_one_block)
{
    std::vector<unsigned char> vch = StoredRecord(SMSG_HDR_LEN + 64);
    std::string address = "not-a-valid-innova-address";
    MessageData msg;

    for (uint32_t nPayload = 0; nPayload < SMSG_MIN_PAYLOAD_LEN; ++nPayload)
    {
        BOOST_CHECK_MESSAGE(
            SecureMsgDecrypt(true, address, &vch[0], &vch[SMSG_HDR_LEN],
                             nPayload, msg) == 1,
            "payload of " << nPayload << " bytes must be refused as too short");
    }

    // Past the minimum the length guard no longer fires, and the function
    // proceeds to the checks that follow it. Distinguishing 3 (address) from 1
    // (too short) is what proves the rejection above came from the new guard.
    BOOST_CHECK_EQUAL(
        SecureMsgDecrypt(true, address, &vch[0], &vch[SMSG_HDR_LEN],
                         SMSG_MIN_PAYLOAD_LEN, msg), 3);
}

// The plaintext header lengths the decoder subtracts must agree with the
// constants the encrypt path builds against, or the guards are checking the
// wrong boundary.
BOOST_AUTO_TEST_CASE(plaintext_header_lengths_are_pinned)
{
    BOOST_CHECK_EQUAL(SMSG_PL_HDR_LEN, 1U + 20U + 65U + 4U);
    BOOST_CHECK_EQUAL(SMSG_PL_HDR_LEN_ANON, 1U + 4U + 4U);
    BOOST_CHECK_EQUAL(SMSG_HDR_LEN, 104U);

    // One AES block; a shorter ciphertext cannot decrypt to either header.
    BOOST_CHECK_EQUAL(SMSG_MIN_PAYLOAD_LEN, 16U);
    BOOST_CHECK(SMSG_PL_HDR_LEN_ANON < SMSG_MIN_PAYLOAD_LEN);
}

// The flags byte is broadcast with every message and was never assigned, so a
// stack byte left over from whatever ran before went out on the wire.
BOOST_AUTO_TEST_CASE(header_is_fully_initialised)
{
    // Poison the storage, then construct in place: anything the constructor
    // fails to set keeps the poison.
    alignas(8) unsigned char storage[sizeof(SecureMessage)];
    memset(storage, 0xa5, sizeof(storage));

    SecureMessage* psmsg = new (storage) SecureMessage();

    BOOST_CHECK_EQUAL((unsigned)psmsg->flags, 0U);
    // Through the accessor: the field is bytes because a direct int64_t at offset 7 in a packed
    // struct is a misaligned reference (UBSan finding, same access as smessage.cpp).
    BOOST_CHECK_EQUAL(psmsg->GetTimestamp(), 0);
    BOOST_CHECK_EQUAL(psmsg->nPayload, 0U);
    BOOST_CHECK(psmsg->pPayload == NULL);

    for (size_t i = 0; i < sizeof(psmsg->hash); ++i)
        BOOST_CHECK_EQUAL((unsigned)psmsg->hash[i], 0U);
    for (size_t i = 0; i < sizeof(psmsg->version); ++i)
        BOOST_CHECK_EQUAL((unsigned)psmsg->version[i], 0U);
    for (size_t i = 0; i < sizeof(psmsg->iv); ++i)
        BOOST_CHECK_EQUAL((unsigned)psmsg->iv[i], 0U);
    for (size_t i = 0; i < sizeof(psmsg->cpkR); ++i)
        BOOST_CHECK_EQUAL((unsigned)psmsg->cpkR[i], 0U);
    for (size_t i = 0; i < sizeof(psmsg->mac); ++i)
        BOOST_CHECK_EQUAL((unsigned)psmsg->mac[i], 0U);
    for (size_t i = 0; i < sizeof(psmsg->nonse); ++i)
        BOOST_CHECK_EQUAL((unsigned)psmsg->nonse[i], 0U);

    psmsg->~SecureMessage();
}

// SecureMsgSend must refuse rather than encrypt, queue and report success while
// no proof-of-work thread is running to transmit what it queued.
BOOST_AUTO_TEST_CASE(send_refuses_while_messaging_is_disabled)
{
    const bool fWasEnabled = fSecMsgEnabled;
    fSecMsgEnabled = false;

    std::string addressFrom = "iFromAddressPlaceholder";
    std::string addressTo   = "iToAddressPlaceholder";
    std::string message     = "queued but never sent";
    std::string sError;

    const int rv = SecureMsgSend(addressFrom, addressTo, message, sError);

    fSecMsgEnabled = fWasEnabled;

    BOOST_CHECK(rv != 0);
    BOOST_CHECK(!sError.empty());
    // The caller must be told how to turn it on, not just that it failed.
    BOOST_CHECK(sError.find("disabled") != std::string::npos);
    BOOST_CHECK(sError.find("smsg=1") != std::string::npos);
}

namespace
{
    struct SmsgPeer
    {
        CNode node;
        explicit SmsgPeer(uint32_t nId) : node(INVALID_SOCKET, CAddress(CService("203.0.113.40", 14530)), "", false)
        {
            node.smsgData.nPeerId = nId;
        }
    };

    // Swaps the shared bucket map out for the test's duration.
    struct BucketGuard
    {
        std::map<int64_t, SecMsgBucket> saved;
        BucketGuard() { LOCK(cs_smsg); saved.swap(smsgBuckets); }
        ~BucketGuard() { LOCK(cs_smsg); saved.swap(smsgBuckets); }
    };

    bool Deliver(CNode& node, const char* cmd, const std::vector<unsigned char>& v)
    {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << v;
        return SecureMsgReceiveData(&node, cmd, ss);
    }

    int64_t BucketAgo(int n)
    {
        const int64_t now = GetTime();
        return now - (now % SMSG_BUCKET_LEN) - (int64_t)n * SMSG_BUCKET_LEN;
    }

    std::vector<unsigned char> Have(int64_t t, int nTokens)
    {
        std::vector<unsigned char> v(8 + 16 * nTokens, 0);
        memcpy(&v[0], &t, 8);
        for (int i = 0; i < nTokens; ++i)
        {
            const int64_t ts = t + i;
            const uint64_t sample = 0x5a5a0000ULL + i;
            memcpy(&v[8 + 16 * i], &ts, 8);
            memcpy(&v[16 + 16 * i], &sample, 8);
        }
        return v;
    }

    std::vector<unsigned char> Bunch(int64_t t, uint32_t nBunch, size_t nBody)
    {
        std::vector<unsigned char> v(12 + nBody, 0);
        memcpy(&v[0], &nBunch, 4);
        memcpy(&v[4], &t, 8);
        return v;
    }

    bool Locked(int64_t t, uint32_t nPeer)
    {
        LOCK(cs_smsg);
        std::map<int64_t, SecMsgBucket>::const_iterator it = smsgBuckets.find(t);
        return it != smsgBuckets.end() && it->second.nLockCount > 0 && it->second.nLockPeerId == nPeer;
    }
}

BOOST_AUTO_TEST_CASE(bucket_lock_is_released_only_by_its_peer_after_a_whole_delivery)
{
    BucketGuard guard;
    SmsgPeer a(701), b(702);
    const int64_t t = BucketAgo(2);

    Deliver(a.node, "smsgHave", Have(t, 2));
    BOOST_CHECK(Locked(t, 701));

    // Another peer cannot release it, with a short bunch or a whole one.
    Deliver(b.node, "smsgMsg", Bunch(t, 1, 0));
    BOOST_CHECK(Locked(t, 701));
    Deliver(b.node, "smsgMsg", Bunch(t, 1, SMSG_HDR_LEN));
    BOOST_CHECK(Locked(t, 701));

    // A failed delivery from the locking peer keeps the lock to time out.
    Deliver(a.node, "smsgMsg", Bunch(t, 1, 10));
    BOOST_CHECK(Locked(t, 701));
    Deliver(a.node, "smsgMsg", Bunch(t, 0, 0));
    BOOST_CHECK(Locked(t, 701));

    // A whole bunch from the locking peer releases it.
    Deliver(a.node, "smsgMsg", Bunch(t, 1, SMSG_HDR_LEN));
    BOOST_CHECK(!Locked(t, 701));
}

BOOST_AUTO_TEST_CASE(an_ignored_peer_cannot_lock_or_deliver)
{
    BucketGuard guard;
    SmsgPeer a(711);
    const int64_t t = BucketAgo(3);
    a.node.smsgData.ignoreUntil = GetTime() + 100;

    Deliver(a.node, "smsgHave", Have(t, 1));
    BOOST_CHECK(!Locked(t, 711));
    {
        LOCK(cs_smsg);
        BOOST_CHECK(smsgBuckets.empty());
    }

    // The peer cannot lift its own ignore.
    const int64_t nUntil = a.node.smsgData.ignoreUntil;
    std::vector<unsigned char> vZero(8, 0);
    Deliver(a.node, "smsgIgnore", vZero);
    BOOST_CHECK_EQUAL(a.node.smsgData.ignoreUntil, nUntil);
    Deliver(a.node, "smsgHave", Have(t, 1));
    BOOST_CHECK(!Locked(t, 711));
}

BOOST_AUTO_TEST_CASE(bucket_locks_per_peer_are_capped)
{
    BucketGuard guard;
    SmsgPeer a(721), b(722);
    for (unsigned int i = 0; i < SMSG_MAX_PEER_LOCKS + 4; ++i)
        Deliver(a.node, "smsgHave", Have(BucketAgo(1 + i), 1));
    {
        LOCK(cs_smsg);
        BOOST_CHECK_EQUAL(SecureMsgPeerLockCount(721), SMSG_MAX_PEER_LOCKS);
    }
    const int64_t tFree = BucketAgo(1 + SMSG_MAX_PEER_LOCKS + 1);
    BOOST_CHECK(!Locked(tFree, 721));
    Deliver(b.node, "smsgHave", Have(tFree, 1));
    BOOST_CHECK(Locked(tFree, 722));
}

BOOST_AUTO_TEST_CASE(bucket_lock_times_out)
{
    BucketGuard guard;
    SmsgPeer a(731), b(732);
    const int64_t t = BucketAgo(4);
    Deliver(a.node, "smsgHave", Have(t, 1));
    BOOST_CHECK(Locked(t, 731));
    for (int i = 0; i < 3; ++i)
        SecureMsgBucketTick(GetTime());
    BOOST_CHECK(!Locked(t, 731));
    Deliver(b.node, "smsgHave", Have(t, 1));
    BOOST_CHECK(Locked(t, 732));
}

BOOST_AUTO_TEST_CASE(peer_bucket_times_create_no_entries)
{
    BucketGuard guard;
    SmsgPeer a(741);
    const int64_t t = BucketAgo(5);

    // smsgInv: one unaligned and one aligned unknown bucket.
    std::vector<unsigned char> vInv(4 + 32, 0);
    const uint32_t nInv = 2, nContent = 1, nHash = 7;
    memcpy(&vInv[0], &nInv, 4);
    const int64_t tOdd = t + 1;
    memcpy(&vInv[4], &tOdd, 8);
    memcpy(&vInv[12], &nContent, 4);
    memcpy(&vInv[16], &nHash, 4);
    memcpy(&vInv[20], &t, 8);
    memcpy(&vInv[28], &nContent, 4);
    memcpy(&vInv[32], &nHash, 4);
    Deliver(a.node, "smsgInv", vInv);

    // smsgHave with an unaligned time.
    Deliver(a.node, "smsgHave", Have(t + 17, 1));
    {
        LOCK(cs_smsg);
        BOOST_CHECK(smsgBuckets.empty());
    }
}

BOOST_AUTO_TEST_SUITE_END()
