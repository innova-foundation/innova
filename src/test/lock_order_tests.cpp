#include <boost/test/unit_test.hpp>
#include <boost/thread.hpp>

#include "net.h"
#include "smessage.h"
#include "sync.h"
#include "util.h"

#include <algorithm>
#include <atomic>
#include <thread>
#include <vector>

BOOST_AUTO_TEST_SUITE(lock_order_tests)

BOOST_AUTO_TEST_CASE(global_lock_order_ranks)
{
    std::vector<std::string> v;
    BOOST_CHECK(!LockOrderViolation(v, "cs_main"));
    v.push_back("cs_main");
    BOOST_CHECK(!LockOrderViolation(v, "cs_shielded"));
    BOOST_CHECK(!LockOrderViolation(v, "cs_smsg"));
    BOOST_CHECK(!LockOrderViolation(v, "pnode->cs_vSend"));

    std::vector<std::string> vShielded(1, "cs_shielded");
    BOOST_CHECK(LockOrderViolation(vShielded, "cs_main"));
    BOOST_CHECK(LockOrderViolation(std::vector<std::string>(1, "pwalletMain->cs_shielded"), "cs_main"));

    std::vector<std::string> vSmsg;
    vSmsg.push_back("cs_smsg");
    vSmsg.push_back("cs_vNodes");
    BOOST_CHECK(!LockOrderViolation(vSmsg, "cs_vSend"));

    std::vector<std::string> vSend(1, "pnode->cs_vSend");
    BOOST_CHECK(!LockOrderViolation(vSend, "cs_smsg"));
    BOOST_CHECK(!LockOrderViolation(vSend, "cs_mapRelay"));

    std::vector<std::string> vNodesHeld(1, "cs_vNodes");
    std::string strWhy;
    BOOST_CHECK(LockOrderViolation(vNodesHeld, "cs_smsg", &strWhy));
    BOOST_CHECK(strWhy.find("cs_vNodes") != std::string::npos);
    BOOST_CHECK_EQUAL(LockOrderRank("cs_unranked"), 0);
}

BOOST_AUTO_TEST_CASE(thread_counters_do_not_lose_updates)
{
    const int nSaved = vnThreadsRunning[THREAD_MIX];
    vnThreadsRunning[THREAD_MIX] = 0;
    const int nThreads = 8, nIter = 200000;
    std::vector<std::thread> v;
    for (int t = 0; t < nThreads; t++)
        v.push_back(std::thread([&]() { for (int i = 0; i < nIter; i++) vnThreadsRunning[THREAD_MIX]++; }));
    for (size_t t = 0; t < v.size(); t++)
        v[t].join();
    BOOST_CHECK_EQUAL((int)vnThreadsRunning[THREAD_MIX], nThreads * nIter);
    vnThreadsRunning[THREAD_MIX] = nSaved;
}

// A message handler holding a peer's cs_vSend reaches cs_smsg (SendMessages ->
// SecureMsgSendData). The bucket lock timeout must not hold cs_smsg while it
// waits on that same cs_vSend.
BOOST_AUTO_TEST_CASE(smsg_bucket_timeout_releases_smsg_before_push)
{
    const uint32_t nPeer = 0x5eed1234;
    const int64_t now = GetTime();
    const int64_t nBucket = now - (now % SMSG_BUCKET_LEN);

    CAddress addr(CService("10.11.12.13", 7531));
    CNode* pnode = new CNode(INVALID_SOCKET, addr, "", true);
    pnode->smsgData.nPeerId = nPeer;
    {
        LOCK(cs_vNodes);
        vNodes.push_back(pnode);
    }
    {
        LOCK(cs_smsg);
        smsgBuckets[nBucket].nLockCount = 1;
        smsgBuckets[nBucket].nLockPeerId = nPeer;
    }

    std::atomic<bool> fHolding(false), fGotSmsg(false), fTry(false), fRelease(false);
    std::thread handler([&]() {
        LOCK(pnode->cs_vSend);
        fHolding = true;
        while (!fTry)
            MilliSleep(1);
        int64_t nStart = GetTimeMillis();
        while (GetTimeMillis() - nStart < 3000)
        {
            TRY_LOCK(cs_smsg, lockSmsg);
            if (lockSmsg) { fGotSmsg = true; break; }
            MilliSleep(5);
        }
        while (!fRelease && !fGotSmsg)
            MilliSleep(1);
    });
    while (!fHolding)
        MilliSleep(1);

    std::thread tick([&]() { SecureMsgBucketTick(now); });
    MilliSleep(200);
    fTry = true;
    fRelease = true;
    handler.join();
    tick.join();

    BOOST_CHECK(fGotSmsg);
    BOOST_CHECK(pnode->smsgData.ignoreUntil > now);
    {
        LOCK(cs_smsg);
        BOOST_CHECK_EQUAL(smsgBuckets[nBucket].nLockPeerId, 0u);
        smsgBuckets.erase(nBucket);
    }
    {
        LOCK(cs_vNodes);
        vNodes.erase(std::remove(vNodes.begin(), vNodes.end(), pnode), vNodes.end());
    }
    delete pnode;
}

BOOST_AUTO_TEST_SUITE_END()
