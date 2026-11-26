// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Read-only RPCs that do not wait on the wallet lock, or on cs_main when they read no chain state.

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <future>
#include <thread>

#include "../innovarpc.h"
#include "../main.h"
#include "../util.h"
#include "../wallet.h"

using namespace json_spirit;

extern CWallet* pwalletMain;

BOOST_AUTO_TEST_SUITE(rpc_unlocked_tests)

namespace {

// Holds a lock on another thread until released.
template <typename Mutex>
class HeldElsewhere
{
public:
    explicit HeldElsewhere(Mutex& m) : fRelease(false), fHeld(false)
    {
        thread = std::thread([this, &m]() {
            LOCK(m);
            fHeld = true;
            while (!fRelease)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        });
        while (!fHeld)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ~HeldElsewhere()
    {
        fRelease = true;
        thread.join();
    }

private:
    std::atomic<bool> fRelease;
    std::atomic<bool> fHeld;
    std::thread thread;
};

// True when the call returns (result or RPC error) within the deadline.
bool ReturnsWhileHeld(const std::string& strMethod, const Array& params)
{
    std::packaged_task<void()> task([strMethod, params]() {
        try {
            tableRPC.execute(strMethod, params);
        } catch (...) {
        }
    });
    std::future<void> done = task.get_future();
    std::thread caller(std::move(task));
    const bool fReturned = done.wait_for(std::chrono::seconds(3)) == std::future_status::ready;
    caller.detach();
    return fReturned;
}

const char* kChainReads[] = {
    "getblockhash", "getblock", "getblockheader", "getblockbynumber", "getdifficulty",
    "getrawtransaction", "gettxout",
};
const char* kLockFree[] = {
    "getrawmempool", "decoderawtransaction", "decodescript", "verifymessage",
};

} // namespace

BOOST_AUTO_TEST_CASE(read_only_commands_are_unlocked)
{
    for (const char* name : kChainReads)
    {
        BOOST_REQUIRE_MESSAGE(tableRPC[name] != NULL, name);
        BOOST_CHECK_MESSAGE(tableRPC[name]->unlocked, name << " still takes cs_main and cs_wallet");
    }
    for (const char* name : kLockFree)
    {
        BOOST_REQUIRE_MESSAGE(tableRPC[name] != NULL, name);
        BOOST_CHECK_MESSAGE(tableRPC[name]->unlocked, name << " still takes cs_main and cs_wallet");
    }
    // Writers keep the table locks.
    const char* kWriters[] = { "sendtoaddress", "sendrawtransaction", "submitblock", "settxfee",
                               "walletpassphrase", "importprivkey" };
    for (const char* name : kWriters)
        if (tableRPC[name] != NULL)
            BOOST_CHECK_MESSAGE(!tableRPC[name]->unlocked, name << " lost its locks");
}

BOOST_AUTO_TEST_CASE(chain_reads_do_not_wait_on_the_wallet)
{
    BOOST_REQUIRE(pwalletMain != NULL);
    Array height;
    height.push_back(0);
    Array hash;
    {
        LOCK(cs_main);
        hash.push_back(pindexGenesisBlock->GetBlockHash().GetHex());
    }

    HeldElsewhere<CCriticalSection> wallet(pwalletMain->cs_wallet);
    BOOST_CHECK_MESSAGE(ReturnsWhileHeld("getblockhash", height), "getblockhash waited on cs_wallet");
    BOOST_CHECK_MESSAGE(ReturnsWhileHeld("getblockbynumber", height), "getblockbynumber waited on cs_wallet");
    BOOST_CHECK_MESSAGE(ReturnsWhileHeld("getblock", hash), "getblock waited on cs_wallet");
    BOOST_CHECK_MESSAGE(ReturnsWhileHeld("getblockheader", hash), "getblockheader waited on cs_wallet");
    BOOST_CHECK_MESSAGE(ReturnsWhileHeld("getdifficulty", Array()), "getdifficulty waited on cs_wallet");
}

BOOST_AUTO_TEST_CASE(decoders_do_not_wait_on_cs_main)
{
    Array script;
    script.push_back("76a914000000000000000000000000000000000000000088ac");
    Array rawtx;
    rawtx.push_back("01000000000000000000000000000000");
    Array msg;
    msg.push_back("iAddressThatDoesNotParse");
    msg.push_back("AAAA");
    msg.push_back("message");

    HeldElsewhere<CCriticalSection> chain(cs_main);
    BOOST_CHECK_MESSAGE(ReturnsWhileHeld("decodescript", script), "decodescript waited on cs_main");
    BOOST_CHECK_MESSAGE(ReturnsWhileHeld("decoderawtransaction", rawtx), "decoderawtransaction waited on cs_main");
    BOOST_CHECK_MESSAGE(ReturnsWhileHeld("verifymessage", msg), "verifymessage waited on cs_main");
    BOOST_CHECK_MESSAGE(ReturnsWhileHeld("getrawmempool", Array()), "getrawmempool waited on cs_main");
}

BOOST_AUTO_TEST_CASE(connections_are_capped_by_rpcthreads)
{
    const bool fHadArg = mapArgs.count("-rpcthreads") > 0;
    const std::string strSaved = fHadArg ? mapArgs["-rpcthreads"] : "";
    mapArgs.erase("-rpcthreads");
    BOOST_CHECK_EQUAL(RPCConnectionLimit(), DEFAULT_RPC_CONNECTIONS);
    mapArgs["-rpcthreads"] = "0";
    BOOST_CHECK_EQUAL(RPCConnectionLimit(), 1);

    mapArgs["-rpcthreads"] = "3";
    const int nBase = RPCConnectionsOpen();
    BOOST_REQUIRE_EQUAL(nBase, 0);
    BOOST_CHECK(AcquireRPCConnectionSlot());
    BOOST_CHECK(AcquireRPCConnectionSlot());
    BOOST_CHECK(AcquireRPCConnectionSlot());
    BOOST_CHECK(!AcquireRPCConnectionSlot());
    BOOST_CHECK_EQUAL(RPCConnectionsOpen(), 3);
    ReleaseRPCConnectionSlot();
    BOOST_CHECK(AcquireRPCConnectionSlot());
    BOOST_CHECK(!AcquireRPCConnectionSlot());
    for (int i = 0; i < 3; i++)
        ReleaseRPCConnectionSlot();
    BOOST_CHECK_EQUAL(RPCConnectionsOpen(), 0);

    if (fHadArg)
        mapArgs["-rpcthreads"] = strSaved;
    else
        mapArgs.erase("-rpcthreads");
}

BOOST_AUTO_TEST_SUITE_END()
