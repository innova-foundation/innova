#include <boost/test/unit_test.hpp>
#include <boost/preprocessor/stringize.hpp>

#include <algorithm>
#include <fstream>
#include <sstream>

#include "main.h"
#include "shielded.h"
#include "finality.h"
#include "txdb.h"
#include "miner.h"
#include "net.h"
#include "wallet.h"

#include <boost/filesystem/fstream.hpp>
#include <memory>

extern CWallet* pwalletMain;
extern bool fRegTest;

namespace {

class CRecoveryTestDB : public CTxDB
{
public:
    using CTxDB::Read;
    using CTxDB::Write;
    using CTxDB::Erase;
    using CTxDB::Exists;
};

struct RollbackRecordGuard
{
    int height;
    TxDBReadStatus status;
    std::set<uint256> reconnect;
    TxDBReadStatus reconnectStatus;
    RollbackRecordGuard()
    {
        CTxDB db;
        status = db.ReadStartupRollback(height);
        reconnectStatus = db.ReadStartupReconnect(reconnect);
        BOOST_REQUIRE(status != TXDB_READ_ERROR);
        BOOST_REQUIRE(reconnectStatus != TXDB_READ_ERROR);
        BOOST_REQUIRE(db.EraseStartupRollback());
        BOOST_REQUIRE(db.EraseStartupReconnect());
        std::string reason;
        BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    }
    ~RollbackRecordGuard()
    {
        CTxDB db;
        bool restored = db.EraseStartupRollback();
        if (db.TxnBegin())
        {
            if (db.WriteStartupReconnect(reconnect))
                restored = db.TxnCommit(true) && restored;
            else
            {
                db.TxnAbort();
                restored = false;
            }
        }
        else
            restored = false;
        BOOST_CHECK(restored);
        // Reload the in-memory targets without executing the saved rollback.
        if (restored)
        {
            std::string reason;
            BOOST_CHECK_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
        }
        if (status == TXDB_READ_FOUND)
            BOOST_CHECK(db.WriteStartupRollback(height));
    }
};

struct BlockPrefixGuard
{
    const CBlockIndex* index;
    unsigned char prefix[8];
    explicit BlockPrefixGuard(const CBlockIndex* indexIn) : index(indexIn)
    {
        FILE* file = OpenBlockFile(index->nFile, index->nBlockPos - 8, "rb");
        BOOST_REQUIRE(file != NULL);
        const size_t count = fread(prefix, 1, sizeof(prefix), file);
        fclose(file);
        BOOST_REQUIRE_EQUAL(count, sizeof(prefix));
    }
    ~BlockPrefixGuard()
    {
        FILE* file = OpenBlockFile(index->nFile, index->nBlockPos - 8, "rb+");
        if (file)
        {
            fwrite(prefix, 1, sizeof(prefix), file);
            FileCommit(file);
            fclose(file);
        }
    }
};

void SolveRecoveryBlock(CBlock* block, unsigned int& extraNonce)
{
    const auto prev = mapBlockIndex.find(block->hashPrevBlock);
    BOOST_REQUIRE(prev != mapBlockIndex.end());
    BOOST_REQUIRE(prev->second != NULL);
    IncrementExtraNonce(block, prev->second, extraNonce);
    CBigNum target;
    target.SetCompact(block->nBits);
    unsigned int hashes = 0;
    while (block->GetPoWHash() > target.getuint256())
    {
        ++block->nNonce;
        BOOST_REQUIRE(++hashes < 4000000U);
    }
}

std::unique_ptr<CBlock> BuildRecoveryBlock(unsigned int& extraNonce)
{
    BOOST_REQUIRE(fRegTest);
    std::unique_ptr<CBlock> block(CreateNewBlock(pwalletMain));
    BOOST_REQUIRE(block.get() != NULL);
    SolveRecoveryBlock(block.get(), extraNonce);
    return block;
}

std::unique_ptr<CBlock> BuildRecoverySibling(const CBlock& original, unsigned int& extraNonce)
{
    // Keep the parent and its commitments after a rollback changes the miner's choice.
    std::unique_ptr<CBlock> block(new CBlock(original));
    SolveRecoveryBlock(block.get(), extraNonce);
    BOOST_REQUIRE(block->hashPrevBlock == original.hashPrevBlock);
    BOOST_REQUIRE(block->GetHash() != original.GetHash());
    return block;
}

void MineRecoveryBlocks(int count)
{
    unsigned int extraNonce = 0;
    for (int i = 0; i < count; ++i)
    {
        std::unique_ptr<CBlock> block = BuildRecoveryBlock(extraNonce);
        BOOST_REQUIRE(ProcessBlock(NULL, block.get()));
        BOOST_REQUIRE(pindexBest == mapBlockIndex[block->GetHash()]);
    }
}

void BuildRecoverySiblings(std::unique_ptr<CBlock>& higher, std::unique_ptr<CBlock>& lower)
{
    // Extend the selected tip even if an earlier case left a heavier side branch.
    MineRecoveryBlocks(std::max(1, FORK_HEIGHT_POEM - 1 - nBestHeight));
    unsigned int extraNonce = 0;
    higher = BuildRecoveryBlock(extraNonce);
    BOOST_REQUIRE(higher->hashPrevBlock == pindexBest->GetBlockHash());
    for (int i = 0; i < 100; ++i)
    {
        lower = BuildRecoverySibling(*higher, extraNonce);
        if (GetBlockEntropy(higher->GetHash()) != GetBlockEntropy(lower->GetHash()))
            break;
    }
    BOOST_REQUIRE(GetBlockEntropy(higher->GetHash()) != GetBlockEntropy(lower->GetHash()));
    if (GetBlockEntropy(higher->GetHash()) < GetBlockEntropy(lower->GetHash()))
        higher.swap(lower);
}

std::set<uint256> RequestedRecoveryTips()
{
    CNode peer(INVALID_SOCKET, CAddress(CService("127.0.0.1", 18456)), "", false);
    peer.nVersion = PROTOCOL_VERSION;
    peer.fSuccessfullyConnected = true;
    RequestBlockDataRepair(&peer);
    std::set<uint256> requested;
    LOCK(peer.cs_vSend);
    for (const CSerializeData& bytes : peer.vSendMsg)
    {
        CDataStream message(bytes.begin(), bytes.end(), SER_NETWORK, PROTOCOL_VERSION);
        CMessageHeader header;
        message >> header;
        if (header.GetCommand() != "getdata")
            continue;
        std::vector<CInv> inventory;
        message >> inventory;
        for (const CInv& inv : inventory)
        {
            BOOST_CHECK_EQUAL(inv.type, MSG_BLOCK);
            requested.insert(inv.hash);
        }
    }
    return requested;
}

struct MissingRecoveryBlock
{
    CBlockIndex* index;
    unsigned int file;
    unsigned int pos;
    explicit MissingRecoveryBlock(CBlockIndex* indexIn)
        : index(indexIn), file(indexIn->nFile), pos(indexIn->nBlockPos)
    {
        index->nFile = 9999;
        index->nBlockPos = 0;
    }
    ~MissingRecoveryBlock()
    {
        index->nFile = file;
        index->nBlockPos = pos;
    }
};

} // namespace

namespace {

std::string MainSource()
{
    std::ifstream in((std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) +
                      "/../../main.cpp").c_str());
    std::ostringstream out;
    out << in.rdbuf();
    return out.str();
}

std::string SourceRange(const std::string& source, const std::string& first,
                        const std::string& last)
{
    const size_t begin = source.find(first);
    BOOST_REQUIRE(begin != std::string::npos);
    const size_t end = source.find(last, begin + first.size());
    BOOST_REQUIRE(end != std::string::npos);
    return source.substr(begin, end - begin);
}

struct PoolRestore
{
    int64_t before;
    PoolRestore() : before(nShieldedPoolValue) {}
    ~PoolRestore() { nShieldedPoolValue = before; }
};

} // namespace

BOOST_AUTO_TEST_SUITE(reorg_robustness_tests)

BOOST_AUTO_TEST_CASE(startup_check_level_clamped_to_one)
{
    BOOST_CHECK_EQUAL(DEFAULT_CHECKBLOCKS, 288);
    for (int nIn = -3; nIn <= 7; nIn++)
    {
        int nLevel = nIn, nDepth = 288;
        ClampStartupCheck(nLevel, nDepth, 10000);
        BOOST_CHECK_EQUAL(nLevel, nIn < 0 ? 0 : (nIn > 1 ? 1 : nIn));
        BOOST_CHECK_EQUAL(nDepth, 288);
    }
}

BOOST_AUTO_TEST_CASE(startup_check_depth_bounds)
{
    int nLevel = 1, nDepth = 0;
    ClampStartupCheck(nLevel, nDepth, 500);
    BOOST_CHECK_EQUAL(nDepth, 500);
    nDepth = 2500;
    ClampStartupCheck(nLevel, nDepth, 100);
    BOOST_CHECK_EQUAL(nDepth, 100);
}

BOOST_AUTO_TEST_CASE(startup_check_failure_names_height_and_resync)
{
    std::string str = StartupCheckFailureMessage(7883137);
    BOOST_CHECK(str.find("7883137") != std::string::npos);
    BOOST_CHECK(str.find("resync") != std::string::npos);
    BOOST_CHECK(str.find("txleveldb") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(clean_shutdown_marker_is_consumed_once)
{
    ConsumeCleanShutdownMarker();
    BOOST_CHECK(!ConsumeCleanShutdownMarker());
    BOOST_REQUIRE(WriteCleanShutdownMarker());
    BOOST_CHECK(ConsumeCleanShutdownMarker());
    BOOST_CHECK(!ConsumeCleanShutdownMarker());
    {
        boost::filesystem::ofstream file(GetDataDir() / "INNOVA_CLEAN_SHUTDOWN");
        file << "partial";
    }
    BOOST_CHECK(!ConsumeCleanShutdownMarker());
}

BOOST_AUTO_TEST_CASE(startup_read_checks_the_size_prefix_and_header_binding)
{
    LOCK(cs_main);
    CBlock block;
    BOOST_REQUIRE(ReadStartupBlock(block, pindexBest));
    {
        BlockPrefixGuard guard(pindexBest);
        FILE* file = OpenBlockFile(pindexBest->nFile, pindexBest->nBlockPos - 4, "rb+");
        BOOST_REQUIRE(file != NULL);
        const unsigned int zero = 0;
        const size_t count = fwrite(&zero, 1, sizeof(zero), file);
        fclose(file);
        BOOST_REQUIRE_EQUAL(count, sizeof(zero));
        BOOST_CHECK(!ReadStartupBlock(block, pindexBest));
    }
    BOOST_REQUIRE(ReadStartupBlock(block, pindexBest));
    CBlockIndex wrong = *pindexBest;
    const uint256 hashWrong(1);
    wrong.phashBlock = &hashWrong;
    BOOST_CHECK(!ReadStartupBlock(block, &wrong));
}

BOOST_AUTO_TEST_CASE(batch_reads_use_latest_write_and_forget_aborted_values)
{
    CRecoveryTestDB db;
    const std::string key = "startup-recovery-test";
    BOOST_REQUIRE(db.Write(key, 7));
    BOOST_REQUIRE(db.TxnBegin());
    BOOST_REQUIRE(db.Write(key, 8));
    BOOST_REQUIRE(db.Erase(key));
    BOOST_CHECK(!db.Exists(key));
    int value = 0;
    BOOST_CHECK(!db.Read(key, value));
    BOOST_REQUIRE(db.Write(key, 9));
    BOOST_REQUIRE(db.Read(key, value));
    BOOST_CHECK_EQUAL(value, 9);
    BOOST_REQUIRE(db.TxnAbort());
    BOOST_REQUIRE(db.Read(key, value));
    BOOST_CHECK_EQUAL(value, 7);
    BOOST_REQUIRE(db.TxnBegin());
    BOOST_REQUIRE(db.Erase(key));
    BOOST_REQUIRE(db.TxnCommit());
    BOOST_CHECK(!db.Read(key, value));
    BOOST_REQUIRE(db.TxnBegin());
    BOOST_REQUIRE(db.Write(key, 10));
    BOOST_REQUIRE(db.TxnCommit());
    BOOST_REQUIRE(db.Read(key, value));
    BOOST_CHECK_EQUAL(value, 10);
    BOOST_REQUIRE(db.Erase(key));
}

BOOST_AUTO_TEST_CASE(startup_rollback_keeps_lowest_durable_target)
{
    RollbackRecordGuard guard;
    CTxDB db;
    CBlockIndex a, b;
    a.nHeight = 80;
    b.nHeight = 70;
    BOOST_REQUIRE(PlanStartupRollback(db, &a));
    BOOST_REQUIRE(PlanStartupRollback(db, &b));
    BOOST_REQUIRE(PlanStartupRollback(db, &a));
    int height = -1;
    CTxDB other;
    BOOST_REQUIRE(other.ReadStartupRollback(height) == TXDB_READ_FOUND);
    BOOST_CHECK_EQUAL(height, 70);
    CTxDB readOnly("r");
    BOOST_CHECK(!PlanStartupRollback(readOnly, &b));
    BOOST_REQUIRE(db.TxnBegin());
    BOOST_CHECK(!PlanStartupRollback(db, &b));
    BOOST_REQUIRE(db.TxnAbort());
}

BOOST_AUTO_TEST_CASE(corrupt_startup_target_preserves_the_durable_tip)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    CRecoveryTestDB db;
    CBlockIndex* tip = pindexBest;
    uint256 before, after;
    BOOST_REQUIRE(db.ReadHashBestChain(before));
    BOOST_REQUIRE(db.Write(std::string("startuprollback"), std::string("broken")));
    std::string reason;
    BOOST_CHECK(!VerifyAndRecoverStartupChain(reason));
    BOOST_CHECK(!reason.empty());
    BOOST_CHECK(pindexBest == tip);
    BOOST_REQUIRE(db.ReadHashBestChain(after));
    BOOST_CHECK(before == after);
}

BOOST_AUTO_TEST_CASE(startup_reconnect_records_migrate_and_abort_atomically)
{
    RollbackRecordGuard guard;
    CRecoveryTestDB db;
    const uint256 legacy(17), second(18), third(19);
    BOOST_REQUIRE(db.Write(std::string("startupreconnect"), legacy));
    std::set<uint256> expected{legacy, second};
    BOOST_REQUIRE(db.Write(std::string("startupreconnecttips"), std::set<uint256>{second}));
    std::set<uint256> tips;
    BOOST_REQUIRE(db.ReadStartupReconnect(tips) == TXDB_READ_FOUND);
    BOOST_CHECK(tips == expected);
    expected.insert(third);
    BOOST_CHECK(!db.WriteStartupReconnect(expected));
    BOOST_REQUIRE(db.TxnBegin());
    BOOST_REQUIRE(db.WriteStartupReconnect(expected));
    BOOST_REQUIRE(db.ReadStartupReconnect(tips) == TXDB_READ_FOUND);
    BOOST_CHECK(tips == expected);
    BOOST_REQUIRE(db.TxnAbort());
    CRecoveryTestDB other;
    BOOST_REQUIRE(other.ReadStartupReconnect(tips) == TXDB_READ_FOUND);
    BOOST_CHECK_EQUAL(tips.size(), 2U);
    BOOST_CHECK(!tips.count(third));
    BOOST_CHECK(other.Exists(std::string("startupreconnect")));
    BOOST_REQUIRE(db.TxnBegin());
    BOOST_REQUIRE(db.WriteStartupReconnect(expected));
    BOOST_REQUIRE(db.TxnCommit(true));
    BOOST_REQUIRE(other.ReadStartupReconnect(tips) == TXDB_READ_FOUND);
    BOOST_CHECK(tips == expected);
    BOOST_CHECK(!other.Exists(std::string("startupreconnect")));
    BOOST_REQUIRE(db.TxnBegin());
    BOOST_REQUIRE(db.WriteStartupReconnect(std::set<uint256>()));
    BOOST_REQUIRE(db.TxnCommit(true));
    BOOST_CHECK(other.ReadStartupReconnect(tips) == TXDB_READ_NOT_FOUND);
}

BOOST_AUTO_TEST_CASE(corrupt_startup_reconnect_preserves_the_durable_tip)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    CRecoveryTestDB db;
    CBlockIndex* tip = pindexBest;
    uint256 before, after;
    BOOST_REQUIRE(db.ReadHashBestChain(before));
    std::string reason;
    for (const std::string key : {"startupreconnect", "startupreconnecttips"})
    {
        BOOST_REQUIRE(db.Write(key, std::string("broken")));
        BOOST_CHECK(!VerifyAndRecoverStartupChain(reason));
        BOOST_CHECK(!reason.empty());
        BOOST_CHECK(pindexBest == tip);
        BOOST_REQUIRE(db.ReadHashBestChain(after));
        BOOST_CHECK(before == after);
        BOOST_REQUIRE(db.Erase(key));
    }
    BOOST_REQUIRE(db.TxnBegin());
    BOOST_REQUIRE(db.WriteStartupReconnect(std::set<uint256>{uint256(1)}));
    BOOST_REQUIRE(db.TxnCommit(true));
    BOOST_CHECK(!VerifyAndRecoverStartupChain(reason));
    BOOST_CHECK(pindexBest == tip);
    BOOST_REQUIRE(db.ReadHashBestChain(after));
    BOOST_CHECK(before == after);
}

BOOST_AUTO_TEST_CASE(startup_verification_aborts_undo_then_recovers_and_reconnects)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    MineRecoveryBlocks(3);
    CBlockIndex* tip = pindexBest;
    const int64_t supply = tip->nMoneySupply;
    CBlock block;
    BOOST_REQUIRE(block.ReadFromDisk(tip));
    CTxDB db;
    CTxIndex before, after;
    BOOST_REQUIRE(db.ReadTxIndex(block.vtx[0].GetHash(), before));
    std::string reason;
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_CHECK(pindexBest == tip);
    BOOST_REQUIRE(db.ReadTxIndex(block.vtx[0].GetHash(), after));
    BOOST_CHECK(before.pos == after.pos);
    BOOST_CHECK(before.vSpent == after.vSpent);
    BOOST_REQUIRE(PlanStartupRollback(db, tip->pprev));
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_CHECK(pindexBest == tip->pprev);
    BOOST_CHECK_EQUAL(nBestHeight, tip->nHeight - 1);
    int height = -1;
    BOOST_CHECK(db.ReadStartupRollback(height) == TXDB_READ_NOT_FOUND);
    {
        struct RecoveryGuard
        {
            bool previous;
            RecoveryGuard() : previous(StartupRecoveryActive()) { SetStartupRecoveryActive(true); }
            ~RecoveryGuard() { SetStartupRecoveryActive(previous); }
        } recovery;
        BOOST_REQUIRE(ProcessBlock(NULL, &block));
    }
    BOOST_CHECK(pindexBest == tip);
    BOOST_CHECK_EQUAL(pindexBest->nMoneySupply, supply);
}

BOOST_AUTO_TEST_CASE(startup_txindex_mismatch_automatically_disconnects_the_suffix)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    MineRecoveryBlocks(2);
    CBlockIndex* tip = pindexBest;
    CBlock block;
    BOOST_REQUIRE(block.ReadFromDisk(tip));
    CTxDB db;
    CTxIndex index;
    BOOST_REQUIRE(db.ReadTxIndex(block.vtx[0].GetHash(), index));
    ++index.pos.nBlockPos;
    BOOST_REQUIRE(db.UpdateTxIndex(block.vtx[0].GetHash(), index));
    std::string reason;
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_CHECK(pindexBest == tip->pprev);
    BOOST_REQUIRE(ProcessBlock(NULL, &block));
    BOOST_CHECK(pindexBest == tip);
    BOOST_REQUIRE(db.ReadTxIndex(block.vtx[0].GetHash(), index));
    BOOST_CHECK_EQUAL(index.pos.nBlockPos, tip->nBlockPos);
}

BOOST_AUTO_TEST_CASE(startup_reconnect_selects_the_higher_trust_sibling)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    std::unique_ptr<CBlock> retained, sibling;
    BuildRecoverySiblings(retained, sibling);
    CBlockIndex* parent = pindexBest;
    BOOST_REQUIRE(ProcessBlock(NULL, retained.get()));
    CBlockIndex* tip = mapBlockIndex[retained->GetHash()];
    BOOST_REQUIRE(pindexBest == tip);
    const int64_t supply = tip->nMoneySupply;

    CTxDB db;
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    std::string reason;
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(pindexBest == parent);
    BOOST_REQUIRE(ProcessBlock(NULL, sibling.get()));
    CBlockIndex* siblingTip = mapBlockIndex[sibling->GetHash()];
    BOOST_REQUIRE(pindexBest == siblingTip);
    BOOST_REQUIRE_EQUAL(siblingTip->nHeight, tip->nHeight);
    BOOST_REQUIRE(siblingTip->nChainTrust > parent->nChainTrust);
    BOOST_REQUIRE(tip->nChainTrust > siblingTip->nChainTrust);

    for (int restart = 0; restart < 2; ++restart)
    {
        BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
        BOOST_CHECK(pindexBest == siblingTip);
        const std::set<uint256> requested = RequestedRecoveryTips();
        BOOST_CHECK(requested == std::set<uint256>{tip->GetBlockHash()});
        std::set<uint256> saved;
        BOOST_REQUIRE(db.ReadStartupReconnect(saved) == TXDB_READ_FOUND);
        BOOST_CHECK(saved == requested);
    }
    BOOST_REQUIRE(ProcessBlock(NULL, retained.get()));
    BOOST_CHECK(pindexBest == tip);
    BOOST_CHECK_EQUAL(pindexBest->nMoneySupply, supply);
    uint256 durableTip;
    BOOST_REQUIRE(db.ReadHashBestChain(durableTip));
    BOOST_CHECK(durableTip == tip->GetBlockHash());
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_CHECK(RequestedRecoveryTips().empty());
    std::set<uint256> saved;
    BOOST_CHECK(db.ReadStartupReconnect(saved) == TXDB_READ_NOT_FOUND);

    BOOST_REQUIRE(sibling->SetBestChain(db, siblingTip));
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(pindexBest == parent);
    BOOST_REQUIRE(retained->SetBestChain(db, tip));
    BOOST_REQUIRE(ProcessBlock(NULL, sibling.get()));
    BOOST_CHECK(pindexBest == tip);
    BOOST_REQUIRE(db.ReadHashBestChain(durableTip));
    BOOST_CHECK(durableTip == tip->GetBlockHash());
}

BOOST_AUTO_TEST_CASE(startup_reconnect_keeps_all_branches_through_repeated_rollbacks)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    std::unique_ptr<CBlock> higher, lower;
    BuildRecoverySiblings(higher, lower);
    CBlockIndex* parent = pindexBest;
    BOOST_REQUIRE(ProcessBlock(NULL, higher.get()));
    CBlockIndex* highTip = pindexBest;
    const int64_t supply = highTip->nMoneySupply;
    CTxDB db;
    std::string reason;
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(ProcessBlock(NULL, lower.get()));
    CBlockIndex* lowTip = pindexBest;
    BOOST_REQUIRE(lowTip != highTip);
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(pindexBest == parent);
    const std::set<uint256> both{highTip->GetBlockHash(), lowTip->GetBlockHash()};
    std::set<uint256> saved;
    BOOST_REQUIRE(db.ReadStartupReconnect(saved) == TXDB_READ_FOUND);
    BOOST_CHECK(saved == both);
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(pindexBest == parent);
    BOOST_REQUIRE(db.ReadStartupReconnect(saved) == TXDB_READ_FOUND);
    BOOST_CHECK(saved == both);
    BOOST_CHECK(RequestedRecoveryTips() == both);
    BOOST_REQUIRE(ProcessBlock(NULL, higher.get()));
    BOOST_REQUIRE(pindexBest == highTip);
    BOOST_REQUIRE(ProcessBlock(NULL, lower.get()));
    BOOST_CHECK(RequestedRecoveryTips().empty());
    BOOST_REQUIRE(db.ReadStartupReconnect(saved) == TXDB_READ_FOUND);
    BOOST_CHECK(saved == std::set<uint256>{lowTip->GetBlockHash()});

    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_CHECK(RequestedRecoveryTips().empty());
    BOOST_REQUIRE(ProcessBlock(NULL, lower.get()));
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(db.ReadStartupReconnect(saved) == TXDB_READ_FOUND);
    BOOST_CHECK(saved == both);
    BOOST_REQUIRE(ProcessBlock(NULL, lower.get()));
    BOOST_CHECK(pindexBest == lowTip);
    BOOST_CHECK(RequestedRecoveryTips() == std::set<uint256>{highTip->GetBlockHash()});
    BOOST_REQUIRE(ProcessBlock(NULL, higher.get()));
    BOOST_CHECK(pindexBest == highTip);
    BOOST_CHECK_EQUAL(pindexBest->nMoneySupply, supply);
    BOOST_CHECK(RequestedRecoveryTips().empty());
    BOOST_CHECK(db.ReadStartupReconnect(saved) == TXDB_READ_NOT_FOUND);
}

BOOST_AUTO_TEST_CASE(startup_reconnect_retains_failed_and_partial_targets)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    MineRecoveryBlocks(4);
    CBlockIndex* tip = pindexBest;
    CBlockIndex* second = tip->pprev;
    CBlockIndex* first = second->pprev;
    CBlockIndex* parent = first->pprev;
    const int64_t supply = tip->nMoneySupply;
    CBlock tipBlock, firstBlock;
    BOOST_REQUIRE(ReadStartupBlock(tipBlock, tip));
    BOOST_REQUIRE(ReadStartupBlock(firstBlock, first));
    CTxDB db;
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    std::string reason;
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(pindexBest == parent);
    CBlock invalid = tipBlock;
    BOOST_REQUIRE(!invalid.vtx[0].vout.empty());
    --invalid.vtx[0].vout[0].nValue;
    BOOST_CHECK(invalid.GetHash() == tipBlock.GetHash());
    BOOST_CHECK(!ProcessBlock(NULL, &invalid));
    BOOST_CHECK(pindexBest == parent);
    {
        MissingRecoveryBlock missing(first);
        BOOST_CHECK(!ProcessBlock(NULL, &tipBlock));
        BOOST_CHECK(pindexBest == parent);
    }
    BOOST_REQUIRE(ProcessBlock(NULL, &firstBlock));
    BOOST_REQUIRE(pindexBest == first);
    {
        MissingRecoveryBlock missing(tip);
        BOOST_REQUIRE(ProcessBlock(NULL, &tipBlock));
        BOOST_CHECK(pindexBest == second);
    }
    const std::set<uint256> expected{tip->GetBlockHash()};
    BOOST_CHECK(RequestedRecoveryTips() == expected);
    std::set<uint256> saved;
    BOOST_REQUIRE(db.ReadStartupReconnect(saved) == TXDB_READ_FOUND);
    BOOST_CHECK(saved == expected);
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_CHECK(RequestedRecoveryTips() == expected);
    BOOST_REQUIRE(ProcessBlock(NULL, &tipBlock));
    BOOST_CHECK(pindexBest == tip);
    BOOST_CHECK_EQUAL(pindexBest->nMoneySupply, supply);
    BOOST_CHECK(RequestedRecoveryTips().empty());
    BOOST_CHECK(db.ReadStartupReconnect(saved) == TXDB_READ_NOT_FOUND);
    uint256 durableTip;
    BOOST_REQUIRE(db.ReadHashBestChain(durableTip));
    BOOST_CHECK(durableTip == tip->GetBlockHash());
}

BOOST_AUTO_TEST_CASE(startup_reconnect_refuses_invalidated_blocks_and_descendants)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    MineRecoveryBlocks(3);
    CBlockIndex* tip = pindexBest;
    CBlockIndex* first = tip->pprev;
    CBlockIndex* parent = first->pprev;
    CBlock tipBlock, firstBlock;
    BOOST_REQUIRE(ReadStartupBlock(tipBlock, tip));
    BOOST_REQUIRE(ReadStartupBlock(firstBlock, first));
    unsigned int extraNonce = 100;
    std::unique_ptr<CBlock> child = BuildRecoveryBlock(extraNonce);
    BOOST_REQUIRE(child->hashPrevBlock == tip->GetBlockHash());
    CTxDB db;
    std::string reason;
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(pindexBest == parent);
    BOOST_REQUIRE_MESSAGE(InvalidateBlock(db, first, reason), reason);
    BOOST_REQUIRE(first->nFlags & CBlockIndex::BLOCK_FAILED_VALID);
    BOOST_REQUIRE(tip->nFlags & CBlockIndex::BLOCK_FAILED_CHILD);

    for (int restart = 0; restart < 2; ++restart)
    {
        if (restart)
            BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
        BOOST_CHECK(!ProcessBlock(NULL, &firstBlock));
        BOOST_CHECK(!ProcessBlock(NULL, &tipBlock));
        BOOST_CHECK_EQUAL(firstBlock.nDoS, 0);
        BOOST_CHECK_EQUAL(tipBlock.nDoS, 0);
        BOOST_CHECK(pindexBest == parent);
        BOOST_CHECK(first->IsInvalid());
        BOOST_CHECK(tip->IsInvalid());
        uint256 durableTip;
        BOOST_REQUIRE(db.ReadHashBestChain(durableTip));
        BOOST_CHECK(durableTip == parent->GetBlockHash());
    }

    std::unique_ptr<CBlock> sibling = BuildRecoverySibling(firstBlock, extraNonce);
    BOOST_REQUIRE(sibling->hashPrevBlock == parent->GetBlockHash());
    BOOST_REQUIRE(sibling->GetHash() != first->GetBlockHash());
    BOOST_REQUIRE(ProcessBlock(NULL, sibling.get()));
    BOOST_CHECK(pindexBest->GetBlockHash() == sibling->GetHash());
    BOOST_REQUIRE_MESSAGE(ReconsiderBlock(db, first, reason), reason);
    BOOST_CHECK(!first->IsInvalid());
    BOOST_CHECK(!tip->IsInvalid());
    BOOST_REQUIRE(pindexBest == tip);
    // Reconsideration reselects the tip; restore the sibling before testing replay.
    CBlockIndex* siblingTip = mapBlockIndex.at(sibling->GetHash());
    BOOST_REQUIRE(sibling->SetBestChain(db, siblingTip));
    BOOST_REQUIRE(pindexBest == siblingTip);
    BOOST_REQUIRE(ProcessBlock(NULL, &tipBlock));
    BOOST_REQUIRE(pindexBest == tip);
    BOOST_REQUIRE(ProcessBlock(NULL, child.get()));
    BOOST_CHECK(pindexBest->GetBlockHash() == child->GetHash());
    BOOST_CHECK(RequestedRecoveryTips().empty());
    std::set<uint256> saved;
    BOOST_CHECK(db.ReadStartupReconnect(saved) == TXDB_READ_NOT_FOUND);
}

BOOST_AUTO_TEST_CASE(startup_reconnect_resumes_the_legacy_record_on_a_sibling)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    std::unique_ptr<CBlock> higher, lower;
    BuildRecoverySiblings(higher, lower);
    CBlockIndex* parent = pindexBest;
    BOOST_REQUIRE(ProcessBlock(NULL, higher.get()));
    CBlockIndex* tip = pindexBest;
    CRecoveryTestDB db;
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    std::string reason;
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(ProcessBlock(NULL, lower.get()));
    BOOST_REQUIRE(db.EraseStartupReconnect());
    BOOST_REQUIRE(db.Write(std::string("startupreconnect"), tip->GetBlockHash()));
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_CHECK(RequestedRecoveryTips() == std::set<uint256>{tip->GetBlockHash()});
    BOOST_REQUIRE(ProcessBlock(NULL, higher.get()));
    BOOST_CHECK(pindexBest == tip);
    BOOST_CHECK(RequestedRecoveryTips().empty());
    std::set<uint256> saved;
    BOOST_CHECK(db.ReadStartupReconnect(saved) == TXDB_READ_NOT_FOUND);
    BOOST_CHECK(!db.Exists(std::string("startupreconnect")));
}

BOOST_AUTO_TEST_CASE(startup_reconnect_allows_new_blocks_to_complete_the_target)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    MineRecoveryBlocks(2);
    CBlockIndex* parent = pindexBest;
    unsigned int extraNonce = 0;
    std::unique_ptr<CBlock> retained = BuildRecoveryBlock(extraNonce);
    BOOST_REQUIRE(retained->hashPrevBlock == parent->GetBlockHash());
    BOOST_REQUIRE(ProcessBlock(NULL, retained.get()));
    CBlockIndex* tip = pindexBest;
    BOOST_REQUIRE(tip->GetBlockHash() == retained->GetHash());
    std::unique_ptr<CBlock> child = BuildRecoveryBlock(extraNonce);
    BOOST_REQUIRE(child->hashPrevBlock == tip->GetBlockHash());
    CTxDB db;
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    std::string reason;
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    std::unique_ptr<CBlock> sibling = BuildRecoverySibling(*retained, extraNonce);
    BOOST_REQUIRE(sibling->hashPrevBlock == parent->GetBlockHash());
    BOOST_REQUIRE(sibling->GetHash() != retained->GetHash());
    BOOST_REQUIRE(ProcessBlock(NULL, sibling.get()));
    BOOST_REQUIRE(pindexBest->GetBlockHash() == sibling->GetHash());
    BOOST_REQUIRE(ProcessBlock(NULL, child.get()));
    BOOST_CHECK(pindexBest->GetBlockHash() == child->GetHash());
    BOOST_CHECK(tip->IsInMainChain());
    BOOST_CHECK(RequestedRecoveryTips().empty());
    std::set<uint256> saved;
    BOOST_CHECK(db.ReadStartupReconnect(saved) == TXDB_READ_NOT_FOUND);
}

BOOST_AUTO_TEST_CASE(startup_reconnect_cleanup_retries_after_sync_failure)
{
    LOCK(cs_main);
    RollbackRecordGuard guard;
    MineRecoveryBlocks(2);
    CBlockIndex* tip = pindexBest;
    CBlockIndex* parent = tip->pprev;
    CBlock tipBlock, parentBlock;
    BOOST_REQUIRE(ReadStartupBlock(tipBlock, tip));
    BOOST_REQUIRE(ReadStartupBlock(parentBlock, parent));
    CTxDB db;
    BOOST_REQUIRE(PlanStartupRollback(db, parent));
    std::string reason;
    BOOST_REQUIRE_MESSAGE(VerifyAndRecoverStartupChain(reason), reason);
    BOOST_REQUIRE(ProcessBlock(NULL, &tipBlock));
    {
        struct SyncFailure
        {
            bool previous;
            SyncFailure() : previous(fBlockFileSyncFailForTest) { fBlockFileSyncFailForTest = true; }
            ~SyncFailure() { fBlockFileSyncFailForTest = previous; }
        } failure;
        NoteBlockFileWrite(tip->nFile, false);
        BOOST_CHECK(RequestedRecoveryTips().empty());
        std::set<uint256> saved;
        BOOST_REQUIRE(db.ReadStartupReconnect(saved) == TXDB_READ_FOUND);
        BOOST_CHECK(saved == std::set<uint256>{tip->GetBlockHash()});
    }
    BOOST_REQUIRE(parentBlock.SetBestChain(db, parent));
    BOOST_REQUIRE(ProcessBlock(NULL, &tipBlock));
    BOOST_CHECK(pindexBest == tip);
    BOOST_CHECK(RequestedRecoveryTips().empty());
    std::set<uint256> saved;
    BOOST_CHECK(db.ReadStartupReconnect(saved) == TXDB_READ_NOT_FOUND);
}

BOOST_AUTO_TEST_CASE(supply_stage_restores_on_abort)
{
    CBlockIndex a, b;
    a.nMint = 1; a.nMoneySupply = 100;
    b.nMint = 2; b.nMoneySupply = 200;
    {
        CSupplyStage stage;
        stage.Note(&a);
        a.nMint = 50; a.nMoneySupply = 150;
        stage.Note(&b);
        b.nMint = 60; b.nMoneySupply = 210;
    }
    BOOST_CHECK_EQUAL(a.nMint, 1);
    BOOST_CHECK_EQUAL(a.nMoneySupply, 100);
    BOOST_CHECK_EQUAL(b.nMint, 2);
    BOOST_CHECK_EQUAL(b.nMoneySupply, 200);
}

BOOST_AUTO_TEST_CASE(supply_stage_keeps_committed_values)
{
    CBlockIndex a;
    a.nMint = 1; a.nMoneySupply = 100;
    {
        CSupplyStage stage;
        stage.Note(&a);
        a.nMint = 50; a.nMoneySupply = 150;
        stage.Commit();
    }
    BOOST_CHECK_EQUAL(a.nMint, 50);
    BOOST_CHECK_EQUAL(a.nMoneySupply, 150);
}

BOOST_AUTO_TEST_CASE(aborted_batch_restores_both_branches_and_cached_pool)
{
    LOCK(cs_main);
    PoolRestore restore;
    CBlockIndex disconnected, first, failed;
    disconnected.nMint = 1; disconnected.nMoneySupply = 100;
    first.nMint = 2; first.nMoneySupply = 200;
    failed.nMint = 3; failed.nMoneySupply = 300;
    nShieldedPoolValue = 40;
    {
        CSupplyStage stage;
        stage.Note(&disconnected);
        stage.Note(&first);
        stage.Note(&failed);
        disconnected.nMint = 0; disconnected.nMoneySupply = 0;
        first.nMint = 50; first.nMoneySupply = 150;
        // A later connect can fail after updating its supply fields.
        failed.nMint = -60; failed.nMoneySupply = -1;
        nShieldedPoolValue = 90;
    }
    BOOST_CHECK_EQUAL(disconnected.nMint, 1);
    BOOST_CHECK_EQUAL(disconnected.nMoneySupply, 100);
    BOOST_CHECK_EQUAL(first.nMint, 2);
    BOOST_CHECK_EQUAL(first.nMoneySupply, 200);
    BOOST_CHECK_EQUAL(failed.nMint, 3);
    BOOST_CHECK_EQUAL(failed.nMoneySupply, 300);
    BOOST_CHECK_EQUAL(nShieldedPoolValue, 40);
}

BOOST_AUTO_TEST_CASE(later_abort_keeps_an_earlier_committed_batch)
{
    LOCK(cs_main);
    PoolRestore restore;
    CBlockIndex a, b;
    a.nMint = 1; a.nMoneySupply = 100;
    b.nMint = 2; b.nMoneySupply = 200;
    {
        CSupplyStage stage;
        stage.Note(&a);
        a.nMint = 50; a.nMoneySupply = 150;
        nShieldedPoolValue = 60;
        stage.Commit();
    }
    {
        CSupplyStage stage;
        stage.Note(&b);
        b.nMint = 70; b.nMoneySupply = 220;
        nShieldedPoolValue = 80;
    }
    BOOST_CHECK_EQUAL(a.nMint, 50);
    BOOST_CHECK_EQUAL(a.nMoneySupply, 150);
    BOOST_CHECK_EQUAL(b.nMint, 2);
    BOOST_CHECK_EQUAL(b.nMoneySupply, 200);
    BOOST_CHECK_EQUAL(nShieldedPoolValue, 60);
}

BOOST_AUTO_TEST_CASE(reorg_resurrects_plain_txs_only)
{
    CTransaction txPlain;
    txPlain.vin.resize(1);
    txPlain.vin[0].prevout = COutPoint(uint256(1), 0);
    txPlain.vout.resize(1);
    txPlain.vout[0].nValue = 1;
    BOOST_CHECK(IsReorgResurrectable(txPlain));

    CTransaction txCoinbase;
    txCoinbase.vin.resize(1);
    txCoinbase.vin[0].prevout.SetNull();
    txCoinbase.vout.resize(1);
    BOOST_CHECK(!IsReorgResurrectable(txCoinbase));

    CTransaction txCoinstake = txPlain;
    txCoinstake.vout[0].SetEmpty();
    txCoinstake.vout.push_back(CTxOut(1, CScript()));
    BOOST_REQUIRE(txCoinstake.IsCoinStake());
    BOOST_CHECK(!IsReorgResurrectable(txCoinstake));
}

// Reorganize is private; pin the batch wiring alongside the behavioral cases.
BOOST_AUTO_TEST_CASE(reorg_stages_supply_and_resurrects_without_checkpoint_gating)
{
    const std::string source = MainSource();
    BOOST_REQUIRE(!source.empty());
    const std::string reorg = SourceRange(source, "bool static Reorganize(",
                                          "bool CBlock::SetBestChainInner(");
    const std::string snapshots = SourceRange(reorg, "reverse(vConnect.begin(), vConnect.end());",
                                              "// Stage the affected V3 suffix");
    BOOST_CHECK(snapshots.find("for (CBlockIndex* pindex : vDisconnect)") != std::string::npos);
    BOOST_CHECK(snapshots.find("for (CBlockIndex* pindex : vConnect)") != std::string::npos);
    BOOST_CHECK(snapshots.find("supplyStage.Note(pindex);") != std::string::npos);
    BOOST_REQUIRE(reorg.find("supplyStage.Commit();") != std::string::npos);
    BOOST_REQUIRE(reorg.find("txdb.TxnCommit(true)") != std::string::npos);
    BOOST_CHECK(reorg.find("supplyStage.Commit();") > reorg.find("txdb.TxnCommit(true)"));
    const std::string disconnect = SourceRange(reorg, "list<CTransaction> vResurrect;",
                                               "// Connect longer branch");
    BOOST_CHECK(disconnect.find("Checkpoints::") == std::string::npos);
    BOOST_CHECK(disconnect.find("IsReorgResurrectable(tx)") != std::string::npos);
    const std::string resurrect = SourceRange(reorg, "// Resurrect memory transactions",
                                              "// Delete redundant memory transactions");
    BOOST_CHECK(resurrect.find("tx.AcceptToMemoryPool(txdb);") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(rank_scans_run_outside_chain_transactions)
{
    const std::string source = MainSource();
    BOOST_REQUIRE(!source.empty());
    const std::string connect = SourceRange(source, "bool CBlock::ConnectBlock(",
                                            "int GetFirstV3EpochStateRebuildEpoch(");
    BOOST_CHECK(connect.find("GetCollateralnodeRank") == std::string::npos);
    const std::string reorg = SourceRange(source, "bool static Reorganize(",
                                          "bool CBlock::SetBestChainInner(");
    BOOST_REQUIRE(reorg.find("GetCollateralnodeRanks(") != std::string::npos);
    BOOST_REQUIRE(reorg.find("txdb.TxnCommit(true)") != std::string::npos);
    BOOST_CHECK(reorg.find("GetCollateralnodeRanks(") > reorg.find("txdb.TxnCommit(true)"));
    const std::string prepare = SourceRange(source, "bool CBlock::PrepareConnectBlock(",
                                            "bool CBlock::ConnectBlock(");
    BOOST_REQUIRE(prepare.find("GetCollateralnodeRanks(pindexBest);") != std::string::npos);
    BOOST_REQUIRE(prepare.find("txdb.IsTxnActive()") != std::string::npos);
    BOOST_CHECK(prepare.find("txdb.IsTxnActive()") < prepare.find("GetCollateralnodeRanks(pindexBest);"));
    const std::string best = SourceRange(source, "bool CBlock::SetBestChain(CTxDB&",
                                         "// Switch to new best branch");
    BOOST_REQUIRE(best.find("PrepareConnectBlock(txdb, pindexNew)") != std::string::npos);
    BOOST_REQUIRE(best.find("txdb.TxnBegin()") != std::string::npos);
    BOOST_CHECK(best.find("PrepareConnectBlock(txdb, pindexNew)") < best.find("txdb.TxnBegin()"));
    const std::string postponed = SourceRange(source, "// Connect further blocks",
                                              "// A postponed reconnect may fail");
    BOOST_REQUIRE(postponed.find("block.PrepareConnectBlock(txdb, pindex)") != std::string::npos);
    BOOST_REQUIRE(postponed.find("txdb.TxnBegin()") != std::string::npos);
    BOOST_CHECK(postponed.find("block.PrepareConnectBlock(txdb, pindex)") <
                postponed.find("txdb.TxnBegin()"));
}

BOOST_AUTO_TEST_SUITE_END()
