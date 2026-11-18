#include <boost/test/unit_test.hpp>
#include <boost/preprocessor/stringize.hpp>

#include <fstream>
#include <sstream>

#include "main.h"
#include "shielded.h"
#include "txdb.h"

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
    const std::string best = SourceRange(source, "bool CBlock::SetBestChain(CTxDB&",
                                         "// Switch to new best branch");
    BOOST_CHECK(best.find("if (!fIsInitialDownload && pindexBest && !IsCNPayeeActiveAtHeight(pindexNew->nHeight))\n"
                          "        GetCollateralnodeRanks(pindexBest);") != std::string::npos);
    BOOST_REQUIRE(best.find("GetCollateralnodeRanks(pindexBest);") != std::string::npos);
    BOOST_REQUIRE(best.find("txdb.TxnBegin()") != std::string::npos);
    BOOST_CHECK(best.find("txdb.IsTxnActive()") < best.find("GetCollateralnodeRanks(pindexBest);"));
    BOOST_CHECK(best.find("GetCollateralnodeRanks(pindexBest);") < best.find("txdb.TxnBegin()"));
    const std::string postponed = SourceRange(source, "// Connect further blocks",
                                              "// A postponed reconnect may fail");
    BOOST_CHECK(postponed.find("if (!IsInitialBlockDownload() && pindexBest && !IsCNPayeeActiveAtHeight(pindex->nHeight))\n"
                               "                GetCollateralnodeRanks(pindexBest);") != std::string::npos);
    BOOST_REQUIRE(postponed.find("GetCollateralnodeRanks(pindexBest);") != std::string::npos);
    BOOST_REQUIRE(postponed.find("txdb.TxnBegin()") != std::string::npos);
    BOOST_CHECK(postponed.find("GetCollateralnodeRanks(pindexBest);") <
                postponed.find("txdb.TxnBegin()"));
}

BOOST_AUTO_TEST_SUITE_END()
