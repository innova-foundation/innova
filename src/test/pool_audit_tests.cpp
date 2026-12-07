// Pool value audit: the recompute from deposits and releases, and the verdict.

#include <boost/test/unit_test.hpp>

#include "../main.h"
#include "../shielded.h"

#include <limits>
#include <vector>

namespace {

CTransaction ShieldedTx(int64_t nValueBalance, unsigned int nLockTime)
{
    CTransaction tx;
    tx.nVersion = SHIELDED_TX_VERSION;
    tx.nValueBalance = nValueBalance;
    tx.nLockTime = nLockTime;
    return tx;
}

}

BOOST_AUTO_TEST_SUITE(pool_audit_tests)

BOOST_AUTO_TEST_CASE(shielded_recompute_sums_deposits_and_releases)
{
    std::vector<CTransaction> vtx;
    CTransaction plain;
    plain.nValueBalance = -999 * COIN; // not shielded: ignored
    vtx.push_back(plain);
    vtx.push_back(ShieldedTx(-10 * COIN, 1)); // deposit
    vtx.push_back(ShieldedTx(4 * COIN, 2));   // release
    vtx.push_back(ShieldedTx(-1 * COIN, 3));

    CPoolAuditTally tally;
    std::string strError;
    BOOST_REQUIRE(AccumulateShieldedPoolAudit(vtx, tally, strError));
    BOOST_CHECK_EQUAL(tally.nBalance, 7 * COIN);
    BOOST_CHECK_EQUAL(tally.nDeposits, 11 * COIN);
    BOOST_CHECK_EQUAL(tally.nReleases, 4 * COIN);
}

BOOST_AUTO_TEST_CASE(shielded_recompute_refuses_underflow_and_overflow)
{
    CPoolAuditTally tally;
    std::string strError;
    std::vector<CTransaction> vtx(1, ShieldedTx(1, 1));
    BOOST_CHECK(!AccumulateShieldedPoolAudit(vtx, tally, strError));
    BOOST_CHECK(!strError.empty());

    vtx[0] = ShieldedTx(std::numeric_limits<int64_t>::min(), 1);
    BOOST_CHECK(!AccumulateShieldedPoolAudit(vtx, tally, strError));

    tally.nBalance = MAX_MONEY;
    vtx[0] = ShieldedTx(-1, 1);
    BOOST_CHECK(!AccumulateShieldedPoolAudit(vtx, tally, strError));
    BOOST_CHECK_EQUAL(tally.nBalance, MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(apply_delta_leaves_tally_on_refusal)
{
    CPoolAuditTally tally;
    std::string strError;
    BOOST_CHECK(ApplyPoolAuditDelta(tally, 5, strError));
    BOOST_CHECK(!ApplyPoolAuditDelta(tally, -6, strError));
    BOOST_CHECK_EQUAL(tally.nBalance, 5);
    BOOST_CHECK(ApplyPoolAuditDelta(tally, -5, strError));
    BOOST_CHECK_EQUAL(tally.nBalance, 0);
    BOOST_CHECK_EQUAL(tally.nDeposits, 5);
    BOOST_CHECK_EQUAL(tally.nReleases, 5);
    BOOST_CHECK(!ApplyPoolAuditDelta(tally, std::numeric_limits<int64_t>::min(), strError));
}

BOOST_AUTO_TEST_CASE(vnext_recompute_skips_others_and_refuses_bad_payload)
{
    CTransaction plain;
    CTransaction legacy = ShieldedTx(-3 * COIN, 1);
    std::vector<const CTransaction*> vtx;
    vtx.push_back(&plain);
    vtx.push_back(&legacy);
    CPoolAuditTally tally;
    std::string strError;
    BOOST_CHECK(AccumulatePrivacyVNextPoolAudit(vtx, tally, strError));
    BOOST_CHECK_EQUAL(tally.nBalance, 0);

    CTransaction bad;
    bad.nVersion = SHIELDED_TX_VERSION_DSP;
    bad.privacyVNext.vchPayload.assign(64, 0xab);
    vtx.push_back(&bad);
    BOOST_CHECK(!AccumulatePrivacyVNextPoolAudit(vtx, tally, strError));
    BOOST_CHECK(strError.find("IV5 tx") != std::string::npos);
    BOOST_CHECK_EQUAL(tally.nBalance, 0);
    BOOST_CHECK(!tally.fOutOfRange); // a read failure, not a verdict
}

BOOST_AUTO_TEST_CASE(underflow_is_a_mismatch)
{
    CPoolAuditPool pool;
    pool.fActive = true;
    pool.fHaveRecord = true;
    std::string strError;
    std::vector<CTransaction> vtx(1, ShieldedTx(1, 1));
    BOOST_CHECK(!AccumulateShieldedPoolAudit(vtx, pool.tally, strError));
    BOOST_CHECK(pool.tally.fOutOfRange);
    BOOST_CHECK_EQUAL(pool.tally.nBalance, pool.nRecorded);
    BOOST_CHECK(!pool.Matches());

    CPoolAuditTally tally;
    vtx[0] = ShieldedTx(std::numeric_limits<int64_t>::min(), 1);
    BOOST_CHECK(!AccumulateShieldedPoolAudit(vtx, tally, strError));
    BOOST_CHECK(tally.fOutOfRange);
}

BOOST_AUTO_TEST_CASE(checkpoint_round_trip)
{
    CPoolAuditCheckpoint cp;
    cp.nHeight = 8150040;
    cp.hashBlock = uint256(7);
    cp.nShieldedBalance = 1;
    cp.nShieldedDeposits = 2;
    cp.nShieldedReleases = 3;
    cp.nVNextBalance = 4;
    cp.nVNextDeposits = 5;
    cp.nVNextReleases = 6;
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << cp;
    CPoolAuditCheckpoint out;
    ss >> out;
    BOOST_CHECK_EQUAL(out.nVersion, 1);
    BOOST_CHECK_EQUAL(out.nHeight, 8150040);
    BOOST_CHECK(out.hashBlock == uint256(7));
    BOOST_CHECK_EQUAL(out.nShieldedBalance + out.nShieldedDeposits + out.nShieldedReleases, 6);
    BOOST_CHECK_EQUAL(out.nVNextBalance + out.nVNextDeposits + out.nVNextReleases, 15);
}

BOOST_AUTO_TEST_CASE(verdict)
{
    CPoolAuditPool pool;
    BOOST_CHECK(pool.Matches()); // inactive, no record, nothing walked

    pool.tally.nBalance = 1;
    BOOST_CHECK(!pool.Matches()); // value with no record

    pool.tally.nBalance = 0;
    pool.fActive = true;
    BOOST_CHECK(!pool.Matches()); // active without a record

    pool.fHaveRecord = true;
    pool.nRecorded = 42 * COIN;
    pool.tally.nBalance = 42 * COIN;
    BOOST_CHECK(pool.Matches());
    pool.nRecorded += 1;
    BOOST_CHECK(!pool.Matches());

    CPoolAuditResult result;
    result.shielded = pool;
    BOOST_CHECK(!result.Matches());
    result.shielded.nRecorded -= 1;
    BOOST_CHECK(result.Matches());
}

BOOST_AUTO_TEST_SUITE_END()
