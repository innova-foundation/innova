#include <boost/test/unit_test.hpp>

#include "main.h"

extern bool fRegTest;
extern bool fTestNet;

namespace {
struct MainnetGuard
{
    bool fR, fT;
    MainnetGuard() : fR(fRegTest), fT(fTestNet) { fRegTest = false; fTestNet = false; }
    ~MainnetGuard() { fRegTest = fR; fTestNet = fT; }
};

CBlockIndex MakePrev(int nHeight)
{
    CBlockIndex idx;
    idx.nHeight = nHeight;
    idx.nSize = 1;
    return idx;
}

int64_t LegacyWrap(int64_t nReward, int64_t nPenalty)
{
    const uint64_t nProduct = (uint64_t)nReward * (uint64_t)nPenalty;
    int64_t nOut = nReward - (int64_t)(nProduct / (uint64_t)COIN);
    return nOut < 0 ? 0 : nOut;
}

int64_t Exact(int64_t nReward, int64_t nPenalty)
{
    return nReward - (int64_t)(((__int128)nReward * nPenalty) / COIN);
}
}

BOOST_AUTO_TEST_SUITE(size_penalty_overflow_tests)

BOOST_AUTO_TEST_CASE(full_penalty_on_fee_heavy_block_wraps_before_fork)
{
    MainnetGuard g;
    CBlockIndex prev = MakePrev(MAINNET_FORK_5205_HEIGHT - 2);
    const unsigned int nBytes = 2 * ADAPTIVE_BLOCK_FLOOR;
    BOOST_REQUIRE_EQUAL(GetBlockSizePenalty(nBytes, ADAPTIVE_BLOCK_FLOOR), COIN);
    // 1e19 has bit 63 set; the shipped unsigned division gives a penalty above the reward.
    BOOST_CHECK_EQUAL(ApplyBlockSizePenaltyBytes(1000 * COIN, nBytes, &prev), 0);
    // 2e19 wraps past 2^64 to a small penalty: the reward is overpaid.
    BOOST_CHECK_GT(ApplyBlockSizePenaltyBytes(2000 * COIN, nBytes, &prev), 1000 * COIN);
}

BOOST_AUTO_TEST_CASE(pre_fork_matches_unsigned_wrap_reference)
{
    MainnetGuard g;
    CBlockIndex before = MakePrev(MAINNET_FORK_5205_HEIGHT - 2);
    uint64_t s = 0xd1b54a32d192ed03ULL;
    int nBit63 = 0, nPast64 = 0;
    for (int i = 0; i < 500000; i++)
    {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        const unsigned int nBytes = ADAPTIVE_BLOCK_FLOOR + 1 + (unsigned int)(s % ADAPTIVE_BLOCK_FLOOR);
        const int64_t nPenalty = GetBlockSizePenalty(nBytes, ADAPTIVE_BLOCK_FLOOR);
        if (nPenalty <= 0) continue;
        const int64_t nReward = (int64_t)((s >> 9) % (uint64_t)MAX_MONEY) + 1;
        const unsigned __int128 p = (unsigned __int128)nReward * (uint64_t)nPenalty;
        if (p >> 64) nPast64++;
        else if (p >> 63) nBit63++;
        BOOST_REQUIRE_EQUAL(ApplyBlockSizePenaltyBytes(nReward, nBytes, &before),
                            LegacyWrap(nReward, nPenalty));
    }
    BOOST_CHECK_GT(nBit63, 1000);
    BOOST_CHECK_GT(nPast64, 1000);
}

BOOST_AUTO_TEST_CASE(full_penalty_on_fee_heavy_block_is_exact_from_fork)
{
    MainnetGuard g;
    CBlockIndex prev = MakePrev(MAINNET_FORK_5205_HEIGHT - 1);
    const unsigned int nBytes = 2 * ADAPTIVE_BLOCK_FLOOR;
    BOOST_CHECK_EQUAL(ApplyBlockSizePenaltyBytes(1000 * COIN, nBytes, &prev), 0);
    BOOST_CHECK_EQUAL(ApplyBlockSizePenaltyBytes(MAX_MONEY, nBytes, &prev), 0);
    const unsigned int nHalf = ADAPTIVE_BLOCK_FLOOR + ADAPTIVE_BLOCK_FLOOR / 2;
    const int64_t nPenalty = GetBlockSizePenalty(nHalf, ADAPTIVE_BLOCK_FLOOR);
    BOOST_CHECK_EQUAL(ApplyBlockSizePenaltyBytes(MAX_MONEY, nHalf, &prev), Exact(MAX_MONEY, nPenalty));
    BOOST_CHECK_GE(ApplyBlockSizePenaltyBytes(MAX_MONEY, nHalf, &prev), 0);
}

BOOST_AUTO_TEST_CASE(non_overflowing_inputs_match_on_both_sides_of_fork)
{
    MainnetGuard g;
    CBlockIndex before = MakePrev(MAINNET_FORK_5205_HEIGHT - 2);
    CBlockIndex after = MakePrev(MAINNET_FORK_5205_HEIGHT - 1);
    uint64_t s = 0x9e3779b97f4a7c15ULL;
    for (int i = 0; i < 200000; i++)
    {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        const unsigned int nBytes = ADAPTIVE_BLOCK_FLOOR + (unsigned int)(s % (ADAPTIVE_BLOCK_FLOOR + 1));
        const int64_t nPenalty = GetBlockSizePenalty(nBytes, ADAPTIVE_BLOCK_FLOOR);
        const int64_t nMax = nPenalty > 0 ? INT64_MAX / nPenalty : MAX_MONEY;
        int64_t nReward = (int64_t)((s >> 11) % (uint64_t)(nMax < MAX_MONEY ? nMax : MAX_MONEY)) + 1;
        if (i % 4 == 0) nReward = nMax < MAX_MONEY ? nMax : MAX_MONEY;
        const int64_t a = ApplyBlockSizePenaltyBytes(nReward, nBytes, &before);
        const int64_t b = ApplyBlockSizePenaltyBytes(nReward, nBytes, &after);
        BOOST_REQUIRE_EQUAL(a, b);
        BOOST_REQUIRE_EQUAL(b, Exact(nReward, nPenalty));
    }
}

BOOST_AUTO_TEST_SUITE_END()
