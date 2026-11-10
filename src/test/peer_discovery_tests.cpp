#include <boost/test/unit_test.hpp>

#include "net.h"

BOOST_AUTO_TEST_SUITE(peer_discovery_tests)

BOOST_AUTO_TEST_CASE(fixed_seeds_wait_out_the_first_minute)
{
    BOOST_CHECK(!ShouldAddFixedSeeds(0, 0, 0, 1000000, false));
    BOOST_CHECK(!ShouldAddFixedSeeds(0, 0, FIXED_SEED_WAIT, 1000000, false));
    BOOST_CHECK(ShouldAddFixedSeeds(0, 0, FIXED_SEED_WAIT + 1, 1000000, false));
}

BOOST_AUTO_TEST_CASE(fixed_seeds_added_with_no_outbound_peer_whatever_the_table_holds)
{
    BOOST_CHECK(ShouldAddFixedSeeds(1, 0, 61, 1000000, false));
    BOOST_CHECK(ShouldAddFixedSeeds(5000, 0, 5400, 1000000, false));
    // An empty table still qualifies with a peer connected, as before.
    BOOST_CHECK(ShouldAddFixedSeeds(0, 3, 61, 1000000, false));
}

BOOST_AUTO_TEST_CASE(fixed_seeds_not_added_with_an_outbound_peer_and_a_table)
{
    BOOST_CHECK(!ShouldAddFixedSeeds(1, 1, 5400, 1000000, false));
    BOOST_CHECK(!ShouldAddFixedSeeds(5000, 8, 5400, 1000000, false));
}

BOOST_AUTO_TEST_CASE(fixed_seeds_added_at_most_once_per_interval)
{
    BOOST_CHECK(!ShouldAddFixedSeeds(1, 0, 5400, 0, false));
    BOOST_CHECK(!ShouldAddFixedSeeds(0, 0, 5400, FIXED_SEED_WAIT, false));
    BOOST_CHECK(ShouldAddFixedSeeds(1, 0, 5400, FIXED_SEED_WAIT + 1, false));
}

BOOST_AUTO_TEST_CASE(fixed_seeds_never_added_on_a_test_chain)
{
    BOOST_CHECK(!ShouldAddFixedSeeds(0, 0, 5400, 1000000, true));
    BOOST_CHECK(!ShouldAddFixedSeeds(5000, 0, 5400, 1000000, true));
}

BOOST_AUTO_TEST_SUITE_END()
