#include <boost/test/unit_test.hpp>

#include "net.h"
#include "netbase.h"
#include "util.h"

#include <arpa/inet.h>
#include <string.h>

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

// A Tor-only node never adds or dials a clearnet fixed seed.
BOOST_AUTO_TEST_CASE(fixed_seed_never_on_a_limited_network)
{
    struct in_addr ip;
    BOOST_REQUIRE(inet_pton(AF_INET, "129.80.40.181", &ip) == 1);
    const CNetAddr addr(ip);
    const bool fSavedTor = fNativeTor;
    const bool fSavedV4 = IsLimited(NET_IPV4);

    fNativeTor = false;
    SetLimited(NET_IPV4, false);
    const bool fOpen = FixedSeedAllowed(addr);
    SetLimited(NET_IPV4, true);
    const bool fOnlyNet = FixedSeedAllowed(addr);
    SetLimited(NET_IPV4, false);
    fNativeTor = true;
    const bool fTor = FixedSeedAllowed(addr);

    fNativeTor = fSavedTor;
    SetLimited(NET_IPV4, fSavedV4);
    BOOST_CHECK(fOpen);
    BOOST_CHECK(!fOnlyNet);
    BOOST_CHECK(!fTor);
}

BOOST_AUTO_TEST_CASE(dns_seed_retried_only_under_two_outbound_peers)
{
    BOOST_CHECK(ShouldRetryDNSSeed(0));
    BOOST_CHECK(ShouldRetryDNSSeed(1));
    BOOST_CHECK(!ShouldRetryDNSSeed(2));
    BOOST_CHECK(!ShouldRetryDNSSeed(8));
}

BOOST_AUTO_TEST_CASE(dns_seed_retry_delay_doubles_to_a_ceiling)
{
    int64_t nDelay = NextDNSSeedRetryDelay(0);
    BOOST_CHECK_EQUAL(nDelay, DNS_SEED_RETRY_MIN);
    nDelay = NextDNSSeedRetryDelay(nDelay);
    BOOST_CHECK_EQUAL(nDelay, 2 * DNS_SEED_RETRY_MIN);
    nDelay = NextDNSSeedRetryDelay(nDelay);
    BOOST_CHECK_EQUAL(nDelay, 4 * DNS_SEED_RETRY_MIN);
    for (int i = 0; i < 20; i++)
        nDelay = NextDNSSeedRetryDelay(nDelay);
    BOOST_CHECK_EQUAL(nDelay, DNS_SEED_RETRY_MAX);
    // Reset once the node has its peers: the next shortfall starts from the floor.
    BOOST_CHECK_EQUAL(NextDNSSeedRetryDelay(0), DNS_SEED_RETRY_MIN);
}

BOOST_AUTO_TEST_SUITE_END()
