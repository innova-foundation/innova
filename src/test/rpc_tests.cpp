#include <boost/test/unit_test.hpp>
#include <boost/foreach.hpp>

#include "base58.h"
#include "util.h"
#include "innovarpc.h"

using namespace std;
using namespace json_spirit;

BOOST_AUTO_TEST_SUITE(rpc_tests)

static Array
createArgs(int nRequired, const char* address1=NULL, const char* address2=NULL)
{
    Array result;
    result.push_back(nRequired);
    Array addresses;
    if (address1) addresses.push_back(address1);
    if (address2) addresses.push_back(address2);
    result.push_back(addresses);
    return result;
}

BOOST_AUTO_TEST_CASE(rpc_addmultisig)
{
    rpcfn_type addmultisig = tableRPC["addmultisigaddress"]->actor;

    // old, 65-byte-long:
    const char address1Hex[] = "0434e3e09f49ea168c5bbf53f877ff4206923858aab7c7e1df25bc263978107c95e35065a27ef6f1b27222db0ec97e0e895eaca603d3ee0d4c060ce3d8a00286c8";
    // new, compressed:
    const char address2Hex[] = "0388c2037017c62240b6b72ac1a2a5f94da790596ebd06177c8572752922165cb4";

    Value v;
    CBitcoinAddress address;
    BOOST_REQUIRE_NO_THROW(v = addmultisig(createArgs(1, address1Hex), false));
    address.SetString(v.get_str());
    BOOST_CHECK(address.IsValid() && address.IsScript());

    BOOST_REQUIRE_NO_THROW(v = addmultisig(createArgs(1, address1Hex, address2Hex), false));
    address.SetString(v.get_str());
    BOOST_CHECK(address.IsValid() && address.IsScript());

    BOOST_REQUIRE_NO_THROW(v = addmultisig(createArgs(2, address1Hex, address2Hex), false));
    address.SetString(v.get_str());
    BOOST_CHECK(address.IsValid() && address.IsScript());

    BOOST_CHECK_THROW(addmultisig(createArgs(0), false), runtime_error);
    BOOST_CHECK_THROW(addmultisig(createArgs(1), false), runtime_error);
    BOOST_CHECK_THROW(addmultisig(createArgs(2, address1Hex), false), runtime_error);

    BOOST_CHECK_THROW(addmultisig(createArgs(1, ""), false), runtime_error);
    BOOST_CHECK_THROW(addmultisig(createArgs(1, "NotAValidPubkey"), false), runtime_error);

    string short1(address1Hex, address1Hex+sizeof(address1Hex)-2); // last byte missing
    BOOST_CHECK_THROW(addmultisig(createArgs(2, short1.c_str()), false), runtime_error);

    string short2(address1Hex+1, address1Hex+sizeof(address1Hex)); // first byte missing
    BOOST_CHECK_THROW(addmultisig(createArgs(2, short2.c_str()), false), runtime_error);
}

BOOST_AUTO_TEST_CASE(iv5_wallet_rpc_registration_and_nonmutating_argument_checks)
{
    BOOST_REQUIRE(tableRPC["z_createiv5seed"] != NULL);
    BOOST_REQUIRE(tableRPC["z_getnewiv5address"] != NULL);

    Array invalid;
    invalid.push_back(0);
    BOOST_CHECK_THROW(tableRPC["z_createiv5seed"]->actor(invalid, false), runtime_error);
    BOOST_CHECK_THROW(tableRPC["z_getnewiv5address"]->actor(invalid, false), runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_auth_failure_backoff_and_expiry)
{
    const int64_t t0 = 1700000000;
    int n = 0;
    BOOST_CHECK_EQUAL(RecordRPCAuthFailure("198.51.100.1", t0, n), 2000);
    BOOST_CHECK_EQUAL(n, 1);
    RecordRPCAuthFailure("198.51.100.1", t0, n);
    RecordRPCAuthFailure("198.51.100.1", t0, n);
    BOOST_CHECK_EQUAL(RecordRPCAuthFailure("198.51.100.1", t0, n), 4000);
    for (int i = 0; i < 10; ++i)
        RecordRPCAuthFailure("198.51.100.1", t0, n);
    BOOST_CHECK_EQUAL(RecordRPCAuthFailure("198.51.100.1", t0, n), 60000);
    for (int i = 0; i < 50; ++i)
        RecordRPCAuthFailure(strprintf("198.51.100.%d", 10 + i), t0, n);
    BOOST_CHECK(RPCAuthFailureEntries() >= 51);

    // Idle entries expire, and a returning peer starts over.
    BOOST_CHECK_EQUAL(RecordRPCAuthFailure("198.51.100.1", t0 + 601, n), 2000);
    BOOST_CHECK_EQUAL(n, 1);
    BOOST_CHECK_EQUAL(RPCAuthFailureEntries(), 1U);
}

BOOST_AUTO_TEST_SUITE_END()
