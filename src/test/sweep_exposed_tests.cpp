// Copyright (c) 2026 The Innova developers
// Exposure detection for sweepexposed.

#include <boost/test/unit_test.hpp>

#include "../sweepexposed.h"
#include "../main.h"

BOOST_AUTO_TEST_SUITE(sweep_exposed_tests)

namespace {

CKey NewKey(bool fCompressed)
{
    CKey k;
    k.MakeNewKey(fCompressed);
    return k;
}

CScript P2PK(const CPubKey& pk) { return CScript() << pk << OP_CHECKSIG; }
CScript P2PKH(const CKeyID& id) { CScript s; s.SetDestination(id); return s; }

}

BOOST_AUTO_TEST_CASE(p2pk_is_always_exposed)
{
    std::set<CKeyID> none;
    BOOST_CHECK_EQUAL(ClassifyExposure(P2PK(NewKey(true).GetPubKey()), none), EXPOSURE_P2PK);
    BOOST_CHECK_EQUAL(ClassifyExposure(P2PK(NewKey(false).GetPubKey()), none), EXPOSURE_P2PK);
}

BOOST_AUTO_TEST_CASE(p2pkh_exposed_only_after_signing)
{
    CKey k = NewKey(true);
    CPubKey pk = k.GetPubKey();
    std::set<CKeyID> pub;
    BOOST_CHECK_EQUAL(ClassifyExposure(P2PKH(pk.GetID()), pub), EXPOSURE_NONE);

    std::vector<unsigned char> sig(71, 0x30);
    CTransaction tx;
    tx.vin.push_back(CTxIn(uint256(1), 0));
    tx.vin[0].scriptSig = CScript() << sig << pk;
    tx.vout.push_back(CTxOut(1, P2PKH(NewKey(true).GetPubKey().GetID())));
    CollectPublishedKeys(tx, pub);
    BOOST_CHECK_EQUAL(pub.size(), 1U);
    BOOST_CHECK_EQUAL(ClassifyExposure(P2PKH(pk.GetID()), pub), EXPOSURE_P2PKH_SPENT);
    BOOST_CHECK_EQUAL(ClassifyExposure(P2PKH(NewKey(true).GetPubKey().GetID()), pub), EXPOSURE_NONE);
}

BOOST_AUTO_TEST_CASE(p2pk_output_publishes_key_for_its_p2pkh)
{
    CPubKey pk = NewKey(true).GetPubKey();
    CTransaction tx;
    tx.vout.push_back(CTxOut(0, CScript()));
    tx.vout.push_back(CTxOut(5, P2PK(pk)));
    std::set<CKeyID> pub;
    CollectPublishedKeys(tx, pub);
    BOOST_CHECK(pub.count(pk.GetID()));
    BOOST_CHECK_EQUAL(ClassifyExposure(P2PKH(pk.GetID()), pub), EXPOSURE_P2PKH_SPENT);
}

BOOST_AUTO_TEST_CASE(scriptsig_ignores_non_keys)
{
    std::set<CKeyID> pub;
    std::vector<unsigned char> bogus33(33, 0xff);
    bogus33[0] = 0x02;
    std::vector<unsigned char> wrongPrefix(33, 0x05);
    std::vector<unsigned char> sig(72, 0x30);
    CollectScriptSigKeys(CScript() << sig << bogus33 << wrongPrefix << OP_TRUE, pub);
    BOOST_CHECK(pub.empty());
    CScript truncated;
    truncated.push_back(0x21);
    truncated.push_back(0x02);
    CollectScriptSigKeys(truncated, pub);
    BOOST_CHECK(pub.empty());

    CPubKey pk = NewKey(false).GetPubKey();
    CollectScriptSigKeys(CScript() << sig << pk, pub);
    BOOST_CHECK(pub.count(pk.GetID()));
}

BOOST_AUTO_TEST_CASE(other_scripts_never_exposed)
{
    std::set<CKeyID> pub;
    CKey k1 = NewKey(true), k2 = NewKey(true);
    pub.insert(k1.GetPubKey().GetID());
    std::vector<CPubKey> keys;
    keys.push_back(k1.GetPubKey());
    keys.push_back(k2.GetPubKey());
    CScript ms;
    ms.SetMultisigpub(1, keys);
    BOOST_CHECK_EQUAL(ClassifyExposure(ms, pub), EXPOSURE_NONE);
    BOOST_CHECK_EQUAL(ClassifyExposure(CScript() << OP_RETURN, pub), EXPOSURE_NONE);
    BOOST_CHECK_EQUAL(ClassifyExposure(CScript(), pub), EXPOSURE_NONE);
}

BOOST_AUTO_TEST_CASE(batches)
{
    BOOST_CHECK(PlanSweepBatches(0, 10).empty());
    BOOST_CHECK(PlanSweepBatches(5, 0).empty());
    std::vector<std::vector<size_t> > b = PlanSweepBatches(7, 3);
    BOOST_REQUIRE_EQUAL(b.size(), 3U);
    BOOST_CHECK_EQUAL(b[0].size(), 3U);
    BOOST_CHECK_EQUAL(b[2].size(), 1U);
    BOOST_CHECK_EQUAL(b[2][0], 6U);
    BOOST_CHECK_EQUAL(PlanSweepBatches(3, 3).size(), 1U);
}

BOOST_AUTO_TEST_SUITE_END()
