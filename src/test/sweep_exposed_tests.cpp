// Copyright (c) 2026 The Innova developers
// Exposure detection for sweepexposed.

#include <boost/test/unit_test.hpp>

#include "../sweepexposed.h"
#include "../main.h"
#include "json/json_spirit_utils.h"

#include <stdexcept>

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
    BOOST_CHECK_EQUAL(pub.size(), 2U);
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

BOOST_AUTO_TEST_CASE(both_key_forms_exposed)
{
    for (int f = 0; f < 2; f++)
    {
        CKey k = NewKey(f == 0);
        CPubKey pk = k.GetPubKey();
        CKey other;
        bool fC;
        CSecret sec = k.GetSecret(fC);
        other.SetSecret(sec, !fC);
        CPubKey pkOther = other.GetPubKey();
        BOOST_REQUIRE(pk.IsCompressed() != pkOther.IsCompressed());
        BOOST_REQUIRE(pk.GetID() != pkOther.GetID());

        std::set<CKeyID> fromSig;
        std::vector<unsigned char> sig(71, 0x30);
        CollectScriptSigKeys(CScript() << sig << pk, fromSig);
        BOOST_CHECK_EQUAL(ClassifyExposure(P2PKH(pkOther.GetID()), fromSig), EXPOSURE_P2PKH_SPENT);
        BOOST_CHECK_EQUAL(ClassifyExposure(P2PKH(pk.GetID()), fromSig), EXPOSURE_P2PKH_SPENT);

        std::set<CKeyID> fromOut;
        CTransaction tx;
        tx.vout.push_back(CTxOut(5, P2PK(pk)));
        CollectPublishedKeys(tx, fromOut);
        BOOST_CHECK_EQUAL(fromOut.size(), 2U);
        BOOST_CHECK_EQUAL(ClassifyExposure(P2PKH(pkOther.GetID()), fromOut), EXPOSURE_P2PKH_SPENT);
    }
}

BOOST_AUTO_TEST_CASE(invalid_key_adds_nothing)
{
    std::set<CKeyID> pub;
    std::vector<unsigned char> bad(65, 0x11);
    bad[0] = 0x04;
    AddPublishedKey(CPubKey(bad), pub);
    BOOST_CHECK(pub.empty());
}

BOOST_AUTO_TEST_CASE(batch_failure_keeps_committed)
{
    std::vector<size_t> vRan;
    std::string strError;
    int nCode = -1;
    size_t n = RunSweepBatches(4, [&](size_t i) { vRan.push_back(i); }, strError, nCode);
    BOOST_CHECK_EQUAL(n, 4U);
    BOOST_CHECK(strError.empty());
    BOOST_CHECK_EQUAL(nCode, 0);

    vRan.clear();
    n = RunSweepBatches(5, [&](size_t i) {
        if (i == 2) {
            json_spirit::Object e;
            e.push_back(json_spirit::Pair("code", -4));
            e.push_back(json_spirit::Pair("message", "not committed"));
            throw e;
        }
        vRan.push_back(i);
    }, strError, nCode);
    BOOST_CHECK_EQUAL(n, 2U);
    BOOST_CHECK_EQUAL(vRan.size(), 2U);
    BOOST_CHECK_EQUAL(strError, "not committed");
    BOOST_CHECK_EQUAL(nCode, -4);

    strError.clear();
    n = RunSweepBatches(3, [&](size_t i) { if (i == 1) throw std::runtime_error("keypool"); }, strError, nCode);
    BOOST_CHECK_EQUAL(n, 1U);
    BOOST_CHECK_EQUAL(strError, "keypool");
    BOOST_CHECK_EQUAL(nCode, 0);

    n = RunSweepBatches(3, [&](size_t) { throw std::runtime_error("first"); }, strError, nCode);
    BOOST_CHECK_EQUAL(n, 0U);
}

BOOST_AUTO_TEST_CASE(collateral_never_swept)
{
    const int64_t nColl = GetMNCollateral() * COIN;
    std::set<COutPoint> setReg;
    COutPoint a(uint256(1), 0), b(uint256(2), 1);
    BOOST_CHECK(IsSweepCollateral(a, nColl, nColl, setReg));
    BOOST_CHECK(!IsSweepCollateral(a, nColl - 1, nColl, setReg));
    BOOST_CHECK(!IsSweepCollateral(a, 5 * COIN, nColl, setReg));
    setReg.insert(b);
    BOOST_CHECK(IsSweepCollateral(b, 5 * COIN, nColl, setReg));
    BOOST_CHECK(!IsSweepCollateral(COutPoint(uint256(2), 0), 5 * COIN, nColl, setReg));
}

BOOST_AUTO_TEST_SUITE_END()
