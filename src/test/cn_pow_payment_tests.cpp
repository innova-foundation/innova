// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Proof-of-work collateralnode payment rules in ConnectBlock. -regtestcnpayments opens
// the era on regtest; each rejection arm edits one coinbase field.

#include <boost/test/unit_test.hpp>

#include <boost/preprocessor/stringize.hpp>

#include <fstream>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "../base58.h"
#include "../collateralnode.h"
#include "../finality.h"
#include "../key.h"
#include "../main.h"
#include "../miner.h"
#include "../cn_payee.h"
#include "../script.h"
#include "../subsidy.h"
#include "../txdb.h"
#include "../util.h"
#include "../wallet.h"
#include "cn_capsule_test_util.h"

extern CWallet* pwalletMain;

BOOST_AUTO_TEST_SUITE(cn_pow_payment_tests)

namespace {

// The mainnet era height, written down once so the cases that pin it read as
// one assertion rather than as arithmetic repeated four times.
const int MAINNET_CN_PAYMENT_ERA_HEIGHT = 2085001;

struct CNPaymentEraGuard
{
    int nSaved, nSavedPayee;
    CNPaymentEraGuard() : nSaved(nRegtestCNPaymentsHeight), nSavedPayee(nRegtestCNPayeeHeight)
    {
        nRegtestCNPayeeHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
    }
    ~CNPaymentEraGuard()
    {
        nRegtestCNPaymentsHeight = nSaved;
        nRegtestCNPayeeHeight = nSavedPayee;
    }
};

struct PublicCollateralStateGuard
{
    CCNPayeeState saved;
    TxDBReadStatus status;
    PublicCollateralStateGuard()
    {
        CTxDB db;
        status = db.ReadCNPayeeState(saved);
        BOOST_REQUIRE(status != TXDB_READ_ERROR);
    }
    ~PublicCollateralStateGuard()
    {
        CTxDB db;
        if (status == TXDB_READ_FOUND) db.WriteCNPayeeState(saved);
        else db.EraseCNPayeeState();
    }
};

// The network flags are read by the gate helpers themselves, so the mainnet and
// testnet answers are observed rather than restated.
struct NetworkGuard
{
    bool fRegSaved, fTestSaved;
    NetworkGuard() : fRegSaved(fRegTest), fTestSaved(fTestNet) {}
    ~NetworkGuard() { fRegTest = fRegSaved; fTestNet = fTestSaved; }
};

struct CollateralnodeViewGuard
{
    std::vector<CCollateralNode> vSaved;
    CollateralnodeViewGuard()
    {
        LOCK(cs_collateralnodes);
        vSaved = vecCollateralnodes;
        vecCollateralnodes.clear();
    }
    ~CollateralnodeViewGuard()
    {
        LOCK(cs_collateralnodes);
        vecCollateralnodes = vSaved;
    }
};

struct MockClockGuard
{
    ~MockClockGuard() { SetMockTime(0); }
};

// The suite mines. A registered wallet would record the coinbases and move the
// ordering counters other suites pin.
struct DetachedWalletGuard
{
    DetachedWalletGuard() { UnregisterWallet(pwalletMain); }
    ~DetachedWalletGuard() { RegisterWallet(pwalletMain); }
};

CScript PayToKey(const CKey& key)
{
    CScript script;
    script.SetDestination(key.GetPubKey().GetID());
    return script;
}

// The payee the producer falls back to when it knows of no collateralnode, and
// the one the validator accepts without consulting its list.
CScript BurnPayee()
{
    CBitcoinAddress burnDestination;
    burnDestination.SetString(fTestNet ? "8TestXXXXXXXXXXXXXXXXXXXXXXXXbCvpq"
                                       : "INNXXXXXXXXXXXXXXXXXXXXXXXXXZeeDTw");
    return GetScriptForDestination(burnDestination.Get());
}

// A collateralnode record this binary can drive directly. unitTest suppresses
// the collateral scan and a fresh lastTimeSeen keeps CCollateralNode::Check from
// expiring it, so the node stays enabled for the length of a case.
CCollateralNode MakeUnitTestNode(const CKey& key)
{
    CService addr;
    CTxIn vin;
    std::vector<unsigned char> sig;
    CCollateralNode mn(addr, vin, key.GetPubKey(), sig, GetTime(),
                       key.GetPubKey(), PROTOCOL_VERSION);
    mn.unitTest = true;
    mn.enabled = 1;
    mn.UpdateLastSeen();
    return mn;
}

void AnnounceCollateralnode(const CKey& key, bool fEnabled)
{
    CService addr;
    CTxIn vin;
    std::vector<unsigned char> sig;
    CCollateralNode mn(addr, vin, key.GetPubKey(), sig, GetTime(),
                       key.GetPubKey(), PROTOCOL_VERSION);
    mn.enabled = fEnabled ? 1 : 0;
    LOCK(cs_collateralnodes);
    vecCollateralnodes.push_back(mn);
}

CBlockIndex* ParentOf(const CBlock& block)
{
    LOCK(cs_main);
    std::map<uint256, CBlockIndex*>::const_iterator mi =
        mapBlockIndex.find(block.hashPrevBlock);
    return mi == mapBlockIndex.end() ? NULL : mi->second;
}

// ConnectBlock re-runs CheckBlock with the proof-of-work check on, so an edited
// block has to carry real work even when it never reaches the chain.
bool GrindHeader(CBlock* pblock)
{
    CBigNum target;
    target.SetCompact(pblock->nBits);
    const uint256 hashTarget = target.getuint256();
    unsigned int nHashes = 0;
    while (pblock->GetPoWHash() > hashTarget)
    {
        ++pblock->nNonce;
        if (pblock->nNonce == 0)
            ++pblock->nTime;
        if (++nHashes > 2000000U)
            return false;
    }
    return true;
}

// A template on the tip plus the index ConnectBlock gets. Build, optionally edit the
// coinbase, then Seal to recompute the merkle root and work.
struct CandidateBlock
{
    CBlock block;
    uint256 hash;
    CBlockIndex index;
    CBlockIndex* pparent;

    CandidateBlock() : pparent(NULL) {}
    CBlockIndex* Index() { return &index; }
    int Height() const { return pparent->nHeight + 1; }
    CTransaction& Coinbase() { return block.vtx[0]; }
};

bool BuildCandidate(CandidateBlock& out)
{
    std::unique_ptr<CBlock> pblock(CreateNewBlock(pwalletMain));
    if (pblock.get() == NULL)
        return false;
    CBlockIndex* pindexParent = ParentOf(*pblock);
    if (pindexParent == NULL)
        return false;
    unsigned int nExtraNonce = 0;
    IncrementExtraNonce(pblock.get(), pindexParent, nExtraNonce);
    out.block = *pblock;
    out.pparent = pindexParent;
    return true;
}

bool Seal(CandidateBlock& out)
{
    out.block.hashMerkleRoot = out.block.BuildMerkleTree();
    if (!GrindHeader(&out.block))
        return false;
    out.hash = out.block.GetHash();
    out.index = CBlockIndex(0, 0, out.block);
    out.index.pprev = out.pparent;
    out.index.nHeight = out.pparent->nHeight + 1;
    out.index.phashBlock = &out.hash;
    return true;
}

// Connect and hand back the verdict, discarding every write. Without an open
// batch the accepted arms would spend this chain's outputs for the rest of the
// binary.
CBlock::ConnectResult ConnectAndRollBack(CandidateBlock& cb)
{
    LOCK(cs_main);
    CTxDB txdb;
    CBlock::ConnectResult result = CBlock::CONNECT_RESULT_INVALID;
    BOOST_REQUIRE(cb.block.PrepareConnectBlock(txdb, cb.Index()));
    BOOST_REQUIRE(txdb.TxnBegin());
    const bool fConnected = cb.block.ConnectBlock(txdb, cb.Index(), false, false, &result);
    BOOST_REQUIRE(txdb.TxnAbort());
    BOOST_CHECK_EQUAL(fConnected, result == CBlock::CONNECT_RESULT_OK);
    return result;
}

// Asserts every entry condition of the payment branch. The regtest window is 20s, so
// the clock is pinned to keep entry deterministic.
void RequirePaymentBranchEntered(CandidateBlock& cb)
{
    SetMockTime(cb.block.GetBlockTime());
    BOOST_TEST_MESSAGE("collateralnode payment branch at height "
                       << cb.Height() << " (DAG fork " << FORK_HEIGHT_DAG
                       << ", era " << GetCollateralnodePaymentEraHeight()
                       << ", enforcement " << CollateralnodeEnforcementHeight() << ")");
    BOOST_REQUIRE_MESSAGE(CollateralnodePaymentsEnabledAtHeight(cb.Height()),
                          "the payment era is not enabled at height " << cb.Height());
    BOOST_REQUIRE_MESSAGE(
        CollateralnodePaymentRuleApplies(false, cb.block.GetBlockTime(), GetTime(), true),
        "the block is outside the node-local payment window");
    BOOST_REQUIRE_MESSAGE(pindexBest != NULL &&
                              pindexBest->GetBlockHash() == cb.block.hashPrevBlock,
                          "the candidate does not extend this node's own tip");
    BOOST_REQUIRE_MESSAGE(!IsInitialBlockDownload(),
                          "initial download suppresses the payment check");
    BOOST_REQUIRE_MESSAGE(cb.block.IsProofOfWork(),
                          "the branch under test is the proof-of-work one");
    BOOST_REQUIRE_MESSAGE(cb.Height() >= CollateralnodeEnforcementHeight(),
                          "below the enforcement height an unrecognised payee is "
                          "forgiven, so the payee arm would prove nothing");
}

// The payment the validator recomputes from the coinbase it is handed. Stated
// here the way ConnectBlock states it, so an arm asserting a mismatch is
// asserting against the rule rather than against a second copy of the rate.
int64_t ExpectedPayment(const CTransaction& coinbase)
{
    return CBlockSubsidySplit::CollateralnodeShareOfBase(
        FinalityCollateralnodePaymentBase(coinbase.GetValueOut(), 0));
}

std::string ReadSourceFile(const std::string& strName)
{
    const std::string strPath =
        std::string(BOOST_PP_STRINGIZE(TEST_DATA_DIR)) + "/../../" + strName;
    std::ifstream in(strPath.c_str());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

// The knob's own arithmetic, and the fail-closed default: with no height named,
// regtest answers exactly as it did before the knob existed -- the era never
// opens, and the rules stay unreachable.
BOOST_AUTO_TEST_CASE(the_payment_era_defaults_to_unreachable_on_regtest)
{
    CNPaymentEraGuard eraGuard;
    BOOST_REQUIRE(fRegTest && !fTestNet);

    nRegtestCNPaymentsHeight = 0;
    BOOST_CHECK_EQUAL(GetCollateralnodePaymentEraHeight(), 0);
    BOOST_CHECK(!CollateralnodePaymentsEnabledAtHeight(0));
    BOOST_CHECK(!CollateralnodePaymentsEnabledAtHeight(1));
    BOOST_CHECK_MESSAGE(!CollateralnodePaymentsEnabledAtHeight(
                            std::numeric_limits<int>::max()),
                        "zero must mean disabled at every height, not activation "
                        "at height zero");
    BOOST_CHECK_EQUAL(CollateralnodeEnforcementHeight(), MN_ENFORCEMENT_ACTIVE_HEIGHT);

    nRegtestCNPaymentsHeight = 40;
    BOOST_CHECK_EQUAL(GetCollateralnodePaymentEraHeight(), 40);
    BOOST_CHECK(!CollateralnodePaymentsEnabledAtHeight(39));
    BOOST_CHECK(CollateralnodePaymentsEnabledAtHeight(40));
    BOOST_CHECK(CollateralnodePaymentsEnabledAtHeight(41));

    // Payments and enforcement open together; otherwise every regtest block would forgive
    // an unrecognised payee and the payee rule would never reject.
    BOOST_CHECK_EQUAL(CollateralnodeEnforcementHeight(), 40);
}

// The knob is regtest-only, and the two shipped networks answer exactly what
// they answered before it existed.
BOOST_AUTO_TEST_CASE(the_knob_does_not_reach_mainnet_or_testnet)
{
    CNPaymentEraGuard eraGuard;
    NetworkGuard netGuard;

    nRegtestCNPaymentsHeight = 7; // a height a regtest chain actually reaches

    fRegTest = false;
    fTestNet = false;
    BOOST_CHECK_EQUAL(GetCollateralnodePaymentEraHeight(),
                      MAINNET_CN_PAYMENT_ERA_HEIGHT);
    BOOST_CHECK_MESSAGE(!CollateralnodePaymentsEnabledAtHeight(7),
                        "the regtest height reached a network it must not touch");
    BOOST_CHECK(!CollateralnodePaymentsEnabledAtHeight(MAINNET_CN_PAYMENT_ERA_HEIGHT - 1));
    BOOST_CHECK(CollateralnodePaymentsEnabledAtHeight(MAINNET_CN_PAYMENT_ERA_HEIGHT));
    BOOST_CHECK_EQUAL(CollateralnodeEnforcementHeight(), MN_ENFORCEMENT_ACTIVE_HEIGHT);
    // The composite the regtest knob reproduces.
    BOOST_CHECK_MESSAGE(GetCollateralnodePaymentEraHeight() > CollateralnodeEnforcementHeight(),
                        "on mainnet a paying block is always an enforced one");

    fRegTest = false;
    fTestNet = true;
    BOOST_CHECK_EQUAL(GetCollateralnodePaymentEraHeight(),
                      BLOCK_START_COLLATERALNODE_PAYMENTS_TESTNET + 1);
    BOOST_CHECK(!CollateralnodePaymentsEnabledAtHeight(7));
    BOOST_CHECK_EQUAL(CollateralnodeEnforcementHeight(),
                      MN_ENFORCEMENT_ACTIVE_HEIGHT_TESTNET);
}

// The era condition has one definition. A producer copy that disagrees with the
// validator builds blocks the validator rejects, which on regtest is a silent stall.
BOOST_AUTO_TEST_CASE(the_era_condition_has_a_single_definition)
{
    static const char* const kConsumers[] = { "main.cpp", "miner.cpp",
                                              "rpcmining.cpp", "wallet.cpp" };
    for (size_t i = 0; i < sizeof(kConsumers) / sizeof(kConsumers[0]); i++)
    {
        const std::string strFile = ReadSourceFile(kConsumers[i]);
        BOOST_REQUIRE_MESSAGE(!strFile.empty(),
                              "could not read src/" << kConsumers[i]);
        BOOST_CHECK_MESSAGE(strFile.find("2085000") == std::string::npos,
                            "src/" << kConsumers[i] << " restates the payment-era "
                            "height; it must read CollateralnodePaymentsEnabledAtHeight");
        BOOST_CHECK_MESSAGE(
            strFile.find("CollateralnodePaymentsEnabledAtHeight") != std::string::npos,
            "src/" << kConsumers[i] << " no longer reads the shared era condition");
    }

    // The enforcement height reaches consensus through one function too.
    const std::string strMain = ReadSourceFile("main.cpp");
    BOOST_CHECK_MESSAGE(
        strMain.find("CollateralnodeEnforcementHeight()") != std::string::npos,
        "ConnectBlock no longer reads the shared enforcement height");
}

// The producer's half, and the positive control for every arm below: with the
// era open, CreateNewBlock adds a payment output the validator recomputes to the
// same satoshi, and the block goes on the chain.
BOOST_AUTO_TEST_CASE(a_block_the_producer_built_carries_the_payment_and_connects)
{
    CNPaymentEraGuard eraGuard;
    CollateralnodeViewGuard cnGuard;
    MockClockGuard clockGuard;
    DetachedWalletGuard walletGuard;

    BOOST_REQUIRE(fRegTest);
    BOOST_REQUIRE(pindexBest != NULL);

    // With no height named the producer adds nothing, which is the shipped
    // behaviour this knob must leave alone.
    nRegtestCNPaymentsHeight = 0;
    CandidateBlock plain;
    BOOST_REQUIRE(BuildCandidate(plain));
    const size_t nPlainOuts = plain.Coinbase().vout.size();

    nRegtestCNPaymentsHeight = pindexBest->nHeight + 1;
    CandidateBlock cb;
    BOOST_REQUIRE(BuildCandidate(cb));
    BOOST_REQUIRE_EQUAL(cb.Height(), nRegtestCNPaymentsHeight);
    BOOST_REQUIRE(Seal(cb));

    BOOST_CHECK_MESSAGE(cb.Coinbase().vout.size() == nPlainOuts + 1,
                        "opening the era must add exactly one coinbase output; "
                        "got " << cb.Coinbase().vout.size() << " against "
                        << nPlainOuts << " with the era closed");

    const CTxOut& cnOut = cb.Coinbase().vout.back();
    const int64_t nExpected = ExpectedPayment(cb.Coinbase());
    BOOST_REQUIRE_MESSAGE(nExpected > 0,
                          "the collateralnode share is zero at height "
                          << cb.Height() << "; every arm below would be vacuous");
    BOOST_CHECK_MESSAGE(cnOut.nValue == nExpected,
                        "the producer paid " << cnOut.nValue << " where the "
                        "validator recomputes " << nExpected);
    BOOST_CHECK_MESSAGE(cnOut.scriptPubKey == BurnPayee(),
                        "a producer that knows of no collateralnode must burn the "
                        "share, not keep it");

    RequirePaymentBranchEntered(cb);
    const CBlock::ConnectResult accepted = ConnectAndRollBack(cb);
    BOOST_CHECK_MESSAGE(accepted == CBlock::CONNECT_RESULT_OK,
                        "the producer's own block was refused, result "
                        << (int)accepted);

    // On the chain, through the shipped path, so the arms below build on a tip
    // whose predecessor really carried a payment.
    BOOST_REQUIRE_MESSAGE(ProcessBlock(NULL, &cb.block),
                          "a paying block was not accepted by the full path");
    BOOST_CHECK_EQUAL(pindexBest->nHeight, cb.Height());
}

// The amount. One satoshi moves from the producer's output into the payment
// output, so the coinbase value out -- and with it the payment the validator
// recomputes -- is unchanged: only the split is wrong.
BOOST_AUTO_TEST_CASE(a_coinbase_paying_the_wrong_collateralnode_amount_is_refused)
{
    CNPaymentEraGuard eraGuard;
    CollateralnodeViewGuard cnGuard;
    MockClockGuard clockGuard;
    DetachedWalletGuard walletGuard;

    BOOST_REQUIRE(pindexBest != NULL);
    nRegtestCNPaymentsHeight = pindexBest->nHeight + 1;

    CandidateBlock cb;
    BOOST_REQUIRE(BuildCandidate(cb));
    BOOST_REQUIRE(cb.Coinbase().vout.size() >= 2);

    const int64_t nValueOutBefore = cb.Coinbase().GetValueOut();
    const int64_t nExpected = ExpectedPayment(cb.Coinbase());
    BOOST_REQUIRE(nExpected > 0);
    BOOST_REQUIRE(cb.Coinbase().vout[0].nValue > 0);

    cb.Coinbase().vout[0].nValue -= 1;
    cb.Coinbase().vout.back().nValue += 1;
    BOOST_REQUIRE_EQUAL(cb.Coinbase().GetValueOut(), nValueOutBefore);
    for (unsigned int i = 0; i < cb.Coinbase().vout.size(); i++)
        BOOST_REQUIRE_MESSAGE(cb.Coinbase().vout[i].nValue != nExpected,
                              "coinbase output " << i << " still carries the "
                              "expected payment; the arm is not adversarial");
    BOOST_REQUIRE(Seal(cb));

    RequirePaymentBranchEntered(cb);
    const CBlock::ConnectResult refused = ConnectAndRollBack(cb);
    BOOST_CHECK_MESSAGE(refused == CBlock::CONNECT_RESULT_TRANSIENT,
                        "a coinbase carrying no output equal to the collateralnode "
                        "share must be refused, got result " << (int)refused);
    BOOST_CHECK_MESSAGE(!ConnectResultMayPersistVerdict(refused),
                        "the refusal is read off this node's gossiped list and its "
                        "own clock, so it may never be written into the index");

    // The tip is where it was: a refused attempt changes nothing.
    BOOST_CHECK_EQUAL(pindexBest->nHeight + 1, cb.Height());
}

// The payee. Same value, same coinbase, a script this node has not heard of.
// Above the enforcement height that is a refusal; announce the payee and the
// identical bytes connect, which is what makes the verdict node-local.
BOOST_AUTO_TEST_CASE(a_payee_this_node_does_not_recognise_is_refused)
{
    CNPaymentEraGuard eraGuard;
    CollateralnodeViewGuard cnGuard;
    MockClockGuard clockGuard;
    DetachedWalletGuard walletGuard;

    BOOST_REQUIRE(pindexBest != NULL);
    nRegtestCNPaymentsHeight = pindexBest->nHeight + 1;
    nRegtestCNPayeeHeight = pindexBest->nHeight + 2;
    BOOST_REQUIRE(!IsCNPayeeActiveAtHeight(pindexBest->nHeight + 1));

    CKey payeeKey;
    payeeKey.MakeNewKey(true);
    const CScript payeeScript = PayToKey(payeeKey);

    CandidateBlock cb;
    BOOST_REQUIRE(BuildCandidate(cb));
    BOOST_REQUIRE(cb.Coinbase().vout.size() >= 2);
    const int64_t nExpected = ExpectedPayment(cb.Coinbase());
    BOOST_REQUIRE(nExpected > 0);
    BOOST_REQUIRE_EQUAL(cb.Coinbase().vout.back().nValue, nExpected);

    cb.Coinbase().vout.back().scriptPubKey = payeeScript;
    BOOST_REQUIRE(payeeScript != BurnPayee());
    BOOST_REQUIRE(Seal(cb));

    RequirePaymentBranchEntered(cb);
    BOOST_REQUIRE_MESSAGE(!ColdStakeCNPayeeIsRegistered(cb.Height(), payeeScript),
                          "this node already recognises the payee; the arm is not "
                          "adversarial");
    const CBlock::ConnectResult refused = ConnectAndRollBack(cb);
    BOOST_CHECK_MESSAGE(refused == CBlock::CONNECT_RESULT_TRANSIENT,
                        "a payment to a script this node has never heard of must "
                        "be refused above the enforcement height, got result "
                        << (int)refused);
    BOOST_CHECK(!ConnectResultMayPersistVerdict(refused));

    // Nothing about the block changes; this node only hears about the payee.
    AnnounceCollateralnode(payeeKey, true);
    BOOST_REQUIRE(ColdStakeCNPayeeIsRegistered(cb.Height(), payeeScript));
    RequirePaymentBranchEntered(cb);
    const CBlock::ConnectResult announced = ConnectAndRollBack(cb);
    BOOST_CHECK_MESSAGE(announced == CBlock::CONNECT_RESULT_OK,
                        "the same bytes must connect once the payee is known, got "
                        "result " << (int)announced);
}

// With the era closed the branch is never entered: no payment output is added or required.
BOOST_AUTO_TEST_CASE(with_the_era_closed_the_payment_branch_never_runs)
{
    CNPaymentEraGuard eraGuard;
    CollateralnodeViewGuard cnGuard;
    MockClockGuard clockGuard;
    DetachedWalletGuard walletGuard;

    BOOST_REQUIRE(pindexBest != NULL);
    nRegtestCNPaymentsHeight = 0;

    CandidateBlock cb;
    BOOST_REQUIRE(BuildCandidate(cb));
    BOOST_REQUIRE(Seal(cb));
    BOOST_CHECK(!CollateralnodePaymentsEnabledAtHeight(cb.Height()));

    SetMockTime(cb.block.GetBlockTime());
    const int64_t nExpected = ExpectedPayment(cb.Coinbase());
    for (unsigned int i = 0; i < cb.Coinbase().vout.size(); i++)
        BOOST_CHECK_MESSAGE(cb.Coinbase().vout[i].nValue != nExpected,
                            "the producer added a collateralnode payment with the "
                            "era closed");

    const CBlock::ConnectResult accepted = ConnectAndRollBack(cb);
    BOOST_CHECK_MESSAGE(accepted == CBlock::CONNECT_RESULT_OK,
                        "a block with no collateralnode payment must connect while "
                        "the era is closed, got result " << (int)accepted);
}

// Only a payment of at least 95% of the expected share counts as a
// collateralnode's last payment.
BOOST_AUTO_TEST_CASE(a_payment_below_the_expected_share_is_not_a_last_payment)
{
    CNPaymentEraGuard eraGuard;
    CollateralnodeViewGuard cnGuard;
    MockClockGuard clockGuard;
    DetachedWalletGuard walletGuard;

    BOOST_REQUIRE(fRegTest);
    BOOST_REQUIRE(pindexBest != NULL);

    CKey shortKey, fullKey;
    shortKey.MakeNewKey(true);
    fullKey.MakeNewKey(true);
    const CScript shortScript = PayToKey(shortKey);
    const CScript fullScript = PayToKey(fullKey);

    // Block one: a real collateralnode payment, in full, to the short-paid node.
    // This is the payment the scan must find once it has walked past block two.
    AnnounceCollateralnode(shortKey, true);
    nRegtestCNPaymentsHeight = pindexBest->nHeight + 1;

    CandidateBlock paid;
    BOOST_REQUIRE(BuildCandidate(paid));
    BOOST_REQUIRE(paid.Coinbase().vout.size() >= 2);
    const int64_t nPaidExpected = ExpectedPayment(paid.Coinbase());
    BOOST_REQUIRE_MESSAGE(nPaidExpected > 0,
                          "the collateralnode share is zero at height "
                          << paid.Height() << "; the case would be vacuous");
    BOOST_REQUIRE_EQUAL(paid.Coinbase().vout.back().nValue, nPaidExpected);
    paid.Coinbase().vout.back().scriptPubKey = shortScript;
    BOOST_REQUIRE(Seal(paid));
    RequirePaymentBranchEntered(paid);
    BOOST_REQUIRE(ColdStakeCNPayeeIsRegistered(paid.Height(), shortScript));
    BOOST_REQUIRE_MESSAGE(ProcessBlock(NULL, &paid.block),
                          "the paying block was refused");
    const int nHeightPaid = pindexBest->nHeight;
    BOOST_REQUIRE_EQUAL(nHeightPaid, paid.Height());

    // Block two, era closed: one satoshi to the short-paid node and the full share to the
    // other, both from the producer's output so the coinbase value out does not move.
    nRegtestCNPaymentsHeight = 0;
    CandidateBlock mixed;
    BOOST_REQUIRE(BuildCandidate(mixed));
    BOOST_REQUIRE(mixed.Coinbase().vout.size() >= 1);
    const int64_t nMixedValueOut = mixed.Coinbase().GetValueOut();
    const int64_t nMixedExpected =
        CBlockSubsidySplit::CollateralnodeShareOfBase(nMixedValueOut);
    BOOST_REQUIRE_MESSAGE(nMixedExpected > 1,
                          "the expected share is one satoshi or less, so a "
                          "short payment cannot be distinguished from a full one");
    BOOST_REQUIRE(mixed.Coinbase().vout[0].nValue > nMixedExpected + 1);
    mixed.Coinbase().vout[0].nValue -= (nMixedExpected + 1);
    mixed.Coinbase().vout.push_back(CTxOut(1, shortScript));
    mixed.Coinbase().vout.push_back(CTxOut(nMixedExpected, fullScript));
    BOOST_REQUIRE_EQUAL(mixed.Coinbase().GetValueOut(), nMixedValueOut);
    BOOST_REQUIRE(Seal(mixed));
    BOOST_REQUIRE(!CollateralnodePaymentsEnabledAtHeight(mixed.Height()));
    BOOST_REQUIRE_MESSAGE(ProcessBlock(NULL, &mixed.block),
                          "the mixed-payment block was refused");
    const int nHeightMixed = pindexBest->nHeight;
    BOOST_REQUIRE_EQUAL(nHeightMixed, nHeightPaid + 1);
    // The two arms below are only distinguishable if one satoshi really is under
    // the floor and the full share really is over it.
    BOOST_REQUIRE(1 < nMixedExpected * 95 / 100);
    BOOST_REQUIRE(nMixedExpected >= nMixedExpected * 95 / 100);

    const int nScanBack = nHeightMixed + 1;

    // The node paid in full on block two is credited with block two.
    CCollateralNode mnFull = MakeUnitTestNode(fullKey);
    mnFull.UpdateLastPaidBlock(pindexBest, nScanBack);
    BOOST_CHECK_MESSAGE(mnFull.nBlockLastPaid == nHeightMixed,
                        "a payment equal to the expected share must count as the "
                        "last payment; expected height " << nHeightMixed
                        << ", got " << mnFull.nBlockLastPaid);

    // The node paid one satoshi on the same block is not: the scan walks past it
    // and lands on the earlier block that paid it in full.
    CCollateralNode mnShort = MakeUnitTestNode(shortKey);
    mnShort.UpdateLastPaidBlock(pindexBest, nScanBack);
    BOOST_CHECK_MESSAGE(mnShort.nBlockLastPaid != nHeightMixed,
                        "one satoshi was credited as a collateralnode payment of "
                        << nMixedExpected << " at height " << nHeightMixed);
    BOOST_CHECK_MESSAGE(mnShort.nBlockLastPaid == nHeightPaid,
                        "the short-paid node must fall back to the block that "
                        "really paid it; expected height " << nHeightPaid
                        << ", got " << mnShort.nBlockLastPaid);

    // A node nothing ever paid is pinned at 1 rather than left at 0, which is
    // what keeps it in the ranking instead of dropping out of the scan.
    CKey unpaidKey;
    unpaidKey.MakeNewKey(true);
    CCollateralNode mnUnpaid = MakeUnitTestNode(unpaidKey);
    mnUnpaid.UpdateLastPaidBlock(pindexBest, nScanBack);
    BOOST_CHECK_MESSAGE(mnUnpaid.nBlockLastPaid == 1,
                        "a never-paid collateralnode must end at 1; got "
                        << mnUnpaid.nBlockLastPaid);
}

BOOST_AUTO_TEST_CASE(deterministic_blocks_do_not_grow_legacy_rank_histories)
{
    LOCK(cs_main);
    CNPaymentEraGuard eraGuard;
    CollateralnodeViewGuard cnGuard;
    DetachedWalletGuard walletGuard;
    BOOST_REQUIRE(fRegTest);
    BOOST_REQUIRE(pindexBest != NULL);
    nRegtestCNPaymentsHeight = 0;
    nRegtestCNPayeeHeight = pindexBest->nHeight + 1;
    CKey key;
    key.MakeNewKey(true);
    {
        LOCK(cs_collateralnodes);
        vecCollateralnodes.push_back(MakeUnitTestNode(key));
    }
    for (int i = 0; i < 3; ++i)
    {
        CandidateBlock next;
        BOOST_REQUIRE(BuildCandidate(next));
        BOOST_REQUIRE(Seal(next));
        BOOST_REQUIRE(IsCNPayeeActiveAtHeight(next.Height()));
        BOOST_REQUIRE(!IsInitialBlockDownload());
        BOOST_REQUIRE(ProcessBlock(NULL, &next.block));
        BOOST_REQUIRE(pindexBest->GetBlockHash() == next.hash);
        LOCK(cs_collateralnodes);
        BOOST_REQUIRE_EQUAL(vecCollateralnodes.size(), 1u);
        BOOST_CHECK(vecCollateralnodes.front().payData.empty());
    }
}

BOOST_AUTO_TEST_CASE(deterministic_payment_is_enforced_by_connect_even_without_gossip)
{
    CNPaymentEraGuard eraGuard;
    CollateralnodeViewGuard cnGuard;
    DetachedWalletGuard walletGuard;
    nRegtestCNPaymentsHeight = 0;
    BOOST_REQUIRE(fRegTest);
    while (pindexBest->nHeight < CN_PAYEE_MIN_DEPTH)
    {
        CandidateBlock cb;
        BOOST_REQUIRE(BuildCandidate(cb));
        BOOST_REQUIRE(Seal(cb));
        BOOST_REQUIRE(ProcessBlock(NULL, &cb.block));
    }
    PublicCollateralStateGuard stateGuard;
    CKey key;
    key.MakeNewKey(true);
    const CScript expected = PayToKey(key);
    CCNPayeeState state;
    state.hashTip = pindexBest->GetBlockHash();
    CCNPayeeCoin coin;
    coin.height = coin.registrationHeight = pindexBest->nHeight - CN_PAYEE_MIN_DEPTH;
    coin.script = expected;
    coin.pubkey = key.GetPubKey();
    state.coins[COutPoint(uint256(987654), 0)] = coin;
    {
        CTxDB db;
        BOOST_REQUIRE(db.WriteCNPayeeState(state));
    }
    nRegtestCNPayeeHeight = pindexBest->nHeight + 1;
    CandidateBlock good;
    BOOST_REQUIRE(BuildCandidate(good));
    BOOST_REQUIRE(Seal(good));
    BOOST_CHECK(ConnectAndRollBack(good) == CBlock::CONNECT_RESULT_OK);
    CandidateBlock wrong = good;
    bool changed = false;
    for (CTxOut& out : wrong.Coinbase().vout)
        if (out.scriptPubKey == expected)
        {
            out.scriptPubKey = BurnPayee();
            changed = true;
        }
    BOOST_REQUIRE(changed);
    BOOST_REQUIRE(Seal(wrong));
    BOOST_CHECK(ConnectAndRollBack(wrong) == CBlock::CONNECT_RESULT_INVALID);
    AnnounceCollateralnode(key, true);
    BOOST_CHECK(ConnectAndRollBack(wrong) == CBlock::CONNECT_RESULT_INVALID);
    CandidateBlock omitted = good;
    for (CTxOut& out : omitted.Coinbase().vout)
        if (out.scriptPubKey == expected) out.nValue = 0;
    BOOST_REQUIRE(Seal(omitted));
    BOOST_CHECK(ConnectAndRollBack(omitted) == CBlock::CONNECT_RESULT_INVALID);
}

BOOST_AUTO_TEST_CASE(shielded_payment_is_enforced_by_connect_even_without_gossip)
{
    CNPaymentEraGuard eraGuard;
    CollateralnodeViewGuard cnGuard;
    DetachedWalletGuard walletGuard;
    nRegtestCNPaymentsHeight = 0;
    BOOST_REQUIRE(fRegTest);
    while (pindexBest->nHeight < CN_PAYEE_MIN_DEPTH)
    {
        CandidateBlock cb;
        BOOST_REQUIRE(BuildCandidate(cb));
        BOOST_REQUIRE(Seal(cb));
        BOOST_REQUIRE(ProcessBlock(NULL, &cb.block));
    }
    PublicCollateralStateGuard stateGuard;
    CCNPayeeState state;
    state.hashTip = pindexBest->GetBlockHash();
    {
        CTxDB db;
        BOOST_REQUIRE(db.WriteCNPayeeState(state));
    }
    nRegtestCNPayeeHeight = pindexBest->nHeight + 1;
    // Built with no winner: the producer claims the whole allowance transparently.
    CandidateBlock plain;
    BOOST_REQUIRE(BuildCandidate(plain));
    BOOST_REQUIRE(Seal(plain));
    BOOST_CHECK(ConnectAndRollBack(plain) == CBlock::CONNECT_RESULT_OK);

    std::vector<unsigned char> bytes;
    PrivacyVNextDerivedKeys keys;
    std::string error;
    BOOST_REQUIRE_MESSAGE(MakeTestCNCapsule(uint256(987655), 0x41, CN_PAYOUT_KIND_ATTESTED, bytes, keys,
                                            error), error);
    CCNShieldedPayee coin;
    coin.height = pindexBest->nHeight - CN_PAYEE_MIN_DEPTH;
    coin.descriptor = CNPayoutDescriptor(bytes);
    coin.capsule = bytes;
    state.shielded[uint256(987655)] = coin;
    {
        CTxDB db;
        BOOST_REQUIRE(db.WriteCNPayeeState(state));
    }
    // A capsule winner's reward rides the coinbase payload; omitting it is invalid.
    BOOST_CHECK(ConnectAndRollBack(plain) == CBlock::CONNECT_RESULT_INVALID);

    // A transparent output of any size cannot stand in for the pool output.
    CandidateBlock substitute = plain;
    const int64_t nShare = substitute.Coinbase().vout[0].nValue / 2;
    substitute.Coinbase().vout[0].nValue -= nShare;
    substitute.Coinbase().vout.push_back(CTxOut(nShare, BurnPayee()));
    BOOST_REQUIRE(Seal(substitute));
    BOOST_CHECK(ConnectAndRollBack(substitute) == CBlock::CONNECT_RESULT_INVALID);
}

BOOST_AUTO_TEST_SUITE_END()
