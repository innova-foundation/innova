#include <boost/test/unit_test.hpp>

#include "../cn_payee.h"
#include "../main.h"
#include "../ed25519_zk.h"
#include "../privacy_vnext_builder.h"
#include "../privacy_vnext_ffi.h"
#include "../privacy_vnext_store.h"
#include "../txdb.h"
#include "../privacy_vnext/rust/include/innova_privacy_vnext.h"
#include "cn_capsule_test_util.h"

#include <algorithm>
#include <cstring>

namespace
{
struct CNForkGuard
{
    int saved;
    explicit CNForkGuard(int nHeight) : saved(nRegtestCNPayeeHeight) { nRegtestCNPayeeHeight = nHeight; }
    ~CNForkGuard() { nRegtestCNPayeeHeight = saved; }
};

CTransaction TestCoinbase(int nHeight, int64_t nValue)
{
    CTransaction tx;
    tx.nVersion = SHIELDED_TX_VERSION_DSP;
    tx.vin.resize(1);
    tx.vin[0].prevout.SetNull();
    tx.vin[0].scriptSig = CScript() << nHeight;
    tx.vout.push_back(CTxOut(nValue, CScript() << OP_TRUE));
    return tx;
}

PrivacyVNextPrefixOutput AsPrefix(const CCNPayoutOutput& cn)
{
    PrivacyVNextPrefixOutput out;
    out.owner = cn.owner;
    out.commitment = cn.commitment;
    out.noteEphemeral = cn.noteEphemeral;
    out.tweakEphemeral = cn.tweakEphemeral;
    out.vchRecipientCiphertext = cn.vchRecipientCiphertext;
    out.vchOutgoingCiphertext = cn.vchOutgoingCiphertext;
    out.nAmount = cn.nAmount;
    out.mask = cn.r;
    return out;
}

bool Commit(uint64_t nAmount, const PrivacyVNextDigest& mask, PrivacyVNextDigest& out)
{
    std::vector<PrivacyVNextCombineTerm> terms(2);
    terms[0].nSource = PRIVACY_VNEXT_TERM_ED25519_G;
    terms[0].scalar = mask;
    terms[1].nSource = PRIVACY_VNEXT_TERM_MONERO_H;
    terms[1].scalar.fill(0);
    for (int i = 0; i < 8; ++i) terms[1].scalar[i] = (unsigned char)(nAmount >> (8 * i));
    std::string error;
    return CombinePrivacyVNextPoints(terms, out, error);
}

// An ordinary fee note to `keys` at output 1 of a coinbase payload.
bool FeeOutput(const CTransaction& coinbase, const PrivacyVNextDerivedKeys& keys, uint64_t nFee,
               uint32_t nIndex, PrivacyVNextPrefixOutput& out, std::string& error)
{
    const uint256 binding = GetPrivacyVNextTransparentBinding(coinbase);
    PrivacyVNextDigest digest, context;
    std::memcpy(digest.data(), binding.begin(), 32);
    if (!DerivePrivacyVNextInputContext(iv5::NOTE_SHIELD, digest, std::vector<PrivacyVNextDigest>(),
                                        context, error))
        return false;
    PrivacyVNextEncryptedOutput enc;
    const PrivacyVNextDigest mask = TestCNScalar(0x51, (unsigned char)nIndex);
    if (!EncryptPrivacyVNextNote(PrivacyVNextLocalNetworkId(), 0, nIndex, TestCNGenesis(),
                                 keys.spendPublic, keys.viewPublic, keys.outgoingViewSecret,
                                 TestCNScalar(0x52, 1), TestCNScalar(0x52, 2), nFee,
                                 TestCNScalar(0x52, 3), mask, context, enc, error))
        return false;
    out.owner = enc.leaf.owner;
    out.commitment = enc.leaf.commitment;
    out.noteEphemeral = enc.noteEphemeral;
    out.tweakEphemeral = enc.tweakEphemeral;
    out.vchRecipientCiphertext = enc.vchRecipientCiphertext;
    out.vchOutgoingCiphertext = enc.vchOutgoingCiphertext;
    out.nAmount = nFee;
    out.mask = mask;
    return true;
}

bool BuildPayout(const CTransaction& coinbase, const std::vector<PrivacyVNextPrefixOutput>& outputs,
                 std::vector<unsigned char>& payload, PrivacyVNextStateEffects& effects,
                 std::string& error)
{
    PrivacyVNextEpochSeed seed;
    if (!LoadPrivacyVNextEpochSeed(seed, error)) return false;
    PrivacyVNextDigest root, digest, binding;
    std::memcpy(root.data(), &seed.vchRoot[0], 32);
    std::memcpy(digest.data(), &seed.vchParameterDigest[0], 32);
    const uint256 hashBinding = GetPrivacyVNextTransparentBinding(coinbase);
    std::memcpy(binding.data(), hashBinding.begin(), 32);
    if (!BuildPrivacyVNextPreparedCoinbasePayload(PrivacyVNextLocalNetworkId(), TestCNGenesis(), digest,
                                                  root, seed.nTreeSize, binding, outputs, payload, error))
        return false;
    const PrivacyVNextPayloadValidation v =
        ExtractPrivacyVNextPayloadEffects(SHIELDED_TX_VERSION_DSP, payload, effects);
    error = v.strError;
    return v.IsValid();
}

struct Payout
{
    PrivacyVNextDerivedKeys keys;
    CCNPayoutCapsule capsule;
    CCNPayeeSelection winner;
};

void MakePayout(unsigned char fill, Payout& p)
{
    std::vector<unsigned char> bytes;
    std::string error;
    BOOST_REQUIRE_MESSAGE(MakeTestCNCapsule(uint256(7000 + fill), fill, CN_PAYOUT_KIND_ATTESTED, bytes,
                                            p.keys, error), error);
    BOOST_REQUIRE(DecodeCNPayoutCapsule(bytes, p.capsule) == CN_PAYOUT_VALID);
    p.winner.kind = CN_PAYEE_CAPSULE;
    p.winner.nCNKind = CN_PAYOUT_KIND_ATTESTED;
    p.winner.id = p.capsule.id;
    p.winner.descriptor = CNPayoutDescriptor(bytes);
    p.winner.capsule = bytes;
}

bool Derive(const Payout& p, const uint256& parent, int nHeight, const CTransaction& coinbase,
            int64_t nAmount, CCNPayoutOutput& out)
{
    bool fLocal = false;
    std::string error;
    return DeriveCNPayoutOutput(p.capsule, p.winner.descriptor, parent, nHeight,
                                GetPrivacyVNextTransparentBinding(coinbase), nAmount, out, fLocal, error);
}
}

BOOST_AUTO_TEST_SUITE(cn_shielded_payment_tests)

BOOST_AUTO_TEST_CASE(capsule_codec_is_fixed_and_strict)
{
    Payout p;
    MakePayout(0x21, p);
    const std::vector<unsigned char>& bytes = p.winner.capsule;
    BOOST_REQUIRE_EQUAL(bytes.size(), CN_PAYOUT_CAPSULE_BYTES);
    BOOST_CHECK(p.capsule.Encode() == bytes);
    const CScript script = CNPayoutCapsuleScript(bytes);
    BOOST_CHECK_EQUAL(script.size(), CN_PAYOUT_CAPSULE_SCRIPT_BYTES);
    std::vector<unsigned char> read;
    BOOST_CHECK(ReadCNPayoutCapsuleScript(script, read) == CN_PAYOUT_VALID);
    BOOST_CHECK(read == bytes);

    CScript trailing = script;
    trailing << OP_0;
    BOOST_CHECK(ReadCNPayoutCapsuleScript(trailing, read) == CN_PAYOUT_INVALID);
    CScript nonminimal;
    nonminimal << OP_RETURN;
    nonminimal.push_back(OP_PUSHDATA4);
    const uint32_t n = (uint32_t)bytes.size();
    for (int i = 0; i < 4; ++i) nonminimal.push_back((unsigned char)(n >> (8 * i)));
    nonminimal.insert(nonminimal.end(), bytes.begin(), bytes.end());
    BOOST_CHECK(ReadCNPayoutCapsuleScript(nonminimal, read) == CN_PAYOUT_INVALID);
    std::vector<unsigned char> shorter(bytes.begin(), bytes.end() - 1);
    BOOST_CHECK(ReadCNPayoutCapsuleScript(CScript() << OP_RETURN << shorter, read) == CN_PAYOUT_INVALID);
    BOOST_CHECK(ReadCNPayoutCapsuleScript(CScript() << OP_RETURN << std::vector<unsigned char>(8, 1), read) ==
                CN_PAYOUT_NONE);

    CCNPayoutCapsule decoded;
    struct Mutation { size_t offset; unsigned char value; };
    const Mutation mutations[] = {
        { 4, 2 },                                   // version
        { 5, (unsigned char)(PrivacyVNextLocalNetworkId() + 1) },
        { 6, 1 },                                   // address type
        { 7, 2 },                                   // kind
        { 168, 2 },                                 // ciphertext version
    };
    for (const Mutation& m : mutations)
    {
        std::vector<unsigned char> bad = bytes;
        bad[m.offset] = m.value;
        BOOST_CHECK(DecodeCNPayoutCapsule(bad, decoded) == CN_PAYOUT_INVALID);
    }
    std::vector<unsigned char> zeroId = bytes, zeroNonce = bytes, sameEph = bytes, identity = bytes,
        noncanonical = bytes;
    std::fill(zeroId.begin() + 8, zeroId.begin() + 40, 0);
    std::fill(zeroNonce.begin() + 40, zeroNonce.begin() + 72, 0);
    std::copy(sameEph.begin() + 104, sameEph.begin() + 136, sameEph.begin() + 136);
    std::fill(identity.begin() + 72, identity.begin() + 104, 0);
    identity[72] = 1;
    std::fill(noncanonical.begin() + 72, noncanonical.begin() + 104, 0xff);
    BOOST_CHECK(DecodeCNPayoutCapsule(zeroId, decoded) == CN_PAYOUT_INVALID);
    BOOST_CHECK(DecodeCNPayoutCapsule(zeroNonce, decoded) == CN_PAYOUT_INVALID);
    BOOST_CHECK(DecodeCNPayoutCapsule(sameEph, decoded) == CN_PAYOUT_INVALID);
    BOOST_CHECK(DecodeCNPayoutCapsule(identity, decoded) == CN_PAYOUT_INVALID);
    BOOST_CHECK(DecodeCNPayoutCapsule(noncanonical, decoded) == CN_PAYOUT_INVALID);
    // No address or P2PKH destination travels in the record.
    const std::vector<unsigned char> spendPublic(p.keys.spendPublic.begin(), p.keys.spendPublic.end());
    BOOST_CHECK(std::search(bytes.begin(), bytes.end(), spendPublic.begin(), spendPublic.end()) == bytes.end());
}

BOOST_AUTO_TEST_CASE(digests_bind_every_field)
{
    Payout p;
    MakePayout(0x22, p);
    const uint256 d = CNPayoutDescriptor(p.winner.capsule);
    for (size_t i = 0; i < p.winner.capsule.size(); i += 37)
    {
        std::vector<unsigned char> changed = p.winner.capsule;
        changed[i] ^= 1;
        BOOST_CHECK(CNPayoutDescriptor(changed) != d);
    }
    CCNPayoutCapsule other = p.capsule;
    const uint256 q = CNPayoutTemplateContext(p.capsule);
    other.nonce = uint256(5);
    BOOST_CHECK(CNPayoutTemplateContext(other) != q);
    other = p.capsule;
    other.id = uint256(6);
    BOOST_CHECK(CNPayoutTemplateContext(other) != q);
    other = p.capsule;
    other.nKind = CN_PAYOUT_KIND_VISIBLE;
    BOOST_CHECK(CNPayoutTemplateContext(other) != q);
    BOOST_CHECK(CNPayoutVisibleId(COutPoint(uint256(1), 0)) != CNPayoutVisibleId(COutPoint(uint256(1), 1)));
    const uint256 j = CNPayoutRewardContext(uint256(1), 10, 0, uint256(2), uint256(3), uint256(4));
    BOOST_CHECK(CNPayoutRewardContext(uint256(9), 10, 0, uint256(2), uint256(3), uint256(4)) != j);
    BOOST_CHECK(CNPayoutRewardContext(uint256(1), 11, 0, uint256(2), uint256(3), uint256(4)) != j);
    BOOST_CHECK(CNPayoutRewardContext(uint256(1), 10, 1, uint256(2), uint256(3), uint256(4)) != j);
    BOOST_CHECK(CNPayoutRewardContext(uint256(1), 10, 0, uint256(9), uint256(3), uint256(4)) != j);
    BOOST_CHECK(CNPayoutRewardContext(uint256(1), 10, 0, uint256(2), uint256(9), uint256(4)) != j);
    BOOST_CHECK(CNPayoutRewardContext(uint256(1), 10, 0, uint256(2), uint256(3), uint256(9)) != j);
}

BOOST_AUTO_TEST_CASE(derivation_is_deterministic_and_fresh_per_block)
{
    Payout p;
    MakePayout(0x23, p);
    const CTransaction coinbase = TestCoinbase(500, 10 * COIN);
    CCNPayoutOutput a, b, c, d;
    BOOST_REQUIRE(Derive(p, uint256(11), 500, coinbase, 3 * COIN, a));
    BOOST_REQUIRE(Derive(p, uint256(11), 500, coinbase, 3 * COIN, b));
    BOOST_CHECK(a.owner == b.owner && a.commitment == b.commitment && a.r == b.r && a.s == b.s);
    BOOST_REQUIRE(Derive(p, uint256(12), 500, coinbase, 3 * COIN, c));
    BOOST_CHECK(c.owner != a.owner);
    BOOST_REQUIRE(Derive(p, uint256(11), 500, TestCoinbase(500, 9 * COIN), 3 * COIN, d));
    BOOST_CHECK(d.owner != a.owner);
    BOOST_CHECK(a.owner != p.capsule.owner);
    BOOST_CHECK(a.noteEphemeral == p.capsule.noteEphemeral && a.tweakEphemeral == p.capsule.tweakEphemeral);
    BOOST_CHECK(a.vchRecipientCiphertext == p.capsule.vchCiphertext);
    BOOST_REQUIRE_EQUAL(a.vchOutgoingCiphertext.size(), INNOVA_PRIVACY_VNEXT_OUTGOING_CIPHERTEXT_SIZE);
    BOOST_CHECK_EQUAL(a.vchOutgoingCiphertext[0], 1);
    BOOST_CHECK(std::count(a.vchOutgoingCiphertext.begin(), a.vchOutgoingCiphertext.end(), 0) ==
                (long)INNOVA_PRIVACY_VNEXT_OUTGOING_CIPHERTEXT_SIZE - 1);
    PrivacyVNextDigest expected;
    BOOST_REQUIRE(Commit(3 * COIN, a.r, expected));
    BOOST_CHECK(expected == a.commitment);
    CCNPayoutOutput none;
    bool fLocal = false;
    std::string error;
    BOOST_CHECK(!DeriveCNPayoutOutput(p.capsule, p.winner.descriptor, uint256(11), 500, uint256(1), 0, none,
                                      fLocal, error));
    BOOST_CHECK(!fLocal);

    // The copied ciphertext opens only the template, never the reward output.
    PrivacyVNextEncryptedNote note;
    note.genesis = TestCNGenesis();
    note.leafO = a.owner;
    note.leafC = a.commitment;
    note.noteEphemeral = a.noteEphemeral;
    note.tweakEphemeral = a.tweakEphemeral;
    const uint256 q = CNPayoutTemplateContext(p.capsule);
    std::memcpy(note.inputContext.data(), q.begin(), 32);
    note.vchCiphertext = a.vchRecipientCiphertext;
    PrivacyVNextScannedNote scanned;
    BOOST_CHECK(!ScanPrivacyVNextNote(PRIVACY_VNEXT_SCAN_FULL, p.capsule.nNetwork, 0, note,
                                      p.keys.viewSecret, p.keys.spendSecret, scanned, error));
}

BOOST_AUTO_TEST_CASE(successive_rewards_spend_independently_with_derived_secrets)
{
    LOCK(cs_main);
    Payout p;
    MakePayout(0x24, p);
    std::string error;
    // Open the template once: x0 and y.
    PrivacyVNextEncryptedNote templ;
    templ.genesis = TestCNGenesis();
    templ.leafO = p.capsule.owner;
    BOOST_REQUIRE(Commit(1, TestCNScalar(1, 0), templ.leafC));
    templ.noteEphemeral = p.capsule.noteEphemeral;
    templ.tweakEphemeral = p.capsule.tweakEphemeral;
    const uint256 q = CNPayoutTemplateContext(p.capsule);
    std::memcpy(templ.inputContext.data(), q.begin(), 32);
    templ.vchCiphertext = p.capsule.vchCiphertext;
    PrivacyVNextScannedNote opened;
    BOOST_REQUIRE_MESSAGE(ScanPrivacyVNextNote(PRIVACY_VNEXT_SCAN_FULL, p.capsule.nNetwork, 0, templ,
                                               p.keys.viewSecret, p.keys.spendSecret, opened, error), error);
    BOOST_CHECK_EQUAL(opened.nAmount, 1U);

    const int64_t nReward = 5 * COIN;
    std::vector<PrivacyVNextOutputLeaf> leaves;
    std::vector<CCNPayoutOutput> rewards(2);
    for (int i = 0; i < 2; ++i)
    {
        const CTransaction coinbase = TestCoinbase(600 + i, 4 * COIN);
        BOOST_REQUIRE(Derive(p, uint256(40 + i), 600 + i, coinbase, nReward, rewards[i]));
        std::vector<unsigned char> payload;
        PrivacyVNextStateEffects effects;
        BOOST_REQUIRE_MESSAGE(BuildPayout(coinbase, std::vector<PrivacyVNextPrefixOutput>(1, AsPrefix(rewards[i])),
                                          payload, effects, error), error);
        BOOST_REQUIRE_EQUAL(effects.outputLeaves.size(), 1U);
        BOOST_CHECK(effects.outputLeaves[0].owner == rewards[i].owner);
        BOOST_CHECK_EQUAL(effects.nTransparentValueBalance, nReward);
        leaves.push_back(effects.outputLeaves[0]);
    }
    BOOST_CHECK(leaves[0].nullifierBase != leaves[1].nullifierBase);

    CTxDB txdb;
    PrivacyVNextEpochSeed seed;
    BOOST_REQUIRE(LoadPrivacyVNextEpochSeed(seed, error));
    std::vector<unsigned char> treeState = seed.vchTreeState;
    BOOST_REQUIRE(TrimPrivacyVNextTreeStore(txdb, 0, treeState, error));
    BOOST_REQUIRE(GrowPrivacyVNextTreeStore(txdb, leaves, treeState, error));
    std::vector<unsigned char> vchRoot;
    uint64_t nTreeSize = 0;
    BOOST_REQUIRE(DecodePrivacyVNextTreeState(treeState, vchRoot, nTreeSize, error));
    PrivacyVNextDigest root;
    std::memcpy(root.data(), &vchRoot[0], 32);
    std::vector<uint64_t> targets;
    targets.push_back(0);
    targets.push_back(1);
    std::vector<unsigned char> paths;
    BOOST_REQUIRE(ReadPrivacyVNextTreePaths(txdb, nTreeSize, treeState, targets, paths, error));
    std::vector<PrivacyVNextMembershipWitness> witnesses;
    PrivacyVNextDigest treeRoot;
    BOOST_REQUIRE(BuildPrivacyVNextWitnessesFromPaths(treeState, targets, paths, witnesses, treeRoot, error));

    std::vector<PrivacyVNextDigest> keyImages;
    for (int i = 0; i < 2; ++i)
    {
        std::vector<unsigned char> sum;
        BOOST_REQUIRE(Ed25519ScalarAdd(std::vector<unsigned char>(opened.spendSecret.begin(), opened.spendSecret.end()),
                                       std::vector<unsigned char>(rewards[i].s.begin(), rewards[i].s.end()), sum));
        std::vector<PrivacyVNextSpendNote> spends(1);
        std::memcpy(spends[0].spendSecret.data(), &sum[0], 32);
        spends[0].y = opened.y;
        spends[0].mask = rewards[i].r;
        spends[0].nAmount = (uint64_t)nReward;
        spends[0].leaf = leaves[i];
        spends[0].vchWitnessRecord = witnesses[i].vchRecord;
        std::vector<PrivacyVNextNewOutput> outputs(1);
        outputs[0].recipient.nNetwork = PrivacyVNextLocalNetworkId();
        outputs[0].recipient.spendPublic = p.keys.spendPublic;
        outputs[0].recipient.viewPublic = p.keys.viewPublic;
        outputs[0].nAmount = (uint64_t)nReward - 1000;
        std::vector<unsigned char> payload;
        BOOST_REQUIRE_MESSAGE(BuildPrivacyVNextTransferPayload(
            PrivacyVNextLocalNetworkId(), iv5::WALLET_DEFAULT_DISCLOSURE_MASK, TestCNGenesis(),
            p.keys.outgoingViewSecret, root, nTreeSize, TestCNScalar(9, 9), 1000, spends, outputs,
            payload, error), error);
        PrivacyVNextStateEffects effects;
        BOOST_REQUIRE(ExtractPrivacyVNextPayloadEffects(SHIELDED_TX_VERSION_DSP, payload, effects).IsValid());
        BOOST_REQUIRE_EQUAL(effects.keyImages.size(), 1U);
        keyImages.push_back(effects.keyImages[0]);

        // The template's secret alone does not spend the reward.
        spends[0].spendSecret = opened.spendSecret;
        BOOST_CHECK(!BuildPrivacyVNextTransferPayload(
            PrivacyVNextLocalNetworkId(), iv5::WALLET_DEFAULT_DISCLOSURE_MASK, TestCNGenesis(),
            p.keys.outgoingViewSecret, root, nTreeSize, TestCNScalar(9, 9), 1000, spends, outputs,
            payload, error));
    }
    BOOST_CHECK(keyImages[0] != keyImages[1]);
    BOOST_REQUIRE_MESSAGE(TrimPrivacyVNextTreeStore(txdb, 0, seed.vchTreeState, error), error);
}

BOOST_AUTO_TEST_CASE(payment_check_accepts_only_the_exact_payout)
{
    CNForkGuard fork(0);
    Payout p;
    MakePayout(0x25, p);
    PrivacyVNextDerivedKeys producer;
    std::string error;
    BOOST_REQUIRE(DerivePrivacyVNextKeys(TestCNScalar(0x61, 0x61), TestCNGenesis(), 0,
                                         PrivacyVNextLocalNetworkId(), 0, producer, error));
    const int nHeight = 700;
    const uint256 parent(77);
    const int64_t c = 6 * COIN, fee = COIN / 3;
    const CTransaction coinbase = TestCoinbase(nHeight, 20 * COIN);
    CCNPayoutOutput cn;
    BOOST_REQUIRE(Derive(p, parent, nHeight, coinbase, c, cn));

    std::vector<unsigned char> payload;
    PrivacyVNextStateEffects effects;
    bool fLocal = false;
    std::vector<PrivacyVNextPrefixOutput> outputs(1, AsPrefix(cn));
    BOOST_REQUIRE_MESSAGE(BuildPayout(coinbase, outputs, payload, effects, error), error);
    CTransaction tx = coinbase;
    tx.privacyVNext.vchPayload = payload;
    BOOST_CHECK_MESSAGE(CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c, 0, fLocal, error), error);
    BOOST_CHECK_MESSAGE(CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c, fee, fLocal, error), error);
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c + 1, 0, fLocal, error));
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c - 1, 0, fLocal, error));
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, uint256(78), nHeight, c, 0, fLocal, error));
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight + 1, c, 0, fLocal, error));
    BOOST_CHECK(!fLocal);

    // Another capsule's reward, even with the right amount.
    Payout q;
    MakePayout(0x26, q);
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, q.winner, parent, nHeight, c, 0, fLocal, error));

    // The transparent side changed after proving: the binding, and so the leaf, moves.
    CTransaction moved = tx;
    moved.vout[0].nValue -= 1;
    BOOST_CHECK(!CheckCNCapsulePayment(moved, effects, p.winner, parent, nHeight, c, 0, fLocal, error));

    // A valid proof over a different mask, so only the semantic rule rejects it.
    PrivacyVNextPrefixOutput remasked = AsPrefix(cn);
    remasked.mask = TestCNScalar(0x33, 0x33);
    BOOST_REQUIRE(Commit(c, remasked.mask, remasked.commitment));
    BOOST_REQUIRE_MESSAGE(BuildPayout(coinbase, std::vector<PrivacyVNextPrefixOutput>(1, remasked), payload,
                                      effects, error), error);
    tx.privacyVNext.vchPayload = payload;
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c, 0, fLocal, error));

    // CN plus a fee note claiming every IV5 fee.
    PrivacyVNextPrefixOutput feeOut, feeLow, feeExtra;
    BOOST_REQUIRE_MESSAGE(FeeOutput(coinbase, producer, fee, 1, feeOut, error), error);
    outputs.assign(1, AsPrefix(cn));
    outputs.push_back(feeOut);
    BOOST_REQUIRE_MESSAGE(BuildPayout(coinbase, outputs, payload, effects, error), error);
    tx.privacyVNext.vchPayload = payload;
    BOOST_CHECK_MESSAGE(CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c, fee, fLocal, error), error);
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c, fee + 1, fLocal, error));
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c, 0, fLocal, error));

    // Partial fee claim.
    BOOST_REQUIRE(FeeOutput(coinbase, producer, fee - 1, 1, feeLow, error));
    outputs[1] = feeLow;
    BOOST_REQUIRE(BuildPayout(coinbase, outputs, payload, effects, error));
    tx.privacyVNext.vchPayload = payload;
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c, fee, fLocal, error));

    // Swapped order: the CN output must be index 0.
    std::vector<PrivacyVNextPrefixOutput> swapped;
    BOOST_REQUIRE(FeeOutput(coinbase, producer, fee, 0, feeOut, error));
    swapped.push_back(feeOut);
    swapped.push_back(AsPrefix(cn));
    BOOST_REQUIRE(BuildPayout(coinbase, swapped, payload, effects, error));
    tx.privacyVNext.vchPayload = payload;
    BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c, fee, fLocal, error));

    // A third output is never part of the shape.
    BOOST_REQUIRE(FeeOutput(coinbase, producer, fee, 1, feeOut, error));
    BOOST_REQUIRE(FeeOutput(coinbase, producer, 1, 2, feeExtra, error));
    feeExtra.mask = TestCNScalar(0x71, 2);
    BOOST_REQUIRE(Commit(1, feeExtra.mask, feeExtra.commitment));
    outputs.assign(1, AsPrefix(cn));
    outputs.push_back(feeOut);
    outputs.push_back(feeExtra);
    if (BuildPayout(coinbase, outputs, payload, effects, error))
    {
        tx.privacyVNext.vchPayload = payload;
        BOOST_CHECK(!CheckCNCapsulePayment(tx, effects, p.winner, parent, nHeight, c, fee, fLocal, error));
    }

    // No payload at all, or a transparent substitute.
    CTransaction transparent = coinbase;
    transparent.nVersion = CTransaction::CURRENT_VERSION;
    transparent.vout.push_back(CTxOut(c, CScript() << OP_TRUE));
    BOOST_CHECK(!CheckCNCapsulePayment(transparent, PrivacyVNextStateEffects(), p.winner, parent, nHeight, c, 0,
                                       fLocal, error));
}

BOOST_AUTO_TEST_CASE(projection_matches_the_fixed_payload_sizes)
{
    Payout p;
    MakePayout(0x27, p);
    std::string error;
    const CTransaction coinbase = TestCoinbase(800, COIN);
    CCNPayoutOutput cn;
    BOOST_REQUIRE(Derive(p, uint256(5), 800, coinbase, COIN / 2, cn));
    std::vector<unsigned char> payload;
    PrivacyVNextStateEffects effects;
    BOOST_REQUIRE(BuildPayout(coinbase, std::vector<PrivacyVNextPrefixOutput>(1, AsPrefix(cn)), payload, effects,
                              error));
    BOOST_CHECK_EQUAL(payload.size(), CNCoinbasePayloadSize(1));
    std::vector<CPrivacyVNextOutputRecord> records;
    BOOST_REQUIRE(ProjectPrivacyVNextCoinbasePrefix(payload, records));
    BOOST_REQUIRE_EQUAL(records.size(), 1U);
    BOOST_CHECK(records[0].owner == cn.owner && records[0].mask == cn.r && records[0].nAmount == cn.nAmount);
    std::vector<unsigned char> truncated(payload.begin(), payload.begin() + 200);
    BOOST_CHECK(!ProjectPrivacyVNextCoinbasePrefix(truncated, records));
    std::vector<unsigned char> otherMask = payload;
    otherMask[5] = iv5::DISCLOSURE_MASK;
    BOOST_CHECK(!ProjectPrivacyVNextCoinbasePrefix(otherMask, records));
}

BOOST_AUTO_TEST_SUITE_END()
