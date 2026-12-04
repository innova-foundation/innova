#include <boost/test/unit_test.hpp>
#include <boost/thread.hpp>
#include <boost/thread/barrier.hpp>

#include "../cn_payee.h"
#include "../collateralnodeconfig.h"
#include "../dandelion.h"
#include "../subsidy.h"
#include "../txdb.h"
#include "../hash.h"
#include "../hooks.h"
#include "../init.h"
#include "../wallet.h"
#include "../privacy_vnext_ffi.h"
#include "../privacy_vnext/iv5_protocol.h"
#include "cn_capsule_test_util.h"

#include <memory>
#include <cstdlib>
#include <fstream>
#include <limits>

BOOST_AUTO_TEST_SUITE(cn_payee_tests)

namespace {
struct Heights
{
    bool reg = fRegTest, test = fTestNet;
    int height = nRegtestCNPayeeHeight;
    Heights() { fRegTest = true; fTestNet = false; nRegtestCNPayeeHeight = 200; }
    ~Heights() { fRegTest = reg; fTestNet = test; nRegtestCNPayeeHeight = height; }
};

CScript Payee(unsigned int n) { return GetScriptForDestination(CKeyID(uint160(n))); }

struct Node
{
    CKey collateralKey, nodeKey;
    CTransaction collateral;
    Node(unsigned int n)
    {
        collateralKey.MakeNewKey(true);
        nodeKey.MakeNewKey(true);
        collateral.vin.push_back(CTxIn(COutPoint(uint256(n), 0)));
        collateral.vout.push_back(CTxOut(25000 * COIN, Script()));
    }
    CScript Script() const { return GetScriptForDestination(collateralKey.GetPubKey().GetID()); }
    COutPoint Point() const { return COutPoint(collateral.GetHash(), 0); }
    CTransaction Funding(uint64_t sequence = 1) const
    {
        CTransaction tx;
        tx.vin.push_back(CTxIn(COutPoint(collateral.GetHash(), (unsigned int)sequence)));
        return tx;
    }
    CCNRegistration Record(const CTransaction& tx, uint64_t sequence) const
    {
        CCNRegistration record;
        record.collateral = Point();
        record.pubkey = nodeKey.GetPubKey();
        record.inputsHash = CNRegistrationInputsHash(tx);
        record.sequence = sequence;
        BOOST_REQUIRE(collateralKey.SignCompact(CNRegistrationHash(record), record.signature));
        return record;
    }
    CCNRegistration Record(uint64_t sequence = 1) const { return Record(Funding(sequence), sequence); }
    CTransaction Registration(uint64_t sequence = 1) const
    {
        CTransaction tx = Funding(sequence);
        tx.vout.push_back(CTxOut(0, CNRegistrationScript(Record(tx, sequence))));
        return tx;
    }
};

struct Chain
{
    std::vector<std::unique_ptr<CBlockIndex> > blocks;
    unsigned int tag;
    Chain() { static unsigned int next = 900000; tag = next; next += 100000; }
    ~Chain()
    {
        for (auto it = blocks.rbegin(); it != blocks.rend(); ++it)
        {
            BlockIndexLeavesErase(it->get());
            mapBlockIndex.erase((*it)->GetBlockHash());
        }
    }
    CBlockIndex* Add(CBlockIndex* prev, const CTransaction* diskTx = NULL)
    {
        CBlock block;
        block.hashPrevBlock = prev ? prev->GetBlockHash() : uint256();
        block.nTime = 1400000000;
        block.nNonce = tag + blocks.size();
        unsigned int file = 0, position = 0;
        if (diskTx)
        {
            block.vtx.push_back(*diskTx);
            block.hashMerkleRoot = block.BuildMerkleTree();
            block.nBits = bnProofOfWorkLimit.GetCompact();
            CBigNum target;
            target.SetCompact(block.nBits);
            while (block.GetPoWHash() > target.getuint256()) ++block.nNonce;
            BOOST_REQUIRE(block.WriteToDisk(file, position));
        }
        const uint256 hash = block.GetHash();
        std::unique_ptr<CBlockIndex> p(new CBlockIndex(file, position, block));
        p->pprev = prev;
        p->nHeight = prev ? prev->nHeight + 1 : 0;
        const auto inserted = mapBlockIndex.insert(std::make_pair(hash, p.get()));
        BOOST_REQUIRE(inserted.second);
        p->phashBlock = &inserted.first->first;
        p->BuildSkip();
        BlockIndexLeavesInsert(p.get());
        blocks.push_back(std::move(p));
        return blocks.back().get();
    }
};

struct RegistrationRelayGuard
{
    CWallet wallet;
    CWallet* savedWallet = pwalletMain;
    CCNPayeeState savedState;
    TxDBReadStatus savedStatus;
    bool savedDandelion = dandelionState.IsEnabled();
    CTransaction funding, registration;

    RegistrationRelayGuard()
    {
        CTxDB db;
        savedStatus = db.ReadCNPayeeState(savedState);
        BOOST_REQUIRE(savedStatus != TXDB_READ_ERROR);
        if (!hooks) hooks = InitHook();
        pwalletMain = &wallet;
        dandelionState.SetEnabled(true);
    }
    ~RegistrationRelayGuard()
    {
        mempool.remove(registration);
        mempool.remove(funding);
        dandelionState.RemoveTransaction(registration.GetHash());
        dandelionState.SetEnabled(savedDandelion);
        pwalletMain = savedWallet;
        CTxDB db;
        if (savedStatus == TXDB_READ_FOUND) db.WriteCNPayeeState(savedState);
        else db.EraseCNPayeeState();
    }
};
}

BOOST_AUTO_TEST_CASE(pending_registration_retry_uses_dandelion)
{
    Heights heights;
    RegistrationRelayGuard guard;
    LOCK2(cs_main, guard.wallet.cs_wallet);
    Node node(19);
    BOOST_REQUIRE(guard.wallet.AddKeyPubKey(node.collateralKey, node.collateralKey.GetPubKey()));

    CCNPayeeState state;
    state.hashTip = pindexBest->GetBlockHash();
    ApplyCNPayeeTx(state, node.collateral, 0);
    CTxDB db;
    BOOST_REQUIRE(db.WriteCNPayeeState(state));

    guard.funding.vin.push_back(CTxIn(COutPoint(node.collateral.GetHash(), 1)));
    guard.funding.vout.push_back(CTxOut(2 * COIN, node.Script()));
    guard.registration.vin.push_back(CTxIn(COutPoint(guard.funding.GetHash(), 0)));
    guard.registration.vout.push_back(CTxOut(0, CNRegistrationScript(node.Record(guard.registration, 1))));
    guard.registration.vout.push_back(CTxOut(COIN, node.Script()));
    BOOST_REQUIRE(SignSignature(guard.wallet, guard.funding, guard.registration, 0));
    BOOST_REQUIRE(CheckCNRegistrationTx(state, guard.registration));
    const uint256 hash = guard.registration.GetHash();
    guard.wallet.mapWallet[hash] = CWalletTx(&guard.wallet, guard.registration);
    {
        LOCK(mempool.cs);
        mempool.addUnchecked(guard.funding.GetHash(), guard.funding);
    }
    BOOST_REQUIRE(!mempool.exists(hash));
    CDandelionTxState relayState;
    BOOST_REQUIRE(!dandelionState.GetTxState(hash, relayState));

    RetryCNRegistrations();

    BOOST_CHECK(mempool.exists(hash));
    // Normal relay records the transaction even when no stem peer is available.
    BOOST_CHECK(dandelionState.GetTxState(hash, relayState));
    BOOST_CHECK_EQUAL(guard.wallet.mapWallet.size(), 1U);
}

BOOST_AUTO_TEST_CASE(network_activation_and_legacy_boundary)
{
    Heights heights;
    fRegTest = false;
    BOOST_CHECK_EQUAL(FORK_HEIGHT_CN_PAYEE, 9438240);
    BOOST_CHECK_EQUAL(FORK_HEIGHT_MERGESET, 8547840);
    BOOST_CHECK(!IsCNPayeeActiveAtHeight(9438239));
    BOOST_CHECK(IsCNPayeeActiveAtHeight(9438240));
    CTransaction empty;
    BOOST_CHECK(CheckCNPayeePayment(9438239, empty, Payee(1), COIN, {}));
    fTestNet = true;
    BOOST_CHECK_EQUAL(FORK_HEIGHT_CN_PAYEE, PRIVACY_VNEXT_HEIGHT_UNSET);
    BOOST_CHECK(!IsCNPayeeActiveAtHeight(PRIVACY_VNEXT_HEIGHT_UNSET));
    fRegTest = true;
    BOOST_CHECK_EQUAL(FORK_HEIGHT_CN_PAYEE, 200);
    BOOST_CHECK(!IsCNPayeeActiveAtHeight(199));
    BOOST_CHECK(IsCNPayeeActiveAtHeight(200));
}

BOOST_AUTO_TEST_CASE(independent_derivations_and_score_agree)
{
    CCNPayeeState first, second;
    first.hashTip = second.hashTip = uint256(123);
    std::vector<Node> nodes;
    std::vector<CTransaction> registrations;
    for (unsigned int i = 1; i <= 9; ++i)
    {
        nodes.emplace_back(i);
        registrations.push_back(nodes.back().Registration());
        BOOST_REQUIRE(ApplyCNPayeeTx(first, nodes.back().collateral, 10));
        BOOST_REQUIRE(ApplyCNPayeeTx(first, registrations.back(), 20));
    }
    for (int i = 8; i >= 0; --i)
    {
        BOOST_REQUIRE(ApplyCNPayeeTx(second, nodes[i].collateral, 10));
        BOOST_REQUIRE(ApplyCNPayeeTx(second, registrations[i], 20));
    }
    CScript a, b, expected;
    BOOST_REQUIRE(SelectCNPayee(first, 120, uint256(456), a));
    BOOST_REQUIRE(SelectCNPayee(second, 120, uint256(456), b));
    BOOST_CHECK(a == b);
    uint256 best = ~uint256(0);
    for (const auto& coin : second.coins)
    {
        CHashWriter writer(SER_GETHASH, 0);
        writer << uint256(456) << coin.first;
        const uint256 score = writer.GetHash();
        if (score < best) { best = score; expected = coin.second.script; }
    }
    BOOST_CHECK(a == expected);
}

BOOST_AUTO_TEST_CASE(registration_and_both_confirmation_depths_are_required)
{
    Node node(1);
    CCNPayeeState state;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.collateral, 50));
    CScript payee;
    BOOST_CHECK(!SelectCNPayee(state, 1000, uint256(456), payee));
    BOOST_CHECK(CheckCNRegistrationTx(state, node.Registration()));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.Registration(), 70));
    BOOST_CHECK(!SelectCNPayee(state, 149, uint256(456), payee));
    BOOST_CHECK(!SelectCNPayee(state, 169, uint256(456), payee));
    BOOST_REQUIRE(SelectCNPayee(state, 170, uint256(456), payee));
    BOOST_CHECK(payee == node.Script());
    state.coins[node.Point()].height = 80;
    BOOST_CHECK(!SelectCNPayee(state, 179, uint256(456), payee));
    BOOST_CHECK(SelectCNPayee(state, 180, uint256(456), payee));
}

BOOST_AUTO_TEST_CASE(forgery_wrong_amount_and_malformed_records_are_refused)
{
    Node node(2), attacker(3);
    CCNPayeeState state;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.collateral, 10));
    CCNRegistration record = node.Record(), decoded;
    BOOST_CHECK(DecodeCNRegistration(CNRegistrationScript(record), decoded) == CN_REG_VALID);
    BOOST_CHECK(VerifyCNRegistration(decoded, node.Script(), node.Funding()));
    BOOST_CHECK(!VerifyCNRegistration(decoded, attacker.Script(), node.Funding()));
    record.pubkey = attacker.nodeKey.GetPubKey();
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), node.Funding()));
    CTransaction forged = node.Registration();
    forged.vout[0].scriptPubKey = CNRegistrationScript(record);
    BOOST_CHECK(!CheckCNRegistrationTx(state, forged));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, forged, 20));
    CScript payee;
    BOOST_CHECK(!SelectCNPayee(state, 1000, uint256(456), payee));
    record = node.Record();
    record.collateral.n++;
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), node.Funding()));
    record = node.Record();
    record.version++;
    BOOST_CHECK(DecodeCNRegistration(CNRegistrationScript(record), decoded) == CN_REG_INVALID);
    BOOST_CHECK(DecodeCNRegistration(CNRegistrationScript(node.Record()) << OP_0, decoded) == CN_REG_INVALID);
    record = node.Record();
    record.signature.resize(64);
    BOOST_CHECK(DecodeCNRegistration(CNRegistrationScript(record), decoded) == CN_REG_INVALID);
    CDataStream shortKey(SER_NETWORK, 0);
    record = node.Record();
    shortKey << uint32_t(0x524e4349) << record.version << record.collateral
             << std::vector<unsigned char>(1, 2) << record.inputsHash << record.sequence << record.signature;
    BOOST_CHECK(DecodeCNRegistration(CScript() << OP_RETURN <<
        std::vector<unsigned char>(shortKey.begin(), shortKey.end()), decoded) == CN_REG_INVALID);
    Node small(4);
    small.collateral.vout[0].nValue--;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, small.collateral, 10));
    BOOST_CHECK(!CheckCNRegistrationTx(state, small.Registration()));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, small.Registration(), 20));
    BOOST_CHECK(!SelectCNPayee(state, 1000, uint256(456), payee));
}

BOOST_AUTO_TEST_CASE(latest_valid_registration_wins_and_spend_removes_eligibility)
{
    Node node(5), replacement(6);
    CCNPayeeState state;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.collateral, 10));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.Registration(), 20));
    CScript payee;
    BOOST_REQUIRE(SelectCNPayee(state, 120, uint256(456), payee));
    node.nodeKey = replacement.nodeKey;
    BOOST_REQUIRE(CheckCNRegistrationTx(state, node.Registration(2)));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.Registration(2), 121));
    BOOST_CHECK(state.coins[node.Point()].pubkey == replacement.nodeKey.GetPubKey());
    BOOST_CHECK(!SelectCNPayee(state, 220, uint256(456), payee));
    BOOST_CHECK(SelectCNPayee(state, 221, uint256(456), payee));
    CCNRegistration forged = node.Record(3);
    BOOST_REQUIRE(replacement.collateralKey.SignCompact(CNRegistrationHash(forged), forged.signature));
    CTransaction invalid = node.Registration(3);
    invalid.vout[0].scriptPubKey = CNRegistrationScript(forged);
    BOOST_REQUIRE(ApplyCNPayeeTx(state, invalid, 222));
    BOOST_CHECK_EQUAL(state.coins[node.Point()].registrationHeight, 121);
    CTransaction spend;
    spend.vin.push_back(CTxIn(node.Point()));
    spend.vout.push_back(CTxOut(COIN, Payee(2)));
    spend.vout.push_back(CTxOut(0, CNRegistrationScript(node.Record())));
    BOOST_CHECK(!CheckCNRegistrationTx(state, spend));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, spend, 223));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.Registration(), 224));
    BOOST_CHECK(state.coins.empty());
    BOOST_CHECK(!SelectCNPayee(state, 1000, uint256(456), payee));
    BOOST_CHECK(payee.empty());
}

BOOST_AUTO_TEST_CASE(replayed_payload_does_not_reset_confirmation_depth)
{
    Node node(10);
    CCNPayeeState state;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.collateral, 10));
    const CTransaction registration = node.Registration();
    BOOST_REQUIRE(CheckCNRegistrationTx(state, registration));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, registration, 20));
    const CNPayeeCoins saved = state.coins;
    BOOST_CHECK_EQUAL(state.coins[node.Point()].sequence, 1U);
    BOOST_CHECK(!CheckCNRegistrationTx(state, registration));
    CCNPayeeUndo undo;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, registration, 119, &undo));
    BOOST_CHECK(state.coins == saved);
    BOOST_CHECK(undo.previous.empty());
    CScript payee;
    BOOST_REQUIRE(SelectCNPayee(state, 120, uint256(456), payee));
    BOOST_CHECK(payee == node.Script());
}

BOOST_AUTO_TEST_CASE(copied_payload_with_foreign_funding_is_refused)
{
    Node node(11), attacker(12);
    CCNPayeeState state;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.collateral, 10));
    CTransaction registration = node.Registration();
    CCNRegistration record;
    BOOST_REQUIRE(DecodeCNRegistration(registration.vout[0].scriptPubKey, record) == CN_REG_VALID);
    CTransaction copied = registration;
    copied.vin = attacker.Funding().vin;
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), copied));
    BOOST_CHECK(!CheckCNRegistrationTx(state, copied));
    const CNPayeeCoins unregistered = state.coins;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, copied, 19));
    BOOST_CHECK(state.coins == unregistered);
    BOOST_REQUIRE(CheckCNRegistrationTx(state, registration));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, registration, 20));
    const CNPayeeCoins confirmed = state.coins;
    BOOST_CHECK(!CheckCNRegistrationTx(state, copied));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, copied, 120));
    BOOST_CHECK(state.coins == confirmed);

    // Rebinding needs the collateral owner's signature.
    record.inputsHash = CNRegistrationInputsHash(copied);
    copied.vout[0].scriptPubKey = CNRegistrationScript(record);
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), copied));
    record.sequence = 2;
    BOOST_REQUIRE(attacker.collateralKey.SignCompact(CNRegistrationHash(record), record.signature));
    copied.vout[0].scriptPubKey = CNRegistrationScript(record);
    BOOST_CHECK(!CheckCNRegistrationTx(state, copied));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, copied, 121));
    BOOST_CHECK(state.coins == confirmed);
}

BOOST_AUTO_TEST_CASE(stale_sequence_with_new_funding_cannot_replace_the_active_key)
{
    Node node(13), replacement(14);
    const CKey originalKey = node.nodeKey;
    CCNPayeeState state;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.collateral, 10));
    const CTransaction original = node.Registration();
    BOOST_REQUIRE(ApplyCNPayeeTx(state, original, 20));
    node.nodeKey = replacement.nodeKey;
    const CTransaction current = node.Registration(3);
    BOOST_REQUIRE(CheckCNRegistrationTx(state, current));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, current, 30));
    const CNPayeeCoins saved = state.coins;
    BOOST_CHECK_EQUAL(state.coins[node.Point()].sequence, 3U);

    node.nodeKey = originalKey;
    for (uint64_t sequence : {uint64_t(1), uint64_t(2), uint64_t(3)})
    {
        CTransaction stale = node.Funding(4);
        const CCNRegistration record = node.Record(stale, sequence);
        stale.vout.push_back(CTxOut(0, CNRegistrationScript(record)));
        BOOST_REQUIRE(VerifyCNRegistration(record, node.Script(), stale));
        BOOST_CHECK(!CheckCNRegistrationTx(state, stale));
        CCNPayeeUndo undo;
        BOOST_REQUIRE(ApplyCNPayeeTx(state, stale, 130, &undo));
        BOOST_CHECK(state.coins == saved);
        BOOST_CHECK(undo.previous.empty());
    }
    BOOST_CHECK(!CheckCNRegistrationTx(state, original));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, original, 131));
    BOOST_CHECK(state.coins == saved);
    const CTransaction next = node.Registration(4);
    BOOST_REQUIRE(CheckCNRegistrationTx(state, next));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, next, 132));
    BOOST_CHECK_EQUAL(state.coins[node.Point()].sequence, 4U);
    BOOST_CHECK_EQUAL(state.coins[node.Point()].registrationHeight, 132);
    BOOST_CHECK(state.coins[node.Point()].pubkey == originalKey.GetPubKey());
}

BOOST_AUTO_TEST_CASE(sequence_survives_serialization_without_wrapping)
{
    Node node(15);
    CCNPayeeState state;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.collateral, 10));
    CTransaction tx = node.Funding();
    const CCNRegistration record = node.Record(tx, std::numeric_limits<uint64_t>::max());
    tx.vout.push_back(CTxOut(0, CNRegistrationScript(record)));
    BOOST_REQUIRE(CheckCNRegistrationTx(state, tx));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, tx, 20));
    CDataStream bytes(SER_DISK, 0);
    bytes << state;
    CCNPayeeState restored;
    bytes >> restored;
    BOOST_CHECK(restored.coins == state.coins);
    BOOST_CHECK(!CheckCNRegistrationTx(restored, tx));
    const CTransaction wrapped = node.Registration();
    BOOST_CHECK(!CheckCNRegistrationTx(restored, wrapped));
    BOOST_REQUIRE(ApplyCNPayeeTx(restored, wrapped, 120));
    BOOST_CHECK(restored.coins == state.coins);
}

BOOST_AUTO_TEST_CASE(input_commitment_and_sequence_are_signed)
{
    Node node(16);
    CTransaction tx = node.Funding();
    tx.vin.push_back(CTxIn(COutPoint(uint256(999), 7)));
    CCNRegistration record = node.Record(tx, 1);
    BOOST_REQUIRE(VerifyCNRegistration(record, node.Script(), tx));
    CTransaction changed = tx;
    changed.vin[0].prevout.n++;
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), changed));
    changed = tx;
    std::swap(changed.vin[0], changed.vin[1]);
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), changed));
    changed = tx;
    changed.vin.pop_back();
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), changed));
    changed.vin.clear();
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), changed));
    record.sequence++;
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), tx));

    record = node.Record(tx, 0);
    CCNRegistration decoded;
    BOOST_CHECK(!VerifyCNRegistration(record, node.Script(), tx));
    BOOST_CHECK(DecodeCNRegistration(CNRegistrationScript(record), decoded) == CN_REG_INVALID);
    CDataStream legacy(SER_NETWORK, 0);
    record = node.Record(tx, 1);
    legacy << uint32_t(0x524e4349) << uint8_t(1) << record.collateral << record.pubkey << record.signature;
    BOOST_CHECK(DecodeCNRegistration(CScript() << OP_RETURN <<
        std::vector<unsigned char>(legacy.begin(), legacy.end()), decoded) == CN_REG_INVALID);
}

BOOST_AUTO_TEST_CASE(repeated_sequence_in_one_transaction_is_refused)
{
    Node node(17);
    CCNPayeeState state;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.collateral, 10));
    CTransaction tx = node.Registration();
    tx.vout.push_back(tx.vout[0]);
    BOOST_CHECK(!CheckCNRegistrationTx(state, tx));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, tx, 20));
    BOOST_CHECK_EQUAL(state.coins[node.Point()].sequence, 1U);
    BOOST_CHECK_EQUAL(state.coins[node.Point()].registrationHeight, 20);
    BOOST_CHECK(!CheckCNRegistrationTx(state, tx));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, tx, 120));
    BOOST_CHECK_EQUAL(state.coins[node.Point()].registrationHeight, 20);
}

BOOST_AUTO_TEST_CASE(wrong_missing_and_reused_payments_are_refused)
{
    Heights heights;
    CTransaction reward;
    reward.vout.push_back(CTxOut(2 * COIN, Payee(1)));
    BOOST_CHECK(CheckCNPayeePayment(200, reward, Payee(1), 2 * COIN, {}));
    BOOST_CHECK(!CheckCNPayeePayment(200, reward, Payee(2), 2 * COIN, {}));
    BOOST_CHECK(!CheckCNPayeePayment(200, reward, Payee(1), COIN, {}));
    BOOST_CHECK(!CheckCNPayeePayment(200, reward, Payee(1), 2 * COIN, reward.vout));
    reward.vout.clear();
    BOOST_CHECK(!CheckCNPayeePayment(200, reward, Payee(1), 2 * COIN, {}));
    BOOST_CHECK(CheckCNPayeePayment(199, reward, Payee(1), 2 * COIN, {}));
}

BOOST_AUTO_TEST_CASE(no_cn_falls_back_to_producer_without_changing_split)
{
    Heights heights;
    CCNPayeeState state;
    CScript payee;
    BOOST_CHECK(!SelectCNPayee(state, 199, uint256(456), payee));
    CTransaction reward;
    reward.vout.push_back(CTxOut(COIN, Payee(5)));
    BOOST_CHECK(CheckCNPayeePayment(200, reward, payee, COIN, {}));
    const auto paid = CBlockSubsidySplit::ForBlock(200, COIN, 10, CollateralnodeShare::Paid);
    const auto fallback = CBlockSubsidySplit::ForBlock(200, COIN, 10, CollateralnodeShare::None);
    BOOST_CHECK_EQUAL(paid.Producer() + paid.Collateralnode(), fallback.Producer());
    BOOST_CHECK_EQUAL(paid.FinalityReserve(), fallback.FinalityReserve());
}

BOOST_AUTO_TEST_CASE(registration_state_and_undo_survive_reopening)
{
    LOCK(cs_main);
    Chain chain;
    CBlockIndex* parent = chain.Add(NULL);
    CBlockIndex* child = chain.Add(parent);
    Node node(7), other(8);
    CCNPayeeState state, saved;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.collateral, 0));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.Registration(), 0));
    CCNShieldedPayee shielded;
    shielded.height = 0;
    shielded.descriptor = uint256(3);
    shielded.capsule.assign(CN_PAYOUT_CAPSULE_BYTES, 3);
    state.shielded[uint256(456)] = shielded;
    state.hashTip = parent->GetBlockHash();
    saved = state;
    CCNPayeeUndo undo;
    undo.previousShielded[uint256(456)] = shielded;
    undo.previousShielded[uint256(789)] = CCNShieldedPayee();
    state.shielded.erase(uint256(456));
    state.shielded[uint256(789)] = shielded;
    node.nodeKey = other.nodeKey;
    BOOST_REQUIRE(ApplyCNPayeeTx(state, node.Registration(2), 1, &undo));
    CTransaction spend;
    spend.vin.push_back(CTxIn(node.Point()));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, spend, 1, &undo));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, other.collateral, 1, &undo));
    BOOST_REQUIRE(ApplyCNPayeeTx(state, other.Registration(), 1, &undo));
    state.hashTip = child->GetBlockHash();
    CTxDB db;
    CCNPayeeState old;
    const TxDBReadStatus oldStatus = db.ReadCNPayeeState(old);
    BOOST_REQUIRE(oldStatus != TXDB_READ_ERROR);
    BOOST_REQUIRE(db.TxnBegin());
    BOOST_REQUIRE(db.WriteCNPayeeState(state));
    BOOST_REQUIRE(db.WriteCNPayeeUndo(state.hashTip, undo));
    BOOST_REQUIRE(db.TxnCommit(true));
    db.Close();
    CTxDB reopened;
    CCNPayeeState persisted;
    BOOST_REQUIRE(reopened.ReadCNPayeeState(persisted) == TXDB_READ_FOUND);
    BOOST_CHECK(persisted.coins == state.coins);
    CCNPayeeState below;
    BOOST_CHECK(!LoadCNPayeeStateBelowTip(reopened, child, parent, below, 0));
    BOOST_REQUIRE(LoadCNPayeeStateBelowTip(reopened, child, parent, below, 32));
    BOOST_CHECK(below.hashTip == saved.hashTip);
    BOOST_CHECK(below.coins == saved.coins);
    BOOST_CHECK(below.shielded == saved.shielded);
    BOOST_REQUIRE(reopened.TxnBegin());
    BOOST_REQUIRE(UndoCNPayeeState(reopened, child));
    CCNPayeeState restored;
    BOOST_REQUIRE(reopened.ReadCNPayeeState(restored) == TXDB_READ_FOUND);
    BOOST_CHECK(restored.hashTip == saved.hashTip);
    BOOST_CHECK(restored.coins == saved.coins);
    BOOST_CHECK(restored.shielded == saved.shielded);
    BOOST_CHECK_EQUAL(restored.coins[node.Point()].sequence, 1U);
    BOOST_CHECK(!CheckCNRegistrationTx(restored, node.Registration()));
    BOOST_CHECK(CheckCNRegistrationTx(restored, node.Registration(2)));
    BOOST_REQUIRE(reopened.TxnAbort());
    BOOST_REQUIRE(reopened.EraseCNPayeeUndo(state.hashTip));
    if (oldStatus == TXDB_READ_FOUND) BOOST_REQUIRE(reopened.WriteCNPayeeState(old));
    else BOOST_REQUIRE(reopened.EraseCNPayeeState());
}

BOOST_AUTO_TEST_CASE(configuration_snapshot_survives_edits)
{
    CCollateralnodeConfig config;
    config.add("first", "127.0.0.1:14539", "key", "hash", "0");
    const auto& snapshot = config.getEntries();
    config.add("second", "127.0.0.2:14539", "other-key", "other-hash", "1");
    BOOST_REQUIRE_EQUAL(snapshot.size(), 1U);
    BOOST_CHECK_EQUAL(snapshot[0].getAlias(), "first");
    config.clear();
    BOOST_CHECK(config.getEntries().empty());
    BOOST_REQUIRE_EQUAL(snapshot.size(), 1U);
    BOOST_CHECK_EQUAL(snapshot[0].getPrivKey(), "key");
    BOOST_CHECK_EQUAL(snapshot[0].getTxHash(), "hash");
    BOOST_CHECK_EQUAL(snapshot[0].getOutputIndex(), "0");
}

BOOST_AUTO_TEST_CASE(configuration_snapshots_during_concurrent_edits)
{
    CCollateralnodeConfig config;
    boost::barrier start(2);
    bool valid = true;
    boost::thread reader([&]() {
        start.wait();
        for (unsigned int i = 0; i < 1000; ++i)
        {
            const auto& snapshot = config.getEntries();
            if (snapshot.size() > 1) valid = false;
            for (const auto& entry : snapshot)
                if (entry.getAlias() != "node" || entry.getPrivKey() != "key" ||
                    entry.getTxHash() != "hash" || entry.getOutputIndex() != "0") valid = false;
        }
    });
    start.wait();
    for (unsigned int i = 0; i < 1000; ++i)
    {
        config.clear();
        config.add("node", "127.0.0.1:14539", "key", "hash", "0");
    }
    reader.join();
    BOOST_CHECK(valid);
}

BOOST_AUTO_TEST_CASE(startup_registration_requires_only_a_configured_fork)
{
    Heights heights;
    fRegTest = false;
    fTestNet = false;
    BOOST_CHECK(GetCNRegistrationPolicy() == CN_REGISTRATION_REQUIRED);
    fTestNet = true;
    BOOST_CHECK(GetCNRegistrationPolicy() == CN_REGISTRATION_UNUSED);
    fRegTest = true;
    BOOST_CHECK(GetCNRegistrationPolicy() == CN_REGISTRATION_REQUIRED);
    nRegtestCNPayeeHeight = PRIVACY_VNEXT_HEIGHT_UNSET;
    BOOST_CHECK(GetCNRegistrationPolicy() == CN_REGISTRATION_UNUSED);
}

BOOST_AUTO_TEST_CASE(pre_fork_records_age_without_enforcing_old_payments)
{
    Heights heights;
    Node node(18);
    CCNPayeeState state;
    ApplyCNPayeeTx(state, node.collateral, 50);
    CTransaction invalid = node.Registration();
    CCNRegistration record = node.Record();
    record.signature.back() ^= 1;
    invalid.vout[0].scriptPubKey = CNRegistrationScript(record);
    ApplyCNPayeeTx(state, invalid, 60);
    BOOST_CHECK_EQUAL(state.coins[node.Point()].registrationHeight, -1);
    ApplyCNPayeeTx(state, node.Registration(), 70);
    CScript payee;
    BOOST_REQUIRE(SelectCNPayee(state, 199, uint256(456), payee));
    BOOST_CHECK(payee == node.Script());
    CTransaction reward;
    BOOST_CHECK(CheckCNPayeePayment(199, reward, payee, COIN, {}));
    BOOST_CHECK(!CheckCNPayeePayment(200, reward, payee, COIN, {}));
    reward.vout.push_back(CTxOut(COIN, payee));
    BOOST_CHECK(CheckCNPayeePayment(200, reward, payee, COIN, {}));
}

BOOST_AUTO_TEST_CASE(icns_v1_codec_is_canonical_and_legacy_is_inert)
{
    const uint256 context = CNShieldedRegistrationContext(CKeyID(uint160(1)));
    BOOST_CHECK_EQUAL(HexStr(context.begin(), context.end()),
                      "49434e5301000100000000000000000000000000000000000000000000000000");
    CKeyID key;
    BOOST_REQUIRE(DecodeCNShieldedRegistrationContext(context, key));
    BOOST_CHECK(key == CKeyID(uint160(1)));
    for (size_t offset : {size_t(0), size_t(4), size_t(5), size_t(26), size_t(31)})
    {
        uint256 bad = context;
        bad.begin()[offset] ^= 1;
        BOOST_CHECK(!DecodeCNShieldedRegistrationContext(bad, key));
    }
    BOOST_CHECK(!DecodeCNShieldedRegistrationContext(uint256(12345), key));
}

BOOST_AUTO_TEST_CASE(shielded_insert_spend_order_and_union_depth)
{
    Heights heights;
    nRegtestCNPayeeHeight = 20;
    CCNPayeeState state;
    state.hashTip = uint256(123);
    PrivacyVNextDigest image;
    image.fill(0x43);
    const uint256 key(std::vector<unsigned char>(image.begin(), image.end()));
    std::vector<unsigned char> capsule;
    PrivacyVNextDerivedKeys keys;
    std::string error;
    BOOST_REQUIRE_MESSAGE(MakeTestCNCapsule(key, 0x44, CN_PAYOUT_KIND_ATTESTED, capsule, keys, error), error);
    const uint256 context = CNPayoutDescriptor(capsule);
    CCNPayoutPublication publication;
    publication.height = 10;
    publication.txid = uint256(10);
    publication.capsule = capsule;
    state.publications[context] = publication;
    PrivacyVNextStateEffects attest, spend;
    const uint256 tagged = CNPayoutAttestationContext(context);
    std::copy(tagged.begin(), tagged.end(), attest.registrationContext.begin());
    attest.attestationKeyImages.push_back(image);
    spend.keyImages.push_back(image);
    CCNPayeeUndo undo;
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(state, attest, 20, &undo));
    BOOST_REQUIRE_EQUAL(state.shielded.size(), 1U);
    BOOST_CHECK_EQUAL(state.shielded[key].height, 20);
    BOOST_CHECK(state.shielded[key].descriptor == context);
    BOOST_CHECK_EQUAL(undo.previousShielded[key].height, -1);
    CScript payee;
    uint256 winnerKey;
    BOOST_CHECK(!SelectCNPayee(state, 119, uint256(456), payee));
    BOOST_REQUIRE(SelectCNPayee(state, 120, uint256(456), payee, &winnerKey));
    BOOST_CHECK(payee.empty());
    BOOST_CHECK(winnerKey == key);

    CCNPayeeCoin visible;
    visible.height = visible.registrationHeight = 20;
    visible.script = Payee(1);
    const COutPoint point(uint256(5), 7);
    state.coins[point] = visible;
    CHashWriter visibleScore(SER_GETHASH, 0), shieldedScore(SER_GETHASH, 0);
    visibleScore << uint256(456) << point;
    const uint256 v = visibleScore.GetHash();
    shieldedScore << uint256(456);
    shieldedScore.write("ICNS", 4);
    shieldedScore << key;
    const bool shieldedWins = shieldedScore.GetHash() < v;
    CCNPayeeSelection winner;
    BOOST_REQUIRE(SelectCNPayee(state, 120, uint256(456), winner));
    BOOST_CHECK(winner.kind == (shieldedWins ? CN_PAYEE_CAPSULE : CN_PAYEE_TRANSPARENT));
    BOOST_CHECK(winner.script == (shieldedWins ? CScript() : Payee(1)));
    BOOST_CHECK(winner.id == (shieldedWins ? key : CNPayoutVisibleId(point)));

    // Accepted merged transactions precede own transactions.
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(state, spend, 21, &undo));
    BOOST_CHECK(state.shielded.empty());
    BOOST_CHECK_EQUAL(undo.previousShielded[key].height, -1);
    PrivacyVNextStateEffects legacy = attest;
    const uint256 v1 = CNShieldedRegistrationContext(CKeyID(uint160(2)));
    std::copy(v1.begin(), v1.end(), legacy.registrationContext.begin());
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(state, legacy, 21));
    BOOST_CHECK(state.shielded.empty());
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(state, attest, 22));
    const CNShieldedPayees saved = state.shielded;
    CCNPayeeUndo spendUndo;
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(state, spend, 23, &spendUndo));
    BOOST_CHECK_EQUAL(spendUndo.previousShielded[key].height, 22);
    CDataStream bytes(SER_DISK, 0);
    bytes << saved << spendUndo;
    CNShieldedPayees restored;
    CCNPayeeUndo restoredUndo;
    bytes >> restored >> restoredUndo;
    BOOST_CHECK(restored == saved);
    BOOST_CHECK(restoredUndo.previousShielded == spendUndo.previousShielded);
}

BOOST_AUTO_TEST_CASE(capsule_attestation_context_is_tagged_and_needs_live_publication)
{
    Heights heights;
    nRegtestCNPayeeHeight = 100;
    PrivacyVNextDigest image;
    image.fill(0x51);
    const uint256 key(std::vector<unsigned char>(image.begin(), image.end()));
    std::vector<unsigned char> capsule;
    PrivacyVNextDerivedKeys keys;
    std::string error;
    BOOST_REQUIRE(MakeTestCNCapsule(key, 0x52, CN_PAYOUT_KIND_ATTESTED, capsule, keys, error));
    const uint256 descriptor = CNPayoutDescriptor(capsule);
    const uint256 tagged = CNPayoutAttestationContext(descriptor);
    BOOST_CHECK(IsCNPayoutAttestationContext(tagged));
    BOOST_CHECK(!IsCNPayoutAttestationContext(descriptor) || descriptor == tagged);
    BOOST_CHECK(std::equal(tagged.begin() + 4, tagged.end(), descriptor.begin() + 4));

    PrivacyVNextStateEffects effects;
    std::copy(tagged.begin(), tagged.end(), effects.registrationContext.begin());
    effects.attestationKeyImages.push_back(image);
    CCNPayoutPublication publication;
    publication.txid = uint256(7);
    publication.capsule = capsule;
    bool fLocal = false;

    // Unindexed: refused and registers nothing.
    CCNPayeeState none;
    BOOST_CHECK(!CheckCNPayoutAttestation(none, effects, 200, fLocal, error));
    BOOST_CHECK(!fLocal);
    BOOST_CHECK_EQUAL(error, "CN payout capsule publication is not indexed");
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(none, effects, 200));
    BOOST_CHECK(none.shielded.empty());

    // Same block: indexed at the attestation's own height is not live.
    CCNPayeeState same;
    publication.height = 200;
    same.publications[descriptor] = publication;
    BOOST_CHECK(!CheckCNPayoutAttestation(same, effects, 200, fLocal, error));
    BOOST_CHECK_EQUAL(error, "CN payout capsule publication is not live");
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(same, effects, 200));
    BOOST_CHECK(same.shielded.empty());

    // Tagged and live in the predecessor state: accepted and registered.
    CCNPayeeState live;
    publication.height = 150;
    live.publications[descriptor] = publication;
    BOOST_CHECK(CheckCNPayoutAttestation(live, effects, 200, fLocal, error));
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(live, effects, 200));
    BOOST_REQUIRE_EQUAL(live.shielded.size(), 1U);
    BOOST_CHECK(live.shielded[key].descriptor == descriptor);

    // Neighbouring descriptors in the map do not match the tagged context.
    CCNPayeeState crowded;
    crowded.publications[descriptor] = publication;
    uint256 below = descriptor, above = descriptor;
    below.begin()[4] ^= 1;
    above.begin()[31] ^= 0x80;
    crowded.publications[below] = publication;
    crowded.publications[above] = publication;
    uint256 found;
    BOOST_CHECK(FindCNPayoutPublicationByContext(crowded, tagged, 200, NULL, &found) != NULL);
    BOOST_CHECK(found == descriptor);

    // Two live publications sharing bytes 4..31 name no single capsule.
    uint256 twin = descriptor, twinLow = descriptor;
    twin.begin()[0] ^= 1;
    twinLow.begin()[3] ^= 0x80;
    CCNPayeeState twins = crowded;
    twins.publications[twin] = publication;
    bool fTwinKnown = false;
    BOOST_CHECK(FindCNPayoutPublicationByContext(twins, tagged, 200, &fTwinKnown, NULL) == NULL);
    BOOST_CHECK(fTwinKnown);
    BOOST_CHECK(!CheckCNPayoutAttestation(twins, effects, 200, fLocal, error));
    BOOST_CHECK_EQUAL(error, "CN payout capsule context names more than one live publication");
    // A matching neighbour that is not live leaves the live one as the single match.
    CCNPayeeState stale = crowded;
    CCNPayoutPublication late = publication;
    late.height = 200;
    stale.publications[twin] = late;
    stale.publications[twinLow] = late;
    found = uint256();
    BOOST_CHECK(FindCNPayoutPublicationByContext(stale, tagged, 200, NULL, &found) != NULL);
    BOOST_CHECK(found == descriptor);

    // Ordinary attestations are unaffected, including the bare descriptor.
    PrivacyVNextStateEffects ordinary = effects;
    ordinary.registrationContext.fill(0x33);
    BOOST_CHECK(CheckCNPayoutAttestation(none, ordinary, 200, fLocal, error));
    BOOST_CHECK(CheckCNPayoutAttestation(live, ordinary, 200, fLocal, error));
    PrivacyVNextStateEffects bare = effects;
    std::copy(descriptor.begin(), descriptor.end(), bare.registrationContext.begin());
    BOOST_CHECK(CheckCNPayoutAttestation(none, bare, 200, fLocal, error));
    CCNPayeeState bareState;
    bareState.publications[descriptor] = publication;
    BOOST_CHECK(CheckCNPayoutAttestation(bareState, bare, 200, fLocal, error));
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(bareState, bare, 200));
    BOOST_CHECK(bareState.shielded.empty());

    // Below F nothing is judged or registered.
    BOOST_CHECK(CheckCNPayoutAttestation(none, effects, 99, fLocal, error));
    BOOST_CHECK(CheckCNPayoutAttestation(same, effects, 99, fLocal, error));
    CCNPayeeState early;
    publication.height = 50;
    early.publications[descriptor] = publication;
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(early, effects, 99));
    BOOST_CHECK(early.shielded.empty());
}

BOOST_AUTO_TEST_CASE(payee_seed_lags_parent_and_clamps_to_genesis)
{
    Chain chain;
    CBlockIndex* tip = chain.Add(NULL);
    BOOST_CHECK(GetCNPayeeSeed(NULL) == 0);
    for (int height = 0; height <= 180; ++height)
    {
        if (height) tip = chain.Add(tip);
        const int seedHeight = std::max(0, height - CN_PAYEE_SEED_LAG);
        BOOST_CHECK(GetCNPayeeSeed(tip) == chain.blocks[seedHeight]->GetBlockHash());
    }
    CBlockIndex* sibling = chain.Add(tip->pprev);
    BOOST_CHECK(GetCNPayeeSeed(sibling) == GetCNPayeeSeed(tip));
}

BOOST_AUTO_TEST_CASE(shielded_wins_against_visible_with_lagged_seed)
{
    CCNPayeeState state;
    state.hashTip = uint256(123);
    CCNPayeeCoin visible;
    visible.height = visible.registrationHeight = 20;
    visible.script = Payee(1);
    state.coins[COutPoint(uint256(5), 7)] = visible;
    CCNShieldedPayee shielded;
    shielded.height = 20;
    shielded.descriptor = uint256(2);
    shielded.capsule.assign(CN_PAYOUT_CAPSULE_BYTES, 2);
    state.shielded[uint256(3)] = shielded;
    CCNPayeeSelection winner;
    BOOST_REQUIRE(SelectCNPayee(state, 120, uint256(456), winner));
    BOOST_CHECK(winner.kind == CN_PAYEE_CAPSULE);
    BOOST_CHECK(winner.id == uint256(3));
    BOOST_CHECK(winner.descriptor == uint256(2));
    BOOST_CHECK(winner.script.empty());
    state.hashTip = uint256(999);
    BOOST_REQUIRE(SelectCNPayee(state, 120, uint256(456), winner));
    BOOST_CHECK(winner.id == uint256(3));
}

BOOST_AUTO_TEST_CASE(shielded_activation_and_payload_failure_contract)
{
    Heights heights;
    nRegtestCNPayeeHeight = 100;
    PrivacyVNextDigest image;
    image.fill(0x45);
    const uint256 key(std::vector<unsigned char>(image.begin(), image.end()));
    std::vector<unsigned char> capsule;
    PrivacyVNextDerivedKeys keys;
    std::string error;
    BOOST_REQUIRE(MakeTestCNCapsule(key, 0x46, CN_PAYOUT_KIND_ATTESTED, capsule, keys, error));
    const uint256 context = CNPayoutDescriptor(capsule);
    PrivacyVNextStateEffects effects;
    const uint256 tagged = CNPayoutAttestationContext(context);
    std::copy(tagged.begin(), tagged.end(), effects.registrationContext.begin());
    effects.attestationKeyImages.push_back(image);
    CCNPayeeState state;
    CCNPayoutPublication publication;
    publication.height = 50;
    publication.capsule = capsule;
    state.publications[context] = publication;
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(state, effects, 99));
    BOOST_CHECK(state.shielded.empty());
    BOOST_REQUIRE(ApplyCNPayeeShieldedEffects(state, effects, 100));
    BOOST_CHECK_EQUAL(state.shielded.size(), 1U);
    // The binding refuses a capsule naming another key image only from F.
    std::vector<unsigned char> foreign;
    PrivacyVNextDerivedKeys foreignKeys;
    BOOST_REQUIRE(MakeTestCNCapsule(uint256(0x47), 0x47, CN_PAYOUT_KIND_ATTESTED, foreign,
                                    foreignKeys, error));
    const uint256 foreignContext = CNPayoutDescriptor(foreign);
    CCNPayeeState bound;
    publication.capsule = foreign;
    bound.publications[foreignContext] = publication;
    PrivacyVNextStateEffects mismatched = effects;
    const uint256 foreignTagged = CNPayoutAttestationContext(foreignContext);
    std::copy(foreignTagged.begin(), foreignTagged.end(), mismatched.registrationContext.begin());
    bool fLocal = false;
    BOOST_CHECK(CheckCNPayoutAttestation(bound, mismatched, 99, fLocal, error));
    BOOST_CHECK(!CheckCNPayoutAttestation(bound, mismatched, 100, fLocal, error));
    BOOST_CHECK(!fLocal);
    BOOST_CHECK(!CheckCNPayoutAttestation(bound, effects, 100, fLocal, error));
    BOOST_CHECK_EQUAL(error, "CN payout capsule publication is not indexed");
    CTransaction broken;
    broken.nVersion = SHIELDED_TX_VERSION_DSP;
    broken.privacyVNext.vchPayload.assign(9, 0);
    // Historical transparent outputs carried by IV5 keep their original treatment.
    broken.vout.push_back(CTxOut(25000 * COIN, Payee(4)));
    BOOST_CHECK(ApplyCNPayeeTx(state, broken, 99));
    BOOST_CHECK_EQUAL(state.coins.size(), 1U);
    CCNPayeeUndo undo;
    const CNShieldedPayees saved = state.shielded;
    BOOST_CHECK(!ApplyCNPayeeTx(state, broken, 100, &undo));
    BOOST_CHECK(state.shielded == saved);
    BOOST_CHECK(undo.previousShielded.empty());
}

BOOST_AUTO_TEST_CASE(replay_decode_failure_aborts_load)
{
    LOCK(cs_main);
    Heights heights;
    nRegtestCNPayeeHeight = 0;
    Chain chain;
    CTransaction broken;
    broken.nVersion = SHIELDED_TX_VERSION_DSP;
    broken.privacyVNext.vchPayload.assign(9, 0);
    CBlockIndex* tip = chain.Add(NULL, &broken);
    CTxDB db;
    CCNPayeeState saved, result;
    const TxDBReadStatus status = db.ReadCNPayeeState(saved);
    BOOST_REQUIRE(status != TXDB_READ_ERROR);
    BOOST_REQUIRE(db.EraseCNPayeeState());
    BOOST_CHECK(!LoadCNPayeeState(db, tip, result));
    BOOST_CHECK(result.hashTip == 0);
    if (status == TXDB_READ_FOUND) BOOST_REQUIRE(db.WriteCNPayeeState(saved));
}

BOOST_AUTO_TEST_CASE(pre_fork_read_only_cache_can_seed_writable_replay)
{
    LOCK(cs_main);
    Heights heights;
    Chain chain;
    Node node(90);
    CBlockIndex* root = chain.Add(NULL);
    CBlockIndex* first = chain.Add(root, &node.collateral);
    const CTransaction registration = node.Registration();
    CBlockIndex* second = chain.Add(first, &registration);
    CTxDB db;
    CCNPayeeState saved, initial, result;
    const TxDBReadStatus status = db.ReadCNPayeeState(saved);
    BOOST_REQUIRE(status != TXDB_READ_ERROR);
    initial.hashTip = root->GetBlockHash();
    BOOST_REQUIRE(db.WriteCNPayeeState(initial));
    {
        CTxDB readOnly("r");
        BOOST_REQUIRE(LoadCNPayeeState(readOnly, first, result));
    }
    BOOST_REQUIRE(db.EraseCNPayeeState());
    // The root has no body; replay can succeed only by extending the cached base.
    BOOST_REQUIRE(LoadCNPayeeState(db, second, result));
    BOOST_CHECK(result.hashTip == second->GetBlockHash());
    BOOST_CHECK_EQUAL(result.coins[node.Point()].registrationHeight, 2);
    if (status == TXDB_READ_FOUND) BOOST_REQUIRE(db.WriteCNPayeeState(saved));
}

BOOST_AUTO_TEST_CASE(replay_records_detect_interior_skip_and_mergeset_holes)
{
    LOCK(cs_main);
    Heights heights;
    struct MergeHeight
    {
        int saved = nRegtestMergesetHeight;
        ~MergeHeight() { nRegtestMergesetHeight = saved; }
    } mergeHeight;
    nRegtestMergesetHeight = FORK_HEIGHT_DAG;
    nRegtestCNPayeeHeight = FORK_HEIGHT_DAG + 100;
    Chain chain;
    CBlockIndex* tip = chain.Add(NULL);
    struct RawDB : CTxDB { using CTxDB::Erase; } db;
    BOOST_REQUIRE(db.TxnBegin());
    CTransaction tx;
    tx.vin.push_back(CTxIn(COutPoint(uint256(9090), 0)));
    tx.vout.push_back(CTxOut(COIN, Payee(1)));
    std::string error;
    for (int h = 1; h <= FORK_HEIGHT_DAG + 2; ++h)
    {
        tx.nTime++;
        tip = chain.Add(tip, &tx);
        if (h < FORK_HEIGHT_DAG) continue;
        CBlock block;
        BOOST_REQUIRE(block.ReadFromDisk(tip));
        BOOST_REQUIRE(db.WriteDAGSkippedTxs(block, {}, error));
        BOOST_REQUIRE(db.WriteMergesetAccept(tip->GetBlockHash(), CMergesetAcceptRecord()));
    }
    struct Best
    {
        CBlockIndex* saved = pindexBest;
        ~Best() { pindexBest = saved; }
    } best;
    pindexBest = tip;
    BOOST_REQUIRE(db.WriteHashBestChain(tip->GetBlockHash()));
    BOOST_REQUIRE(db.WriteDAGActiveSetBest(tip->GetBlockHash()));
    BOOST_REQUIRE(!IsCNPayeeActiveAtHeight(tip->nHeight));
    BOOST_REQUIRE(ValidateCNPayeeReplayRecords(db, tip, error));
    CBlockIndex* interior = tip->pprev;
    BOOST_REQUIRE(db.EraseMergesetAccept(interior->GetBlockHash()));
    BOOST_CHECK(!ValidateCNPayeeReplayRecords(db, tip, error));
    BOOST_CHECK(error.find("mergeset record") != std::string::npos);
    BOOST_REQUIRE(db.WriteMergesetAccept(interior->GetBlockHash(), CMergesetAcceptRecord()));
    BOOST_REQUIRE(db.Erase(std::make_pair(std::string("dagactiveset"), interior->GetBlockHash())));
    BOOST_CHECK(!ValidateCNPayeeReplayRecords(db, tip, error));
    BOOST_CHECK(error.find("skip record") != std::string::npos);
    BOOST_REQUIRE(db.TxnAbort());
}

namespace {
// Random block trees with on-disk bodies and DAG records, for state rebase checks.
struct ReplayTree
{
    struct RawDB : CTxDB { using CTxDB::Erase; };
    Heights heights;
    int savedMerge = nRegtestMergesetHeight;
    Chain chain;
    std::vector<std::unique_ptr<Node> > nodes;
    std::map<const CBlockIndex*, CTransaction> body;
    CCNPayeeState savedState;
    TxDBReadStatus savedStatus;
    unsigned int nextInput = 0;
    ReplayTree(unsigned int nNodes)
    {
        nRegtestCNPayeeHeight = 0;
        nRegtestMergesetHeight = FORK_HEIGHT_DAG;
        for (unsigned int i = 0; i < nNodes; ++i) nodes.emplace_back(new Node(7000 + i));
        CTxDB db;
        savedStatus = db.ReadCNPayeeState(savedState);
        BOOST_REQUIRE(savedStatus != TXDB_READ_ERROR);
        ResetCNPayeeStateCache();
    }
    ~ReplayTree()
    {
        RawDB db;
        for (const auto& b : chain.blocks)
        {
            const uint256 hash = b->GetBlockHash();
            db.EraseCNPayeeUndo(hash);
            db.EraseMergesetAccept(hash);
            db.Erase(std::make_pair(std::string("dagactiveset"), hash));
        }
        if (savedStatus == TXDB_READ_FOUND) db.WriteCNPayeeState(savedState);
        else db.EraseCNPayeeState();
        ResetCNPayeeStateCache();
        nRegtestMergesetHeight = savedMerge;
    }
    CTransaction RandomTx(unsigned int r)
    {
        const Node& node = *nodes[(r >> 3) % nodes.size()];
        switch (r % 5)
        {
        case 0: return node.collateral;
        case 1: return node.Registration(1 + (r >> 8) % 3);
        case 2: { CTransaction spend; spend.vin.push_back(CTxIn(node.Point())); spend.nTime = ++nextInput; return spend; }
        default:
        {
            CTransaction tx;
            tx.vin.push_back(CTxIn(COutPoint(uint256(500000 + ++nextInput), 0)));
            tx.vout.push_back(CTxOut(COIN, Payee(r % 97)));
            return tx;
        }
        }
    }
    CBlockIndex* Add(CBlockIndex* prev, unsigned int r)
    {
        const CTransaction tx = RandomTx(r);
        CBlockIndex* p = chain.Add(prev, &tx);
        body[p] = tx;
        if (p->nHeight >= FORK_HEIGHT_DAG)
        {
            CTxDB db;
            CBlock block;
            std::string error;
            BOOST_REQUIRE(block.ReadFromDisk(p));
            BOOST_REQUIRE(db.WriteDAGSkippedTxs(block, {}, error));
            BOOST_REQUIRE(db.WriteMergesetAccept(p->GetBlockHash(), CMergesetAcceptRecord()));
        }
        return p;
    }
    // Independent reference: every block applied from genesis.
    CCNPayeeState Reference(const CBlockIndex* tip)
    {
        std::vector<const CBlockIndex*> path;
        for (const CBlockIndex* p = tip; p; p = p->pprev) path.push_back(p);
        CCNPayeeState state;
        for (auto it = path.rbegin(); it != path.rend(); ++it)
        {
            BOOST_REQUIRE(ApplyCNPayeeTx(state, body[*it], (*it)->nHeight));
            FinishCNPayeeBlock(state, (*it)->nHeight);
        }
        state.hashTip = tip->GetBlockHash();
        return state;
    }
    // Persists the state at tip as ConnectBlock leaves it, undo backfilled along its chain.
    void Persist(const CBlockIndex* tip)
    {
        CTxDB db;
        BOOST_REQUIRE(db.EraseCNPayeeState());
        ResetCNPayeeStateCache();
        CCNPayeeState state;
        BOOST_REQUIRE(LoadCNPayeeState(db, tip, state));
        BOOST_REQUIRE(db.WriteCNPayeeState(state));
        ResetCNPayeeStateCache();
    }
};

bool SameCNPayeeState(const CCNPayeeState& a, const CCNPayeeState& b)
{
    return a.hashTip == b.hashTip && a.coins == b.coins && a.shielded == b.shielded &&
           a.publications == b.publications;
}
}

BOOST_AUTO_TEST_CASE(rebased_state_matches_full_replay_on_random_reorgs)
{
    LOCK(cs_main);
    for (unsigned int round = 0; round < 6; ++round)
    {
        ReplayTree tree(5);
        unsigned int seed = 0x9e3779b9u * (round + 1);
        auto next = [&]() { seed = seed * 1664525u + 1013904223u; return seed >> 4; };
        std::vector<CBlockIndex*> all;
        CBlockIndex* tip = NULL;
        for (int h = 0; h < 400; ++h) { tip = tree.Add(tip, next()); all.push_back(tip); }
        for (int b = 0; b < 8; ++b)
        {
            CBlockIndex* fork = all[300 + next() % 100];
            const int length = 1 + next() % 50;
            for (int i = 0; i < length; ++i) { fork = tree.Add(fork, next()); all.push_back(fork); }
        }
        for (int trial = 0; trial < 12; ++trial)
        {
            const CBlockIndex* from = all[300 + next() % (all.size() - 300)];
            const CBlockIndex* parent = all[300 + next() % (all.size() - 300)];
            tree.Persist(from);
            CTxDB readOnly("r");
            CCNPayeeState rebased;
            // A replay budget below the parent's height: a replay from genesis cannot succeed.
            const bool ok = LoadCNPayeeState(readOnly, parent, rebased, 200);
            BOOST_REQUIRE_MESSAGE(ok, "round " << round << " trial " << trial);
            BOOST_CHECK(SameCNPayeeState(rebased, tree.Reference(parent)));
            ResetCNPayeeStateCache();
            CTxDB writable;
            BOOST_REQUIRE(LoadCNPayeeState(writable, parent, rebased, 200));
            BOOST_CHECK(SameCNPayeeState(rebased, tree.Reference(parent)));
            ResetCNPayeeStateCache();
        }
    }
}

BOOST_AUTO_TEST_CASE(rebase_is_bounded_by_reorg_depth)
{
    LOCK(cs_main);
    ReplayTree tree(4);
    unsigned int seed = 77;
    auto next = [&]() { seed = seed * 1664525u + 1013904223u; return seed >> 4; };
    std::vector<CBlockIndex*> trunk;
    CBlockIndex* tip = NULL;
    for (int h = 0; h < 3200; ++h) { tip = tree.Add(tip, next()); trunk.push_back(tip); }
    CBlockIndex* sibling = tree.Add(tip->pprev, next());
    CBlockIndex* deep = trunk[1500];
    for (int i = 0; i < MAX_REORG_DEPTH + 10; ++i) deep = tree.Add(deep, next());
    tree.Persist(tip);

    CTxDB readOnly("r");
    CCNPayeeState state;
    int64_t start = GetTimeMicros();
    BOOST_REQUIRE(LoadCNPayeeState(readOnly, sibling, state, MAX_REORG_DEPTH));
    const int64_t nRebase = GetTimeMicros() - start;
    BOOST_CHECK(SameCNPayeeState(state, tree.Reference(sibling)));
    ResetCNPayeeStateCache();
    start = GetTimeMicros();
    BOOST_REQUIRE(LoadCNPayeeState(readOnly, tip->pprev, state, MAX_REORG_DEPTH));
    const int64_t nBelow = GetTimeMicros() - start;
    BOOST_CHECK(SameCNPayeeState(state, tree.Reference(tip->pprev)));
    ResetCNPayeeStateCache();

    // A fork deeper than the reorg bound is refused without walking the chain.
    start = GetTimeMicros();
    BOOST_CHECK(!LoadCNPayeeState(readOnly, deep, state, MAX_REORG_DEPTH));
    const int64_t nDeep = GetTimeMicros() - start;
    ResetCNPayeeStateCache();

    // Full replay from genesis for scale.
    CTxDB db;
    BOOST_REQUIRE(db.EraseCNPayeeState());
    start = GetTimeMicros();
    BOOST_REQUIRE(LoadCNPayeeState(readOnly, sibling, state));
    const int64_t nFull = GetTimeMicros() - start;
    BOOST_CHECK(SameCNPayeeState(state, tree.Reference(sibling)));
    BOOST_TEST_MESSAGE("CN payee rebase " << nRebase << "us, below tip " << nBelow << "us, deep refusal "
                       << nDeep << "us, full replay " << nFull << "us");
    printf("CN payee rebase %" PRId64 "us, below tip %" PRId64 "us, deep refusal %" PRId64 "us, full replay %" PRId64 "us\n",
           nRebase, nBelow, nDeep, nFull);
    BOOST_CHECK(nRebase * 10 < nFull);
    BOOST_CHECK(nBelow * 10 < nFull);
}

BOOST_AUTO_TEST_CASE(mempool_rebase_bounds_the_undo_leg)
{
    LOCK(cs_main);
    ReplayTree tree(4);
    unsigned int seed = 91;
    auto next = [&]() { seed = seed * 1664525u + 1013904223u; return seed >> 4; };
    std::vector<CBlockIndex*> trunk;
    CBlockIndex* tip = NULL;
    for (int h = 0; h < 400; ++h) { tip = tree.Add(tip, next()); trunk.push_back(tip); }
    tree.Persist(tip);

    CTxDB readOnly("r");
    CCNPayeeState state;
    const int nTop = (int)trunk.size() - 1;
    BOOST_REQUIRE(LoadCNPayeeState(readOnly, trunk[nTop - CN_PAYEE_MEMPOOL_MAX_REPLAY], state,
                                   CN_PAYEE_MEMPOOL_MAX_REPLAY));
    BOOST_CHECK(SameCNPayeeState(state, tree.Reference(trunk[nTop - CN_PAYEE_MEMPOOL_MAX_REPLAY])));
    ResetCNPayeeStateCache();
    BOOST_CHECK(!LoadCNPayeeState(readOnly, trunk[nTop - CN_PAYEE_MEMPOOL_MAX_REPLAY - 1], state,
                                  CN_PAYEE_MEMPOOL_MAX_REPLAY));
    ResetCNPayeeStateCache();
    BOOST_REQUIRE(LoadCNPayeeState(readOnly, trunk[nTop - CN_PAYEE_MEMPOOL_MAX_REPLAY - 1], state,
                                   MAX_REORG_DEPTH));
    ResetCNPayeeStateCache();
}

// File fixture used by the two-node regtest conflict case.
BOOST_AUTO_TEST_CASE(cn_conflict_block_fixture)
{
    const char* input = std::getenv("CN_CONFLICT_BLOCK_INPUT");
    if (!input) return;
    const char* spendInput = std::getenv("CN_CONFLICT_SPEND_INPUT");
    const char* output = std::getenv("CN_CONFLICT_BLOCK_OUTPUT");
    BOOST_REQUIRE(spendInput && output);
    std::string blockHex, spendHex;
    std::ifstream blockFile(input), spendFile(spendInput);
    BOOST_REQUIRE(bool(blockFile >> blockHex));
    BOOST_REQUIRE(bool(spendFile >> spendHex));
    CDataStream blockBytes(ParseHex(blockHex), SER_NETWORK, PROTOCOL_VERSION);
    CDataStream spendBytes(ParseHex(spendHex), SER_NETWORK, PROTOCOL_VERSION);
    CBlock block;
    CTransaction spend;
    blockBytes >> block;
    spendBytes >> spend;
    BOOST_REQUIRE(blockBytes.empty() && spendBytes.empty());
    BOOST_REQUIRE(!block.vtx.empty() && block.vtx[0].IsCoinBase());
    BOOST_REQUIRE(spend.IsPrivacyVNext());
    if (std::getenv("CN_CONFLICT_SPEND_FIRST")) block.vtx.insert(block.vtx.begin() + 1, spend);
    else block.vtx.push_back(spend);
    block.hashMerkleRoot = block.BuildMerkleTree();
    CBigNum target;
    target.SetCompact(block.nBits);
    unsigned int hashes = 0;
    while (block.GetPoWHash() > target.getuint256() && ++hashes < 2000000U) ++block.nNonce;
    BOOST_REQUIRE(block.GetPoWHash() <= target.getuint256());
    CDataStream bytes(SER_NETWORK, PROTOCOL_VERSION);
    bytes << block;
    std::ofstream out(output);
    out << HexStr(bytes.begin(), bytes.end()) << "\n";
    BOOST_REQUIRE(out.good());
}

BOOST_AUTO_TEST_SUITE_END()
