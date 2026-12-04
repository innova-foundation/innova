// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Private finality (5.2.0.5): activation predicate, retired transparent votes and
// evidence, note-only certificates carried in their own epoch, the count quorum
// reference, canonical vote form, slot rules, empty settlement, local-state
// classification, and the bounded note-vote tracker.

#include <boost/test/unit_test.hpp>

#include "../main.h"
#include "../finality.h"
#include "../key.h"
#include "../txdb.h"
#include "../wallet.h"
#include "../privacy_vnext_ffi.h"

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

int BaseEpoch() { return GetEpochForHeight(GetForkHeightDAG()); }
int Boundary(int nEpoch) { return GetEpochBoundaryHeight(nEpoch, GetForkHeightDAG()); }

// Regtest: note votes and hardening from the first post-DAG epoch, private finality at
// a given height.
struct PrivateFinalityAt
{
    int nSavedPF, nSavedNote, nSavedMergeset;
    explicit PrivateFinalityAt(int nHeight, bool fNoteVotes = true, bool fHardening = true)
        : nSavedPF(nRegtestPrivateFinalityHeight), nSavedNote(nRegtestIV5NoteVoteHeight),
          nSavedMergeset(nRegtestMergesetHeight)
    {
        nRegtestIV5NoteVoteHeight = fNoteVotes ? Boundary(BaseEpoch() + 1) : PRIVACY_VNEXT_HEIGHT_UNSET;
        nRegtestMergesetHeight = fHardening ? Boundary(BaseEpoch() + 1) : PRIVACY_VNEXT_HEIGHT_UNSET;
        nRegtestPrivateFinalityHeight = nHeight;
    }
    ~PrivateFinalityAt()
    {
        nRegtestPrivateFinalityHeight = nSavedPF;
        nRegtestIV5NoteVoteHeight = nSavedNote;
        nRegtestMergesetHeight = nSavedMergeset;
    }
};

struct NetworkGuard
{
    bool fRegTestSaved, fTestNetSaved;
    NetworkGuard(bool fRegTestIn, bool fTestNetIn) : fRegTestSaved(fRegTest), fTestNetSaved(fTestNet)
    {
        fRegTest = fRegTestIn;
        fTestNet = fTestNetIn;
    }
    ~NetworkGuard()
    {
        fRegTest = fRegTestSaved;
        fTestNet = fTestNetSaved;
    }
};

CKey NewKey()
{
    CKey key;
    key.MakeNewKey(true);
    return key;
}

CFinalityVote SignedVote(const CKey& keyIn, int nEpoch, const uint256& hashBlock, int nHeight)
{
    CKey key = keyIn;
    CFinalityVote vote;
    vote.nProofMode = FINALITY_PROOF_TRANSPARENT;
    vote.nEpoch = nEpoch;
    vote.hashBlock = hashBlock;
    vote.nHeight = nHeight;
    vote.nTime = 1700000000;
    vote.nVoteWeight = 1000 * COIN;
    vote.nReward = 0;
    const CPubKey pubkey = key.GetPubKey();
    vote.vchPubKey.assign(pubkey.begin(), pubkey.end());
    CHashWriter nf(SER_GETHASH, 0);
    nf << vote.vchPubKey;
    nf << nEpoch;
    vote.nullifier = nf.GetHash();
    vote.MarkCanonicalEnvelope();
    BOOST_REQUIRE(vote.Sign(key));
    return vote;
}

CNoteFinalityVote NoteVote(int nEpoch, const uint256& hashNamed, int nSeed)
{
    CNoteFinalityVote vote;
    vote.nEpoch = nEpoch;
    vote.nHeight = Boundary(nEpoch);
    vote.hashBlock = hashNamed;
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("pf-test-tag") << nEpoch << nSeed;
    const uint256 tag = ss.GetHash();
    vote.vchTag.assign(tag.begin(), tag.end());
    return vote;
}

uint256 CarrierHash(int nEpoch, int nIndex)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("pf-test-carrier") << nEpoch << nIndex;
    return ss.GetHash();
}

// Connects note votes on a tracker and removes them from the database afterwards.
struct NoteVoteCorpus
{
    CFinalityTracker& tracker;
    CTxDB& txdb;
    std::vector<std::pair<uint256, std::vector<CNoteFinalityVote> > > vCarriers;
    std::set<int> setCountEpochs;

    NoteVoteCorpus(CFinalityTracker& trackerIn, CTxDB& txdbIn) : tracker(trackerIn), txdb(txdbIn) {}

    bool Connect(const uint256& hashCarrier, const std::vector<CNoteFinalityVote>& vVotes)
    {
        if (vVotes.empty())
            return false;
        const bool fOK = tracker.ConnectBlockNoteVotes(
            txdb, hashCarrier, vVotes,
            CFinalityVoteContext::ChainHeight(Boundary(vVotes[0].nEpoch) + 9), NULL, false);
        if (fOK)
            vCarriers.push_back(std::make_pair(hashCarrier, vVotes));
        return fOK;
    }

    // n counted votes in an epoch, at most nPerBlock per carrier.
    void Fill(int nEpoch, int nCount, int nPerBlock, int nSeedBase = 0)
    {
        std::vector<CNoteFinalityVote> vBlock;
        int nCarrier = 0;
        for (int i = 0; i < nCount; i++)
        {
            vBlock.push_back(NoteVote(nEpoch, uint256(0xB0u), nSeedBase + i));
            if ((int)vBlock.size() == nPerBlock || i + 1 == nCount)
            {
                BOOST_REQUIRE(Connect(CarrierHash(nEpoch, nSeedBase * 1000 + nCarrier++), vBlock));
                vBlock.clear();
            }
        }
    }

    void Disconnect(size_t nIndex)
    {
        tracker.DisconnectBlockNoteVotes(txdb, vCarriers[nIndex].first, vCarriers[nIndex].second);
        vCarriers.erase(vCarriers.begin() + nIndex);
    }

    ~NoteVoteCorpus()
    {
        while (!vCarriers.empty())
            Disconnect(vCarriers.size() - 1);
        for (std::set<int>::const_iterator it = setCountEpochs.begin(); it != setCountEpochs.end(); ++it)
            txdb.EraseNoteVoteEpochCount(*it);
        // Bodies a prune dropped are already gone from the database.
    }
};

// The pre-compaction rule: every carrier of every epoch, in carrier-hash order.
std::map<uint256, uint256> ReferenceCountedView(
    const std::vector<std::pair<uint256, std::vector<CNoteFinalityVote> > >& vCarriers, int nEpoch)
{
    std::map<uint256, std::vector<CNoteFinalityVote> > mapByCarrier;
    for (size_t i = 0; i < vCarriers.size(); i++)
        mapByCarrier[vCarriers[i].first] = vCarriers[i].second;
    std::vector<CNoteFinalityVote> vStore;
    for (std::map<uint256, std::vector<CNoteFinalityVote> >::const_iterator it = mapByCarrier.begin();
         it != mapByCarrier.end(); ++it)
        for (size_t j = 0; j < it->second.size(); j++)
            if (it->second[j].nEpoch == nEpoch)
                vStore.push_back(it->second[j]);
    std::vector<const CNoteFinalityVote*> vCarried;
    for (size_t i = 0; i < vStore.size(); i++)
        vCarried.push_back(&vStore[i]);
    std::map<uint256, const CNoteFinalityVote*> mapCounted;
    std::set<uint256> setEquivocated;
    ResolveNoteVoteCounting(vCarried, mapCounted, setEquivocated);
    std::map<uint256, uint256> out;
    for (std::map<uint256, const CNoteFinalityVote*>::const_iterator it = mapCounted.begin();
         it != mapCounted.end(); ++it)
        out[it->first] = it->second->GetHash();
    return out;
}

CFinalityTallyCertificate NoteOnlyCert(int nEpoch, int nCount)
{
    CFinalityTallyCertificate cert;
    cert.nVersion = FINALITY_NOTE_CERT_VERSION;
    cert.nEpoch = nEpoch;
    cert.nHeight = Boundary(nEpoch);
    cert.hashBlock = uint256(0xB0u);
    cert.nTier = FINALITY_HARD;
    cert.nNoteVoteCount = (uint32_t)nCount;
    cert.hashNoteVoteRoot = uint256(0xC0u);
    cert.MarkCanonicalEnvelope();
    return cert;
}

} // namespace

BOOST_AUTO_TEST_SUITE(private_finality_tests)

BOOST_AUTO_TEST_CASE(predicate_regtest_flag_and_alignment)
{
    const int nFirst = BaseEpoch() + 6;
    {
        PrivateFinalityAt pf(PRIVACY_VNEXT_HEIGHT_UNSET);
        BOOST_CHECK(!IsPrivateFinalityConfigured());
        BOOST_CHECK(!IsPrivateFinalityActiveForEpoch(nFirst));
        BOOST_CHECK(!IsPrivateFinalityActiveForEpoch(std::numeric_limits<int>::max()));
        BOOST_CHECK_EQUAL(GetFirstPrivateFinalityEpoch(), -1);
        BOOST_CHECK(CheckPrivateFinalityForkConfig().empty());
    }
    {
        PrivateFinalityAt pf(Boundary(nFirst));
        BOOST_CHECK(!IsPrivateFinalityActiveForEpoch(nFirst - 1));
        BOOST_CHECK(IsPrivateFinalityActiveForEpoch(nFirst));
        BOOST_CHECK(IsPrivateFinalityActiveAtBoundary(Boundary(nFirst)));
        BOOST_CHECK(!IsPrivateFinalityActiveAtBoundary(Boundary(nFirst) + 1));
        BOOST_CHECK(!IsPrivateFinalityActiveForEpoch(-1));
        // 64-bit boundary: no overflow at the top of the epoch range.
        BOOST_CHECK(IsPrivateFinalityActiveForEpoch(std::numeric_limits<int>::max()));
        BOOST_CHECK_EQUAL(GetFirstPrivateFinalityEpoch(), nFirst);
        BOOST_CHECK(CheckPrivateFinalityForkConfig().empty());
    }
    {
        // A fork inside an epoch leaves that epoch on the old rules.
        PrivateFinalityAt pf(Boundary(nFirst) + 10);
        BOOST_CHECK(!IsPrivateFinalityActiveForEpoch(nFirst));
        BOOST_CHECK(IsPrivateFinalityActiveForEpoch(nFirst + 1));
        BOOST_CHECK_EQUAL(GetFirstPrivateFinalityEpoch(), nFirst + 1);
    }
}

BOOST_AUTO_TEST_CASE(predicate_init_refusals)
{
    const int nFork = Boundary(BaseEpoch() + 6);
    {
        PrivateFinalityAt pf(nFork, false, true);
        BOOST_CHECK(!CheckPrivateFinalityForkConfig().empty());
        BOOST_CHECK(!IsPrivateFinalityActiveForEpoch(BaseEpoch() + 6));
    }
    {
        PrivateFinalityAt pf(nFork, true, false);
        BOOST_CHECK(!CheckPrivateFinalityForkConfig().empty());
    }
    {
        // Below the note-vote height.
        PrivateFinalityAt pf(Boundary(BaseEpoch() + 1) - 1);
        BOOST_CHECK(!CheckPrivateFinalityForkConfig().empty());
    }
    {
        // Below the DAG height (note votes moved below it to reach that check).
        PrivateFinalityAt pf(GetForkHeightDAG() - 1);
        const int nSavedNote = nRegtestIV5NoteVoteHeight;
        nRegtestIV5NoteVoteHeight = 1;
        BOOST_CHECK(!CheckPrivateFinalityForkConfig().empty());
        nRegtestIV5NoteVoteHeight = nSavedNote;
    }
}

BOOST_AUTO_TEST_CASE(predicate_mainnet_geometry_and_testnet_unset)
{
    {
        NetworkGuard mainnet(false, false);
        BOOST_CHECK_EQUAL(FORK_HEIGHT_PRIVATE_FINALITY, MAINNET_FORK_5205_HEIGHT);
        const int nFork = MAINNET_FORK_5205_HEIGHT;
        const int nFirstPrivate = GetEpochForHeight(nFork);
        const int nLastPublic = nFirstPrivate - 1;
        const int nLastStart = (int)GetEpochBoundaryHeight64(nLastPublic);
        const int nFirstStart = (int)GetEpochBoundaryHeight64(nFirstPrivate);
        BOOST_CHECK_EQUAL(nLastPublic, 140143);
        BOOST_CHECK_EQUAL(nFirstStart, nFork);
        BOOST_CHECK(IsEpochBoundaryHeight(nFork));
        BOOST_CHECK_EQUAL(nFork % 60, 0);
        BOOST_CHECK(!IsPrivateFinalityActiveForEpoch(nLastPublic));
        BOOST_CHECK(IsPrivateFinalityActiveForEpoch(nFirstPrivate));
        BOOST_CHECK_EQUAL(GetFirstPrivateFinalityEpoch(), nFirstPrivate);
        BOOST_CHECK(CheckPrivateFinalityForkConfig().empty());
        // The last public epoch's vote window and settlement end below the fork.
        BOOST_CHECK_LT(nLastStart + GetFinalityVoteSetCloseOffset(nLastStart), nFork);
        BOOST_CHECK_LT(nLastStart + GetFinalityVoteInclusionWindow(nLastStart), nFork);
        BOOST_CHECK_LT(GetFinalitySettlementHeight(nLastPublic, nLastStart), nFork);
        BOOST_CHECK_EQUAL(GetFinalityMaxBlockNoteVotes(nLastPublic), FINALITY_MAX_BLOCK_NOTE_VOTES);
        BOOST_CHECK_EQUAL(GetFinalityMaxBlockNoteVotes(nFirstPrivate), FINALITY_PRIVATE_MAX_BLOCK_NOTE_VOTES);
    }
    {
        NetworkGuard testnet(false, true);
        BOOST_CHECK(!IsPrivateFinalityConfigured());
        BOOST_CHECK(!IsPrivateFinalityActiveForEpoch(10000000));
    }
}

BOOST_AUTO_TEST_CASE(p1_transparent_votes_are_retired_for_private_epochs)
{
    const int nFirst = BaseEpoch() + 6;
    PrivateFinalityAt pf(Boundary(nFirst));
    CTxDB txdb("r");
    CFinalityTracker tracker;
    const CKey key = NewKey();

    const CFinalityVote retired = SignedVote(key, nFirst, uint256(0xA1u), Boundary(nFirst));
    std::string strError;
    FinalityResult result = FINALITY_RESULT_OK;
    BOOST_CHECK(!tracker.CheckVote(retired, txdb, &strError, CFinalityVoteContext::Relay(), &result));
    BOOST_CHECK_EQUAL(strError, "transparent finality votes are retired for this epoch");
    BOOST_CHECK(result == FINALITY_RESULT_INVALID);
    const int vHeights[] = { Boundary(nFirst) + 1, Boundary(nFirst) + 50, Boundary(nFirst + 1) };
    for (size_t i = 0; i < sizeof(vHeights) / sizeof(vHeights[0]); i++)
    {
        strError.clear();
        BOOST_CHECK(!tracker.CheckVote(retired, txdb, &strError,
                                       CFinalityVoteContext::ChainHeight(vHeights[i]), &result));
        BOOST_CHECK_EQUAL(strError, "transparent finality votes are retired for this epoch");
    }
    // Relay and the miner reach the same gate through AddVote.
    BOOST_CHECK(!tracker.AddVote(retired));

    // The last pre-fork epoch is judged by the old rules.
    const CFinalityVote kept = SignedVote(key, nFirst - 1, uint256(0xA2u), Boundary(nFirst - 1));
    strError.clear();
    tracker.CheckVote(kept, txdb, &strError, CFinalityVoteContext::Relay(), &result);
    BOOST_CHECK(strError != "transparent finality votes are retired for this epoch");
}

BOOST_AUTO_TEST_CASE(p2_equivocation_evidence_is_retired_for_private_epochs)
{
    const int nFirst = BaseEpoch() + 6;
    PrivateFinalityAt pf(Boundary(nFirst));
    const CKey key = NewKey();
    CFinalityEquivocationEvidence evPrivate, evKept;
    BOOST_REQUIRE(evPrivate.FromVotes(SignedVote(key, nFirst, uint256(41), Boundary(nFirst)),
                                      SignedVote(key, nFirst, uint256(42), Boundary(nFirst))));
    BOOST_REQUIRE(evKept.FromVotes(SignedVote(key, nFirst - 1, uint256(43), Boundary(nFirst - 1)),
                                   SignedVote(key, nFirst - 1, uint256(44), Boundary(nFirst - 1))));
    std::string strError;
    BOOST_CHECK(!CheckFinalityEquivocationEvidenceForBlock(
        std::vector<CFinalityEquivocationEvidence>(1, evPrivate), Boundary(nFirst) + 1, &strError));
    BOOST_CHECK_EQUAL(strError, "equivocation evidence is retired for private-finality epochs");
    strError.clear();
    BOOST_CHECK_MESSAGE(CheckFinalityEquivocationEvidenceForBlock(
        std::vector<CFinalityEquivocationEvidence>(1, evKept), Boundary(nFirst - 1) + 1, &strError),
        strError);

    CFinalityTracker tracker;
    tracker.AddPendingEquivocationEvidence(evPrivate);
    BOOST_CHECK(tracker.GetPendingEquivocationEvidenceForBlock(Boundary(nFirst) + 3).empty());
}

BOOST_AUTO_TEST_CASE(p3_private_epoch_certificates_are_note_only_and_carried_in_epoch)
{
    const int nFirst = BaseEpoch() + 6;
    PrivateFinalityAt pf(Boundary(nFirst));
    CTxDB txdb("r");
    CFinalityTracker tracker;
    const int nInEpoch = Boundary(nFirst) + FINALITY_NOTE_VOTE_INCLUSION_WINDOW + 10;
    const std::string strShape = "private-epoch tally certificate must be note-only";

    {
        CFinalityTallyCertificate cert;
        cert.nVersion = 2;
        cert.nEpoch = nFirst;
        cert.nHeight = Boundary(nFirst);
        cert.hashBlock = uint256(0xB0u);
        cert.nTier = FINALITY_HARD;
        cert.nTransparentActiveWeight = 3;
        cert.nTransparentWinningWeight = 3;
        cert.vVoteNullifiers.push_back(uint256(1));
        cert.vVoteNullifiers.push_back(uint256(2));
        std::string strError;
        BOOST_CHECK(!tracker.CheckTallyCertificate(cert, txdb, &strError, NULL, false, nInEpoch));
        BOOST_CHECK_EQUAL(strError, strShape);
    }
    {
        CFinalityTallyCertificate cert = NoteOnlyCert(nFirst, 3);
        cert.vVoteNullifiers.push_back(uint256(7));
        std::string strError;
        BOOST_CHECK(!tracker.CheckTallyCertificate(cert, txdb, &strError, NULL, false, nInEpoch));
        BOOST_CHECK_EQUAL(strError, strShape);
    }
    {
        CFinalityTallyCertificate cert = NoteOnlyCert(nFirst, 3);
        cert.nConsecutiveHardCount = 2;
        std::string strError;
        BOOST_CHECK(!tracker.CheckTallyCertificate(cert, txdb, &strError, NULL, false, nInEpoch));
        BOOST_CHECK_EQUAL(strError, strShape);
    }
    {
        // Own-epoch carry: the next epoch is refused, the epoch's own blocks are not.
        const CFinalityTallyCertificate cert = NoteOnlyCert(nFirst, 3);
        std::string strError;
        BOOST_CHECK(!tracker.CheckTallyCertificate(cert, txdb, &strError, NULL, false,
                                                   Boundary(nFirst + 1) + 1));
        BOOST_CHECK_EQUAL(strError, "private-epoch certificate carried outside its epoch");
        strError.clear();
        tracker.CheckTallyCertificate(cert, txdb, &strError, NULL, false, nInEpoch);
        BOOST_CHECK(strError != "private-epoch certificate carried outside its epoch");
        BOOST_CHECK(strError != strShape);
    }
    {
        // The last pre-fork epoch keeps the E+3 staleness rule only.
        const CFinalityTallyCertificate cert = NoteOnlyCert(nFirst - 1, 3);
        std::string strError;
        tracker.CheckTallyCertificate(cert, txdb, &strError, NULL, false, Boundary(nFirst) + 1);
        BOOST_CHECK(strError != "private-epoch certificate carried outside its epoch");
        BOOST_CHECK(strError != strShape);
    }
}

BOOST_AUTO_TEST_CASE(p4_count_reference_is_the_tenth_smallest_of_thirty_clamped)
{
    const int nFirst = BaseEpoch() + 2000;
    PrivateFinalityAt pf(Boundary(nFirst));
    CTxDB txdb;
    CFinalityTracker tracker;
    NoteVoteCorpus corpus(tracker, txdb);

    // Lookback of nFirst + 5: epochs nFirst - 25 .. nFirst + 4.
    const int nEpoch = nFirst + 5;
    std::vector<int> vCounts;
    for (int e = nEpoch - FINALITY_PRIVATE_QUORUM_LOOKBACK_EPOCHS; e < nEpoch; e++)
    {
        const int n = 2 + ((e * 7) % 11);
        vCounts.push_back(n);
        corpus.Fill(e, n, GetFinalityMaxBlockNoteVotes(e), 0);
    }
    std::vector<int> vSorted = vCounts;
    std::sort(vSorted.begin(), vSorted.end());
    BOOST_CHECK_EQUAL(tracker.GetFinalityQuorumReference(nEpoch, true),
                      std::min<int64_t>(vSorted[FINALITY_PRIVATE_QUORUM_RANK - 1],
                                        FINALITY_MAX_EPOCH_NOTE_VOTES));

    // One flood epoch does not move the 10th smallest.
    const int64_t nBefore = tracker.GetFinalityQuorumReference(nEpoch + 1, true);
    corpus.Fill(nEpoch, 120, FINALITY_PRIVATE_MAX_BLOCK_NOTE_VOTES, 500);
    const int64_t nAfter = tracker.GetFinalityQuorumReference(nEpoch + 1, true);
    BOOST_CHECK_LE(nAfter, std::max<int64_t>(nBefore, vSorted[FINALITY_PRIVATE_QUORUM_RANK]));

    // A non-private epoch keeps the max-of-10 rule.
    int64_t nMax = 0;
    for (int e = nFirst - 1 - FINALITY_QUORUM_LOOKBACK_EPOCHS; e < nFirst - 1; e++)
        nMax = std::max<int64_t>(nMax, tracker.GetFinalityCountQuorumValue(e));
    BOOST_CHECK_EQUAL(tracker.GetFinalityQuorumReference(nFirst - 1, true), nMax);

    // The weight reference is untouched.
    BOOST_CHECK_EQUAL(tracker.GetFinalityQuorumReference(nEpoch, false), 0);
}

BOOST_AUTO_TEST_CASE(p4_count_reference_ignores_pre_fork_transparent_units)
{
    const int nFirst = BaseEpoch() + 2000;
    PrivateFinalityAt pf(Boundary(nFirst));
    CTxDB txdb;
    CFinalityTracker tracker;
    NoteVoteCorpus corpus(tracker, txdb);

    // Lookback of nFirst + 2: 28 pre-fork epochs, each with 3 note and 6 transparent units.
    const int nEpoch = nFirst + 2;
    for (int e = nEpoch - FINALITY_PRIVATE_QUORUM_LOOKBACK_EPOCHS; e < nEpoch; e++)
    {
        corpus.Fill(e, 3, GetFinalityMaxBlockNoteVotes(e), 0);
        if (e < nFirst)
            for (int i = 0; i < 6; i++)
                BOOST_REQUIRE(tracker.AddVote(SignedVote(NewKey(), e, uint256(0xC0u), Boundary(e)),
                                              false, true));
    }
    BOOST_CHECK_GT(tracker.GetFinalityCountQuorumValue(nFirst - 1), 3);
    BOOST_CHECK_EQUAL(tracker.GetFinalityQuorumReference(nEpoch, true), 3);
    BOOST_CHECK_EQUAL(ApplyFinalityStakeQuorum(FINALITY_HARD, 2,
                                               tracker.GetFinalityQuorumReference(nEpoch, true)),
                      FINALITY_HARD);
    // The last pre-fork epoch still counts its transparent units.
    BOOST_CHECK_GT(tracker.GetFinalityQuorumReference(nFirst - 1, true), 3);
}

BOOST_AUTO_TEST_CASE(p4_clamp_means_64_winners_are_always_hard)
{
    BOOST_CHECK_EQUAL(ApplyFinalityStakeQuorum(FINALITY_HARD, 64, FINALITY_MAX_EPOCH_NOTE_VOTES), FINALITY_HARD);
    BOOST_CHECK_EQUAL(ApplyFinalityStakeQuorum(FINALITY_HARD, 63, FINALITY_MAX_EPOCH_NOTE_VOTES), FINALITY_SOFT);
    BOOST_CHECK_EQUAL(FINALITY_PRIVATE_QUORUM_RANK, 10);
    BOOST_CHECK_EQUAL(FINALITY_PRIVATE_QUORUM_LOOKBACK_EPOCHS, 30);
}

BOOST_AUTO_TEST_CASE(p4_reference_is_identical_after_reload)
{
    const int nFirst = BaseEpoch() + 2200;
    PrivateFinalityAt pf(Boundary(nFirst));
    CTxDB txdb;
    CFinalityTracker tracker;
    NoteVoteCorpus corpus(tracker, txdb);
    for (int e = nFirst - 3; e < nFirst + 4; e++)
        corpus.Fill(e, 3 + (e % 4), GetFinalityMaxBlockNoteVotes(e), 0);
    CFinalityTracker reloaded;
    BOOST_REQUIRE(reloaded.LoadNoteVotes(txdb));
    for (int e = nFirst; e < nFirst + 5; e++)
        BOOST_CHECK_EQUAL(tracker.GetFinalityQuorumReference(e, true),
                          reloaded.GetFinalityQuorumReference(e, true));
}

BOOST_AUTO_TEST_CASE(p5_canonical_vote_form_for_private_epochs)
{
    const int nFirst = BaseEpoch() + 6;
    PrivateFinalityAt pf(Boundary(nFirst));
    PrivacyVNextStateEffects effects;
    effects.voteBoundaryHash.fill(0);
    effects.voteBoundaryHash[0] = 1;
    CTransaction tx;
    tx.nVersion = SHIELDED_TX_VERSION_DSP;
    tx.nTime = 0;
    tx.nLockTime = 0;
    std::string strError;

    effects.nVoteBoundaryHeight = (uint32_t)Boundary(nFirst);
    BOOST_CHECK_MESSAGE(CheckPrivacyVNextNoteVoteCarrier(tx, effects, strError), strError);
    CTransaction stamped = tx;
    stamped.nTime = 1700000590;
    BOOST_CHECK(!CheckPrivacyVNextNoteVoteCarrier(stamped, effects, strError));
    CTransaction versioned = tx;
    versioned.nVersion = SHIELDED_TX_VERSION_DSP + 1;
    BOOST_CHECK(!CheckPrivacyVNextNoteVoteCarrier(versioned, effects, strError));
    CTransaction locked = tx;
    locked.nLockTime = 5;
    BOOST_CHECK(!CheckPrivacyVNextNoteVoteCarrier(locked, effects, strError));

    // The same changes on a pre-fork epoch's vote are unchanged.
    effects.nVoteBoundaryHeight = (uint32_t)Boundary(nFirst - 1);
    BOOST_CHECK(CheckPrivacyVNextNoteVoteCarrier(stamped, effects, strError));
    BOOST_CHECK(CheckPrivacyVNextNoteVoteCarrier(locked, effects, strError));
}

BOOST_AUTO_TEST_CASE(p6_slot_rules_for_private_epochs)
{
    const int nFirst = BaseEpoch() + 6;
    PrivateFinalityAt pf(Boundary(nFirst));
    std::string strError;
    BOOST_CHECK(CheckPrivacyVNextNoteVoteCaps(4, 0, strError, nFirst));
    BOOST_CHECK(!CheckPrivacyVNextNoteVoteCaps(5, 0, strError, nFirst));
    BOOST_CHECK(CheckPrivacyVNextNoteVoteCaps(32, 0, strError, nFirst - 1));
    BOOST_CHECK(!CheckPrivacyVNextNoteVoteCaps(33, 0, strError, nFirst - 1));
    BOOST_CHECK(CheckPrivacyVNextNoteVoteCaps(1, FINALITY_MAX_EPOCH_NOTE_VOTES - 1, strError, nFirst));
    BOOST_CHECK(!CheckPrivacyVNextNoteVoteCaps(1, FINALITY_MAX_EPOCH_NOTE_VOTES, strError, nFirst));
    // 112 carrying blocks x 4 >= 128.
    BOOST_CHECK_GE((FINALITY_NOTE_VOTE_INCLUSION_WINDOW - FINALITY_PRIVATE_VOTE_CARRY_START) *
                       FINALITY_PRIVATE_MAX_BLOCK_NOTE_VOTES,
                   (int)FINALITY_MAX_EPOCH_NOTE_VOTES);

    // The mempool holds a vote received before the carry start.
    PrivacyVNextStateEffects effects;
    effects.voteBoundaryHash.fill(0);
    effects.voteBoundaryHash[0] = 1;
    const int nBoundary = Boundary(nFirst);
    effects.nVoteBoundaryHeight = (uint32_t)nBoundary;
    BOOST_CHECK_EQUAL(GetNoteVoteMempoolContextHeight(effects, nBoundary + 2),
                      nBoundary + FINALITY_PRIVATE_VOTE_CARRY_START);
    BOOST_CHECK_EQUAL(GetNoteVoteMempoolContextHeight(effects, nBoundary + 8), nBoundary + 8);
    BOOST_CHECK_EQUAL(GetNoteVoteMempoolContextHeight(effects, nBoundary - 1), nBoundary - 1);
    effects.nVoteBoundaryHeight = (uint32_t)Boundary(nFirst - 1);
    BOOST_CHECK_EQUAL(GetNoteVoteMempoolContextHeight(effects, Boundary(nFirst - 1) + 2),
                      Boundary(nFirst - 1) + 2);

    // Connect-time carry start: H_E+7 is outside the window, H_E+8 is inside it.
    {
        CTxDB txdbRead("r");
        PrivacyVNextStateEffects vote;
        vote.voteBoundaryHash.fill(0);
        vote.voteBoundaryHash[0] = 1;
        vote.nVoteBoundaryHeight = (uint32_t)nBoundary;
        bool fLocal = false, fUnavailable = false;
        std::string strWindow;
        BOOST_CHECK(!ValidatePrivacyVNextNoteVoteContext(txdbRead, NULL, nBoundary + 7, vote,
                                                         fLocal, fUnavailable, strWindow));
        BOOST_CHECK(strWindow.find("outside its inclusion window") != std::string::npos);
        strWindow.clear();
        ValidatePrivacyVNextNoteVoteContext(txdbRead, NULL, nBoundary + 8, vote,
                                            fLocal, fUnavailable, strWindow);
        BOOST_CHECK(strWindow.find("outside its inclusion window") == std::string::npos);
        // A pre-fork epoch's vote is carried from its boundary.
        vote.nVoteBoundaryHeight = (uint32_t)Boundary(nFirst - 1);
        strWindow.clear();
        ValidatePrivacyVNextNoteVoteContext(txdbRead, NULL, Boundary(nFirst - 1), vote,
                                            fLocal, fUnavailable, strWindow);
        BOOST_CHECK(strWindow.find("outside its inclusion window") == std::string::npos);
    }

    // The tracker refuses a fifth vote in one block for a private epoch.
    CTxDB txdb;
    CFinalityTracker tracker;
    NoteVoteCorpus corpus(tracker, txdb);
    std::vector<CNoteFinalityVote> vFive;
    for (int i = 0; i < 5; i++)
        vFive.push_back(NoteVote(nFirst, uint256(0xB0u), 900 + i));
    BOOST_CHECK(!corpus.Connect(CarrierHash(nFirst, 77), vFive));
    vFive.pop_back();
    BOOST_CHECK(corpus.Connect(CarrierHash(nFirst, 78), vFive));
}

BOOST_AUTO_TEST_CASE(p6_carry_start_follows_mainnet_maturity)
{
    const int nFirst = BaseEpoch() + 6;
    PrivateFinalityAt pf(Boundary(nFirst));
    const int nBoundary = Boundary(nFirst);
    const int nSavedCN = nRegtestCNPayeeHeight;
    const int nSavedMaturity = nCoinbaseMaturity;
    nRegtestCNPayeeHeight = Boundary(BaseEpoch() + 1);
    nCoinbaseMaturity = 65;
    const int nMature = nBoundary + 64;
    BOOST_CHECK_EQUAL(GetNoteVoteCarryStartHeight(nBoundary), nMature);
    // 56 carrying blocks x 4 >= 128.
    BOOST_CHECK_GE((FINALITY_NOTE_VOTE_INCLUSION_WINDOW - 64) *
                       FINALITY_PRIVATE_MAX_BLOCK_NOTE_VOTES,
                   (int)FINALITY_MAX_EPOCH_NOTE_VOTES);

    PrivacyVNextStateEffects vote;
    vote.voteBoundaryHash.fill(0);
    vote.voteBoundaryHash[0] = 1;
    vote.nVoteBoundaryHeight = (uint32_t)nBoundary;
    // Early votes are held at the maturity height, not refused.
    BOOST_CHECK_EQUAL(GetNoteVoteMempoolContextHeight(vote, nBoundary + 8), nMature);
    BOOST_CHECK_EQUAL(GetNoteVoteMempoolContextHeight(vote, nBoundary + 63), nMature);
    BOOST_CHECK_EQUAL(GetNoteVoteMempoolContextHeight(vote, nMature), nMature);
    {
        CTxDB txdbRead("r");
        bool fLocal = false, fUnavailable = false;
        std::string strErr;
        BOOST_CHECK(!ValidatePrivacyVNextNoteVoteContext(txdbRead, NULL, nBoundary + 63, vote,
                                                         fLocal, fUnavailable, strErr));
        BOOST_CHECK(strErr.find("not mature") != std::string::npos);
        strErr.clear();
        ValidatePrivacyVNextNoteVoteContext(txdbRead, NULL, nMature, vote,
                                            fLocal, fUnavailable, strErr);
        BOOST_CHECK(strErr.find("not mature") == std::string::npos);
        BOOST_CHECK(strErr.find("outside its inclusion window") == std::string::npos);
    }
    nCoinbaseMaturity = nSavedMaturity;
    nRegtestCNPayeeHeight = nSavedCN;
}

BOOST_AUTO_TEST_CASE(p7_settlement_is_empty_for_private_epochs)
{
    const int nFirst = BaseEpoch() + 6;
    PrivateFinalityAt pf(Boundary(nFirst));
    const int nBoundary = Boundary(nFirst);
    CBlockIndex top;
    top.nHeight = nBoundary + GetFinalityVoteSetCloseOffset(nBoundary) - 1;
    std::vector<CFinalityVote> vVotes(1, CFinalityVote());
    std::string strError;
    bool fLocal = true;
    BOOST_CHECK_MESSAGE(GatherFinalitySettlementVotes(&top, nFirst, vVotes, &strError, &fLocal), strError);
    BOOST_CHECK(vVotes.empty());
    BOOST_CHECK(!fLocal);
}

BOOST_AUTO_TEST_CASE(tracker_compaction_matches_the_full_rebuild)
{
    const int nFirst = BaseEpoch() + 2400;
    PrivateFinalityAt pf(Boundary(nFirst));
    CTxDB txdb;
    CFinalityTracker tracker;
    NoteVoteCorpus corpus(tracker, txdb);

    // Several epochs, re-carries of one vote, an equivocated tag, a multi-carrier epoch.
    for (int e = nFirst - 2; e < nFirst + 3; e++)
        corpus.Fill(e, 6, GetFinalityMaxBlockNoteVotes(e), 0);
    const CNoteFinalityVote recarried = NoteVote(nFirst, uint256(0xB0u), 0);
    BOOST_REQUIRE(corpus.Connect(CarrierHash(nFirst, 501), std::vector<CNoteFinalityVote>(1, recarried)));
    CNoteFinalityVote conflicting = NoteVote(nFirst + 1, uint256(0xB1u), 1);
    BOOST_REQUIRE(corpus.Connect(CarrierHash(nFirst + 1, 502), std::vector<CNoteFinalityVote>(1, conflicting)));

    for (int e = nFirst - 2; e < nFirst + 3; e++)
    {
        BOOST_CHECK(tracker.GetCountedEpochNoteVoteView(e) == ReferenceCountedView(corpus.vCarriers, e));
        BOOST_CHECK_EQUAL(tracker.GetEpochNoteVoteCount(e),
                          (int)ReferenceCountedView(corpus.vCarriers, e).size());
    }
    BOOST_CHECK_EQUAL(tracker.GetEpochNoteVoteCount(nFirst + 1), 5);   // tag 1 equivocated

    // Disconnect in a mixed order and compare again.
    corpus.Disconnect(corpus.vCarriers.size() - 1);
    corpus.Disconnect(0);
    for (int e = nFirst - 2; e < nFirst + 3; e++)
        BOOST_CHECK(tracker.GetCountedEpochNoteVoteView(e) == ReferenceCountedView(corpus.vCarriers, e));
    BOOST_CHECK_EQUAL(tracker.GetEpochNoteVoteCount(nFirst + 1), 6);

    // A restart rebuilds the same view.
    CFinalityTracker reloaded;
    BOOST_REQUIRE(reloaded.LoadNoteVotes(txdb));
    for (int e = nFirst - 2; e < nFirst + 3; e++)
        BOOST_CHECK(reloaded.GetCountedEpochNoteVoteView(e) == tracker.GetCountedEpochNoteVoteView(e));
}

BOOST_AUTO_TEST_CASE(tracker_prune_keeps_counts_and_reports_missing_bodies)
{
    const int nFirst = BaseEpoch() + 2600;
    PrivateFinalityAt pf(Boundary(nFirst));
    CTxDB txdb;
    CFinalityTracker tracker;
    NoteVoteCorpus corpus(tracker, txdb);
    for (int e = nFirst; e < nFirst + 4; e++)
    {
        corpus.Fill(e, 3, FINALITY_PRIVATE_MAX_BLOCK_NOTE_VOTES, 0);
        corpus.setCountEpochs.insert(e);
    }
    const int64_t nRefBefore = tracker.GetFinalityQuorumReference(nFirst + 30, true);

    BOOST_CHECK_EQUAL(tracker.PruneConnectedNoteVotes(txdb, nFirst + 2), 2);
    BOOST_CHECK_EQUAL(tracker.GetNoteVotePruneFloorApplied(), nFirst + 2);
    // Counts survive, bodies do not; a certificate check on a pruned epoch is local state.
    BOOST_CHECK_EQUAL(tracker.GetEpochNoteVoteCount(nFirst), 3);
    bool fMissing = false;
    BOOST_CHECK(tracker.GetCountedEpochNoteVotes(nFirst, &fMissing).empty());
    BOOST_CHECK(fMissing);
    fMissing = true;
    BOOST_CHECK_EQUAL(tracker.GetCountedEpochNoteVotes(nFirst + 2, &fMissing).size(), 3u);
    BOOST_CHECK(!fMissing);
    BOOST_CHECK_EQUAL(tracker.GetFinalityQuorumReference(nFirst + 30, true), nRefBefore);
    // The floor never moves down.
    BOOST_CHECK_EQUAL(tracker.PruneConnectedNoteVotes(txdb, nFirst + 1), 0);

    // A restart keeps the pruned counts from their records.
    CFinalityTracker reloaded;
    BOOST_REQUIRE(reloaded.LoadNoteVotes(txdb));
    BOOST_CHECK_EQUAL(reloaded.GetEpochNoteVoteCount(nFirst), 3);
    BOOST_CHECK_EQUAL(reloaded.GetEpochNoteVoteCount(nFirst + 3), 3);
    BOOST_CHECK_EQUAL(reloaded.GetFinalityQuorumReference(nFirst + 30, true), nRefBefore);
    BOOST_CHECK_EQUAL(reloaded.GetNoteVotePruneFloorApplied(), nFirst + 2);

    // The floor itself is persisted: a prune past the last counted epoch survives a reload.
    BOOST_CHECK_EQUAL(tracker.PruneConnectedNoteVotes(txdb, nFirst + 10), 2);
    CFinalityTracker reloadedFloor;
    BOOST_REQUIRE(reloadedFloor.LoadNoteVotes(txdb));
    BOOST_CHECK_EQUAL(reloadedFloor.GetNoteVotePruneFloorApplied(), nFirst + 10);
    BOOST_CHECK_EQUAL(reloadedFloor.GetEpochNoteVoteCount(nFirst + 3), 3);
    BOOST_CHECK_EQUAL(reloadedFloor.PruneConnectedNoteVotes(txdb, nFirst + 9), 0);
    BOOST_REQUIRE(txdb.EraseNoteVotePruneFloor());

    // Pruned carriers left the index, so the corpus teardown only touches live ones.
    std::vector<std::pair<uint256, std::vector<CNoteFinalityVote> > > vLive;
    for (size_t i = 0; i < corpus.vCarriers.size(); i++)
        if (corpus.vCarriers[i].second[0].nEpoch >= nFirst + 10)
            vLive.push_back(corpus.vCarriers[i]);
    corpus.vCarriers.swap(vLive);
}

BOOST_AUTO_TEST_CASE(p9_missing_counted_body_is_local_state)
{
    const int nFirst = BaseEpoch() + 2800;
    PrivateFinalityAt pf(Boundary(nFirst));
    CTxDB txdb;
    CFinalityTracker tracker;
    NoteVoteCorpus corpus(tracker, txdb);
    corpus.Fill(nFirst, 3, FINALITY_PRIVATE_MAX_BLOCK_NOTE_VOTES, 0);
    corpus.setCountEpochs.insert(nFirst);
    BOOST_REQUIRE_EQUAL(tracker.PruneConnectedNoteVotes(txdb, nFirst + 1), 1);
    BOOST_REQUIRE(txdb.EraseNoteVotePruneFloor());
    corpus.vCarriers.clear();
    bool fMissing = false;
    tracker.GetCountedEpochNoteVotes(nFirst, &fMissing);
    BOOST_CHECK(fMissing);
}

BOOST_AUTO_TEST_CASE(wallet_designation_and_delay)
{
    CWallet wallet;
    CPrivacyVNextWalletNote note;
    note.txhash = uint256(0x51u);
    note.nOutputIndex = 1;
    note.nHeight = 1000;
    note.nAmount = 600 * COIN;
    {
        LOCK(wallet.cs_shielded);
        wallet.vPrivacyVNextNotes.push_back(note);
    }
    BOOST_CHECK(!wallet.IsVoteNoteDesignated(note));
    {
        LOCK(wallet.cs_shielded);
        wallet.setVoteNoteDesignated.insert(std::make_pair(note.txhash, note.nOutputIndex));
    }
    BOOST_CHECK(wallet.IsVoteNoteDesignated(note));
    {
        LOCK(wallet.cs_shielded);
        wallet.setVoteNoteDesignated.clear();
        wallet.mapVoteProvisionShields[note.txhash] = 600 * COIN;
    }
    BOOST_CHECK(wallet.IsVoteNoteDesignated(note));
    CPrivacyVNextWalletNote remainder = note;
    remainder.nOutputIndex = 0;
    remainder.nAmount = 77 * COIN;
    BOOST_CHECK(!wallet.IsVoteNoteDesignated(remainder));
    {
        LOCK(wallet.cs_shielded);
        wallet.setVoteNoteDesignatedVoteTxs.insert(uint256(0x52u));
    }
    CPrivacyVNextWalletNote reissued = note;
    reissued.txhash = uint256(0x52u);
    BOOST_CHECK(wallet.IsVoteNoteDesignated(reissued));
    mapArgs["-finalityvoteanynote"] = "1";
    BOOST_CHECK(wallet.IsVoteNoteDesignated(remainder));
    mapArgs.erase("-finalityvoteanynote");

    // The self-shield delay counts from confirmation; reissues carry none.
    BOOST_CHECK_EQUAL(wallet.GetVoteNoteEarliestHeight(note), 0);
    {
        LOCK(wallet.cs_shielded);
        wallet.mapVoteNoteDelayEpochs[note.txhash] = 288;
    }
    BOOST_CHECK_EQUAL(wallet.GetVoteNoteEarliestHeight(note), 1000 + 288 * FINALITY_EPOCH_INTERVAL_POST_DAG);
    CPrivacyVNextWalletNote pending = note;
    pending.nHeight = 0;
    BOOST_CHECK_EQUAL(wallet.GetVoteNoteEarliestHeight(pending), std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(wallet.GetVoteNoteEarliestHeight(reissued), 0);

    // Provisioning refuses without a full unlock.
    CWalletTx wtx;
    int64_t nVoteNote = 0;
    std::string strWarning, strError;
    const bool fSaved = fWalletUnlockStakingOnly;
    fWalletUnlockStakingOnly = true;
    BOOST_CHECK(!wallet.BuildVoteProvisionShield("", 0, false, wtx, nVoteNote, strWarning, strError));
    BOOST_CHECK(strError.find("full wallet unlock") != std::string::npos);
    fWalletUnlockStakingOnly = fSaved;
}

BOOST_AUTO_TEST_CASE(peer_note_vote_bound_counts_refusals_only)
{
    CPeerNoteVoteRefusals refusals;
    CAddress hub(CService("10.0.0.1", 14530));
    CAddress other(CService("10.0.0.2", 14530));
    const int nEpoch = 139317;
    // Accepted votes are never recorded: a hub relaying the whole epoch is not capped.
    for (unsigned int i = 0; i < FINALITY_MAX_EPOCH_NOTE_VOTES; ++i)
        BOOST_CHECK(!refusals.AtCap(hub, nEpoch));
    for (int i = 0; i < FINALITY_PRIVATE_PEER_EPOCH_VOTES - 1; ++i)
        refusals.Record(hub, nEpoch);
    BOOST_CHECK(!refusals.AtCap(hub, nEpoch));
    refusals.Record(hub, nEpoch);
    BOOST_CHECK(refusals.AtCap(hub, nEpoch));
    BOOST_CHECK(!refusals.AtCap(other, nEpoch));
    BOOST_CHECK(!refusals.AtCap(hub, nEpoch + 1));
}

BOOST_AUTO_TEST_CASE(peer_note_vote_bound_evicts_one_entry_not_all)
{
    CPeerNoteVoteRefusals refusals;
    const int nEpoch = 139317;
    CAddress capped(CService("10.0.0.1", 14530));
    for (int i = 0; i < FINALITY_PRIVATE_PEER_EPOCH_VOTES; ++i)
        refusals.Record(capped, nEpoch);
    BOOST_REQUIRE(refusals.AtCap(capped, nEpoch));
    // New peers past the bound evict the least recently recorded entries; the capped
    // peer stays capped while it keeps being recorded.
    for (unsigned int i = 0; i < CPeerNoteVoteRefusals::MAX_PEERS + 100; ++i)
    {
        CAddress addr(CService(strprintf("11.%u.%u.%u", (i >> 16) & 255, (i >> 8) & 255, i & 255),
                               14530));
        refusals.Record(addr, nEpoch);
        if (i % 64 == 0)
            refusals.Record(capped, nEpoch);
    }
    BOOST_CHECK_EQUAL(refusals.Size(), (size_t)CPeerNoteVoteRefusals::MAX_PEERS);
    BOOST_CHECK(refusals.AtCap(capped, nEpoch));

    CBoundedPeerCounter<int> counter(3);
    counter.Increment(1); counter.Increment(2); counter.Increment(3);
    counter.Increment(1);
    counter.Increment(4);
    BOOST_CHECK_EQUAL(counter.Size(), 3U);
    BOOST_CHECK_EQUAL(counter.Get(2), 0);
    BOOST_CHECK_EQUAL(counter.Get(1), 2);
    BOOST_CHECK_EQUAL(counter.Get(4), 1);
}

BOOST_AUTO_TEST_CASE(one_off_provision_shield_grants_no_consent)
{
    CVoteProvisionState state;
    state.nStatus = VOTE_PROVISION_DISABLED;
    state.nFailures = 3;
    BOOST_CHECK(!MarkVoteProvisionInProgress(state, uint256(0x61u), 140000));
    BOOST_CHECK(!state.fConsent);
    BOOST_CHECK_EQUAL(state.nStatus, (int)VOTE_PROVISION_DISABLED);
    BOOST_CHECK_EQUAL(state.nFailures, 3);
    BOOST_CHECK(state.txidInProgress == 0);
    BOOST_CHECK_EQUAL(state.nInProgressSinceEpoch, -1);

    state.SetNull();
    state.fConsent = true;
    BOOST_CHECK(MarkVoteProvisionInProgress(state, uint256(0x62u), 140001));
    BOOST_CHECK(state.fConsent);
    BOOST_CHECK_EQUAL(state.nStatus, (int)VOTE_PROVISION_IN_PROGRESS);
    BOOST_CHECK(state.txidInProgress == uint256(0x62u));
    BOOST_CHECK_EQUAL(state.nInProgressSinceEpoch, 140001);
}

BOOST_AUTO_TEST_SUITE_END()
