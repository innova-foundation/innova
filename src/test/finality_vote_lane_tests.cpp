// Tests for the finality-vote emission lane. A transparent CFinalityVote names its voter
// while a CNoteFinalityVote carries only a per-epoch tag; emitting both links them at the
// network layer. The mode selects one lane and the latch holds it for the process lifetime.

#include <boost/test/unit_test.hpp>

#include "../finality.h"
#include "../main.h"
#include "../txdb.h"
#include "../util.h"

#include <map>
#include <string>

namespace {

// GetArg keys off presence, so a restore has to remove a key that was never set
// rather than leave it as the empty string.
struct VoteLaneGuard
{
    bool fHadMode;
    std::string strSavedMode;

    VoteLaneGuard()
    {
        fHadMode = mapArgs.count("-finalityvotemode") > 0;
        if (fHadMode)
            strSavedMode = mapArgs["-finalityvotemode"];
        ResetFinalityVoteEmissionLane();
    }

    ~VoteLaneGuard()
    {
        if (fHadMode)
            mapArgs["-finalityvotemode"] = strSavedMode;
        else
            mapArgs.erase("-finalityvotemode");
        ResetFinalityVoteEmissionLane();
    }

    void SetMode(const std::string& strMode) { mapArgs["-finalityvotemode"] = strMode; }
    void ClearMode() { mapArgs.erase("-finalityvotemode"); }
};

// Regtest private finality from a given epoch's boundary; note votes and hardening on.
struct PrivateFinalityAt
{
    int nSavedPF, nSavedNote, nSavedMergeset;
    int nFirstPrivate;
    explicit PrivateFinalityAt(int nEpochOffset)
        : nSavedPF(nRegtestPrivateFinalityHeight), nSavedNote(nRegtestIV5NoteVoteHeight),
          nSavedMergeset(nRegtestMergesetHeight)
    {
        const int nBase = GetEpochForHeight(GetForkHeightDAG());
        nFirstPrivate = nBase + nEpochOffset;
        nRegtestIV5NoteVoteHeight = GetEpochBoundaryHeight(nBase + 1, GetForkHeightDAG());
        nRegtestMergesetHeight = GetEpochBoundaryHeight(nBase + 1, GetForkHeightDAG());
        nRegtestPrivateFinalityHeight = GetEpochBoundaryHeight(nFirstPrivate, GetForkHeightDAG());
    }
    ~PrivateFinalityAt()
    {
        nRegtestPrivateFinalityHeight = nSavedPF;
        nRegtestIV5NoteVoteHeight = nSavedNote;
        nRegtestMergesetHeight = nSavedMergeset;
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(finality_vote_lane_tests)

// Every mode resolves to exactly one lane. A mode that could select both is the
// defect itself, so this is the property the rest of the suite rests on.
BOOST_AUTO_TEST_CASE(every_mode_selects_exactly_one_lane)
{
    const char* pszModes[] = { "auto", "transparent", "note",
                               "nullstake", "nullstakecold", "banana" };
    for (size_t i = 0; i < sizeof(pszModes) / sizeof(pszModes[0]); i++)
    {
        const FinalityVoteLane lane = GetFinalityVoteLaneForMode(pszModes[i]);
        BOOST_CHECK_MESSAGE(lane == FINALITY_VOTE_LANE_IDENTITY ||
                            lane == FINALITY_VOTE_LANE_ANONYMOUS,
                            std::string("mode has no lane: ") + pszModes[i]);
    }

    BOOST_CHECK(GetFinalityVoteLaneForMode("transparent") == FINALITY_VOTE_LANE_IDENTITY);
    BOOST_CHECK(GetFinalityVoteLaneForMode("note") == FINALITY_VOTE_LANE_ANONYMOUS);
    BOOST_CHECK(GetFinalityVoteLaneForMode("nullstake") == FINALITY_VOTE_LANE_ANONYMOUS);
    BOOST_CHECK(GetFinalityVoteLaneForMode("nullstakecold") == FINALITY_VOTE_LANE_ANONYMOUS);

    // An unrecognised mode is normalised to auto upstream; resolve it the same way
    // rather than leaving it laneless.
    BOOST_CHECK(GetFinalityVoteLaneForMode("banana") == FINALITY_VOTE_LANE_IDENTITY);
}

// auto is the default. Before the private-finality fork it is the identity lane only;
// from the first private epoch it is the anonymous lane only.
BOOST_AUTO_TEST_CASE(auto_is_the_identity_lane_and_never_the_anonymous_one)
{
    VoteLaneGuard guard;
    guard.ClearMode();
    PrivateFinalityAt pf(6);
    const int nPre = pf.nFirstPrivate - 1;
    const int nPrivate = pf.nFirstPrivate;

    BOOST_CHECK(GetFinalityVoteLaneForMode("auto") == FINALITY_VOTE_LANE_IDENTITY);
    BOOST_CHECK(GetFinalityVoteLaneForEpoch("auto", nPre) == FINALITY_VOTE_LANE_IDENTITY);
    BOOST_CHECK(GetFinalityVoteLaneForEpoch("auto", nPrivate) == FINALITY_VOTE_LANE_ANONYMOUS);
    BOOST_CHECK(FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_IDENTITY, nPre));
    BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_ANONYMOUS, nPre));
    BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_IDENTITY, nPrivate));
    BOOST_CHECK(FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_ANONYMOUS, nPrivate));

    // The legacy private selector agrees: auto never enters private proof generation.
    BOOST_CHECK(!FinalityVoteModeAllowsPrivateNote("auto", false));
    BOOST_CHECK(!FinalityVoteModeAllowsPrivateNote("auto", true));
}

// The mode string is normalised before the lane is read, so case cannot smuggle a
// node into a lane it did not ask for.
BOOST_AUTO_TEST_CASE(configured_lane_reads_the_normalised_mode)
{
    VoteLaneGuard guard;

    guard.SetMode("NOTE");
    BOOST_CHECK(GetConfiguredFinalityVoteLane() == FINALITY_VOTE_LANE_ANONYMOUS);

    guard.SetMode("Transparent");
    BOOST_CHECK(GetConfiguredFinalityVoteLane() == FINALITY_VOTE_LANE_IDENTITY);

    guard.SetMode("not-a-mode");
    BOOST_CHECK(GetConfiguredFinalityVoteLane() == FINALITY_VOTE_LANE_IDENTITY);
}

// The lane a node is not configured for never emits, whichever way round it is.
BOOST_AUTO_TEST_CASE(the_unconfigured_lane_never_emits)
{
    {
        VoteLaneGuard guard;
        guard.SetMode("transparent");
        BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_ANONYMOUS));
        BOOST_CHECK(!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, 12));
        BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_NONE);
    }
    {
        VoteLaneGuard guard;
        guard.SetMode("note");
        BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_IDENTITY));
        BOOST_CHECK(!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, 12));
        BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_NONE);
    }
}

// The correlation this exists to stop: one node, one epoch, both objects on the
// wire. The identity vote goes first, so the anonymous one must be refused.
BOOST_AUTO_TEST_CASE(identity_emission_locks_out_the_anonymous_lane_in_the_same_epoch)
{
    VoteLaneGuard guard;
    guard.SetMode("auto");

    BOOST_REQUIRE(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, 7));
    BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_IDENTITY);
    BOOST_CHECK_EQUAL(GetEmittedFinalityVoteEpoch(), 7);

    BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_ANONYMOUS));
    BOOST_CHECK(!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, 7));

    // The refusal leaves the latch where it was; the identity lane keeps working.
    BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_IDENTITY);
    BOOST_CHECK(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, 7));
}

// The same epoch, the other order: the anonymous vote goes first and the identity
// vote is refused. A tag already on the wire must not be followed by the name.
BOOST_AUTO_TEST_CASE(anonymous_emission_locks_out_the_identity_lane_in_the_same_epoch)
{
    VoteLaneGuard guard;
    guard.SetMode("note");

    BOOST_REQUIRE(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, 7));
    BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_ANONYMOUS);
    BOOST_CHECK_EQUAL(GetEmittedFinalityVoteEpoch(), 7);

    BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_IDENTITY));
    BOOST_CHECK(!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, 7));
    BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_ANONYMOUS);
}

// Per-epoch is not enough. A peer that saw the name in epoch 7 reads every tag
// from that connection afterwards as the same wallet's, so the latch holds for
// the life of the process and a mid-run mode change cannot lift it.
BOOST_AUTO_TEST_CASE(the_lane_latch_holds_across_epochs_and_mode_changes)
{
    VoteLaneGuard guard;
    guard.SetMode("note");

    BOOST_REQUIRE(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, 7));
    BOOST_CHECK(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, 8));
    BOOST_CHECK(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, 9));

    // The first epoch stays recorded: the latch is the lane, not the last epoch.
    BOOST_CHECK_EQUAL(GetEmittedFinalityVoteEpoch(), 7);

    // Switching the configured lane under a running node does not release it.
    guard.SetMode("transparent");
    BOOST_CHECK(GetConfiguredFinalityVoteLane() == FINALITY_VOTE_LANE_IDENTITY);
    BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_IDENTITY));
    BOOST_CHECK(!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, 10));
    BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_ANONYMOUS);
}

// Whatever the mode and whatever has emitted, the two lanes are never both open.
BOOST_AUTO_TEST_CASE(the_two_lanes_are_never_open_together)
{
    const char* pszModes[] = { "auto", "transparent", "note",
                               "nullstake", "nullstakecold", "banana" };
    for (size_t i = 0; i < sizeof(pszModes) / sizeof(pszModes[0]); i++)
    {
        VoteLaneGuard guard;
        guard.SetMode(pszModes[i]);

        const bool fIdentity = FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_IDENTITY);
        const bool fAnonymous = FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_ANONYMOUS);
        BOOST_CHECK_MESSAGE(!(fIdentity && fAnonymous),
                            std::string("both lanes open for mode ") + pszModes[i]);
        BOOST_CHECK_MESSAGE(fIdentity || fAnonymous,
                            std::string("no lane open for mode ") + pszModes[i]);

        // And once one has emitted, the other is shut for that mode too.
        const FinalityVoteLane open = fIdentity ? FINALITY_VOTE_LANE_IDENTITY
                                                : FINALITY_VOTE_LANE_ANONYMOUS;
        const FinalityVoteLane other = fIdentity ? FINALITY_VOTE_LANE_ANONYMOUS
                                                 : FINALITY_VOTE_LANE_IDENTITY;
        BOOST_REQUIRE(RecordFinalityVoteEmission(open, 3));
        BOOST_CHECK(!FinalityVoteEmissionLaneAllows(other));
        BOOST_CHECK(!RecordFinalityVoteEmission(other, 3));
    }
}

// The empty lane is not a lane; nothing emits under it.
BOOST_AUTO_TEST_CASE(the_none_lane_never_emits)
{
    VoteLaneGuard guard;
    guard.SetMode("auto");

    BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_NONE));
    BOOST_CHECK(!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_NONE, 4));
    BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_NONE);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(finality_vote_lane_fork_tests)

// Each mode on both sides of the private-finality fork.
BOOST_AUTO_TEST_CASE(lane_per_mode_on_both_sides_of_the_fork)
{
    PrivateFinalityAt pf(6);
    const int nPre = pf.nFirstPrivate - 1;
    const int nPrivate = pf.nFirstPrivate;
    BOOST_CHECK(GetFinalityVoteLaneForEpoch("transparent", nPre) == FINALITY_VOTE_LANE_IDENTITY);
    BOOST_CHECK(GetFinalityVoteLaneForEpoch("transparent", nPrivate) == FINALITY_VOTE_LANE_NONE);
    BOOST_CHECK(GetFinalityVoteLaneForEpoch("note", nPre) == FINALITY_VOTE_LANE_ANONYMOUS);
    BOOST_CHECK(GetFinalityVoteLaneForEpoch("note", nPrivate) == FINALITY_VOTE_LANE_ANONYMOUS);
    BOOST_CHECK(GetFinalityVoteLaneForEpoch("nullstake", nPrivate) == FINALITY_VOTE_LANE_ANONYMOUS);
    BOOST_CHECK(GetFinalityVoteLaneForEpoch("nullstakecold", nPrivate) == FINALITY_VOTE_LANE_ANONYMOUS);
    BOOST_CHECK(GetFinalityVoteLaneForEpoch("auto", nPrivate + 1000) == FINALITY_VOTE_LANE_ANONYMOUS);
}

// The identity lane never emits in a private epoch, whatever the mode or latch.
BOOST_AUTO_TEST_CASE(identity_never_emits_in_a_private_epoch)
{
    PrivateFinalityAt pf(6);
    const char* pszModes[] = { "auto", "transparent", "note", "nullstake", "nullstakecold" };
    for (size_t i = 0; i < sizeof(pszModes) / sizeof(pszModes[0]); i++)
    {
        VoteLaneGuard guard;
        guard.SetMode(pszModes[i]);
        BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_IDENTITY, pf.nFirstPrivate));
        BOOST_CHECK(!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, pf.nFirstPrivate));
    }
}

// identity -> anonymous happens once, at the fork, and never back.
BOOST_AUTO_TEST_CASE(identity_to_anonymous_once_at_the_fork)
{
    VoteLaneGuard guard;
    guard.SetMode("auto");
    PrivateFinalityAt pf(6);
    const int nPre = pf.nFirstPrivate - 1;
    const int nPrivate = pf.nFirstPrivate;

    BOOST_REQUIRE(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, nPre - 2));
    BOOST_CHECK(!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, nPre));
    BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_IDENTITY);

    BOOST_REQUIRE(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, nPrivate));
    BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_ANONYMOUS);
    BOOST_CHECK_EQUAL(GetEmittedFinalityVoteEpoch(), nPrivate);

    // A reorg that reopens the last pre-fork epoch does not reopen the identity lane.
    BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_IDENTITY, nPre));
    BOOST_CHECK(!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, nPre));
    BOOST_CHECK(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, nPrivate + 1));
    BOOST_CHECK_EQUAL(GetEmittedFinalityVoteEpoch(), nPrivate);
}

// A node that never emitted latches anonymous directly; transparent mode has no lane.
BOOST_AUTO_TEST_CASE(private_epoch_lanes_without_history)
{
    PrivateFinalityAt pf(6);
    {
        VoteLaneGuard guard;
        guard.SetMode("transparent");
        BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_ANONYMOUS, pf.nFirstPrivate));
        BOOST_CHECK(!FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_NONE, pf.nFirstPrivate));
    }
    {
        VoteLaneGuard guard;
        guard.SetMode("auto");
        BOOST_CHECK(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, pf.nFirstPrivate));
        BOOST_CHECK(!FinalityForkTransitionSkipActive(pf.nFirstPrivate));
    }
}

// The deferral after an identity history is 0-6 epochs, drawn once.
BOOST_AUTO_TEST_CASE(fork_transition_skip_is_bounded)
{
    for (int i = 0; i < 20; i++)
    {
        VoteLaneGuard guard;
        guard.SetMode("auto");
        PrivateFinalityAt pf(6);
        BOOST_REQUIRE(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, pf.nFirstPrivate - 1));
        BOOST_CHECK(!FinalityForkTransitionSkipActive(pf.nFirstPrivate - 1));
        int nSkipped = 0;
        for (int e = pf.nFirstPrivate; e < pf.nFirstPrivate + 10; e++)
            if (FinalityForkTransitionSkipActive(e))
                nSkipped++;
            else
                break;
        BOOST_CHECK_LE(nSkipped, 6);
        BOOST_CHECK(!FinalityForkTransitionSkipActive(pf.nFirstPrivate + 6));
    }
}

// The deferral survives a restart: the identity history and the drawn epoch persist.
BOOST_AUTO_TEST_CASE(fork_transition_skip_survives_restart)
{
    bool fEverDeferred = false;
    for (int i = 0; i < 20; i++)
    {
        VoteLaneGuard guard;
        guard.SetMode("auto");
        PrivateFinalityAt pf(6);
        {
            CTxDB txdb("r+");
            BOOST_REQUIRE(txdb.WriteFinalityLaneHistory(-1, -1));
        }
        BOOST_REQUIRE(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, pf.nFirstPrivate - 1));

        // Restart before the fork: no in-memory latch, the deferral still applies.
        ResetFinalityVoteEmissionLane();
        LoadFinalityVoteLaneHistory();
        BOOST_CHECK(GetEmittedFinalityVoteLane() == FINALITY_VOTE_LANE_NONE);
        int nUntil = pf.nFirstPrivate;
        while (nUntil < pf.nFirstPrivate + 7 && FinalityForkTransitionSkipActive(nUntil))
            nUntil++;
        BOOST_CHECK_LE(nUntil - pf.nFirstPrivate, 6);
        if (nUntil > pf.nFirstPrivate)
            fEverDeferred = true;

        // Restart inside the deferral keeps the epoch drawn before it.
        ResetFinalityVoteEmissionLane();
        LoadFinalityVoteLaneHistory();
        for (int e = pf.nFirstPrivate; e < pf.nFirstPrivate + 7; e++)
            BOOST_CHECK_EQUAL(FinalityForkTransitionSkipActive(e), e < nUntil);
        BOOST_CHECK(RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, nUntil));
        BOOST_CHECK(!FinalityForkTransitionSkipActive(nUntil + 1));
    }
    BOOST_CHECK(fEverDeferred);
    CTxDB txdb("r+");
    txdb.WriteFinalityLaneHistory(-1, -1);
}

BOOST_AUTO_TEST_SUITE_END()
