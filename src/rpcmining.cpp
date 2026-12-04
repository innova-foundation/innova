// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "main.h"
#include "db.h"
#include "txdb.h"
#include "init.h"
#include "miner.h"
#include "collateralnode.h"
#include "innovarpc.h"
#include "finality.h"
#include "subsidy.h"
#include "dag.h"
#include "dagknight_consensus.h"
#include "dagknight_shadow.h"
#include "base58.h"

static CCriticalSection cs_getwork;

using namespace json_spirit;
using namespace std;

static std::string MiningFinalityTierName(FinalityTier tier)
{
    if (tier == FINALITY_HARD) return "hard";
    if (tier == FINALITY_SOFT) return "soft";
    if (tier == FINALITY_TENTATIVE) return "tentative";
    return "none";
}

Value gethashespersec(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "gethashespersec\n"
            "Returns a recent hashes per second performance measurement while generating.");

    return GetPoWMHashPS() / 1000;
}

Value getsubsidy(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw runtime_error(
            "getsubsidy [nTarget]\n"
            "Returns proof-of-work subsidy value for the specified value of target.");

    int nShowHeight;
    if (params.size() > 0)
        nShowHeight = atoi(params[0].get_str());
    else
        nShowHeight = nBestHeight+1; // block currently being solved

    // Display only. The supply clamp is evaluated against the current tip, so a
    // query for a height other than the next one reports that height's schedule
    // value under today's headroom, not a projection of the headroom.
    return (uint64_t)GetProofOfWorkReward(nShowHeight, 0, pindexBest, 0);
}

Value getmininginfo(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getmininginfo\n"
            "Returns an object containing mining-related information.");

    uint64_t nMinWeight = 0, nMaxWeight = 0, nWeight = 0;
    pwalletMain->GetStakeWeight(*pwalletMain, nMinWeight, nMaxWeight, nWeight);

    Object obj, diff, weight;
    obj.push_back(Pair("blocks",        (int)nBestHeight));
    obj.push_back(Pair("currentblocksize",(uint64_t)nLastBlockSize));
    obj.push_back(Pair("currentblocktx",(uint64_t)nLastBlockTx));

    diff.push_back(Pair("proof-of-work",  GetDifficulty()));
    diff.push_back(Pair("proof-of-stake", GetDifficulty(GetLastBlockIndex(pindexBest, true))));

    diff.push_back(Pair("search-interval",      (int)nLastCoinStakeSearchInterval));
    obj.push_back(Pair("difficulty",    diff));

    obj.push_back(Pair("blockvalue",    (uint64_t)GetProofOfWorkReward(nBestHeight+1, 0, pindexBest, 0)));
    obj.push_back(Pair("netmhashps",     GetPoWMHashPS()));

    obj.push_back(Pair("netstakeweight", GetPoSKernelPS()));
    obj.push_back(Pair("errors",        GetWarnings("statusbar")));
    obj.push_back(Pair("pooledtx",      (uint64_t)mempool.size()));

    weight.push_back(Pair("minimum",    (uint64_t)nMinWeight));
    weight.push_back(Pair("maximum",    (uint64_t)nMaxWeight));
    weight.push_back(Pair("combined",  (uint64_t)nWeight));
    obj.push_back(Pair("stakeweight", weight));

    obj.push_back(Pair("stakeinterest",    (uint64_t)COIN_YEAR_REWARD));
    obj.push_back(Pair("testnet",       fTestNet));
    obj.push_back(Pair("cpumining",     fCPUMining));
    obj.push_back(Pair("cputhreads",    nCPUMinerThreads));
    obj.push_back(Pair("cpuminerlive",  CPUMinerLiveThreads()));
    return obj;
}

Value getstakinginfo(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getstakinginfo\n"
            "Returns an object containing staking-related information.\n"
            "\nResult:\n"
            "{\n"
            "  \"enabled\": true|false,             (boolean) -staking is on\n"
            "  \"staking\": true|false,             (boolean) a PoS block search is running\n"
            "  \"pos_block_production\": true|false, (boolean) PoS blocks are still produced at the next height\n"
            "  \"finality_voting\": true|false,     (boolean) finality voting is active\n"
            "  \"errors\": \"...\",                 (string) warnings\n"
            "  \"currentblocksize\": n, \"currentblocktx\": n, \"pooledtx\": n,\n"
            "  \"difficulty\": x.xxx,               (numeric) proof-of-stake difficulty\n"
            "  \"search-interval\": n,              (numeric) last coinstake search interval\n"
            "  \"weight\": n,                       (numeric) this wallet's stake weight\n"
            "  \"netstakeweight\": n,               (numeric) network stake weight\n"
            "  \"expectedtime\": n,                 (numeric) expected seconds to a reward, -1 if not staking\n"
            "  After the DAG fork, also:\n"
            "  \"transparent_retired\": true|false, (boolean) finality votes ride designated notes, not weight\n"
            "  \"designated_vote_notes\": n,        (numeric) designated voting notes this wallet owns\n"
            "  \"eligible_vote_notes\": n,          (numeric) of those, eligible to vote now\n"
            "  \"vote_note_delay_blocks\": n,       (numeric) blocks until the next note becomes eligible\n"
            "  \"finality_details\": \"...\"         (string) getfinalitystakinginfo has the full vote state\n"
            "}\n"
            "After the DAG fork no PoS blocks are produced; weight earns through finality voting.\n");

    uint64_t nMinWeight = 0, nMaxWeight = 0, nWeight = 0;
    pwalletMain->GetStakeWeight(*pwalletMain, nMinWeight, nMaxWeight, nWeight);

    double dNetworkWeight = GetPoSKernelPS();
    uint64_t nNetworkWeight = (uint64_t)dNetworkWeight;
    bool fPoSBlockProduction = nBestHeight + 1 < FORK_HEIGHT_DAG;
    bool staking = fPoSBlockProduction && nLastCoinStakeSearchInterval && nWeight;
    int64_t nExpectedTime = -1;
    if (staking && nWeight > 0 && dNetworkWeight > 0.0)
    {
        unsigned int nSpacing = GetTargetSpacingForHeight(nBestHeight + 1);
        double dExpectedTime = (double)nSpacing * dNetworkWeight / (double)nWeight;
        if (dExpectedTime < 1.0)
            nExpectedTime = 1;
        else
            nExpectedTime = (int64_t)(dExpectedTime + 0.999999);
    }

    Object obj;

    obj.push_back(Pair("enabled", GetBoolArg("-staking", true)));
    obj.push_back(Pair("staking", staking));
    obj.push_back(Pair("pos_block_production", fPoSBlockProduction));
    obj.push_back(Pair("finality_voting", nBestHeight >= FORK_HEIGHT_DAG && !GetBoolArg("-nofinalityvoting", false) &&
                       GetConfiguredFinalityVoteLane() != FINALITY_VOTE_LANE_NONE));
    obj.push_back(Pair("errors", GetWarnings("statusbar")));

    obj.push_back(Pair("currentblocksize", (uint64_t)nLastBlockSize));
    obj.push_back(Pair("currentblocktx", (uint64_t)nLastBlockTx));
    obj.push_back(Pair("pooledtx", (uint64_t)mempool.size()));

    obj.push_back(Pair("difficulty", GetDifficulty(GetLastBlockIndex(pindexBest, true))));
    obj.push_back(Pair("search-interval", (int)nLastCoinStakeSearchInterval));

    obj.push_back(Pair("weight", (uint64_t)nWeight));
    obj.push_back(Pair("netstakeweight", nNetworkWeight));

    obj.push_back(Pair("expectedtime", nExpectedTime));

    if (nBestHeight >= FORK_HEIGHT_DAG)
    {
        const int nHeight = nBestHeight;
        const int nEpoch = GetEpochForHeight(nHeight + 1);
        const bool fRetired = IsPrivateFinalityConfigured() && IsPrivateFinalityActiveForEpoch(nEpoch);
        int nDesignated = 0, nEligibleNow = 0, nDelay = 0;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            nDesignated = pwalletMain->CountOwnedDesignatedVoteNotes(
                GetFinalityMinVoteWeight(nHeight + 1), nHeight, nEligibleNow, nDelay);
        }
        obj.push_back(Pair("transparent_retired", fRetired));
        obj.push_back(Pair("designated_vote_notes", nDesignated));
        obj.push_back(Pair("eligible_vote_notes", nEligibleNow));
        obj.push_back(Pair("vote_note_delay_blocks", nDelay));
        obj.push_back(Pair("finality_details", std::string("see getfinalitystakinginfo")));
    }

    return obj;
}

Value getfinalitystakinginfo(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getfinalitystakinginfo\n"
            "Returns finality voting status for the post-DAG finality voter. From the\n"
            "private-finality fork transparent voting is retired (transparent_retired);\n"
            "rewards are the flat note-vote reward and the note fields report this\n"
            "wallet's designated vote notes (counts only) and provisioning state.\n");

    int nHeight = 0;
    int nEpoch = 0;
    int nEpochBoundary = 0;
    int nEpochProgress = 0;
    int64_t nEpochBlockTime = 0;
    {
        LOCK(cs_main);
        if (pindexBest)
        {
            nHeight = pindexBest->nHeight;
            nEpoch = GetEpochForHeight(nHeight);
            nEpochBoundary = GetEpochBoundaryHeight(nEpoch, nHeight);
            nEpochProgress = nHeight - nEpochBoundary;
            CBlockIndex* pEpochBlock = FindBlockByHeight(nEpochBoundary);
            nEpochBlockTime = pEpochBlock ? pEpochBlock->GetBlockTime() : pindexBest->GetBlockTime();
        }
    }

    int64_t nEligibleWeight = 0;
    int nEligibleUtxos = 0;
    std::set<CKeyID> setVoterKeys;

    if (pwalletMain)
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        std::vector<COutput> vCoins;
        pwalletMain->AvailableCoins(vCoins);
        CTxDB txdb("r");
        for (const COutput& out : vCoins)
        {
            if (!out.tx || out.i < 0 || (unsigned int)out.i >= out.tx->vout.size())
                continue;
            const CTxOut& txout = out.tx->vout[out.i];
            if (txout.nValue <= 0 || !MoneyRange(txout.nValue))
                continue;

            CTxDestination dest;
            if (!ExtractDestination(txout.scriptPubKey, dest))
                continue;
            CKeyID keyID;
            if (!CBitcoinAddress(dest).GetKeyID(keyID))
                continue;
            CKey key;
            if (!pwalletMain->GetKey(keyID, key))
                continue;

            CTxIndex txindex;
            if (!txdb.ReadTxIndex(out.tx->GetHash(), txindex))
                continue;
            if ((unsigned int)out.i >= txindex.vSpent.size() || !txindex.vSpent[out.i].IsNull())
                continue;

            CBlock blockFrom;
            if (!blockFrom.ReadFromDisk(txindex.pos.nFile, txindex.pos.nBlockPos, false))
                continue;
            if (blockFrom.GetBlockTime() + nStakeMinAge > nEpochBlockTime)
                continue;

            nEligibleUtxos++;
            setVoterKeys.insert(keyID);
            if (nEligibleWeight <= MAX_MONEY - txout.nValue)
                nEligibleWeight += txout.nValue;
            else
                nEligibleWeight = MAX_MONEY;
        }
    }

    Object obj;
    obj.push_back(Pair("enabled", !GetBoolArg("-nofinalityvoting", false)));
    obj.push_back(Pair("dag_active", nHeight >= FORK_HEIGHT_DAG));
    obj.push_back(Pair("pos_block_production", nHeight < FORK_HEIGHT_DAG));
    obj.push_back(Pair("dag_block_producer", std::string("pow")));
    obj.push_back(Pair("height", nHeight));
    obj.push_back(Pair("epoch", nEpoch));
    obj.push_back(Pair("epoch_boundary_height", nEpochBoundary));
    obj.push_back(Pair("epoch_progress", nEpochProgress));
    obj.push_back(Pair("vote_window", GetFinalityVoteProducerWindow(nHeight)));
    obj.push_back(Pair("vote_inclusion_window", GetFinalityVoteInclusionWindow(nEpochBoundary)));
    obj.push_back(Pair("note_vote_inclusion_window", FINALITY_NOTE_VOTE_INCLUSION_WINDOW));
    // Producer scheduling state; separates failing to vote from having nothing to vote on.
    // vote_epoch_latched trailing "epoch" means boundaries are going unobserved,
    // and latched != voted with attempts spent means production itself is failing.
    {
        const CFinalityVoteSchedule& sched = GetFinalityVoteSchedule();
        obj.push_back(Pair("vote_epoch_latched", sched.LatchedEpoch()));
        obj.push_back(Pair("vote_epoch_voted", sched.VotedEpoch()));
        obj.push_back(Pair("vote_epoch_attempts", sched.Attempts()));
    }
    obj.push_back(Pair("eligible_weight", FormatMoney(nEligibleWeight)));
    obj.push_back(Pair("eligible_utxos", nEligibleUtxos));
    obj.push_back(Pair("eligible_keys", (int)setVoterKeys.size()));
    obj.push_back(Pair("pending_votes", g_finalityTracker.GetPendingVoteCount()));
    const bool fPrivateEpoch = IsPrivateFinalityActiveForEpoch(nEpoch);
    obj.push_back(Pair("transparent_retired", fPrivateEpoch));
    obj.push_back(Pair("pending_rewards", FormatMoney(fPrivateEpoch
                       ? GetFinalityNoteVoteReward(nEpoch)
                       : g_finalityTracker.GetPendingRewardTotal())));
    obj.push_back(Pair("expected_epoch_reward", FormatMoney(fPrivateEpoch
                       ? GetFinalityNoteVoteReward(nEpoch)
                       : GetFinalityVoteRewardAtHeight(nEligibleWeight, nHeight))));
    {
        const int64_t nFloor = GetFinalityMinVoteWeight(nHeight + 1);
        obj.push_back(Pair("note_vote_floor", FormatMoney(nFloor)));
        int nDesignated = 0;
        int nEligibleNow = 0;
        int nDelayRemaining = 0;
        CVoteProvisionState provision;
        bool fLocked = false;
        if (pwalletMain)
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            nDesignated = pwalletMain->CountOwnedDesignatedVoteNotes(nFloor, nHeight, nEligibleNow,
                                                                     nDelayRemaining);
            provision = pwalletMain->GetVoteProvisionState();
            fLocked = pwalletMain->IsLocked();
        }
        obj.push_back(Pair("designated_vote_notes", nDesignated));
        obj.push_back(Pair("eligible_now", nEligibleNow));
        obj.push_back(Pair("delay_remaining_blocks", nDelayRemaining));
        obj.push_back(Pair("last_note_vote_epoch", GetOwnNoteVoteEpoch()));
        obj.push_back(Pair("wallet_locked", fLocked));
        obj.push_back(Pair("unlock_staking_only", fWalletUnlockStakingOnly));
        Object prov;
        prov.push_back(Pair("consent", provision.fConsent));
        prov.push_back(Pair("state", std::string(
                                provision.nStatus == VOTE_PROVISION_IN_PROGRESS ? "in_progress"
                                : (provision.nStatus == VOTE_PROVISION_DISABLED ? "disabled" : "idle"))));
        prov.push_back(Pair("next_attempt_height", provision.nLastAttemptEpoch >= 0
                            ? (int64_t)GetEpochBoundaryHeight64(provision.nLastAttemptEpoch +
                                                                VOTE_PROVISION_EPOCH_SPACING)
                            : (int64_t)(nHeight + 1)));
        prov.push_back(Pair("failures", provision.nFailures));
        obj.push_back(Pair("provisioning", prov));
    }
    obj.push_back(Pair("finality_tier", MiningFinalityTierName(g_finalityTracker.GetFinalityTier())));
    obj.push_back(Pair("consecutive_hard_epochs", g_finalityTracker.GetConsecutiveHardEpochCount()));
    obj.push_back(Pair("finalized_epoch", GetEpochForHeight(g_finalityTracker.GetFinalizedHeight())));
    obj.push_back(Pair("finalized_hash", g_finalityTracker.GetFinalizedHash().GetHex()));
    obj.push_back(Pair("finality_active", IsFinalityActiveForDisplay(nHeight, g_finalityTracker.GetFinalizedHeight())));
    obj.push_back(Pair("finality_stalled_blocks", FinalityStalledBlocks(nHeight, g_finalityTracker.GetFinalizedHeight())));
    obj.push_back(Pair("finality_model", fPrivateEpoch ? std::string("note-count")
                                                       : std::string("active-epoch-committed-weight")));
    obj.push_back(Pair("absolute_stake_floor", false));
    const bool fBoundaryBActive = IsBoundaryBActiveAtHeight(nHeight);
    obj.push_back(Pair("private_finality_mode", fBoundaryBActive
                       ? std::string("privacy_vnext")
                       : std::string("disabled")));
    obj.push_back(Pair("tally_certificate_required_for_private_votes", true));
    CFinalityTallyConfig tallyConfig = GetFinalityTallyConfig();
    obj.push_back(Pair("private_promotion_enabled",
                       fBoundaryBActive && nHeight >= FORK_HEIGHT_DAG &&
                       tallyConfig.CanRelayPrivateVotes()));
    obj.push_back(Pair("tally_mode", tallyConfig.strMode));
    obj.push_back(Pair("tally_mode_valid", tallyConfig.fModeValid));
    obj.push_back(Pair("tally_pubkey_configured", tallyConfig.fPubKeyConfigured));
    obj.push_back(Pair("tally_committee_valid", tallyConfig.fCommitteeValid));
    obj.push_back(Pair("tally_privkey_configured", tallyConfig.fPrivKeyConfigured));
    obj.push_back(Pair("tally_privkey_valid", tallyConfig.fPrivKeyValid));
    obj.push_back(Pair("tally_threshold", GetArg("-finalitytallythreshold", "")));
    obj.push_back(Pair("tally_threshold_valid", tallyConfig.fThresholdValid));
    obj.push_back(Pair("tally_threshold_m", tallyConfig.nThresholdM));
    obj.push_back(Pair("tally_committee_size", tallyConfig.nThresholdN));
    obj.push_back(Pair("tally_configured_pubkeys", (int)tallyConfig.vCommitteePubKeys.size()));
    obj.push_back(Pair("tally_committee_set_hash", tallyConfig.committeeSetHash.GetHex()));
    obj.push_back(Pair("tally_local_committee_index", tallyConfig.nLocalCommitteeIndex));
    obj.push_back(Pair("tally_encrypted_shares_ready", tallyConfig.fEncryptedTallyReady));
    int nDecryptableTallyShares = CountDecryptableFinalityTallyShares(nEpoch);
    int nTallyAggregatePartials = g_finalityTracker.GetEpochTallyAggregatePartialCount(nEpoch);
    obj.push_back(Pair("tally_decryptable_shares", nDecryptableTallyShares));
    obj.push_back(Pair("tally_aggregate_partials", nTallyAggregatePartials));
    obj.push_back(Pair("tally_certificate_production_enabled",
                       fBoundaryBActive && nHeight >= FORK_HEIGHT_DAG &&
                       tallyConfig.CanProduceCertificates()));

    int nTransparentVotes = 0;
    int nPrivateVotes = 0;
    g_finalityTracker.GetEpochVoteModeCounts(nEpoch, nTransparentVotes, nPrivateVotes);
    obj.push_back(Pair("transparent_votes", nTransparentVotes));
    obj.push_back(Pair("private_votes", nPrivateVotes));
    obj.push_back(Pair("tally_shares", g_finalityTracker.GetEpochTallyShareCount(nEpoch)));

    std::vector<CFinalityTallyCertificate> vCerts = g_finalityTracker.GetEpochTallyCertificates(nEpoch);
    std::vector<CFinalityTallyCertificate> vPendingCerts =
        g_finalityTracker.GetPendingTallyCertificatesForBlock(nHeight + 1);
    Array certs;
    bool fHavePrivateCert = false;
    bool fHavePendingPrivateCert = false;
    int nTallyCertificateVersion = 0;
    std::string strTallyCertificateSource = "none";
    for (const CFinalityTallyCertificate& cert : vCerts)
    {
        Object certObj;
        certObj.push_back(Pair("hash", cert.GetHash().GetHex()));
        certObj.push_back(Pair("version", cert.nVersion));
        certObj.push_back(Pair("tier", MiningFinalityTierName((FinalityTier)cert.nTier)));
        certObj.push_back(Pair("private_weight", cert.HasPrivateWeight()));
        certObj.push_back(Pair("source", std::string("epoch-tracker")));
        certObj.push_back(Pair("tally_share_hashes", (int)cert.vTallyShareHashes.size()));
        certObj.push_back(Pair("curve_root", cert.hashCurveRoot.GetHex()));
        certObj.push_back(Pair("nullifier_root", cert.hashNullifierRoot.GetHex()));
        certObj.push_back(Pair("committee_set_hash", cert.committeeSetHash.GetHex()));
        certs.push_back(certObj);
        if (cert.HasPrivateWeight())
        {
            fHavePrivateCert = true;
            nTallyCertificateVersion = cert.nVersion;
            strTallyCertificateSource = "connected";
        }
    }
    for (const CFinalityTallyCertificate& cert : vPendingCerts)
    {
        if (cert.nEpoch != nEpoch || !cert.HasPrivateWeight())
            continue;
        fHavePendingPrivateCert = true;
        if (!fHavePrivateCert)
        {
            nTallyCertificateVersion = cert.nVersion;
            strTallyCertificateSource = "pending";
        }
    }
    obj.push_back(Pair("tally_certificates", certs));
    obj.push_back(Pair("private_certificate_present", fHavePrivateCert));
    obj.push_back(Pair("pending_private_certificate_present", fHavePendingPrivateCert));
    obj.push_back(Pair("tally_certificate_version", nTallyCertificateVersion));
    obj.push_back(Pair("tally_certificate_source", strTallyCertificateSource));
    std::string strPrivatePromotionStatus = "waiting-for-shares";
    if (!fBoundaryBActive)
        strPrivatePromotionStatus = "disabled-pending-privacy-vnext";
    else if (nHeight < FORK_HEIGHT_DAG)
        strPrivatePromotionStatus = "inactive-pre-dag";
    else if (!tallyConfig.CanRelayPrivateVotes())
        strPrivatePromotionStatus = "committee-config-invalid";
    else if (!tallyConfig.CanProduceCertificates())
        strPrivatePromotionStatus = "waiting-for-local-committee-key";
    else if (fHavePrivateCert)
        strPrivatePromotionStatus = "connected-certificate";
    else if (fHavePendingPrivateCert)
        strPrivatePromotionStatus = "pending-certificate";
    else if (nDecryptableTallyShares > 0 || nTallyAggregatePartials > 0)
        strPrivatePromotionStatus = "collecting-partials";
    obj.push_back(Pair("private_promotion_status", strPrivatePromotionStatus));

    CEpochState currentEpochState;
    if (g_dagManager.GetEpochState(nEpoch, currentEpochState))
    {
        obj.push_back(Pair("epoch_curve_root", currentEpochState.hashCurveRoot.GetHex()));
        obj.push_back(Pair("epoch_nullifier_root", currentEpochState.hashNullifierRoot.GetHex()));
        obj.push_back(Pair("epoch_finality_certificate", currentEpochState.hashFinalityCertificate.GetHex()));
    }
    else
    {
        uint256 hashZero = 0;
        obj.push_back(Pair("epoch_curve_root", hashZero.GetHex()));
        obj.push_back(Pair("epoch_nullifier_root", hashZero.GetHex()));
        obj.push_back(Pair("epoch_finality_certificate", hashZero.GetHex()));
        obj.push_back(Pair("epoch_root_status", std::string("not_computed")));
    }
    return obj;
}

Value getworkex(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 2)
        throw runtime_error(
            "getworkex [data, coinbase]\n"
            "If [data, coinbase] is not specified, returns extended work data.\n"
        );

    if (vNodes.empty())
        throw JSONRPCError(-9, "Innova is not connected!");

    if (IsBehindForMining())
        throw JSONRPCError(-10, "Innova is downloading blocks...");

    LOCK(cs_getwork);

    typedef map<uint256, pair<CBlock*, CScript> > mapNewBlock_t;
    static mapNewBlock_t mapNewBlock;
    static vector<CBlock*> vNewBlock;
    static CReserveKey reservekey(pwalletMain);

    if (params.size() == 0)
    {
        // Update block
        static unsigned int nTransactionsUpdatedLast;
        static CBlockIndex* pindexPrev;
        static int64_t nStart;
        static CBlock* pblock;
        if (pindexPrev != pindexBest ||
            (mempool.GetTransactionsUpdated() != nTransactionsUpdatedLast && GetTime() - nStart > 60))
        {
            if (pindexPrev != pindexBest)
            {
                // Deallocate old blocks since they're obsolete now
                mapNewBlock.clear();
                BOOST_FOREACH(CBlock* pblock, vNewBlock)
                    delete pblock;
                vNewBlock.clear();
            }
            nTransactionsUpdatedLast = mempool.GetTransactionsUpdated();
            pindexPrev = pindexBest;
            nStart = GetTime();

            // Create new block
            pblock = CreateNewBlock(pwalletMain);
            if (!pblock)
                throw JSONRPCError(RPC_TEMPLATE_ERROR, GetCreateNewBlockError());
            vNewBlock.push_back(pblock);
        }

        // Update nTime
        pblock->nTime = max(pindexPrev->GetPastTimeLimit()+1, GetAdjustedTime());
        pblock->nNonce = 0;

        // Update nExtraNonce
        static unsigned int nExtraNonce = 0;
        IncrementExtraNonce(pblock, pindexPrev, nExtraNonce);

        // Save
        mapNewBlock[pblock->hashMerkleRoot] = make_pair(pblock, pblock->vtx[0].vin[0].scriptSig);

        // Prebuild hash buffers
        char pmidstate[32];
        char pdata[128];
        char phash1[64];
        FormatHashBuffers(pblock, pmidstate, pdata, phash1);

        uint256 hashTarget = CBigNum().SetCompact(pblock->nBits).getuint256();

        CTransaction coinbaseTx = pblock->vtx[0];
        std::vector<uint256> merkle = pblock->GetMerkleBranch(0);

        Object result;
        result.push_back(Pair("data",     HexStr(BEGIN(pdata), END(pdata))));
        result.push_back(Pair("target",   HexStr(BEGIN(hashTarget), END(hashTarget))));

        CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
        ssTx << coinbaseTx;
        result.push_back(Pair("coinbase", HexStr(ssTx.begin(), ssTx.end())));

        Array merkle_arr;

        BOOST_FOREACH(uint256 merkleh, merkle) {
            merkle_arr.push_back(HexStr(BEGIN(merkleh), END(merkleh)));
        }

        result.push_back(Pair("merkle", merkle_arr));


        return result;
    }
    else
    {
        // Parse parameters
        vector<unsigned char> vchData = ParseHex(params[0].get_str());
        vector<unsigned char> coinbase;

        if(params.size() == 2)
            coinbase = ParseHex(params[1].get_str());

        if (vchData.size() != 128)
            throw JSONRPCError(-8, "Invalid parameter");

        CBlock* pdata = (CBlock*)&vchData[0];

        // Byte reverse
        for (int i = 0; i < 128/4; i++)
            ((unsigned int*)pdata)[i] = ByteReverse(((unsigned int*)pdata)[i]);

        // Get saved block
        if (!mapNewBlock.count(pdata->hashMerkleRoot))
            return false;
        CBlock* pblock = mapNewBlock[pdata->hashMerkleRoot].first;

        pblock->nTime = pdata->nTime;
        pblock->nNonce = pdata->nNonce;

        if(coinbase.size() == 0)
            pblock->vtx[0].vin[0].scriptSig = mapNewBlock[pdata->hashMerkleRoot].second;
        else
        {
            // Deserialize miner-provided coinbase. Security: CheckWork validates the block.
            try {
                CDataStream ss(coinbase, SER_NETWORK, PROTOCOL_VERSION);
                ss >> pblock->vtx[0];
                if (!pblock->vtx[0].IsCoinBase())
                    throw JSONRPCError(-8, "Invalid coinbase transaction");
            } catch (const std::exception& e) {
                throw JSONRPCError(-8, std::string("Coinbase deserialization failed: ") + e.what());
            }
        }

        pblock->hashMerkleRoot = pblock->BuildMerkleTree();

        return CheckWork(pblock, *pwalletMain, reservekey);
    }
}


Value getwork(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw runtime_error(
            "getwork [data]\n"
            "If [data] is not specified, returns formatted hash data to work on:\n"
            "  \"midstate\" : precomputed hash state after hashing the first half of the data (DEPRECATED)\n" // deprecated
            "  \"data\" : block data\n"
            "  \"hash1\" : formatted hash buffer for second hash (DEPRECATED)\n" // deprecated
            "  \"target\" : little endian hash target\n"
            "If [data] is specified, tries to solve the block and returns true if it was successful.");

    if (vNodes.empty())
        throw JSONRPCError(RPC_CLIENT_NOT_CONNECTED, "Innova is not connected!");

    if (IsBehindForMining())
        throw JSONRPCError(RPC_CLIENT_IN_INITIAL_DOWNLOAD, "Innova is downloading blocks...");

    LOCK(cs_getwork);

    typedef map<uint256, pair<CBlock*, CScript> > mapNewBlock_t;
    static mapNewBlock_t mapNewBlock;
    static vector<CBlock*> vNewBlock;
    static CReserveKey reservekey(pwalletMain);

    if (params.size() == 0)
    {
        // Update block
        static unsigned int nTransactionsUpdatedLast;
        static CBlockIndex* pindexPrev;
        static int64_t nStart;
        static CBlock* pblock;
        if (pindexPrev != pindexBest ||
            (mempool.GetTransactionsUpdated() != nTransactionsUpdatedLast && GetTime() - nStart > 60))
        {
            if (pindexPrev != pindexBest)
            {
                // Deallocate old blocks since they're obsolete now
                mapNewBlock.clear();
                BOOST_FOREACH(CBlock* pblock, vNewBlock)
                    delete pblock;
                vNewBlock.clear();
            }

            // Clear pindexPrev so future getworks make a new block, despite any failures from here on
            pindexPrev = NULL;

            // Store the pindexBest used before CreateNewBlock, to avoid races
            nTransactionsUpdatedLast = mempool.GetTransactionsUpdated();
            CBlockIndex* pindexPrevNew = pindexBest;
            nStart = GetTime();

            // Create new block
            pblock = CreateNewBlock(pwalletMain);
            if (!pblock)
                throw JSONRPCError(RPC_TEMPLATE_ERROR, GetCreateNewBlockError());
            vNewBlock.push_back(pblock);

            // Need to update only after we know CreateNewBlock succeeded
            pindexPrev = pindexPrevNew;
        }

        // Update nTime
        pblock->UpdateTime(pindexPrev);
        pblock->nNonce = 0;

        // Update nExtraNonce
        static unsigned int nExtraNonce = 0;
        IncrementExtraNonce(pblock, pindexPrev, nExtraNonce);

        // Save
        mapNewBlock[pblock->hashMerkleRoot] = make_pair(pblock, pblock->vtx[0].vin[0].scriptSig);

        // Pre-build hash buffers
        char pmidstate[32];
        char pdata[128];
        char phash1[64];
        FormatHashBuffers(pblock, pmidstate, pdata, phash1);

        uint256 hashTarget = CBigNum().SetCompact(pblock->nBits).getuint256();

        Object result;
        result.push_back(Pair("midstate", HexStr(BEGIN(pmidstate), END(pmidstate)))); // deprecated
        result.push_back(Pair("data",     HexStr(BEGIN(pdata), END(pdata))));
        result.push_back(Pair("hash1",    HexStr(BEGIN(phash1), END(phash1)))); // deprecated
        result.push_back(Pair("target",   HexStr(BEGIN(hashTarget), END(hashTarget))));
        return result;
    }
    else
    {
        // Parse parameters
        vector<unsigned char> vchData = ParseHex(params[0].get_str());
        if (vchData.size() != 128)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter");
        CBlock* pdata = (CBlock*)&vchData[0];

        // Byte reverse
        for (int i = 0; i < 128/4; i++)
            ((unsigned int*)pdata)[i] = ByteReverse(((unsigned int*)pdata)[i]);

        // Get saved block
        if (!mapNewBlock.count(pdata->hashMerkleRoot))
            return false;
        CBlock* pblock = mapNewBlock[pdata->hashMerkleRoot].first;

        pblock->nTime = pdata->nTime;
        pblock->nNonce = pdata->nNonce;
        pblock->vtx[0].vin[0].scriptSig = mapNewBlock[pdata->hashMerkleRoot].second;
        pblock->hashMerkleRoot = pblock->BuildMerkleTree();

        return CheckWork(pblock, *pwalletMain, reservekey);
    }
}


static int MiningThreadCountFromParam(const Array& params, size_t index)
{
    int nThreads = 1;
    if (params.size() > index)
        nThreads = params[index].get_int();
    if (nThreads < 1)
        nThreads = 1;
    if (nThreads > 16)
        nThreads = 16;
    return nThreads;
}

Value setgenerate(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 3)
        throw runtime_error(
            "setgenerate <generate> [blocks] [threads]\n"
            "Start or stop background CPU mining (regtest/testnet only).\n"
            "<generate> true to start mining, false to stop.\n"
            "[blocks] number of blocks to mine (default: 0 = unlimited).\n"
            "[threads] number of CPU miner threads (default: 1, max: 16).\n"
            "Returns immediately. Use getblockcount to monitor progress.");

    bool fGenerate = params[0].get_bool();

    if (!fRegTest && !fTestNet)
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "setgenerate is only available in regtest/testnet mode");

    if (!fGenerate)
    {
        CPUMinerStop();
        Object result;
        result.push_back(Pair("mining", false));
        return result;
    }

    int nBlocks = 0;
    if (params.size() > 1)
        nBlocks = params[1].get_int();
    int nThreads = MiningThreadCountFromParam(params, 2);

    if (StartCPUMinerThreads(pwalletMain, nThreads, nBlocks) == 0)
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Failed to start mining thread");

    Object result;
    result.push_back(Pair("mining", true));
    result.push_back(Pair("target_blocks", nBlocks == 0 ? 0 : nBlocks));
    result.push_back(Pair("threads", nThreads));
    result.push_back(Pair("height", nBestHeight));
    return result;
}

Value startmining(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw runtime_error(
            "startmining [threads]\n"
            "Start background CPU PoW mining (testnet/regtest only).\n"
            "[threads] Number of mining threads (default: 1).");

    if (!fRegTest && !fTestNet)
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "startmining is only available in regtest/testnet mode");

    if (fCPUMining)
        throw JSONRPCError(RPC_MISC_ERROR, "CPU mining is already running");

    int nThreads = MiningThreadCountFromParam(params, 0);

    if (StartCPUMinerThreads(pwalletMain, nThreads, 0) == 0)
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Failed to start mining thread");

    Object result;
    result.push_back(Pair("mining", true));
    result.push_back(Pair("threads", nThreads));
    result.push_back(Pair("network", fTestNet ? "testnet" : "regtest"));
    return result;
}

Value stopmining(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 0)
        throw runtime_error(
            "stopmining\n"
            "Stop background CPU PoW mining.");

    if (!fCPUMining)
        throw JSONRPCError(RPC_MISC_ERROR, "CPU mining is not running");

    CPUMinerStop();

    Object result;
    result.push_back(Pair("mining", false));
    return result;
}

Value getblocktemplate(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw runtime_error(
            "getblocktemplate [params]\n"
            "Returns data needed to construct a block to work on:\n"
            "  \"version\" : block version\n"
            "  \"previousblockhash\" : hash of current highest block\n"
            "  \"transactions\" : contents of non-coinbase transactions that should be included in the next block\n"
            "  \"coinbaseaux\" : data that should be included in coinbase\n"
            "  \"coinbasevalue\" : maximum allowable input to coinbase transaction, including the generation award and transaction fees\n"
            "  \"coinbase_required_outputs\" : [{\"script\" : hex, \"value\" : n}, ...] outputs the coinbase must carry\n"
            "      unchanged besides the payout and the payee: the IMTS and IDAG commitments, finality votes,\n"
            "      shares and certificates, and settlement payouts; their values are part of coinbasevalue.\n"
            "      From the private-finality fork there are no transparent votes or settlement payouts:\n"
            "      the required outputs carry the epoch's note certificate, which must be copied for the\n"
            "      epoch to get a tier\n"
            "  \"coinbase_dag\" : the IDAG commitment script among coinbase_required_outputs (empty before the DAG fork)\n"
            "  \"target\" : hash target\n"
            "  \"mintime\" : minimum timestamp appropriate for next block\n"
            "  \"curtime\" : current timestamp\n"
            "  \"mutable\" : list of ways the block template may be changed\n"
            "  \"noncerange\" : range of valid nonces\n"
            "  \"sigoplimit\" : limit of sigops in blocks\n"
            "  \"sizelimit\" : limit of block size\n"
            "  \"bits\" : compressed target of next block\n"
            "  \"height\" : height of the next block\n"
            "  \"payee\" : required payee\n"
            "  \"payee_amount\" : required amount to pay\n"
            "  \"payee_script\" : hex scriptPubKey to pay payee_amount to, as the node builds it (may be empty)\n"
            "  \"coinbasetxn\" : {\"data\" : hex, \"required\" : true} the whole coinbase when it carries an IV5\n"
            "      payload (a shielded CN payment); only the scriptSig after the height push may change\n"
            "      (\"coinbase/append\" in mutable). A coinbase rebuilt from coinbasevalue is refused with\n"
            "      bad-cb-cn-capsule-missing. Pass {\"payoutscript\" : hex} in the request so the payload binds\n"
            "      the producer's own payout script\n"
			      "  \"collateralnode_payments\" : true|false,         (boolean) true, if collateralnode payments are enabled"
            "  \"enforce_collateralnode_payments\" : true|false  (boolean) true, if collateralnode payments are enforced"
            "  \"masternode_payments\" : true|false,         (boolean) true, if collateralnode payments are enabled"
            "  \"enforce_masternode_payments\" : true|false  (boolean) true, if collateralnode payments are enforced"
            "See https://en.bitcoin.it/wiki/BIP_0022 for full specification.");

    std::string strMode = "template";
    CScript scriptPayout;
    if (params.size() > 0)
    {
        const Object& oparam = params[0].get_obj();
        const Value& payoutval = find_value(oparam, "payoutscript");
        if (payoutval.type() == str_type)
        {
            const std::vector<unsigned char> vchPayout = ParseHex(payoutval.get_str());
            if (vchPayout.empty() || vchPayout.size() > 64)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid payoutscript");
            scriptPayout = CScript(vchPayout.begin(), vchPayout.end());
        }
        const Value& modeval = find_value(oparam, "mode");
        if (modeval.type() == str_type)
            strMode = modeval.get_str();
        else if (modeval.type() == null_type)
        {
            /* Do nothing */
        }
        else
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid mode");
    }

    if (strMode != "template")
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid mode");

    if (vNodes.empty())
        throw JSONRPCError(RPC_CLIENT_NOT_CONNECTED, "Innova is not connected!");

    if (IsBehindForMining())
        throw JSONRPCError(RPC_CLIENT_IN_INITIAL_DOWNLOAD, "Innova is downloading blocks...");

    static CReserveKey reservekey(pwalletMain);

    // Update block
    static unsigned int nTransactionsUpdatedLast;
    static CBlockIndex* pindexPrev;
    static int64_t nStart;
    static CBlock* pblock;
    static int nCNPaymentIndex = -1;
    static CScript scriptPayoutLast;
    if (pindexPrev != pindexBest || scriptPayout != scriptPayoutLast ||
        (mempool.GetTransactionsUpdated() != nTransactionsUpdatedLast && GetTime() - nStart > 5) ||
        !MergesetTemplateParentsValid(pblock, pindexPrev))
    {
        // Clear pindexPrev so future calls make a new block, despite any failures from here on
        pindexPrev = NULL;

        // Store the pindexBest used before CreateNewBlock, to avoid races
        nTransactionsUpdatedLast = mempool.GetTransactionsUpdated();
        CBlockIndex* pindexPrevNew = pindexBest;
        nStart = GetTime();

        // Create new block
        if(pblock)
        {
            delete pblock;
            pblock = NULL;
        }
        scriptPayoutLast = scriptPayout;
        pblock = CreateNewBlock(pwalletMain, false, NULL, &nCNPaymentIndex,
                                scriptPayout.empty() ? NULL : &scriptPayout);
        if (!pblock)
            throw JSONRPCError(RPC_TEMPLATE_ERROR, GetCreateNewBlockError());

        // Need to update only after we know CreateNewBlock succeeded
        pindexPrev = pindexPrevNew;
    }

    // Update nTime
    pblock->UpdateTime(pindexPrev);
    pblock->nNonce = 0;

    Array transactions;
    map<uint256, int64_t> setTxIndex;
    int i = 0;
    CTxDB txdb("r");
    for (CTransaction& tx : pblock->vtx)
    {
        uint256 txHash = tx.GetHash();
        setTxIndex[txHash] = i++;

        if (tx.IsCoinBase() || tx.IsCoinStake())
            continue;

        Object entry;

        CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
        ssTx << tx;
        entry.push_back(Pair("data", HexStr(ssTx.begin(), ssTx.end())));

        entry.push_back(Pair("hash", txHash.GetHex()));

        MapPrevTx mapInputs;
        map<uint256, CTxIndex> mapUnused;
        bool fInvalid = false;
        if (tx.FetchInputs(txdb, mapUnused, false, false, mapInputs, fInvalid))
        {
            entry.push_back(Pair("fee", (int64_t)(tx.GetValueIn(mapInputs) - tx.GetValueOut())));

            Array deps;
            BOOST_FOREACH (MapPrevTx::value_type& inp, mapInputs)
            {
                if (setTxIndex.count(inp.first))
                    deps.push_back(setTxIndex[inp.first]);
            }
            entry.push_back(Pair("depends", deps));

            int64_t nSigOps = tx.GetLegacySigOpCount();
            nSigOps += tx.GetP2SHSigOpCount(mapInputs);
            entry.push_back(Pair("sigops", nSigOps));
        }

        transactions.push_back(entry);
    }

    Object aux;
    aux.push_back(Pair("flags", HexStr(COINBASE_FLAGS.begin(), COINBASE_FLAGS.end())));

    uint256 hashTarget = CBigNum().SetCompact(pblock->nBits).getuint256();

    static Array aMutable;
    if (aMutable.empty())
    {
        aMutable.push_back("time");
        aMutable.push_back("transactions");
        aMutable.push_back("prevblock");
    }

	CScript payee;

    Object result;
    result.push_back(Pair("version", pblock->nVersion));
    result.push_back(Pair("previousblockhash", pblock->hashPrevBlock.GetHex()));
    result.push_back(Pair("transactions", transactions));
    result.push_back(Pair("coinbaseaux", aux));
	  result.push_back(Pair("coinbasevalue", (int64_t)pblock->vtx[0].GetValueOut()));
    {
        // Every coinbase output but the payout and the CN payment.
        const std::vector<CTxOut>& vCoinbaseOut = pblock->vtx[0].vout;
        const bool fDAG = pindexPrev->nHeight + 1 >= FORK_HEIGHT_DAG;
        Array aRequired;
        std::string strDAGScript;
        for (unsigned int n = 1; n < vCoinbaseOut.size(); n++)
        {
            if ((int)n == nCNPaymentIndex)
                continue;
            const CScript& script = vCoinbaseOut[n].scriptPubKey;
            const std::string strScript = HexStr(script.begin(), script.end());
            Object out;
            out.push_back(Pair("script", strScript));
            out.push_back(Pair("value", (int64_t)vCoinbaseOut[n].nValue));
            aRequired.push_back(out);
            if (fDAG && strDAGScript.empty() && !ExtractDAGParents(script).empty())
                strDAGScript = strScript;
        }
        result.push_back(Pair("coinbase_dag", strDAGScript));
        result.push_back(Pair("coinbase_required_outputs", aRequired));
    }
    result.push_back(Pair("target", hashTarget.GetHex()));
    result.push_back(Pair("mintime", (int64_t)pindexPrev->GetPastTimeLimit()+1));
    Array aTmplMutable = aMutable;
    if (pblock->vtx[0].IsPrivacyVNext())
        aTmplMutable.push_back("coinbase/append");
    result.push_back(Pair("mutable", aTmplMutable));
    result.push_back(Pair("noncerange", "00000000ffffffff"));
    result.push_back(Pair("sigoplimit", (int64_t)MAX_BLOCK_SIGOPS));
    result.push_back(Pair("sizelimit", (int64_t)MAX_BLOCK_SIZE));
    result.push_back(Pair("curtime", (int64_t)pblock->nTime));
    result.push_back(Pair("bits", HexBits(pblock->nBits)));
    result.push_back(Pair("height", (int64_t)(pindexPrev->nHeight+1)));


    // ---- Collateralnode info ---

    const bool bCollateralnodePayments =
        IsCNPayeeActiveAtHeight(pindexPrev->nHeight + 1) ||
        CollateralnodePaymentsEnabledAtHeight(pindexPrev->nHeight + 1);
    if(fDebug && fDebugCN) { printf("GetBlockTemplate(): Collateralnode Payments : %i\n", bCollateralnodePayments); }

    if (IsCNPayeeActiveAtHeight(pindexPrev->nHeight + 1))
    {
        if (nCNPaymentIndex > 0 && nCNPaymentIndex < (int)pblock->vtx[0].vout.size())
            payee = pblock->vtx[0].vout[nCNPaymentIndex].scriptPubKey;
    }
    else if(!collateralnodePayments.GetBlockPayee(pindexPrev->nHeight+1, payee)){
        //no collateralnode detected
		bool found = false;
                if (vecCollateralnodes.size() > 0) {
                GetCollateralnodeRanks(pindexBest);
                BOOST_FOREACH(PAIRTYPE(int, CCollateralNode*)& s, vecCollateralnodeScores)
                {
                        if (s.second->nBlockLastPaid < pindexBest->nHeight - 10) {
                                payee.SetDestination(s.second->pubkey.GetID());
                                found = true;
                                break;
                        }
                }
                }
                if (found) {
                    printf("CreateNewBlock: Found a collateralnode to pay: %s\n",payee.ToString(true).c_str());
                } else {
                    printf("CreateNewBlock: Failed to detect collateralnode to pay\n");
                    // pay the burn address if it can't detect
                    if (fDebug) printf("CreateNewBlock(): Failed to detect collateralnode to pay, burning coins.");
                    std::string burnAddress;
                    if (fTestNet) burnAddress = "8TestXXXXXXXXXXXXXXXXXXXXXXXXbCvpq";
                    else burnAddress = "INNXXXXXXXXXXXXXXXXXXXXXXXXXZeeDTw";
                    CBitcoinAddress burnAddr;
                    burnAddr.SetString(burnAddress);
                    payee = GetScriptForDestination(burnAddr.Get());
                }
    }
    if (fDebug && fDebugNet) printf("getblock : payee = %i, bCollateralnode = %i\n",payee != CScript(),bCollateralnodePayments);
    // Exclude minted finality reward from the CN-payment base so payee_amount matches
    // ConnectBlock, which sizes the CN payment on the subsidy only. Only the settlement
    // block mints; its leg is derived here from the same ancestor window as ConnectBlock.
    const int nTmplHeight = pindexPrev->nHeight + 1;
    std::vector<CFinalityVote> vTemplateVotes;
    FinalityEnvelopeDecodeResult templateEnvelopeFailure = FINALITY_ENVELOPE_NO_MATCH;
    if (!ExtractFinalityVotesFromBlockForHeight(
            *pblock, nTmplHeight, vTemplateVotes,
            &templateEnvelopeFailure))
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           strprintf("locally-built block template has invalid finality envelope (decode=%d)",
                                     (int)templateEnvelopeFailure));
    int64_t nTmplFinalityReward = 0;
    int nTmplSettlementEpoch = -1;
    if (IsFinalitySettlementHeight(nTmplHeight, &nTmplSettlementEpoch))
    {
        std::vector<CFinalityVote> vTmplSettlementVotes;
        std::vector<CTxOut> vTmplSettlementLeg;
        std::string strTmplSettleError;
        int64_t nTmplNoteVoteMint = 0;
        bool fTmplMintLocalFailure = false;
        int64_t nTmplWithheldCN = 0;
        CTxDB txdbWithheld("r");
        if (!GetPrivacyVNextNoteVoteMintTotal(pindexPrev, nTmplSettlementEpoch,
                                              nTmplNoteVoteMint, fTmplMintLocalFailure,
                                              strTmplSettleError) ||
            !GetMergesetWithheldCNForEpoch(txdbWithheld, pindexPrev, nTmplSettlementEpoch,
                                           nTmplWithheldCN) ||
            !GatherFinalitySettlementVotes(pindexPrev, nTmplSettlementEpoch,
                                           vTmplSettlementVotes, &strTmplSettleError) ||
            !BuildFinalitySettlementOutputs(vTmplSettlementVotes,
                                            GetClampedFinalitySettlementBudget(
                                                pindexPrev, nTmplSettlementEpoch,
                                                nTmplNoteVoteMint, nTmplWithheldCN),
                                            vTmplSettlementLeg,
                                            nTmplFinalityReward, &strTmplSettleError))
            throw JSONRPCError(RPC_INTERNAL_ERROR,
                               strprintf("cannot derive finality settlement for epoch %d at height %d: %s",
                                         nTmplSettlementEpoch, nTmplHeight,
                                         strTmplSettleError.c_str()));
    }
    int64_t nTmplCNBase = FinalityCollateralnodePaymentBase(pblock->vtx[0].GetValueOut(),
                                                           nTmplFinalityReward);
    if (IsMergesetActiveAtHeight(nTmplHeight) || IsCNPayeeActiveAtHeight(nTmplHeight)) {
        // From the template it serves: its CN output, or none (option 3c).
        const bool fHasCN = nCNPaymentIndex > 0 && nCNPaymentIndex < (int)pblock->vtx[0].vout.size();
        CTxDestination destCN;
        if (fHasCN)
            ExtractDestination(pblock->vtx[0].vout[nCNPaymentIndex].scriptPubKey, destCN);
        result.push_back(Pair("payee", fHasCN ? CBitcoinAddress(destCN).ToString() : std::string()));
        result.push_back(Pair("payee_amount", fHasCN ? (int64_t)pblock->vtx[0].vout[nCNPaymentIndex].nValue
                                                     : (int64_t)0));
    } else if(payee != CScript()){
		CTxDestination address1;
		ExtractDestination(payee, address1);
		CBitcoinAddress address2(address1);
		result.push_back(Pair("payee", address2.ToString().c_str()));
		result.push_back(Pair("payee_amount", (int64_t)CBlockSubsidySplit::CollateralnodeShareOfBase(nTmplCNBase)));
	  } else {
        result.push_back(Pair("payee", fTestNet ? "8TestXXXXXXXXXXXXXXXXXXXXXXXXbCvpq" : "INNXXXXXXXXXXXXXXXXXXXXXXXXXZeeDTw"));
	result.push_back(Pair("payee_amount", (int64_t)CBlockSubsidySplit::CollateralnodeShareOfBase(nTmplCNBase)));
    }
    // The CN payment script; the burn fallback is an empty script no address decodes to.
    if (nCNPaymentIndex > 0 && nCNPaymentIndex < (int)pblock->vtx[0].vout.size())
    {
        const CScript& scriptCN = pblock->vtx[0].vout[nCNPaymentIndex].scriptPubKey;
        result.push_back(Pair("payee_script", HexStr(scriptCN.begin(), scriptCN.end())));
    }

    // The payload binds every coinbase output, so a producer must use this coinbase.
    if (pblock->vtx[0].IsPrivacyVNext())
    {
        CDataStream ssCoinbase(SER_NETWORK, PROTOCOL_VERSION);
        ssCoinbase << pblock->vtx[0];
        Object coinbasetxn;
        coinbasetxn.push_back(Pair("data", HexStr(ssCoinbase.begin(), ssCoinbase.end())));
        coinbasetxn.push_back(Pair("required", true));
        result.push_back(Pair("coinbasetxn", coinbasetxn));
    }

	  result.push_back(Pair("collateralnode_payments", bCollateralnodePayments));
    result.push_back(Pair("enforce_collateralnode_payments", bCollateralnodePayments));
    result.push_back(Pair("masternode_payments", bCollateralnodePayments));
    result.push_back(Pair("enforce_masternode_payments", bCollateralnodePayments));

    return result;
}

extern thread_local std::vector<uint256> tl_vRegtestTemplateParents;

Value regtestminedagblock(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "regtestminedagblock <parent,parent,...> [mode]\n"
            "Regtest only: mine one PoW block committing exactly these DAG parents (first = primary).\n"
            "mode: local (default) processes it here; auto puts the DAGKnight selected parent first and drops\n"
            "parents above it; autorelay does that and relays only; wrong puts another parent first and relays;\n"
            "relay sends it to every peer without processing it here; both processes it and sends it;\n"
            "hold returns it unprocessed.\n");
    if (!fRegTest)
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "regtest only");
    std::vector<uint256> vParents;
    {
        std::string str = params[0].get_str();
        size_t i = 0;
        while (i < str.size())
        {
            size_t j = str.find(',', i);
            if (j == std::string::npos) j = str.size();
            uint256 h;
            h.SetHex(str.substr(i, j - i));
            vParents.push_back(h);
            i = j + 1;
        }
    }
    const std::string strMode = params.size() > 1 ? params[1].get_str() : "local";
    if (vParents.empty())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "no parents");
    Object o;
    if ((strMode == "auto" || strMode == "autorelay" || strMode == "wrong") && vParents.size() > 1)
    {
        LOCK(cs_main);
        CDKSelection sel;
        std::string strError;
        const DKVerdict v = DAGKnightConsensusSelect(vParents, DK_W_MAX, sel, strError);
        o.push_back(Pair("select_ms", sel.dMs));
        o.push_back(Pair("select_w", (int64_t)sel.nW));
        if (v == DK_VALID)
        {
            std::vector<uint256>::iterator it = std::find(vParents.begin(), vParents.end(), sel.hashSelected);
            if (it != vParents.end()) std::iter_swap(vParents.begin(), it);
            if (strMode == "wrong")
                std::iter_swap(vParents.begin(), vParents.begin() + 1);
            else
            {
                // a merge parent must be below the block (existing DAG rule)
                const int nSelHeight = mapBlockIndex[vParents[0]]->nHeight;
                std::vector<uint256> vKeep(1, vParents[0]);
                for (size_t i = 1; i < vParents.size(); i++)
                    if (mapBlockIndex[vParents[i]]->nHeight <= nSelHeight) vKeep.push_back(vParents[i]);
                o.push_back(Pair("dropped_higher", (int)(vParents.size() - vKeep.size())));
                vParents.swap(vKeep);
                CDKSelection sel2;
                if (vParents.size() > 1 && DAGKnightConsensusSelect(vParents, DK_W_MAX, sel2, strError) == DK_VALID)
                {
                    it = std::find(vParents.begin(), vParents.end(), sel2.hashSelected);
                    if (it != vParents.end()) std::iter_swap(vParents.begin(), it);
                    o.push_back(Pair("select_w", (int64_t)sel2.nW));
                }
            }
        }
        else
            o.push_back(Pair("select_error", strError));
    }
    tl_vRegtestTemplateParents = vParents;
    CBlock* ptmp = CreateNewBlock(pwalletMain);
    tl_vRegtestTemplateParents.clear();
    if (!ptmp)
        throw JSONRPCError(RPC_MISC_ERROR, "CreateNewBlock failed");
    std::unique_ptr<CBlock> pblock(ptmp);
    {
        LOCK(cs_main);
        std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(pblock->hashPrevBlock);
        if (mi == mapBlockIndex.end())
            throw JSONRPCError(RPC_MISC_ERROR, "primary parent missing");
        unsigned int nExtraNonce = (unsigned int)GetRand(1 << 30);
        IncrementExtraNonce(pblock.get(), mi->second, nExtraNonce);
    }
    CBigNum bnTarget;
    bnTarget.SetCompact(pblock->nBits);
    const uint256 hashTarget = bnTarget.getuint256();
    while (pblock->GetPoWHash() > hashTarget)
        ++pblock->nNonce;
    const uint256 hash = pblock->GetHash();
    o.push_back(Pair("hash", hash.GetHex()));
    o.push_back(Pair("primary", vParents[0].GetHex()));
    o.push_back(Pair("parents", (int)vParents.size()));
    {
        CDataStream ssBlock(SER_NETWORK, PROTOCOL_VERSION);
        ssBlock << *pblock;
        o.push_back(Pair("hex", HexStr(ssBlock.begin(), ssBlock.end())));
    }
    if (strMode == "hold")
        return o;
    if (strMode == "relay" || strMode == "autorelay" || strMode == "wrong")
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
            pnode->PushMessage("block", *pblock);
        o.push_back(Pair("relayed", (int)vNodes.size()));
        return o;
    }
    const int64_t t0 = GetTimeMicros();
    const bool fAccepted = ProcessBlock(NULL, pblock.get());
    o.push_back(Pair("accepted", fAccepted));
    o.push_back(Pair("process_ms", (GetTimeMicros() - t0) / 1000.0));
    {
        LOCK(cs_main);
        o.push_back(Pair("indexed", mapBlockIndex.count(hash) > 0));
        o.push_back(Pair("best", hashBestChain == hash));
    }
    if (strMode == "both" || strMode == "auto")
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
            pnode->PushMessage("block", *pblock);
    }
    return o;
}

Value submitblock(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "submitblock <hex data> [optional-params-obj]\n"
            "[optional-params-obj] parameter is currently ignored.\n"
            "Attempts to submit new block to network.\n"
            "See https://en.bitcoin.it/wiki/BIP_0022 for full specification.");

    vector<unsigned char> blockData(ParseHex(params[0].get_str()));
    CDataStream ssBlock(blockData, SER_NETWORK, PROTOCOL_VERSION);
    CBlock block;
    try {
        ssBlock >> block;
    }
    catch (std::exception &e) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Block decode failed");
    }

    // A template outrun by the tip is stale, not invalid: BIP22 reasons so a pool refetches.
    uint256 hashBestAtSubmit;
    {
        LOCK(cs_main);
        hashBestAtSubmit = hashBestChain;
        if (mapBlockIndex.count(block.GetHash()))
            return "duplicate";
        std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(block.hashPrevBlock);
        if (mi != mapBlockIndex.end() && mi->second && !block.vtx.empty() &&
            !IsDAGKnightConsensusActiveAtHeight(mi->second->nHeight + 1) &&
            !MergesetTemplateParentsValid(&block, mi->second))
            return "stale-template";
    }

    // A capsule CN payee is paid only by the template's coinbase payload.
    {
        LOCK(cs_main);
        if (block.hashPrevBlock == hashBestChain && pindexBest && !block.vtx.empty() &&
            IsCNPayeeActiveAtHeight(pindexBest->nHeight + 1))
        {
            CTxDB txdb("r");
            const std::shared_ptr<const CCNPayeeState> pState = GetMempoolCNPayeeState(txdb, pindexBest);
            CCNPayeeSelection winner;
            if (pState)
                SelectCNPayee(*pState, pindexBest->nHeight, GetCNPayeeSeed(pindexBest), winner);
            const CTransaction& coinbase = block.vtx[0];
            if (winner.kind == CN_PAYEE_CAPSULE &&
                (!coinbase.IsPrivacyVNext() || coinbase.privacyVNext.vchPayload.empty()))
                return "bad-cb-cn-capsule-missing";
        }
    }

    tl_strCNPaymentReject.clear();
    bool fAccepted = ProcessBlock(NULL, &block);
    if (!fAccepted)
    {
        if (block.hashPrevBlock != hashBestAtSubmit)
            return "stale-prevblk";
        return tl_strCNPaymentReject.empty() ? "rejected" : tl_strCNPaymentReject;
    }

    return Value::null;
}

Value finalityprovision(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 3)
        throw runtime_error(
            "finalityprovision <true|false> [fromaddress] [amount]\n"
            "Consent (true) or withdraw consent (false) to provisioning a note designated\n"
            "for finality voting. Shielding is one-way: a minimal set of coins from ONE\n"
            "transparent address becomes a vote note of floor x (1 + 5..50%) plus a\n"
            "shielded remainder, with no transparent change. [amount] caps the total input\n"
            "(default 2 x floor + fee). Needs a full unlock. With consent, one attempt runs\n"
            "now; later attempts run on the provisioning timer.\n");
    if (!pwalletMain)
        throw JSONRPCError(RPC_WALLET_ERROR, "no wallet");
    const bool fConsent = params[0].get_bool();
    const std::string strFrom = params.size() > 1 ? params[1].get_str() : std::string();
    const int64_t nAmount = params.size() > 2 ? AmountFromValue(params[2]) : 0;
    std::string strError;
    if (!pwalletMain->SetVoteProvisionConsent(fConsent, strFrom, nAmount, strError))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strError);
    Object result;
    result.push_back(Pair("consent", fConsent));
    if (fConsent)
    {
        std::string strStatus;
        const bool fBroadcast = pwalletMain->MaybeProvisionVoteNote(true, strStatus);
        result.push_back(Pair("broadcast", fBroadcast));
        result.push_back(Pair("status", strStatus));
    }
    const CVoteProvisionState state = pwalletMain->GetVoteProvisionState();
    result.push_back(Pair("failures", state.nFailures));
    if (state.txidInProgress != 0)
        result.push_back(Pair("txid", state.txidInProgress.GetHex()));
    return result;
}

Value finalityvotenote(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "finalityvotenote <designate|undesignate|list> [txid:index]\n"
            "Mark or unmark an IV5 note as designated for finality voting. Under\n"
            "-finalityvotemode=auto a private-finality epoch votes only with designated\n"
            "notes; each vote spends and reissues its note every epoch with a hot key.\n"
            "list returns counts only.\n");
    if (!pwalletMain)
        throw JSONRPCError(RPC_WALLET_ERROR, "no wallet");
    const std::string strAction = params[0].get_str();
    if (strAction == "list")
    {
        int nHeight = 0;
        {
            LOCK(cs_main);
            nHeight = nBestHeight;
        }
        const int64_t nFloor = GetFinalityMinVoteWeight(nHeight + 1);
        int nEligible = 0;
        int nDelay = 0;
        int nOwned = 0;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            nOwned = pwalletMain->CountOwnedDesignatedVoteNotes(nFloor, nHeight, nEligible, nDelay);
        }
        Object result;
        result.push_back(Pair("designated", nOwned));
        result.push_back(Pair("eligible_now", nEligible));
        result.push_back(Pair("delay_remaining_blocks", nDelay));
        result.push_back(Pair("any_note", GetBoolArg("-finalityvoteanynote", false)));
        return result;
    }
    if (strAction != "designate" && strAction != "undesignate")
        throw JSONRPCError(RPC_INVALID_PARAMETER, "action must be designate, undesignate or list");
    if (params.size() < 2)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "an outpoint txid:index is required");
    const std::string strOutpoint = params[1].get_str();
    const size_t nColon = strOutpoint.find(':');
    if (nColon == std::string::npos || nColon != 64)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint must be txid:index");
    if (!IsHex(strOutpoint.substr(0, nColon)))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint txid must be hex");
    const uint256 txhash(strOutpoint.substr(0, nColon));
    const std::string strIndex = strOutpoint.substr(nColon + 1);
    if (strIndex.empty() || strIndex.size() > 10 ||
        strIndex.find_first_not_of("0123456789") != std::string::npos ||
        strtoull(strIndex.c_str(), NULL, 10) > 0xFFFFFFFFULL)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "bad output index");
    const uint32_t nIndex = (uint32_t)strtoull(strIndex.c_str(), NULL, 10);
    std::string strError;
    if (!pwalletMain->SetVoteNoteDesignation(txhash, nIndex,
                                             strAction == "designate", strError))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strError);
    return Value::null;
}
