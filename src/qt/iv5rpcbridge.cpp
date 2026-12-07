#include "iv5rpcbridge.h"

#include <atomic>

#include "innovarpc.h"
#include "main.h"
#include "nullsend_driver.h"
#include "privacy_vnext/iv5_protocol.h"
#include "util.h"

#include "json/json_spirit_value.h"
#include "json/json_spirit_writer_template.h"
#include "json/json_spirit_reader_template.h"

#include <QObject>
#include <QAbstractButton>
#include <QAbstractSpinBox>
#include <QComboBox>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QTextEdit>
#include <QThreadPool>
#include <string>
#include <vector>

namespace
{

// The verbs the v5 GUI surfaces are allowed to reach. Everything the GUI
// can drive is here, so widening the GUI's reach is one edit in one place.
const char* kAllowedMethods[] = {
    "z_iv5transfer",
    "z_shieldall",
    "z_migratetopool",
    "z_getnewiv5address",
    "z_getshieldedinfo",
    "z_rescaniv5",
    "z_createiv5seed",
    "z_exportiv5seed",
    "z_importiv5seed",
    "z_exportphrase",
    "z_importphrase",
    "z_adoptphrase",
    "getfinalityinfo",
    "collateralnode",
    "name_rendezvous",
    "name_rendezvous_encode",
    "name_commit",
    "name_reveal",
    "name_seal",
    "name_service_encode",
    "name_recipientkey",
    "name_resolve",
    "mixprepare",
    "mixjoin",
    "mixstatus",
    "mixsettings",
    "mixsetsetting",
    "mixproxystatus",
    "mixlistrounds",
    "mixnotes",
    "mixcancel",
    "mixclear",
    "z_listiv5holds",
    "z_holdiv5note",
    "z_exportiv5viewingkey",
    "z_importiv5viewingkey",
    "z_listiv5viewingkeys",
    "delegatestake",
    "listcoldutxos",
    "getcoldstakinginfo",
    "revokecoldstaking",
    NULL
};

bool IsAllowed(const std::string& strMethod)
{
    for (int i = 0; kAllowedMethods[i] != NULL; i++)
        if (strMethod == kAllowedMethods[i])
            return true;
    return false;
}

const json_spirit::Value* Find(const json_spirit::Object& obj, const std::string& key)
{
    for (json_spirit::Object::const_iterator it = obj.begin(); it != obj.end(); ++it)
        if (it->name_ == key)
            return &it->value_;
    return NULL;
}

void ReadInt(const json_spirit::Object& obj, const char* key, int& out)
{
    const json_spirit::Value* v = Find(obj, key);
    if (v == NULL)
        return;
    if (v->type() == json_spirit::int_type)
        out = (int)v->get_int64();
    else if (v->type() == json_spirit::real_type)
        out = (int)v->get_real();
}

void ReadBool(const json_spirit::Object& obj, const char* key, bool& out)
{
    const json_spirit::Value* v = Find(obj, key);
    if (v != NULL && v->type() == json_spirit::bool_type)
        out = v->get_bool();
}

void ReadStr(const json_spirit::Object& obj, const char* key, QString& out)
{
    const json_spirit::Value* v = Find(obj, key);
    if (v != NULL && v->type() == json_spirit::str_type)
        out = QString::fromStdString(v->get_str());
}

void ReadInt64(const json_spirit::Object& obj, const char* key, qint64& out)
{
    const json_spirit::Value* v = Find(obj, key);
    if (v == NULL)
        return;
    if (v->type() == json_spirit::int_type)
        out = (qint64)v->get_int64();
    else if (v->type() == json_spirit::real_type)
        out = (qint64)v->get_real();
}

void ReadStrList(const json_spirit::Object& obj, const char* key, QStringList& out)
{
    const json_spirit::Value* v = Find(obj, key);
    if (v == NULL || v->type() != json_spirit::array_type)
        return;
    const json_spirit::Array& arr = v->get_array();
    for (size_t i = 0; i < arr.size(); i++)
        if (arr[i].type() == json_spirit::str_type)
            out << QString::fromStdString(arr[i].get_str());
}

void ReadReal(const json_spirit::Object& obj, const char* key, double& out, bool& haveOut)
{
    const json_spirit::Value* v = Find(obj, key);
    if (v == NULL)
        return;
    if (v->type() == json_spirit::real_type)
    {
        out = v->get_real();
        haveOut = true;
    }
    else if (v->type() == json_spirit::int_type)
    {
        out = (double)v->get_int64();
        haveOut = true;
    }
}

// Runs a whitelisted RPC and hands back the parsed reply.
bool Execute(const QString& method, const QStringList& params,
             json_spirit::Value& valueOut, QString& errorOut)
{
    errorOut.clear();
    if (fShutdown)
    {
        errorOut = QObject::tr("The node is shutting down.");
        return false;
    }

    const std::string strMethod = method.toStdString();
    if (!IsAllowed(strMethod))
    {
        errorOut = QObject::tr("RPC method '%1' is not reachable from the GUI").arg(method);
        return false;
    }

    std::vector<std::string> vParams;
    for (int i = 0; i < params.size(); i++)
        vParams.push_back(params.at(i).toStdString());

    try
    {
        valueOut = tableRPC.execute(strMethod, RPCConvertValues(strMethod, vParams));
        return true;
    }
    catch (json_spirit::Object& objError)
    {
        const json_spirit::Value* v = Find(objError, "message");
        if (v != NULL && v->type() == json_spirit::str_type)
            errorOut = QString::fromStdString(v->get_str());
        else
            errorOut = QObject::tr("the node refused the call without a reason");
        return false;
    }
    catch (std::exception& e)
    {
        errorOut = QString::fromStdString(e.what());
        return false;
    }
}

} // namespace

namespace Iv5Rpc
{

FinalitySnapshot::FinalitySnapshot() :
    nHeight(-1),
    nEpoch(-1),
    nEpochInterval(0),
    nFinalizedHeight(-1),
    nFinalizedEpoch(-1),
    strTier(QObject::tr("unknown")),
    nConsecutiveHardEpochs(0),
    nTransparentVotes(0),
    nPrivateVotes(0),
    nVoters(0),
    fBoundaryAActive(false),
    fBoundaryBActive(false),
    fCommitteeSeated(false),
    nCommitteeSeats(0),
    nCommitteeThresholdM(0),
    nCommitteeTermEpoch(-1),
    nCommitteeTermEpochs(0),
    fHaveNextDraw(false),
    nNextTermEpoch(-1),
    nNextAnchorHeight(-1),
    nNextRegistryRows(0),
    nNextRowsRequired(0),
    fNextSeated(false),
    nCertificates(0),
    nPrivateCertificates(0),
    fPrivateCertificatePresent(false),
    fPendingPrivateCertificatePresent(false),
    nCertificateVersion(0),
    strCertificateSource(QObject::tr("unknown")),
    strPrivatePromotionStatus(QObject::tr("unknown")),
    strEpochStateHealth(QObject::tr("unknown")),
    fPrivateFinalityActive(false),
    nNoteVotes(0),
    nNoteVoteEpochCap(0),
    nQuorumReference(0)
{
}

QString FinalitySnapshot::LaneDescription() const
{
    if (fPrivateCertificatePresent || nPrivateCertificates > 0)
        return QObject::tr("private (committee tally), certificate version %1")
                   .arg(nCertificateVersion);
    if (fPendingPrivateCertificatePresent)
        return QObject::tr("a private certificate is assembled but no block carries it yet");
    if (nCertificates > 0)
        return QObject::tr("transparent (public tally), %1 certificate(s) this epoch")
                   .arg(nCertificates);
    return QObject::tr("none: no certificate for this epoch");
}

PoolSnapshot::PoolSnapshot() :
    fHaveBalance(false),
    dBalance(0.0),
    dUnconfirmed(0.0),
    nNoteCount(0),
    fSeedUnlocked(false),
    nScanGapHeight(-1),
    fHavePoolValue(false),
    dPoolValue(0.0),
    fBoundaryBActive(false),
    fTransactionsAccepted(false),
    fUnshieldRetired(false),
    nUnshieldRetirementHeight(PRIVACY_VNEXT_HEIGHT_UNSET),
    fSeedPresent(false),
    fTransparentHd(false),
    nTransparentKeysNotCovered(-1),
    fMigrationWindowOpen(false),
    nMigrationEndHeight(0),
    nMigrationMaxPerBlock(0)
{
}

bool PoolSnapshot::UnshieldRetirementScheduled() const
{
    return nUnshieldRetirementHeight != PRIVACY_VNEXT_HEIGHT_UNSET;
}

bool FetchFinality(FinalitySnapshot& out, QString& errorOut)
{
    json_spirit::Value value;
    if (!Execute("getfinalityinfo", QStringList(), value, errorOut))
        return false;
    if (value.type() != json_spirit::obj_type)
    {
        errorOut = QObject::tr("getfinalityinfo did not return an object");
        return false;
    }

    const json_spirit::Object& obj = value.get_obj();
    ReadInt(obj, "height", out.nHeight);
    ReadInt(obj, "epoch", out.nEpoch);
    ReadInt(obj, "epoch_interval", out.nEpochInterval);
    ReadInt(obj, "finalized_height", out.nFinalizedHeight);
    ReadInt(obj, "finalized_epoch", out.nFinalizedEpoch);
    ReadStr(obj, "finalized_hash", out.strFinalizedHash);
    ReadStr(obj, "finality_tier", out.strTier);
    ReadInt(obj, "consecutive_hard_epochs", out.nConsecutiveHardEpochs);
    ReadInt(obj, "transparent_votes", out.nTransparentVotes);
    ReadInt(obj, "private_votes", out.nPrivateVotes);
    ReadInt(obj, "current_epoch_voters", out.nVoters);
    ReadBool(obj, "boundary_a_active", out.fBoundaryAActive);
    ReadBool(obj, "boundary_b_active", out.fBoundaryBActive);
    ReadBool(obj, "committee_seated", out.fCommitteeSeated);
    ReadInt(obj, "committee_seat_count", out.nCommitteeSeats);
    ReadInt(obj, "committee_threshold_m", out.nCommitteeThresholdM);
    ReadInt(obj, "committee_term_epoch", out.nCommitteeTermEpoch);
    ReadInt(obj, "committee_term_epochs", out.nCommitteeTermEpochs);
    ReadStr(obj, "committee_set_hash", out.strCommitteeSetHash);

    const json_spirit::Value* seats = Find(obj, "committee_seats");
    if (seats != NULL && seats->type() == json_spirit::array_type)
    {
        const json_spirit::Array& arr = seats->get_array();
        for (size_t i = 0; i < arr.size(); i++)
            if (arr[i].type() == json_spirit::str_type)
                out.vSeatKeys << QString::fromStdString(arr[i].get_str());
    }
    ReadBool(obj, "private_certificate_present", out.fPrivateCertificatePresent);
    ReadBool(obj, "private_finality_active", out.fPrivateFinalityActive);
    ReadInt(obj, "current_epoch_note_votes", out.nNoteVotes);
    ReadInt(obj, "note_vote_epoch_cap", out.nNoteVoteEpochCap);
    ReadInt(obj, "quorum_reference_count", out.nQuorumReference);
    ReadBool(obj, "pending_private_certificate_present",
             out.fPendingPrivateCertificatePresent);
    ReadInt(obj, "tally_certificate_version", out.nCertificateVersion);
    ReadStr(obj, "tally_certificate_source", out.strCertificateSource);
    ReadStr(obj, "private_promotion_status", out.strPrivatePromotionStatus);
    ReadStr(obj, "epoch_state_health", out.strEpochStateHealth);

    // Absent when the draw itself fails, which is not the same as a thin registry:
    // the panel says so rather than showing zero rows.
    const json_spirit::Value* draw = Find(obj, "committee_next_term_draw");
    if (draw != NULL && draw->type() == json_spirit::obj_type)
    {
        const json_spirit::Object& next = draw->get_obj();
        out.fHaveNextDraw = true;
        ReadInt(next, "term_epoch", out.nNextTermEpoch);
        ReadInt(next, "anchor_height", out.nNextAnchorHeight);
        ReadInt(next, "registry_rows", out.nNextRegistryRows);
        ReadInt(next, "rows_required", out.nNextRowsRequired);
        ReadBool(next, "seated", out.fNextSeated);
    }

    const json_spirit::Value* certs = Find(obj, "tally_certificates");
    if (certs != NULL && certs->type() == json_spirit::array_type)
    {
        const json_spirit::Array& arr = certs->get_array();
        out.nCertificates = (int)arr.size();
        for (size_t i = 0; i < arr.size(); i++)
        {
            if (arr[i].type() != json_spirit::obj_type)
                continue;
            bool fPrivate = false;
            ReadBool(arr[i].get_obj(), "private_weight", fPrivate);
            // A v4 note-tally certificate never sets private_weight, so identify
            // it by its version and seated committee instead.
            int nVer = 0;
            ReadInt(arr[i].get_obj(), "version", nVer);
            QString strSetHash;
            ReadStr(arr[i].get_obj(), "committee_set_hash", strSetHash);
            const bool fNoteLane =
                nVer >= 4 && !strSetHash.isEmpty() &&
                strSetHash.count(QChar('0')) != strSetHash.size();
            if (fPrivate || fNoteLane)
            {
                out.nPrivateCertificates++;
                if (nVer > out.nCertificateVersion)
                    out.nCertificateVersion = nVer;
            }
        }
    }
    return true;
}

bool FetchPool(PoolSnapshot& out, QString& errorOut)
{
    json_spirit::Value value;
    if (!Execute("z_getshieldedinfo", QStringList(), value, errorOut))
        return false;
    if (value.type() != json_spirit::obj_type)
    {
        errorOut = QObject::tr("z_getshieldedinfo did not return an object");
        return false;
    }

    const json_spirit::Object& obj = value.get_obj();
    ReadReal(obj, "privacy_vnext_balance", out.dBalance, out.fHaveBalance);
    bool fHaveUnconfirmed = false;
    ReadReal(obj, "privacy_vnext_unconfirmed_balance", out.dUnconfirmed, fHaveUnconfirmed);
    ReadInt(obj, "privacy_vnext_note_count", out.nNoteCount);
    ReadBool(obj, "privacy_vnext_seed_unlocked", out.fSeedUnlocked);
    ReadInt(obj, "privacy_vnext_scan_gap_height", out.nScanGapHeight);
    ReadReal(obj, "privacy_vnext_pool_value", out.dPoolValue, out.fHavePoolValue);
    ReadBool(obj, "boundary_b_active", out.fBoundaryBActive);
    ReadBool(obj, "privacy_vnext_transactions_accepted", out.fTransactionsAccepted);
    ReadBool(obj, "privacy_vnext_fee_note_active", out.fUnshieldRetired);
    ReadInt(obj, "privacy_vnext_fee_note_height", out.nUnshieldRetirementHeight);
    ReadBool(obj, "privacy_vnext_wallet_seed_present", out.fSeedPresent);
    ReadStr(obj, "privacy_vnext_wallet_key_management_state", out.strKeyState);
    ReadBool(obj, "privacy_vnext_wallet_transparent_hd", out.fTransparentHd);
    ReadInt(obj, "privacy_vnext_wallet_transparent_keys_not_covered",
            out.nTransparentKeysNotCovered);
    ReadBool(obj, "migration_window_open", out.fMigrationWindowOpen);
    ReadInt(obj, "migration_end_height", out.nMigrationEndHeight);
    ReadInt(obj, "migration_max_per_block", out.nMigrationMaxPerBlock);
    return true;
}

bool FetchColdStaking(ColdStakingInfo& out, QString& errorOut)
{
    out = ColdStakingInfo();
    json_spirit::Value value;
    if (!Execute("getcoldstakinginfo", QStringList(), value, errorOut))
        return false;
    if (value.type() != json_spirit::obj_type)
    {
        errorOut = QObject::tr("getcoldstakinginfo did not return an object");
        return false;
    }
    const json_spirit::Object& obj = value.get_obj();
    bool fHave = false;
    ReadBool(obj, "enabled", out.fEnabled);
    ReadInt(obj, "fork_height", out.nForkHeight);
    ReadInt(obj, "current_height", out.nHeight);
    ReadReal(obj, "cold_staking_balance", out.dBalance, fHave);
    ReadInt(obj, "staker_utxo_count", out.nStakerUtxos);
    ReadInt(obj, "owner_utxo_count", out.nOwnerUtxos);
    return true;
}

bool FetchColdUtxos(QList<ColdUtxo>& out, QString& errorOut)
{
    out.clear();
    json_spirit::Value value;
    if (!Execute("listcoldutxos", QStringList(), value, errorOut))
        return false;
    if (value.type() != json_spirit::array_type)
    {
        errorOut = QObject::tr("listcoldutxos did not return an array");
        return false;
    }
    const json_spirit::Array& arr = value.get_array();
    for (size_t i = 0; i < arr.size(); i++)
    {
        if (arr[i].type() != json_spirit::obj_type)
            continue;
        const json_spirit::Object& o = arr[i].get_obj();
        ColdUtxo row;
        bool fHave = false;
        ReadStr(o, "txid", row.strTxid);
        ReadInt(o, "vout", row.nVout);
        ReadReal(o, "amount", row.dAmount, fHave);
        ReadStr(o, "staker_address", row.strStaker);
        ReadStr(o, "owner_address", row.strOwner);
        ReadBool(o, "is_staker", row.fIsStaker);
        ReadBool(o, "is_owner", row.fIsOwner);
        ReadInt(o, "confirmations", row.nConfirmations);
        out << row;
    }
    return true;
}

QList<MixTier> MixTiers()
{
    const CMixPolicy policy = CMixPolicy::Standard();
    QList<MixTier> out;
    for (size_t i = 0; i < policy.vDenominations.size(); i++)
    {
        MixTier tier;
        tier.nDenomination = (qint64)policy.vDenominations[i];
        tier.nNoteAmount = (qint64)(policy.vDenominations[i] + policy.nFeeSharePerSeat);
        out << tier;
    }
    return out;
}

QString FormatInn(qint64 nAmount)
{
    return QString::fromStdString(FormatMoney(nAmount));
}

int MixDirectoriesConfigured()
{
    CMixSettings running;
    bool fRunning = false;
    GetRunningMixSettings(running, fRunning);
    return (int)running.vDirectories.size();
}

bool FetchMix(MixSnapshot& out, QString& errorOut)
{
    out = MixSnapshot();
    if (fShutdown)
    {
        errorOut = QObject::tr("The node is shutting down.");
        return false;
    }
    json_spirit::Value value;
    if (!Execute("mixstatus", QStringList(), value, errorOut))
        return false;
    if (value.type() != json_spirit::obj_type)
    {
        errorOut = QObject::tr("mixstatus did not return an object");
        return false;
    }
    const json_spirit::Object& obj = value.get_obj();
    ReadInt(obj, "directoryentries", out.nDirectoryEntries);
    ReadInt(obj, "records", out.nRecords);
    ReadBool(obj, "running", out.fRunning);
    ReadInt(obj, "directories", out.nDirectories);
    ReadStr(obj, "proxy", out.strProxy);
    ReadStr(obj, "proxy_source", out.strProxySource);
    const json_spirit::Value* jobs = Find(obj, "jobs");
    if (jobs != NULL && jobs->type() == json_spirit::array_type)
    {
        const json_spirit::Array& arr = jobs->get_array();
        for (size_t i = 0; i < arr.size(); i++)
        {
            if (arr[i].type() != json_spirit::obj_type)
                continue;
            const json_spirit::Object& o = arr[i].get_obj();
            MixJob job;
            ReadInt64(o, "id", job.nId);
            ReadInt64(o, "started", job.nStarted);
            ReadInt64(o, "updated", job.nUpdated);
            ReadBool(o, "finished", job.fFinished);
            ReadBool(o, "cancelled", job.fCancelled);
            ReadBool(o, "cancel_pending", job.fCancelPending);
            ReadStr(o, "role", job.strRole);
            ReadStr(o, "state", job.strState);
            ReadStr(o, "status", job.strStatus);
            ReadStr(o, "round", job.strRound);
            const json_spirit::Value* slot = Find(o, "recordslot");
            if (slot != NULL && slot->type() == json_spirit::int_type)
                job.nRecordSlot = slot->get_int64();
            out.vJobs << job;
        }
    }
    return true;
}

bool FetchMixSettings(MixSettingsView& out, QString& errorOut)
{
    out = MixSettingsView();
    json_spirit::Value value;
    if (!Execute("mixsettings", QStringList(), value, errorOut))
        return false;
    if (value.type() != json_spirit::obj_type)
    {
        errorOut = QObject::tr("mixsettings did not return an object");
        return false;
    }
    const json_spirit::Object& obj = value.get_obj();
    ReadBool(obj, "running", out.fRunning);
    ReadBool(obj, "restart_required", out.fRestartRequired);
    ReadStr(obj, "settings_file", out.strSettingsFile);
    const json_spirit::Value* current = Find(obj, "current");
    if (current != NULL && current->type() == json_spirit::obj_type)
    {
        ReadStrList(current->get_obj(), "directories", out.vDirectories);
        ReadStr(current->get_obj(), "proxy", out.strProxy);
        ReadStr(current->get_obj(), "proxy_source", out.strProxySource);
    }
    const json_spirit::Value* next = Find(obj, "next_start");
    if (next != NULL && next->type() == json_spirit::obj_type)
    {
        ReadStrList(next->get_obj(), "directories", out.vNextDirectories);
        ReadStr(next->get_obj(), "proxy", out.strNextProxy);
    }
    return true;
}

bool FetchMixProxy(MixProxyView& out, QString& errorOut)
{
    out = MixProxyView();
    json_spirit::Value value;
    if (!Execute("mixproxystatus", QStringList(), value, errorOut))
        return false;
    if (value.type() != json_spirit::obj_type)
    {
        errorOut = QObject::tr("mixproxystatus did not return an object");
        return false;
    }
    const json_spirit::Object& obj = value.get_obj();
    ReadStr(obj, "proxy", out.strProxy);
    ReadStr(obj, "source", out.strSource);
    ReadBool(obj, "reachable", out.fReachable);
    ReadBool(obj, "socks5", out.fSocks5);
    ReadBool(obj, "isolation", out.fIsolation);
    ReadBool(obj, "ready", out.fReady);
    ReadInt64(obj, "latency_ms", out.nLatencyMs);
    ReadStr(obj, "error", out.strError);
    return true;
}

bool FetchMixRounds(QList<MixRoundRow>& out, QStringList& failuresOut, QString& errorOut)
{
    out.clear();
    failuresOut.clear();
    json_spirit::Value value;
    if (!Execute("mixlistrounds", QStringList(), value, errorOut))
        return false;
    if (value.type() != json_spirit::obj_type)
    {
        errorOut = QObject::tr("mixlistrounds did not return an object");
        return false;
    }
    const json_spirit::Object& obj = value.get_obj();
    const json_spirit::Value* rounds = Find(obj, "rounds");
    if (rounds != NULL && rounds->type() == json_spirit::array_type)
    {
        const json_spirit::Array& arr = rounds->get_array();
        for (size_t i = 0; i < arr.size(); i++)
        {
            if (arr[i].type() != json_spirit::obj_type)
                continue;
            const json_spirit::Object& o = arr[i].get_obj();
            MixRoundRow row;
            bool fHave = false;
            ReadStr(o, "round", row.strRound);
            ReadStr(o, "coordinator", row.strCoordinator);
            ReadInt64(o, "recordslot", row.nRecordSlot);
            ReadReal(o, "denomination", row.dDenomination, fHave);
            ReadReal(o, "note_amount", row.dNoteAmount, fHave);
            ReadInt(o, "seats", row.nSeats);
            ReadInt64(o, "starts", row.nStarts);
            ReadInt64(o, "join_closes", row.nJoinCloses);
            ReadInt64(o, "ends", row.nEnds);
            ReadStr(o, "record", row.strRecord);
            ReadBool(o, "joinable", row.fJoinable);
            ReadInt(o, "eligible_notes", row.nEligibleNotes);
            ReadStrList(o, "directories", row.vDirectories);
            out << row;
        }
    }
    const json_spirit::Value* failed = Find(obj, "failed");
    if (failed != NULL && failed->type() == json_spirit::array_type)
    {
        const json_spirit::Array& arr = failed->get_array();
        for (size_t i = 0; i < arr.size(); i++)
        {
            if (arr[i].type() != json_spirit::obj_type)
                continue;
            QString strDir, strError;
            ReadStr(arr[i].get_obj(), "directory", strDir);
            ReadStr(arr[i].get_obj(), "error", strError);
            failuresOut << QObject::tr("%1: %2").arg(strDir).arg(strError);
        }
    }
    return true;
}

bool FetchMixNotes(const QString& strRound, QList<MixNoteRow>& out, QString& errorOut)
{
    out.clear();
    if (fShutdown)
    {
        errorOut = QObject::tr("The node is shutting down.");
        return false;
    }
    json_spirit::Value value;
    QStringList params;
    if (!strRound.isEmpty())
        params << strRound;
    if (!Execute("mixnotes", params, value, errorOut))
        return false;
    if (value.type() != json_spirit::obj_type)
    {
        errorOut = QObject::tr("mixnotes did not return an object");
        return false;
    }
    const json_spirit::Value* notes = Find(value.get_obj(), "notes");
    if (notes == NULL || notes->type() != json_spirit::array_type)
        return true;
    const json_spirit::Array& arr = notes->get_array();
    for (size_t i = 0; i < arr.size(); i++)
    {
        if (arr[i].type() != json_spirit::obj_type)
            continue;
        const json_spirit::Object& o = arr[i].get_obj();
        MixNoteRow row;
        bool fHave = false;
        ReadStr(o, "note", row.strNote);
        ReadReal(o, "amount", row.dAmount, fHave);
        ReadInt(o, "height", row.nHeight);
        ReadBool(o, "prepared", row.fPrepared);
        ReadBool(o, "in_tree", row.fInTree);
        ReadBool(o, "usable", row.fUsable);
        ReadStr(o, "reason", row.strReason);
        ReadInt(o, "eligible_height", row.nEligibleHeight);
        ReadInt(o, "eligible_in_blocks", row.nEligibleInBlocks);
        ReadInt64(o, "eligible_time", row.nEligibleTime);
        row.fHaveRound = Find(o, "eligible") != NULL;
        ReadBool(o, "eligible", row.fEligible);
        ReadStr(o, "round_reason", row.strRoundReason);
        out << row;
    }
    return true;
}

bool FetchHolds(QList<HeldNote>& out, QString& errorOut)
{
    out.clear();
    if (fShutdown)
    {
        errorOut = QObject::tr("The node is shutting down.");
        return false;
    }
    json_spirit::Value value;
    if (!Execute("z_listiv5holds", QStringList(), value, errorOut))
        return false;
    if (value.type() != json_spirit::array_type)
    {
        errorOut = QObject::tr("z_listiv5holds did not return an array");
        return false;
    }
    const json_spirit::Array& arr = value.get_array();
    for (size_t i = 0; i < arr.size(); i++)
    {
        if (arr[i].type() != json_spirit::obj_type)
            continue;
        const json_spirit::Object& o = arr[i].get_obj();
        HeldNote note;
        ReadStr(o, "note", note.strNote);
        ReadReal(o, "amount", note.dAmount, note.fHaveAmount);
        ReadBool(o, "spent", note.fSpent);
        out << note;
    }
    return true;
}

bool MixJob::Terminal() const
{
    const int n = strState.toInt();
    if (strRole == "seat")
        return !strState.isEmpty() && (n == MIX_SEAT_DONE || n == MIX_SEAT_FAILED);
    return !strState.isEmpty() && (n == MIX_COORD_DONE || n == MIX_COORD_FAILED);
}

QString MixJob::StateName() const
{
    if (strState.isEmpty())
        return QObject::tr("starting");
    const int n = strState.toInt();
    if (strRole == "seat")
    {
        switch (n)
        {
        case MIX_SEAT_FINDING:     return QObject::tr("finding the round");
        case MIX_SEAT_READY:       return QObject::tr("announcement checked");
        case MIX_SEAT_BEGUN:       return QObject::tr("proved");
        case MIX_SEAT_JOINED:      return QObject::tr("joined");
        case MIX_SEAT_VIEWED:      return QObject::tr("view signed");
        case MIX_SEAT_CONSTRUCTED: return QObject::tr("output built");
        case MIX_SEAT_TOKENED:     return QObject::tr("token received");
        case MIX_SEAT_REGISTERED:  return QObject::tr("output registered");
        case MIX_SEAT_APPROVED:    return QObject::tr("prefix approved");
        case MIX_SEAT_PROVED:      return QObject::tr("balance proof sent");
        case MIX_SEAT_NONCED:      return QObject::tr("nonce sent");
        case MIX_SEAT_RESPONDED:   return QObject::tr("final share sent");
        case MIX_SEAT_DONE:        return QObject::tr("done");
        case MIX_SEAT_FAILED:      return QObject::tr("failed");
        }
    }
    else
    {
        switch (n)
        {
        case MIX_COORD_WAITING:   return QObject::tr("waiting to plan");
        case MIX_COORD_PUBLISHED: return QObject::tr("record published");
        case MIX_COORD_UPLOADED:  return QObject::tr("round open");
        case MIX_COORD_DONE:      return QObject::tr("done");
        case MIX_COORD_FAILED:    return QObject::tr("failed");
        }
    }
    return QObject::tr("state %1").arg(strState);
}

QList<QPointer<QWidget> > DisableControls(QWidget* root)
{
    QList<QPointer<QWidget> > out;
    if (root == 0)
        return out;
    const QList<QWidget*> all = root->findChildren<QWidget*>();
    for (QWidget* w : all)
    {
        if (!w->isEnabled())
            continue;
        if (qobject_cast<QAbstractButton*>(w) || qobject_cast<QLineEdit*>(w) ||
            qobject_cast<QPlainTextEdit*>(w) || qobject_cast<QTextEdit*>(w) ||
            qobject_cast<QAbstractSpinBox*>(w) || qobject_cast<QComboBox*>(w))
        {
            w->setEnabled(false);
            out << QPointer<QWidget>(w);
        }
    }
    return out;
}

void RestoreControls(const QList<QPointer<QWidget> >& controls)
{
    for (const QPointer<QWidget>& w : controls)
        if (w)
            w->setEnabled(true);
}

QThreadPool* Pool()
{
    static QThreadPool* pool = NULL;
    if (!pool)
    {
        pool = new QThreadPool();
        pool->setMaxThreadCount(2);
    }
    return pool;
}

QThreadPool* ProvePool()
{
    static QThreadPool* pool = NULL;
    if (!pool)
    {
        pool = new QThreadPool();
        pool->setMaxThreadCount(1);
    }
    return pool;
}

QThreadPool* LongPool()
{
    static QThreadPool* pool = NULL;
    if (!pool)
    {
        pool = new QThreadPool();
        pool->setMaxThreadCount(2);
    }
    return pool;
}

bool IsProvingMethod(const QString& method)
{
    static const char* kProving[] = {
        "z_iv5transfer", "z_shieldall", "z_migratetopool", "z_holdiv5note",
        "mixprepare", "mixjoin", "name_rendezvous", NULL
    };
    for (int i = 0; kProving[i] != NULL; i++)
        if (method == QLatin1String(kProving[i]))
            return true;
    return false;
}

static std::atomic<bool> fPoolClosed(false);

bool Closed()
{
    return fPoolClosed.load();
}

static bool fWalletOpInFlight = false;

bool BeginWalletOp()
{
    if (fWalletOpInFlight)
        return false;
    fWalletOpInFlight = true;
    return true;
}

void EndWalletOp()
{
    fWalletOpInFlight = false;
}

bool WalletOpInFlight()
{
    return fWalletOpInFlight;
}

void WaitIdle()
{
    fPoolClosed = true;
    LongPool()->waitForDone();
    Pool()->waitForDone();
    ProvePool()->waitForDone();
}

bool Call(const QString& method, const QStringList& params,
          QString& resultOut, QString& errorOut)
{
    // Widgets poll on timers that outlive the core's shutdown.
    if (fShutdown)
    {
        errorOut = QObject::tr("The node is shutting down.");
        return false;
    }
    json_spirit::Value value;
    if (!Execute(method, params, value, errorOut))
        return false;

    if (value.type() == json_spirit::null_type)
        resultOut.clear();
    else if (value.type() == json_spirit::str_type)
        resultOut = QString::fromStdString(value.get_str());
    else
        resultOut = QString::fromStdString(json_spirit::write_string(value, true));
    return true;
}

bool ParseMigrateReport(const QString& jsonObject, MigrateReport& out)
{
    out = MigrateReport();
    json_spirit::Value value;
    if (!json_spirit::read_string(jsonObject.toStdString(), value) ||
        value.type() != json_spirit::obj_type)
        return false;
    const json_spirit::Object& obj = value.get_obj();
    bool fHave = false;
    ReadInt(obj, "sent", out.nSent);
    ReadReal(obj, "shielded", out.dShielded, fHave);
    ReadBool(obj, "more", out.fMore);
    ReadBool(obj, "complete", out.fComplete);
    ReadReal(obj, "unaddressed_value", out.dUnaddressedValue, fHave);
    ReadReal(obj, "watchonly_value", out.dWatchOnlyValue, fHave);
    ReadReal(obj, "immature_value", out.dImmatureValue, fHave);
    ReadReal(obj, "unconfirmed_value", out.dUnconfirmedValue, fHave);
    ReadReal(obj, "locked_value", out.dLockedValue, fHave);
    ReadInt(obj, "free_sent", out.nFreeSent);
    ReadInt(obj, "free_retry_after", out.nFreeRetryAfter);
    const json_spirit::Value* v = Find(obj, "skipped");
    if (v != NULL && v->type() == json_spirit::array_type)
    {
        const json_spirit::Array& arr = v->get_array();
        for (size_t i = 0; i < arr.size(); i++)
        {
            if (arr[i].type() != json_spirit::obj_type)
                continue;
            MigrateSkip skip;
            ReadStr(arr[i].get_obj(), "address", skip.strAddress);
            ReadReal(arr[i].get_obj(), "value", skip.dValue, fHave);
            ReadStr(arr[i].get_obj(), "reason", skip.strReason);
            out.vSkipped << skip;
        }
    }
    return true;
}

bool ReadField(const QString& jsonObject, const QString& key, QString& valueOut)
{
    const std::string strJson = jsonObject.toStdString();
    json_spirit::Value value;
    if (!json_spirit::read_string(strJson, value))
        return false;
    if (value.type() != json_spirit::obj_type)
        return false;
    const json_spirit::Value* v = Find(value.get_obj(), key.toStdString());
    if (v == NULL)
        return false;
    if (v->type() == json_spirit::str_type)
        valueOut = QString::fromStdString(v->get_str());
    else
        valueOut = QString::fromStdString(json_spirit::write_string(*v, false));
    return true;
}

bool MaskDisclosesSender(int nMask)
{
    return (nMask & (int)iv5::DISCLOSURE_HIDE_SENDER) == 0;
}

bool MaskDisclosesReceiver(int nMask)
{
    return (nMask & (int)iv5::DISCLOSURE_HIDE_RECEIVER) == 0;
}

bool MaskDisclosesAmount(int nMask)
{
    return (nMask & (int)iv5::DISCLOSURE_HIDE_AMOUNT) == 0;
}

QString MaskTitle(int nMask)
{
    QStringList published;
    if (MaskDisclosesSender(nMask))
        published << QObject::tr("sender");
    if (MaskDisclosesReceiver(nMask))
        published << QObject::tr("recipient");
    if (MaskDisclosesAmount(nMask))
        published << QObject::tr("amount");

    if (published.isEmpty())
        return QObject::tr("%1 - publish nothing").arg(nMask);
    if (published.size() == 3)
        return QObject::tr("%1 - publish everything (sender, recipient, amount)").arg(nMask);
    return QObject::tr("%1 - publish %2").arg(nMask).arg(published.join(QObject::tr(" and ")));
}

QString MaskDetail(int nMask)
{
    return QObject::tr("Sender: %1    Recipient: %2    Amount: %3")
        .arg(MaskDisclosesSender(nMask) ? QObject::tr("published on chain")
                                        : QObject::tr("hidden"))
        .arg(MaskDisclosesReceiver(nMask) ? QObject::tr("published on chain")
                                          : QObject::tr("hidden"))
        .arg(MaskDisclosesAmount(nMask) ? QObject::tr("published on chain")
                                        : QObject::tr("hidden"));
}

} // namespace Iv5Rpc
