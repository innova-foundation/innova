// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The DarkCoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "protocol.h"
#include "txdb.h"
#include "activecollateralnode.h"
#include "collateralnodeconfig.h"
#include <boost/lexical_cast.hpp>
#include "clientversion.h"
#include "cn_payee.h"
#include "coincontrol.h"
#include <limits>

// Registrations relayed by this process; guarded by cs_wallet.
static std::set<uint256> setCNRegistrationRelayed;

static bool BroadcastCNRegistration(const COutPoint& collateral, const CKey& key,
                                    const CPubKey& pubkey, std::string& reason,
                                    bool* pfConfirmed = NULL)
{
    if (pfConfirmed) *pfConfirmed = false;
    if (!pwalletMain) { reason = "Wallet not initialized"; return false; }
    LOCK2(cs_main, pwalletMain->cs_wallet);
    CTxDB db("r");
    CCNPayeeState state;
    if (!LoadCNPayeeState(db, pindexBest, state))
    { reason = "CN payee state unavailable"; return false; }
    const auto coin = state.coins.find(collateral);
    if (coin == state.coins.end())
    { reason = "CN collateral is not an unspent confirmed 25000 INN output"; return false; }
    if (coin->second.registrationHeight >= 0 && coin->second.pubkey == pubkey)
    {
        if (pfConfirmed) *pfConfirmed = true;
        return true;
    }

    uint64_t sequence = coin->second.sequence;
    CPubKey pendingPubkey;
    CWalletTx* pendingTx = NULL;
    for (auto& entry : pwalletMain->mapWallet)
    {
        if (entry.second.isAbandoned() || entry.second.GetDepthInMainChain() > 0 ||
            !CheckCNRegistrationTx(state, entry.second)) continue;
        for (const CTxOut& out : entry.second.vout)
        {
            CCNRegistration pending;
            if (out.nValue == 0 && DecodeCNRegistration(out.scriptPubKey, pending) == CN_REG_VALID &&
                pending.collateral == collateral && pending.sequence > sequence)
            {
                sequence = pending.sequence;
                pendingPubkey = pending.pubkey;
                pendingTx = &entry.second;
            }
        }
    }
    if (pendingTx && pendingPubkey == pubkey)
    {
        // A restart reloads the mempool from the wallet without relaying it.
        const uint256 hash = pendingTx->GetHash();
        if (!mempool.exists(hash))
        {
            if (!pendingTx->AcceptWalletTransaction(db))
            { reason = "Pending CN registration could not be rebroadcast; check its fee inputs or abandon it before retrying"; return false; }
            setCNRegistrationRelayed.erase(hash);
        }
        if (setCNRegistrationRelayed.insert(hash).second)
            pendingTx->RelayWalletTransaction(db);
        return true;
    }
    // Only a new registration needs the full unlock.
    if (pwalletMain->IsLocked() || fWalletUnlockStakingOnly)
    { reason = "CN registration requires a fully unlocked wallet; use walletpassphrase with stakingonly=false"; return false; }
    if (!key.IsValid())
    { reason = "CN collateral private key is missing from this wallet"; return false; }
    if (sequence == std::numeric_limits<uint64_t>::max())
    { reason = "CN registration sequence exhausted"; return false; }

    std::vector<COutput> funds;
    pwalletMain->AvailableCoins(funds, true);
    CCoinControl control;
    CTransaction funding;
    for (const COutput& fund : funds)
    {
        const CTxOut& out = fund.tx->vout[fund.i];
        CTxDestination destination;
        if (!fund.fSpendable || fund.nDepth <= 0 || out.nValue == GetMNCollateral() * COIN ||
            out.nValue < 2 * std::max(nTransactionFee, MIN_TX_FEE) + MIN_TXOUT_AMOUNT ||
            !ExtractDestination(out.scriptPubKey, destination) || !boost::get<CKeyID>(&destination)) continue;
        COutPoint point(fund.tx->GetHash(), fund.i);
        if (point == collateral) continue;
        control.Select(point);
        funding.vin.push_back(CTxIn(point));
        break;
    }
    if (!control.HasSelected())
    { reason = "CN registration needs confirmed, unlocked non-collateral wallet funds for its fee; send a separate fee amount to this wallet"; return false; }
    CCNRegistration registration;
    registration.collateral = collateral;
    registration.pubkey = pubkey;
    registration.inputsHash = CNRegistrationInputsHash(funding);
    registration.sequence = sequence + 1;
    if (!key.SignCompact(CNRegistrationHash(registration), registration.signature) ||
        !VerifyCNRegistration(registration, coin->second.script, funding))
    { reason = "CN registration signature failed"; return false; }
    const CScript script = CNRegistrationScript(registration);
    CWalletTx transaction;
    CReserveKey reserve(pwalletMain);
    int64_t fee = 0;
    int32_t change = -1;
    const std::vector<std::pair<CScript, int64_t> > outputs(1, std::make_pair(script, 0));
    const bool created = pwalletMain->CreateTransaction(outputs, transaction, reserve, fee, change, &control, NULL, &reason);
    if (!created || !CheckCNRegistrationTx(state, transaction))
    {
        reason = created ? "CN registration funding changed" : "CN registration fee transaction failed: " + reason;
        for (COutPoint point : transaction.vReservedCoins) pwalletMain->UnlockCoin(point);
        return false;
    }
    if (!pwalletMain->CommitTransaction(transaction, reserve))
    { reason = "CN registration broadcast failed"; return false; }
    setCNRegistrationRelayed.insert(transaction.GetHash());
    return true;
}

// Keys are looked up in the wallet at retry time.
struct CCNRegistrationRetry { CKeyID keyCollateral; CPubKey pubKeyCollateralnode; };
static CCriticalSection cs_cnRegistrationRetry;
static std::map<COutPoint, CCNRegistrationRetry> mapCNRegistrationRetry;

static void QueueCNRegistration(const COutPoint& collateral, const CPubKey& pubKeyCollateral,
                                const CPubKey& pubKeyCollateralnode)
{
    LOCK(cs_cnRegistrationRetry);
    CCNRegistrationRetry& retry = mapCNRegistrationRetry[collateral];
    retry.keyCollateral = pubKeyCollateral.GetID();
    retry.pubKeyCollateralnode = pubKeyCollateralnode;
}

void RetryCNRegistrations()
{
    if (!pwalletMain || GetCNRegistrationPolicy() == CN_REGISTRATION_UNUSED) return;
    LOCK2(cs_main, pwalletMain->cs_wallet);
    if (IsInitialBlockDownload()) return;
    pwalletMain->AdvancePrivacyVNextCNRegistrations();
    std::map<COutPoint, CCNRegistrationRetry> pending;
    {
        LOCK(cs_cnRegistrationRetry);
        pending = mapCNRegistrationRetry;
    }
    const auto configEntries = collateralnodeConfig.getEntries();
    bool haveWork = !pending.empty() || !configEntries.empty();
    if (!haveWork)
    {
        for (const auto& entry : pwalletMain->mapWallet)
        {
            if (entry.second.isAbandoned() || entry.second.GetDepthInMainChain() > 0) continue;
            for (const CTxOut& out : entry.second.vout)
            {
                CCNRegistration registration;
                if (out.nValue == 0 && DecodeCNRegistration(out.scriptPubKey, registration) == CN_REG_VALID)
                { haveWork = true; break; }
            }
            if (haveWork) break;
        }
    }
    if (!haveWork) return;
    CTxDB db("r");
    CCNPayeeState state;
    if (!LoadCNPayeeState(db, pindexBest, state)) return;
    // Recover pending work after a wallet restart, even while encrypted.
    for (const auto& entry : pwalletMain->mapWallet)
    {
        if (entry.second.isAbandoned() || entry.second.GetDepthInMainChain() > 0 ||
            !CheckCNRegistrationTx(state, entry.second)) continue;
        for (const CTxOut& out : entry.second.vout)
        {
            CCNRegistration registration;
            if (out.nValue != 0 || DecodeCNRegistration(out.scriptPubKey, registration) != CN_REG_VALID) continue;
            const auto coin = state.coins.find(registration.collateral);
            CTxDestination dest;
            if (coin == state.coins.end() || !ExtractDestination(coin->second.script, dest)) continue;
            const CKeyID* owner = boost::get<CKeyID>(&dest);
            if (!owner || pending.count(registration.collateral)) continue;
            pending[registration.collateral] = {*owner, registration.pubkey};
        }
    }
    // Configuration also retains failed attempts and registrations lost in a reorg.
    for (const auto& entry : configEntries)
    {
        COutPoint point;
        point.hash.SetHex(entry.getTxHash());
        try { point.n = boost::lexical_cast<unsigned int>(entry.getOutputIndex()); }
        catch (const boost::bad_lexical_cast&) { continue; }
        const auto coin = state.coins.find(point);
        CTxDestination dest;
        if (coin == state.coins.end() || !ExtractDestination(coin->second.script, dest)) continue;
        const CKeyID* owner = boost::get<CKeyID>(&dest);
        CKey nodeKey;
        CPubKey nodePubkey;
        std::string reason;
        if (owner && colLateralSigner.SetKey(entry.getPrivKey(), reason, nodeKey, nodePubkey))
            pending[point] = {*owner, nodePubkey};
    }
    for (const auto& entry : pending)
    {
        CKey key;
        pwalletMain->GetKey(entry.second.keyCollateral, key);
        std::string reason;
        bool fConfirmed = false;
        if (!BroadcastCNRegistration(entry.first, key, entry.second.pubKeyCollateralnode, reason, &fConfirmed))
            printf("RetryCNRegistrations() - %s: %s\n", entry.first.ToString().c_str(), reason.c_str());
        if (fConfirmed)
        {
            LOCK(cs_cnRegistrationRetry);
            mapCNRegistrationRetry.erase(entry.first);
        }
    }
}

bool CActiveCollateralnode::RegisterPayee(std::string& errorMessage)
{
    if (GetCNRegistrationPolicy() == CN_REGISTRATION_UNUSED) return true;
    if (!pwalletMain) { errorMessage = "Wallet not initialized"; return false; }
    LOCK2(cs_main, pwalletMain->cs_wallet);
    const auto collateral = pwalletMain->mapWallet.find(vin.prevout.hash);
    // A remote hot node cannot sign for collateral held in the cold wallet.
    if (collateral == pwalletMain->mapWallet.end()) return true;
    if (vin.prevout.n >= collateral->second.vout.size())
    { errorMessage = "CN collateral output is missing"; return false; }
    CTxDestination dest;
    if (!ExtractDestination(collateral->second.vout[vin.prevout.n].scriptPubKey, dest))
    { errorMessage = "CN collateral address is invalid"; return false; }
    const CKeyID* owner = boost::get<CKeyID>(&dest);
    CPubKey collateralPubkey;
    CKey key;
    if (!owner || !pwalletMain->GetPubKey(*owner, collateralPubkey))
    { errorMessage = "CN collateral public key is missing from this wallet"; return false; }
    pwalletMain->GetKey(*owner, key);
    QueueCNRegistration(vin.prevout, collateralPubkey, pubKeyCollateralnode);
    return BroadcastCNRegistration(vin.prevout, key, pubKeyCollateralnode, errorMessage);
}

//
// Bootup the collateralnode, look for a 25000 INN input and register on the network
//
void CActiveCollateralnode::ManageStatus()
{
    std::string errorMessage;

    // A configured visible collateralnode is managed below; shielded status is reported otherwise.
    if (!fCollateralNode && pwalletMain && IsCNPayeeActiveAtHeight(nBestHeight + 1))
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        CTxDB db("r");
        CCNPayeeState state;
        if (!LoadCNPayeeState(db, pindexBest, state))
        {
            status = COLLATERALNODE_NOT_CAPABLE;
            notCapableReason = "CN payee state unavailable";
            return;
        }
        bool owned = false, eligible = false;
        {
            LOCK(pwalletMain->cs_shielded);
            for (const auto& note : pwalletMain->vPrivacyVNextNotes)
            {
                if (note.vchKeyImage.size() != 32) continue;
                const uint256 key(note.vchKeyImage);
                const auto entry = state.shielded.find(key);
                if (entry == state.shielded.end()) continue;
                owned = true;
                eligible |= entry->second.height <= nBestHeight - CN_PAYEE_MIN_DEPTH;
            }
        }
        if (owned)
        {
            status = eligible ? COLLATERALNODE_IS_CAPABLE : COLLATERALNODE_INPUT_TOO_NEW;
            notCapableReason = eligible ? "" : "Shielded CN registration is maturing";
            return;
        }
    }

    if(!fCollateralNode) return;

    if (fDebug) printf("CActiveCollateralnode::ManageStatus() - Begin\n");

    //need correct adjusted time to send ping
    bool fIsInitialDownload = IsInitialBlockDownload();
    if(fIsInitialDownload) {
        status = COLLATERALNODE_SYNC_IN_PROCESS;
        printf("CActiveCollateralnode::ManageStatus() - Sync in progress. Must wait until sync is complete to start collateralnode.\n");
        return;
    }

    if(status == COLLATERALNODE_INPUT_TOO_NEW || status == COLLATERALNODE_NOT_CAPABLE || status == COLLATERALNODE_SYNC_IN_PROCESS){
        status = COLLATERALNODE_NOT_PROCESSED;
    }

    if(status == COLLATERALNODE_NOT_PROCESSED) {
        if(strCollateralNodeAddr.empty()) {
            if(!GetLocal(service)) {
                notCapableReason = "Can't detect external address. Please use the collateralnodeaddr configuration option.";
                status = COLLATERALNODE_NOT_CAPABLE;
                printf("CActiveCollateralnode::ManageStatus() - not capable: %s\n", notCapableReason.c_str());
                return;
            }
        } else {
            // CService parses .onion via CNetAddr::SetSpecial before any DNS lookup, so a
            // hidden-service endpoint needs no separate path.
            service = CService(strCollateralNodeAddr, GetDefaultPort());
            if (!service.IsValid()) {
                notCapableReason = "collateralnodeaddr is not a usable address: " + strCollateralNodeAddr;
                status = COLLATERALNODE_NOT_CAPABLE;
                printf("CActiveCollateralnode::ManageStatus() - not capable: %s\n", notCapableReason.c_str());
                return;
            }
        }

        // Self-dial reachability check. An onion endpoint needs the Tor proxy; without one
        // the check is skipped rather than failed.
        const bool fOnionEndpoint = service.IsTor();
        proxyType torProxy;
        const bool fTorProxy = GetProxy(NET_TOR, torProxy);
        if (fOnionEndpoint && !fTorProxy) {
            printf("CActiveCollateralnode::ManageStatus() - '%s' is a hidden service and no Tor "
                   "proxy is configured; skipping the reachability check\n",
                   service.ToString().c_str());
        } else {
            printf("CActiveCollateralnode::ManageStatus() - Checking inbound connection to '%s'\n", service.ToString().c_str());

            if(!ConnectNode((CAddress)service, service.ToString().c_str())){
                notCapableReason = "Could not connect to " + service.ToString();
                status = COLLATERALNODE_NOT_CAPABLE;
                printf("CActiveCollateralnode::ManageStatus() - not capable: %s\n", notCapableReason.c_str());
                return;
            }
        }

        if(!pwalletMain){
            notCapableReason = "Wallet not initialized.";
            status = COLLATERALNODE_NOT_CAPABLE;
            printf("CActiveCollateralnode::ManageStatus() - not capable: %s\n", notCapableReason.c_str());
            return;
        }
        if(pwalletMain->IsLocked() || fWalletUnlockStakingOnly){
            notCapableReason = "Wallet must be fully unlocked; use walletpassphrase with stakingonly=false.";
            status = COLLATERALNODE_NOT_CAPABLE;
            printf("CActiveCollateralnode::ManageStatus() - not capable: %s\n", notCapableReason.c_str());
            return;
        }

        // Set defaults
        status = COLLATERALNODE_NOT_CAPABLE;
        notCapableReason = "Unknown. Check debug.log for more information.\n";

        // A private registration lives in the wallet, not in a transparent outpoint, so
        // nothing in the coin search below can find it. Without this a restarted node
        // never re-announces and expires off every peer's list.
        if(RegisterFromPrivateCollateral(errorMessage)) {
            status = COLLATERALNODE_IS_CAPABLE;
            notCapableReason = "";
            return;
        }

        // Choose coins to use
        CPubKey pubKeyCollateralAddress;
        CKey keyCollateralAddress;

        if(GetCollateralNodeVin(vin, pubKeyCollateralAddress, keyCollateralAddress, "", "", errorMessage)) {

            //if(GetInputAge(vin, pindexBest) < (nBestHeight > BLOCK_START_COLLATERALNODE_DELAYPAY ? COLLATERALNODE_MIN_CONFIRMATIONS_NOPAY : COLLATERALNODE_MIN_CONFIRMATIONS)){
            //    printf("CActiveCollateralnode::ManageStatus() - Input must have least %d confirmations - %d confirmations\n", (nBestHeight > BLOCK_START_COLLATERALNODE_DELAYPAY ? COLLATERALNODE_MIN_CONFIRMATIONS_NOPAY : COLLATERALNODE_MIN_CONFIRMATIONS), GetInputAge(vin, pindexBest));
            //    status = COLLATERALNODE_INPUT_TOO_NEW;
            //    return;
            //}

            printf("CActiveCollateralnode::ManageStatus() - Is a capable CollateralNode!\n");

            // send to all nodes
            CPubKey pubKeyCollateralnode;
            CKey keyCollateralnode;

            if(!colLateralSigner.SetKey(strCollateralNodePrivKey, errorMessage, keyCollateralnode, pubKeyCollateralnode))
            {
                printf("Register::ManageStatus() - Error upon calling SetKey: %s\n", errorMessage.c_str());
                return;
            }

            if(!Register(vin, service, keyCollateralAddress, pubKeyCollateralAddress, keyCollateralnode, pubKeyCollateralnode, errorMessage)) {
                status = COLLATERALNODE_NOT_CAPABLE;
                notCapableReason = errorMessage;
                printf("CActiveCollateralnode::ManageStatus() - Error on Register: %s\n", errorMessage.c_str());
                return;
            }
            pwalletMain->LockCoin(vin.prevout);
            status = COLLATERALNODE_IS_CAPABLE;
            notCapableReason = "";

            return;
        } else {
            notCapableReason = errorMessage;
            printf("CActiveCollateralnode::ManageStatus() - Could not find suitable coins!\n");
        }
    }

    if (status == COLLATERALNODE_IS_CAPABLE && !RegisterPayee(errorMessage))
        printf("CActiveCollateralnode::ManageStatus() - CN registration: %s\n", errorMessage.c_str());

    //send to all peers
    if(!Dseep(errorMessage)) {
        printf("CActiveCollateralnode::ManageStatus() - Error on Ping: %s", errorMessage.c_str());
    }
}

// Re-announce from a persisted private registration once its attestation is
// COLLATERALNODE_MIN_CONFIRMATIONS_NOPAY deep; once per start.
bool CActiveCollateralnode::RegisterFromPrivateCollateral(std::string& errorMessage) {
    if(pwalletMain == NULL || pwalletMain->IsLocked()) return false;

    std::vector<CPrivacyVNextCollateralRegistration> vRecords;
    pwalletMain->ListPrivacyVNextCollateralRegistrations(vRecords);
    if(vRecords.empty()) return false;

    CPubKey pubKeyCollateralnode;
    CKey keyCollateralnode;
    if(!colLateralSigner.SetKey(strCollateralNodePrivKey, errorMessage, keyCollateralnode, pubKeyCollateralnode))
        return false;

    CTxDB txdb("r");
    for (size_t i = 0; i < vRecords.size(); ++i) {
        const CPrivacyVNextCollateralRegistration& record = vRecords[i];
        if (record.nKind != IV5_COLLATERAL_LEGACY) continue;
        CPrivacyVNextCollateralAttestation attested;
        bool fLocalFailure = false;
        if(!IsPrivacyVNextCollateralRegistered(txdb, record.keyImage, attested, fLocalFailure))
            continue;
        if(nBestHeight - attested.nHeight + 1 < COLLATERALNODE_MIN_CONFIRMATIONS_NOPAY)
            continue;
        // The bound tuple can never change for this key image, so a drifted config
        // would only produce announcements every peer rejects.
        const CService recordService(record.strAddr);
        CPubKey pubkeyAnnounceCheck;
        pwalletMain->GetPubKey(CKeyID(record.announceKeyId), pubkeyAnnounceCheck);
        if(attested.contextDigest != GetCollateralnodeRegistrationContext(pubKeyCollateralnode, recordService, record.strPoolPayout, pubkeyAnnounceCheck)) {
            errorMessage = "the current configuration no longer hashes to the attested registration context";
            printf("CActiveCollateralnode::RegisterFromPrivateCollateral() - %s\n", errorMessage.c_str());
            continue;
        }
        CKey keyAnnounce;
        if(!pwalletMain->GetKey(CKeyID(record.announceKeyId), keyAnnounce)) {
            errorMessage = "the announce key for a private registration is missing from this wallet";
            printf("CActiveCollateralnode::RegisterFromPrivateCollateral() - %s\n", errorMessage.c_str());
            continue;
        }

        const CTxIn recordVin(COutPoint(record.keyImage, 0));
        if(!Register(recordVin, recordService, keyAnnounce, keyAnnounce.GetPubKey(), keyCollateralnode, pubKeyCollateralnode, errorMessage, record.keyImage, record.strPoolPayout)) {
            printf("CActiveCollateralnode::RegisterFromPrivateCollateral() - Error on Register: %s\n", errorMessage.c_str());
            continue;
        }
        vin = recordVin;
        service = recordService;
        return true;
    }
    return false;
}

// Send stop iseep to network for remote collateralnode
bool CActiveCollateralnode::StopCollateralNode(std::string strService, std::string strKeyCollateralnode, std::string& errorMessage) {
    CTxIn vin;
    CKey keyCollateralnode;
    CPubKey pubKeyCollateralnode;

    if(!colLateralSigner.SetKey(strKeyCollateralnode, errorMessage, keyCollateralnode, pubKeyCollateralnode)) {
        printf("CActiveCollateralnode::StopCollateralNode() - Error: %s\n", errorMessage.c_str());
        return false;
    }

    return StopCollateralNode(vin, CService(strService), keyCollateralnode, pubKeyCollateralnode, errorMessage);
}

// Send stop iseep to network for main collateralnode
bool CActiveCollateralnode::StopCollateralNode(std::string& errorMessage) {
    if(status != COLLATERALNODE_IS_CAPABLE && status != COLLATERALNODE_REMOTELY_ENABLED) {
        errorMessage = "collateralnode is not in a running status";
        printf("CActiveCollateralnode::StopCollateralNode() - Error: %s\n", errorMessage.c_str());
        return false;
    }

    status = COLLATERALNODE_STOPPED;

    CPubKey pubKeyCollateralnode;
    CKey keyCollateralnode;

    if(!colLateralSigner.SetKey(strCollateralNodePrivKey, errorMessage, keyCollateralnode, pubKeyCollateralnode))
    {
        printf("Register::ManageStatus() - Error upon calling SetKey: %s\n", errorMessage.c_str());
        return false;
    }

    return StopCollateralNode(vin, service, keyCollateralnode, pubKeyCollateralnode, errorMessage);
}

// Send stop iseep to network for any collateralnode
bool CActiveCollateralnode::StopCollateralNode(CTxIn vin, CService service, CKey keyCollateralnode, CPubKey pubKeyCollateralnode, std::string& errorMessage) {
       if(pwalletMain) pwalletMain->UnlockCoin(vin.prevout);
    return Dseep(vin, service, keyCollateralnode, pubKeyCollateralnode, errorMessage, true);
}

bool CActiveCollateralnode::Dseep(std::string& errorMessage) {
    if(status != COLLATERALNODE_IS_CAPABLE && status != COLLATERALNODE_REMOTELY_ENABLED) {
        errorMessage = "collateralnode is not in a running status";
        printf("CActiveCollateralnode::Dseep() - Error: %s\n", errorMessage.c_str());
        return false;
    }

    CPubKey pubKeyCollateralnode;
    CKey keyCollateralnode;

    if(!colLateralSigner.SetKey(strCollateralNodePrivKey, errorMessage, keyCollateralnode, pubKeyCollateralnode))
    {
        printf("Register::ManageStatus() - Error upon calling SetKey: %s\n", errorMessage.c_str());
        return false;
    }

    return Dseep(vin, service, keyCollateralnode, pubKeyCollateralnode, errorMessage, false);
}

bool CActiveCollateralnode::Dseep(CTxIn vin, CService service, CKey keyCollateralnode, CPubKey pubKeyCollateralnode, std::string &retErrorMessage, bool stop) {
    std::string errorMessage;
    std::vector<unsigned char> vchCollateralNodeSignature;
    std::string strCollateralNodeSignMessage;
    int64_t masterNodeSignatureTime = GetAdjustedTime();

    std::string strMessage = service.ToString() + boost::lexical_cast<std::string>(masterNodeSignatureTime) + boost::lexical_cast<std::string>(stop);

    if(!colLateralSigner.SignMessage(strMessage, errorMessage, vchCollateralNodeSignature, keyCollateralnode)) {
        retErrorMessage = "sign message failed: " + errorMessage;
        printf("CActiveCollateralnode::Dseep() - Error: %s\n", retErrorMessage.c_str());
        return false;
    }

    if(!colLateralSigner.VerifyMessage(pubKeyCollateralnode, vchCollateralNodeSignature, strMessage, errorMessage)) {
        retErrorMessage = "Verify message failed: " + errorMessage;
        printf("CActiveCollateralnode::Dseep() - Error: %s\n", retErrorMessage.c_str());
        return false;
    }

    // Update Last Seen timestamp in collateralnode list
    bool found = false;
    for (CCollateralNode& mn : vecCollateralnodes) {
        //printf(" -- %s\n", mn.vin.ToString().c_str());
        if(mn.vin == vin) {
            found = true;
            mn.UpdateLastSeen();
        }
    }

    if(!found){
        // Seems like we are trying to send a ping while the collateralnode is not registered in the network
        retErrorMessage = "CollateralN Collateralnode List doesn't include our collateralnode, Shutting down collateralnode pinging service! " + vin.ToString();
        printf("CActiveCollateralnode::Dseep() - Error: %s\n", retErrorMessage.c_str());
        status = COLLATERALNODE_NOT_CAPABLE;
        notCapableReason = retErrorMessage;
        return false;
    }

    //send to all peers
    printf("CActiveCollateralnode::Dseep() - SendCollaTeralElectionEntryPing vin = %s\n", vin.ToString().c_str());
    SendCollaTeralElectionEntryPing(vin, vchCollateralNodeSignature, masterNodeSignatureTime, stop);

    return true;
}

bool CActiveCollateralnode::RegisterByPubKey(std::string strService, std::string strKeyCollateralnode, std::string collateralAddress, std::string& errorMessage) {
    if (!pwalletMain) { errorMessage = "Wallet not initialized"; return false; }
    LOCK2(cs_main, pwalletMain->cs_wallet);
    if (pwalletMain->IsLocked() || fWalletUnlockStakingOnly)
    { errorMessage = "CN start requires a fully unlocked wallet; use walletpassphrase with stakingonly=false"; return false; }
    CTxIn vin;
    CPubKey pubKeyCollateralAddress;
    CKey keyCollateralAddress;
    CPubKey pubKeyCollateralnode;
    CKey keyCollateralnode;

    if(!colLateralSigner.SetKey(strKeyCollateralnode, errorMessage, keyCollateralnode, pubKeyCollateralnode))
    {
        printf("CActiveCollateralnode::RegisterByPubKey() - Error upon calling SetKey: %s\n", errorMessage.c_str());
        return false;
    }

    if(!GetCollateralNodeVinForPubKey(collateralAddress, vin, pubKeyCollateralAddress, keyCollateralAddress)) {
        errorMessage = "could not allocate vin for collateralAddress";
        printf("Register::Register() - Error: %s\n", errorMessage.c_str());
        return false;
    }
    return Register(vin, CService(strService), keyCollateralAddress, pubKeyCollateralAddress, keyCollateralnode, pubKeyCollateralnode, errorMessage);
}

bool CActiveCollateralnode::Register(std::string strService, std::string strKeyCollateralnode, std::string txHash, std::string strOutputIndex, std::string& errorMessage) {
    CTxIn vin;
    CPubKey pubKeyCollateralAddress;
    CKey keyCollateralAddress;
    CPubKey pubKeyCollateralnode;
    CKey keyCollateralnode;

    if(!colLateralSigner.SetKey(strKeyCollateralnode, errorMessage, keyCollateralnode, pubKeyCollateralnode))
    {
        printf("CActiveCollateralnode::Register() - Error upon calling SetKey: %s\n", errorMessage.c_str());
        return false;
    }

    if(!GetCollateralNodeVin(vin, pubKeyCollateralAddress, keyCollateralAddress, txHash, strOutputIndex, errorMessage)) {
        //errorMessage = "could not allocate vin";
        printf("Register::Register() - Error: %s\n", errorMessage.c_str());
        return false;
    }
    return Register(vin, CService(strService), keyCollateralAddress, pubKeyCollateralAddress, keyCollateralnode, pubKeyCollateralnode, errorMessage);
}

bool CActiveCollateralnode::Register(CTxIn vin, CService service, CKey keyCollateralAddress, CPubKey pubKeyCollateralAddress, CKey keyCollateralnode, CPubKey pubKeyCollateralnode, std::string &retErrorMessage, uint256 attestationKeyImage, std::string strPoolPayout) {
    std::string errorMessage;
    std::vector<unsigned char> vchCollateralNodeSignature;
    std::string strCollateralNodeSignMessage;
    int64_t masterNodeSignatureTime = GetAdjustedTime();

    std::string vchPubKey(pubKeyCollateralAddress.begin(), pubKeyCollateralAddress.end());
    std::string vchPubKey2(pubKeyCollateralnode.begin(), pubKeyCollateralnode.end());

    std::string strMessage = service.ToString() + boost::lexical_cast<std::string>(masterNodeSignatureTime) + vchPubKey + vchPubKey2 + boost::lexical_cast<std::string>(PROTOCOL_VERSION);
    if(!colLateralSigner.SignMessage(strMessage, errorMessage, vchCollateralNodeSignature, keyCollateralAddress)) {
        retErrorMessage = "sign message failed: " + errorMessage;
        printf("CActiveCollateralnode::Register() - Error: %s\n", retErrorMessage.c_str());
        return false;
    }
    if(!colLateralSigner.VerifyMessage(pubKeyCollateralAddress, vchCollateralNodeSignature, strMessage, errorMessage)) {
        retErrorMessage = "Verify message failed: " + errorMessage;
        printf("CActiveCollateralnode::Register() - Error: %s\n", retErrorMessage.c_str());
        return false;
    }

    bool alreadyAnnounced = false;
    {
        LOCK(cs_collateralnodes);
        for (const CCollateralNode& mn : vecCollateralnodes)
            if (mn.pubkey == pubKeyCollateralAddress)
            {
                if (mn.vin.prevout != vin.prevout || mn.pubkey2 != pubKeyCollateralnode)
                {
                    retErrorMessage = "CN collateral key is already used by another announcement";
                    return false;
                }
                alreadyAnnounced = true;
            }
    }
    if (attestationKeyImage == 0)
    {
        if (GetCNRegistrationPolicy() != CN_REGISTRATION_UNUSED)
        {
            QueueCNRegistration(vin.prevout, pubKeyCollateralAddress, pubKeyCollateralnode);
            if (!BroadcastCNRegistration(vin.prevout, keyCollateralAddress, pubKeyCollateralnode,
                                         retErrorMessage))
                return false;
        }
    }
    if (alreadyAnnounced) return true;

    bool found = false;
    LOCK(cs_collateralnodes);
    for (CCollateralNode& mn : vecCollateralnodes)
    {
        if(mn.vin == vin) {
            printf("Found CN VIN in CollateralNodes List\n");
            found = true;
        }
    }

    if(!found) {
        printf("CActiveCollateralnode::Register() - Adding to collateralnode list service: %s - vin: %s\n", service.ToString().c_str(), vin.ToString().c_str());
        CCollateralNode mn(service, vin, pubKeyCollateralAddress, vchCollateralNodeSignature, masterNodeSignatureTime, pubKeyCollateralnode, PROTOCOL_VERSION);
        mn.attestationKeyImage = attestationKeyImage;
        mn.strPoolPayout = strPoolPayout;
        mn.UpdateLastSeen(masterNodeSignatureTime);
        vecCollateralnodes.push_back(mn);
    }

    //send to all peers
    printf("CActiveCollateralnode::Register() - SendCollaTeralElectionEntry vin = %s\n", vin.ToString().c_str());
    SendCollaTeralElectionEntry(vin, service, vchCollateralNodeSignature, masterNodeSignatureTime, pubKeyCollateralAddress, pubKeyCollateralnode, -1, -1, masterNodeSignatureTime, PROTOCOL_VERSION, attestationKeyImage, strPoolPayout);

    return true;
}

bool CActiveCollateralnode::GetCollateralNodeVin(CTxIn& vin, CPubKey& pubkey, CKey& secretKey) {
    return GetCollateralNodeVin(vin, pubkey, secretKey, "", "");
}

bool CActiveCollateralnode::GetCollateralNodeVin(CTxIn& vin, CPubKey& pubkey, CKey& secretKey, std::string strTxHash, std::string strOutputIndex) {
    std::string errorMessage;
    return GetCollateralNodeVin(vin, pubkey, secretKey, strTxHash, strOutputIndex, errorMessage);
}

bool CActiveCollateralnode::GetCollateralNodeVin(CTxIn& vin, CPubKey& pubkey, CKey& secretKey, std::string strTxHash, std::string strOutputIndex, std::string& errorMessage) {

    if (!pwalletMain)
    {
        errorMessage = "Error: Wallet not initialized!";
        return false;
    }
    if (pwalletMain->IsLocked() || fWalletUnlockStakingOnly)
    {
        errorMessage = "CN start requires a fully unlocked wallet; use walletpassphrase with stakingonly=false";
        return false;
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);
    // Include collateral locked by configuration or an earlier start.
    vector<COutput> possibleCoins = SelectCoinsCollateralnode(false);
    COutput *selectedOutput;

    // Find the vin
    if(!strTxHash.empty()) {
        // Let's find it
        uint256 txHash(strTxHash);
        int outputIndex = boost::lexical_cast<int>(strOutputIndex);
        bool found = false;
        BOOST_FOREACH(COutput& out, possibleCoins) {
            if(out.tx->GetHash() == txHash && out.i == outputIndex)
            {
                if (out.tx->IsSpent(outputIndex))
                {
                        errorMessage = "vin was spent";
                        return false;
                }
                selectedOutput = &out;
                found = true;
                break;
            }
        }
        if(!found) {
            errorMessage = "Could not locate valid vin";
            return false;
        }
        if (selectedOutput->nDepth < COLLATERALNODE_MIN_CONFIRMATIONS_NOPAY) {
            int remain = COLLATERALNODE_MIN_CONFIRMATIONS_NOPAY - selectedOutput->nDepth;
            errorMessage = strprintf("%d more confirms required", remain);
            return false;
        }
    } else {
        // No output specified,  Select the first one
        if(possibleCoins.size() > 0) {
            // May cause problems with multiple transactions.
            selectedOutput = &possibleCoins[0];
        } else {
            errorMessage = "Could not locate specified vin from coins in wallet";
            return false;
        }
    }

    // At this point we have a selected output, retrieve the associated info
    if (!GetVinFromOutput(*selectedOutput, vin, pubkey, secretKey))
    {
        errorMessage = "CN collateral private key is missing or unavailable; fully unlock the wallet";
        return false;
    }
    return true;
}

bool CActiveCollateralnode::GetCollateralNodeVinForPubKey(std::string collateralAddress, CTxIn& vin, CPubKey& pubkey, CKey& secretKey) {
    return GetCollateralNodeVinForPubKey(collateralAddress, vin, pubkey, secretKey, "", "");
}

bool CActiveCollateralnode::GetCollateralNodeVinForPubKey(std::string collateralAddress, CTxIn& vin, CPubKey& pubkey, CKey& secretKey, std::string strTxHash, std::string strOutputIndex) {
    CScript pubScript;

    // Find possible candidates
    vector<COutput> possibleCoins = SelectCoinsCollateralnodeForPubKey(collateralAddress);
    COutput *selectedOutput;

    // Find the vin
    if(!strTxHash.empty()) {
        // Let's find it
        uint256 txHash(strTxHash);
        int outputIndex = boost::lexical_cast<int>(strOutputIndex);
        bool found = false;
        BOOST_FOREACH(COutput& out, possibleCoins) {
            if(out.tx->GetHash() == txHash && out.i == outputIndex)
            {
                selectedOutput = &out;
                found = true;
                break;
            }
        }
        if(!found) {
            printf("CActiveCollateralnode::GetCollateralNodeVinForPubKey - Could not locate valid vin\n");
            return false;
        }
    } else {
        // No output specified,  Select the first one
        if(possibleCoins.size() > 0) {
            selectedOutput = &possibleCoins[0];
        } else {
            printf("CActiveCollateralnode::GetCollateralNodeVinForPubKey - Could not locate specified vin from possible list\n");
            return false;
        }
    }

    // At this point we have a selected output, retrieve the associated info
    return GetVinFromOutput(*selectedOutput, vin, pubkey, secretKey);
}


// Extract collateralnode vin information from output
bool CActiveCollateralnode::GetVinFromOutput(COutput out, CTxIn& vin, CPubKey& pubkey, CKey& secretKey) {

    CScript pubScript;

    vin = CTxIn(out.tx->GetHash(),out.i);
    pubScript = out.tx->vout[out.i].scriptPubKey; // the inputs PubKey

    CTxDestination address1;
    ExtractDestination(pubScript, address1);
    CBitcoinAddress address2(address1);

    CKeyID keyID;
    if (!address2.GetKeyID(keyID)) {
        printf("CActiveCollateralnode::GetCollateralNodeVin - Address does not refer to a key\n");
        return false;
    }

    if (!pwalletMain->GetKey(keyID, secretKey)) {
        printf("CActiveCollateralnode::GetCollateralNodeVin - Private key for address is not known\n");
        return false;
    }

    pubkey = secretKey.GetPubKey();
    return true;
}

// get all possible outputs for running collateralnode
vector<COutput> CActiveCollateralnode::SelectCoinsCollateralnode(bool fSelectUnlocked)
{
    vector<COutput> vCoins;
    vector<COutput> filteredCoins;
    vector<COutPoint> confLockedCoins;

    // Temporary unlock MN coins from collateralnode.conf
    if(fSelectUnlocked && GetBoolArg("-cnconflock", true)) {
        uint256 mnTxHash;
        BOOST_FOREACH(CCollateralnodeConfig::CCollateralnodeEntry mne, collateralnodeConfig.getEntries()) {
            mnTxHash.SetHex(mne.getTxHash());
            COutPoint outpoint = COutPoint(mnTxHash, boost::lexical_cast<unsigned int>(mne.getOutputIndex()));
            confLockedCoins.push_back(outpoint);
            pwalletMain->UnlockCoin(outpoint);
        }
    }

    // Retrieve all possible outputs
    pwalletMain->AvailableCoinsMN(vCoins, true, fSelectUnlocked);

    // Lock MN coins from collateralnode.conf back if they where temporary unlocked
    if(!confLockedCoins.empty()) {
        BOOST_FOREACH(COutPoint outpoint, confLockedCoins)
            pwalletMain->LockCoin(outpoint);
    }

    // Filter
    BOOST_FOREACH(const COutput& out, vCoins)
    {
        if(out.tx->vout[out.i].nValue == GetMNCollateral()*COIN) { //exactly 25,000 INN
            filteredCoins.push_back(out);
        }
    }
    return filteredCoins;
}

// get all possible outputs for running collateralnode for a specific pubkey
vector<COutput> CActiveCollateralnode::SelectCoinsCollateralnodeForPubKey(std::string collateralAddress)
{
    CBitcoinAddress address(collateralAddress);
    CScript scriptPubKey;
    scriptPubKey.SetDestination(address.Get());
    vector<COutput> vCoins;
    vector<COutput> filteredCoins;

    // Retrieve all possible outputs
    pwalletMain->AvailableCoinsMN(vCoins, true, false);

    // Filter
    BOOST_FOREACH(const COutput& out, vCoins)
    {
        if(out.tx->vout[out.i].scriptPubKey == scriptPubKey && out.tx->vout[out.i].nValue == GetMNCollateral()*COIN) { //exactly 25,000 INN
            filteredCoins.push_back(out);
        }
    }
    return filteredCoins;
}

// when starting a collateralnode, this can enable to run as a hot wallet with no funds
bool CActiveCollateralnode::EnableHotColdCollateralNode(CTxIn& newVin, CService& newService,
                                                        CPubKey& pubkey, std::vector<unsigned char>& vchSig,
                                                        int64_t sigTime, CPubKey& pubkey2, int protocolVersion)
{
    if (pubkey2 != pubKeyCollateralnode)
    {
        printf("CActiveCollateralnode::EnableHotColdCollateralNode() - ERROR: pubkey2 does not match our collateralnode key\n");
        return false;
    }

    if (protocolVersion < V52_PROTO_VERSION)
    {
        printf("CActiveCollateralnode::EnableHotColdCollateralNode() - ERROR: protocol version too old (%d < %d)\n",
               protocolVersion, V52_PROTO_VERSION);
        return false;
    }

    std::string strVerifyMessage = newService.ToString() +
                                   boost::lexical_cast<std::string>(sigTime) +
                                   std::string(pubkey.begin(), pubkey.end()) +
                                   std::string(pubkey2.begin(), pubkey2.end()) +
                                   boost::lexical_cast<std::string>(protocolVersion);
    std::string strVerifyError;

    if (!colLateralSigner.VerifyMessage(pubkey, vchSig, strVerifyMessage, strVerifyError))
    {
        printf("CActiveCollateralnode::EnableHotColdCollateralNode() - ERROR: Signature verification failed: %s\n",
               strVerifyError.c_str());
        return false;
    }

    if(!fCollateralNode) fCollateralNode = true;

    status = COLLATERALNODE_REMOTELY_ENABLED;

    //The values below are needed for signing iseep messages going forward
    this->vin = newVin;
    this->service = newService;

    printf("CActiveCollateralnode::EnableHotColdCollateralNode() - Enabled! You may shut down the cold daemon.\n");

    return true;
}
