// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef BITCOIN_WALLETDB_H
#define BITCOIN_WALLETDB_H

#include "db.h"
#include "base58.h"
#include "stealth.h"
#include "ringsig.h"
#include "shielded.h"
#include "privacy_vnext_wallet.h"

class CKeyPool;
class CAccount;
class CAccountingEntry;

/** Error statuses for the wallet database */
enum DBErrors
{
    DB_LOAD_OK,
    DB_CORRUPT,
    DB_NONCRITICAL_ERROR,
    DB_TOO_NEW,
    DB_LOAD_FAIL,
    DB_NEED_REWRITE
};

class CKeyMetadata
{
public:
    static const int VERSION_BASIC=1;
    static const int VERSION_WITH_HDPATH=2;
    static const int CURRENT_VERSION=VERSION_WITH_HDPATH;
    int nVersion;
    int64_t nCreateTime; // 0 means unknown
    // BIP-0044 path of this key, empty for a random key; tells which keys the recovery phrase
    // covers.
    std::string strHDKeyPath;

    CKeyMetadata()
    {
        SetNull();
    }
    CKeyMetadata(int64_t nCreateTime_)
    {
        SetNull();
        nCreateTime = nCreateTime_;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(this->nVersion);
        nVersion = this->nVersion;
        READWRITE(nCreateTime);
        // Version 1 records predate the path and do not carry one; reading them
        // must not consume bytes that are not there.
        if (this->nVersion >= VERSION_WITH_HDPATH)
            READWRITE(strHDKeyPath);
    )

    void SetNull()
    {
        nVersion = CKeyMetadata::CURRENT_VERSION;
        nCreateTime = 0;
        strHDKeyPath.clear();
    }

    bool IsHDDerived() const { return !strHDKeyPath.empty(); }
};

class CStealthKeyMetadata
{
// -- used to get secret for keys created by stealth transaction with wallet locked
public:
    CStealthKeyMetadata() {};

    CStealthKeyMetadata(CPubKey pkEphem_, CPubKey pkScan_)
    {
        pkEphem = pkEphem_;
        pkScan = pkScan_;
    };

    CPubKey pkEphem;
    CPubKey pkScan;

    IMPLEMENT_SERIALIZE
    (
        READWRITE(pkEphem);
        READWRITE(pkScan);
    )

};

// Wallet-local UI/configuration data. This type is not part of any
// transaction, block, hash, or P2P serialization domain.
class CAdrenalineNodeConfig
{
public:
    int nVersion;
    std::string sAlias;
    std::string sAddress;
    std::string sCollateralnodePrivKey;
    std::string sTxHash;
    std::string sOutputIndex;

    CAdrenalineNodeConfig()
    {
	nVersion = 0;
    }

    CAdrenalineNodeConfig(std::string alias, std::string address, std::string privKey, std::string txHash, std::string outputIndex) {
        nVersion = 0;
        sAlias = alias;
        sAddress = address;
        sCollateralnodePrivKey = privKey;
        sTxHash = txHash;
        sOutputIndex = outputIndex;
    }

    IMPLEMENT_SERIALIZE(
        READWRITE(this->nVersion);
        nVersion = this->nVersion;
        READWRITE(sAlias);
        READWRITE(sAddress);
        READWRITE(sCollateralnodePrivKey);
        READWRITE(sTxHash);
        READWRITE(sOutputIndex);
    )
};

// Generation 0: the legacy value under ("adrenaline", address). Generation 1 adds a
// canonical identity-bound record and keeps the legacy bytes for older readers.
static const int ADRENALINE_NODE_CONFIG_DISK_GENERATION = 1;

bool EncodeLegacyAdrenalineNodeConfigValue(
    const CAdrenalineNodeConfig& nodeConfig,
    int nSerializerContextVersion,
    CDataStream& ssValue,
    std::string& strError);
bool DecodeLegacyAdrenalineNodeConfigValue(
    CDataStream& ssValue,
    CAdrenalineNodeConfig& nodeConfig,
    int& nSerializerContextVersion,
    std::string& strError);
bool EncodeCanonicalAdrenalineNodeConfigValue(
    const std::string& strStorageKey,
    const CAdrenalineNodeConfig& nodeConfig,
    CDataStream& ssValue,
    std::string& strError);
bool DecodeCanonicalAdrenalineNodeConfigValue(
    CDataStream& ssValue,
    const std::string& strExpectedStorageKey,
    CAdrenalineNodeConfig& nodeConfig,
    std::string& strError);

class CLockedAnonOutput
{
// expand key for anon output received with wallet locked
// stored in walletdb, key is pubkey hash160
public:
    CLockedAnonOutput() {};

    CLockedAnonOutput(CPubKey pkEphem_, CPubKey pkScan_, COutPoint outpoint_)
    {
        pkEphem = pkEphem_;
        pkScan = pkScan_;
        outpoint = outpoint_;
    };

    CPubKey   pkEphem;
    CPubKey   pkScan;
    COutPoint outpoint;

    IMPLEMENT_SERIALIZE
    (
        READWRITE(pkEphem);
        READWRITE(pkScan);
        READWRITE(outpoint);
    )

};

class COwnedAnonOutput
{
// stored in walletdb, key is keyimage
// TODO: store nValue?
public:
    COwnedAnonOutput() {};

    COwnedAnonOutput(COutPoint outpoint_, bool fSpent_)
    {
        outpoint = outpoint_;
        fSpent   = fSpent_;
    };

    std::vector<uint8_t> vchImage;
    int64_t nValue;

    COutPoint outpoint;
    bool fSpent;

    IMPLEMENT_SERIALIZE
    (
        READWRITE(outpoint);
        READWRITE(fSpent);
    )

};

class CShieldedNoteData
{
public:
    CShieldedNote note;
    bool fSpent;
    int nHeight;

    CShieldedNoteData() : fSpent(false), nHeight(0) {}

    IMPLEMENT_SERIALIZE
    (
        READWRITE(note);
        READWRITE(fSpent);
        READWRITE(nHeight);
    )
};

/** Access to the wallet database (wallet.dat) */
class CWalletDB : public CDB
{
public:
    CWalletDB(std::string strFilename, const char* pszMode="r+") : CDB(strFilename.c_str(), pszMode)
    {
    }
private:
    CWalletDB(const CWalletDB&);
    void operator=(const CWalletDB&);

    enum WalletDBRawReadStatus
    {
        WALLET_DB_READ_NOT_FOUND,
        WALLET_DB_READ_FOUND,
        WALLET_DB_READ_ERROR
    };

    WalletDBRawReadStatus ReadRawValueStatus(
        CDataStream& ssKey,
        CDataStream& ssValue,
        size_t nMaxValueSize);
    WalletDBRawReadStatus ReadAdrenalineNodeConfigSchemaStatus(
        int& nGeneration);
    bool EnsureAdrenalineNodeConfigSchema(std::string& strError);
public:
    Dbc* GetAtCursor()
    {
        return GetCursor();
    }

    Dbc* GetTxnCursor()
    {
        if (!pdb)
            return NULL;

        DbTxn* ptxnid = activeTxn; // call TxnBegin first

        Dbc* pcursor = NULL;
        int ret = pdb->cursor(ptxnid, &pcursor, 0);
        if (ret != 0)
            return NULL;
        return pcursor;
    }

    DbTxn* GetAtActiveTxn()
    {
        return activeTxn;
    }

    bool WriteName(const std::string& strAddress, const std::string& strName);

    bool EraseName(const std::string& strAddress);

    bool WritePurpose(const std::string& strAddress, const std::string& purpose);
    bool ErasePurpose(const std::string& strAddress);

    bool WriteTx(uint256 hash, const CWalletTx& wtx)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("tx"), hash), wtx);
    }

    bool EraseTx(uint256 hash)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("tx"), hash));
    }

     bool ReadLockedAnonOutput(const CKeyID& keyId, CLockedAnonOutput& lockedAo)
    {
        return Read(std::make_pair(std::string("lao"), keyId), lockedAo);
    }

    bool WriteLockedAnonOutput(const CKeyID& keyId, const CLockedAnonOutput& lockedAo)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("lao"), keyId), lockedAo, true);
    }

    bool EraseLockedAnonOutput(const CKeyID& keyId)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("lao"), keyId));
    }

    bool ReadOwnedAnonOutput(const std::vector<uint8_t>& vchImage, COwnedAnonOutput& ownAo)
    {
        return Read(std::make_pair(std::string("oao"), vchImage), ownAo);
    }

    bool WriteOwnedAnonOutput(const std::vector<uint8_t>& vchImage, const COwnedAnonOutput& ownAo)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("oao"), vchImage), ownAo, true);
    }

    bool EraseOwnedAnonOutput(const std::vector<uint8_t>& vchImage)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("oao"), vchImage));
    }

    bool ReadOwnedAnonOutputLink(const CPubKey& pkCoin, std::vector<uint8_t>& vchImage)
    {
        return Read(std::make_pair(std::string("oal"), pkCoin), vchImage);
    }

    bool WriteOwnedAnonOutputLink(const CPubKey& pkCoin, const std::vector<uint8_t>& vchImage)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("oal"), pkCoin), vchImage, true);
    }

    bool EraseOwnedAnonOutputLink(const CPubKey& pkCoin)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("oal"), pkCoin));
    }

    bool ReadOldOutputLink(const std::vector<uint8_t>& pkImage, std::vector<uint8_t>& vchImage)
    {
        return Read(std::make_pair(std::string("ool"), pkImage), vchImage);
    }

    bool WriteOldOutputLink(const std::vector<uint8_t>& pkImage, const std::vector<uint8_t>& vchImage)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("ool"), pkImage), vchImage, true);
    }

    bool EraseOldOutputLink(const std::vector<uint8_t>& pkImage)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("ool"), pkImage));
    }

    bool WriteStealthKeyMeta(const CKeyID& keyId, const CStealthKeyMetadata& sxKeyMeta)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("sxKeyMeta"), keyId), sxKeyMeta, true);
    }

    bool EraseStealthKeyMeta(const CKeyID& keyId)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("sxKeyMeta"), keyId));
    }

    bool WriteStealthAddress(const CStealthAddress& sxAddr)
    {
        nWalletDBUpdated++;

        return Write(std::make_pair(std::string("sxAddr"), sxAddr.scan_pubkey), sxAddr, true);
    }

    bool ReadStealthAddress(CStealthAddress& sxAddr)
    {
        // -- set scan_pubkey before reading
        return Read(std::make_pair(std::string("sxAddr"), sxAddr.scan_pubkey), sxAddr);
    }

    bool WritePrivacyVNextSeed(const CPrivacyVNextSeedRecord& record);
    bool ReadPrivacyVNextSeed(CPrivacyVNextSeedRecord& record)
    {
        return Read(std::string("iv5seed"), record);
    }
    /** The transparent recovery-phrase chain. Overwrites in place: it is bookkeeping, not
     *  an append-only log, and the counts only ever move forward. */
    bool WriteHDChainRecord(const CHDChainRecord& record);
    bool WriteCoinbaseKeys(const std::vector<CKeyID>& vRing, uint32_t nPos, const CKeyID& keyHD);
    bool ReadHDChainRecord(CHDChainRecord& recordOut);
    bool WriteHDScanGap(int nHeight);
    bool EraseHDScanGap();

    bool AdvancePrivacyVNextSeedIndex(
        const CPrivacyVNextSeedRecord& expected,
        uint32_t nextAddressIndex);

    /** Raise the issued count to cover an index a scan found value at. Refuses to lower. */
    bool RaisePrivacyVNextSeedIndex(
        const CPrivacyVNextSeedRecord& expected,
        uint32_t nMinNextAddressIndex);

    bool WriteShieldedKey(const CShieldedPaymentAddress& addr, const CShieldedSpendingKey& key)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("shkey"), addr), key, true);
    }

    bool EraseShieldedKey(const CShieldedPaymentAddress& addr)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("shkey"), addr));
    }

    bool WriteShieldedViewingKey(const CShieldedPaymentAddress& addr, const CShieldedIncomingViewingKey& ivk)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("shvk"), addr), ivk, true);
    }

    bool EraseShieldedViewingKey(const CShieldedPaymentAddress& addr)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("shvk"), addr));
    }

    bool WriteShieldedNote(const uint256& txhash, uint32_t nPosition,
                           const CShieldedNote& note, bool fSpent, int nHeight)
    {
        nWalletDBUpdated++;
        CShieldedNoteData data;
        data.note = note;
        data.fSpent = fSpent;
        data.nHeight = nHeight;
        return Write(std::make_pair(std::string("shnote"), std::make_pair(txhash, nPosition)), data, true);
    }

    bool EraseShieldedNote(const uint256& txhash, uint32_t nPosition)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("shnote"), std::make_pair(txhash, nPosition)));
    }

    // Lowest height whose IV5 payloads were not processed, or -1 for none. Survives a
    // restart because nothing else records that a block went unscanned.
    bool WritePrivacyVNextScanGap(int nHeight)
    {
        nWalletDBUpdated++;
        return Write(std::string("iv5scangap"), nHeight, true);
    }

    bool ReadPrivacyVNextScanGap(int& nHeightOut)
    {
        return Read(std::string("iv5scangap"), nHeightOut);
    }

    bool WritePrivacyVNextNote(const uint256& txhash, uint32_t nOutputIndex,
                               const CPrivacyVNextWalletNote& note)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5note"),
                                    std::make_pair(txhash, nOutputIndex)),
                     note, true);
    }

    bool ErasePrivacyVNextNote(const uint256& txhash, uint32_t nOutputIndex)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("iv5note"),
                                    std::make_pair(txhash, nOutputIndex)));
    }

    // Viewing keys and watch notes. Older builds skip unknown record types on load.
    bool WritePrivacyVNextViewKey(const uint256& id,
                                  const CPrivacyVNextViewKeyRecord& record)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5viewkey"), id), record, true);
    }

    bool WritePrivacyVNextWatchNote(const CPrivacyVNextWatchNote& note)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5watchnote"),
                                    std::make_pair(note.txhash, note.nOutputIndex)),
                     note, true);
    }

    bool ErasePrivacyVNextWatchNote(const uint256& txhash, uint32_t nOutputIndex)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("iv5watchnote"),
                                    std::make_pair(txhash, nOutputIndex)));
    }

    // Finality vote-note policy.
    bool WriteVoteNoteDesignation(const uint256& txhash, uint32_t nIndex)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5vdesig"), std::make_pair(txhash, nIndex)),
                     (char)1, true);
    }

    bool EraseVoteNoteDesignation(const uint256& txhash, uint32_t nIndex)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("iv5vdesig"), std::make_pair(txhash, nIndex)));
    }

    bool WriteVoteNoteDesignatedVoteTx(const uint256& txid)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5vdvtx"), txid), (char)1, true);
    }

    bool WriteVoteProvisionShield(const uint256& txid, int64_t nVoteNote)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5vprovtx"), txid), nVoteNote, true);
    }

    bool WriteVoteNoteDelay(const uint256& txid, int nEpochs)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5vdelay"), txid), nEpochs, true);
    }

    bool WriteVoteProvisionState(const CVoteProvisionState& state)
    {
        nWalletDBUpdated++;
        return Write(std::string("iv5vprov"), state, true);
    }

    // Keyed by key image: that is what the chain watches and what a spend consumes, so
    // the record and the exclusion it drives cannot drift apart.
    bool WriteCNPayeeKey(const CKeyID& key)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("cnpayeekey"), key), true);
    }

    bool WritePrivacyVNextCollateral(
        const CPrivacyVNextCollateralRegistration& record)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5coll2"), record.keyImage),
                     record, true);
    }

    bool WritePrivacyVNextCNCapsule(const CPrivacyVNextCNCapsule& capsule)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5cncap"), capsule.descriptor), capsule, true);
    }

    bool WritePrivacyVNextCNReceipt(const uint256& txhash, const CPrivacyVNextCNReceipt& receipt)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5cnpay"), txhash), receipt, true);
    }

    bool ErasePrivacyVNextCNReceipt(const uint256& txhash)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("iv5cnpay"), txhash));
    }

    bool ErasePrivacyVNextCollateral(const uint256& keyImage)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("iv5coll2"), keyImage)) &&
               Erase(std::make_pair(std::string("iv5coll"), keyImage));
    }

    // Keyed by outpoint, not key image: a hold can be placed on an output before the
    // wallet has scanned it.
    bool WritePrivacyVNextHold(const uint256& txhash, uint32_t nOutputIndex)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5hold"),
                                    std::make_pair(txhash, nOutputIndex)),
                     (unsigned char)1, true);
    }

    bool ErasePrivacyVNextHold(const uint256& txhash, uint32_t nOutputIndex)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("iv5hold"),
                                    std::make_pair(txhash, nOutputIndex)));
    }

    // A note this wallet prepared for mixing: held against ordinary spends, but not against
    // a round.
    bool WritePrivacyVNextMixPrepared(const uint256& txhash, uint32_t nOutputIndex)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5mixprep"),
                                    std::make_pair(txhash, nOutputIndex)),
                     (unsigned char)1, true);
    }

    bool ErasePrivacyVNextMixPrepared(const uint256& txhash, uint32_t nOutputIndex)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("iv5mixprep"),
                                    std::make_pair(txhash, nOutputIndex)));
    }

    // A note whose final share in a round has left, and until when a transaction spending
    // it may still be mined.
    bool WritePrivacyVNextMixCommitted(const uint256& txhash, uint32_t nOutputIndex,
                                       int64_t nUntil)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5mixcommit"),
                                    std::make_pair(txhash, nOutputIndex)),
                     nUntil, true);
    }

    bool ErasePrivacyVNextMixCommitted(const uint256& txhash, uint32_t nOutputIndex)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("iv5mixcommit"),
                                    std::make_pair(txhash, nOutputIndex)));
    }

    bool WritePrivacyVNextNoteSpent(const uint256& txhash, uint32_t nOutputIndex,
                                    bool fSpent)
    {
        CPrivacyVNextWalletNote note;
        if (!Read(std::make_pair(std::string("iv5note"),
                                 std::make_pair(txhash, nOutputIndex)), note))
            return false;
        note.fSpent = fSpent;
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("iv5note"),
                                    std::make_pair(txhash, nOutputIndex)),
                     note, true);
    }

    bool WriteShieldedNoteSpent(const uint256& txhash, uint32_t nPosition, bool fSpent)
    {
        CShieldedNoteData data;
        if (!Read(std::make_pair(std::string("shnote"), std::make_pair(txhash, nPosition)), data))
            return false;
        data.fSpent = fSpent;
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("shnote"), std::make_pair(txhash, nPosition)), data, true);
    }

    bool MigrateAdrenalineNodeConfigRecords(std::string& strError);
    bool ReadAdrenalineNodeConfigGeneration(int& nGeneration);
    bool WriteAdrenalineNodeConfig(std::string sAlias, const CAdrenalineNodeConfig& nodeConfig);
    bool ReadAdrenalineNodeConfig(std::string sAlias, CAdrenalineNodeConfig& nodeConfig);
    bool EraseAdrenalineNodeConfig(std::string sAlias);

    bool WriteWatchOnly(const CScript &script);
    bool EraseWatchOnly(const CScript &script);

    bool WriteKey(const CPubKey& vchPubKey, const CPrivKey& vchPrivKey, const CKeyMetadata &keyMeta)
    {
        nWalletDBUpdated++;

        if(!Write(std::make_pair(std::string("keymeta"), vchPubKey), keyMeta))
            return false;

        return Write(std::make_pair(std::string("key"), vchPubKey.Raw()), vchPrivKey, true);
    }

    bool WriteCryptedKey(const CPubKey& vchPubKey, const std::vector<unsigned char>& vchCryptedSecret, const CKeyMetadata &keyMeta)
    {
        nWalletDBUpdated++;
        bool fEraseUnencryptedKey = true;

        if(!Write(std::make_pair(std::string("keymeta"), vchPubKey), keyMeta))
            return false;

        if (!Write(std::make_pair(std::string("ckey"), vchPubKey.Raw()), vchCryptedSecret, true))
            return false;
        if (fEraseUnencryptedKey)
        {
            Erase(std::make_pair(std::string("key"), vchPubKey.Raw()));
            Erase(std::make_pair(std::string("wkey"), vchPubKey.Raw()));
        }
        return true;
    }

    bool WriteMasterKey(unsigned int nID, const CMasterKey& kMasterKey)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("mkey"), nID), kMasterKey, true);
    }

    bool WriteCScript(const uint160& hash, const CScript& redeemScript)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("cscript"), hash), redeemScript, false);
    }

    bool WriteBestBlock(const CBlockLocator& locator)
    {
        nWalletDBUpdated++;
        return Write(std::string("bestblock"), locator);
    }

    bool ReadBestBlock(CBlockLocator& locator)
    {
        return Read(std::string("bestblock"), locator);
    }

    bool WriteOrderPosNext(int64_t nOrderPosNext)
    {
        nWalletDBUpdated++;
        return Write(std::string("orderposnext"), nOrderPosNext);
    }

    bool WriteDefaultKey(const CPubKey& vchPubKey)
    {
        nWalletDBUpdated++;
        return Write(std::string("defaultkey"), vchPubKey.Raw());
    }

    bool ReadPool(int64_t nPool, CKeyPool& keypool)
    {
        return Read(std::make_pair(std::string("pool"), nPool), keypool);
    }

    bool WritePool(int64_t nPool, const CKeyPool& keypool)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("pool"), nPool), keypool);
    }

    bool ErasePool(int64_t nPool)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("pool"), nPool));
    }

    bool WriteMinVersion(int nVersion)
    {
        return Write(std::string("minversion"), nVersion);
    }

    bool WriteColdStakeDelegation(const uint256& hashOwner, const CColdStakeDelegation& deleg)
    {
        nWalletDBUpdated++;
        return Write(std::make_pair(std::string("csdeleg"), hashOwner), deleg, true);
    }

    bool EraseColdStakeDelegation(const uint256& hashOwner)
    {
        nWalletDBUpdated++;
        return Erase(std::make_pair(std::string("csdeleg"), hashOwner));
    }

    bool ReadAccount(const std::string& strAccount, CAccount& account);
    bool WriteAccount(const std::string& strAccount, const CAccount& account);
private:
    bool WriteAccountingEntry(const uint64_t nAccEntryNum, const CAccountingEntry& acentry);
public:
    bool WriteAccountingEntry(const CAccountingEntry& acentry);
    int64_t GetAccountCreditDebit(const std::string& strAccount);
    void ListAccountCreditDebit(const std::string& strAccount, std::list<CAccountingEntry>& acentries);

    DBErrors ReorderTransactions(CWallet*);
    DBErrors LoadWallet(CWallet* pwallet);
    DBErrors FindWalletTx(CWallet* pwallet, std::vector<uint256>& vTxHash);
    DBErrors ZapWalletTx(CWallet* pwallet);
    static bool Recover(CDBEnv& dbenv, std::string filename, bool fOnlyKeys);
    static bool Recover(CDBEnv& dbenv, std::string filename);
};

#endif // BITCOIN_WALLETDB_H
