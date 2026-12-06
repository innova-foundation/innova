// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef BITCOIN_WALLET_H
#define BITCOIN_WALLET_H

#include <deque>
#include <limits>
#include <string>
#include <vector>

#include <stdlib.h>


#include "main.h"
#include "key.h"
#include "silentpayments.h"
#include "keystore.h"
#include "script.h"
#include "ui_interface.h"
#include "util.h"
#include "walletdb.h"
#include "stealth.h"
#include "smessage.h"
#include "hooks.h"
#include "bloom.h"

static const int NAME_TX_VERSION = 0x0333;
//static const int NAMECOIN_TX_VERSION = 0x0333; //0x0333 is initial version

extern CHooks* hooks;
extern bool fWalletUnlockStakingOnly;
extern bool fConfChange;
class CAccountingEntry;
struct CEpochState;
struct PrivacyVNextNewOutput;
// Drives the IV5 scan-gap close that a wallet unlock only asks for. The work is a
// rescan from the gap to the tip, and CWallet::Unlock runs under cs_wallet -- and,
// from the RPC dispatcher, cs_main -- so it cannot be the thread that does it.
void ThreadPrivacyVNextScanGapCloser(void* parg);
// Self-pay index for one payload, derived from its sorted key images and transparent
// binding. Always carries PRIVACY_VNEXT_INTERNAL_CHANGE_BASE, outside every issuable index.
uint32_t PrivacyVNextChangeIndexFor(
    const PrivacyVNextDigest& genesis,
    uint8_t nNetwork,
    const PrivacyVNextDigest& transparentBinding,
    const std::vector<PrivacyVNextDigest>& vKeyImages);

// IV5 viewing key text: hrp "1" base32(body || checksum), checksum = Hash(hrp || body)[0..4).
std::string PrivacyVNextViewKeyHrp(uint8_t nNetwork);
std::string EncodePrivacyVNextViewKey(const CPrivacyVNextViewKeyRecord& record);
bool DecodePrivacyVNextViewKey(const std::string& strKey, uint8_t nExpectedNetwork,
                               const uint256& hashExpectedGenesis,
                               CPrivacyVNextViewKeyRecord& recordOut,
                               std::string& strErrorOut);
uint256 PrivacyVNextViewKeyId(const CPrivacyVNextViewKeyRecord& record);
// Proves the entry's view secret opens notes paid to its (spend, view) public pair.
bool VerifyPrivacyVNextViewKeyEntry(uint8_t nNetwork, const uint256& hashGenesis,
                                    const CPrivacyVNextViewKeyEntry& entry,
                                    std::string& strErrorOut);

struct CMixSeatMaterial;
class CMixRoundAnnouncement;
struct CMixPolicy;
struct CMixNoteFacts;

// Keys every self-pay output is sent to: a spend's change, and the receiver a shield
// pays into. One function, so no self-pay site can be left on a user-facing index
// while the others move. Refuses any index the allocator could issue.
bool DerivePrivacyVNextChangeKeys(const PrivacyVNextDigest& seed,
                                  const PrivacyVNextDigest& genesis,
                                  uint8_t nNetwork,
                                  uint32_t nChangeIndex,
                                  PrivacyVNextDerivedKeys& keysOut,
                                  std::string& strErrorOut);

// Anchor for an epoch-E note vote: epoch state E-1, identified by its boundary block;
// `hashBoundaryParent` is the block at H_E - 1. Refuses a record for another branch, not
// yet installed, or whose leaves the local tree store cannot witness.
bool LoadPrivacyVNextNoteVoteAnchor(CTxDB& txdb,
                                    int nEpoch,
                                    const uint256& hashBoundaryParent,
                                    int nBoundaryHeight,
                                    CEpochState& anchorOut,
                                    std::string& strErrorOut);

// Build this node's vote for the epoch `pEpochBlock` opens and hand it to the mempool.
// `nIncludingHeight` is the connect height. Inert while FORK_HEIGHT_IV5_NOTE_VOTE is unset.
// fDesignatedOnly: vote only with a note designated for voting (auto mode).
bool ProducePrivacyVNextNoteVote(CTxDB& txdb,
                                 const CBlockIndex* pEpochBlock,
                                 int nIncludingHeight,
                                 uint256& keyImageOut,
                                 std::string& strErrorOut,
                                 bool fDesignatedOnly = false);

// Its own randomized timer, never on the vote paths.
void ThreadVoteProvisioner(void* parg);

class CWalletTx;
class CReserveKey;
// Bound on how many transparent outputs one shield sweeps. Chosen so the signed
// transaction stays well inside the standard size limit, since legacy sighash costs
// grow with both the input count and the whole transaction.
static const size_t PRIVACY_VNEXT_SHIELD_MAX_INPUTS = 50;

// A whole-wallet migration runs as repeated bounded calls rather than one long one, so
// the RPC stays answerable and the caller keeps control. Proving dominates the cost of
// each shield, so the ceiling is what keeps a single call from blocking for minutes.
static const size_t PRIVACY_VNEXT_MIGRATE_DEFAULT_TXNS = 10;
static const size_t PRIVACY_VNEXT_MIGRATE_MAX_TXNS = 100;

// The address script a migration sweeps an output under: the script itself when it
// round-trips through an address, the key's P2PKH for a bare pubkey, the owner's P2PKH
// for a cold-stake output. False when no address owns it.
bool PoolMigrationOwnerScript(const CScript& scriptPubKey, CScript& scriptOwnerOut);

// Groups (script, value) outputs by owner address script; the rest is counted unaddressed.
void GroupPoolMigrationOutputs(const std::vector<std::pair<CScript, int64_t> >& vOutputs,
                               std::map<CScript, std::vector<int64_t> >& mapByOwnerOut,
                               int64_t& nUnaddressedOutputsOut,
                               int64_t& nUnaddressedValueOut);

// True if this output may enter a zero-fee migration mined at nNextHeight: window open,
// confirmed at or below the snapshot, and consensus sees the same owner the wallet does.
// The wallet stops building free txs this many blocks before the window closes.
static const int MIGRATION_WALLET_END_MARGIN = 10000;
bool PoolMigrationCoinIsFree(const CScript& scriptPubKey, int nConfirmedHeight, int nNextHeight);

// Wallet-side pacing of zero-fee migrations to the per-peer relay limit.
class CMigrationRelayBudget
{
public:
    // Seconds until another free send fits; 0 if one fits now.
    int64_t RetryAfter(int64_t nNow);
    void Record(int64_t nNow);
private:
    void Expire(int64_t nNow);
    CCriticalSection cs;
    std::deque<int64_t> vSent;
};
extern CMigrationRelayBudget g_migrationRelayBudget;

// Pre-retirement build policy; past FORK_HEIGHT_IV5_FEE_NOTE unshield is refused in
// consensus. Before it, released value is bound by GetPrivacyVNextTransparentBinding.
static const bool PRIVACY_VNEXT_UNSHIELD_ENABLED = true;

class COutput;
class CCoinControl;
class CScript;

typedef std::map<CKeyID, CStealthKeyMetadata> StealthKeyMetaMap;
typedef std::map<std::string, std::string> mapValue_t;
typedef std::map<uint256, CWalletTx> WalletTxMap;

/** (client) version numbers for particular wallet features */
enum WalletFeature
{
    FEATURE_BASE = 10500, // the earliest version new wallets supports (only useful for getinfo's clientversion output)

    FEATURE_WALLETCRYPT = 40000, // wallet encryption
    FEATURE_COMPRPUBKEY = 60000, // compressed public keys

    // Keys derived from a recovery phrase. Older binaries refuse the wallet, since they would
    // add random keys the phrase does not cover.
    FEATURE_HD = 130000,

    FEATURE_LATEST = 130000
};

enum AvailableCoinsType
{
    ALL_COINS = 1,
    ONLY_DENOMINATED = 2,
    ONLY_NONDENOMINATED = 3,
    ONLY_NONDENOMINATED_NOTMN = 4 // ONLY_NONDENOMINATED and not 25000 INN at the same time
};

struct COutputEntry
{
    CTxDestination destination;
    int64_t amount;
    int vout;
};

// Deterministic output ranges assigned to the active shielded transactions in
// one connected block.  The starting positions are derived from that block's
// predecessor snapshots; skipped DAG transactions consume no positions.
struct CWalletShieldedTxPosition
{
    uint256 hashTx;
    uint64_t nMerklePosition;
    uint64_t nCurveLeafPosition;
    bool fHasCurveLeafPosition;

    CWalletShieldedTxPosition()
        : nMerklePosition(0), nCurveLeafPosition(0),
          fHasCurveLeafPosition(false) {}
};

bool ComputeWalletShieldedTxPositions(
    const CBlock& block,
    const std::set<uint256>& setDAGSkippedTxs,
    uint64_t nPredecessorMerkleSize,
    bool fHavePredecessorCurveSize,
    uint64_t nPredecessorCurveSize,
    std::vector<CWalletShieldedTxPosition>& vPositionsOut,
    std::string& strErrorOut);

/** Address book data */
class CAddressBookData
{
public:
    std::string name;
    std::string purpose;

    CAddressBookData()
    {
        purpose = "unknown";
    }

    typedef std::map<std::string, std::string> StringMap;
    StringMap destdata;
};

/** A key pool entry */
class CKeyPool
{
public:
    int64_t nTime;
    CPubKey vchPubKey;

    CKeyPool()
    {
        nTime = GetTime();
    }

    CKeyPool(const CPubKey& vchPubKeyIn)
    {
        nTime = GetTime();
        vchPubKey = vchPubKeyIn;
    }

    IMPLEMENT_SERIALIZE
    (
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(nTime);
        READWRITE(vchPubKey);
    )
};

struct SPVUtxo
{
    uint256 txhash;         // tx hash
    uint32_t n;             // Output index
    int64_t nValue;         // Output value
    int nHeight;            // Block height containing this UTXO
    uint256 hashBlock;      // Block hash containing this UTXO
    uint256 hashMerkleRoot; // Merkle root from block header for verification
    std::vector<uint256> vMerkleBranch;  // Merkle proof for tx inclusion
    int nTxIndex;           // tx index in block for merkle verification
    bool fHaveBlock;        // Whether we have the full block cached
    bool fSpent;            // Whether this UTXO has been spent
    bool fVerified;         // Whether merkle proof has been verified
    int64_t nTime;          // Time of the tx
    int64_t nLastBlockRequest; // Last time we requested this block (rate limiting)
    CScript scriptPubKey;   // The scriptPubKey for this output

    SPVUtxo() : n(0), nValue(0), nHeight(0), nTxIndex(0), fHaveBlock(false),
                fSpent(false), fVerified(false), nTime(0), nLastBlockRequest(0) {}

    SPVUtxo(const uint256& txhashIn, uint32_t nIn, int64_t nValueIn,
            int nHeightIn, const uint256& hashBlockIn, int64_t nTimeIn,
            const CScript& scriptIn)
        : txhash(txhashIn), n(nIn), nValue(nValueIn), nHeight(nHeightIn),
          hashBlock(hashBlockIn), nTxIndex(0), fHaveBlock(false), fSpent(false),
          fVerified(false), nTime(nTimeIn), nLastBlockRequest(0),
          scriptPubKey(scriptIn) {}

    bool VerifyMerkleProof() const
    {
        if (vMerkleBranch.empty())
            return false;
        uint256 hashCheck = txhash;
        int nIndex = nTxIndex;
        for (const uint256& hash : vMerkleBranch)
        {
            if (nIndex & 1)
                hashCheck = Hash(BEGIN(hash), END(hash), BEGIN(hashCheck), END(hashCheck));
            else
                hashCheck = Hash(BEGIN(hashCheck), END(hashCheck), BEGIN(hash), END(hash));
            nIndex >>= 1;
        }
        return hashCheck == hashMerkleRoot;
    }
};

/** A CWallet is an extension of a keystore, which also maintains a set of transactions and balances,
 * and provides the ability to create new transactions.
 */
class CPrivacyVNextSpendClaim;


// Sum of the send amounts; false when any amount or the running total leaves MoneyRange.
bool SumSendAmounts(const std::vector<std::pair<CScript, int64_t> >& vecSend, int64_t& nTotalOut);

class CWallet : public CCryptoKeyStore
{
private:
    bool SelectCoinsForStaking(int64_t nTargetValue, unsigned int nSpendTime, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const;
    bool SelectCoinsForStakingSPV(std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet) const;
    bool SelectCoins(int64_t nTargetValue, unsigned int nSpendTime, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, const CCoinControl *coinControl=NULL) const;
public:
    bool CreateTransactionInner(const std::vector<std::pair<CScript, CAmount> >& vecSend, const CWalletTx& wtxNameIn, CAmount nFeeInput, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, std::string& strFailReason, const CCoinControl *coinControl = NULL, const CScript* scriptChange = NULL);
private:
    // bool SelectCoins(CAmount nTargetValue, unsigned int nSpendTime, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, const CCoinControl *coinControl = NULL) const;
    CWalletDB *pwalletdbEncryption;

    // the current wallet version: clients below this version are not able to load the wallet
    int nWalletVersion;

    // the maximum wallet format version: memory-only variable that specifies to what version this wallet may be upgraded
    int nWalletMaxVersion;

    int64_t nNextResend;
    int64_t nLastResend;

public:
    /// Main wallet lock.
    /// This lock protects all the fields added by CWallet
    ///   except for:
    ///      fFileBacked (immutable after instantiation)
    ///      strWalletFile (immutable after instantiation)
    mutable CCriticalSection cs_wallet;
    //public for names
    bool SelectCoins2(int64_t nTargetValue, unsigned int nSpendTime, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, const CCoinControl *coinControl=NULL) const;
	//CollateralNodes
	bool SelectCoinsCollateralN(int64_t nValueMin, int64_t nValueMax, std::vector<CTxIn>& setCoinsRet, int64_t& nValueRet, int nCollateralNRoundsMin, int nCollateralNRoundsMax) const;
    bool SelectCoinsByDenominations(int nDenom, int64_t nValueMin, int64_t nValueMax, std::vector<CTxIn>& setCoinsRet, std::vector<COutput>& vCoins, int64_t& nValueRet, int nCollateralNRoundsMin, int nCollateralNRoundsMax);
    bool SelectCoinsDarkDenominated(int64_t nTargetValue, std::vector<CTxIn>& setCoinsRet, int64_t& nValueRet) const;
    bool SelectCoinsCollateralnode(CTxIn& vin, int64_t& nValueRet, CScript& pubScript) const;
    bool HasCollateralInputs() const;
    bool IsCollateralAmount(int64_t nInputAmount) const;
    int  CountInputsWithAmount(int64_t nInputAmount);

	bool SelectCoinsCollateral(std::vector<CTxIn>& setCoinsRet, int64_t& nValueRet) const ;
    bool SelectCoinsWithoutDenomination(int64_t nTargetValue, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const;

	std::string Denominate();

    bool fFileBacked;
    std::string strWalletFile;

    std::set<int64_t> setKeyPool;
    std::map<CKeyID, CKeyMetadata> mapKeyMetadata;

    std::set<CStealthAddress> stealthAddresses;
    StealthKeyMetaMap mapStealthKeyMeta;
    uint32_t nStealth, nFoundStealth; // for reporting, zero before use

    std::map<CShieldedPaymentAddress, CShieldedSpendingKey> mapShieldedSpendingKeys;
    std::map<CShieldedPaymentAddress, CShieldedIncomingViewingKey> mapShieldedViewingKeys;
    CPrivacyVNextSeedRecord privacyVNextSeedRecord;
    CKeyingMaterial vchPrivacyVNextSeed;

    struct CShieldedWalletNote
    {
        CShieldedNote note;
        uint256 txhash;
        uint32_t nPosition;    // Position in the Merkle tree
        bool fSpent;
        int nHeight;           // Block height containing this note
        uint64_t nLeafIndex;   // Position in the Curve Tree (FCMP++)

        CShieldedWalletNote() : nPosition(0), fSpent(false), nHeight(0), nLeafIndex(0) {}

        IMPLEMENT_SERIALIZE
        (
            READWRITE(note);
            READWRITE(txhash);
            READWRITE(nPosition);
            READWRITE(fSpent);
            READWRITE(nHeight);
            READWRITE(nLeafIndex);
        )
    };
    std::vector<CShieldedWalletNote> vShieldedNotes;
    mutable CCriticalSection cs_shielded;

    std::vector<CPrivacyVNextWalletNote> vPrivacyVNextNotes;
    // Imported viewing keys by id, and the incoming notes they opened. Watch notes are
    // never in vPrivacyVNextNotes, so no spend, hold, vote or mix path can reach one.
    std::map<uint256, CPrivacyVNextViewKeyRecord> mapPrivacyVNextViewKeys;
    std::vector<CPrivacyVNextWatchNote> vPrivacyVNextWatchNotes;
    // Lowest height whose IV5 payloads this wallet did not process, persisted because an
    // undetected note has no other recovery path. -1 means every connected block was scanned.
    int nPrivacyVNextScanGapHeight;
    // False once a gap was marked but its wallet write did not land; callers that degrade on
    // a gap must fail closed instead.
    bool fPrivacyVNextScanGapPersisted;
    // Non-zero while a gap-covering walk runs, and the lowest height marked meanwhile. The walk
    // holds no cs_main, so a concurrent gap it will not reach stays standing after its clear.
    int nPrivacyVNextScanGapWalkDepth;
    int nPrivacyVNextScanGapWalkMark;
    // Height the walk is reading, -1 outside a walk.
    int nPrivacyVNextScanGapWalkHeight;
    // Bumped by every IV5 block disconnect, under cs_shielded. A walk without cs_main applies
    // a block only if this is unchanged since it checked the block was in the main chain.
    uint64_t nPrivacyVNextDisconnectCount;
    // Gap-close job state. The unlock only moves IDLE -> REQUESTED; the closer thread
    // owns every other transition.
    enum PrivacyVNextScanGapCloseState
    {
        PRIVACY_VNEXT_GAP_CLOSE_IDLE = 0,
        PRIVACY_VNEXT_GAP_CLOSE_REQUESTED,
        PRIVACY_VNEXT_GAP_CLOSE_RUNNING,
        PRIVACY_VNEXT_GAP_CLOSE_COMPLETE,
        PRIVACY_VNEXT_GAP_CLOSE_FAILED,
    };
    int nPrivacyVNextScanGapCloseState;
    int nPrivacyVNextScanGapCloseBlocks;
    std::string strPrivacyVNextScanGapCloseError;
    bool MarkPrivacyVNextScanGap(int nHeight);
    int GetPrivacyVNextScanGapHeight() const;
    bool PrivacyVNextScanGapIsPersisted() const;
    // Retires the gap the walk covered and no more. A gap marked while the walk ran
    // names a block the walk never read, so it survives as the new gap.
    void ClearPrivacyVNextScanGap(int nScannedFromHeight);
    // Opens the window a clear is judged against. Held across a whole walk, its own
    // clear included, so a mark landing anywhere inside it is kept.
    class CPrivacyVNextScanGapWalk
    {
    public:
        explicit CPrivacyVNextScanGapWalk(CWallet& walletIn);
        ~CPrivacyVNextScanGapWalk();

    private:
        CWallet& wallet;
        CPrivacyVNextScanGapWalk(const CPrivacyVNextScanGapWalk&);
        CPrivacyVNextScanGapWalk& operator=(const CPrivacyVNextScanGapWalk&);
    };
    bool PrivacyVNextScanGapWalkIsActive() const;
    int GetPrivacyVNextScanGapWalkMark() const;
    int GetPrivacyVNextScanGapWalkHeight() const;
    uint64_t GetPrivacyVNextDisconnectCount() const;
    // Reads the IV5 seed under cs_wallet, the lock Lock() clears it under, so the caller gets
    // all 32 bytes or a clean refusal. Taken before cs_shielded.
    bool ReadPrivacyVNextScanSeed(PrivacyVNextDigest& seedOut,
                                  bool& fHasSeedRecordOut) const;
    // True, with the reason, while a recorded gap makes the note view incomplete.
    bool PrivacyVNextScanGapBlocksSpend(std::string& strErrorOut) const;
    // Derivation indices a scan must cover; follows address issuance rather than
    // the separately persisted count, so an issued address is never outside it.
    uint32_t GetPrivacyVNextScanIndexCount() const;
    /** Raise the issued count to cover an address index a scan found value at, so a
     *  restored wallet's lookahead window slides forward as it discovers notes. */
    void RaisePrivacyVNextScanIndexForMatch(uint16_t nKeyIndex, size_t nAddressKeys);
    // Full trial scan of a payload; a result that opens nothing is memoised by transaction
    // and key list, since a reorg reconnects the same blocks. Cleared when the wallet locks.
    bool ScanPrivacyVNextPayloadCached(uint8_t nNetwork, const CTransaction& tx,
                                       const std::vector<PrivacyVNextScanKey>& vKeys,
                                       std::vector<PrivacyVNextScanMatch>& vMatches,
                                       std::vector<PrivacyVNextDigest>& vKeyImages,
                                       uint8_t& nOutputCount, std::string& strError);
    void ClearPrivacyVNextScanCache();
    // Base scan key list: one key per issued index, then the legacy self-pay index.
    bool BuildPrivacyVNextScanKeys(const PrivacyVNextDigest& seed,
                                   const PrivacyVNextDigest& genesis,
                                   uint8_t nNetwork,
                                   std::vector<PrivacyVNextScanKey>& vKeysOut,
                                   std::string& strErrorOut) const;
    // Trim `vKeys` back to the base list and append the self-pay key this payload's
    // own nonce names. Called per payload, because the index differs per payload.
    bool ExtendPrivacyVNextScanKeysForPayload(
        const PrivacyVNextDigest& seed,
        const PrivacyVNextDigest& genesis,
        uint8_t nNetwork,
        const CTransaction& tx,
        size_t nBaseKeys,
        std::vector<PrivacyVNextScanKey>& vKeys,
        std::string& strErrorOut) const;
    // Assigns tree positions for every epoch up to `nThroughEpoch` that still holds an
    // unplaced note of ours, not just the most recent one.
    bool AssignPrivacyVNextLeafIndices(int nThroughEpoch, std::string& strErrorOut);
    bool AssignPrivacyVNextLeafIndicesForEpoch(int nEpoch,
                                               std::string& strErrorOut);
    // Digest of what an epoch's leaf walk depends on; also returns the waiting notes' txs.
    uint256 PrivacyVNextLeafWalkDigest(const CEpochState& state, uint64_t nBase,
                                       std::set<uint256>& setWantedTx,
                                       std::set<uint256>& setWantedPastZero) const;
    // `setDAGSkippedTxs` is the sibling skip set; `pfSeedLockedOut` flags a locked seed.
    // If a block was disconnected since `pnDisconnectCount`, nothing is written and it fails.
    bool ApplyPrivacyVNextBlock(const CBlock& block,
                                const std::set<uint256>& setDAGSkippedTxs,
                                const CBlockIndex* pindex,
                                std::string& strErrorOut,
                                bool* pfSeedLockedOut = NULL,
                                uint64_t* pnDisconnectCount = NULL);
    /** Drop notes whose transaction is no longer on this chain; a failed disconnect would
     *  otherwise leave an unspendable note. Returns the count. Caller holds cs_shielded. */
    unsigned int ReconcilePrivacyVNextNotes();
    // Reprocess connected blocks from `nFromHeight`; the only way back to a missed note.
    bool RescanPrivacyVNextBlocks(int nFromHeight, int& nBlocksOut,
                                  std::string& strErrorOut);
    // Records a gap-close request without reading blocks; Unlock may hold cs_main.
    // ThreadPrivacyVNextScanGapCloser does the reading.
    bool RequestPrivacyVNextScanGapClose(int& nGapOut, std::string& strErrorOut);
    bool PrivacyVNextScanGapCloseIsPending() const;
    // One close attempt, for the gap-closer thread. Reads blocks; never call it from
    // an RPC that holds cs_main. A relock part way through fails the attempt, leaves
    // the gap at its recorded height and re-arms the request for the next unlock.
    bool RunPrivacyVNextScanGapClose(int& nGapOut, int& nBlocksOut,
                                     std::string& strErrorOut);
    // What an operator watches to know the close finished: idle, pending, running,
    // complete or failed, with the block count and the last failure alongside.
    std::string GetPrivacyVNextScanGapCloseStatus() const;
    int GetPrivacyVNextScanGapCloseBlocks() const;
    std::string GetPrivacyVNextScanGapCloseError() const;
    bool DisconnectPrivacyVNextBlock(const CBlock& block,
                                     const std::set<uint256>& setDAGSkippedTxs,
                                     const CBlockIndex* pindex,
                                     std::string& strErrorOut);
    bool ReadConnectTimeDAGSkippedTxs(const CBlock& block,
                                      const CBlockIndex* pindex,
                                      std::set<uint256>& setOut,
                                      std::string& strErrorOut);
    // Finality vote-note policy, under cs_shielded. Under -finalityvotemode=auto a private
    // epoch votes only with a designated note: one provisioning made, one a designated
    // note's vote reissued, or one the operator marked.
    std::set<std::pair<uint256, uint32_t> > setVoteNoteDesignated;   // outpoint
    std::set<uint256> setVoteNoteDesignatedVoteTxs;                  // reissues of designated notes
    std::map<uint256, int64_t> mapVoteProvisionShields;              // shield txid -> vote-note value
    std::map<uint256, int> mapVoteNoteDelayEpochs;                   // self-shield txid -> delay
    CVoteProvisionState voteProvision;
    bool IsVoteNoteDesignated(const CPrivacyVNextWalletNote& note) const;
    /** First height the note may vote at under the self-shield delay; 0 for none. */
    int GetVoteNoteEarliestHeight(const CPrivacyVNextWalletNote& note) const;
    bool SetVoteNoteDesignation(const uint256& txhash, uint32_t nIndex, bool fDesignate,
                                std::string& strErrorOut);
    void RecordSelfShieldVoteDelay(const uint256& txid);
    void RecordDesignatedVoteReissue(const uint256& txidVote);
    /** Owned designated notes at or above nFloor: unspent (incl. pending and delayed) plus
     *  designated votes in flight. nEligibleNow: votable at nHeight; nDelayRemaining: the
     *  shortest remaining delay, in blocks. */
    int CountOwnedDesignatedVoteNotes(int64_t nFloor, int nHeight, int& nEligibleNow,
                                      int& nDelayRemaining) const;
    bool SetVoteProvisionConsent(bool fConsent, const std::string& strFromAddress,
                                 int64_t nAmount, std::string& strErrorOut);
    CVoteProvisionState GetVoteProvisionState() const;
    /** Shield one transparent address's minimal UTXO subset into a designated vote note
     *  floor x (1 + U[0.05, 0.5]) plus a shielded remainder; no transparent change. */
    bool BuildVoteProvisionShield(const std::string& strFromAddress, int64_t nInputCap,
                                  bool fCommit, CWalletTx& wtxNew, int64_t& nVoteNoteOut,
                                  std::string& strWarningOut, std::string& strErrorOut);
    /** Persist the in-progress record, then broadcast a built provisioning shield. */
    bool CommitVoteProvisionShield(CWalletTx& wtx, int64_t nVoteNote, std::string& strErrorOut);
    /** One provisioning attempt if consent, state and timing allow. */
    bool MaybeProvisionVoteNote(bool fIgnoreSpacing, std::string& strStatusOut);

    // Collateral attestations this wallet owns, keyed by the key image the chain
    // watches. Chain attestations also lock notes restored from the seed.
    std::map<uint256, CPrivacyVNextCollateralRegistration> mapPrivacyVNextCollateral;
    bool AddPrivacyVNextCollateralRegistration(
        const CPrivacyVNextCollateralRegistration& record,
        std::string& strErrorOut);
    bool SetPrivacyVNextCollateralAttestationTx(const uint256& keyImage,
                                                const uint256& hashAttestation,
                                                std::string& strErrorOut);
    bool ReleasePrivacyVNextCollateralRegistration(const uint256& keyImage,
                                                   std::string& strErrorOut);
    bool GetPrivacyVNextCollateralRegistration(
        const uint256& keyImage,
        CPrivacyVNextCollateralRegistration& recordOut) const;
    void ListPrivacyVNextCollateralRegistrations(
        std::vector<CPrivacyVNextCollateralRegistration>& vRecordsOut) const;
    bool IsPrivacyVNextCollateralLocked(const uint256& keyImage, CTxDB* pTxdb = NULL) const;
    bool RefreshPrivacyVNextCollateralLocks(std::string& strErrorOut);
    // CN payout capsules this wallet opens, by descriptor, and the rewards credited from
    // them, by carrier coinbase txid. Guarded by cs_shielded.
    std::map<uint256, CPrivacyVNextCNCapsule> mapPrivacyVNextCNCapsules;
    std::map<uint256, CPrivacyVNextCNReceipt> mapPrivacyVNextCNReceipts;
    // Epoch -> digest of the last leaf walk that placed nothing (cs_shielded).
    std::map<int, uint256> mapPrivacyVNextLeafWalkIdle;
    struct CPrivacyVNextScanResult
    {
        std::vector<PrivacyVNextDigest> vKeyImages;
        uint8_t nOutputCount;
    };
    CCriticalSection cs_privacyVNextScanCache;
    std::map<uint256, CPrivacyVNextScanResult> mapPrivacyVNextScanCache;
    std::deque<uint256> vPrivacyVNextScanCacheOrder;
    // An ICNP capsule to a fresh issued address, opened again before it is returned.
    bool CreatePrivacyVNextCNCapsule(uint8_t nKind, const uint256& id,
                                     CPrivacyVNextCNCapsule& capsuleOut, std::string& strErrorOut);
    bool AddPrivacyVNextCNCapsule(const CPrivacyVNextCNCapsule& capsule, std::string& strErrorOut);
    // Publishes the capsule of a held registration, then attests once it is deep enough.
    bool AdvancePrivacyVNextCNRegistration(const uint256& keyImage, std::string& strStatusOut);
    void AdvancePrivacyVNextCNRegistrations();
    bool ApplyPrivacyVNextCNPayouts(const CBlock& block, const CTransaction& tx,
                                    const CBlockIndex* pindex,
                                    const std::vector<PrivacyVNextScanKey>& vKeys, size_t nBaseKeys,
                                    std::map<uint256, CPrivacyVNextCNCapsule>& mapNewCapsules,
                                    std::map<uint256, CPrivacyVNextCNReceipt>& mapNewReceipts,
                                    std::vector<CPrivacyVNextWalletNote>& vNewNotes,
                                    std::string& strErrorOut);
    bool IsFreshCNPayeeKey(const CKeyID& key) const;
    bool ReserveCNPayeeKey(CPubKey& keyOut, std::string& strErrorOut);
    std::set<CKeyID> setCNPayeeKeys;
    int PrivacyVNextCNAttestationHeight(const CPrivacyVNextWalletNote& note) const;
    bool CreatePrivacyVNextCollateralExit(const uint256& keyImage, bool fCommit,
                                         CWalletTx& wtxNew, int64_t& nFeeOut,
                                         std::string& strErrorOut);
    bool IsPrivacyVNextNoteCollateralLocked(
        const CPrivacyVNextWalletNote& note, CTxDB* pTxdb = NULL) const;
    // Notes that could still be attested, best provenance first. Nothing here is
    // chosen on the operator's behalf: the register command prints what it picked.
    bool ListPrivacyVNextCollateralCandidates(
        std::vector<CPrivacyVNextCollateralCandidate>& vOut,
        std::string& strErrorOut) const;
    // The context the attestation signs: tagged for a held capsule, refused when an
    // ordinary context carries the tag from the CN payee fork.
    bool GetPrivacyVNextAttestationSignedContext(const uint256& hashContext, int nHeight,
                                                 uint256& hashSigned, bool& fCapsule,
                                                 std::string& strErrorOut) const;
    bool CreatePrivacyVNextCollateralAttestation(
        const CPrivacyVNextWalletNote& note,
        const uint256& hashContext,
        bool fCommit,
        CWalletTx& wtxNew,
        uint256& keyImageOut,
        std::string& strErrorOut);
    // Spendable: at shielded depth and inside the current spend anchor; the overloads take
    // that anchor's tree size. Collateral-locked and held notes are excluded and reported
    // separately.
    int64_t GetPrivacyVNextBalance() const;
    int64_t GetPrivacyVNextBalance(uint64_t nAnchorTreeSize) const;
    // Unspent CN reward value a spend made now could prove against the current anchor.
    int64_t GetPrivacyVNextSpendableCNRewards() const;
    int64_t GetPrivacyVNextUnconfirmedBalance() const;
    int64_t GetPrivacyVNextUnconfirmedBalance(uint64_t nAnchorTreeSize) const;
    int64_t GetPrivacyVNextCollateralBalance() const;
    int64_t GetPrivacyVNextHeldBalance() const;
    // Value received through imported viewing keys. Spends are not visible to a viewing
    // key, so this never falls; it is in no owned total.
    int64_t GetPrivacyVNextWatchOnlyBalance() const;
    // strAddress empty exports every issued index; the seed must be unlocked.
    bool ExportPrivacyVNextViewKey(const std::string& strAddress,
                                   CPrivacyVNextViewKeyRecord& recordOut,
                                   std::vector<std::string>& vAddressesOut,
                                   std::string& strErrorOut) const;
    bool ImportPrivacyVNextViewKey(const CPrivacyVNextViewKeyRecord& record,
                                   uint256& idOut, bool& fNewOut,
                                   std::string& strErrorOut);
    // cs_shielded held. View-only scan of one block under every imported key.
    bool ApplyPrivacyVNextWatchBlock(const CBlock& block,
                                     const std::set<uint256>& setDAGSkippedTxs,
                                     const CBlockIndex* pindex,
                                     std::string& strErrorOut);
    // cs_shielded held. Drops watch notes created by the given transactions.
    bool DisconnectPrivacyVNextWatchNotes(const std::set<uint256>& setTxHashes,
                                          std::string& strErrorOut);
    // Walks the main chain for the viewing keys only; needs no seed.
    bool RescanPrivacyVNextWatchBlocks(int nFromHeight, int& nBlocksOut,
                                       std::string& strErrorOut);
    // The part of unconfirmed with no tree position at all yet: detected, but not placed by
    // an epoch build. The rest of unconfirmed is placed and waiting on depth or the anchor.
    int64_t GetPrivacyVNextUnplacedBalance() const;

    /** Spendable, unheld notes this wallet holds at exactly this amount. */
    size_t CountPrivacyVNextMixNotes(CTxDB& txdb, uint64_t nRequired, int nSpendHeight) const;

    /** Every unspent note worth one of vAmounts, with what the round-independent selection
     *  rules say about it, for reporting which rounds it can join. */
    void ListPrivacyVNextMixNoteFacts(CTxDB& txdb, const std::vector<uint64_t>& vAmounts,
                                      int nSpendHeight, std::vector<CMixNoteFacts>& vOut) const;

    /** Prepare one note for a tier: an ordinary shielded self-transfer for denomination +
     *  share, held on arrival. Intentionally not a distinct operation type. */
    bool PreparePrivacyVNextMixNote(const CMixPolicy& policy, uint64_t nDenomination,
                                    bool fCommit, CWalletTx& wtxNew, int64_t& nFeeOut,
                                    std::string& strErrorOut);

    // The one note a round of this shape can take: exact value, deep enough, unheld, not in
    // flight, not collateral, unspent on chain and in the mempool. Oldest first.
    bool SelectPrivacyVNextMixNote(CTxDB& txdb, uint64_t nRequired, int nSpendHeight,
                                   uint64_t nAnchorTreeSize, CPrivacyVNextWalletNote& noteOut,
                                   std::string& strErrorOut) const;

    /** A note worth nRequired, witnessed against the announcement's shared anchor, plus fresh
     *  entropy. The note is held for the attempt and released if the material cannot be built. */
    bool BuildPrivacyVNextMixMaterial(CTxDB& txdb, const CMixRoundAnnouncement& announce,
                                      uint64_t nRequired, CMixSeatMaterial& materialOut,
                                      uint256& txhashOut, uint32_t& nOutputIndexOut,
                                      std::string& strErrorOut);

    /** The output this wallet pays itself in a round with this roster. The index is derived
     *  from the frozen key images, which is what makes it the one this wallet's own scanner
     *  reconstructs; a seat that derived it any other way could not see its own note. */
    bool DerivePrivacyVNextMixRecipient(const std::vector<uint256>& vRosterKeyImages,
                                        PrivacyVNextDerivedKeys& keysOut,
                                        std::string& strErrorOut) const;

    // Notes held by the operator, by outpoint, so a hold can precede scanning. Every selector
    // skips them except a registration that names one. Persisted across restarts.
    std::set<std::pair<uint256, uint32_t> > setPrivacyVNextHolds;
    bool SetPrivacyVNextHold(const uint256& txhash, uint32_t nOutputIndex, bool fHold,
                             std::string& strErrorOut);
    bool IsPrivacyVNextNoteHeld(const CPrivacyVNextWalletNote& note) const;

    // Notes this wallet prepared for mixing, persisted. They are held so an ordinary spend or
    // a note vote cannot take them, and a round is the one thing that may; a hold the
    // operator placed on any other note keeps it out of rounds as well.
    std::set<std::pair<uint256, uint32_t> > setPrivacyVNextMixPrepared;
    bool MarkPrivacyVNextMixPrepared(const uint256& txhash, uint32_t nOutputIndex,
                                     std::string& strErrorOut);
    // Notes an attempt is using, so two attempts cannot take one note. Kept after a final
    // share has left, because the coordinator may hold a transaction spending it.
    mutable std::set<std::pair<uint256, uint32_t> > setPrivacyVNextMixInUse;
    /** An attempt ended before its final share left: the note leaves use, and goes back to
     *  held if it was prepared for mixing, or to spendable if it was not. */
    void EndPrivacyVNextMixAttempt(const uint256& txhash, uint32_t nOutputIndex);
    // Notes whose final share has left, persisted with their round's end for reporting. A
    // transaction spending one may be mined for as long as its anchor pair stays accepted,
    // which no clock bounds, so no round is offered one again until it is released by hand.
    std::map<std::pair<uint256, uint32_t>, int64_t> mapPrivacyVNextMixCommitted;
    bool MarkPrivacyVNextMixCommitted(const uint256& txhash, uint32_t nOutputIndex,
                                      int64_t nRoundEnds, std::string& strErrorOut);
    /** Take a note out of NullSend by hand: no longer prepared, no longer committed.
     *  fWasCommittedOut says whether a round's final share for it had left. */
    bool ReleasePrivacyVNextMixNote(const uint256& txhash, uint32_t nOutputIndex,
                                    bool& fWasCommittedOut, std::string& strErrorOut);
    void ListPrivacyVNextHolds(std::vector<std::pair<uint256, uint32_t> >& vOut) const;

    // Key images selected by a build in progress, claimed under cs_shielded during selection
    // so two builds cannot prove over one note. Released once the spend is in the mempool.
    mutable std::set<uint256> setPrivacyVNextInFlight;
    // Unspent notes held, spendable or not. Separates "nothing was ever
    // detected" from "detected but not yet spendable".
    size_t GetPrivacyVNextNoteCount() const;
    bool SelectPrivacyVNextNotes(
        int64_t nTargetValue, int nSpendHeight,
        std::vector<CPrivacyVNextWalletNote>& vSelected,
        int64_t& nSelectedValue,
        uint64_t nAnchorTreeSize = std::numeric_limits<uint64_t>::max(),
        CPrivacyVNextSpendClaim* pClaim = NULL) const;
    // The vote note and its witness from the caller's anchor. Excludes notes spent on chain or
    // in the mempool (the double-vote guard) and `setSkipKeyImages`.
    bool SelectPrivacyVNextVoteNote(
        CTxDB& txdb,
        const std::vector<unsigned char>& vchAnchorState,
        const std::vector<unsigned char>& vchAnchorRoot,
        uint64_t nAnchorTreeSize,
        int nSpendHeight,
        int64_t nMinAmount,
        const std::set<uint256>& setSkipKeyImages,
        CPrivacyVNextWalletNote& noteOut,
        std::vector<unsigned char>& vchWitnessRecordOut,
        std::string& strErrorOut,
        CPrivacyVNextSpendClaim* pClaim = NULL,
        bool fDesignatedOnly = false,
        bool fApplyVoteDelay = false) const;

    std::map<uint256, CColdStakeDelegation> mapColdStakeDelegations;  // hashOwner -> delegation
    bool AddColdStakeDelegation(const CColdStakeDelegation& deleg);
    bool ImportColdStakeDelegation(const CColdStakeDelegation& deleg);

    bool RevokeColdStakeDelegation(const uint256& hashOwner);
    std::vector<CShieldedWalletNote> SelectShieldedNotesForColdStaking(const CColdStakeDelegation& deleg) const;

    std::vector<CSilentPaymentKey> vSilentPaymentKeys;
    bool AddSilentPaymentKey(CSilentPaymentKey&& key);
    bool HaveSilentPaymentKeys() const { LOCK(cs_shielded); return !vSilentPaymentKeys.empty(); }
    bool GenerateNewSilentPaymentKey(CSilentPaymentAddress& addrOut);

    typedef std::map<unsigned int, CMasterKey> MasterKeyMap;
    MasterKeyMap mapMasterKeys;
    unsigned int nMasterKeyMaxID;

	std::map<std::string, CAdrenalineNodeConfig> mapMyAdrenalineNodes;
    bool AddAdrenalineNodeConfig(CAdrenalineNodeConfig nodeConfig);

    CWallet()
    {
        SetNull();
    }
    CWallet(std::string strWalletFileIn)
    {
        SetNull();

        strWalletFile = strWalletFileIn;
        fFileBacked = true;
    }
    void SetNull()
    {
        nWalletVersion = FEATURE_BASE;
        nWalletMaxVersion = FEATURE_BASE;
        fFileBacked = false;
        nMasterKeyMaxID = 0;
        nPrivacyVNextScanGapHeight = -1;
        fPrivacyVNextScanGapPersisted = true;
        nPrivacyVNextScanGapWalkDepth = 0;
        nPrivacyVNextScanGapWalkMark = -1;
        nPrivacyVNextScanGapWalkHeight = -1;
        nPrivacyVNextDisconnectCount = 0;
        nPrivacyVNextScanGapCloseState = PRIVACY_VNEXT_GAP_CLOSE_IDLE;
        nPrivacyVNextScanGapCloseBlocks = 0;
        pwalletdbEncryption = NULL;
        nOrderPosNext = 0;
        nTimeFirstKey = 0;
        privacyVNextSeedRecord.SetNull();
        vchPrivacyVNextSeed.clear();
    }

    std::map<uint256, CWalletTx> mapWallet;
	std::vector<uint256> vMintingWalletUpdated;
    int64_t nOrderPosNext;
    std::map<uint256, int> mapRequestCount;

    std::map<COutPoint, SPVUtxo> mapSPVUtxos;
    mutable CCriticalSection cs_spvutxos;

    //Innova Name DB
    std::vector<uint256> vWalletUpdated;
    std::vector<uint256> vCheckNewNames;

    std::map<CTxDestination, std::string> mapAddressBook;

    CPubKey vchDefaultKey;
    int64_t nTimeFirstKey;

    const CWalletTx* GetWalletTx(const uint256& hash) const;

	  std::set<COutPoint> setLockedCoins;

    // check whether we are allowed to upgrade (or already support) to the named feature
    bool CanSupportFeature(enum WalletFeature wf) { AssertLockHeld(cs_wallet); return nWalletMaxVersion >= wf; }

    void AvailableCoinsForStaking(std::vector<COutput>& vCoins, unsigned int nSpendTime) const;
    void AvailableCoins(std::vector<COutput>& vCoins, bool fOnlyConfirmed=true, const CCoinControl *coinControl = NULL) const;

    bool CreateColdStakeDelegation(const CKeyID& stakerKeyID, const CKeyID& ownerKeyID,
                                   int64_t nValue, CWalletTx& wtxNew, std::string& strError);
    int64_t GetColdStakingBalance() const;
    bool NeedsStakingPreparation() const;

    void UpdateSPVUtxo(const COutPoint& outpoint, const SPVUtxo& utxo);
    void RemoveSPVUtxo(const COutPoint& outpoint);
    void MarkSPVUtxoSpent(const COutPoint& outpoint);
    void AvailableCoinsForStakingSPV(std::vector<COutPoint>& vCoins) const;
    bool RequestBlockForStaking(const uint256& hashBlock, bool fWait = false);
    void MarkSPVBlockAvailable(const uint256& hashBlock);
    void PopulateSPVUtxosFromWallet();
    void PruneSPVUtxos();
    bool IsSPVUtxoSpent(const COutPoint& outpoint) const;
    size_t GetSPVUtxoCount() const { LOCK(cs_spvutxos); return mapSPVUtxos.size(); }
    bool SaveSPVUtxoCache();
    bool LoadSPVUtxoCache();
    //void AvailableCoins(std::vector<COutput>& vCoins, bool fOnlyConfirmed=true, const CCoinControl *coinControl=NULL) const;
    void AvailableCoinsMN(std::vector<COutput>& vCoins, bool fOnlyConfirmed=true, bool fOnlyUnlocked=true, const CCoinControl *coinControl = NULL, AvailableCoinsType coin_type=ALL_COINS) const;
    bool SelectCoinsMinConf(int64_t nTargetValue, unsigned int nSpendTime, int nConfMine, int nConfTheirs, std::vector<COutput> vCoins, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const;
    //bool SelectCoinsMinConf2(int64_t nTargetValue, unsigned int nSpendTime, int nConfMine, int nConfTheirs, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const;
    bool SelectCoinsMinConfByCoinAge(int64_t nTargetValue, unsigned int nSpendTime, int nConfMine, int nConfTheirs, std::vector<COutput> vCoins, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const;
    bool IsSpent(const uint256& hash, unsigned int n) const;

    // marks a wallet tx abandoned (not in chain, not in mempool); frees coins it spent
    // unless another non-abandoned wallet tx also spends them
    bool AbandonTransaction(const uint256& hashTx);

    bool IsLockedCoin(uint256 hash, unsigned int n) const;
    void LockCoin(COutPoint& output);
    void UnlockCoin(COutPoint& output);
    void UnlockAllCoins();
    void ListLockedCoins(std::vector<COutPoint>& vOutpts);
    CAmount GetTotalValue(std::vector<CTxIn> vCoins);

    // keystore implementation
    // Generate a new key
    CPubKey GenerateNewKey();
    /** Next key on a BIP44 chain (HD_CHAIN_EXTERNAL or HD_CHAIN_INTERNAL). Derives from the
     *  recovery phrase when present and throws rather than falling back to a random key. */
    CPubKey GenerateNewKey(unsigned int nChain);
    bool DeriveHDKey(unsigned int nChain, CKey& keyOut, std::string& strPathOut,
                     std::string& strErrorOut);
    /** How many transparent keys this wallet holds that a recovery phrase cannot derive.
     *  Keys drawn at random before a phrase was adopted keep working, but no backup
     *  message may imply the phrase covers them. */
    int64_t CountNonHDKeys() const;
    // Adds a key to the store, and saves it to disk.
    bool AddKeyPubKey(const CKey& key, const CPubKey &pubkey);

    bool AddKeyInDBTxn(CWalletDB* pdb, const CKey& key);
    // Adds a key to the store, without saving it to disk (used by LoadWallet)
    bool LoadKey(const CKey& key, const CPubKey &pubkey) { return CCryptoKeyStore::AddKeyPubKey(key, pubkey); }
    // Load metadata (used by LoadWallet)
    bool LoadKeyMetadata(const CPubKey &pubkey, const CKeyMetadata &metadata);

    bool LoadMinVersion(int nVersion) { AssertLockHeld(cs_wallet); nWalletVersion = nVersion; nWalletMaxVersion = std::max(nWalletMaxVersion, nVersion); return true; }

    // Adds an encrypted key to the store, and saves it to disk.
    bool AddCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret);
    // Adds an encrypted key to the store, without saving it to disk (used by LoadWallet)
    bool LoadCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret);
    bool AddCScript(const CScript& redeemScript);
    bool LoadCScript(const CScript& redeemScript);

    //! Adds a destination data tuple to the store, and saves it to disk
    bool AddDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Erases a destination data tuple in the store and on disk
    bool EraseDestData(const CTxDestination &dest, const std::string &key);
    //! Adds a destination data tuple to the store, without saving it to disk
    bool LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Look up a destination data tuple in the store, return true if found false otherwise
    bool GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const;

    // Adds a watch-only address to the store, and saves it to disk.
    bool AddWatchOnly(const CScript &dest);
    bool RemoveWatchOnly(const CScript &dest);
    // Adds a watch-only address to the store, without saving it to disk (used by LoadWallet)
    bool LoadWatchOnly(const CScript &dest);

    bool Lock();
    bool Unlock(const SecureString& strWalletPassphrase);
    bool ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase);
    bool EncryptWallet(const SecureString& strWalletPassphrase);

    void GetKeyBirthTimes(std::map<CKeyID, int64_t> &mapKeyBirth) const;


    /** Increment the next transaction order id
        @return next transaction order id
     */
    int64_t IncOrderPosNext(CWalletDB *pwalletdb = NULL);

    typedef std::pair<CWalletTx*, CAccountingEntry*> TxPair;
    typedef std::multimap<int64_t, TxPair > TxItems;

    /** Get the wallet's activity log
        @return multimap of ordered transactions and accounting entries
        @warning Returned pointers are *only* valid within the scope of passed acentries
     */
    TxItems OrderedTxItems(std::list<CAccountingEntry>& acentries, std::string strAccount = "", bool fShowCoinstake = true,
                           CWalletDB* pwalletdb = NULL);

    void MarkDirty();
    bool AddToWallet(const CWalletTx& wtxIn, CWalletDB* pwalletdb = NULL);
    bool AddToWalletIfInvolvingMe(const CTransaction& tx, const CBlock* pblock,
                                  bool fUpdate = false, bool fFindBlock = false,
                                  std::string* pErrorOut = NULL,
                                  const std::set<uint256>* pDAGSkippedTxs = NULL);
    bool EraseFromWallet(uint256 hash);
    bool WalletUpdateSpentChecked(const CTransaction& prevout, bool fBlock,
                                  std::string& strErrorOut, CWalletDB* pwalletdb = NULL);
    void WalletUpdateSpent(const CTransaction& prevout, bool fBlock = false);
    bool ScanForWalletTransactionsChecked(CBlockIndex* pindexStart,
                                          bool fUpdate, int& nFoundOut,
                                          std::string& strErrorOut);
    int ScanForWalletTransactions(CBlockIndex* pindexStart, bool fUpdate = false);
    void ReacceptWalletTransactions();
    void ResendWalletTransactions(bool fForce = false);
    // Re-push pending zero-fee migrations; abandon those no longer exempt.
    void ResendPendingMigrations();
    int64_t GetBalance() const;
    struct Balances {
        int64_t nBalance = 0, nAnon = 0, nUnconfirmed = 0, nImmature = 0, nStake = 0, nNewMint = 0;
        int64_t nUnlocked = 0, nLocked = 0, nStakeAmount = 0;
        int64_t nWatch = 0, nWatchUnconfirmed = 0, nWatchImmature = 0;
    };
    // One wallet walk for every getinfo and GUI balance; fields match the individual getters.
    Balances GetBalances(bool fWatch = true) const;
    int64_t GetAnonBalance() const;
    int64_t GetLockedBalance() const;
    int64_t GetUnlockedBalance() const;
    int64_t GetUnconfirmedBalance() const;
    int64_t GetImmatureBalance() const;

    int64_t GetWatchOnlyBalance() const;
    int64_t GetUnconfirmedWatchOnlyBalance() const;
    int64_t GetImmatureWatchOnlyBalance() const;

    CBloomFilter* CreateSPVBloomFilter(double nFPRate = 0.0001, unsigned int nFlags = 0) const;
    bool ProcessMerkleBlock(const CMerkleBlock& merkleBlock, std::vector<uint256>& vMatch);
    void RequestSPVTransactions(CNode* pnode, int nStartHeight = 0);

    int64_t GetStake() const;
    int64_t GetStakeAmount() const;
    int64_t GetNewMint() const;
    bool CreateTransaction(const std::vector<std::pair<CScript, int64_t> >& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, int64_t& nFeeRet, int32_t& nChangePos, const CCoinControl *coinControl=NULL, const CScript* scriptChange = NULL, std::string* strFailReason = NULL);
    bool CreateTransaction(CScript scriptPubKey, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, CReserveKey& reservekey, int64_t& nFeeRet, const CCoinControl *coinControl=NULL, const CScript* scriptChange = NULL);
    bool CreateNameTx(CScript scriptPubKey, const CAmount& nValue, const CWalletTx& wtxNameIn, CAmount nFeeInput, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, std::string& strFailReason, const CCoinControl *coinControl = NULL);
    bool CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey);

    bool GetStakeWeight(const CKeyStore& keystore, uint64_t& nMinWeight, uint64_t& nMaxWeight, uint64_t& nWeight);
    bool CreateCoinStake(const CKeyStore& keystore, unsigned int nBits, int64_t nSearchInterval, int64_t nFees, CTransaction& txNew, CKey& key);

    std::string SendMoney(CScript scriptPubKey, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, bool fAskFee=false);
    std::string SendMoneyToDestination(const CTxDestination& address, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, bool fAskFee=false);

    bool NewStealthAddress(std::string& sError, std::string& sLabel, CStealthAddress& sxAddr);
    bool AddStealthAddress(CStealthAddress& sxAddr);
    bool UnlockStealthAddresses(const CKeyingMaterial& vMasterKeyIn);
    bool UpdateStealthAddress(std::string &addr, std::string &label, bool addIfNotExist);

    bool CreateStealthTransaction(CScript scriptPubKey, int64_t nValue, std::vector<uint8_t>& P, std::vector<uint8_t>& narr, std::string& sNarr, CWalletTx& wtxNew, CReserveKey& reservekey, int64_t& nFeeRet, const CCoinControl* coinControl=NULL);
    std::string SendStealthMoney(CScript scriptPubKey, int64_t nValue, std::vector<uint8_t>& P, std::vector<uint8_t>& narr, std::string& sNarr, CWalletTx& wtxNew, bool fAskFee=false);
    bool SendStealthMoneyToDestination(CStealthAddress& sxAddress, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, std::string& sError, bool fAskFee=false);
    bool FindStealthTransactions(const CTransaction& tx, mapValue_t& mapNarr);

    // Ring Sigs - v3 I n n o v a
    bool UpdateAnonTransaction(CTxDB* ptxdb, const CTransaction& tx, const uint256& blockHash);
    bool UndoAnonTransaction(const CTransaction& tx);
    bool ProcessAnonTransaction(CWalletDB* pwdb, CTxDB* ptxdb, const CTransaction& tx, const uint256& blockHash, bool& fIsMine, mapValue_t& mapNarr, std::vector<std::map<uint256, CWalletTx>::iterator>& vUpdatedTxns);

    bool GetAnonChangeAddress(CStealthAddress& sxAddress);
    bool CreateStealthOutput(CStealthAddress* sxAddress, int64_t nValue, std::string& sNarr, std::vector<std::pair<CScript, int64_t> >& vecSend, std::map<int, std::string>& mapNarr, std::string& sError);
    bool CreateAnonOutputs(CStealthAddress* sxAddress, int64_t nValue, std::string& sNarr, std::vector<std::pair<CScript, int64_t> >& vecSend, CScript& scriptNarration);
    int PickAnonInputs(int rsType, int64_t nValue, int64_t& nFee, int nRingSize, CWalletTx& wtxNew, int nOutputs, int nSizeOutputs, int& nExpectChangeOuts, std::list<COwnedAnonOutput>& lAvailableCoins, std::vector<COwnedAnonOutput*>& vPickedCoins, std::vector<std::pair<CScript, int64_t> >& vecChange, bool fTest, std::string& sError);
    int GetTxnPreImage(CTransaction& txn, uint256& hash);
    int PickHidingOutputs(int64_t nValue, int nRingSize, CPubKey& pkCoin, int skip, uint8_t* p);
    bool AreOutputsUnique(CWalletTx& wtxNew);

    bool AddAnonInputs(int rsType, int64_t nTotalOut, int nRingSize, std::vector<std::pair<CScript, int64_t> >&vecSend, std::vector<std::pair<CScript, int64_t> >&vecChange, CWalletTx& wtxNew, int64_t& nFeeRequired, bool fTestOnly, std::string& sError);
    bool SendINNToAnon(CStealthAddress& sxAddress, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, std::string& sError, bool fAskFee=false);
    bool SendAnonToAnon(CStealthAddress& sxAddress, int64_t nValue, int nRingSize, std::string& sNarr, CWalletTx& wtxNew, std::string& sError, bool fAskFee=false);
    bool SendAnonToINN(CStealthAddress& sxAddress, int64_t nValue, int nRingSize, std::string& sNarr, CWalletTx& wtxNew, std::string& sError, bool fAskFee=false);

    bool ExpandLockedAnonOutput(CWalletDB *pdb, CKeyID &ckeyId, CLockedAnonOutput &lao, std::set<uint256> &setUpdated);
    bool ProcessLockedAnonOutputs();

    bool EstimateAnonFee(int64_t nValue, int nRingSize, std::string& sNarr, CWalletTx& wtxNew, int64_t& nFeeRet, std::string& sError);

    int ListUnspentAnonOutputs(std::list<COwnedAnonOutput>& lUAnonOutputs, bool fMatureOnly);
    int CountAnonOutputs(std::map<int64_t, int>& mOutputCounts, bool fMatureOnly);
    int CountAllAnonOutputs(std::list<CAnonOutputCount>& lOutputCounts, bool fMatureOnly);
    int CountOwnedAnonOutputs(std::map<int64_t, int>& mOwnedOutputCounts, bool fMatureOnly);

    bool EraseAllAnonData();

    bool CacheAnonStats();

    CShieldedPaymentAddress GenerateNewShieldedAddress();
    /** The transparent recovery-phrase chain, and the counts each side has issued. Holds
     *  no secret: every key is re-derived from the phrase's entropy on demand. */
    CHDChainRecord hdChainRecord;
    bool LoadHDChainRecord(const CHDChainRecord& record, std::string& strErrorOut);
    bool HaveHDChain() const;
    /** Adopt the phrase already recorded as the shielded seed, so one phrase covers both
     *  halves. Requires an unlocked wallet: the seed has to be read to check the phrase
     *  matches, and the chain it records is a claim that it does. */
    bool AdoptHDChainFromSeed(std::string& strErrorOut);

    bool LoadPrivacyVNextSeedRecord(
        const CPrivacyVNextSeedRecord& record, std::string& strError);
    bool UnlockPrivacyVNextSeed(
        const CKeyingMaterial& vMasterKeyIn, std::string& strError);
    bool CreatePrivacyVNextSeed(std::string& strError);
    // Restore a seed from a backup. `nAddressIndexHint` is how many addresses were
    // issued under it, which the seed itself does not record and only issued indices
    // are scanned for.
    bool ImportPrivacyVNextSeed(const CKeyingMaterial& seedIn,
                                uint32_t nAddressIndexHint,
                                std::string& strError);
    bool HasPrivacyVNextSeed() const;
    bool IsPrivacyVNextSeedUnlocked() const;
    bool GetPrivacyVNextSeed(CKeyingMaterial& seedOut) const;
    bool GenerateNewPrivacyVNextAddress(
        uint8_t addressType, std::string& addressOut,
        uint32_t& indexOut, std::string& strError);
    // Build, sign and optionally broadcast a shield. Sweeps only UTXOs paying `strFromAddress`
    // so no new address grouping is published; moves the whole value, so no transparent change.
    // fAllowFree: inside the migration window, sweep only snapshot coins into one note at fee 0.
    bool CreatePrivacyVNextShield(
        const std::string& strFromAddress,
        size_t nMaxInputs,
        bool fCommit,
        CWalletTx& wtxNew,
        int64_t& nValueShieldedOut,
        size_t& nInputsUsedOut,
        std::string& strErrorOut,
        bool fAllowFree = false,
        int64_t* pnFeeOut = NULL,
        bool* pfFreeOut = NULL);

    // Build a post-fork coinbase's fee-note payload; consensus fixes everything but the
    // recipient. `txCoinbase` must already carry its final outputs, which the payload binds.
    bool BuildPrivacyVNextFeeNote(
        int64_t nAmount,
        const CTransaction& txCoinbase,
        std::vector<unsigned char>& vchPayloadOut,
        std::string& strErrorOut);
    // The fee output beside a shielded CN payment: same self-pay key the fee note uses.
    bool CanBuildPrivacyVNextFeeNote() const;
    bool GetPrivacyVNextFeeNoteRecipient(const CTransaction& txCoinbase,
                                         PrivacyVNextNewOutput& recipientOut,
                                         PrivacyVNextDigest& outgoingSecretOut,
                                         std::string& strErrorOut);

    // Spend notes to a shielded recipient; no transparent input or output.
    // `nDisclosureMask`: a set bit hides that field (WALLET_DEFAULT_DISCLOSURE_MASK reveals
    // nothing). fHoldRecipient holds the recipient output before commit.
    bool CreatePrivacyVNextTransfer(
        const std::string& strToAddress,
        int64_t nAmount,
        uint8_t nDisclosureMask,
        bool fCommit,
        CWalletTx& wtxNew,
        int64_t& nFeeOut,
        size_t& nNotesUsedOut,
        std::string& strErrorOut,
        bool fHoldRecipient = false,
        int* pnRecipientOutputOut = NULL);

    // Build this node's note vote for the epoch `hashBoundaryBlock` opens; it spends its note
    // and reissues the value. `anchor` is state E-1. Caller holds cs_main and cs_wallet.
    bool CreatePrivacyVNextNoteVote(
        CTxDB& txdb,
        const CEpochState& anchor,
        const uint256& hashBoundaryBlock,
        int nBoundaryHeight,
        int nSpendHeight,
        int64_t nMinVoteWeight,
        bool fCommit,
        CWalletTx& wtxNew,
        uint256& keyImageOut,
        std::string& strErrorOut,
        bool fDesignatedOnly = false);

    // A data stamp on a pool-funded spend; nothing crosses the transparent boundary. The one
    // zero-value output must be TX_NULL_DATA or a mix rendezvous record.
    bool CreatePrivacyVNextStamp(
        const CScript& scriptStamp,
        uint8_t nDisclosureMask,
        bool fCommit,
        CWalletTx& wtxNew,
        int64_t& nFeeOut,
        size_t& nNotesUsedOut,
        std::string& strErrorOut);

    // Spend notes back out to a transparent address. The payload releases the
    // amount and the transaction pays it to that address.
    bool CreatePrivacyVNextUnshield(
        const std::string& strToAddress,
        int64_t nAmount,
        bool fCommit,
        CWalletTx& wtxNew,
        int64_t& nFeeOut,
        size_t& nNotesUsedOut,
        std::string& strErrorOut);

    bool AddShieldedSpendingKey(const CShieldedPaymentAddress& addr, const CShieldedSpendingKey& key);
    bool AddShieldedViewingKey(const CShieldedPaymentAddress& addr, const CShieldedIncomingViewingKey& ivk);
    bool HaveShieldedSpendingKey(const CShieldedPaymentAddress& addr) const;
    bool HaveShieldedViewingKey(const CShieldedPaymentAddress& addr) const;
    bool IsShieldedOutputMine(const CShieldedOutputDescription& output,
                              int nTxVersion,
                              CShieldedNote& noteOut) const;
    int64_t GetShieldedBalance() const;
    bool ScanBlockForShieldedNotesChecked(const CBlock& block,
                                          const CBlockIndex* pindex,
                                          std::string& strErrorOut,
                                          bool* pfSeedLockedOut = NULL);
    void ScanBlockForShieldedNotes(const CBlock& block, int nHeight);
    bool DisconnectShieldedBlockChecked(const CBlock& block,
                                        const CBlockIndex* pindex,
                                        std::string& strErrorOut);
    bool DisconnectShieldedBlockChecked(
        const CBlock& block, const CBlockIndex* pindex,
        const std::set<uint256>& setDAGSkippedTxs,
        std::string& strErrorOut);
    bool DisconnectShieldedBlockRecoveryChecked(
        const CBlock& block, const std::set<uint256>& setDAGSkippedTxs,
        const CBlockIndex* pindex, std::string& strErrorOut);
    bool DisconnectAuxiliaryBlockRecoveryChecked(
        const CBlock& block,
        const std::set<uint256>& setDAGSkippedTxs,
        std::string& strErrorOut);
    bool ApplyShieldedBlockRecoveryChecked(
        const CBlock& block, const CBlockIndex* pindex,
        const std::set<uint256>& setDAGSkippedTxs,
        std::string& strErrorOut);
    bool ReconcileShieldedNoteSpentStateChecked(
        CTxDB& txdb, int nCanonicalHeight,
        std::string& strErrorOut);

    bool CreateCollateralTransaction(CTransaction& txCollateral, std::string strReason);
    bool ConvertList(std::vector<CTxIn> vCoins, std::vector<int64_t>& vecAmounts);

    bool NewKeyPool();
    bool TopUpKeyPool(unsigned int nSize = 0);
    int64_t AddReserveKey(const CKeyPool& keypool);
    void ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool);
    void KeepKey(int64_t nIndex);
    void ReturnKey(int64_t nIndex);
    bool GetKeyFromPool(CPubKey &key, bool fAllowReuse=true);
    // Coinbase payout keys. An HD wallet pays each found block to a fresh external-chain key,
    // held until a coinbase paying it arrives. Otherwise a fixed ring drawn once from the keypool.
    static constexpr unsigned int COINBASE_RING_SIZE = 20;
    bool GetCoinbaseKey(CKeyID& keyID, std::string& strError);
    void LoadCoinbaseKeys(const std::vector<CKeyID>& vRing, uint32_t nPos, const CKeyID& keyHD)
    {
        vCoinbaseRing = vRing; nCoinbaseRingPos = nPos; coinbaseHDKey = keyHD;
    }
    bool WriteCoinbaseKeys(CWalletDB* pdb = NULL);
    std::vector<CKeyID> vCoinbaseRing;
    uint32_t nCoinbaseRingPos = 0;
    CKeyID coinbaseHDKey;
    bool fCoinbaseRingChecked = false;
    bool fCoinbaseFallbackLogged = false;
    bool fCoinbaseKeysDirty = false;

    // Transparent gap limit: derived external keys kept ahead of the highest used index so a
    // phrase restore and rescan find every key paid to.
    static constexpr unsigned int DEFAULT_TRANSPARENT_GAP_LIMIT = 1000;
    static unsigned int TransparentGapLimit();
    std::map<CKeyID, uint32_t> mapHDExternalIndex;
    uint32_t nHDLookaheadEnd = 0;
    std::set<CKeyID> setHDUsedSeen;
    bool fHDLookaheadLockedLogged = false;
    bool fHDScanActive = false;
    bool fHDLookaheadShort = false;
    int nHDScanStartHeight = 0;
    // Lowest height a locked rescan may have missed transparent outputs from; -1 if none.
    int nHDScanGapHeight = -1;
    bool fHDScanGapCloseRequested = false;
    int64_t nKeyPoolIndexHigh = 0;
    int64_t nKeyPoolResetBelow = 0;
    bool MarkHDScanGap(int nHeight);
    bool ClearHDScanGap();
    bool HDScanGapClosePending();
    bool CloseHDScanGap(std::string& strError);
    bool HoldsPrivacyVNextSeed(const CKeyingMaterial& seed);
    void NoteHDKeyMetadata(const CKeyID& keyID, const CKeyMetadata& meta);
    bool EnsureHDLookahead(uint32_t nUsedEnd, CWalletDB* pdb, std::string& strError,
                           uint32_t nMaxNew = 0);
    void MarkHDKeysUsed(const CTransaction& tx, CWalletDB* pdb, int nHeight);
    unsigned int PruneUsedKeyPool();
    int64_t GetOldestKeyPoolTime();
    void GetAllReserveKeys(std::set<CKeyID>& setAddress) const;

    std::set< std::set<CTxDestination> > GetAddressGroupings();
    std::map<CTxDestination, int64_t> GetAddressBalances();

	  bool IsDenominated(const CTxIn &txin) const;

    bool IsDenominated(const CTransaction& tx) const
    {
        /*
            Return false if ANY inputs are non-denom
        */
        bool ret = true;
        BOOST_FOREACH(const CTxIn& txin, tx.vin)
        {
            if(!IsDenominated(txin)) {
                ret = false;
            }
        }
        return ret;
    }

    bool IsDenominatedAmount(int64_t nInputAmount) const;

    isminetype IsMine(const CTxIn& txin) const;
    int64_t GetDebit(const CTxIn& txin, const isminefilter& filter) const;
    int64_t GetAnonDebit(const CTxIn& txin) const;
    int64_t GetAnonCredit(const CTxOut& txout) const;
    isminetype IsMine(const CTxOut& txout) const
    {
        return ::IsMine(*this, txout.scriptPubKey);
    }
    int64_t GetCredit(const CTxOut& txout, const isminefilter& filter) const
    {
        if (!MoneyRange(txout.nValue))
            throw std::runtime_error("CWallet::GetCredit() : value out of range");
        return ((IsMine(txout) & filter) ? txout.nValue : 0);
    }
    bool IsChange(const CTxOut& txout) const;
    int64_t GetChange(const CTxOut& txout) const
    {
        if (!MoneyRange(txout.nValue))
            throw std::runtime_error("CWallet::GetChange() : value out of range");
        return (IsChange(txout) ? txout.nValue : 0);
    }
    bool IsMine(const CTransaction& tx) const
    {
        BOOST_FOREACH(const CTxOut& txout, tx.vout)
            if ((IsMine(txout) && txout.nValue >= nMinimumInputValue) || hooks->IsMine(txout))
                return true;
        return false;
    }
    bool IsFromMe(const CTransaction& tx) const
    {
        return (GetDebit(tx, ISMINE_ALL) > 0);
    }
    int64_t GetDebit(const CTransaction& tx, const isminefilter& filter) const
    {
        int64_t nDebit = 0;
        BOOST_FOREACH(const CTxIn& txin, tx.vin)
        {
            if (tx.nVersion == ANON_TXN_VERSION
                && txin.IsAnonInput())
            {
                nDebit += GetAnonDebit(txin);
            } else
                nDebit += GetDebit(txin, filter);
            //nDebit += GetDebit(txin, filter);
            if (!MoneyRange(nDebit))
                throw std::runtime_error("CWallet::GetDebit() : value out of range");
        }
        return nDebit;
    }
    int64_t GetCredit(const CTransaction& tx, const isminefilter& filter) const
    {
        int64_t nCredit = 0;
        BOOST_FOREACH(const CTxOut& txout, tx.vout)
        {
            if (tx.nVersion == ANON_TXN_VERSION
                && txout.IsAnonOutput())
            {
                nCredit += GetAnonCredit(txout);
            } else
                nCredit += GetCredit(txout, filter);
            //nCredit += GetCredit(txout, filter);
            if (!MoneyRange(nCredit))
                throw std::runtime_error("CWallet::GetCredit() : value out of range");
        }
        return nCredit;
    }

    bool GetCredit(const CTransaction& tx, int64_t& nD, int64_t& nAnon, const isminefilter& filter) const
    {
        nD = 0;
        nAnon = 0;
        BOOST_FOREACH(const CTxOut& txout, tx.vout)
        {
            if (tx.nVersion == ANON_TXN_VERSION
                && txout.IsAnonOutput())
            {
                nAnon += GetAnonCredit(txout);
            } else
                nD += GetCredit(txout, filter);
            if (!MoneyRange(nD)
                || !MoneyRange(nAnon))
                throw std::runtime_error("CWallet::GetCredit() : value out of range");
        }
        return true;
    };

    int64_t GetChange(const CTransaction& tx) const
    {
        int64_t nChange = 0;
        BOOST_FOREACH(const CTxOut& txout, tx.vout)
        {
            nChange += GetChange(txout);
            if (!MoneyRange(nChange))
                throw std::runtime_error("CWallet::GetChange() : value out of range");
        }
        return nChange;
    }
    bool SetBestChainChecked(const CBlockLocator& loc);

    DBErrors LoadWallet(bool& fFirstRunRet);
    DBErrors ZapWalletTx();

    //I N N O V A
    bool SetAddressBookName(const CTxDestination& address, const std::string& strName);
    bool DelAddressBookName(const CTxDestination& address);

    bool SetAddressBook(const CTxDestination& address, const std::string& strName, const std::string& purpose);
    bool DelAddressBook(const CTxDestination& address);

    void UpdatedTransaction(const uint256 &hashTx);

    void PrintWallet(const CBlock& block);

    void Inventory(const uint256 &hash)
    {
        {
            LOCK(cs_wallet);
            std::map<uint256, int>::iterator mi = mapRequestCount.find(hash);
            if (mi != mapRequestCount.end())
                (*mi).second++;
        }
    }

    unsigned int GetKeyPoolSize()
    {
        AssertLockHeld(cs_wallet); // setKeyPool
        return setKeyPool.size();
    }

    //Hmmmm
    bool GetTransaction(const uint256 &hashTx, CWalletTx& wtx);

    bool SetDefaultKey(const CPubKey &vchPubKey);

    // signify that a particular wallet feature is now used. this may change nWalletVersion and nWalletMaxVersion if those are lower
    bool SetMinVersion(enum WalletFeature, CWalletDB* pwalletdbIn = NULL, bool fExplicit = false);

    // change which version we're allowed to upgrade to (note that this does not immediately imply upgrading to that format)
    bool SetMaxVersion(int nVersion);

    // get the current wallet format (the oldest client version guaranteed to understand this wallet)
    int GetVersion() { LOCK(cs_wallet); return nWalletVersion; }

    void FixSpentCoins(int& nMismatchSpent, int64_t& nBalanceInQuestion, bool fCheckOnly = false);
    bool DisableTransactionChecked(const CTransaction& tx,
                                   std::string& strErrorOut);
    void DisableTransaction(const CTransaction &tx);

    /** Address book entry changed.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const CTxDestination &address, const std::string &label, bool isMine, ChangeType status)> NotifyAddressBookChanged;


    /** Wallet transaction added, removed or updated.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const uint256 &hashTx, ChangeType status)> NotifyTransactionChanged;

    /** Watch-only address added */
    boost::signals2::signal<void (bool fHaveWatchOnly)> NotifyWatchonlyChanged;
};

/** A key allocated from the key pool. */
// A build's claim on its selected key images, all-or-nothing and released on destruction.
class CPrivacyVNextSpendClaim
{
public:
    explicit CPrivacyVNextSpendClaim(const CWallet* pwalletIn) : pwallet(pwalletIn) {}
    ~CPrivacyVNextSpendClaim() { Release(); }
    // Takes cs_shielded; safe to call with it already held.
    bool Claim(const std::vector<uint256>& vKeyImages);
    void Release();
    bool Contains(const uint256& keyImage) const;
    size_t Size() const { return vClaimed.size(); }

private:
    const CWallet* pwallet;
    std::vector<uint256> vClaimed;
    CPrivacyVNextSpendClaim(const CPrivacyVNextSpendClaim&);
    CPrivacyVNextSpendClaim& operator=(const CPrivacyVNextSpendClaim&);
};

class CReserveKey
{
protected:
    CWallet* pwallet;
    int64_t nIndex;
    CPubKey vchPubKey;
public:
    CReserveKey(CWallet* pwalletIn)
    {
        nIndex = -1;
        pwallet = pwalletIn;
    }

    ~CReserveKey()
    {
        if (!fShutdown)
            ReturnKey();
    }

    void ReturnKey();
    bool GetReservedKey(CPubKey &pubkey);
    void KeepKey();
};


static void ReadOrderPos(int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (!mapValue.count("n"))
    {
        nOrderPos = -1; // TODO: calculate elsewhere
        return;
    }
    nOrderPos = atoi64(mapValue["n"].c_str());
}


static void WriteOrderPos(const int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (nOrderPos == -1)
        return;
    mapValue["n"] = i64tostr(nOrderPos);
}


/** A transaction with a bunch of additional info that only the owner cares about.
 * It includes any unrecorded transactions needed to link it back to the block chain.
 */
class CWalletTx : public CMerkleTx
{
private:
    const CWallet* pwallet;

public:
    std::vector<CMerkleTx> vtxPrev;
    mapValue_t mapValue;
    std::vector<std::pair<std::string, std::string> > vOrderForm;
    unsigned int fTimeReceivedIsTxTime;
    unsigned int nTimeReceived;  // time received by this node
    unsigned int nTimeSmart;
    char fFromMe;
    std::string strFromAccount;
    std::vector<char> vfSpent; // which outputs are already spent
    int64_t nOrderPos;  // position in ordered transaction list

    // memory only
    mutable bool fDebitCached;
    mutable bool fCreditCached;
    mutable bool fImmatureCreditCached;
    mutable bool fAvailableCreditCached;
    mutable bool fWatchDebitCached;
    mutable bool fWatchCreditCached;
    mutable bool fImmatureWatchCreditCached;
    mutable bool fAvailableWatchCreditCached;
    mutable bool fChangeCached;
    mutable bool fAvailableAnonCreditCached;
    mutable bool fCreditSplitCached;
    mutable int64_t nDebitCached;
    mutable int64_t nCreditCached;
    mutable int64_t nImmatureCreditCached;
    mutable int64_t nAvailableCreditCached;
    mutable int64_t nWatchDebitCached;
    mutable int64_t nWatchCreditCached;
    mutable int64_t nChangeCached;
    mutable int64_t nImmatureWatchCreditCached;
    mutable int64_t nAvailableWatchCreditCached;
    mutable int64_t nAvailableAnonCreditCached;
    mutable int64_t nCredDCached;
    mutable int64_t nCredAnonCached;

    std::vector<COutPoint> vReservedCoins;

    CWalletTx()
    {
        Init(NULL);
    }

    CWalletTx(const CWallet* pwalletIn)
    {
        Init(pwalletIn);
    }

    CWalletTx(const CWallet* pwalletIn, const CMerkleTx& txIn) : CMerkleTx(txIn)
    {
        Init(pwalletIn);
    }

    CWalletTx(const CWallet* pwalletIn, const CTransaction& txIn) : CMerkleTx(txIn)
    {
        Init(pwalletIn);
    }

    void Init(const CWallet* pwalletIn)
    {
        pwallet = pwalletIn;
        vtxPrev.clear();
        mapValue.clear();
        vOrderForm.clear();
        fTimeReceivedIsTxTime = false;
        nTimeReceived = 0;
        nTimeSmart = 0;
        fFromMe = false;
        strFromAccount.clear();
        vfSpent.clear();
        fDebitCached = false;
        fCreditCached = false;
        fImmatureCreditCached = false;
        fAvailableCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fChangeCached = false;
        fAvailableAnonCreditCached = false;
        nCredDCached = 0;
        nCredAnonCached = 0;
        nAvailableAnonCreditCached = 0;
        fCreditSplitCached = false;
        nDebitCached = 0;
        nCreditCached = 0;
        nAvailableCreditCached = 0;
        nImmatureCreditCached = 0;
        nWatchDebitCached = 0;
        nWatchCreditCached = 0;
        nAvailableWatchCreditCached = 0;
        nImmatureWatchCreditCached = 0;
        nChangeCached = 0;
        nOrderPos = -1;
    }

    IMPLEMENT_SERIALIZE
    (
        CWalletTx* pthis = const_cast<CWalletTx*>(this);
        if (fRead)
            pthis->Init(NULL);
        char fSpent = false;

        if (!fRead)
        {
            pthis->mapValue["fromaccount"] = pthis->strFromAccount;

            std::string str;
            BOOST_FOREACH(char f, vfSpent)
            {
                str += (f ? '1' : '0');
                if (f)
                    fSpent = true;
            }
            pthis->mapValue["spent"] = str;

            WriteOrderPos(pthis->nOrderPos, pthis->mapValue);

            if (nTimeSmart)
                pthis->mapValue["timesmart"] = strprintf("%u", nTimeSmart);
        }

        nSerSize += SerReadWrite(s, *(CMerkleTx*)this, nType, nVersion,ser_action);
        READWRITE(vtxPrev);
        READWRITE(mapValue);
        READWRITE(vOrderForm);
        READWRITE(fTimeReceivedIsTxTime);
        READWRITE(nTimeReceived);
        READWRITE(fFromMe);
        READWRITE(fSpent);

        if (fRead)
        {
            pthis->strFromAccount = pthis->mapValue["fromaccount"];

            if (mapValue.count("spent"))
                BOOST_FOREACH(char c, pthis->mapValue["spent"])
                    pthis->vfSpent.push_back(c != '0');
            else
                pthis->vfSpent.assign(vout.size(), fSpent);

            ReadOrderPos(pthis->nOrderPos, pthis->mapValue);

            pthis->nTimeSmart = mapValue.count("timesmart") ? (unsigned int)atoi64(pthis->mapValue["timesmart"]) : 0;
        }

        pthis->mapValue.erase("fromaccount");
        pthis->mapValue.erase("version");
        pthis->mapValue.erase("spent");
        pthis->mapValue.erase("n");
        pthis->mapValue.erase("timesmart");
    )

    // marks certain txout's as spent
    // returns true if any update took place
    bool UpdateSpent(const std::vector<char>& vfNewSpent)
    {
        bool fReturn = false;
        for (unsigned int i = 0; i < vfNewSpent.size(); i++)
        {
            if (i == vfSpent.size())
                break;

            if (vfNewSpent[i] && !vfSpent[i])
            {
                vfSpent[i] = true;
                fReturn = true;
                fAvailableCreditCached = false;
            }
        }
        return fReturn;
    }

    // make sure balances are recalculated
    void MarkDirty()
    {
        fCreditCached = false;
        fAvailableCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fDebitCached = false;
        fChangeCached = false;
        fAvailableAnonCreditCached = false;
        fCreditSplitCached = false;
    }

    void BindWallet(CWallet *pwalletIn)
    {
        pwallet = pwalletIn;
        MarkDirty();
    }

    void MarkSpent(unsigned int nOut)
    {
        if (nOut >= vout.size())
            throw std::runtime_error("CWalletTx::MarkSpent() : nOut out of range");
        vfSpent.resize(vout.size());
        if (!vfSpent[nOut])
        {
            vfSpent[nOut] = true;
            fAvailableCreditCached = false;
        }
    }

    void MarkUnspent(unsigned int nOut)
    {
        if (nOut >= vout.size())
            throw std::runtime_error("CWalletTx::MarkUnspent() : nOut out of range");
        vfSpent.resize(vout.size());
        if (vfSpent[nOut])
        {
            vfSpent[nOut] = false;
            fAvailableCreditCached = false;
        }
    }

    bool IsSpent(unsigned int nOut) const
    {
        if (nOut >= vout.size())
            throw std::runtime_error("CWalletTx::IsSpent() : nOut out of range");
        if (nOut >= vfSpent.size())
            return false;
        return (!!vfSpent[nOut]);
    }

    int64_t GetDebit(const isminefilter& filter) const
    {
        if (vin.empty())
            return 0;
        int64_t debit = 0;
        if(filter & ISMINE_SPENDABLE)
        {
            if (fDebitCached)
                debit += nDebitCached;
            else
            {
                nDebitCached = pwallet->GetDebit(*this, ISMINE_SPENDABLE);
                fDebitCached = true;
                debit += nDebitCached;
            }
        }
        if(filter & ISMINE_WATCH_ONLY)
        {
            if(fWatchDebitCached)
                debit += nWatchDebitCached;
            else
            {
                nWatchDebitCached = pwallet->GetDebit(*this, ISMINE_WATCH_ONLY);
                fWatchDebitCached = true;
                debit += nWatchDebitCached;
            }
        }
        return debit;
    }

    int64_t GetCredit(const isminefilter& filter) const
    {
            int64_t credit = 0;
            if (filter & ISMINE_SPENDABLE)
            {
                // GetBalance can assume transactions in mapWallet won't change
                if (fCreditCached)
                    credit += nCreditCached;
                else
                {
                    nCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
                    fCreditCached = true;
                    credit += nCreditCached;
                }
            }
            if (filter & ISMINE_WATCH_ONLY)
            {
                if (fWatchCreditCached)
                    credit += nWatchCreditCached;
                else
                {
                    nWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
                    fWatchCreditCached = true;
                    credit += nWatchCreditCached;
                }
            }
            return credit;
    }

    bool GetCredit(int64_t& nCredD, int64_t& nCredAnon, bool fUseCache=true) const
    {
        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
        {
            nCredD = nCredAnon = 0;
            return true;
        }

        // GetBalance can assume transactions in mapWallet won't change
        if (!fUseCache || !fCreditSplitCached)
        {
            nCredDCached = 0;
            nCredAnonCached = 0;
            pwallet->GetCredit(*this, nCredDCached, nCredAnonCached, ISMINE_SPENDABLE);
            fCreditSplitCached = true;
        };

        nCredD = nCredDCached;
        nCredAnon = nCredAnonCached;
        return true;
    }

    int64_t GetImmatureCredit(bool fUseCache=true) const
    {
        if (fUseCache && fImmatureCreditCached)
            return nImmatureCreditCached;

        int64_t nCredit = 0;

        // If coinbase is safely deep enough in the chain then ignore it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0 && IsInMainChain())
        {

        for (unsigned int i = 0; i < vout.size(); i++)
        {
            if (!IsSpent(i))
            {
                const CTxOut &txout = vout[i];
                nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
                if (!MoneyRange(nCredit))
                    throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
            }
        }

        nImmatureCreditCached = nCredit;
        fImmatureCreditCached = true;

        }

        return nImmatureCreditCached;
    }

    int64_t GetAvailableCredit(bool fUseCache=true) const
    {
        // A cached zero is zero on every branch below; skip the depth lookup.
        if (fUseCache && fAvailableCreditCached && nAvailableCreditCached == 0)
            return 0;

        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
            return 0;

        if (isAbandoned())
            return 0;

        if (fUseCache && fAvailableCreditCached)
            return nAvailableCreditCached;

        int64_t nCredit = 0;
        for (unsigned int i = 0; i < vout.size(); i++)
        {
            if (!IsSpent(i))
            {
                const CTxOut &txout = vout[i];

                // Ignore Innova Name TxOut
                if (nVersion == NAME_TX_VERSION && hooks->IsNameScript(vout[i].scriptPubKey)) {
                    continue;
                }
                nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
                if (!MoneyRange(nCredit))
                    throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
            }
        }

        nAvailableCreditCached = nCredit;
        fAvailableCreditCached = true;
        return nCredit;
    }

    int64_t GetAvailableAnonCredit(bool fUseCache=true) const
    {
        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
            return 0;

        if (fUseCache && fAvailableAnonCreditCached)
            return nAvailableAnonCreditCached;

        int64_t nCredit = 0;

        for (unsigned int i = 0; i < vout.size(); i++)
        {
            if (!IsSpent(i))
            {
                const CTxOut &txout = vout[i];

                if (!txout.IsAnonOutput())
                    continue;
                const CScript &s = txout.scriptPubKey;

                CKeyID ckidD = CPubKey(&s[2+1], 33).GetID();

                if (pwallet->HaveKey(ckidD))
                {
                    nCredit += txout.nValue;
                };

                if (!MoneyRange(nCredit))
                    throw std::runtime_error("CWalletTx::GetAvailableAnonCredit() : value out of range");
            };
        };

        nAvailableAnonCreditCached = nCredit;
        fAvailableAnonCreditCached = true;
        return nCredit;
    };

    // Return sum of unlocked coins
    int64_t GetUnlockedCredit() const
    {
        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
            return 0;

        int64_t nCredit = 0;
        uint256 hashTx = GetHash();
        for (unsigned int i = 0; i < vout.size(); i++) {
            const CTxOut& txout = vout[i];

            if (IsSpent(i) || pwallet->IsLockedCoin(hashTx, i)) continue;

            nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
            if (!MoneyRange(nCredit))
                throw std::runtime_error("CWalletTx::GetUnlockedCredit() : value out of range");
        }

        return nCredit;
    }

    // Return sum of locked coins
    int64_t GetLockedCredit() const
    {
        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
            return 0;

        int64_t nCredit = 0;
        uint256 hashTx = GetHash();
        for (unsigned int i = 0; i < vout.size(); i++) {
            const CTxOut& txout = vout[i];

            // Skip spent coins
            if (IsSpent(i)) continue;

            // Add locked coins
            if (pwallet->IsLockedCoin(hashTx, i)) {
                nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
            }

            if (!MoneyRange(nCredit))
                throw std::runtime_error("CWalletTx::GetLockedCredit() : value out of range");
        }

        return nCredit;
    }

    int64_t GetImmatureWatchOnlyCredit(bool fUseCache=true) const
    {
        if (fUseCache && fImmatureWatchCreditCached)
            return nImmatureWatchCreditCached;
        int64_t nCredit = 0;

        // If coinbase is safely deep enough in the chain then ignore it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0 && IsInMainChain())
        {

        for (unsigned int i = 0; i < vout.size(); i++)
        {
            if (!IsSpent(i))
            {
                const CTxOut &txout = vout[i];
                nCredit += pwallet->GetCredit(txout, ISMINE_WATCH_ONLY);
                if (!MoneyRange(nCredit))
                    throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
            }
        }

        nImmatureWatchCreditCached = nCredit;
        fImmatureWatchCreditCached = true;

        }

        return nImmatureWatchCreditCached;
    }

    int64_t GetAvailableWatchOnlyCredit(const bool& fUseCache=true) const
    {
        if (pwallet == 0)
            return 0;

        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
            return 0;

        if (fUseCache && fAvailableWatchCreditCached)
            return nAvailableWatchCreditCached;

        int64_t nCredit = 0;
        for (unsigned int i = 0; i < vout.size(); i++)
        {
            if (!IsSpent(i))
            {
                const CTxOut &txout = vout[i];
                nCredit += pwallet->GetCredit(txout, ISMINE_WATCH_ONLY);
                if (!MoneyRange(nCredit))
                    throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
            }
        }

        nAvailableWatchCreditCached = nCredit;
        fAvailableWatchCreditCached = true;
        return nCredit;
    }

    int64_t GetChange() const
    {
        if (fChangeCached)
            return nChangeCached;
        nChangeCached = pwallet->GetChange(*this);
        fChangeCached = true;
        return nChangeCached;
    }

    void GetAmounts(std::list<COutputEntry>& listReceived,
                    std::list<COutputEntry>& listSent, int64_t& nFee, std::string& strSentAccount, const isminefilter& filter, bool ignoreNameTx = true) const;

    void GetAccountAmounts(const std::string& strAccount, int64_t& nReceived,
                           int64_t& nSent, int64_t& nFee, const isminefilter& filter) const;

    bool IsFromMe(const isminefilter& filter) const
    {
        return (GetDebit(filter) > 0);
    }

    bool IsTrusted() const
    {
        // Quick answer in most cases
        if (!IsFinal())
            return false;
        {
            LOCK(cs_main);
            if (!pindexBest || nTime > pindexBest->GetBlockTime())
                return false;
            if (!mapBlockIndex.count(hashBlock))
                return false;
        }
        int nDepth = GetDepthInMainChain();
        if (nDepth >= 1)
            return true;
        if (nDepth < 0)
            return false;
        if (fConfChange || !IsFromMe(ISMINE_ALL)) // using wtx's cached debit
            return false;

        // If no confirmations but it's from us, we can still
        // consider it confirmed if all dependencies are confirmed
        std::map<uint256, const CMerkleTx*> mapPrev;
        std::vector<const CMerkleTx*> vWorkQueue;
        vWorkQueue.reserve(vtxPrev.size()+1);
        vWorkQueue.push_back(this);
        for (unsigned int i = 0; i < vWorkQueue.size(); i++)
        {
            const CMerkleTx* ptx = vWorkQueue[i];

            if (!ptx->IsFinal())
                return false;
            int nPDepth = ptx->GetDepthInMainChain();
            if (nPDepth >= 1)
                continue;
            if (nPDepth < 0)
                return false;
            if (!pwallet->IsFromMe(*ptx))
                return false;

            if (mapPrev.empty())
            {
                BOOST_FOREACH(const CMerkleTx& tx, vtxPrev)
                    mapPrev[tx.GetHash()] = &tx;
            }

            BOOST_FOREACH(const CTxIn& txin, ptx->vin)
            {
                if (!mapPrev.count(txin.prevout.hash))
                    return false;
                vWorkQueue.push_back(mapPrev[txin.prevout.hash]);
            }
        }

        return true;
    }

    bool WriteToDisk(CWalletDB* pwalletdb = NULL);

    int64_t GetTxTime() const;
    int GetRequestCount() const;

    void AddSupportingTransactions(CTxDB& txdb);

    bool AcceptWalletTransaction(CTxDB& txdb);
    bool AcceptWalletTransaction();

    void RelayWalletTransaction(CTxDB& txdb, bool fForceRelay = false);
    void RelayWalletTransaction(bool fForceRelay = false);
};



/*
class COutput
{
public:
    const CWalletTx *tx;
    int i;
    int nDepth;

    COutput(const CWalletTx *txIn, int iIn, int nDepthIn)
    {
        tx = txIn; i = iIn; nDepth = nDepthIn;
    }

    std::string ToString() const
    {
        return strprintf("COutput(%s, %d, %d) [%s]", tx->GetHash().ToString().substr(0,10).c_str(), i, nDepth, FormatMoney(tx->vout[i].nValue).c_str());
    }

    void print() const
    {
        printf("%s\n", ToString().c_str());
    }
};
*/
class COutput
{
public:
    const CWalletTx *tx;
    int i;
    int nDepth;
    bool fSpendable;

    COutput(const CWalletTx *txIn, int iIn, int nDepthIn, bool fSpendableIn)
    {
        tx = txIn; i = iIn; nDepth = nDepthIn; fSpendable = fSpendableIn;
    }

    std::string ToString() const
    {
        return strprintf("COutput(%s, %d, %d) [%s]", tx->GetHash().ToString().c_str(), i, nDepth, FormatMoney(tx->vout[i].nValue).c_str());
    }

    //Used with CollateralN. Will return fees, then denominations, everything else, then very small inputs that aren't fees
    int Priority() const
    {
        if(tx->vout[i].nValue == COLLATERALN_FEE) return -20000;
        BOOST_FOREACH(int64_t d, colLateralDenominations)
            if(tx->vout[i].nValue == d) return 10000;
        if(tx->vout[i].nValue < 1*COIN) return 20000;

        //nondenom return largest first
        return -(tx->vout[i].nValue/COIN);
    }

    void print() const
    {
        printf("%s\n", ToString().c_str());
    }
};



/** Private key that includes an expiration date in case it never gets used. */
class CWalletKey
{
public:
    CPrivKey vchPrivKey;
    int64_t nTimeCreated;
    int64_t nTimeExpires;
    std::string strComment;
    //// todo: add something to note what created it (user, getnewaddress, change)
    ////   maybe should have a map<string, string> property map

    CWalletKey(int64_t nExpires=0)
    {
        nTimeCreated = (nExpires ? GetTime() : 0);
        nTimeExpires = nExpires;
    }

    IMPLEMENT_SERIALIZE
    (
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPrivKey);
        READWRITE(nTimeCreated);
        READWRITE(nTimeExpires);
        READWRITE(strComment);
    )
};






/** Account information.
 * Stored in wallet with key "acc"+string account name.
 */
class CAccount
{
public:
    CPubKey vchPubKey;

    CAccount()
    {
        SetNull();
    }

    void SetNull()
    {
        vchPubKey = CPubKey();
    }

    IMPLEMENT_SERIALIZE
    (
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPubKey);
    )
};

/** Internal transfers.
 * Database key is acentry<account><counter>.
 */
class CAccountingEntry
{
public:
    std::string strAccount;
    int64_t nCreditDebit;
    int64_t nTime;
    std::string strOtherAccount;
    std::string strComment;
    mapValue_t mapValue;
    int64_t nOrderPos;  // position in ordered transaction list
    uint64_t nEntryNo;

    CAccountingEntry()
    {
        SetNull();
    }

    void SetNull()
    {
        nCreditDebit = 0;
        nTime = 0;
        strAccount.clear();
        strOtherAccount.clear();
        strComment.clear();
        nOrderPos = -1;
    }

    IMPLEMENT_SERIALIZE
    (
        CAccountingEntry& me = *const_cast<CAccountingEntry*>(this);
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        // Note: strAccount is serialized as part of the key, not here.
        READWRITE(nCreditDebit);
        READWRITE(nTime);
        READWRITE(strOtherAccount);

        if (!fRead)
        {
            WriteOrderPos(nOrderPos, me.mapValue);

            if (!(mapValue.empty() && _ssExtra.empty()))
            {
                CDataStream ss(nType, nVersion);
                ss.insert(ss.begin(), '\0');
                ss << mapValue;
                ss.insert(ss.end(), _ssExtra.begin(), _ssExtra.end());
                me.strComment.append(ss.str());
            }
        }

        READWRITE(strComment);

        size_t nSepPos = strComment.find("\0", 0, 1);
        if (fRead)
        {
            me.mapValue.clear();
            if (std::string::npos != nSepPos)
            {
                CDataStream ss(std::vector<char>(strComment.begin() + nSepPos + 1, strComment.end()), nType, nVersion);
                ss >> me.mapValue;
                me._ssExtra = std::vector<char>(ss.begin(), ss.end());
            }
            ReadOrderPos(me.nOrderPos, me.mapValue);
        }
        if (std::string::npos != nSepPos)
            me.strComment.erase(nSepPos);

        me.mapValue.erase("n");
    )

private:
    std::vector<char> _ssExtra;
};

bool GetWalletFile(CWallet* pwallet, std::string &strWalletFileOut);
void SendName(CScript scriptPubKey, CAmount nValue, CWalletTx& wtxNew, const CWalletTx &wtxNameIn, CAmount nFeeInput);

bool ScriptMatchesAnyInput(const CKeyStore* keystore, const CScript& script, const std::set<std::pair<const CWalletTx*,unsigned int> >& setCoins);

#endif
