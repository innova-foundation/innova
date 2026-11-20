// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license.

#ifndef INN_PRIVACY_VNEXT_WALLET_H
#define INN_PRIVACY_VNEXT_WALLET_H

#include "serialize.h"
#include "uint256.h"

#include <stdint.h>
#include <string>
#include <vector>

static const uint32_t PRIVACY_VNEXT_WALLET_SEED_GENERATION = 1;
static const size_t PRIVACY_VNEXT_WALLET_SEED_CIPHERTEXT_SIZE = 64;

// Wallet-local only. This record is never serialized into transactions,
// blocks, hashes, P2P messages, or consensus state.
// Matches the per-proof input bound the IV5 ABI declares.
static const size_t PRIVACY_VNEXT_MAX_SPEND_INPUTS = 16;

// Matches the key-list bound the IV5 scan request declares.
static const uint32_t PRIVACY_VNEXT_MAX_SCAN_KEYS = 1024;

// Base of the self-pay derivation range (change and shield receivers). Allocation refuses
// at PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES, so this range is never handed out.
static const uint32_t PRIVACY_VNEXT_INTERNAL_CHANGE_BASE = 0x80000000U;

// The one index self-pay used before rotation. Every scan still derives it, so a note
// this wallet paid itself under the old scheme stays findable and spendable.
static const uint32_t PRIVACY_VNEXT_INTERNAL_CHANGE_INDEX =
    PRIVACY_VNEXT_INTERNAL_CHANGE_BASE;

// Issuable indices: the scan budget less the two self-pay slots a scan carries -- the
// legacy index above, and the rotated index the payload under scan names. The scan ABI
// refuses a longer list.
static const uint32_t PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES =
    PRIVACY_VNEXT_MAX_SCAN_KEYS - 2;

// Indices a scan derives above the issued count, so a restored wallet finds notes paid to
// higher indices. A hit raises the issued count and slides the window; discovery fails
// only across a run of more than this many unused indices.
static const uint32_t PRIVACY_VNEXT_SCAN_LOOKAHEAD = 64;

static_assert(PRIVACY_VNEXT_MAX_SCAN_KEYS <= PRIVACY_VNEXT_INTERNAL_CHANGE_BASE,
              "IV5 self-pay must derive outside every issuable address index");
static_assert((size_t)PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES + 2 <=
                  (size_t)PRIVACY_VNEXT_MAX_SCAN_KEYS,
              "an IV5 scan must carry every issued index and both self-pay keys");

// One IV5 output this wallet owns. Every secret here derives from the wallet
// seed, so the note carries them rather than re-deriving on every spend.
struct CPrivacyVNextWalletNote
{
    uint256 txhash;
    uint32_t nOutputIndex;
    int nHeight;
    bool fSpent;
    bool fLeafIndexKnown;
    uint64_t nAmount;
    uint64_t nLeafIndex;
    std::vector<unsigned char> vchOwner;
    std::vector<unsigned char> vchNullifierBase;
    std::vector<unsigned char> vchCommitment;
    std::vector<unsigned char> vchSpendSecret;
    std::vector<unsigned char> vchY;
    std::vector<unsigned char> vchMask;
    std::vector<unsigned char> vchKeyImage;

    CPrivacyVNextWalletNote()
        : nOutputIndex(0), nHeight(0), fSpent(false), fLeafIndexKnown(false),
          nAmount(0), nLeafIndex(0) {}

    bool IsComplete() const
    {
        return vchOwner.size() == 32 && vchNullifierBase.size() == 32 &&
               vchCommitment.size() == 32 && vchSpendSecret.size() == 32 &&
               vchY.size() == 32 && vchMask.size() == 32 &&
               vchKeyImage.size() == 32;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(txhash);
        READWRITE(nOutputIndex);
        READWRITE(nHeight);
        READWRITE(fSpent);
        READWRITE(fLeafIndexKnown);
        READWRITE(nAmount);
        READWRITE(nLeafIndex);
        READWRITE(vchOwner);
        READWRITE(vchNullifierBase);
        READWRITE(vchCommitment);
        READWRITE(vchSpendSecret);
        READWRITE(vchY);
        READWRITE(vchMask);
        READWRITE(vchKeyImage);
    )
};

// Opt-in provisioning of a note designated for finality voting. Persisted in wallet.dat.
enum VoteProvisionStatus
{
    VOTE_PROVISION_IDLE = 0,
    VOTE_PROVISION_IN_PROGRESS = 1,
    VOTE_PROVISION_DISABLED = 2
};

struct CVoteProvisionState
{
    int nVersion;
    bool fConsent;
    std::string strFromAddress;     // empty: chosen by the builder
    int64_t nAmount;                // 0: default cap (2 x floor + fee)
    int nStatus;
    int nFailures;
    int nLastAttemptEpoch;
    uint256 txidInProgress;
    int nInProgressSinceEpoch;

    CVoteProvisionState() { SetNull(); }
    void SetNull()
    {
        nVersion = 1;
        fConsent = false;
        strFromAddress.clear();
        nAmount = 0;
        nStatus = VOTE_PROVISION_IDLE;
        nFailures = 0;
        nLastAttemptEpoch = -1;
        txidInProgress = 0;
        nInProgressSinceEpoch = -1;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(this->nVersion);
        READWRITE(fConsent);
        READWRITE(strFromAddress);
        READWRITE(nAmount);
        READWRITE(nStatus);
        READWRITE(nFailures);
        READWRITE(nLastAttemptEpoch);
        READWRITE(txidInProgress);
        READWRITE(nInProgressSinceEpoch);
    )
};

/** Track a broadcast shield for the automatic provisioner. Never grants consent: without
 *  it the state is left unchanged and false is returned. */
inline bool MarkVoteProvisionInProgress(CVoteProvisionState& state, const uint256& txid, int nEpoch)
{
    if (!state.fConsent)
        return false;
    state.nStatus = VOTE_PROVISION_IN_PROGRESS;
    state.txidInProgress = txid;
    state.nInProgressSinceEpoch = nEpoch;
    return true;
}

static const int VOTE_PROVISION_EPOCH_SPACING = 12;
static const int VOTE_PROVISION_MAX_FAILURES = 3;
static const int VOTE_NOTE_DELAY_MIN_EPOCHS = 288;
static const int VOTE_NOTE_DELAY_MAX_EPOCHS = 864;

// How a candidate collateral note came to exist, best first, ranked by what its funding
// tx made public. A shield ties collateral to identified coins, so it is last and never
// chosen by default.
enum PrivacyVNextNoteProvenance
{
    IV5_NOTE_SELF_TRANSFER = 0,
    IV5_NOTE_RECEIVED_TRANSFER = 1,
    IV5_NOTE_DISCLOSED_TRANSFER = 2,
    IV5_NOTE_PROVENANCE_UNKNOWN = 3,
    IV5_NOTE_SHIELD_FUNDED = 4
};

struct CPrivacyVNextCollateralCandidate
{
    CPrivacyVNextWalletNote note;
    uint256 keyImage;
    int nProvenance;
    int nAgeBlocks;

    CPrivacyVNextCollateralCandidate()
        : keyImage(0), nProvenance(IV5_NOTE_PROVENANCE_UNKNOWN), nAgeBlocks(0) {}
};

// Provenance dominates age. Oldest first within a class (weakens timing correlation),
// then (txhash, index) so a dry run and the following register pick the same note.
inline bool PrivacyVNextCollateralCandidateBetter(
    const CPrivacyVNextCollateralCandidate& a,
    const CPrivacyVNextCollateralCandidate& b)
{
    if (a.nProvenance != b.nProvenance)
        return a.nProvenance < b.nProvenance;
    if (a.note.nHeight != b.note.nHeight)
        return a.note.nHeight < b.note.nHeight;
    if (a.note.txhash != b.note.txhash)
        return a.note.txhash < b.note.txhash;
    return a.note.nOutputIndex < b.note.nOutputIndex;
}

// A collateral attestation this wallet published or is about to. Persisted so the note is
// never picked for an ordinary spend, which would permanently retire its key image for
// registration.
class CPrivacyVNextLegacyCollateralRegistration
{
public:
    uint256 keyImage;
    uint256 fundingTxHash;
    uint32_t nFundingOutputIndex;
    // Zero until the attestation is built; set once, at broadcast.
    uint256 attestationTxHash;
    // The digest the payload bound. Nothing may change the tuple behind it for this key
    // image, so it is kept alongside its components to detect later config drift.
    uint256 hashContext;
    std::vector<unsigned char> vchCollateralPubKey;
    // Wallet key the announcement is signed with, and today's transparent payee.
    uint160 announceKeyId;
    std::string strAddr;
    std::string strPoolPayout;
    int64_t nTimeCreated;

    CPrivacyVNextLegacyCollateralRegistration()
    {
        SetNull();
    }

    void SetNull()
    {
        keyImage = 0;
        fundingTxHash = 0;
        nFundingOutputIndex = 0;
        attestationTxHash = 0;
        hashContext = 0;
        vchCollateralPubKey.clear();
        announceKeyId = 0;
        strAddr.clear();
        strPoolPayout.clear();
        nTimeCreated = 0;
    }

    bool IsValid() const
    {
        return keyImage != 0 && !strAddr.empty() &&
               strPoolPayout.size() <= 128 && !vchCollateralPubKey.empty() &&
               vchCollateralPubKey.size() <= 65;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(keyImage);
        READWRITE(fundingTxHash);
        READWRITE(nFundingOutputIndex);
        READWRITE(attestationTxHash);
        READWRITE(hashContext);
        READWRITE(vchCollateralPubKey);
        READWRITE(announceKeyId);
        READWRITE(strAddr);
        READWRITE(strPoolPayout);
        READWRITE(nTimeCreated);
    )
};

enum PrivacyVNextCollateralKind
{
    IV5_COLLATERAL_LEGACY = 0,
    IV5_COLLATERAL_SHIELDED_CN = 1
};

// Version 2 shielded records bind hashContext to an ICNP capsule digest. Version 1
// (ICNS P2PKH payout) records load but are never eligible for payment.
static const uint8_t IV5_COLLATERAL_RECORD_CAPSULE = 2;

class CPrivacyVNextCollateralRegistration : public CPrivacyVNextLegacyCollateralRegistration
{
public:
    uint8_t nVersion = 1;
    uint8_t nKind = IV5_COLLATERAL_LEGACY;
    uint160 payoutKeyId;

    bool IsCapsule() const
    {
        return nVersion == IV5_COLLATERAL_RECORD_CAPSULE && nKind == IV5_COLLATERAL_SHIELDED_CN;
    }

    bool IsValid() const
    {
        if (IsCapsule())
            return keyImage != 0 && fundingTxHash != 0 && hashContext != 0 && payoutKeyId == 0 &&
                   strAddr.empty() && strPoolPayout.empty() && vchCollateralPubKey.empty();
        if (nVersion != 1) return false;
        if (nKind == IV5_COLLATERAL_LEGACY)
            return CPrivacyVNextLegacyCollateralRegistration::IsValid();
        if (nKind != IV5_COLLATERAL_SHIELDED_CN || keyImage == 0 ||
            fundingTxHash == 0 || !strAddr.empty() || !strPoolPayout.empty() ||
            !vchCollateralPubKey.empty()) return false;
        const unsigned char* bytes = hashContext.begin();
        if (bytes[0] != 'I' || bytes[1] != 'C' || bytes[2] != 'N' || bytes[3] != 'S' ||
            bytes[4] != 1 || bytes[5] != 0) return false;
        for (size_t i = 0; i < 20; ++i)
            if (bytes[6 + i] != payoutKeyId.begin()[i]) return false;
        for (size_t i = 26; i < 32; ++i)
            if (bytes[i] != 0) return false;
        return true;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(*(CPrivacyVNextLegacyCollateralRegistration*)this);
        READWRITE(this->nVersion);
        READWRITE(nKind);
        READWRITE(payoutKeyId);
    )
};

// A CN payout capsule this wallet opens, keyed by its descriptor. x0 and y are re-derived
// from the seed by scanning the template, so nothing secret is stored here.
class CPrivacyVNextCNCapsule
{
public:
    int nVersion;
    uint256 descriptor;
    std::vector<unsigned char> vchCapsule;
    uint32_t nAddressIndex;
    uint256 publicationTxHash;

    CPrivacyVNextCNCapsule() : nVersion(1), descriptor(0), nAddressIndex(0), publicationTxHash(0) {}

    IMPLEMENT_SERIALIZE
    (
        READWRITE(nVersion);
        READWRITE(descriptor);
        READWRITE(vchCapsule);
        READWRITE(nAddressIndex);
        READWRITE(publicationTxHash);
    )
};

// Provenance of a credited CN reward note, keyed by its carrier coinbase txid. The note
// sits at output 0; the capsule ciphertext it copies opens only the template.
class CPrivacyVNextCNReceipt
{
public:
    int nVersion;
    uint256 descriptor;
    uint256 hashCarrier;
    int nHeight;
    uint32_t nCounter;

    CPrivacyVNextCNReceipt() : nVersion(1), descriptor(0), hashCarrier(0), nHeight(-1), nCounter(0) {}

    IMPLEMENT_SERIALIZE
    (
        READWRITE(nVersion);
        READWRITE(descriptor);
        READWRITE(hashCarrier);
        READWRITE(nHeight);
        READWRITE(nCounter);
    )
};

// The transparent side's recovery-phrase chain. Holds no secret (keys derive from the
// shielded seed), only the path and per-chain issue counts. nExternalCount and
// nInternalCount are the NEXT index to issue; a restore raises them by discovery.
class CHDChainRecord
{
public:
    // constexpr, so taking a reference to it does not need an out-of-line definition.
    static constexpr int CURRENT_VERSION = 1;
    int nVersion;
    uint32_t nCoinType;        // the SLIP-0044 slot this chain was derived under
    uint32_t nAccount;         // the BIP-0044 account level, zero today
    uint32_t nExternalCount;   // next receive index
    uint32_t nInternalCount;   // next change index
    int64_t nCreateTime;       // when the phrase was adopted, a rescan floor

    CHDChainRecord()
    {
        SetNull();
    }

    void SetNull()
    {
        nVersion = CURRENT_VERSION;
        nCoinType = 0;
        nAccount = 0;
        nExternalCount = 0;
        nInternalCount = 0;
        nCreateTime = 0;
    }

    bool IsPresent() const { return nCreateTime != 0; }

    IMPLEMENT_SERIALIZE
    (
        CHDChainRecord* pthis = const_cast<CHDChainRecord*>(this);
        READWRITE(pthis->nVersion);
        READWRITE(pthis->nCoinType);
        READWRITE(pthis->nAccount);
        READWRITE(pthis->nExternalCount);
        READWRITE(pthis->nInternalCount);
        READWRITE(pthis->nCreateTime);
    )
};

// IV5 viewing key: per-address view secrets, no spend material. Detects and opens
// incoming notes to issued addresses only; key images (spends) and self-pay outputs
// (change, shields, fee notes) derive from the seed and stay invisible to it.
static const unsigned char PRIVACY_VNEXT_VIEWKEY_VERSION = 1;
static const size_t PRIVACY_VNEXT_VIEWKEY_HEADER_SIZE = 36;   // version, network, genesis, count
static const size_t PRIVACY_VNEXT_VIEWKEY_ENTRY_SIZE = 100;   // index, view secret, spend/view public
static const size_t PRIVACY_VNEXT_VIEWKEY_CHECKSUM_SIZE = 4;

class CPrivacyVNextViewKeyEntry
{
public:
    uint32_t nIndex;
    std::vector<unsigned char> vchViewSecret;
    std::vector<unsigned char> vchSpendPublic;
    std::vector<unsigned char> vchViewPublic;

    CPrivacyVNextViewKeyEntry() : nIndex(0) {}

    bool IsWellFormed() const
    {
        return vchViewSecret.size() == 32 && vchSpendPublic.size() == 32 &&
               vchViewPublic.size() == 32;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(nIndex);
        READWRITE(vchViewSecret);
        READWRITE(vchSpendPublic);
        READWRITE(vchViewPublic);
    )
};

class CPrivacyVNextViewKeyRecord
{
public:
    int nVersion;
    unsigned char nNetwork;
    uint256 hashGenesis;
    std::vector<CPrivacyVNextViewKeyEntry> vEntries;
    int64_t nTimeImported;

    CPrivacyVNextViewKeyRecord() { SetNull(); }

    void SetNull()
    {
        nVersion = PRIVACY_VNEXT_VIEWKEY_VERSION;
        nNetwork = 0;
        hashGenesis = 0;
        vEntries.clear();
        nTimeImported = 0;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(nVersion);
        READWRITE(nNetwork);
        READWRITE(hashGenesis);
        READWRITE(vEntries);
        READWRITE(nTimeImported);
    )
};

// An incoming note seen through a viewing key. Carries no spend secret and no key
// image, so it can never be spent or marked spent; kept apart from owned notes.
class CPrivacyVNextWatchNote
{
public:
    uint256 txhash;
    uint32_t nOutputIndex;
    int nHeight;
    uint64_t nAmount;
    uint32_t nKeyIndex;
    uint256 viewKeyId;
    std::vector<unsigned char> vchOwner;
    std::vector<unsigned char> vchCommitment;
    std::vector<unsigned char> vchSpendPublic;
    std::vector<unsigned char> vchViewPublic;

    CPrivacyVNextWatchNote()
        : txhash(0), nOutputIndex(0), nHeight(0), nAmount(0), nKeyIndex(0), viewKeyId(0) {}

    bool IsWellFormed() const
    {
        return vchOwner.size() == 32 && vchCommitment.size() == 32 &&
               vchSpendPublic.size() == 32 && vchViewPublic.size() == 32;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(txhash);
        READWRITE(nOutputIndex);
        READWRITE(nHeight);
        READWRITE(nAmount);
        READWRITE(nKeyIndex);
        READWRITE(viewKeyId);
        READWRITE(vchOwner);
        READWRITE(vchCommitment);
        READWRITE(vchSpendPublic);
        READWRITE(vchViewPublic);
    )
};

class CPrivacyVNextSeedRecord
{
public:
    uint32_t nGeneration;
    std::vector<unsigned char> vchCryptedSeed;
    uint256 hashSeedCommitment;
    uint32_t nNextAddressIndex;

    CPrivacyVNextSeedRecord()
    {
        SetNull();
    }

    void SetNull()
    {
        nGeneration = 0;
        vchCryptedSeed.clear();
        hashSeedCommitment = 0;
        nNextAddressIndex = 0;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(nGeneration);
        nSerSize += ::SerReadWriteLimitedVector(
            s, vchCryptedSeed,
            PRIVACY_VNEXT_WALLET_SEED_CIPHERTEXT_SIZE,
            nType, nVersion, ser_action);
        READWRITE(hashSeedCommitment);
        READWRITE(nNextAddressIndex);
    )
};

#endif // INN_PRIVACY_VNEXT_WALLET_H
