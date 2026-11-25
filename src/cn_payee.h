#ifndef INNOVA_CN_PAYEE_H
#define INNOVA_CN_PAYEE_H

#include "main.h"
#include "dag.h"

#include <memory>

struct CCNRegistration
{
    uint8_t version = 2;
    COutPoint collateral;
    CPubKey pubkey;
    uint256 inputsHash;
    uint64_t sequence = 0;
    std::vector<unsigned char> signature;
    IMPLEMENT_SERIALIZE(READWRITE(version); READWRITE(collateral); READWRITE(pubkey); READWRITE(inputsHash); READWRITE(sequence); READWRITE(signature);)
};

enum CNRegistrationDecode { CN_REG_NONE, CN_REG_INVALID, CN_REG_VALID };
uint256 CNRegistrationHash(const CCNRegistration& registration);
uint256 CNRegistrationInputsHash(const CTransaction& tx);
CScript CNRegistrationScript(const CCNRegistration& registration);
CNRegistrationDecode DecodeCNRegistration(const CScript& script, CCNRegistration& registration);
bool VerifyCNRegistration(const CCNRegistration& registration, const CScript& collateralScript,
                          const CTransaction& tx);

struct CCNPayeeCoin
{
    int height = -1;
    CScript script;
    int registrationHeight = -1;
    CPubKey pubkey;
    uint64_t sequence = 0;
    IMPLEMENT_SERIALIZE(READWRITE(height); READWRITE(script); READWRITE(registrationHeight); READWRITE(pubkey); READWRITE(sequence);)
    bool operator==(const CCNPayeeCoin& other) const
    {
        return height == other.height && script == other.script &&
               registrationHeight == other.registrationHeight && pubkey == other.pubkey &&
               sequence == other.sequence;
    }
};

typedef std::map<COutPoint, CCNPayeeCoin> CNPayeeCoins;

// ICNP payout capsule: an encrypted IV5 receiving template, fixed 345 bytes.
static const size_t CN_PAYOUT_CAPSULE_BYTES = 345;
static const size_t CN_PAYOUT_CAPSULE_SCRIPT_BYTES = 349;
static const size_t CN_PAYOUT_CIPHERTEXT_BYTES = 177;
static const uint8_t CN_PAYOUT_CAPSULE_VERSION = 1;
static const uint8_t CN_PAYOUT_KIND_ATTESTED = 0;
static const uint8_t CN_PAYOUT_KIND_VISIBLE = 1;
// A publication authorizes an attestation for this many blocks after its carrier.
static const int CN_PAYOUT_PUBLICATION_LIFETIME = 2000;
static_assert(CN_PAYOUT_PUBLICATION_LIFETIME > 2 * CN_PAYEE_MIN_DEPTH,
              "a publication must outlive the wallet's confirmation wait");

struct CCNPayoutCapsule
{
    uint8_t nNetwork;
    uint8_t nAddressType;
    uint8_t nKind;
    uint256 id;
    uint256 nonce;
    PrivacyVNextDigest owner;
    PrivacyVNextDigest noteEphemeral;
    PrivacyVNextDigest tweakEphemeral;
    std::vector<unsigned char> vchCiphertext;

    CCNPayoutCapsule() : nNetwork(0), nAddressType(0), nKind(0)
    {
        owner.fill(0);
        noteEphemeral.fill(0);
        tweakEphemeral.fill(0);
    }
    std::vector<unsigned char> Encode() const;
};

enum CNPayoutDecode { CN_PAYOUT_NONE, CN_PAYOUT_INVALID, CN_PAYOUT_VALID, CN_PAYOUT_LOCAL_FAILURE };
CScript CNPayoutCapsuleScript(const std::vector<unsigned char>& capsule);
// Exact framing only: a single minimal push of 345 bytes after OP_RETURN.
CNPayoutDecode ReadCNPayoutCapsuleScript(const CScript& script, std::vector<unsigned char>& capsule);
// Every field rule; points are checked by the IV5 library.
CNPayoutDecode DecodeCNPayoutCapsule(const std::vector<unsigned char>& bytes, CCNPayoutCapsule& capsule);
uint256 CNPayoutDescriptor(const std::vector<unsigned char>& capsule);
uint256 CNPayoutTemplateContext(const CCNPayoutCapsule& capsule);
uint256 CNPayoutVisibleId(const COutPoint& collateral);

struct CCNPayoutPublication
{
    int height = -1;
    uint256 txid;
    std::vector<unsigned char> capsule;
    IMPLEMENT_SERIALIZE(READWRITE(height); READWRITE(txid); READWRITE(capsule);)
    bool operator==(const CCNPayoutPublication& other) const
    {
        return height == other.height && txid == other.txid && capsule == other.capsule;
    }
};
typedef std::map<uint256, CCNPayoutPublication> CNPayoutPublications;

// Keyed by collateral key image; the capsule is the authorized destination.
struct CCNShieldedPayee
{
    int height = -1;
    uint256 descriptor;
    std::vector<unsigned char> capsule;
    IMPLEMENT_SERIALIZE(READWRITE(height); READWRITE(descriptor); READWRITE(capsule);)
    bool operator==(const CCNShieldedPayee& other) const
    {
        return height == other.height && descriptor == other.descriptor && capsule == other.capsule;
    }
};
typedef std::map<uint256, CCNShieldedPayee> CNShieldedPayees;

struct CCNPayeeState
{
    uint256 hashTip;
    CNPayeeCoins coins;
    CNShieldedPayees shielded;
    CNPayoutPublications publications;
    IMPLEMENT_SERIALIZE(READWRITE(hashTip); READWRITE(coins); READWRITE(shielded); READWRITE(publications);)
};

// A negative height restores an absent entry.
struct CCNPayeeUndo
{
    CNPayeeCoins previous;
    CNShieldedPayees previousShielded;
    CNPayoutPublications previousPublications;
    IMPLEMENT_SERIALIZE(READWRITE(previous); READWRITE(previousShielded); READWRITE(previousPublications);)
};

// ICNS v1 (P2PKH payout context). Recognized only to report it ineligible; it never
// registers a CN.
uint256 CNShieldedRegistrationContext(const CKeyID& key);
bool DecodeCNShieldedRegistrationContext(const uint256& context, CKeyID& key);

// Signed context of a capsule-payout attestation: the descriptor with a tag in bytes 0..3.
uint256 CNPayoutAttestationContext(const uint256& descriptor);
bool IsCNPayoutAttestationContext(const uint256& context);
// The single live publication a tagged context names at nHeight, or NULL; pfKnown is set
// when any indexed publication matches.
const CCNPayoutPublication* FindCNPayoutPublicationByContext(const CCNPayeeState& state,
                                                             const uint256& context, int nHeight,
                                                             bool* pfKnown, uint256* pDescriptor,
                                                             int* pnLive = NULL);
// A publication usable by an attestation carried at nHeight, or NULL.
const CCNPayoutPublication* FindCNPayoutPublication(const CCNPayeeState& state,
                                                    const uint256& descriptor, int nHeight);
// From F a tagged context must name a capsule indexed live before nHeight that binds its
// own attested key image; untagged contexts are ordinary attestations.
bool CheckCNPayoutAttestation(const CCNPayeeState& state, const PrivacyVNextStateEffects& effects,
                              int nHeight, bool& fLocalFailure, std::string& error);
// The same check on a transaction's own payload.
bool CheckCNPayoutAttestationTx(const CCNPayeeState& state, const CTransaction& tx, int nHeight,
                                std::string& error, bool* pfLocalFailure = NULL);
// Policy: whether a capsule publication for this tagged context is still in the mempool, so an
// attestation naming it must wait. Caller holds mempool.cs.
bool IsCNPayoutPublicationPooled(const uint256& context);
// Pool treatment of an attestation tx at nHeight: OK, WAIT (its publication is still
// pooled), REFUSE (invalid), LOCAL (local failure). Takes mempool.cs only for the pooled test.
enum CNPayoutAttestationPoolAction
{
    CN_ATTEST_POOL_OK,
    CN_ATTEST_POOL_WAIT,
    CN_ATTEST_POOL_REFUSE,
    CN_ATTEST_POOL_LOCAL,
};
CNPayoutAttestationPoolAction ClassifyCNPayoutAttestation(const CCNPayeeState& state,
                                                          const PrivacyVNextStateEffects& effects,
                                                          int nHeight, std::string& error);
CNPayoutAttestationPoolAction ClassifyCNPayoutAttestationTx(const CCNPayeeState& state,
                                                            const CTransaction& tx, int nHeight,
                                                            std::string& error);
// A descriptor already indexed live at nHeight never waits.
bool IsCNPayoutAttestationAwaitingPublication(const PrivacyVNextStateEffects& effects,
                                              const CCNPayeeState& state, int nHeight);
// Whether an output-only IV5 transaction is a canonical capsule publication.
bool IsCNPayoutPublicationShape(const CTransaction& tx, std::vector<unsigned char>* pCapsule = NULL);

bool CheckCNRegistrationTx(const CCNPayeeState& state, const CTransaction& tx);
// False only for a payload that cannot be decoded or a local IV5 failure.
bool ApplyCNPayeeShieldedEffects(CCNPayeeState& state, const PrivacyVNextStateEffects& effects,
                                 int nHeight, CCNPayeeUndo* undo = NULL);
bool ApplyCNPayeeTx(CCNPayeeState& state, const CTransaction& tx, int nHeight,
                    CCNPayeeUndo* undo = NULL);
// Expires unregistered publications once a block's transactions are applied.
void FinishCNPayeeBlock(CCNPayeeState& state, int nHeight, CCNPayeeUndo* undo = NULL);
static const int CN_PAYEE_SEED_LAG = 80;
static_assert(CN_PAYEE_SEED_LAG >= DAG_MERGE_DEPTH && CN_PAYEE_SEED_LAG < CN_PAYEE_MIN_DEPTH,
              "CN payee seed must lag merges and precede eligibility");
uint256 GetCNPayeeSeed(const CBlockIndex* parent);
enum CNPayeeKind { CN_PAYEE_ABSENT, CN_PAYEE_TRANSPARENT, CN_PAYEE_CAPSULE };
struct CCNPayeeSelection
{
    CNPayeeKind kind = CN_PAYEE_ABSENT;
    CScript script;
    uint8_t nCNKind = 0;
    uint256 id;
    uint256 descriptor;
    std::vector<unsigned char> capsule;
};
bool SelectCNPayee(const CCNPayeeState& state, int nParentHeight, const uint256& seed,
                   CCNPayeeSelection& winner);
// Script view of the winner: empty for a capsule winner, whose key image is reported.
inline bool SelectCNPayee(const CCNPayeeState& state, int nParentHeight, const uint256& seed,
                          CScript& payee, uint256* pShieldedKeyImage = NULL)
{
    CCNPayeeSelection winner;
    const bool found = SelectCNPayee(state, nParentHeight, seed, winner);
    payee = winner.script;
    if (pShieldedKeyImage) *pShieldedKeyImage = winner.kind == CN_PAYEE_CAPSULE ? winner.id : uint256(0);
    return found;
}
// nMaxReplay bounds the blocks replayed from the nearest cached state; -1 is unbounded.
static const int CN_PAYEE_MEMPOOL_MAX_REPLAY = 100;
bool LoadCNPayeeState(CTxDB& txdb, const CBlockIndex* parent, CCNPayeeState& state,
                      int nMaxReplay = -1);
// Tests only.
void ResetCNPayeeStateCache();
// Mempool checks: the bounded-replay state at tip, shared until the tip changes; NULL if unavailable.
std::shared_ptr<const CCNPayeeState> GetMempoolCNPayeeState(CTxDB& txdb, const CBlockIndex* tip);
// State at an ancestor of tip within nMaxUndo blocks, from tip's state and stored undo.
bool LoadCNPayeeStateBelowTip(CTxDB& txdb, const CBlockIndex* tip, const CBlockIndex* parent,
                              CCNPayeeState& state, int nMaxUndo);
bool UndoCNPayeeState(CTxDB& txdb, const CBlockIndex* index);
bool ValidateCNPayeeReplayRecords(CTxDB& txdb, const CBlockIndex* parent, std::string& error);
// Register as soon as this network has a configured fork.
enum CNRegistrationPolicy { CN_REGISTRATION_UNUSED, CN_REGISTRATION_REQUIRED };
inline CNRegistrationPolicy GetCNRegistrationPolicy()
{
    if (FORK_HEIGHT_CN_PAYEE == PRIVACY_VNEXT_HEIGHT_UNSET) return CN_REGISTRATION_UNUSED;
    return CN_REGISTRATION_REQUIRED;
}

// Re-attempts configured and queued CN registrations until confirmed.
void RetryCNRegistrations();

bool CheckCNPayeePayment(int nHeight, const CTransaction& reward, const CScript& payee,
                         int64_t nPayment, const std::vector<CTxOut>& reserved);

// Capsule reward output. s and r are public; the copied ciphertext still opens only
// the registration template under its own context Q, never this output.
struct CCNPayoutOutput
{
    uint32_t nCounter;
    uint64_t nAmount;
    PrivacyVNextDigest s;
    PrivacyVNextDigest r;
    PrivacyVNextDigest owner;
    PrivacyVNextDigest commitment;
    PrivacyVNextDigest noteEphemeral;
    PrivacyVNextDigest tweakEphemeral;
    std::vector<unsigned char> vchRecipientCiphertext;
    std::vector<unsigned char> vchOutgoingCiphertext;

    CCNPayoutOutput() : nCounter(0), nAmount(0)
    {
        s.fill(0); r.fill(0); owner.fill(0); commitment.fill(0);
        noteEphemeral.fill(0); tweakEphemeral.fill(0);
    }
};
uint256 CNPayoutRewardContext(const uint256& hashParent, int nHeight, uint8_t nKind,
                              const uint256& id, const uint256& descriptor, const uint256& binding);
// fLocalFailure marks an IV5 library failure; otherwise false means no counter works.
bool DeriveCNPayoutOutput(const CCNPayoutCapsule& capsule, const uint256& descriptor,
                          const uint256& hashParent, int nHeight, const uint256& binding,
                          int64_t nAmount, CCNPayoutOutput& out, bool& fLocalFailure,
                          std::string& error);

// One output of a verified op-0 mask-3 prefix, as it is framed.
struct CPrivacyVNextOutputRecord
{
    PrivacyVNextDigest owner;
    PrivacyVNextDigest commitment;
    PrivacyVNextDigest noteEphemeral;
    PrivacyVNextDigest tweakEphemeral;
    std::vector<unsigned char> vchRecipientCiphertext;
    std::vector<unsigned char> vchOutgoingCiphertext;
    uint64_t nAmount;
    PrivacyVNextDigest mask;

    CPrivacyVNextOutputRecord() : nAmount(0)
    {
        owner.fill(0); commitment.fill(0); noteEphemeral.fill(0);
        tweakEphemeral.fill(0); mask.fill(0);
    }
};
// Bounded projection of an already verified schema-1 op-0 mask-3 output-only prefix.
bool ProjectPrivacyVNextCoinbasePrefix(const std::vector<unsigned char>& payload,
                                       std::vector<CPrivacyVNextOutputRecord>& outputs);

// The capsule leg of a coinbase. A positive payment needs output 0 to equal the
// derived output and an optional output 1 to claim every IV5 fee.
bool CheckCNCapsulePayment(const CTransaction& coinbase, const PrivacyVNextStateEffects& effects,
                           const CCNPayeeSelection& winner, const uint256& hashParent,
                           int nHeight, int64_t nPayment, int64_t nIV5FeeSum,
                           bool& fLocalFailure, std::string& error);

// Exact serialized payload length of a coinbase payout with one or two outputs.
size_t CNCoinbasePayloadSize(size_t nOutputs);
struct PrivacyVNextNewOutput;
// Builds the coinbase payload against its final transparent side. The fee output is
// optional; the CN output needs no wallet.
bool BuildCNCoinbasePayload(const CTransaction& coinbase, const CBlockIndex* pindexPrev,
                            const CCNPayeeSelection& winner, int64_t nPayment,
                            int64_t nFee, const PrivacyVNextNewOutput* pFeeRecipient,
                            const PrivacyVNextDigest* pFeeOutgoing,
                            std::vector<unsigned char>& payload, std::string& error);

#endif
