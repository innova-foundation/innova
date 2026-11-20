#ifndef INNOVA_CN_PAYEE_H
#define INNOVA_CN_PAYEE_H

#include "main.h"
#include "dag.h"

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
struct CCNShieldedPayee
{
    int height = -1;
    CScript script;
    IMPLEMENT_SERIALIZE(READWRITE(height); READWRITE(script);)
    bool operator==(const CCNShieldedPayee& other) const
    {
        return height == other.height && script == other.script;
    }
};
typedef std::map<uint256, CCNShieldedPayee> CNShieldedPayees;
// ICNS v1: magic, version, P2PKH type, key ID, six zero bytes.
uint256 CNShieldedRegistrationContext(const CKeyID& key);
bool DecodeCNShieldedRegistrationContext(const uint256& context, CKeyID& key);

struct CCNPayeeState
{
    uint256 hashTip;
    CNPayeeCoins coins;
    CNShieldedPayees shielded;
    IMPLEMENT_SERIALIZE(READWRITE(hashTip); READWRITE(coins); READWRITE(shielded);)
};

// A negative height restores an absent output.
struct CCNPayeeUndo
{
    CNPayeeCoins previous;
    CNShieldedPayees previousShielded;
    IMPLEMENT_SERIALIZE(READWRITE(previous); READWRITE(previousShielded);)
};

bool CheckCNRegistrationTx(const CCNPayeeState& state, const CTransaction& tx);
struct PrivacyVNextStateEffects;
void ApplyCNPayeeShieldedEffects(CCNPayeeState& state, const PrivacyVNextStateEffects& effects,
                                 int nHeight, CCNPayeeUndo* undo = NULL);
bool ApplyCNPayeeTx(CCNPayeeState& state, const CTransaction& tx, int nHeight,
                    CCNPayeeUndo* undo = NULL);
static const int CN_PAYEE_SEED_LAG = 80;
static_assert(CN_PAYEE_SEED_LAG >= DAG_MERGE_DEPTH && CN_PAYEE_SEED_LAG < CN_PAYEE_MIN_DEPTH,
              "CN payee seed must lag merges and precede eligibility");
uint256 GetCNPayeeSeed(const CBlockIndex* parent);
bool SelectCNPayee(const CCNPayeeState& state, int nParentHeight, const uint256& seed,
                    CScript& payee,
                    uint256* pShieldedKeyImage = NULL);
// nMaxReplay bounds the blocks replayed from the nearest cached state; -1 is unbounded.
static const int CN_PAYEE_MEMPOOL_MAX_REPLAY = 100;
bool LoadCNPayeeState(CTxDB& txdb, const CBlockIndex* parent, CCNPayeeState& state,
                      int nMaxReplay = -1);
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

#endif
