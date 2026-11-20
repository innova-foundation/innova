// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file license.txt or http://www.opensource.org/licenses/mit-license.php.

#ifndef INN_NULLSTAKE_H
#define INN_NULLSTAKE_H

#include "uint256.h"
#include "serialize.h"
#include "zkproof.h"
#include "curvetree.h"
#include "shielded.h"
#include "bulletproof_ac.h"

#include <string>
#include <vector>
#include <stdint.h>

static const size_t NULLSTAKE_PROOF_MAX_SIZE = 8192;  // DoS protection


class CNullStakeKernelProof
{
public:
    std::vector<unsigned char> vchProof;    // ZK proof blob (Sigma protocol)

    uint64_t nStakeModifier;                // Stake modifier from chain
    unsigned int nBlockTimeFrom;            // Block time of stake input's block
    unsigned int nTxPrevOffset;             // Offset of stake input tx in its block
    unsigned int nTxTimePrev;               // Time of stake input tx
    unsigned int nVoutN;                    // Output index in stake input tx
    unsigned int nTimeTx;                   // Staking timestamp

    CPedersenCommitment weightedCommitment;

    CNullStakeKernelProof()
    {
        nStakeModifier = 0;
        nBlockTimeFrom = 0;
        nTxPrevOffset = 0;
        nTxTimePrev = 0;
        nVoutN = 0;
        nTimeTx = 0;
    }

    IMPLEMENT_SERIALIZE
    (
        CNullStakeKernelProof* pthis = const_cast<CNullStakeKernelProof*>(this);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchProof,
                                                 NULLSTAKE_PROOF_MAX_SIZE,
                                                 nType, nVersion, ser_action);
        READWRITE(nStakeModifier);
        READWRITE(nBlockTimeFrom);
        READWRITE(nTxPrevOffset);
        READWRITE(nTxTimePrev);
        READWRITE(nVoutN);
        READWRITE(nTimeTx);
        READWRITE(weightedCommitment);
    )

    bool IsNull() const { return vchProof.empty(); }
    size_t GetSize() const { return vchProof.size(); }
};


class CShieldedCoinstake
{
public:
    CShieldedSpendDescription stakeInput;      // Shielded spend of stake UTXO (with FCMP proof)
    CShieldedOutputDescription stakeReturn;    // Return stake to self (shielded)
    CShieldedOutputDescription stakeReward;    // Stake reward output (shielded)
    CNullStakeKernelProof kernelProof;          // ZK proof of kernel satisfaction
    uint256 curveTreeRoot;                     // FCMP root at proof creation time

    IMPLEMENT_SERIALIZE
    (
        READWRITE(stakeInput);
        READWRITE(stakeReturn);
        READWRITE(stakeReward);
        READWRITE(kernelProof);
        READWRITE(curveTreeRoot);
    )

    bool IsNull() const { return kernelProof.IsNull(); }
};


uint256 PedersenKernelHash(uint64_t nStakeModifier,
                            unsigned int nBlockTimeFrom,
                            unsigned int nTxPrevOffset,
                            unsigned int nTxTimePrev,
                            unsigned int nVoutN,
                            unsigned int nTimeTx);


bool CreateNullStakeKernelProof(int64_t nValue,
                                const std::vector<unsigned char>& vchBlind,
                                const CPedersenCommitment& cv,
                                unsigned int nBits,
                                int64_t nWeight,
                                uint64_t nStakeModifier,
                                unsigned int nBlockTimeFrom,
                                unsigned int nTxPrevOffset,
                                unsigned int nTxTimePrev,
                                unsigned int nVoutN,
                                unsigned int nTimeTx,
                                CNullStakeKernelProof& proofOut);

bool VerifyNullStakeKernelProof(const CNullStakeKernelProof& proof,
                                const CPedersenCommitment& cv,
                                unsigned int nBits,
                                int64_t nWeight);

bool CheckShieldedStakeKernelHash(unsigned int nBits,
                                   uint64_t nStakeModifier,
                                   unsigned int nBlockTimeFrom,
                                   unsigned int nTxPrevOffset,
                                   unsigned int nTxTimePrev,
                                   unsigned int nVoutN,
                                   unsigned int nTimeTx,
                                   int64_t nValue,
                                   int64_t nWeight);


static const size_t NULLSTAKE_V2_PROOF_MAX_SIZE = 4096;  // DoS protection

class CNullStakeKernelProofV2
{
public:
    CBulletproofACProof acProof;

    CPedersenCommitment valueCommitment;

    std::vector<unsigned char> vchLinkProof;

    uint64_t nStakeModifier;
    unsigned int nBlockTimeFrom;
    unsigned int nTxPrevOffset;
    unsigned int nTxTimePrev;
    unsigned int nVoutN;
    unsigned int nTimeTx;

    CNullStakeKernelProofV2()
    {
        nStakeModifier = 0;
        nBlockTimeFrom = 0;
        nTxPrevOffset = 0;
        nTxTimePrev = 0;
        nVoutN = 0;
        nTimeTx = 0;
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(acProof);
        READWRITE(valueCommitment);
        CNullStakeKernelProofV2* pthis = const_cast<CNullStakeKernelProofV2*>(this);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchLinkProof, 65,
                                                 nType, nVersion, ser_action);
        READWRITE(nStakeModifier);
        READWRITE(nBlockTimeFrom);
        READWRITE(nTxPrevOffset);
        READWRITE(nTxTimePrev);
        READWRITE(nVoutN);
        READWRITE(nTimeTx);
    )

    bool IsNull() const { return acProof.IsNull(); }
};


bool CreateNullStakeKernelProofV2(int64_t nValue,
                                  const std::vector<unsigned char>& vchBlind,
                                  const CPedersenCommitment& cv,
                                  unsigned int nBits,
                                  uint64_t nStakeModifier,
                                  unsigned int nBlockTimeFrom,
                                  unsigned int nTxPrevOffset,
                                  unsigned int nTxTimePrev,
                                  unsigned int nVoutN,
                                  unsigned int nTimeTx,
                                  CNullStakeKernelProofV2& proofOut);

bool VerifyNullStakeKernelProofV2(const CNullStakeKernelProofV2& proof,
                                  const CPedersenCommitment& cv,
                                  unsigned int nBits,
                                  int nEvalHeight);

bool CheckShieldedStakeKernelHashV2(unsigned int nBits,
                                     uint64_t nStakeModifier,
                                     unsigned int nBlockTimeFrom,
                                     unsigned int nTxPrevOffset,
                                     unsigned int nTxTimePrev,
                                     unsigned int nVoutN,
                                     unsigned int nTimeTx,
                                     int64_t nValue,
                                     int64_t nWeight);


static const size_t NULLSTAKE_V3_PROOF_MAX_SIZE = 4096;  // DoS protection
// Retired threshold encodings are retained solely for stored-data compatibility.
static const unsigned int RETIRED_NULLSTAKE_MAX_MEMBERS = 32;
static const unsigned int RETIRED_NULLSTAKE_MAX_SIGNERS = 32;
static const unsigned int RETIRED_NULLSTAKE_HIDDEN_AUTH_VERSION = 1;

// Reserved authorization tags in stored threshold envelopes.
static const unsigned int RETIRED_NULLSTAKE_AUTH_PUBLIC = 0;
static const unsigned int RETIRED_NULLSTAKE_AUTH_HIDDEN = 1;
// Allocation cap for the compatibility decoder.
static const size_t RETIRED_NULLSTAKE_MAX_AUTH_SIZE = 96 * 1024;

class CRetiredNullStakeRingSlot
{
public:
    std::vector<unsigned char> vchTag;  // stored compressed tag
    std::vector<uint256> vChallenges;
    std::vector<uint256> vResponses;

    IMPLEMENT_SERIALIZE
    (
        CRetiredNullStakeRingSlot* pthis =
            const_cast<CRetiredNullStakeRingSlot*>(this);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchTag, 33,
                                                 nType, nVersion, ser_action);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vChallenges,
                                                 RETIRED_NULLSTAKE_MAX_MEMBERS,
                                                 nType, nVersion, ser_action);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vResponses,
                                                 RETIRED_NULLSTAKE_MAX_MEMBERS,
                                                 nType, nVersion, ser_action);
    )
};

// Stored hidden-authorization envelope; no prover or verifier remains.
class CRetiredNullStakeHiddenAuth
{
public:
    unsigned int nVersion;
    unsigned int nAuthType;
    std::vector<unsigned char> vchTagBaseNonce;
    std::vector<CRetiredNullStakeRingSlot> vRingSlotProofs;
    std::vector<unsigned char> vchResearchProof;

    CRetiredNullStakeHiddenAuth()
    {
        nVersion = RETIRED_NULLSTAKE_HIDDEN_AUTH_VERSION;
        nAuthType = 0;
    }

    IMPLEMENT_SERIALIZE
    (
        CRetiredNullStakeHiddenAuth* pthis =
            const_cast<CRetiredNullStakeHiddenAuth*>(this);
        READWRITE(nVersion);
        READWRITE(nAuthType);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchTagBaseNonce, 32,
                                                 nType, nVersion, ser_action);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vRingSlotProofs,
                                                 RETIRED_NULLSTAKE_MAX_SIGNERS,
                                                 nType, nVersion, ser_action);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchResearchProof,
                                                 RETIRED_NULLSTAKE_MAX_AUTH_SIZE,
                                                 nType, nVersion, ser_action);
    )

    bool IsNull() const { return vRingSlotProofs.empty() && vchResearchProof.empty(); }
};

class CNullStakeKernelProofV3
{
public:
    CBulletproofACProof acProof;

    CPedersenCommitment valueCommitment;

    std::vector<unsigned char> vchLinkProof;

    uint64_t nStakeModifier;
    unsigned int nBlockTimeFrom;
    unsigned int nTxPrevOffset;
    unsigned int nTxTimePrev;
    unsigned int nVoutN;
    unsigned int nTimeTx;

    uint256 delegationHash;

    std::vector<unsigned char> vchPkStake;  // 33 bytes compressed
    std::vector<unsigned char> vchPkOwner;  // 33 bytes compressed

    // Compatibility fields: nonzero thresholds are permanently invalid.
    unsigned int nThresholdM;
    // Reserved tag; absent from the single-key wire encoding.
    unsigned int nAuthMode;
    std::vector<std::vector<unsigned char> > vStakerSet;
    std::vector<std::vector<unsigned char> > vSignerPubKeys;
    std::vector<std::vector<unsigned char> > vSignerRPoints;
    std::vector<unsigned char> vchAggregatedSScalar;
    CRetiredNullStakeHiddenAuth hiddenAuth;

    CNullStakeKernelProofV3()
    {
        nStakeModifier = 0;
        nBlockTimeFrom = 0;
        nTxPrevOffset = 0;
        nTxTimePrev = 0;
        nVoutN = 0;
        nTimeTx = 0;
        nThresholdM = 0;
        nAuthMode = RETIRED_NULLSTAKE_AUTH_PUBLIC;
    }

    IMPLEMENT_SERIALIZE
    (
        CNullStakeKernelProofV3* pthis = const_cast<CNullStakeKernelProofV3*>(this);
        if (fRead)
            *pthis = CNullStakeKernelProofV3();
        READWRITE(acProof);
        READWRITE(valueCommitment);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchLinkProof, 65,
                                                 nType, nVersion, ser_action);
        READWRITE(nStakeModifier);
        READWRITE(nBlockTimeFrom);
        READWRITE(nTxPrevOffset);
        READWRITE(nTxTimePrev);
        READWRITE(nVoutN);
        READWRITE(nTimeTx);
        READWRITE(delegationHash);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchPkStake, 33,
                                                 nType, nVersion, ser_action);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchPkOwner, 33,
                                                 nType, nVersion, ser_action);
        READWRITE(nThresholdM);
        if (fRead && nThresholdM > RETIRED_NULLSTAKE_MAX_MEMBERS)
            throw std::ios_base::failure("retired NullStake threshold too large");
        // Preserve the retired extension exactly when reading or hashing stored data.
        if (nThresholdM > 0)
        {
            READWRITE(nAuthMode);
            if (fRead && nAuthMode != RETIRED_NULLSTAKE_AUTH_PUBLIC &&
                nAuthMode != RETIRED_NULLSTAKE_AUTH_HIDDEN)
                throw std::ios_base::failure("invalid retired NullStake auth mode");
            nSerSize += ::SerReadWriteLimitedByteVectors(s, pthis->vStakerSet,
                                                          RETIRED_NULLSTAKE_MAX_MEMBERS,
                                                          33, nType, nVersion,
                                                          ser_action);
            if (nAuthMode == RETIRED_NULLSTAKE_AUTH_HIDDEN)
            {
                READWRITE(hiddenAuth);
            }
            else
            {
                nSerSize += ::SerReadWriteLimitedByteVectors(s, pthis->vSignerPubKeys,
                                                              RETIRED_NULLSTAKE_MAX_SIGNERS,
                                                              33, nType, nVersion,
                                                              ser_action);
                nSerSize += ::SerReadWriteLimitedByteVectors(s, pthis->vSignerRPoints,
                                                              RETIRED_NULLSTAKE_MAX_SIGNERS,
                                                              33, nType, nVersion,
                                                              ser_action);
                nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchAggregatedSScalar,
                                                         32, nType, nVersion,
                                                         ser_action);
            }
        }
    )

    bool IsNull() const { return acProof.IsNull(); }
};


// Stored version-2007 authorization fields; no reclaim path remains.
class CRetiredNullStakeReclaimAuth
{
public:
    uint256 delegationHash;
    std::vector<std::vector<unsigned char> > vStakerSet;   // full N-member set (sorted, dedup)
    unsigned int nThresholdM;
    std::vector<unsigned char> vchPkOwner;

    CRetiredNullStakeReclaimAuth() { nThresholdM = 0; }

    IMPLEMENT_SERIALIZE
    (
        CRetiredNullStakeReclaimAuth* pthis = const_cast<CRetiredNullStakeReclaimAuth*>(this);
        READWRITE(delegationHash);
        nSerSize += ::SerReadWriteLimitedByteVectors(s, pthis->vStakerSet,
                                                      RETIRED_NULLSTAKE_MAX_MEMBERS,
                                                      33, nType, nVersion,
                                                      ser_action);
        READWRITE(nThresholdM);
        nSerSize += ::SerReadWriteLimitedVector(s, pthis->vchPkOwner, 33,
                                                 nType, nVersion, ser_action);
    )

};


bool CreateNullStakeKernelProofV3(int64_t nValue,
                                  const std::vector<unsigned char>& vchBlind,
                                  const CPedersenCommitment& cv,
                                  unsigned int nBits,
                                  uint64_t nStakeModifier,
                                  unsigned int nBlockTimeFrom,
                                  unsigned int nTxPrevOffset,
                                  unsigned int nTxTimePrev,
                                  unsigned int nVoutN,
                                  unsigned int nTimeTx,
                                  const uint256& skStake,
                                  const std::vector<unsigned char>& vchPkOwner,
                                  const uint256& delegationHash,
                                  CNullStakeKernelProofV3& proofOut);

bool VerifyNullStakeKernelProofV3(const CNullStakeKernelProofV3& proof,
                                  const CPedersenCommitment& cv,
                                  unsigned int nBits,
                                  int nEvalHeight);

bool CheckShieldedStakeKernelHashV3(unsigned int nBits,
                                     uint64_t nStakeModifier,
                                     unsigned int nBlockTimeFrom,
                                     unsigned int nTxPrevOffset,
                                     unsigned int nTxTimePrev,
                                     unsigned int nVoutN,
                                     unsigned int nTimeTx,
                                     int64_t nValue,
                                     int64_t nWeight);


#endif // INN_NULLSTAKE_H
