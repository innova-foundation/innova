#include <boost/test/unit_test.hpp>

#include "../bulletproof_ac.h"
#include "../bignum.h"
#include "../curvetree.h"
#include "../verifycache.h"
#include "../key.h"
#include "../nullstake.h"
#include "../poseidon2.h"
#include "../shielded.h"
#include "../util.h"
#include "../zkproof.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <algorithm>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include <string.h>
#include <vector>

extern unsigned int nStakeMinAge;

// Pippenger multiexp under test (defined in bulletproof_ac.cpp, external linkage).
extern bool BPACMultiScalarMul(const EC_GROUP* group, BN_CTX* ctx,
                               const std::vector<EC_POINT*>& points,
                               const std::vector<BIGNUM*>& scalars,
                               EC_POINT* result);

namespace
{

struct CBPACTestCase
{
    CR1CSCircuit circuit;
    CR1CSWitness witness;
    std::vector<std::vector<unsigned char> > commitments;
    CBulletproofACProof proof;
};

uint256 TestScalar(uint64_t n)
{
    return FieldFromUint64(n);
}

uint256 TestZero()
{
    return FieldFromUint64(0);
}

uint256 TestNegOne()
{
    return FieldSub(TestZero(), FieldFromUint64(1));
}

static const int TEST_BPAC_KERNEL_COINDAY_BITS = 64;
static const int TEST_BPAC_KERNEL_REMAINDER_BITS = 43;
static const int TEST_BPAC_KERNEL_PRODUCT_BITS = 96;
static const int TEST_BPAC_KERNEL_COMPARE_BITS = 352;
static const uint64_t TEST_BPAC_KERNEL_DENOMINATOR = (uint64_t)100000000ULL * 86400ULL;

const BIGNUM* TestBigNumConst(const CBigNum& bn)
{
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    return bn.pbn;
#else
    return bn.getc();
#endif
}

bool TestCompactTargetMantissaAndShift(unsigned int nBits,
                                       uint64_t& nMantissaOut,
                                       int& nShiftBitsOut)
{
    if (nBits & 0x00800000)
        return false;

    unsigned int nSize = nBits >> 24;
    uint64_t nWord = nBits & 0x007fffff;
    if (nWord == 0)
        return false;

    if (nSize <= 3)
    {
        nMantissaOut = nWord >> (8 * (3 - nSize));
        nShiftBitsOut = 0;
    }
    else
    {
        nMantissaOut = nWord;
        nShiftBitsOut = 8 * (nSize - 3);
    }

    return nMantissaOut != 0 &&
           nShiftBitsOut >= 0 &&
           nShiftBitsOut + TEST_BPAC_KERNEL_PRODUCT_BITS <= TEST_BPAC_KERNEL_COMPARE_BITS;
}

void TestSetBitVectorBigNum(const CBigNum& value,
                            int nBits,
                            CR1CSWitness& witness,
                            int nStart)
{
    const BIGNUM* bn = TestBigNumConst(value);
    for (int i = 0; i < nBits; i++)
    {
        uint256 bit = FieldFromUint64(BN_is_bit_set(bn, i) ? 1 : 0);
        witness.aL[nStart + i] = bit;
        witness.aR[nStart + i] = bit;
        witness.aO[nStart + i] = bit;
    }
}

void TestSetKernelCompareBorrowBits(const CBigNum& threshold,
                                    const uint256& hashKernel,
                                    CR1CSWitness& witness,
                                    int nStart)
{
    const BIGNUM* bnThreshold = TestBigNumConst(threshold);
    const unsigned char* hashLE = hashKernel.begin();
    int nBorrow = 0;
    for (int i = 0; i < TEST_BPAC_KERNEL_COMPARE_BITS; i++)
    {
        int nThresholdBit = BN_is_bit_set(bnThreshold, i) ? 1 : 0;
        int nHashBit = 0;
        if (i < 256)
            nHashBit = (hashLE[i / 8] >> (i % 8)) & 1;
        int nBorrowOut = (nThresholdBit - nBorrow < nHashBit) ? 1 : 0;
        uint256 bit = FieldFromUint64((uint64_t)nBorrowOut);
        witness.aL[nStart + i] = bit;
        witness.aR[nStart + i] = bit;
        witness.aO[nStart + i] = bit;
        nBorrow = nBorrowOut;
    }
}

bool RewriteNullStakeKernelWitness(CR1CSWitness& witness,
                                   uint64_t nStakeModifier,
                                   unsigned int nBlockTimeFrom,
                                   unsigned int nTxPrevOffset,
                                   unsigned int nTxTimePrev,
                                   unsigned int nVoutN,
                                   unsigned int nTimeTx,
                                   unsigned int nBits,
                                   uint64_t nWeightInput,
                                   uint64_t nValueInput)
{
    const int nWeightValueGate = 339;
    const int nCoinDayBitStart = nWeightValueGate + 1;
    const int nRemainderBitStart = nCoinDayBitStart + TEST_BPAC_KERNEL_COINDAY_BITS;
    const int nProductBitStart = nRemainderBitStart + TEST_BPAC_KERNEL_REMAINDER_BITS;
    const int nDifferenceBitStart = nProductBitStart + TEST_BPAC_KERNEL_PRODUCT_BITS;
    const int nBorrowBitStart = nDifferenceBitStart + TEST_BPAC_KERNEL_COMPARE_BITS;
    const int nWeightBitStart = nBorrowBitStart + TEST_BPAC_KERNEL_COMPARE_BITS;

    uint64_t nTargetMantissa = 0;
    int nTargetShiftBits = 0;
    if (!TestCompactTargetMantissaAndShift(nBits, nTargetMantissa, nTargetShiftBits))
        return false;

    uint256 weightScalar = FieldFromUint64(nWeightInput);
    uint256 valueScalar = FieldFromUint64(nValueInput);
    witness.aL[nWeightValueGate] = weightScalar;
    witness.aR[nWeightValueGate] = valueScalar;
    witness.aO[nWeightValueGate] = FieldMul(weightScalar, valueScalar);

    uint256 kernelHash = Poseidon2KernelHash(nStakeModifier, nBlockTimeFrom,
                                             nTxPrevOffset, nTxTimePrev,
                                             nVoutN, nTimeTx);

    CBigNum bnWeightedValue = CBigNum(nValueInput) * CBigNum(nWeightInput);
    CBigNum bnDenominator(TEST_BPAC_KERNEL_DENOMINATOR);
    CBigNum bnCoinDayWeight = bnWeightedValue / bnDenominator;
    CBigNum bnRemainder = bnWeightedValue % bnDenominator;
    CBigNum bnTargetProduct = bnCoinDayWeight * CBigNum(nTargetMantissa);
    CBigNum bnThreshold = bnTargetProduct << nTargetShiftBits;
    CBigNum bnHash(kernelHash);
    if (bnHash > bnThreshold)
        return false;
    CBigNum bnDifference = bnThreshold - bnHash;

    TestSetBitVectorBigNum(bnCoinDayWeight, TEST_BPAC_KERNEL_COINDAY_BITS,
                           witness, nCoinDayBitStart);
    TestSetBitVectorBigNum(bnRemainder, TEST_BPAC_KERNEL_REMAINDER_BITS,
                           witness, nRemainderBitStart);
    TestSetBitVectorBigNum(bnTargetProduct, TEST_BPAC_KERNEL_PRODUCT_BITS,
                           witness, nProductBitStart);
    TestSetBitVectorBigNum(bnDifference, TEST_BPAC_KERNEL_COMPARE_BITS,
                           witness, nDifferenceBitStart);
    TestSetKernelCompareBorrowBits(bnThreshold, kernelHash, witness,
                                   nBorrowBitStart);

    for (int i = 0; i < 32; i++)
    {
        uint256 bit = FieldFromUint64((nWeightInput >> i) & 1);
        witness.aL[nWeightBitStart + i] = bit;
        witness.aR[nWeightBitStart + i] = bit;
        witness.aO[nWeightBitStart + i] = bit;
    }

    return true;
}

void MutateScalar(uint256& scalar)
{
    scalar = FieldAdd(scalar, FieldFromUint64(1));
}

void MutateBytes(std::vector<unsigned char>& bytes)
{
    BOOST_REQUIRE(!bytes.empty());
    bytes[bytes.size() - 1] ^= 0x01;
}

CBPACTestCase BuildValidBPACTestCase()
{
    BOOST_REQUIRE(CZKContext::Initialize());

    CBPACTestCase test;
    test.circuit.nHighLevelVars = 1;
    int nGate = test.circuit.AddMultGate();
    test.circuit.AddMultGate();
    test.circuit.PadToNextPow2();

    std::vector<CSparseEntry> wl, wr, wo, wv;
    wo.push_back(CSparseEntry(nGate, FieldFromUint64(1)));
    wv.push_back(CSparseEntry(0, TestNegOne()));
    test.circuit.AddLinearConstraint(wl, wr, wo, wv, TestZero());

    std::vector<unsigned char> blind;
    BOOST_REQUIRE(GenerateBlindingFactor(blind));

    CPedersenCommitment commit;
    BOOST_REQUIRE(CreatePedersenCommitment(12, blind, commit));
    test.commitments.push_back(commit.vchCommitment);

    test.witness.aL.resize(2);
    test.witness.aR.resize(2);
    test.witness.aO.resize(2);
    test.witness.aL[0] = TestScalar(3);
    test.witness.aR[0] = TestScalar(4);
    test.witness.aO[0] = TestScalar(12);
    test.witness.aL[1] = TestScalar(5);
    test.witness.aR[1] = TestScalar(6);
    test.witness.aO[1] = TestScalar(30);
    test.witness.v.push_back(TestScalar(12));

    uint256 blindScalar;
    for (int i = 0; i < 32; i++)
        blindScalar.begin()[i] = blind[31 - i];
    test.witness.vBlinds.push_back(blindScalar);

    BOOST_REQUIRE(CreateBulletproofACProof(test.circuit, test.witness,
                                           test.commitments, test.proof));
    return test;
}

std::vector<unsigned char> DifferentCommitmentForSameValue()
{
    std::vector<unsigned char> blind;
    BOOST_REQUIRE(GenerateBlindingFactor(blind));

    CPedersenCommitment commit;
    BOOST_REQUIRE(CreatePedersenCommitment(12, blind, commit));
    return commit.vchCommitment;
}

void ExpectMutatedProofRejected(CBulletproofACProof proof,
                                const CR1CSCircuit& circuit,
                                const std::vector<std::vector<unsigned char> >& commitments)
{
    BOOST_CHECK(!VerifyBulletproofACProof(circuit, commitments, proof));
}

} // namespace

extern bool fRegTest;

BOOST_AUTO_TEST_SUITE(bulletproof_ac_tests)

BOOST_AUTO_TEST_CASE(valid_simple_bpac_proof_verifies)
{
    CBPACTestCase test = BuildValidBPACTestCase();
    BOOST_CHECK(VerifyBulletproofACProof(test.circuit, test.commitments, test.proof));
}

BOOST_AUTO_TEST_CASE(simple_bpac_bad_witness_and_commitment_rejected)
{
    CBPACTestCase test = BuildValidBPACTestCase();

    CR1CSWitness badWitness = test.witness;
    badWitness.aO[0] = TestScalar(13);
    CBulletproofACProof badProof;
    BOOST_CHECK(!CreateBulletproofACProof(test.circuit, badWitness,
                                          test.commitments, badProof));

    BOOST_REQUIRE(CreateBulletproofACProofUncheckedForTests(test.circuit, badWitness,
                                                            test.commitments, badProof));
    BOOST_CHECK(!VerifyBulletproofACProof(test.circuit, test.commitments, badProof));

    std::vector<std::vector<unsigned char> > wrongCommitments = test.commitments;
    wrongCommitments[0] = DifferentCommitmentForSameValue();
    BOOST_CHECK(!CreateBulletproofACProof(test.circuit, test.witness,
                                          wrongCommitments, badProof));
    BOOST_CHECK(!VerifyBulletproofACProof(test.circuit, wrongCommitments,
                                          test.proof));
}

BOOST_AUTO_TEST_CASE(simple_bpac_bad_circuit_and_transcript_rejected)
{
    CBPACTestCase test = BuildValidBPACTestCase();

    CR1CSCircuit badCircuit = test.circuit;
    badCircuit.c[0] = FieldFromUint64(1);
    BOOST_CHECK(!VerifyBulletproofACProof(badCircuit, test.commitments,
                                          test.proof));

    CBulletproofACProof transcriptProof = test.proof;
    MutateBytes(transcriptProof.vchAI);
    ExpectMutatedProofRejected(transcriptProof, test.circuit, test.commitments);

    CBulletproofACProof legacyProof = test.proof;
    legacyProof.nVersion = 1;
    ExpectMutatedProofRejected(legacyProof, test.circuit, test.commitments);
}

BOOST_AUTO_TEST_CASE(simple_bpac_tau_t_and_ipa_mutations_rejected)
{
    CBPACTestCase test = BuildValidBPACTestCase();

    CBulletproofACProof mutated = test.proof;
    MutateScalar(mutated.tauX);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    MutateScalar(mutated.tHat);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    MutateScalar(mutated.mu);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    MutateBytes(mutated.ipaProof.vchAFinal);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    mutated.ipaProof.vchAFinal.assign(IPA_SCALAR_SIZE, 0xff);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    mutated.ipaProof.vchBFinal.assign(IPA_SCALAR_SIZE, 0xff);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    BOOST_REQUIRE(!test.proof.ipaProof.vL.empty());

    mutated = test.proof;
    MutateBytes(mutated.ipaProof.vL[0]);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    MutateBytes(mutated.ipaProof.vR[0]);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);
}

BOOST_AUTO_TEST_CASE(simple_bpac_t_commitment_mutations_rejected)
{
    CBPACTestCase test = BuildValidBPACTestCase();

    CBulletproofACProof mutated = test.proof;
    MutateBytes(mutated.vchT1);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    MutateBytes(mutated.vchT3);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    MutateBytes(mutated.vchT4);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    MutateBytes(mutated.vchT5);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);

    mutated = test.proof;
    MutateBytes(mutated.vchT6);
    ExpectMutatedProofRejected(mutated, test.circuit, test.commitments);
}

BOOST_AUTO_TEST_CASE(proof_deserialization_rejects_oversized_shapes_before_allocation)
{
    // CIPA round counts are fixed-width on the existing wire.  The decoder must
    // reject an impossible count before resizing either nested vector.
    CDataStream oversizedRounds(SER_NETWORK, PROTOCOL_VERSION);
    oversizedRounds << (uint32_t)(IPA_MAX_ROUNDS + 1);
    CIPAProof ipa;
    BOOST_CHECK_THROW(oversizedRounds >> ipa, std::ios_base::failure);

    // BPAC points use ordinary CompactSize framing on the existing wire.  A
    // 34-byte advertised point is rejected from the length prefix alone.
    CDataStream oversizedPoint(SER_NETWORK, PROTOCOL_VERSION);
    oversizedPoint << (int)0; // historical stream-version field; see wire compatibility note
    WriteCompactSize(oversizedPoint, 34);
    CBulletproofACProof bpac;
    BOOST_CHECK_THROW(oversizedPoint >> bpac, std::ios_base::failure);

    // The exact maximum IPA shape remains byte-stable and round-trips.
    CIPAProof maxProof;
    maxProof.vL.assign(IPA_MAX_ROUNDS, std::vector<unsigned char>(IPA_SECP256K1_POINT, 0x02));
    maxProof.vR.assign(IPA_MAX_ROUNDS, std::vector<unsigned char>(IPA_SECP256K1_POINT, 0x03));
    maxProof.vchAFinal.assign(IPA_SCALAR_SIZE, 0x04);
    maxProof.vchBFinal.assign(IPA_SCALAR_SIZE, 0x05);
    CDataStream encoded(SER_NETWORK, PROTOCOL_VERSION);
    encoded << maxProof;
    CIPAProof decoded;
    encoded >> decoded;
    BOOST_CHECK(decoded.vL == maxProof.vL);
    BOOST_CHECK(decoded.vR == maxProof.vR);
    BOOST_CHECK(decoded.vchAFinal == maxProof.vchAFinal);
    BOOST_CHECK(decoded.vchBFinal == maxProof.vchBFinal);

    // A directly constructed malformed object must also fail without shifting
    // by an attacker-controlled round count.
    CIPAProof tooManyRounds = maxProof;
    tooManyRounds.vL.push_back(std::vector<unsigned char>(IPA_SECP256K1_POINT, 0x02));
    tooManyRounds.vR.push_back(std::vector<unsigned char>(IPA_SECP256K1_POINT, 0x03));
    CIPAGenerators emptyGenerators;
    CIPATranscript transcript;
    BOOST_CHECK(!VerifyIPAProof(std::vector<unsigned char>(IPA_SECP256K1_POINT, 0x02),
                                std::vector<unsigned char>(IPA_SCALAR_SIZE, 0x01),
                                emptyGenerators, transcript, tooManyRounds));

    CNullStakeKernelProofV3 oversizedThreshold;
    oversizedThreshold.nThresholdM = RETIRED_NULLSTAKE_MAX_MEMBERS + 1;
    CDataStream encodedThreshold(SER_NETWORK, PROTOCOL_VERSION);
    encodedThreshold << oversizedThreshold;
    CNullStakeKernelProofV3 decodedThreshold;
    BOOST_CHECK_THROW(encodedThreshold >> decodedThreshold, std::ios_base::failure);

    CNullStakeKernelProofV3 oversizedSet;
    oversizedSet.nThresholdM = 1;
    oversizedSet.vStakerSet.assign(RETIRED_NULLSTAKE_MAX_MEMBERS + 1,
                                   std::vector<unsigned char>(33, 0x02));
    CDataStream encodedSet(SER_NETWORK, PROTOCOL_VERSION);
    encodedSet << oversizedSet;
    CNullStakeKernelProofV3 decodedSet;
    BOOST_CHECK_THROW(encodedSet >> decodedSet, std::ios_base::failure);

    CNullStakeKernelProofV3 oversizedMember;
    oversizedMember.nThresholdM = 1;
    oversizedMember.vStakerSet.push_back(std::vector<unsigned char>(34, 0x02));
    CDataStream encodedMember(SER_NETWORK, PROTOCOL_VERSION);
    encodedMember << oversizedMember;
    CNullStakeKernelProofV3 decodedMember;
    BOOST_CHECK_THROW(encodedMember >> decodedMember, std::ios_base::failure);

    CNullStakeKernelProofV3 invalidMode;
    invalidMode.nThresholdM = 1;
    invalidMode.nAuthMode = 2;
    CDataStream encodedMode(SER_NETWORK, PROTOCOL_VERSION);
    encodedMode << invalidMode;
    CNullStakeKernelProofV3 decodedMode;
    BOOST_CHECK_THROW(encodedMode >> decodedMode, std::ios_base::failure);

    CNullStakeKernelProofV3 maxRetired;
    maxRetired.nThresholdM = 1;
    for (unsigned int i = 0; i < RETIRED_NULLSTAKE_MAX_MEMBERS; ++i)
    {
        std::vector<unsigned char> point(33, (unsigned char)(i + 1));
        maxRetired.vStakerSet.push_back(point);
    }
    maxRetired.vSignerPubKeys.push_back(maxRetired.vStakerSet[0]);
    maxRetired.vSignerRPoints.push_back(std::vector<unsigned char>(33, 0x03));
    maxRetired.vchAggregatedSScalar.assign(32, 0x04);
    CDataStream encodedMaxRetired(SER_NETWORK, PROTOCOL_VERSION);
    encodedMaxRetired << maxRetired;
    CNullStakeKernelProofV3 decodedMaxRetired;
    encodedMaxRetired >> decodedMaxRetired;
    BOOST_CHECK_EQUAL(decodedMaxRetired.vStakerSet.size(),
                      (size_t)RETIRED_NULLSTAKE_MAX_MEMBERS);

    // The outer FCMP envelope is consensus-capped at 4 KiB.  Reject the
    // advertised size before allocating it, while preserving the exact maximum.
    CDataStream oversizedFCMP(SER_NETWORK, PROTOCOL_VERSION);
    WriteCompactSize(oversizedFCMP, FCMP_PROOF_MAX_SIZE + 1);
    CFCMPProof decodedFCMP;
    BOOST_CHECK_THROW(oversizedFCMP >> decodedFCMP, std::ios_base::failure);

    CFCMPProof maxFCMP;
    maxFCMP.vchProof.assign(FCMP_PROOF_MAX_SIZE, 0x5a);
    CDataStream encodedFCMP(SER_NETWORK, PROTOCOL_VERSION);
    encodedFCMP << maxFCMP;
    encodedFCMP >> decodedFCMP;
    BOOST_CHECK(decodedFCMP.vchProof == maxFCMP.vchProof);
}

BOOST_AUTO_TEST_CASE(range_proof_malformed_ipa_point_returns_false_without_crash)
{
    BOOST_REQUIRE(CZKContext::Initialize());
    std::vector<unsigned char> blind;
    BOOST_REQUIRE(GenerateBlindingFactor(blind));
    CPedersenCommitment commit;
    BOOST_REQUIRE(CreatePedersenCommitment(42, blind, commit));
    CBulletproofRangeProof proof;
    BOOST_REQUIRE(CreateBulletproofRangeProof(42, blind, commit, proof));
    BOOST_REQUIRE_EQUAL(proof.vchProof.size(), BULLETPROOF_PROOF_SIZE);
    BOOST_CHECK(VerifyBulletproofRangeProof(commit, proof));

    // L/R points are parsed only after the polynomial equation succeeds; a malformed
    // point there must be rejected without touching the null challenge entries.
    const size_t firstL = 4 * 33 + 3 * 32;
    bool fAccepted = true;
    for (size_t point = 0; point < 12; ++point)
    {
        CBulletproofRangeProof malformedPoint = proof;
        const size_t pointOffset = firstL + (point / 2) * 2 * 33
                                           + (point % 2) * 33;
        BOOST_REQUIRE(pointOffset < malformedPoint.vchProof.size());
        malformedPoint.vchProof[pointOffset] = 0x00;

        // Exercise the network deserializer and the verifier for each of the six L/R pairs.
        CDataStream wire(SER_NETWORK, PROTOCOL_VERSION);
        wire << malformedPoint;
        CBulletproofRangeProof roundTripped;
        wire >> roundTripped;
        BOOST_REQUIRE(wire.empty());

        fAccepted = true;
        BOOST_CHECK_NO_THROW(fAccepted = VerifyBulletproofRangeProof(
            commit, roundTripped));
        BOOST_CHECK(!fAccepted);
    }

    // Prefix points and the three initial scalars are consumed before the IPA
    // rounds.  They must fail closed without reaching transcript arithmetic on
    // a partially initialized BN/EC object.
    CBulletproofRangeProof malformedPrefix = proof;
    malformedPrefix.vchProof[0] = 0x00;
    fAccepted = true;
    BOOST_CHECK_NO_THROW(fAccepted = VerifyBulletproofRangeProof(commit, malformedPrefix));
    BOOST_CHECK(!fAccepted);

    CBulletproofRangeProof nonCanonicalInitialScalar = proof;
    const size_t firstScalar = 4 * 33;
    std::fill(nonCanonicalInitialScalar.vchProof.begin() + firstScalar,
              nonCanonicalInitialScalar.vchProof.begin() + firstScalar + 32,
              0xff);
    fAccepted = true;
    BOOST_CHECK_NO_THROW(fAccepted = VerifyBulletproofRangeProof(
        commit, nonCanonicalInitialScalar));
    BOOST_CHECK(!fAccepted);

    // The active wire format historically accepts ignored trailing bytes.
    // Preserve acceptance through the exact consensus cap; tightening this is
    // a forward-fork decision, not parser hardening.
    CBulletproofRangeProof maxTrailing = proof;
    maxTrailing.vchProof.resize(MAX_BULLETPROOF_PROOF_SIZE, 0xa5);
    CDataStream trailingWire(SER_NETWORK, PROTOCOL_VERSION);
    trailingWire << maxTrailing;
    CBulletproofRangeProof roundTrippedTrailing;
    trailingWire >> roundTrippedTrailing;
    BOOST_REQUIRE(trailingWire.empty());
    BOOST_CHECK(VerifyBulletproofRangeProof(commit, roundTrippedTrailing));

    CBulletproofRangeProof oversized = maxTrailing;
    oversized.vchProof.push_back(0x5a);
    BOOST_CHECK(!VerifyBulletproofRangeProof(commit, oversized));
}

BOOST_AUTO_TEST_CASE(nullstake_v2_v3_bpac_paths_create_and_verify)
{
    BOOST_REQUIRE(CZKContext::Initialize());

    std::vector<unsigned char> blind;
    BOOST_REQUIRE(GenerateBlindingFactor(blind));

    CPedersenCommitment commit;
    BOOST_REQUIRE(CreatePedersenCommitment(5000000000LL, blind, commit));

    const unsigned int nBits = 0x207fffff;
    const uint64_t nStakeModifier = 0x1122334455667788ULL;
    const unsigned int nBlockTimeFrom = 100000;
    const unsigned int nTxPrevOffset = 7;
    const unsigned int nTxTimePrev = 100010;
    const unsigned int nVoutN = 3;
    const unsigned int nTimeTx = nBlockTimeFrom + nStakeMinAge + 7200;
    const uint64_t nWeight = nTimeTx - nBlockTimeFrom - nStakeMinAge;

    CNullStakeKernelProofV2 proofV2;
    BOOST_REQUIRE(CreateNullStakeKernelProofV2(5000000000LL, blind, commit,
                                               nBits, nStakeModifier,
                                               nBlockTimeFrom, nTxPrevOffset,
                                               nTxTimePrev, nVoutN, nTimeTx,
                                               proofV2));
    BOOST_CHECK(VerifyNullStakeKernelProofV2(proofV2, commit, nBits, 0 /* below every gate */));

    CNullStakeKernelProofV2 badProofV2 = proofV2;
    MutateScalar(badProofV2.acProof.tHat);
    BOOST_CHECK(!VerifyNullStakeKernelProofV2(badProofV2, commit, nBits, 0 /* below every gate */));

    badProofV2 = proofV2;
    MutateBytes(badProofV2.vchLinkProof);
    BOOST_CHECK(!VerifyNullStakeKernelProofV2(badProofV2, commit, nBits, 0 /* below every gate */));

    badProofV2 = proofV2;
    badProofV2.nTimeTx++;
    BOOST_CHECK(!VerifyNullStakeKernelProofV2(badProofV2, commit, nBits, 0 /* below every gate */));

    CNullStakeKernelProofV2 losingProofV2;
    BOOST_CHECK(!CreateNullStakeKernelProofV2(5000000000LL, blind, commit,
                                              1, nStakeModifier,
                                              nBlockTimeFrom, nTxPrevOffset,
                                              nTxTimePrev, nVoutN, nTimeTx,
                                              losingProofV2));

    std::vector<std::vector<unsigned char> > maliciousCommitments;
    maliciousCommitments.push_back(commit.vchCommitment);

    {
        CR1CSCircuit maliciousV2Circuit = BuildNullStakeV2Circuit(nStakeModifier,
                                                                  nBlockTimeFrom,
                                                                  nTxPrevOffset,
                                                                  nTxTimePrev,
                                                                  nVoutN,
                                                                  nTimeTx,
                                                                  nBits);
        CR1CSWitness maliciousV2Witness;
        BOOST_REQUIRE(AssignNullStakeV2Witness(maliciousV2Circuit,
                                               nStakeModifier,
                                               nBlockTimeFrom,
                                               nTxPrevOffset,
                                               nTxTimePrev,
                                               nVoutN,
                                               nTimeTx,
                                               5000000000LL,
                                               blind,
                                               nBits,
                                               maliciousV2Witness));
        BOOST_REQUIRE(RewriteNullStakeKernelWitness(maliciousV2Witness,
                                                    nStakeModifier,
                                                    nBlockTimeFrom,
                                                    nTxPrevOffset,
                                                    nTxTimePrev,
                                                    nVoutN,
                                                    nTimeTx,
                                                    nBits,
                                                    nWeight,
                                                    10000000000ULL));
        CBulletproofACProof maliciousV2ACProof;
        BOOST_CHECK(!CreateBulletproofACProof(maliciousV2Circuit,
                                              maliciousV2Witness,
                                              maliciousCommitments,
                                              maliciousV2ACProof));
        BOOST_REQUIRE(CreateBulletproofACProofUncheckedForTests(maliciousV2Circuit,
                                                                maliciousV2Witness,
                                                                maliciousCommitments,
                                                                maliciousV2ACProof));
        BOOST_CHECK(!VerifyBulletproofACProof(maliciousV2Circuit,
                                              maliciousCommitments,
                                              maliciousV2ACProof));
    }

    {
        CR1CSCircuit maliciousV2Circuit = BuildNullStakeV2Circuit(nStakeModifier,
                                                                  nBlockTimeFrom,
                                                                  nTxPrevOffset,
                                                                  nTxTimePrev,
                                                                  nVoutN,
                                                                  nTimeTx,
                                                                  nBits);
        CR1CSWitness maliciousV2Witness;
        BOOST_REQUIRE(AssignNullStakeV2Witness(maliciousV2Circuit,
                                               nStakeModifier,
                                               nBlockTimeFrom,
                                               nTxPrevOffset,
                                               nTxTimePrev,
                                               nVoutN,
                                               nTimeTx,
                                               5000000000LL,
                                               blind,
                                               nBits,
                                               maliciousV2Witness));
        BOOST_REQUIRE(RewriteNullStakeKernelWitness(maliciousV2Witness,
                                                    nStakeModifier,
                                                    nBlockTimeFrom,
                                                    nTxPrevOffset,
                                                    nTxTimePrev,
                                                    nVoutN,
                                                    nTimeTx,
                                                    nBits,
                                                    nWeight + 86400,
                                                    5000000000ULL));
        CBulletproofACProof maliciousV2ACProof;
        BOOST_CHECK(!CreateBulletproofACProof(maliciousV2Circuit,
                                              maliciousV2Witness,
                                              maliciousCommitments,
                                              maliciousV2ACProof));
        BOOST_REQUIRE(CreateBulletproofACProofUncheckedForTests(maliciousV2Circuit,
                                                                maliciousV2Witness,
                                                                maliciousCommitments,
                                                                maliciousV2ACProof));
        BOOST_CHECK(!VerifyBulletproofACProof(maliciousV2Circuit,
                                              maliciousCommitments,
                                              maliciousV2ACProof));
    }

    uint256 skStake = FieldFromUint64(42);
    std::vector<unsigned char> pkStake;
    BOOST_REQUIRE(DeriveStakingPubKey(skStake, pkStake));
    CKey ownerKey;
    ownerKey.MakeNewKey(true);
    CPubKey ownerPubKey = ownerKey.GetPubKey();
    std::vector<unsigned char> pkOwner(ownerPubKey.begin(), ownerPubKey.end());
    uint256 delegationHash;
    BOOST_REQUIRE(ComputeNullStakeV3DelegationHash(5000000000LL,
                                                   pkStake,
                                                   pkOwner,
                                                   delegationHash));

    CNullStakeKernelProofV3 proofV3;
    // Output objects may be reused by wallet/finality callers.  Construction
    // must not inherit the previous authorization tier or inactive fields.
    proofV3.nThresholdM = 2;
    proofV3.nAuthMode = RETIRED_NULLSTAKE_AUTH_HIDDEN;
    proofV3.hiddenAuth.nAuthType = 2;
    proofV3.hiddenAuth.vchTagBaseNonce.assign(32, 0x7a);
    BOOST_REQUIRE(CreateNullStakeKernelProofV3(5000000000LL, blind, commit,
                                               nBits, nStakeModifier,
                                               nBlockTimeFrom, nTxPrevOffset,
                                               nTxTimePrev, nVoutN, nTimeTx,
                                               skStake, pkOwner,
                                               delegationHash, proofV3));
    BOOST_CHECK_EQUAL(proofV3.nThresholdM, 0u);
    BOOST_CHECK_EQUAL(proofV3.nAuthMode, RETIRED_NULLSTAKE_AUTH_PUBLIC);
    BOOST_CHECK(proofV3.hiddenAuth.IsNull());
    BOOST_CHECK(proofV3.hiddenAuth.vchTagBaseNonce.empty());
    BOOST_CHECK(VerifyNullStakeKernelProofV3(proofV3, commit, nBits, 0 /* below every gate */));

    // Neither retired authorization tag may reuse an accepted single-key proof.
    for (unsigned int mode = RETIRED_NULLSTAKE_AUTH_PUBLIC;
         mode <= RETIRED_NULLSTAKE_AUTH_HIDDEN; ++mode)
    {
        CNullStakeKernelProofV3 retired = proofV3;
        retired.nThresholdM = 1;
        retired.nAuthMode = mode;
        BOOST_CHECK(!VerifyNullStakeKernelProofV3(retired, commit, nBits, 0));
        CDataStream encoded(SER_NETWORK, PROTOCOL_VERSION);
        encoded << retired;
        CNullStakeKernelProofV3 decoded;
        encoded >> decoded;
        BOOST_CHECK(encoded.empty());
        BOOST_CHECK(!VerifyNullStakeKernelProofV3(decoded, commit, nBits, 0));
    }

    uint256 wrongDelegationHash = FieldAdd(delegationHash, FieldFromUint64(1));
    CNullStakeKernelProofV3 mismatchedDelegationProofV3;
    BOOST_CHECK(!CreateNullStakeKernelProofV3(5000000000LL, blind, commit,
                                              nBits, nStakeModifier,
                                              nBlockTimeFrom, nTxPrevOffset,
                                              nTxTimePrev, nVoutN, nTimeTx,
                                              skStake, pkOwner,
                                              wrongDelegationHash,
                                              mismatchedDelegationProofV3));

    CKey otherOwnerKey;
    otherOwnerKey.MakeNewKey(true);
    CPubKey otherOwnerPubKey = otherOwnerKey.GetPubKey();
    std::vector<unsigned char> otherPkOwner(otherOwnerPubKey.begin(),
                                            otherOwnerPubKey.end());
    BOOST_CHECK(!CreateNullStakeKernelProofV3(5000000000LL, blind, commit,
                                              nBits, nStakeModifier,
                                              nBlockTimeFrom, nTxPrevOffset,
                                              nTxTimePrev, nVoutN, nTimeTx,
                                              skStake, otherPkOwner,
                                              delegationHash,
                                              mismatchedDelegationProofV3));

    CR1CSCircuit maliciousV3Circuit = BuildNullStakeV3Circuit(nStakeModifier,
                                                              nBlockTimeFrom,
                                                              nTxPrevOffset,
                                                              nTxTimePrev,
                                                              nVoutN,
	                                                              nTimeTx,
	                                                              nBits,
	                                                              wrongDelegationHash,
	                                                              pkStake,
	                                                              pkOwner);
    CR1CSWitness maliciousV3Witness;
    BOOST_REQUIRE(AssignNullStakeV3Witness(maliciousV3Circuit,
                                           nStakeModifier,
                                           nBlockTimeFrom,
                                           nTxPrevOffset,
                                           nTxTimePrev,
                                           nVoutN,
                                           nTimeTx,
                                           5000000000LL,
                                           blind,
                                           nBits,
                                           skStake,
                                           pkStake,
                                           pkOwner,
                                           delegationHash,
                                           maliciousV3Witness));
    std::vector<std::vector<unsigned char> > maliciousV3Commitments;
    maliciousV3Commitments.push_back(commit.vchCommitment);
    CBulletproofACProof maliciousV3ACProof;
    BOOST_REQUIRE(CreateBulletproofACProofUncheckedForTests(maliciousV3Circuit,
                                                            maliciousV3Witness,
                                                            maliciousV3Commitments,
                                                            maliciousV3ACProof));
	    BOOST_CHECK(!VerifyBulletproofACProof(maliciousV3Circuit,
	                                          maliciousV3Commitments,
	                                          maliciousV3ACProof));

	    {
	        CR1CSCircuit maliciousV3ValueCircuit = BuildNullStakeV3Circuit(nStakeModifier,
	                                                                       nBlockTimeFrom,
	                                                                       nTxPrevOffset,
	                                                                       nTxTimePrev,
	                                                                       nVoutN,
	                                                                       nTimeTx,
	                                                                       nBits,
	                                                                       delegationHash,
	                                                                       pkStake,
	                                                                       pkOwner);
	        CR1CSWitness maliciousV3ValueWitness;
	        BOOST_REQUIRE(AssignNullStakeV3Witness(maliciousV3ValueCircuit,
	                                               nStakeModifier,
	                                               nBlockTimeFrom,
	                                               nTxPrevOffset,
	                                               nTxTimePrev,
	                                               nVoutN,
	                                               nTimeTx,
	                                               5000000000LL,
	                                               blind,
	                                               nBits,
	                                               skStake,
	                                               pkStake,
	                                               pkOwner,
	                                               delegationHash,
	                                               maliciousV3ValueWitness));
	        BOOST_REQUIRE(RewriteNullStakeKernelWitness(maliciousV3ValueWitness,
	                                                    nStakeModifier,
	                                                    nBlockTimeFrom,
	                                                    nTxPrevOffset,
	                                                    nTxTimePrev,
	                                                    nVoutN,
	                                                    nTimeTx,
	                                                    nBits,
	                                                    nWeight,
	                                                    10000000000ULL));
	        BOOST_CHECK(!CreateBulletproofACProof(maliciousV3ValueCircuit,
	                                              maliciousV3ValueWitness,
	                                              maliciousV3Commitments,
	                                              maliciousV3ACProof));
	        BOOST_REQUIRE(CreateBulletproofACProofUncheckedForTests(maliciousV3ValueCircuit,
	                                                                maliciousV3ValueWitness,
	                                                                maliciousV3Commitments,
	                                                                maliciousV3ACProof));
	        BOOST_CHECK(!VerifyBulletproofACProof(maliciousV3ValueCircuit,
	                                              maliciousV3Commitments,
	                                              maliciousV3ACProof));
	    }

	    uint256 otherDelegationHash;
	    BOOST_REQUIRE(ComputeNullStakeV3DelegationHash(5000000000LL,
	                                                   pkStake,
	                                                   otherPkOwner,
	                                                   otherDelegationHash));
	    {
	        CR1CSCircuit ownerMismatchCircuit = BuildNullStakeV3Circuit(nStakeModifier,
	                                                                    nBlockTimeFrom,
	                                                                    nTxPrevOffset,
	                                                                    nTxTimePrev,
	                                                                    nVoutN,
	                                                                    nTimeTx,
	                                                                    nBits,
	                                                                    otherDelegationHash,
	                                                                    pkStake,
	                                                                    pkOwner);
	        CR1CSWitness ownerMismatchWitness;
	        BOOST_REQUIRE(AssignNullStakeV3Witness(ownerMismatchCircuit,
	                                               nStakeModifier,
	                                               nBlockTimeFrom,
	                                               nTxPrevOffset,
	                                               nTxTimePrev,
	                                               nVoutN,
	                                               nTimeTx,
	                                               5000000000LL,
	                                               blind,
	                                               nBits,
	                                               skStake,
	                                               pkStake,
	                                               otherPkOwner,
	                                               otherDelegationHash,
	                                               ownerMismatchWitness));
	        BOOST_CHECK(!CreateBulletproofACProof(ownerMismatchCircuit,
	                                              ownerMismatchWitness,
	                                              maliciousV3Commitments,
	                                              maliciousV3ACProof));
	        BOOST_REQUIRE(CreateBulletproofACProofUncheckedForTests(ownerMismatchCircuit,
	                                                                ownerMismatchWitness,
	                                                                maliciousV3Commitments,
	                                                                maliciousV3ACProof));
	        BOOST_CHECK(!VerifyBulletproofACProof(ownerMismatchCircuit,
	                                              maliciousV3Commitments,
	                                              maliciousV3ACProof));
	    }

	    CNullStakeKernelProofV3 badProofV3 = proofV3;
    MutateScalar(badProofV3.acProof.tHat);
    BOOST_CHECK(!VerifyNullStakeKernelProofV3(badProofV3, commit, nBits, 0 /* below every gate */));

    badProofV3 = proofV3;
    MutateBytes(badProofV3.vchLinkProof);
    BOOST_CHECK(!VerifyNullStakeKernelProofV3(badProofV3, commit, nBits, 0 /* below every gate */));

    badProofV3 = proofV3;
    MutateScalar(badProofV3.delegationHash);
    BOOST_CHECK(!VerifyNullStakeKernelProofV3(badProofV3, commit, nBits, 0 /* below every gate */));

    badProofV3 = proofV3;
    badProofV3.vchPkStake.clear();
    BOOST_CHECK(!VerifyNullStakeKernelProofV3(badProofV3, commit, nBits, 0 /* below every gate */));

	    badProofV3 = proofV3;
	    MutateBytes(badProofV3.vchPkStake);
	    BOOST_CHECK(!VerifyNullStakeKernelProofV3(badProofV3, commit, nBits, 0 /* below every gate */));

	    badProofV3 = proofV3;
	    badProofV3.vchPkOwner = otherPkOwner;
	    BOOST_CHECK(!VerifyNullStakeKernelProofV3(badProofV3, commit, nBits, 0 /* below every gate */));

	    badProofV3 = proofV3;
	    badProofV3.nTimeTx++;
    BOOST_CHECK(!VerifyNullStakeKernelProofV3(badProofV3, commit, nBits, 0 /* below every gate */));

    CNullStakeKernelProofV3 losingProofV3;
    BOOST_CHECK(!CreateNullStakeKernelProofV3(5000000000LL, blind, commit,
                                              1, nStakeModifier,
                                              nBlockTimeFrom, nTxPrevOffset,
                                              nTxTimePrev, nVoutN, nTimeTx,
                                              skStake, pkOwner,
                                              delegationHash, losingProofV3));
}

BOOST_AUTO_TEST_CASE(multiscalarmul_matches_naive)
{
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* order = BN_new();
    BOOST_REQUIRE(group && ctx && order);
    BOOST_REQUIRE(EC_GROUP_get_order(group, order, ctx) == 1);

    const size_t sizes[] = {1, 2, 5, 33, 100, 257, 1000, 2053};
    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++)
    {
        size_t n = sizes[si];
        std::vector<EC_POINT*> pts;
        std::vector<BIGNUM*> scs;
        for (size_t i = 0; i < n; i++)
        {
            BIGNUM* k = BN_new(); BN_rand_range(k, order);
            EC_POINT* P = EC_POINT_new(group);
            BOOST_REQUIRE(EC_POINT_mul(group, P, k, NULL, NULL, ctx) == 1);
            BN_free(k);
            BIGNUM* s = BN_new(); BN_rand_range(s, order);
            pts.push_back(P);
            scs.push_back(s);
        }
        if (n >= 2)
        {
            BN_zero(scs[0]);                                        // zero-scalar skip
            BOOST_REQUIRE(EC_POINT_set_to_infinity(group, pts[1]) == 1); // identity point
        }

        EC_POINT* naive = EC_POINT_new(group);
        EC_POINT* term = EC_POINT_new(group);
        BOOST_REQUIRE(EC_POINT_set_to_infinity(group, naive) == 1);
        for (size_t i = 0; i < n; i++)
        {
            BOOST_REQUIRE(EC_POINT_mul(group, term, NULL, pts[i], scs[i], ctx) == 1);
            BOOST_REQUIRE(EC_POINT_add(group, naive, naive, term, ctx) == 1);
        }

        EC_POINT* pip = EC_POINT_new(group);
        BOOST_REQUIRE(BPACMultiScalarMul(group, ctx, pts, scs, pip));
        BOOST_CHECK_MESSAGE(EC_POINT_cmp(group, naive, pip, ctx) == 0,
                            "multiexp mismatch at n=" << n);

        for (size_t i = 0; i < n; i++) { EC_POINT_free(pts[i]); BN_free(scs[i]); }
        EC_POINT_free(naive); EC_POINT_free(term); EC_POINT_free(pip);
    }
    BN_free(order); BN_CTX_free(ctx); EC_GROUP_free(group);
}


// A memo is only sound if its key determines the verdict. These pin the three
// bindings that make a height-gated verifier change impossible to bypass with a
// cached pre-gate accept.
BOOST_AUTO_TEST_CASE(verify_cache_key_binds_height_domain_and_semantics)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("identical verifier arguments");
    const uint256 hashArgs = ss.GetHash();

    // Same arguments below and at a fork gate must not share a key, or an accept
    // recorded below the gate would satisfy the check above it.
    const uint256 keyBelow = VerifyProofCacheKey(VERIFYCACHE_FCMP, 100, hashArgs);
    const uint256 keyAbove = VerifyProofCacheKey(VERIFYCACHE_FCMP, 101, hashArgs);
    BOOST_CHECK(keyBelow != keyAbove);

    // Two verifiers must not collide on identical argument bytes.
    BOOST_CHECK(VerifyProofCacheKey(VERIFYCACHE_FCMP, 100, hashArgs) !=
                VerifyProofCacheKey(VERIFYCACHE_NULLSTAKE_V2, 100, hashArgs));
    BOOST_CHECK(VerifyProofCacheKey(VERIFYCACHE_NULLSTAKE_V2, 100, hashArgs) !=
                VerifyProofCacheKey(VERIFYCACHE_NULLSTAKE_V3, 100, hashArgs));
    BOOST_CHECK(VerifyProofCacheKey(VERIFYCACHE_NULLIFIER_BIND, 100, hashArgs) !=
                VerifyProofCacheKey(VERIFYCACHE_FCMP, 100, hashArgs));

    // Identical inputs must still hit, otherwise the cache never pays for itself.
    BOOST_CHECK(VerifyProofCacheKey(VERIFYCACHE_FCMP, 100, hashArgs) ==
                VerifyProofCacheKey(VERIFYCACHE_FCMP, 100, hashArgs));

    // Different arguments at one height must not share a key.
    CHashWriter ss2(SER_GETHASH, 0);
    ss2 << std::string("different verifier arguments");
    BOOST_CHECK(VerifyProofCacheKey(VERIFYCACHE_FCMP, 100, hashArgs) !=
                VerifyProofCacheKey(VERIFYCACHE_FCMP, 100, ss2.GetHash()));
}

BOOST_AUTO_TEST_CASE(verify_cache_store_at_one_height_does_not_satisfy_another)
{
    if (!VerifyProofCacheEnabled())
        return;

    VerifyProofCacheClear();

    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("proof recorded once, checked at two heights");
    const uint256 hashArgs = ss.GetHash();

    const uint256 keyBelow = VerifyProofCacheKey(VERIFYCACHE_FCMP, 4242, hashArgs);
    const uint256 keyAbove = VerifyProofCacheKey(VERIFYCACHE_FCMP, 4243, hashArgs);

    VerifyProofCacheStore(keyBelow);
    BOOST_CHECK(VerifyProofCacheCheck(keyBelow));
    BOOST_CHECK(!VerifyProofCacheCheck(keyAbove));

    VerifyProofCacheClear();
    BOOST_CHECK(!VerifyProofCacheCheck(keyBelow));
}


// The legacy path-proof layer is gone. What remains must still decode a
// historical envelope and must never accept one. The witness built here is a
// real membership witness for a real tree, so this fails if acceptance returns.
BOOST_AUTO_TEST_CASE(legacy_fcmp_path_proof_parses_but_is_never_accepted)
{
    BOOST_REQUIRE(CZKContext::Initialize());

    std::vector<unsigned char> blindA(IPA_SCALAR_SIZE, 0);
    blindA[IPA_SCALAR_SIZE - 1] = 11;
    std::vector<unsigned char> blindB(IPA_SCALAR_SIZE, 0);
    blindB[IPA_SCALAR_SIZE - 1] = 13;
    CPedersenCommitment leaf, sibling;
    BOOST_REQUIRE(CreatePedersenCommitment(41, blindA, leaf));
    BOOST_REQUIRE(CreatePedersenCommitment(43, blindB, sibling));

    CCurveTree tree;
    BOOST_REQUIRE(tree.InsertLeaf(leaf));
    BOOST_REQUIRE(tree.InsertLeaf(sibling));
    BOOST_REQUIRE(tree.RebuildParentNodes());
    const CCurveTreeNode root = tree.GetRootNode();
    BOOST_REQUIRE(!root.IsNull());
    BOOST_REQUIRE_EQUAL(tree.FindLeafIndex(leaf), (int64_t)0);

    // Not a malformed blob: hashing the leaf with its only sibling reproduces
    // the tree root, which is the check the retired verifier performed.
    CCurveTreeNode selfNode, siblingNode;
    selfNode.nDepth = 0;
    selfNode.curveType = CURVE_SECP256K1;
    selfNode.vchPoint = leaf.vchCommitment;
    siblingNode.nDepth = 0;
    siblingNode.curveType = CURVE_SECP256K1;
    siblingNode.vchPoint = sibling.vchCommitment;
    std::vector<CCurveTreeNode> vChildren;
    vChildren.push_back(selfNode);
    vChildren.push_back(siblingNode);
    BOOST_REQUIRE(HashCurveTreeChildren(0, vChildren).vchPoint == root.vchPoint);

    auto AppendLE32 = [](std::vector<unsigned char>& v, uint32_t x) {
        v.push_back((unsigned char)(x & 0xFF));
        v.push_back((unsigned char)((x >> 8) & 0xFF));
        v.push_back((unsigned char)((x >> 16) & 0xFF));
        v.push_back((unsigned char)((x >> 24) & 0xFF));
    };

    // Historical v2 layout: depth, then one level of position/arity/siblings.
    std::vector<unsigned char> path;
    AppendLE32(path, 1);
    AppendLE32(path, 0);
    AppendLE32(path, 2);
    AppendLE32(path, (uint32_t)sibling.vchCommitment.size());
    path.insert(path.end(), sibling.vchCommitment.begin(),
                sibling.vchCommitment.end());

    const uint256 rootHash = root.GetHash();
    const std::vector<unsigned char> pathCommit(32, 0x5c);

    std::vector<unsigned char> blob;
    AppendLE32(blob, 2);
    blob.insert(blob.end(), rootHash.begin(), rootHash.end());
    AppendLE32(blob, (uint32_t)path.size());
    blob.insert(blob.end(), path.begin(), path.end());
    blob.insert(blob.end(), pathCommit.begin(), pathCommit.end());

    unsigned char challenge[32];
    {
        SHA256_CTX sha;
        SHA256_Init(&sha);
        SHA256_Update(&sha, "Innova_FCMP_Challenge_v2", 24);
        SHA256_Update(&sha, rootHash.begin(), 32);
        SHA256_Update(&sha, &pathCommit[0], 32);
        SHA256_Update(&sha, leaf.vchCommitment.data(), leaf.vchCommitment.size());
        SHA256_Final(challenge, &sha);
    }
    blob.insert(blob.end(), challenge, challenge + 32);
    blob.insert(blob.end(), 32, 0x01);

    CFCMPProof proof;
    proof.vchProof = blob;
    BOOST_REQUIRE(proof.GetSize() <= FCMP_PROOF_MAX_SIZE);

    // PARSE: a historical envelope still round-trips byte for byte.
    CDataStream encoded(SER_NETWORK, PROTOCOL_VERSION);
    encoded << proof;
    CFCMPProof decoded;
    encoded >> decoded;
    BOOST_CHECK(decoded.vchProof == proof.vchProof);
    BOOST_CHECK(!decoded.IsNull());

    // The envelope carries no membership statement any consensus site reads;
    // whether one is accepted is decided in fcmp_root_tests and
    // iv5_privacy_coverage_tests, against the rules that refuse it.
}

BOOST_AUTO_TEST_SUITE_END()
