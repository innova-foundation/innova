// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "finality.h"
#include "main.h"
#include "init.h"
#include "wallet.h"
#include "net.h"
#include "util.h"
#include "dag.h"
#include "txdb.h"
#include "base58.h"
#include "kernel.h"
#include "subsidy.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <algorithm>
#include <functional>
#include <cstdlib>
#include <cctype>
#include <limits>
#include <boost/date_time/posix_time/posix_time_types.hpp>
#include <boost/thread/condition_variable.hpp>
#include <boost/thread/mutex.hpp>

CFinalityTracker g_finalityTracker;

static bool ReturnFinalityResult(FinalityResult* pResult,
                                 FinalityResult result,
                                 bool fReturn)
{
    if (pResult)
        *pResult = result;
    return fReturn;
}

bool ExtractFinalityStakeKeyID(const CScript& scriptPubKey,
                               CKeyID& keyIDOut)
{
    // ExtractDestination historically exposes the owner branch of P2CS.  That
    // is correct for wallet ownership/spending, but finality follows delegated
    // staking authority and must therefore select the staker branch explicitly.
    if (IsPayToColdStaking(scriptPubKey))
    {
        CKeyID ownerKeyID;
        return ExtractColdStakeKeys(scriptPubKey, keyIDOut, ownerKeyID);
    }

    CTxDestination dest;
    if (!ExtractDestination(scriptPubKey, dest))
        return false;
    return CBitcoinAddress(dest).GetKeyID(keyIDOut);
}

int GetFinalizedEpochForHeight(int nFinalizedHeight)
{
    if (nFinalizedHeight < 0 || nFinalizedHeight == std::numeric_limits<int>::max())
        return -1;
    return GetEpochForHeight(nFinalizedHeight + 1) - 1;
}

/** Resolve the finalized epoch anchor. Nothing finalized yet is a deterministic premature
 * verdict; only an unrecoverable expected record is a transient local failure. */
// fRequireCurveRoot: an IV5-root caller must not skip epochs with an empty legacy curve root.
static FinalityResult ResolveFinalityAnchorForContext(
    CTxDB& txdb, int nContextHeight, int nLiveFinalizedHeight,
    CEpochState& stateOut, bool fRequireCurveRoot = true,
    bool fAllowDeepUnfinalizedAnchor = false)
{
    int nFinalizedHeight = 0;
    if (nContextHeight >= 0)
    {
        const int nAsOfEpoch = GetEpochForHeight(nContextHeight) - 1;
        const bool fHaveProgress =
            nContextHeight >= FORK_HEIGHT_EPOCH_STATE_V2
                ? g_dagManager.TryGetDeterministicFinalizedHeight(
                      txdb, nAsOfEpoch, nFinalizedHeight)
                : g_dagManager.TryGetDeterministicFinalizedHeight(
                      nAsOfEpoch, nFinalizedHeight);
        if (!fHaveProgress)
            return FINALITY_RESULT_LOCAL_STATE;
        if (nFinalizedHeight <= 0)
            return FINALITY_RESULT_INVALID;

        const bool fHaveState =
            nContextHeight >= FORK_HEIGHT_EPOCH_STATE_V2
                ? g_dagManager.GetFinalizedEpochStateAsOf(
                      txdb, nContextHeight, stateOut)
                : g_dagManager.GetFinalizedEpochStateAsOf(
                      nContextHeight, stateOut);
        if (!fHaveState)
            return FINALITY_RESULT_LOCAL_STATE;
        // The finalized epoch is the last one ending at or below the finalized boundary.
        const int nFinalizedEpoch = GetFinalizedEpochForHeight(nFinalizedHeight);
        if (stateOut.nEpoch == nFinalizedEpoch)
        {
            if (stateOut.nHeightEnd > nFinalizedHeight)
                return FINALITY_RESULT_LOCAL_STATE;
            return FINALITY_RESULT_OK;
        }
        // Newer than the finalized epoch: GetFinalizedEpochStateAsOf also accepts an
        // epoch deep enough to stand without finality, so this is the answer, not a
        // mismatch. Pinning to the finalized epoch would stall voting while finality lags.
        if (!fAllowDeepUnfinalizedAnchor ||
            stateOut.nEpoch < nFinalizedEpoch ||
            stateOut.nHeightEnd <= 0 ||
            nContextHeight - stateOut.nHeightEnd <
                EPOCHSTATE_VNEXT_MIN_UNFINALIZED_ANCHOR_DEPTH)
            return FINALITY_RESULT_LOCAL_STATE;
        return FINALITY_RESULT_OK;
    }

    if (nLiveFinalizedHeight <= 0)
        return FINALITY_RESULT_INVALID;
    if (!g_dagManager.GetLastFinalizedEpochState(stateOut, fRequireCurveRoot) ||
        stateOut.nEpoch != GetFinalizedEpochForHeight(nLiveFinalizedHeight))
        return FINALITY_RESULT_LOCAL_STATE;
    return FINALITY_RESULT_OK;
}


// ---------------------------------------------------------------------------
// POEM Entropy
// ---------------------------------------------------------------------------

uint256 GetBlockEntropy(const uint256& hashValue)
{
    uint256 comp = ~hashValue;
    if (comp == 0)
        return 0;

    CBigNum bnComp(comp);
    unsigned int nBitSize = bnComp.bitSize();

    uint256 result = 0;
    result = (uint64_t)nBitSize << 32;

    if (nBitSize > 33)
    {
        uint256 shifted = comp >> (nBitSize - 33);
        uint32_t nFracBits = (uint32_t)(shifted.Get64(0) & 0xFFFFFFFF);
        result += nFracBits;
    }

    return result;
}

// Coin-age over nEpochUnits at nRatePerCoinYear. Integer truncation is deterministic: the
// note and certificate proofs reproduce these exact quotients and remainders.
int64_t GetFinalityVoteReward(int64_t nVoteWeight, int nEpochUnits, int64_t nRatePerCoinYear)
{
    if (nVoteWeight <= 0 || nEpochUnits <= 0 || nRatePerCoinYear <= 0)
        return 0;

    CBigNum bnCoinAge = CBigNum(nVoteWeight) * nEpochUnits / COIN / (24 * 60 * 60);
    uint64_t nCoinAge = bnCoinAge.getuint64();
    CBigNum bnReward = CBigNum(nCoinAge) * nRatePerCoinYear / 365;
    uint64_t nReward = bnReward.getuint64();
    if (nReward > (uint64_t)MAX_MONEY)
        return MAX_MONEY;
    return (int64_t)nReward;
}

int64_t GetFinalityVoteRewardAtHeight(int64_t nVoteWeight, int nHeight)
{
    return GetFinalityVoteReward(nVoteWeight, GetFinalityRewardUnits(nHeight),
                                 GetFinalityVoteRate(nHeight));
}

static std::string ToLowerASCII(std::string str)
{
    std::transform(str.begin(), str.end(), str.begin(),
                   [](unsigned char c) { return (char)std::tolower(c); });
    return str;
}

static bool ParsePositiveIntStrict(const std::string& strValue, int& nOut)
{
    if (strValue.empty())
        return false;
    for (char ch : strValue)
    {
        if (!std::isdigit((unsigned char)ch))
            return false;
    }
    char* endp = NULL;
    long nParsed = std::strtol(strValue.c_str(), &endp, 10);
    if (!endp || *endp != '\0' || nParsed <= 0 || nParsed > FINALITY_MAX_TALLY_COMMITTEE)
        return false;
    nOut = (int)nParsed;
    return true;
}

static bool ParseCompressedTallyPubKey(const std::string& strKey, CPubKey& pubKeyOut)
{
    if (!IsHex(strKey))
        return false;
    std::vector<unsigned char> vchKey = ParseHex(strKey);
    if (vchKey.size() != 33)
        return false;
    CPubKey pubkey(vchKey);
    if (!pubkey.IsValid() || !pubkey.IsCompressed())
        return false;
    pubKeyOut = pubkey;
    return true;
}

bool GetFinalityTallyPrivateKey(CKey& keyOut)
{
    std::string strPrivKey = GetArg("-finalitytallyprivkey", "");
    if (strPrivKey.empty() || !IsHex(strPrivKey))
        return false;

    std::vector<unsigned char> vchSecret = ParseHex(strPrivKey);
    if (vchSecret.size() != 32)
        return false;

    CKey key;
    key.Set(vchSecret.begin(), vchSecret.end(), true);
    if (!key.IsValid())
        return false;

    keyOut = key;
    return true;
}

uint256 ComputeFinalityTallyCommitteeHash(int nM,
                                          const std::vector<CPubKey>& vPubKeys)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova/Finality/TallyCommittee/v2");
    ss << nM;
    ss << (int)vPubKeys.size();
    for (const CPubKey& pubkey : vPubKeys)
        ss << std::vector<unsigned char>(pubkey.begin(), pubkey.end());
    return ss.GetHash();
}

bool VerifyMofNCommitteeSignatures(const std::vector<CPubKey>& vCommitteePubKeys,
                                   int nThreshold,
                                   const std::vector<uint16_t>& vSignerIndexes,
                                   const std::vector<std::vector<unsigned char> >& vSignerSigs,
                                   const uint256& hashDigest,
                                   std::string* pstrError)
{
    auto reject = [&](const std::string& s) -> bool {
        if (pstrError) *pstrError = s;
        return false;
    };
    const int nN = (int)vCommitteePubKeys.size();
    if (nThreshold <= 0 || nThreshold > nN)
        return reject("invalid committee threshold");
    if (vSignerIndexes.size() != vSignerSigs.size())
        return reject("signer index/signature count mismatch");
    if ((int)vSignerIndexes.size() < nThreshold)
        return reject("fewer than M committee signatures");
    if ((int)vSignerIndexes.size() > nN)
        return reject("more committee signatures than members");

    // Distinct, in-range, ascending (canonical ordering prevents duplicate-index
    // and reordering malleability).
    std::set<uint16_t> setSeen;
    uint16_t nPrev = 0;
    bool fFirst = true;
    for (size_t k = 0; k < vSignerIndexes.size(); k++)
    {
        uint16_t idx = vSignerIndexes[k];
        if (idx >= nN)
            return reject("committee signer index out of range");
        if (!fFirst && idx <= nPrev)
            return reject("committee signer indexes not strictly ascending/distinct");
        if (!setSeen.insert(idx).second)
            return reject("duplicate committee signer index");
        nPrev = idx;
        fFirst = false;
        const CPubKey& pub = vCommitteePubKeys[idx];
        if (!pub.IsValid() || !pub.Verify(hashDigest, vSignerSigs[k]))
            return reject("committee member signature invalid");
    }
    return true;
}


bool AssembleCertificateFromSignatures(CFinalityTallyCertificate& cert,
                                       const std::map<uint16_t, std::vector<unsigned char> >& collected,
                                       const std::vector<CPubKey>& vCommittee,
                                       int nThreshold,
                                       const uint256& setHash)
{
    // v3 is the FLOOR the signer-set needs, not the version. A v4 note certificate's
    // signature digest covers its note fields, so forcing 3 here would compute a digest
    // nobody signed and discard every collected signature.
    if (cert.nVersion < 3)
        cert.nVersion = 3;
    cert.committeeSetHash = setHash;
    cert.vSignerIndexes.clear();
    cert.vSignerSigs.clear();
    uint256 digest = cert.GetSignatureDigest();
    // collected is std::map => keys already ascending; keep only valid sigs.
    for (std::map<uint16_t, std::vector<unsigned char> >::const_iterator it = collected.begin();
         it != collected.end(); ++it)
    {
        uint16_t idx = it->first;
        if (idx >= vCommittee.size())
            continue;
        if (!vCommittee[idx].IsValid() || !vCommittee[idx].Verify(digest, it->second))
            continue;
        cert.vSignerIndexes.push_back(idx);
        cert.vSignerSigs.push_back(it->second);
    }
    return (int)cert.vSignerIndexes.size() >= nThreshold &&
           CheckTallyCertificateCommitteeSignatures(cert, vCommittee, nThreshold, setHash, NULL);
}


bool GetCanonicalFinalityCommittee(CTxDB& txdb, int nEpoch,
                                   std::vector<CPubKey>& vCommitteeOut,
                                   int& nMOut,
                                   uint256& setHashOut)
{
    (void)txdb;
    (void)nEpoch;
    vCommitteeOut.clear();
    nMOut = 0;
    setHashOut = 0;
    return false;
}

// A committee signature is part of a certificate's identity, so an unenforced
// encoding lets a third party re-encode it and change the certificate hash
// without its signers. Our own signer already emits low-S DER.
static bool IsCanonicalCommitteeSignature(const std::vector<unsigned char>& vchSig)
{
    if (!IsDERSignature(vchSig, false))
        return false;
    const unsigned int nLenR = vchSig[3];
    if (vchSig.size() < (size_t)6 + nLenR)
        return false;
    const unsigned int nLenS = vchSig[5 + nLenR];
    if (vchSig.size() < (size_t)6 + nLenR + nLenS)
        return false;
    return CKey::CheckSignatureElement(&vchSig[6 + nLenR], nLenS, true);
}

bool CheckTallyCertificateCommitteeSignatures(const CFinalityTallyCertificate& cert,
                                              const std::vector<CPubKey>& vCommittee,
                                              int nThreshold,
                                              const uint256& setHash,
                                              std::string* pstrError)
{
    auto reject = [&](const std::string& s) -> bool {
        if (pstrError) *pstrError = s;
        return false;
    };
    if (cert.nVersion < 3)
        return reject("tally certificate predates committee signer-set (version < 3)");
    if (cert.committeeSetHash != setHash)
        return reject("tally certificate committee-set hash does not match canonical committee");
    if (cert.nHeight >= FORK_HEIGHT_COMMITTEE_SIG_CANONICAL)
    {
        for (size_t i = 0; i < cert.vSignerSigs.size(); i++)
        {
            if (!IsCanonicalCommitteeSignature(cert.vSignerSigs[i]))
                return reject("tally certificate carries a non-canonical committee signature");
        }
    }
    return VerifyMofNCommitteeSignatures(vCommittee, nThreshold,
                                         cert.vSignerIndexes, cert.vSignerSigs,
                                         cert.GetSignatureDigest(), pstrError);
}

bool ParseFinalityTallyThreshold(const std::string& strThreshold, int& nMOut, int& nNOut)
{
    nMOut = 0;
    nNOut = 0;
    size_t nSep = strThreshold.find("-of-");
    if (nSep == std::string::npos)
        return false;

    int nM = 0;
    int nN = 0;
    if (!ParsePositiveIntStrict(strThreshold.substr(0, nSep), nM) ||
        !ParsePositiveIntStrict(strThreshold.substr(nSep + 4), nN))
        return false;
    if (nM > nN)
        return false;

    nMOut = nM;
    nNOut = nN;
    return true;
}

CFinalityTallyConfig GetFinalityTallyConfig()
{
    CFinalityTallyConfig config;
    config.strMode = ToLowerASCII(GetArg("-finalitytallymode", "off"));
    if (config.strMode == "off")
    {
        config.fEnabled = false;
    }
    else if (config.strMode == "committee" || config.strMode == "auto")
    {
        config.fEnabled = true;
    }
    else
    {
        config.fModeValid = false;
        config.strMode = "off";
        config.fEnabled = false;
    }

    std::vector<std::string> vPubKeyArgs;
    std::map<std::string, std::vector<std::string> >::const_iterator itPubKeys =
        mapMultiArgs.find("-finalitytallypubkey");
    if (itPubKeys != mapMultiArgs.end())
        vPubKeyArgs = itPubKeys->second;
    else
    {
        std::string strSinglePubKey = GetArg("-finalitytallypubkey", "");
        if (!strSinglePubKey.empty())
            vPubKeyArgs.push_back(strSinglePubKey);
    }

    config.fPubKeyConfigured = !vPubKeyArgs.empty();
    std::set<CPubKey> setPubKeys;
    bool fPubKeysValid = config.fPubKeyConfigured;
    for (const std::string& strPubKey : vPubKeyArgs)
    {
        CPubKey pubkey;
        if (!ParseCompressedTallyPubKey(strPubKey, pubkey) ||
            !setPubKeys.insert(pubkey).second)
        {
            fPubKeysValid = false;
            break;
        }
        config.vCommitteePubKeys.push_back(pubkey);
    }

    std::string strPrivKey = GetArg("-finalitytallyprivkey", "");
    config.fPrivKeyConfigured = !strPrivKey.empty();
    config.fThresholdValid = ParseFinalityTallyThreshold(
        ToLowerASCII(GetArg("-finalitytallythreshold", "")),
        config.nThresholdM,
        config.nThresholdN);
    if (config.fThresholdValid &&
        fPubKeysValid &&
        config.nThresholdN == (int)config.vCommitteePubKeys.size())
    {
        config.fCommitteeValid = true;
        config.committeeSetHash = ComputeFinalityTallyCommitteeHash(config.nThresholdM,
                                                                    config.vCommitteePubKeys);
    }

    if (config.fPrivKeyConfigured)
    {
        CKey key;
        if (GetFinalityTallyPrivateKey(key))
        {
            CPubKey pubkey = key.GetPubKey();
            if (pubkey.IsValid())
            {
                config.fPrivKeyValid = true;
                for (size_t i = 0; i < config.vCommitteePubKeys.size(); i++)
                {
                    if (config.vCommitteePubKeys[i] == pubkey)
                    {
                        config.nLocalCommitteeIndex = (int)i;
                        break;
                    }
                }
            }
        }
    }

    config.fEncryptedTallyReady = config.fCommitteeValid;
    return config;
}

static uint256 FinalityScalarFromBytesBE(const std::vector<unsigned char>& vch)
{
    uint256 out = 0;
    if (vch.empty())
        return out;
    unsigned char be[32];
    memset(be, 0, sizeof(be));
    size_t nCopy = std::min(vch.size(), sizeof(be));
    memcpy(be + sizeof(be) - nCopy, &vch[vch.size() - nCopy], nCopy);
    unsigned char* le = out.begin();
    for (int i = 0; i < 32; i++)
        le[i] = be[31 - i];
    return FieldReduce(out);
}

static uint256 FieldNeg(const uint256& value)
{
    return FieldSub(FieldFromUint64(0), value);
}

static void FinalityScalarToBytesBE(const uint256& scalar,
                                    std::vector<unsigned char>& vchOut)
{
    vchOut.assign(32, 0);
    const unsigned char* le = scalar.begin();
    for (int i = 0; i < 32; i++)
        vchOut[i] = le[31 - i];
}

static bool FinalityScalarToMoney(const uint256& scalar, int64_t& nOut)
{
    const unsigned char* le = scalar.begin();
    for (int i = 8; i < 32; i++)
    {
        if (le[i] != 0)
            return false;
    }

    uint64_t nValue = 0;
    for (int i = 0; i < 8; i++)
        nValue |= ((uint64_t)le[i]) << (8 * i);
    if (nValue > (uint64_t)MAX_MONEY)
        return false;
    nOut = (int64_t)nValue;
    return true;
}

static bool FinalityRandomScalar(uint256& scalarOut)
{
    unsigned char buf[32];
    if (RAND_bytes(buf, sizeof(buf)) != 1)
        return false;
    std::vector<unsigned char> vch(buf, buf + sizeof(buf));
    scalarOut = FinalityScalarFromBytesBE(vch);
    OPENSSL_cleanse(buf, sizeof(buf));
    return true;
}

static bool FinalityBuildShamirPolynomial(const uint256& secret,
                                          int nDegree,
                                          std::vector<uint256>& vCoeffOut)
{
    if (nDegree < 0)
        return false;
    vCoeffOut.assign(nDegree + 1, uint256(0));
    vCoeffOut[0] = secret;
    for (int i = 1; i <= nDegree; i++)
    {
        if (!FinalityRandomScalar(vCoeffOut[i]))
            return false;
    }
    return true;
}

static bool FinalityEvaluatePolynomial(const std::vector<uint256>& vCoeff,
                                       int nX,
                                       uint256& yOut)
{
    if (vCoeff.empty() || nX <= 0)
        return false;
    uint256 x = FieldFromUint64((uint64_t)nX);
    uint256 power = FieldFromUint64(1);
    yOut = vCoeff[0];
    for (size_t i = 1; i < vCoeff.size(); i++)
    {
        power = FieldMul(power, x);
        yOut = FieldAdd(yOut, FieldMul(vCoeff[i], power));
    }
    return true;
}

static bool FinalityDeriveECDHKey(const CKey& keyPrivate,
                                  const CPubKey& pubECDHPeer,
                                  const CPubKey& pubRecipient,
                                  const CPubKey& pubEphemeral,
                                  int nRecipientIndex,
                                  const uint256& committeeSetHash,
                                  std::vector<unsigned char>& vchKeyOut)
{
    if (!keyPrivate.IsValid() ||
        !pubECDHPeer.IsValid() || !pubECDHPeer.IsCompressed() ||
        !pubRecipient.IsValid() || !pubRecipient.IsCompressed() ||
        !pubEphemeral.IsValid() || !pubEphemeral.IsCompressed())
        return false;

    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    if (!group)
        return false;
    BN_CTX* ctx = BN_CTX_new();
    if (!ctx)
    {
        EC_GROUP_free(group);
        return false;
    }

    BIGNUM* bnPriv = BN_bin2bn(keyPrivate.begin(), 32, NULL);
    EC_POINT* peerPoint = EC_POINT_new(group);
    EC_POINT* sharedPoint = EC_POINT_new(group);
    bool fOk = false;
    unsigned char sharedBytes[33];
    memset(sharedBytes, 0, sizeof(sharedBytes));

    if (bnPriv && peerPoint && sharedPoint &&
        EC_POINT_oct2point(group, peerPoint, pubECDHPeer.begin(), pubECDHPeer.size(), ctx) == 1 &&
        EC_POINT_is_on_curve(group, peerPoint, ctx) == 1 &&
        !EC_POINT_is_at_infinity(group, peerPoint) &&
        EC_POINT_mul(group, sharedPoint, NULL, peerPoint, bnPriv, ctx) == 1 &&
        !EC_POINT_is_at_infinity(group, sharedPoint) &&
        EC_POINT_point2oct(group, sharedPoint, POINT_CONVERSION_COMPRESSED,
                           sharedBytes, sizeof(sharedBytes), ctx) == sizeof(sharedBytes))
    {
        CHashWriter ss(SER_GETHASH, 0);
        ss << std::string("Innova/Finality/TallyShareECDH/v2");
        for (size_t i = 0; i < sizeof(sharedBytes); i++)
            ss << sharedBytes[i];
        ss << std::vector<unsigned char>(pubEphemeral.begin(), pubEphemeral.end());
        ss << std::vector<unsigned char>(pubRecipient.begin(), pubRecipient.end());
        ss << committeeSetHash;
        ss << nRecipientIndex;
        uint256 hashKey = ss.GetHash();
        vchKeyOut.assign(hashKey.begin(), hashKey.begin() + 32);
        fOk = true;
    }

    OPENSSL_cleanse(sharedBytes, sizeof(sharedBytes));
    if (sharedPoint) EC_POINT_free(sharedPoint);
    if (peerPoint) EC_POINT_free(peerPoint);
    if (bnPriv) BN_clear_free(bnPriv);
    BN_CTX_free(ctx);
    EC_GROUP_free(group);
    return fOk;
}

static std::vector<unsigned char> BuildFinalityTallyShareAAD(const CFinalityTallyShare& share,
                                                             int nRecipientIndex,
                                                             const CPubKey& pubEphemeral)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << std::string("Innova/Finality/TallyShareAAD/v2");
    ss << share.nEpoch;
    ss << share.voteNullifier;
    ss << share.hashBlock;
    ss << share.hashCurveRoot;
    ss << share.hashNullifierRoot;
    ss << share.stakeWeightCommitment;
    ss << share.rewardCommitment;
    ss << share.committeeSetHash;
    ss << nRecipientIndex;
    ss << std::vector<unsigned char>(pubEphemeral.begin(), pubEphemeral.end());
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

static std::vector<unsigned char> BuildFinalityTallyAggregatePartialAAD(const CFinalityTallyAggregatePartial& partial,
                                                                        int nRecipientIndex,
                                                                        const CPubKey& pubEphemeral)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << std::string("Innova/Finality/TallyAggregatePartialAAD/v2");
    ss << partial.nEpoch;
    ss << partial.hashBlock;
    ss << partial.hashCurveRoot;
    ss << partial.hashNullifierRoot;
    ss << partial.committeeSetHash;
    ss << partial.nSourceIndex;
    ss << partial.vTallyShareHashes;
    ss << nRecipientIndex;
    ss << std::vector<unsigned char>(pubEphemeral.begin(), pubEphemeral.end());
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

bool BuildEncryptedFinalityTallyShares(CFinalityTallyShare& share,
                                       int64_t nWeight,
                                       int64_t nReward,
                                       const std::vector<unsigned char>& vchWeightBlind,
                                       const std::vector<unsigned char>& vchRewardBlind,
                                       const CFinalityTallyConfig& config)
{
    if (!config.fCommitteeValid ||
        config.nThresholdM <= 0 ||
        config.nThresholdM > (int)config.vCommitteePubKeys.size() ||
        vchWeightBlind.size() != BLINDING_FACTOR_SIZE ||
        vchRewardBlind.size() != BLINDING_FACTOR_SIZE ||
        nWeight < 0 || nReward < 0 ||
        share.nVersion != 2 ||
        share.nEpoch < 0 ||
        share.voteNullifier == 0 ||
        share.hashBlock == 0 ||
        share.hashCurveRoot == 0 ||
        share.hashNullifierRoot == 0 ||
        share.committeeSetHash != config.committeeSetHash ||
        share.stakeWeightCommitment.IsNull() ||
        share.rewardCommitment.IsNull())
        return false;

    uint256 weightSecret = FieldFromUint64((uint64_t)nWeight);
    uint256 rewardSecret = FieldFromUint64((uint64_t)nReward);
    uint256 weightBlindSecret = FinalityScalarFromBytesBE(vchWeightBlind);
    uint256 rewardBlindSecret = FinalityScalarFromBytesBE(vchRewardBlind);

    share.vEncryptedRecipientShares.clear();
    share.vEncryptedRecipientShares.reserve(config.vCommitteePubKeys.size());
    int nDegree = config.nThresholdM - 1;
    std::vector<uint256> vWeightPoly;
    std::vector<uint256> vRewardPoly;
    std::vector<uint256> vWeightBlindPoly;
    std::vector<uint256> vRewardBlindPoly;
    if (!FinalityBuildShamirPolynomial(weightSecret, nDegree, vWeightPoly) ||
        !FinalityBuildShamirPolynomial(rewardSecret, nDegree, vRewardPoly) ||
        !FinalityBuildShamirPolynomial(weightBlindSecret, nDegree, vWeightBlindPoly) ||
        !FinalityBuildShamirPolynomial(rewardBlindSecret, nDegree, vRewardBlindPoly))
        return false;

    for (size_t i = 0; i < config.vCommitteePubKeys.size(); i++)
    {
        int nRecipientIndex = (int)i;
        int nX = nRecipientIndex + 1;
        uint256 evalWeight, evalReward, evalWeightBlind, evalRewardBlind;
        if (!FinalityEvaluatePolynomial(vWeightPoly, nX, evalWeight) ||
            !FinalityEvaluatePolynomial(vRewardPoly, nX, evalReward) ||
            !FinalityEvaluatePolynomial(vWeightBlindPoly, nX, evalWeightBlind) ||
            !FinalityEvaluatePolynomial(vRewardBlindPoly, nX, evalRewardBlind))
            return false;

        CKey ephemeralKey;
        ephemeralKey.MakeNewKey(true);
        CPubKey ephemeralPubKey = ephemeralKey.GetPubKey();
        if (!ephemeralKey.IsValid() || !ephemeralPubKey.IsValid() || !ephemeralPubKey.IsCompressed())
            return false;

        std::vector<unsigned char> vchKey;
        if (!FinalityDeriveECDHKey(ephemeralKey, config.vCommitteePubKeys[i],
                                   config.vCommitteePubKeys[i],
                                   ephemeralPubKey, nRecipientIndex,
                                   config.committeeSetHash, vchKey))
            return false;

        CDataStream ssPlain(SER_NETWORK, PROTOCOL_VERSION);
        ssPlain << (uint32_t)2;
        ssPlain << nRecipientIndex;
        ssPlain << nX;
        ssPlain << evalWeight;
        ssPlain << evalReward;
        ssPlain << evalWeightBlind;
        ssPlain << evalRewardBlind;
        std::vector<unsigned char> vchPlain(ssPlain.begin(), ssPlain.end());
        std::vector<unsigned char> vchAAD = BuildFinalityTallyShareAAD(share, nRecipientIndex, ephemeralPubKey);
        std::vector<unsigned char> vchCiphertext;
        if (!ChaCha20Poly1305Encrypt(vchKey, vchPlain, vchAAD, vchCiphertext))
        {
            OPENSSL_cleanse(vchKey.data(), vchKey.size());
            return false;
        }
        OPENSSL_cleanse(vchKey.data(), vchKey.size());

        CDataStream ssOut(SER_NETWORK, PROTOCOL_VERSION);
        ssOut << (uint32_t)2;
        ssOut << nRecipientIndex;
        ssOut << std::vector<unsigned char>(ephemeralPubKey.begin(), ephemeralPubKey.end());
        ssOut << vchCiphertext;
        share.vEncryptedRecipientShares.push_back(std::vector<unsigned char>(ssOut.begin(), ssOut.end()));
    }

    return share.vEncryptedRecipientShares.size() == config.vCommitteePubKeys.size();
}

static bool ParseEncryptedRecipientShare(const std::vector<unsigned char>& vchEncrypted,
                                         uint32_t& nVersionOut,
                                         int& nRecipientIndexOut,
                                         CPubKey& pubEphemeralOut,
                                         std::vector<unsigned char>& vchCiphertextOut)
{
    try {
        CDataStream ss(vchEncrypted, SER_NETWORK, PROTOCOL_VERSION);
        std::vector<unsigned char> vchEphemeral;
        ss >> nVersionOut;
        ss >> nRecipientIndexOut;
        ss >> vchEphemeral;
        ss >> vchCiphertextOut;
        if (nVersionOut != 2 ||
            nRecipientIndexOut < 0 ||
            vchEphemeral.size() != 33 ||
            vchCiphertextOut.size() < 28)
            return false;
        pubEphemeralOut = CPubKey(vchEphemeral);
        return pubEphemeralOut.IsValid() && pubEphemeralOut.IsCompressed();
    } catch (const std::exception&) {
        return false;
    }
}

bool DecryptFinalityTallyShareForRecipient(const CFinalityTallyShare& share,
                                           const CFinalityTallyConfig& config,
                                           const CKey& keyRecipient,
                                           int nRecipientIndex,
                                           CFinalityTallyPlainShare& plainOut)
{
    if (nRecipientIndex < 0 ||
        nRecipientIndex >= (int)config.vCommitteePubKeys.size() ||
        nRecipientIndex >= (int)share.vEncryptedRecipientShares.size() ||
        share.nVersion != 2 ||
        share.committeeSetHash != config.committeeSetHash ||
        !keyRecipient.IsValid())
        return false;

    CPubKey pubRecipient = keyRecipient.GetPubKey();
    if (!pubRecipient.IsValid() || !pubRecipient.IsCompressed() ||
        pubRecipient != config.vCommitteePubKeys[nRecipientIndex])
        return false;

    uint32_t nEnvelopeVersion = 0;
    int nEnvelopeRecipient = -1;
    CPubKey pubEphemeral;
    std::vector<unsigned char> vchCiphertext;
    if (!ParseEncryptedRecipientShare(share.vEncryptedRecipientShares[nRecipientIndex],
                                      nEnvelopeVersion,
                                      nEnvelopeRecipient,
                                      pubEphemeral,
                                      vchCiphertext))
        return false;
    if (nEnvelopeRecipient != nRecipientIndex)
        return false;

    std::vector<unsigned char> vchKey;
    if (!FinalityDeriveECDHKey(keyRecipient, pubEphemeral,
                               pubRecipient, pubEphemeral,
                               nRecipientIndex, config.committeeSetHash,
                               vchKey))
        return false;

    std::vector<unsigned char> vchAAD = BuildFinalityTallyShareAAD(share, nRecipientIndex, pubEphemeral);
    std::vector<unsigned char> vchPlain;
    bool fOk = ChaCha20Poly1305Decrypt(vchCiphertext, vchKey, vchAAD, vchPlain);
    OPENSSL_cleanse(vchKey.data(), vchKey.size());
    if (!fOk)
        return false;

    try {
        CDataStream ss(vchPlain, SER_NETWORK, PROTOCOL_VERSION);
        uint32_t nPlainVersion = 0;
        ss >> nPlainVersion;
        ss >> plainOut.nRecipientIndex;
        ss >> plainOut.nX;
        ss >> plainOut.evalWeight;
        ss >> plainOut.evalReward;
        ss >> plainOut.evalWeightBlind;
        ss >> plainOut.evalRewardBlind;
        if (nPlainVersion != 2 ||
            plainOut.nRecipientIndex != nRecipientIndex ||
            plainOut.nX != nRecipientIndex + 1)
            return false;
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

bool AggregateFinalityTallyPlainShares(const std::vector<CFinalityTallyPlainShare>& vShares,
                                       CFinalityTallyPlainShare& aggregateOut)
{
    if (vShares.empty())
        return false;

    aggregateOut = CFinalityTallyPlainShare();
    aggregateOut.nRecipientIndex = vShares[0].nRecipientIndex;
    aggregateOut.nX = vShares[0].nX;
    for (const CFinalityTallyPlainShare& share : vShares)
    {
        if (share.nRecipientIndex != aggregateOut.nRecipientIndex ||
            share.nX != aggregateOut.nX ||
            share.nRecipientIndex < 0 ||
            share.nX <= 0)
            return false;
        aggregateOut.evalWeight = FieldAdd(aggregateOut.evalWeight, share.evalWeight);
        aggregateOut.evalReward = FieldAdd(aggregateOut.evalReward, share.evalReward);
        aggregateOut.evalWeightBlind = FieldAdd(aggregateOut.evalWeightBlind, share.evalWeightBlind);
        aggregateOut.evalRewardBlind = FieldAdd(aggregateOut.evalRewardBlind, share.evalRewardBlind);
    }
    return true;
}

static bool FinalityInterpolateAtZero(const std::vector<int>& vX,
                                      const std::vector<uint256>& vY,
                                      int nThreshold,
                                      uint256& secretOut)
{
    if (nThreshold <= 0 ||
        (int)vX.size() < nThreshold ||
        vX.size() != vY.size())
        return false;

    std::set<int> setX;
    secretOut = uint256(0);
    for (int i = 0; i < nThreshold; i++)
    {
        if (vX[i] <= 0 || !setX.insert(vX[i]).second)
            return false;

        uint256 xi = FieldFromUint64((uint64_t)vX[i]);
        uint256 coeff = FieldFromUint64(1);
        for (int j = 0; j < nThreshold; j++)
        {
            if (i == j)
                continue;
            uint256 xj = FieldFromUint64((uint64_t)vX[j]);
            uint256 denominator = FieldSub(xi, xj);
            if (denominator == uint256(0))
                return false;
            coeff = FieldMul(coeff, FieldMul(FieldNeg(xj), FieldInv(denominator)));
        }
        secretOut = FieldAdd(secretOut, FieldMul(vY[i], coeff));
    }
    return true;
}

bool RecoverFinalityTallySecrets(const std::vector<CFinalityTallyPlainShare>& vShares,
                                 int nThreshold,
                                 uint256& weightOut,
                                 uint256& rewardOut,
                                 uint256& weightBlindOut,
                                 uint256& rewardBlindOut)
{
    if (nThreshold <= 0 || (int)vShares.size() < nThreshold)
        return false;

    std::vector<int> vX;
    std::vector<uint256> vWeight;
    std::vector<uint256> vReward;
    std::vector<uint256> vWeightBlind;
    std::vector<uint256> vRewardBlind;
    vX.reserve(vShares.size());
    vWeight.reserve(vShares.size());
    vReward.reserve(vShares.size());
    vWeightBlind.reserve(vShares.size());
    vRewardBlind.reserve(vShares.size());

    for (const CFinalityTallyPlainShare& share : vShares)
    {
        if (share.nX <= 0)
            return false;
        vX.push_back(share.nX);
        vWeight.push_back(share.evalWeight);
        vReward.push_back(share.evalReward);
        vWeightBlind.push_back(share.evalWeightBlind);
        vRewardBlind.push_back(share.evalRewardBlind);
    }

    return FinalityInterpolateAtZero(vX, vWeight, nThreshold, weightOut) &&
           FinalityInterpolateAtZero(vX, vReward, nThreshold, rewardOut) &&
           FinalityInterpolateAtZero(vX, vWeightBlind, nThreshold, weightBlindOut) &&
           FinalityInterpolateAtZero(vX, vRewardBlind, nThreshold, rewardBlindOut);
}

bool BuildEncryptedFinalityTallyAggregatePartial(CFinalityTallyAggregatePartial& partial,
                                                 const CFinalityTallyPlainShare& aggregateShare,
                                                 const CFinalityTallyConfig& config,
                                                 const CKey& keySource)
{
    if (!config.fCommitteeValid ||
        config.nThresholdM <= 0 ||
        config.nThresholdM > (int)config.vCommitteePubKeys.size() ||
        aggregateShare.nRecipientIndex < 0 ||
        aggregateShare.nRecipientIndex >= (int)config.vCommitteePubKeys.size() ||
        aggregateShare.nX != aggregateShare.nRecipientIndex + 1 ||
        partial.nVersion != 2 ||
        partial.nEpoch < 0 ||
        partial.hashBlock == 0 ||
        partial.hashCurveRoot == 0 ||
        partial.hashNullifierRoot == 0 ||
        partial.committeeSetHash != config.committeeSetHash ||
        partial.vTallyShareHashes.empty() ||
        partial.vTallyShareHashes.size() > FINALITY_MAX_VOTES ||
        !keySource.IsValid())
        return false;

    std::set<uint256> setShareHashes;
    for (const uint256& hashShare : partial.vTallyShareHashes)
    {
        if (hashShare == 0 || !setShareHashes.insert(hashShare).second)
            return false;
    }

    CPubKey pubSource = keySource.GetPubKey();
    if (!pubSource.IsValid() || !pubSource.IsCompressed() ||
        pubSource != config.vCommitteePubKeys[aggregateShare.nRecipientIndex])
        return false;

    partial.nVersion = 3; // D1.1: signed partials
    partial.nSourceIndex = aggregateShare.nRecipientIndex;
    partial.vEncryptedRecipientPartials.clear();
    partial.vEncryptedRecipientPartials.reserve(config.vCommitteePubKeys.size());

    for (size_t i = 0; i < config.vCommitteePubKeys.size(); i++)
    {
        int nRecipientIndex = (int)i;
        CKey ephemeralKey;
        ephemeralKey.MakeNewKey(true);
        CPubKey ephemeralPubKey = ephemeralKey.GetPubKey();
        if (!ephemeralKey.IsValid() || !ephemeralPubKey.IsValid() || !ephemeralPubKey.IsCompressed())
            return false;

        std::vector<unsigned char> vchKey;
        if (!FinalityDeriveECDHKey(ephemeralKey, config.vCommitteePubKeys[i],
                                   config.vCommitteePubKeys[i],
                                   ephemeralPubKey, nRecipientIndex,
                                   config.committeeSetHash, vchKey))
            return false;

        CDataStream ssPlain(SER_NETWORK, PROTOCOL_VERSION);
        ssPlain << (uint32_t)2;
        ssPlain << aggregateShare.nRecipientIndex;
        ssPlain << aggregateShare.nX;
        ssPlain << aggregateShare.evalWeight;
        ssPlain << aggregateShare.evalReward;
        ssPlain << aggregateShare.evalWeightBlind;
        ssPlain << aggregateShare.evalRewardBlind;
        std::vector<unsigned char> vchPlain(ssPlain.begin(), ssPlain.end());
        std::vector<unsigned char> vchAAD = BuildFinalityTallyAggregatePartialAAD(partial,
                                                                                  nRecipientIndex,
                                                                                  ephemeralPubKey);
        std::vector<unsigned char> vchCiphertext;
        if (!ChaCha20Poly1305Encrypt(vchKey, vchPlain, vchAAD, vchCiphertext))
        {
            OPENSSL_cleanse(vchKey.data(), vchKey.size());
            return false;
        }
        OPENSSL_cleanse(vchKey.data(), vchKey.size());

        CDataStream ssOut(SER_NETWORK, PROTOCOL_VERSION);
        ssOut << (uint32_t)2;
        ssOut << nRecipientIndex;
        ssOut << std::vector<unsigned char>(ephemeralPubKey.begin(), ephemeralPubKey.end());
        ssOut << vchCiphertext;
        partial.vEncryptedRecipientPartials.push_back(std::vector<unsigned char>(ssOut.begin(), ssOut.end()));
    }

    if (partial.vEncryptedRecipientPartials.size() != config.vCommitteePubKeys.size())
        return false;

    // D1.1: authenticate the source member over the partial content.
    if (!keySource.Sign(partial.GetContentDigest(), partial.vchSourceSig) ||
        partial.vchSourceSig.empty())
        return false;
    return true;
}

bool DecryptFinalityTallyAggregatePartialForRecipient(const CFinalityTallyAggregatePartial& partial,
                                                      const CFinalityTallyConfig& config,
                                                      const CKey& keyRecipient,
                                                      int nRecipientIndex,
                                                      CFinalityTallyPlainShare& plainOut)
{
    if (nRecipientIndex < 0 ||
        nRecipientIndex >= (int)config.vCommitteePubKeys.size() ||
        nRecipientIndex >= (int)partial.vEncryptedRecipientPartials.size() ||
        (partial.nVersion != 2 && partial.nVersion != 3) ||
        partial.committeeSetHash != config.committeeSetHash ||
        partial.nSourceIndex < 0 ||
        partial.nSourceIndex >= (int)config.vCommitteePubKeys.size() ||
        !keyRecipient.IsValid())
        return false;

    CPubKey pubRecipient = keyRecipient.GetPubKey();
    if (!pubRecipient.IsValid() || !pubRecipient.IsCompressed() ||
        pubRecipient != config.vCommitteePubKeys[nRecipientIndex])
        return false;

    uint32_t nEnvelopeVersion = 0;
    int nEnvelopeRecipient = -1;
    CPubKey pubEphemeral;
    std::vector<unsigned char> vchCiphertext;
    if (!ParseEncryptedRecipientShare(partial.vEncryptedRecipientPartials[nRecipientIndex],
                                      nEnvelopeVersion,
                                      nEnvelopeRecipient,
                                      pubEphemeral,
                                      vchCiphertext))
        return false;
    if (nEnvelopeRecipient != nRecipientIndex)
        return false;

    std::vector<unsigned char> vchKey;
    if (!FinalityDeriveECDHKey(keyRecipient, pubEphemeral,
                               pubRecipient, pubEphemeral,
                               nRecipientIndex, config.committeeSetHash,
                               vchKey))
        return false;

    std::vector<unsigned char> vchAAD = BuildFinalityTallyAggregatePartialAAD(partial,
                                                                              nRecipientIndex,
                                                                              pubEphemeral);
    std::vector<unsigned char> vchPlain;
    bool fOk = ChaCha20Poly1305Decrypt(vchCiphertext, vchKey, vchAAD, vchPlain);
    OPENSSL_cleanse(vchKey.data(), vchKey.size());
    if (!fOk)
        return false;

    try {
        CDataStream ss(vchPlain, SER_NETWORK, PROTOCOL_VERSION);
        uint32_t nPlainVersion = 0;
        ss >> nPlainVersion;
        ss >> plainOut.nRecipientIndex;
        ss >> plainOut.nX;
        ss >> plainOut.evalWeight;
        ss >> plainOut.evalReward;
        ss >> plainOut.evalWeightBlind;
        ss >> plainOut.evalRewardBlind;
        if (nPlainVersion != 2 ||
            plainOut.nRecipientIndex != partial.nSourceIndex ||
            plainOut.nX != partial.nSourceIndex + 1)
            return false;
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

static bool CanonicalVoteHasExactEmptyPrivateProof(const CFinalityVote& vote)
{
    CDataStream actual(SER_NETWORK, PROTOCOL_VERSION);
    CDataStream expected(SER_NETWORK, PROTOCOL_VERSION);
    actual << vote.privateProof;
    expected << CPrivateFinalityVoteProof();
    return actual.size() == expected.size() &&
           std::equal(actual.begin(), actual.end(), expected.begin());
}

// The legacy-private fields a canonical certificate never carries, signer-set included.
// Schema 2 keeps the two signer vectors on the wire, pinned empty.
static bool CanonicalCertificateHasExactEmptyOmittedFields(
    const CFinalityTallyCertificate& cert)
{
    CFinalityTallyCertificate empty;
    CDataStream actual(SER_NETWORK, PROTOCOL_VERSION);
    CDataStream expected(SER_NETWORK, PROTOCOL_VERSION);
    actual << cert.activeWeightCommitment << cert.winningWeightCommitment
           << cert.rewardBudgetCommitment << cert.vTallyShareHashes
           << cert.vchAggregateThresholdProof << cert.vchRewardBudgetProof;
    expected << empty.activeWeightCommitment << empty.winningWeightCommitment
             << empty.rewardBudgetCommitment << empty.vTallyShareHashes
             << empty.vchAggregateThresholdProof << empty.vchRewardBudgetProof;
    actual << cert.vSignerIndexes << cert.vSignerSigs;
    expected << empty.vSignerIndexes << empty.vSignerSigs;
    return actual.size() == expected.size() &&
           std::equal(actual.begin(), actual.end(), expected.begin());
}

bool CCanonicalFinalityVoteEnvelope::FromLogical(const CFinalityVote& vote)
{
    if (!vote.IsCanonicalEnvelope() ||
        vote.nProofMode != FINALITY_PROOF_TRANSPARENT ||
        !CanonicalVoteHasExactEmptyPrivateProof(vote) ||
        vote.vStakeProof.size() > FINALITY_MAX_STAKE_PROOFS ||
        vote.vchPubKey.size() > 65 || vote.vchSig.size() > 80)
        return false;

    nLogicalVersion = FINALITY_CANONICAL_VOTE_VERSION;
    nEpoch = vote.nEpoch;
    hashBlock = vote.hashBlock;
    nHeight = vote.nHeight;
    nTime = vote.nTime;
    nVoteWeight = vote.nVoteWeight;
    nReward = vote.nReward;
    nullifier = vote.nullifier;
    vStakeProof = vote.vStakeProof;
    vchPubKey = vote.vchPubKey;
    vchSig = vote.vchSig;
    return true;
}

bool CCanonicalFinalityVoteEnvelope::ToLogical(CFinalityVote& voteOut) const
{
    if (nLogicalVersion != FINALITY_CANONICAL_VOTE_VERSION ||
        vStakeProof.size() > FINALITY_MAX_STAKE_PROOFS ||
        vchPubKey.size() > 65 || vchSig.size() > 80)
        return false;

    CFinalityVote vote;
    vote.nProofMode = FINALITY_PROOF_TRANSPARENT;
    vote.nEpoch = nEpoch;
    vote.hashBlock = hashBlock;
    vote.nHeight = nHeight;
    vote.nTime = nTime;
    vote.nVoteWeight = nVoteWeight;
    vote.nReward = nReward;
    vote.nullifier = nullifier;
    vote.vStakeProof = vStakeProof;
    vote.vchPubKey = vchPubKey;
    vote.vchSig = vchSig;
    vote.MarkCanonicalEnvelope();
    voteOut = vote;
    return true;
}

bool CCanonicalFinalityTallyCertificateEnvelope::FromLogical(
    const CFinalityTallyCertificate& cert)
{
    // Schema 2 exists only for a note-bearing v4 certificate; everything else keeps
    // schema 1 exactly, so no pre-F2 certificate changes its encoding.
    const bool fNoteSchema = (cert.nVersion == FINALITY_NOTE_CERT_VERSION);
    if (!cert.IsCanonicalEnvelope() || cert.HasPrivateWeight() ||
        cert.vVoteNullifiers.size() > FINALITY_CANONICAL_CERT_MAX_NULLIFIERS)
        return false;
    if (fNoteSchema)
    {
        if (!cert.HasNoteWeight() ||
            !CanonicalCertificateHasExactEmptyOmittedFields(cert))
            return false;
    }
    else
    {
        if (cert.nVersion < 1 || cert.nVersion > 2 ||
            !CanonicalCertificateHasExactEmptyOmittedFields(cert) ||
            !cert.vSignerIndexes.empty() || !cert.vSignerSigs.empty() ||
            cert.HasNoteWeight())
            return false;
    }

    nLogicalVersion = fNoteSchema ? FINALITY_CANONICAL_TALLY_CERT_VERSION_NOTE
                                  : FINALITY_CANONICAL_TALLY_CERT_VERSION;
    nCertificateVersion = cert.nVersion;
    vSignerIndexes = cert.vSignerIndexes;
    vSignerSigs = cert.vSignerSigs;
    hashNoteVoteRoot = cert.hashNoteVoteRoot;
    nNoteVoteCount = cert.nNoteVoteCount;
    nEpoch = cert.nEpoch;
    hashBlock = cert.hashBlock;
    nHeight = cert.nHeight;
    nTier = cert.nTier;
    nConsecutiveHardCount = cert.nConsecutiveHardCount;
    hashCurveRoot = cert.hashCurveRoot;
    hashNullifierRoot = cert.hashNullifierRoot;
    committeeSetHash = cert.committeeSetHash;
    nTransparentActiveWeight = cert.nTransparentActiveWeight;
    nTransparentWinningWeight = cert.nTransparentWinningWeight;
    nTransparentRewardBudget = cert.nTransparentRewardBudget;
    vVoteNullifiers = cert.vVoteNullifiers;
    return true;
}

bool CCanonicalFinalityTallyCertificateEnvelope::ToLogical(
    CFinalityTallyCertificate& certOut) const
{
    if (vVoteNullifiers.size() > FINALITY_CANONICAL_CERT_MAX_NULLIFIERS)
        return false;
    // Each schema admits exactly one certificate version, so a note-bearing cert can
    // never arrive under schema 1 and a transparent one can never arrive under 2.
    if (nLogicalVersion == FINALITY_CANONICAL_TALLY_CERT_VERSION)
    {
        if (nCertificateVersion < 1 || nCertificateVersion > 2)
            return false;
        // Schema 1 does not serialize these, so a non-empty one can only come from an
        // in-memory envelope; it must not smuggle a note side into a schema-1 cert.
        if (!vSignerIndexes.empty() || !vSignerSigs.empty() ||
            hashNoteVoteRoot != 0 || nNoteVoteCount != 0)
            return false;
    }
    else if (nLogicalVersion == FINALITY_CANONICAL_TALLY_CERT_VERSION_NOTE)
    {
        if (nCertificateVersion != FINALITY_NOTE_CERT_VERSION)
            return false;
        // The schema is only readable once note votes are live. IsValidBasic repeats
        // this on the decoded certificate; refusing it here keeps a pre-fork block
        // from carrying a well-formed object at all.
        if (!IsIV5NoteVoteActiveAtHeight(nHeight))
            return false;
        // No committee authorizes a note certificate.
        if (!vSignerIndexes.empty() || !vSignerSigs.empty())
            return false;
    }
    else
        return false;

    CFinalityTallyCertificate cert;
    cert.nVersion = nCertificateVersion;
    cert.vSignerIndexes = vSignerIndexes;
    cert.vSignerSigs = vSignerSigs;
    cert.hashNoteVoteRoot = hashNoteVoteRoot;
    cert.nNoteVoteCount = nNoteVoteCount;
    cert.nEpoch = nEpoch;
    cert.hashBlock = hashBlock;
    cert.nHeight = nHeight;
    cert.nTier = nTier;
    cert.nConsecutiveHardCount = nConsecutiveHardCount;
    cert.hashCurveRoot = hashCurveRoot;
    cert.hashNullifierRoot = hashNullifierRoot;
    cert.committeeSetHash = committeeSetHash;
    cert.nTransparentActiveWeight = nTransparentActiveWeight;
    cert.nTransparentWinningWeight = nTransparentWinningWeight;
    cert.nTransparentRewardBudget = nTransparentRewardBudget;
    cert.vVoteNullifiers = vVoteNullifiers;
    cert.MarkCanonicalEnvelope();
    certOut = cert;
    return true;
}

CScript BuildFinalityVoteScript(const CFinalityVote& vote)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << vote;

    std::vector<unsigned char> vchData;
    vchData.reserve(4 + ss.size());
    vchData.insert(vchData.end(), FINALITY_VOTE_TAG, FINALITY_VOTE_TAG + 4);
    vchData.insert(vchData.end(), ss.begin(), ss.end());

    CScript script;
    script << OP_RETURN << vchData;
    return script;
}

static bool ExtractTaggedOpReturnPayload(const CScript& scriptPubKey,
                                         const unsigned char* pchTag,
                                         std::vector<unsigned char>& vPayloadOut)
{
    vPayloadOut.clear();
    if (scriptPubKey.size() > MAX_SCRIPT_SIZE)
        return false;

    CScript::const_iterator pc = scriptPubKey.begin();
    if (pc == scriptPubKey.end() || *pc++ != OP_RETURN)
        return false;
    if (pc == scriptPubKey.end())
        return false;

    unsigned int nSize = 0;
    opcodetype opcode = (opcodetype)*pc++;
    if (opcode < OP_PUSHDATA1)
    {
        nSize = opcode;
    }
    else if (opcode == OP_PUSHDATA1)
    {
        if (scriptPubKey.end() - pc < 1)
            return false;
        nSize = *pc++;
    }
    else if (opcode == OP_PUSHDATA2)
    {
        if (scriptPubKey.end() - pc < 2)
            return false;
        nSize = (unsigned int)pc[0] | ((unsigned int)pc[1] << 8);
        pc += 2;
    }
    else if (opcode == OP_PUSHDATA4)
    {
        if (scriptPubKey.end() - pc < 4)
            return false;
        nSize = (unsigned int)pc[0] |
                ((unsigned int)pc[1] << 8) |
                ((unsigned int)pc[2] << 16) |
                ((unsigned int)pc[3] << 24);
        pc += 4;
    }
    else
    {
        return false;
    }

    if (nSize <= 4 || nSize > MAX_SCRIPT_SIZE)
        return false;
    if ((unsigned int)(scriptPubKey.end() - pc) != nSize)
        return false;
    if (memcmp(&pc[0], pchTag, 4) != 0)
        return false;

    vPayloadOut.assign(pc + 4, pc + nSize);
    return !vPayloadOut.empty();
}

static bool ExtractCanonicalTaggedOpReturnPayload(
    const CScript& scriptPubKey, const unsigned char* pchTag,
    std::vector<unsigned char>& vPayloadOut)
{
    if (!ExtractTaggedOpReturnPayload(scriptPubKey, pchTag, vPayloadOut))
        return false;

    const unsigned int nDataSize = (unsigned int)vPayloadOut.size() + 4;
    CScript::const_iterator pc = scriptPubKey.begin();
    ++pc; // OP_RETURN was checked by ExtractTaggedOpReturnPayload.
    const opcodetype opcode = (opcodetype)*pc;
    if (nDataSize < OP_PUSHDATA1)
        return opcode == (opcodetype)nDataSize;
    if (nDataSize <= 0xff)
        return opcode == OP_PUSHDATA1;
    if (nDataSize <= 0xffff)
        return opcode == OP_PUSHDATA2;
    return opcode == OP_PUSHDATA4;
}

static bool ScriptCarriesFinalityTag(const CScript& scriptPubKey,
                                     const unsigned char* pchTag)
{
    if (scriptPubKey.size() > MAX_SCRIPT_SIZE)
        return false;
    CScript::const_iterator pc = scriptPubKey.begin();
    if (pc == scriptPubKey.end() || *pc++ != OP_RETURN ||
        pc == scriptPubKey.end())
        return false;

    unsigned int nSize = 0;
    const opcodetype opcode = (opcodetype)*pc++;
    if (opcode < OP_PUSHDATA1)
        nSize = opcode;
    else if (opcode == OP_PUSHDATA1)
    {
        if (scriptPubKey.end() - pc < 1)
            return false;
        nSize = *pc++;
    }
    else if (opcode == OP_PUSHDATA2)
    {
        if (scriptPubKey.end() - pc < 2)
            return false;
        nSize = (unsigned int)pc[0] | ((unsigned int)pc[1] << 8);
        pc += 2;
    }
    else if (opcode == OP_PUSHDATA4)
    {
        if (scriptPubKey.end() - pc < 4)
            return false;
        nSize = (unsigned int)pc[0] |
                ((unsigned int)pc[1] << 8) |
                ((unsigned int)pc[2] << 16) |
                ((unsigned int)pc[3] << 24);
        pc += 4;
    }
    else
        return false;

    if (nSize < 4 || nSize > MAX_SCRIPT_SIZE ||
        (unsigned int)(scriptPubKey.end() - pc) != nSize)
        return false;
    return memcmp(&pc[0], pchTag, 4) == 0;
}

// Wire-only readers for historical IFVT/IFTC carriers: they keep the legacy rule of
// decoding oversized objects and rejecting them in IsValid, rather than ignoring them.
// Input is capped to MAX_SCRIPT_SIZE by ExtractTaggedOpReturnPayload.
class CLegacyPrivateFinalityVoteProofWire
{
public:
    int nVersion;
    int nProofMode;
    int nEpoch;
    uint256 hashEpochBlock;
    uint256 hashCurveRoot;
    uint256 hashNullifierRoot;
    uint256 nullifier;
    CPedersenCommitment stakeWeightCommitment;
    CPedersenCommitment rewardCommitment;
    CFCMPProof fcmpProof;
    CNullStakeKernelProofV2 nullStakeV2Proof;
    CNullStakeKernelProofV3 nullStakeV3Proof;
    std::vector<unsigned char> vchRewardOutputCommitment;
    std::vector<unsigned char> vchBindingProof;
    std::vector<unsigned char> vchNullifierPoint;
    std::vector<unsigned char> vchNullifierBindingProof;

    CLegacyPrivateFinalityVoteProofWire()
        : nVersion(1), nProofMode(FINALITY_PROOF_TRANSPARENT), nEpoch(0) {}

    IMPLEMENT_SERIALIZE
    (
        CLegacyPrivateFinalityVoteProofWire* pthis =
            const_cast<CLegacyPrivateFinalityVoteProofWire*>(this);
        READWRITE(pthis->nVersion);
        READWRITE(pthis->nProofMode);
        READWRITE(pthis->nEpoch);
        READWRITE(pthis->hashEpochBlock);
        READWRITE(pthis->hashCurveRoot);
        READWRITE(pthis->hashNullifierRoot);
        READWRITE(pthis->nullifier);
        READWRITE(pthis->stakeWeightCommitment);
        READWRITE(pthis->rewardCommitment);
        READWRITE(pthis->fcmpProof);
        READWRITE(pthis->nullStakeV2Proof);
        READWRITE(pthis->nullStakeV3Proof);
        READWRITE(pthis->vchRewardOutputCommitment);
        READWRITE(pthis->vchBindingProof);
        unsigned char fHasNfBind =
            (pthis->vchNullifierPoint.empty() &&
             pthis->vchNullifierBindingProof.empty()) ? 0 : 1;
        READWRITE(fHasNfBind);
        if (fHasNfBind)
        {
            READWRITE(pthis->vchNullifierPoint);
            READWRITE(pthis->vchNullifierBindingProof);
        }
    )

    void ToLogical(CPrivateFinalityVoteProof& proof) const
    {
        proof = CPrivateFinalityVoteProof();
        proof.nVersion = nVersion;
        proof.nProofMode = nProofMode;
        proof.nEpoch = nEpoch;
        proof.hashEpochBlock = hashEpochBlock;
        proof.hashCurveRoot = hashCurveRoot;
        proof.hashNullifierRoot = hashNullifierRoot;
        proof.nullifier = nullifier;
        proof.stakeWeightCommitment = stakeWeightCommitment;
        proof.rewardCommitment = rewardCommitment;
        proof.fcmpProof = fcmpProof;
        proof.nullStakeV2Proof = nullStakeV2Proof;
        proof.nullStakeV3Proof = nullStakeV3Proof;
        proof.vchRewardOutputCommitment = vchRewardOutputCommitment;
        proof.vchBindingProof = vchBindingProof;
        proof.vchNullifierPoint = vchNullifierPoint;
        proof.vchNullifierBindingProof = vchNullifierBindingProof;
    }
};

class CLegacyFinalityVoteWire
{
public:
    int nProofMode;
    int nEpoch;
    uint256 hashBlock;
    int nHeight;
    int64_t nTime;
    int64_t nVoteWeight;
    int64_t nReward;
    uint256 nullifier;
    std::vector<COutPoint> vStakeProof;
    std::vector<unsigned char> vchPubKey;
    std::vector<unsigned char> vchSig;
    CLegacyPrivateFinalityVoteProofWire privateProof;

    CLegacyFinalityVoteWire()
        : nProofMode(FINALITY_PROOF_TRANSPARENT), nEpoch(0), nHeight(0),
          nTime(0), nVoteWeight(0), nReward(0) {}

    IMPLEMENT_SERIALIZE
    (
        CLegacyFinalityVoteWire* pthis =
            const_cast<CLegacyFinalityVoteWire*>(this);
        READWRITE(pthis->nProofMode);
        READWRITE(pthis->nEpoch);
        READWRITE(pthis->hashBlock);
        READWRITE(pthis->nHeight);
        READWRITE(VARINT(pthis->nTime));
        READWRITE(VARINT(pthis->nVoteWeight));
        READWRITE(VARINT(pthis->nReward));
        READWRITE(pthis->nullifier);
        READWRITE(pthis->vStakeProof);
        READWRITE(pthis->vchPubKey);
        READWRITE(pthis->vchSig);
        READWRITE(pthis->privateProof);
    )

    void ToLogical(CFinalityVote& vote) const
    {
        vote = CFinalityVote();
        vote.nProofMode = nProofMode;
        vote.nEpoch = nEpoch;
        vote.hashBlock = hashBlock;
        vote.nHeight = nHeight;
        vote.nTime = nTime;
        vote.nVoteWeight = nVoteWeight;
        vote.nReward = nReward;
        vote.nullifier = nullifier;
        vote.vStakeProof = vStakeProof;
        vote.vchPubKey = vchPubKey;
        vote.vchSig = vchSig;
        privateProof.ToLogical(vote.privateProof);
        vote.fCanonicalEnvelope = false;
    }
};

class CLegacyFinalityCertificateWire
{
public:
    int nVersion;
    int nEpoch;
    uint256 hashBlock;
    int nHeight;
    int nTier;
    int nConsecutiveHardCount;
    uint256 hashCurveRoot;
    uint256 hashNullifierRoot;
    uint256 committeeSetHash;
    CPedersenCommitment activeWeightCommitment;
    CPedersenCommitment winningWeightCommitment;
    CPedersenCommitment rewardBudgetCommitment;
    int64_t nTransparentActiveWeight;
    int64_t nTransparentWinningWeight;
    int64_t nTransparentRewardBudget;
    std::vector<uint256> vVoteNullifiers;
    std::vector<uint256> vTallyShareHashes;
    std::vector<unsigned char> vchAggregateThresholdProof;
    std::vector<unsigned char> vchRewardBudgetProof;
    std::vector<uint16_t> vSignerIndexes;
    std::vector<std::vector<unsigned char> > vSignerSigs;

    CLegacyFinalityCertificateWire()
        : nVersion(2), nEpoch(0), nHeight(0), nTier(FINALITY_NONE),
          nConsecutiveHardCount(0), nTransparentActiveWeight(0),
          nTransparentWinningWeight(0), nTransparentRewardBudget(0) {}

    IMPLEMENT_SERIALIZE
    (
        CLegacyFinalityCertificateWire* pthis =
            const_cast<CLegacyFinalityCertificateWire*>(this);
        READWRITE(pthis->nVersion);
        READWRITE(pthis->nEpoch);
        READWRITE(pthis->hashBlock);
        READWRITE(pthis->nHeight);
        READWRITE(pthis->nTier);
        READWRITE(pthis->nConsecutiveHardCount);
        READWRITE(pthis->hashCurveRoot);
        READWRITE(pthis->hashNullifierRoot);
        if (pthis->nVersion >= 2)
            READWRITE(pthis->committeeSetHash);
        READWRITE(pthis->activeWeightCommitment);
        READWRITE(pthis->winningWeightCommitment);
        READWRITE(pthis->rewardBudgetCommitment);
        READWRITE(VARINT(pthis->nTransparentActiveWeight));
        READWRITE(VARINT(pthis->nTransparentWinningWeight));
        READWRITE(VARINT(pthis->nTransparentRewardBudget));
        READWRITE(pthis->vVoteNullifiers);
        READWRITE(pthis->vTallyShareHashes);
        READWRITE(pthis->vchAggregateThresholdProof);
        READWRITE(pthis->vchRewardBudgetProof);
        if (pthis->nVersion >= 3)
        {
            READWRITE(pthis->vSignerIndexes);
            READWRITE(pthis->vSignerSigs);
        }
    )

    void ToLogical(CFinalityTallyCertificate& cert) const
    {
        cert = CFinalityTallyCertificate();
        cert.nVersion = nVersion;
        cert.nEpoch = nEpoch;
        cert.hashBlock = hashBlock;
        cert.nHeight = nHeight;
        cert.nTier = nTier;
        cert.nConsecutiveHardCount = nConsecutiveHardCount;
        cert.hashCurveRoot = hashCurveRoot;
        cert.hashNullifierRoot = hashNullifierRoot;
        cert.committeeSetHash = committeeSetHash;
        cert.activeWeightCommitment = activeWeightCommitment;
        cert.winningWeightCommitment = winningWeightCommitment;
        cert.rewardBudgetCommitment = rewardBudgetCommitment;
        cert.nTransparentActiveWeight = nTransparentActiveWeight;
        cert.nTransparentWinningWeight = nTransparentWinningWeight;
        cert.nTransparentRewardBudget = nTransparentRewardBudget;
        cert.vVoteNullifiers = vVoteNullifiers;
        cert.vTallyShareHashes = vTallyShareHashes;
        cert.vchAggregateThresholdProof = vchAggregateThresholdProof;
        cert.vchRewardBudgetProof = vchRewardBudgetProof;
        cert.vSignerIndexes = vSignerIndexes;
        cert.vSignerSigs = vSignerSigs;
        cert.fCanonicalEnvelope = false;
    }
};

bool ExtractFinalityVote(const CScript& scriptPubKey, CFinalityVote& voteOut)
{
    std::vector<unsigned char> vPayload;
    if (!ExtractTaggedOpReturnPayload(scriptPubKey, FINALITY_VOTE_TAG, vPayload))
        return false;

    try {
        CDataStream ss(vPayload, SER_NETWORK, PROTOCOL_VERSION);
        CLegacyFinalityVoteWire wire;
        ss >> wire;
        wire.ToLogical(voteOut);
    } catch (const std::exception& e) {
        return false;
    }
    return true;
}

std::vector<CFinalityVote> ExtractFinalityVotesFromBlock(const CBlock& block)
{
    std::vector<CFinalityVote> vVotes;
    if (block.vtx.empty())
        return vVotes;

    for (const CTxOut& out : block.vtx[0].vout)
    {
        CFinalityVote vote;
        if (ExtractFinalityVote(out.scriptPubKey, vote))
            vVotes.push_back(vote);
    }
    return vVotes;
}

//
// Per-epoch finality-reward settlement.
//

bool CheckFinalityVoteCommitments(const CBlock& block, const std::vector<CFinalityVote>& vVotes,
                                  std::string* pstrError)
{
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return false;
    };

    if (vVotes.empty())
        return true;
    if (vVotes.size() > FINALITY_MAX_BLOCK_VOTES)
        return reject("too many finality votes in block");
    if (block.vtx.empty())
        return reject("block has no coinbase");

    std::set<uint256> setNullifiers;
    for (const CFinalityVote& vote : vVotes)
    {
        if (!setNullifiers.insert(vote.nullifier).second)
            return reject("duplicate finality vote nullifier");
        if (vote.IsPrivate())
            continue;
        if (vote.nReward < 0 || !MoneyRange(vote.nReward))
            return reject("finality reward out of range");
        CPubKey pubkey(vote.vchPubKey);
        if (!pubkey.IsValid())
            return reject("finality vote pubkey invalid");
    }

    // Deliberately no payment accounting: a carrying block's coinbase allowance is the
    // block subsidy alone, so re-embedding a vote across several canonical blocks buys
    // the carrier nothing. All finality reward is minted at the epoch settlement height.
    return true;
}

void CollectFinalitySettlementVotes(const std::vector<std::vector<CFinalityVote> >& vWindowBlockVotes,
                                    int nEpoch,
                                    std::vector<CFinalityVote>& vVotesOut)
{
    vVotesOut.clear();
    std::set<uint256> setSeen;
    // vWindowBlockVotes is in ascending window-block order; within a block, coinbase
    // vout order. That total order is what makes the settlement reproducible.
    for (const std::vector<CFinalityVote>& vBlockVotes : vWindowBlockVotes)
    {
        for (const CFinalityVote& vote : vBlockVotes)
        {
            if (vote.nEpoch != nEpoch)
                continue;
            // One payment per counted vote: a vote re-embedded by several window blocks
            // pays only at its first occurrence, so producer and validator agree on order.
            if (!setSeen.insert(vote.nullifier).second)
                continue;
            vVotesOut.push_back(vote);
        }
    }
}

CFinalityVoteContext CFinalityVoteContext::Connect(const CBlockIndex* pindexCarrier)
{
    if (!pindexCarrier)
        return CFinalityVoteContext(NULL, 0);
    return CFinalityVoteContext(pindexCarrier, pindexCarrier->nHeight);
}

CFinalityVoteContext CFinalityVoteContext::Build(const CBlockIndex* pindexPrev)
{
    if (!pindexPrev)
        return CFinalityVoteContext(NULL, 0);
    return CFinalityVoteContext(pindexPrev, pindexPrev->nHeight + 1);
}

const CBlockIndex* GetFinalityAncestorOnChain(const CBlockIndex* pindexTip, int nHeight,
                                              int nMaxWalk)
{
    if (!pindexTip || nHeight < 0 || pindexTip->nHeight < nHeight)
        return NULL;
    const CBlockIndex* p = pindexTip;
    for (int i = 0; p && p->nHeight > nHeight && i < nMaxWalk; i++)
        p = p->pprev;
    if (!p || p->nHeight != nHeight)
        return NULL;
    return p;
}

int GetFinalityVoteSetCloseOffset(int nBoundaryHeight)
{
    const int nLastNoteHeight =
        nBoundaryHeight > std::numeric_limits<int>::max() - FINALITY_NOTE_VOTE_INCLUSION_WINDOW
            ? std::numeric_limits<int>::max()
            : nBoundaryHeight + FINALITY_NOTE_VOTE_INCLUSION_WINDOW - 1;
    const int nWindow = GetFinalityVoteInclusionWindow(nBoundaryHeight);
    if (IsIV5NoteVoteActiveAtHeight(nLastNoteHeight))
        return std::max(nWindow, FINALITY_NOTE_VOTE_INCLUSION_WINDOW);
    return nWindow;
}

bool IsFinalityHardeningActiveAtBoundary(int nBoundaryHeight)
{
    return IsMergesetActiveAtHeight(nBoundaryHeight);
}

bool IsFinalityHardeningActiveForEpoch(int nEpoch)
{
    if (nEpoch < 0 || !IsMergesetConfigured())
        return false;
    const int64_t nBoundary = GetEpochBoundaryHeight64(nEpoch);
    if (nBoundary > std::numeric_limits<int>::max())
        return true;
    return IsFinalityHardeningActiveAtBoundary((int)nBoundary);
}

bool IsPrivateFinalityActiveForEpoch(int nEpoch)
{
    if (nEpoch < 0 || !IsPrivateFinalityConfigured() || !IsIV5NoteVoteConfigured())
        return false;
    return GetEpochBoundaryHeight64(nEpoch) >= (int64_t)FORK_HEIGHT_PRIVATE_FINALITY;
}

bool IsPrivateFinalityActiveAtBoundary(int nBoundaryHeight)
{
    if (!IsEpochBoundaryHeight(nBoundaryHeight))
        return false;
    return IsPrivateFinalityActiveForEpoch(GetEpochForHeight(nBoundaryHeight));
}

int GetFirstPrivateFinalityEpoch()
{
    if (!IsPrivateFinalityConfigured() || !IsIV5NoteVoteConfigured())
        return -1;
    int nEpoch = GetEpochForHeight(FORK_HEIGHT_PRIVATE_FINALITY);
    if (nEpoch < 0)
        nEpoch = 0;
    while (!IsPrivateFinalityActiveForEpoch(nEpoch))
        nEpoch++;
    return nEpoch;
}

std::string CheckPrivateFinalityForkConfig()
{
    if (!IsPrivateFinalityConfigured())
        return std::string();
    const int nFork = FORK_HEIGHT_PRIVATE_FINALITY;
    if (!IsIV5NoteVoteConfigured() || nFork < FORK_HEIGHT_IV5_NOTE_VOTE)
        return strprintf("private finality height %d is below the note-vote height", nFork);
    if (nFork < FORK_HEIGHT_DAG)
        return strprintf("private finality height %d is below the DAG height %d", nFork, FORK_HEIGHT_DAG);
    const int64_t nFirst = GetEpochBoundaryHeight64(GetFirstPrivateFinalityEpoch());
    if (nFirst > std::numeric_limits<int>::max() ||
        !IsFinalityHardeningActiveAtBoundary((int)nFirst))
        return strprintf("finality hardening (mergeset) is not active at the first private boundary %d",
                         (int)std::min<int64_t>(nFirst, std::numeric_limits<int>::max()));
    return std::string();
}

int GetFinalityMaxBlockNoteVotes(int nEpoch)
{
    return IsPrivateFinalityActiveForEpoch(nEpoch)
        ? FINALITY_PRIVATE_MAX_BLOCK_NOTE_VOTES
        : FINALITY_MAX_BLOCK_NOTE_VOTES;
}

int GetFinalityVoteInclusionWindow(int nBoundaryHeight)
{
    if (IsFinalityHardeningActiveAtBoundary(nBoundaryHeight))
        return FINALITY_VOTE_INCLUSION_WINDOW_HARDENED;
    return FINALITY_VOTE_INCLUSION_WINDOW;
}

int ApplyFinalityStakeQuorum(int nTier, int64_t nWinning, int64_t nReference)
{
    if (nTier < FINALITY_HARD || nReference <= 0)
        return nTier;
    if ((__int128)nWinning * FINALITY_QUORUM_DEN < (__int128)nReference * FINALITY_QUORUM_NUM)
        return FINALITY_SOFT;
    return nTier;
}

int CountFinalityVoterClusters(const std::vector<CFinalityVote>& vVotes,
                               const std::map<uint256, std::vector<CKeyID> >& mapControlKeys,
                               const uint256* pWinner, int* pnWinnersOut)
{
    if (pnWinnersOut)
        *pnWinnersOut = 0;
    std::vector<int> vParent(vVotes.size());
    for (size_t i = 0; i < vParent.size(); i++)
        vParent[i] = (int)i;
    std::function<int(int)> find = [&](int x) -> int {
        while (vParent[x] != x)
        {
            vParent[x] = vParent[vParent[x]];
            x = vParent[x];
        }
        return x;
    };
    std::map<CKeyID, int> mapKeyOwner;
    for (size_t i = 0; i < vVotes.size(); i++)
    {
        std::vector<CKeyID> vKeys;
        if (!vVotes[i].IsPrivate())
        {
            CPubKey pubkey(vVotes[i].vchPubKey);
            if (pubkey.IsValid())
                vKeys.push_back(pubkey.GetID());
        }
        std::map<uint256, std::vector<CKeyID> >::const_iterator it =
            mapControlKeys.find(vVotes[i].nullifier);
        if (it != mapControlKeys.end())
            vKeys.insert(vKeys.end(), it->second.begin(), it->second.end());
        for (const CKeyID& key : vKeys)
        {
            std::map<CKeyID, int>::iterator itOwner = mapKeyOwner.find(key);
            if (itOwner == mapKeyOwner.end())
                mapKeyOwner[key] = (int)i;
            else
            {
                const int a = find((int)i), b = find(itOwner->second);
                if (a != b)
                    vParent[std::max(a, b)] = std::min(a, b);
            }
        }
    }
    std::map<int, bool> mapClusterAllWinner;
    for (size_t i = 0; i < vVotes.size(); i++)
    {
        const bool fWinner = pWinner && vVotes[i].hashBlock == *pWinner;
        std::map<int, bool>::iterator it = mapClusterAllWinner.find(find((int)i));
        if (it == mapClusterAllWinner.end())
            mapClusterAllWinner[find((int)i)] = fWinner;
        else
            it->second = it->second && fWinner;
    }
    if (pnWinnersOut)
        for (const std::pair<const int, bool>& p : mapClusterAllWinner)
            if (p.second)
                (*pnWinnersOut)++;
    return (int)mapClusterAllWinner.size();
}

void FilterFinalitySettlementVotes(std::vector<CFinalityVote>& vVotes,
                                   const std::set<CKeyID>& setExcluded)
{
    if (setExcluded.empty())
        return;
    std::vector<CFinalityVote> vKept;
    vKept.reserve(vVotes.size());
    for (const CFinalityVote& vote : vVotes)
    {
        if (!vote.IsPrivate())
        {
            CPubKey pubkey(vote.vchPubKey);
            if (pubkey.IsValid() && setExcluded.count(pubkey.GetID()))
                continue;
        }
        vKept.push_back(vote);
    }
    vVotes.swap(vKept);
}

bool CFinalityEquivocationEvidence::FromVotes(const CFinalityVote& a, const CFinalityVote& b)
{
    if (a.hashBlock == b.hashBlock)
        return false;
    const CFinalityVote& lo = a.hashBlock < b.hashBlock ? a : b;
    const CFinalityVote& hi = a.hashBlock < b.hashBlock ? b : a;
    nVersion = 1;
    if (!voteA.FromLogical(lo) || !voteB.FromLogical(hi))
        return false;
    return IsValid();
}

bool CFinalityEquivocationEvidence::GetKeyID(CKeyID& keyIDOut) const
{
    CPubKey pubkey(voteA.vchPubKey);
    if (!pubkey.IsValid())
        return false;
    keyIDOut = pubkey.GetID();
    return true;
}

bool CFinalityEquivocationEvidence::IsValid(std::string* pstrError) const
{
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return false;
    };
    if (nVersion != 1)
        return reject("equivocation evidence version");
    CFinalityVote a, b;
    if (!voteA.ToLogical(a) || !voteB.ToLogical(b))
        return reject("equivocation evidence vote does not decode");
    if (a.vchPubKey != b.vchPubKey || !CPubKey(a.vchPubKey).IsValid())
        return reject("equivocation evidence keys differ");
    if (a.nEpoch != b.nEpoch || a.nEpoch < 0)
        return reject("equivocation evidence epochs differ");
    if (!(a.hashBlock < b.hashBlock) || a.hashBlock == 0)
        return reject("equivocation evidence blocks not distinct and ordered");
    const int64_t nBoundary = GetEpochBoundaryHeight64(a.nEpoch);
    if (a.nHeight != nBoundary || b.nHeight != nBoundary)
        return reject("equivocation evidence does not name the epoch boundary");
    CHashWriter expectedNullifier(SER_GETHASH, 0);
    expectedNullifier << a.vchPubKey;
    expectedNullifier << a.nEpoch;
    const uint256 nf = expectedNullifier.GetHash();
    if (a.nullifier != nf || b.nullifier != nf)
        return reject("equivocation evidence nullifier mismatch");
    if (!a.CheckSignature() || !b.CheckSignature())
        return reject("equivocation evidence signature invalid");
    return true;
}

bool CheckFinalityEquivocationEvidenceForBlock(
    const std::vector<CFinalityEquivocationEvidence>& vEvidence, int nHeight,
    std::string* pstrError)
{
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return false;
    };
    if (vEvidence.empty())
        return true;
    if (vEvidence.size() > (size_t)FINALITY_MAX_BLOCK_EQUIVOCATION_EVIDENCE)
        return reject("too much equivocation evidence in block");
    std::set<CKeyID> setKeys;
    for (const CFinalityEquivocationEvidence& ev : vEvidence)
    {
        if (!ev.IsValid(pstrError))
            return false;
        CKeyID keyID;
        if (!ev.GetKeyID(keyID) || !setKeys.insert(keyID).second)
            return reject("duplicate equivocation evidence key in block");
        const int nEpoch = ev.GetEpoch();
        if (!IsFinalityHardeningActiveForEpoch(nEpoch))
            return reject("equivocation evidence epoch predates the hardening fork");
        if (IsPrivateFinalityActiveForEpoch(nEpoch))
            return reject("equivocation evidence is retired for private-finality epochs");
        const int64_t nBoundary = GetEpochBoundaryHeight64(nEpoch);
        if (nHeight < nBoundary ||
            nHeight >= nBoundary + GetFinalityVoteSetCloseOffset((int)nBoundary))
            return reject("equivocation evidence outside its epoch vote-set window");
    }
    return true;
}

bool GatherFinalitySettlementVotes(const CBlockIndex* pindexPrev, int nEpoch,
                                   std::vector<CFinalityVote>& vVotesOut,
                                   std::string* pstrError, bool* pfLocalFailure)
{
    if (pfLocalFailure)
        *pfLocalFailure = false;
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        vVotesOut.clear();
        return false;
    };

    vVotesOut.clear();
    if (!pindexPrev)
        return reject("settlement has no parent block");

    const int nBoundary = GetEpochBoundaryHeight(nEpoch, pindexPrev->nHeight);
    const int nWindowTop = nBoundary + GetFinalityVoteSetCloseOffset(nBoundary) - 1;
    if (pindexPrev->nHeight != nWindowTop)
        return reject("settlement parent is not the top of the epoch vote-inclusion window");
    if (IsPrivateFinalityActiveForEpoch(nEpoch))
        return true;

    // Walk the settlement block's selected-parent chain down to the epoch boundary. Transparent
    // votes connect only in the first GetFinalityVoteInclusionWindow blocks.
    const int nInclusionWindow = GetFinalityVoteInclusionWindow(nBoundary);
    std::vector<const CBlockIndex*> vWindow;
    vWindow.reserve(nInclusionWindow);
    for (const CBlockIndex* p = pindexPrev; p && p->nHeight >= nBoundary; p = p->pprev)
        if (p->nHeight < nBoundary + nInclusionWindow)
            vWindow.push_back(p);
    if (vWindow.empty() || vWindow.back()->nHeight != nBoundary)
        return reject("settlement vote-inclusion window is incomplete");

    std::vector<std::vector<CFinalityVote> > vWindowBlockVotes;
    vWindowBlockVotes.reserve(vWindow.size());
    for (int i = (int)vWindow.size() - 1; i >= 0; i--)   // ascending height
    {
        CBlock blockWindow;
        if (!blockWindow.ReadFromDisk(vWindow[i], true))
        {
            // This node's block file, not the chain: the only refusal here that a
            // peer holding the same ancestors does not share.
            if (pfLocalFailure)
                *pfLocalFailure = true;
            return reject("settlement window block not readable");
        }

        // Decode at the window block's own height (envelope encoding changes at
        // Boundary A). Votes live in the coinbase, which is never DAG-skipped, so the
        // raw block and its DAG-active view carry the same vote set.
        std::vector<CFinalityVote> vBlockVotes;
        if (!ExtractFinalityVotesFromBlockForHeight(blockWindow, vWindow[i]->nHeight, vBlockVotes))
            return reject("settlement window block carries an undecodable vote envelope");
        vWindowBlockVotes.push_back(vBlockVotes);
    }

    CollectFinalitySettlementVotes(vWindowBlockVotes, nEpoch, vVotesOut);

    // Equivocation penalty: evidence for epoch e, carried in e's own vote-set window on
    // this chain, removes the key from settlements e .. e + K.
    if (IsFinalityHardeningActiveForEpoch(nEpoch))
    {
        std::set<CKeyID> setExcluded;
        const int nFirstEpoch = std::max(0, nEpoch - FINALITY_EQUIVOCATION_EXCLUSION_EPOCHS);
        const int nLowest = GetEpochBoundaryHeight(nFirstEpoch, pindexPrev->nHeight);
        for (const CBlockIndex* p = pindexPrev; p && p->nHeight >= nLowest; p = p->pprev)
        {
            if (!IsMergesetActiveAtHeight(p->nHeight))
                break;
            const int nCarrierEpoch = GetEpochForHeight(p->nHeight);
            if (!IsFinalityHardeningActiveForEpoch(nCarrierEpoch))
                break;
            const int nCarrierBoundary = GetEpochBoundaryHeight(nCarrierEpoch, p->nHeight);
            if (p->nHeight >= nCarrierBoundary + GetFinalityVoteSetCloseOffset(nCarrierBoundary))
                continue;
            CBlock blockCarrier;
            if (!blockCarrier.ReadFromDisk(p, true))
            {
                if (pfLocalFailure)
                    *pfLocalFailure = true;
                return reject("settlement evidence block not readable");
            }
            std::vector<CFinalityEquivocationEvidence> vEvidence;
            if (!ExtractFinalityEquivocationEvidenceFromBlockForHeight(blockCarrier, p->nHeight,
                                                                       vEvidence))
                return reject("settlement evidence block carries undecodable evidence");
            for (const CFinalityEquivocationEvidence& ev : vEvidence)
            {
                CKeyID keyID;
                if (ev.GetEpoch() >= nFirstEpoch && ev.GetEpoch() <= nEpoch && ev.GetKeyID(keyID))
                    setExcluded.insert(keyID);
            }
        }
        FilterFinalitySettlementVotes(vVotesOut, setExcluded);
    }
    return true;
}

int64_t GetClampedFinalitySettlementBudget(const CBlockIndex* pindexPrev,
                                           int nSettlementEpoch,
                                           int64_t nNoteVoteMintTotal,
                                           int64_t nWithheldCN)
{
    int64_t nBudget = GetFinalityEpochBudget(nSettlementEpoch);
    // Unpaid CN shares.
    if (nWithheldCN > 0 && nBudget <= MAX_MONEY - nWithheldCN)
        nBudget += nWithheldCN;
    if (nBudget <= 0)
        return 0;

    // Subtract what the note lane already minted. ConnectBlock caps the window at the epoch's
    // vote cap, so this cannot go negative on a connected chain; clamped anyway.
    if (nNoteVoteMintTotal < 0)
        return 0;
    if (nNoteVoteMintTotal >= nBudget)
        return 0;
    nBudget -= nNoteVoteMintTotal;

    // Headroom is read from the parent before the subsidy. The settlement takes its share first
    // and the subsidy takes the rest, so both stay within the headroom.
    const int64_t nHeadroom = GetRemainingIssuance(pindexPrev, 0);
    if (nHeadroom <= 0)
        return 0;
    return (nBudget > nHeadroom) ? nHeadroom : nBudget;
}

bool BuildFinalitySettlementOutputs(const std::vector<CFinalityVote>& vCountedVotes,
                                    int64_t nEpochBudget,
                                    std::vector<CTxOut>& vOutputsOut,
                                    int64_t& nTotalOut,
                                    std::string* pstrError)
{
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        vOutputsOut.clear();
        nTotalOut = 0;
        return false;
    };

    vOutputsOut.clear();
    nTotalOut = 0;

    // Canonical order by nullifier, so the settlement coinbase is byte-reproducible
    // by any producer from the same frozen set.
    std::vector<const CFinalityVote*> vTransparent;
    std::set<uint256> setNullifiers;
    for (const CFinalityVote& vote : vCountedVotes)
    {
        if (!setNullifiers.insert(vote.nullifier).second)
            return reject("duplicate nullifier in settlement vote set");
        if (vote.IsPrivate())
            continue;
        vTransparent.push_back(&vote);
    }
    std::sort(vTransparent.begin(), vTransparent.end(),
              [](const CFinalityVote* a, const CFinalityVote* b) { return a->nullifier < b->nullifier; });

    // Fixed budget split equally among counted voters (B/V each), independent of stake.
    // vote.nReward is the weight-derived entitlement, not the amount paid; a vote with
    // zero entitlement is not a payee, so dust stake cannot dilute the split.
    std::vector<CScript> vPayees;
    std::vector<int64_t> vWeights;
    std::set<CScript> setPayees;
    for (const CFinalityVote* pvote : vTransparent)
    {
        if (pvote->nReward < 0 || !MoneyRange(pvote->nReward))
            return reject("settlement reward out of range");

        CPubKey pubkey(pvote->vchPubKey);
        if (!pubkey.IsValid())
            return reject("settlement payee pubkey invalid");
        CScript scriptPayee = GetScriptForDestination(pubkey.GetID());
        // The nullifier is consensus-bound to H(pubkey || epoch), so distinct counted
        // votes in one epoch always have distinct payees. Fail closed if that ever
        // breaks rather than pay one payee twice out of one allowance.
        if (!setPayees.insert(scriptPayee).second)
            return reject("duplicate settlement payee");

        if (pvote->nReward == 0)
            continue;   // zero-entitlement voter: counted for finality, not a payee
        vPayees.push_back(scriptPayee);
        vWeights.push_back(pvote->nVoteWeight);
    }

    if (nEpochBudget < 0 || !MoneyRange(nEpochBudget))
        return reject("settlement epoch budget out of range");

    // Mergeset fork: pro-rata by stake.
    const bool fProRata = !vTransparent.empty() &&
                          IsMergesetActiveAtHeight(vTransparent.front()->nHeight);
    if (fProRata && !vPayees.empty() && nEpochBudget > 0)
    {
        __int128 nTotalWeight = 0;
        for (int64_t nWeight : vWeights)
        {
            if (nWeight <= 0 || !MoneyRange(nWeight))
                return reject("settlement vote weight out of range");
            nTotalWeight += nWeight;
        }
        for (size_t i = 0; i < vPayees.size(); i++)
        {
            const int64_t nShare = (int64_t)(((__int128)nEpochBudget * vWeights[i]) / nTotalWeight);
            if (nShare <= 0)
                continue;
            vOutputsOut.push_back(CTxOut(nShare, vPayees[i]));
            nTotalOut += nShare;
        }
    }
    else if (!vPayees.empty() && nEpochBudget > 0)
    {
        const int64_t nPerVoter = nEpochBudget / (int64_t)vPayees.size();
        if (nPerVoter > 0)
        {
            for (const CScript& scriptPayee : vPayees)
                vOutputsOut.push_back(CTxOut(nPerVoter, scriptPayee));
            nTotalOut = nPerVoter * (int64_t)vPayees.size();
        }
    }

    // Unspent reserve (truncation remainder, or the whole budget when V is 0) is not
    // minted: not rolled forward (unbounded accrual) and not paid to the producer
    // (would reward censoring voters). The cap headroom keeps it for later blocks.

    // Note votes settle no output here: their reward (GetFinalityNoteVoteReward) is
    // minted into the vote's own reissue, not paid from this coinbase.

    return true;
}

bool CheckFinalitySettlementOutputs(const CBlock& block,
                                    const std::vector<CFinalityVote>& vCountedVotes,
                                    int64_t nEpochBudget,
                                    int64_t& nTotalOut,
                                    std::string* pstrError)
{
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        nTotalOut = 0;
        return false;
    };

    nTotalOut = 0;
    std::vector<CTxOut> vRequired;
    if (!BuildFinalitySettlementOutputs(vCountedVotes, nEpochBudget, vRequired, nTotalOut, pstrError))
    {
        nTotalOut = 0;
        return false;
    }
    if (vRequired.empty())
        return true;
    if (block.vtx.empty())
        return reject("settlement block has no coinbase");

    // Payees are unique (see BuildFinalitySettlementOutputs), so an exact
    // script -> amount match is unambiguous and order-independent.
    std::map<CScript, int64_t> mapRequired;
    for (const CTxOut& out : vRequired)
        mapRequired[out.scriptPubKey] = out.nValue;

    std::set<CScript> setMatched;
    for (const CTxOut& out : block.vtx[0].vout)
    {
        std::map<CScript, int64_t>::const_iterator it = mapRequired.find(out.scriptPubKey);
        if (it == mapRequired.end() || out.nValue != it->second)
            continue;
        setMatched.insert(out.scriptPubKey);
    }
    if (setMatched.size() != mapRequired.size())
        return reject("missing finality settlement output for counted voter");

    return true;
}

CScript BuildFinalityTallyCertificateScript(const CFinalityTallyCertificate& cert)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << cert;

    std::vector<unsigned char> vchData;
    vchData.reserve(4 + ss.size());
    vchData.insert(vchData.end(), FINALITY_TALLY_CERT_TAG, FINALITY_TALLY_CERT_TAG + 4);
    vchData.insert(vchData.end(), ss.begin(), ss.end());

    CScript script;
    script << OP_RETURN << vchData;
    return script;
}

bool ExtractFinalityTallyCertificate(const CScript& scriptPubKey, CFinalityTallyCertificate& certOut)
{
    std::vector<unsigned char> vPayload;
    if (!ExtractTaggedOpReturnPayload(scriptPubKey, FINALITY_TALLY_CERT_TAG, vPayload))
        return false;

    try {
        CDataStream ss(vPayload, SER_NETWORK, PROTOCOL_VERSION);
        CLegacyFinalityCertificateWire wire;
        ss >> wire;
        wire.ToLogical(certOut);
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

std::vector<CFinalityTallyCertificate> ExtractFinalityTallyCertificatesFromBlock(const CBlock& block)
{
    std::vector<CFinalityTallyCertificate> vCerts;
    if (block.vtx.empty())
        return vCerts;

    for (const CTxOut& out : block.vtx[0].vout)
    {
        CFinalityTallyCertificate cert;
        if (ExtractFinalityTallyCertificate(out.scriptPubKey, cert))
            vCerts.push_back(cert);
    }
    return vCerts;
}

static bool BuildCanonicalTaggedFinalityScript(
    const unsigned char* pchTag,
    const std::vector<unsigned char>& vPayload,
    CScript& scriptOut)
{
    scriptOut.clear();
    if (vPayload.empty() || vPayload.size() > MAX_SCRIPT_SIZE - 4)
        return false;

    std::vector<unsigned char> vchData;
    vchData.reserve(4 + vPayload.size());
    vchData.insert(vchData.end(), pchTag, pchTag + 4);
    vchData.insert(vchData.end(), vPayload.begin(), vPayload.end());

    CScript script;
    script << OP_RETURN << vchData;
    if (script.size() > MAX_SCRIPT_SIZE)
        return false;
    scriptOut = script;
    return true;
}

bool BuildCanonicalFinalityVoteScript(const CFinalityVote& vote,
                                       CScript& scriptOut)
{
    CCanonicalFinalityVoteEnvelope envelope;
    if (!envelope.FromLogical(vote))
    {
        scriptOut.clear();
        return false;
    }
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << envelope;
    return BuildCanonicalTaggedFinalityScript(
        FINALITY_CANONICAL_VOTE_TAG,
        std::vector<unsigned char>(ss.begin(), ss.end()), scriptOut);
}

bool ExtractCanonicalFinalityVote(const CScript& scriptPubKey,
                                  CFinalityVote& voteOut)
{
    std::vector<unsigned char> vPayload;
    if (!ExtractCanonicalTaggedOpReturnPayload(scriptPubKey,
                                               FINALITY_CANONICAL_VOTE_TAG,
                                               vPayload))
        return false;
    try {
        CDataStream ss(vPayload, SER_NETWORK, PROTOCOL_VERSION);
        CCanonicalFinalityVoteEnvelope envelope;
        ss >> envelope;
        if (!ss.empty())
            return false;
        return envelope.ToLogical(voteOut);
    } catch (const std::exception&) {
        return false;
    }
}

bool BuildFinalityEquivocationScript(const CFinalityEquivocationEvidence& ev, CScript& scriptOut)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << ev;
    return BuildCanonicalTaggedFinalityScript(
        FINALITY_EQUIVOCATION_TAG, std::vector<unsigned char>(ss.begin(), ss.end()), scriptOut);
}

bool ExtractFinalityEquivocationEvidenceFromBlockForHeight(
    const CBlock& block, int nHeight, std::vector<CFinalityEquivocationEvidence>& vOut)
{
    vOut.clear();
    if (block.vtx.empty() || !IsMergesetActiveAtHeight(nHeight))
        return true;
    for (const CTxOut& out : block.vtx[0].vout)
    {
        if (!ScriptCarriesFinalityTag(out.scriptPubKey, FINALITY_EQUIVOCATION_TAG))
            continue;
        std::vector<unsigned char> vPayload;
        if (!ExtractCanonicalTaggedOpReturnPayload(out.scriptPubKey, FINALITY_EQUIVOCATION_TAG,
                                                   vPayload))
        {
            vOut.clear();
            return false;
        }
        try {
            CDataStream ss(vPayload, SER_NETWORK, PROTOCOL_VERSION);
            CFinalityEquivocationEvidence ev;
            ss >> ev;
            if (!ss.empty())
            {
                vOut.clear();
                return false;
            }
            vOut.push_back(ev);
        } catch (const std::exception&) {
            vOut.clear();
            return false;
        }
    }
    return true;
}

bool BuildCanonicalFinalityTallyCertificateScript(
    const CFinalityTallyCertificate& cert, CScript& scriptOut)
{
    CCanonicalFinalityTallyCertificateEnvelope envelope;
    if (!envelope.FromLogical(cert))
    {
        scriptOut.clear();
        return false;
    }
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << envelope;
    return BuildCanonicalTaggedFinalityScript(
        FINALITY_CANONICAL_TALLY_CERT_TAG,
        std::vector<unsigned char>(ss.begin(), ss.end()), scriptOut);
}

bool ExtractCanonicalFinalityTallyCertificate(
    const CScript& scriptPubKey, CFinalityTallyCertificate& certOut)
{
    std::vector<unsigned char> vPayload;
    if (!ExtractCanonicalTaggedOpReturnPayload(
            scriptPubKey, FINALITY_CANONICAL_TALLY_CERT_TAG, vPayload))
        return false;
    try {
        CDataStream ss(vPayload, SER_NETWORK, PROTOCOL_VERSION);
        CCanonicalFinalityTallyCertificateEnvelope envelope;
        ss >> envelope;
        if (!ss.empty())
            return false;
        return envelope.ToLogical(certOut);
    } catch (const std::exception&) {
        return false;
    }
}

bool BuildFinalityVoteScriptForHeight(const CFinalityVote& vote, int nHeight,
                                      CScript& scriptOut)
{
    if (IsBoundaryAActiveAtHeight(nHeight))
        return BuildCanonicalFinalityVoteScript(vote, scriptOut);
    if (vote.IsCanonicalEnvelope())
    {
        scriptOut.clear();
        return false;
    }
    scriptOut = BuildFinalityVoteScript(vote);
    return true;
}

bool BuildFinalityTallyCertificateScriptForHeight(
    const CFinalityTallyCertificate& cert, int nHeight, CScript& scriptOut)
{
    if (IsBoundaryAActiveAtHeight(nHeight))
        return BuildCanonicalFinalityTallyCertificateScript(cert, scriptOut);
    if (cert.IsCanonicalEnvelope())
    {
        scriptOut.clear();
        return false;
    }
    scriptOut = BuildFinalityTallyCertificateScript(cert);
    return true;
}

FinalityEnvelopeDecodeResult ExtractFinalityVoteForHeight(
    const CScript& scriptPubKey, int nHeight, CFinalityVote& voteOut)
{
    // Before Boundary A only a decoded IFVT carrier is a vote; other OP_RETURN data stays
    // ignored so replay does not invalidate historical blocks.
    if (!IsBoundaryAActiveAtHeight(nHeight))
        return ExtractFinalityVote(scriptPubKey, voteOut)
            ? FINALITY_ENVELOPE_VALID : FINALITY_ENVELOPE_NO_MATCH;

    const bool fLegacy = ScriptCarriesFinalityTag(
        scriptPubKey, FINALITY_VOTE_TAG);
    const bool fCanonical = ScriptCarriesFinalityTag(
        scriptPubKey, FINALITY_CANONICAL_VOTE_TAG);
    if (fLegacy)
        return FINALITY_ENVELOPE_LEGACY_AFTER_BOUNDARY;
    if (!fCanonical)
        return FINALITY_ENVELOPE_NO_MATCH;
    return ExtractCanonicalFinalityVote(scriptPubKey, voteOut)
        ? FINALITY_ENVELOPE_VALID : FINALITY_ENVELOPE_INVALID;
}

FinalityEnvelopeDecodeResult ExtractFinalityTallyCertificateForHeight(
    const CScript& scriptPubKey, int nHeight,
    CFinalityTallyCertificate& certOut)
{
    // Preserve the exact pre-A decoder contract for historical block replay;
    // IFCC was unknown data and malformed IFTC carriers were ignored.
    if (!IsBoundaryAActiveAtHeight(nHeight))
        return ExtractFinalityTallyCertificate(scriptPubKey, certOut)
            ? FINALITY_ENVELOPE_VALID : FINALITY_ENVELOPE_NO_MATCH;

    const bool fLegacy = ScriptCarriesFinalityTag(
        scriptPubKey, FINALITY_TALLY_CERT_TAG);
    const bool fCanonical = ScriptCarriesFinalityTag(
        scriptPubKey, FINALITY_CANONICAL_TALLY_CERT_TAG);
    if (fLegacy)
        return FINALITY_ENVELOPE_LEGACY_AFTER_BOUNDARY;
    if (!fCanonical)
        return FINALITY_ENVELOPE_NO_MATCH;
    return ExtractCanonicalFinalityTallyCertificate(scriptPubKey, certOut)
        ? FINALITY_ENVELOPE_VALID : FINALITY_ENVELOPE_INVALID;
}

// Note finality vote records carried by a block, derived from its operation-10 payloads.
// ConnectBlock and DisconnectBlock call this with the same DAG-active view and height,
// so both derive the identical list.
bool ExtractNoteFinalityVotesFromBlockForHeight(
    const CBlock& block, int nHeight, std::vector<CNoteFinalityVote>& vVotesOut,
    FinalityEnvelopeDecodeResult* pFailure)
{
    vVotesOut.clear();
    if (pFailure)
        *pFailure = FINALITY_ENVELOPE_NO_MATCH;
    if (!IsIV5NoteVoteActiveAtHeight(nHeight))
        return true;

    const FinalityEnvelopeDecodeResult invalid = FINALITY_ENVELOPE_INVALID;
    for (size_t i = 0; i < block.vtx.size(); i++)
    {
        const CTransaction& tx = block.vtx[i];
        // An envelope read, not a decode: a block of ordinary payloads costs one
        // operation-byte comparison per transaction instead of a payload parse.
        if (!IsPrivacyVNextNoteVoteShape(tx))
            continue;

        // The non-verifying decoder. Every field read below is produced by parsing, the
        // proofs were verified where the payload connected, and the disconnect side has
        // no warm effects cache to draw on.
        PrivacyVNextStateEffects effects;
        const PrivacyVNextPayloadValidation validation =
            ExtractPrivacyVNextPayloadEffectsAssumeValid(
                tx.nVersion, tx.privacyVNext.vchPayload, effects);
        if (!validation.IsValid() || !effects.HasVoteBoundary() ||
            effects.keyImages.size() != 1 ||
            effects.nVoteBoundaryHeight > (uint32_t)std::numeric_limits<int>::max())
        {
            // The shape said vote, so a payload that will not yield one is a producer's
            // doing and invalidates the block rather than being skipped. One input is
            // the payload's own rule for this operation, not an assumption made here.
            vVotesOut.clear();
            if (pFailure)
                *pFailure = invalid;
            return false;
        }

        const int nBoundaryHeight = (int)effects.nVoteBoundaryHeight;
        CNoteFinalityVote vote;
        vote.nEpoch = GetEpochForHeight(nBoundaryHeight);
        vote.nHeight = nBoundaryHeight;
        memcpy(vote.hashBlock.begin(), effects.voteBoundaryHash.data(),
               effects.voteBoundaryHash.size());
        // The tag is the spent note's key image: unique to the note, published by this
        // same payload, and replaced by an unrelated one next epoch because the vote
        // retires the note and reissues to a fresh one.
        vote.vchTag.assign(effects.keyImages[0].begin(), effects.keyImages[0].end());

        // Nothing malformed may reach the tracker: the record is persisted, and the
        // startup load refuses the node on one it cannot read back.
        std::string strError;
        if (!vote.IsValidBasic(&strError))
        {
            vVotesOut.clear();
            if (pFailure)
                *pFailure = invalid;
            return false;
        }
        vVotesOut.push_back(vote);
    }
    return true;
}

uint256 GetNoteVoteSemanticIdentity(const CNoteFinalityVote& vote)
{
    // Everything the tally reads. Proof bytes are deliberately absent: a second encoding
    // of the same statement is a re-carry, not an equivocation, so a relaying peer cannot
    // manufacture a conflict out of a vote it merely forwarded.
    CHashWriter ss(SER_GETHASH, 0);
    ss << vote.nVersion;
    ss << vote.nEpoch;
    ss << vote.hashBlock;
    ss << vote.nHeight;
    ss << vote.hashCurveRoot;
    ss << vote.hashNullifierRoot;
    ss << vote.committeeSetHash;
    ss << vote.vchTag;
    return ss.GetHash();
}

uint256 ComputeNoteVoteSetRoot(const std::vector<uint256>& vTags)
{
    if (vTags.empty())
        return 0;

    std::vector<uint256> vLevel;
    vLevel.reserve(vTags.size());
    for (size_t i = 0; i < vTags.size(); i++)
    {
        CHashWriter leaf(SER_GETHASH, 0);
        leaf << std::string("Innova/Finality/NoteVoteLeaf/v1");
        leaf << vTags[i];
        vLevel.push_back(leaf.GetHash());
    }

    while (vLevel.size() > 1)
    {
        std::vector<uint256> vNext;
        vNext.reserve((vLevel.size() + 1) / 2);
        size_t i = 0;
        for (; i + 1 < vLevel.size(); i += 2)
        {
            CHashWriter node(SER_GETHASH, 0);
            node << std::string("Innova/Finality/NoteVoteNode/v1");
            node << vLevel[i];
            node << vLevel[i + 1];
            vNext.push_back(node.GetHash());
        }
        // Odd tail is promoted, not duplicated: duplicating it makes the n-leaf set and
        // the (n+1)-leaf set whose last two entries are equal share a root, and the
        // certificate would then commit to two different counted sets at once.
        if (i < vLevel.size())
            vNext.push_back(vLevel[i]);
        vLevel.swap(vNext);
    }
    return vLevel[0];
}

bool GetNoteVoteSetTags(const std::vector<CNoteFinalityVote>& vVotes,
                        std::vector<uint256>& vTagsOut)
{
    vTagsOut.clear();
    vTagsOut.reserve(vVotes.size());
    std::set<uint256> setSeen;
    for (size_t i = 0; i < vVotes.size(); i++)
    {
        const uint256 tag = vVotes[i].GetVoteTag();
        if (tag == 0 || !setSeen.insert(tag).second)
        {
            vTagsOut.clear();
            return false;
        }
        vTagsOut.push_back(tag);
    }
    std::sort(vTagsOut.begin(), vTagsOut.end());
    return true;
}

NoteVoteSetCoverage CheckNoteVoteSetCommitment(
    const std::vector<CNoteFinalityVote>& vCounted,
    const uint256& hashRoot,
    uint32_t nCount)
{
    std::vector<uint256> vTags;
    if (!GetNoteVoteSetTags(vCounted, vTags))
        return NOTE_VOTE_SET_UNUSABLE;
    // Count first: it is the cheap half of the same statement, and it names the failure
    // an omitted or invented vote actually is.
    if (nCount != (uint32_t)vTags.size())
        return NOTE_VOTE_SET_COUNT;
    if (hashRoot != ComputeNoteVoteSetRoot(vTags))
        return NOTE_VOTE_SET_ROOT;
    return NOTE_VOTE_SET_OK;
}

void GetNoteVoteCounts(const std::vector<CNoteFinalityVote>& vCounted,
                       const uint256& hashWinner,
                       int& nVotersOut,
                       int& nWinnersOut)
{
    nVotersOut = 0;
    nWinnersOut = 0;
    for (size_t i = 0; i < vCounted.size(); i++)
    {
        nVotersOut++;
        if (vCounted[i].hashBlock == hashWinner)
            nWinnersOut++;
    }
}

void ResolveNoteVoteCounting(
    const std::vector<const CNoteFinalityVote*>& vCarried,
    std::map<uint256, const CNoteFinalityVote*>& mapCountedOut,
    std::set<uint256>& setEquivocatedOut)
{
    mapCountedOut.clear();
    setEquivocatedOut.clear();

    std::map<uint256, uint256> mapIdentityByTag;
    for (size_t i = 0; i < vCarried.size(); i++)
    {
        const CNoteFinalityVote* pvote = vCarried[i];
        if (pvote == NULL)
            continue;
        const uint256 tag = pvote->GetVoteTag();
        if (tag == 0)
            continue;
        const uint256 identity = GetNoteVoteSemanticIdentity(*pvote);

        std::map<uint256, uint256>::iterator itSeen = mapIdentityByTag.find(tag);
        if (itSeen == mapIdentityByTag.end())
        {
            mapIdentityByTag.insert(std::make_pair(tag, identity));
            mapCountedOut[tag] = pvote;
            continue;
        }
        if (itSeen->second == identity)
            continue;   // the same vote re-carried by another block
        // A second identity retires the tag for the epoch. Dropping the first one too is
        // what makes the outcome independent of the order carriers connected in.
        setEquivocatedOut.insert(tag);
        mapCountedOut.erase(tag);
    }
}

bool ExtractFinalityVotesFromBlockForHeight(
    const CBlock& block, int nHeight, std::vector<CFinalityVote>& vVotesOut,
    FinalityEnvelopeDecodeResult* pFailure)
{
    vVotesOut.clear();
    if (pFailure)
        *pFailure = FINALITY_ENVELOPE_NO_MATCH;
    // Below the DAG gate a tagged OP_RETURN is plain data, as in v4.3.9.5.
    if (block.vtx.empty() || nHeight < FORK_HEIGHT_DAG)
        return true;
    for (const CTxOut& out : block.vtx[0].vout)
    {
        CFinalityVote vote;
        FinalityEnvelopeDecodeResult result = ExtractFinalityVoteForHeight(
            out.scriptPubKey, nHeight, vote);
        if (result == FINALITY_ENVELOPE_NO_MATCH)
            continue;
        if (result != FINALITY_ENVELOPE_VALID)
        {
            vVotesOut.clear();
            if (pFailure)
                *pFailure = result;
            return false;
        }
        vVotesOut.push_back(vote);
    }
    return true;
}

bool ExtractFinalityTallyCertificatesFromBlockForHeight(
    const CBlock& block, int nHeight,
    std::vector<CFinalityTallyCertificate>& vCertsOut,
    FinalityEnvelopeDecodeResult* pFailure)
{
    vCertsOut.clear();
    if (pFailure)
        *pFailure = FINALITY_ENVELOPE_NO_MATCH;
    // Below the DAG gate a tagged OP_RETURN is plain data, as in v4.3.9.5.
    if (block.vtx.empty() || nHeight < FORK_HEIGHT_DAG)
        return true;
    for (const CTxOut& out : block.vtx[0].vout)
    {
        CFinalityTallyCertificate cert;
        FinalityEnvelopeDecodeResult result =
            ExtractFinalityTallyCertificateForHeight(
                out.scriptPubKey, nHeight, cert);
        if (result == FINALITY_ENVELOPE_NO_MATCH)
            continue;
        if (result != FINALITY_ENVELOPE_VALID)
        {
            vCertsOut.clear();
            if (pFailure)
                *pFailure = result;
            return false;
        }
        vCertsOut.push_back(cert);
    }
    return true;
}

const char* GetFinalityVoteCommandForHeight(int nHeight)
{
    return IsBoundaryAActiveAtHeight(nHeight)
        ? FINALITY_CANONICAL_VOTE_COMMAND : "fvote";
}

const char* GetFinalityTallyCertificateCommandForHeight(int nHeight)
{
    return IsBoundaryAActiveAtHeight(nHeight)
        ? FINALITY_CANONICAL_TALLY_CERT_COMMAND : "ftcert";
}

CScript BuildFinalityTallyShareScript(const CFinalityTallyShare& share)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << share;

    std::vector<unsigned char> vchData;
    vchData.reserve(4 + ss.size());
    vchData.insert(vchData.end(), FINALITY_TALLY_SHARE_TAG, FINALITY_TALLY_SHARE_TAG + 4);
    vchData.insert(vchData.end(), ss.begin(), ss.end());

    CScript script;
    script << OP_RETURN << vchData;
    return script;
}

bool ExtractFinalityTallyShare(const CScript& scriptPubKey, CFinalityTallyShare& shareOut)
{
    std::vector<unsigned char> vPayload;
    if (!ExtractTaggedOpReturnPayload(scriptPubKey, FINALITY_TALLY_SHARE_TAG, vPayload))
        return false;

    try {
        CDataStream ss(vPayload, SER_NETWORK, PROTOCOL_VERSION);
        ss >> shareOut;
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

std::vector<CFinalityTallyShare> ExtractFinalityTallySharesFromBlock(const CBlock& block)
{
    std::vector<CFinalityTallyShare> vShares;
    if (block.vtx.empty())
        return vShares;

    for (const CTxOut& out : block.vtx[0].vout)
    {
        CFinalityTallyShare share;
        if (ExtractFinalityTallyShare(out.scriptPubKey, share))
            vShares.push_back(share);
    }
    return vShares;
}


// ---------------------------------------------------------------------------
// Private finality proof and tally certificate envelopes
// ---------------------------------------------------------------------------

static bool FinalityReject(std::string* pstrError, const std::string& strReason)
{
    if (pstrError)
        *pstrError = strReason;
    return false;
}

struct CFinalityTallyGroupKey
{
    int nEpoch;
    uint256 hashBlock;
    uint256 hashCurveRoot;
    uint256 hashNullifierRoot;
    uint256 committeeSetHash;

    CFinalityTallyGroupKey()
        : nEpoch(0)
    {
    }

    bool operator<(const CFinalityTallyGroupKey& other) const
    {
        if (nEpoch != other.nEpoch) return nEpoch < other.nEpoch;
        if (hashCurveRoot != other.hashCurveRoot) return hashCurveRoot < other.hashCurveRoot;
        if (hashNullifierRoot != other.hashNullifierRoot) return hashNullifierRoot < other.hashNullifierRoot;
        if (committeeSetHash != other.committeeSetHash) return committeeSetHash < other.committeeSetHash;
        return hashBlock < other.hashBlock;
    }
};

struct CFinalityTallyCohortKey
{
    int nEpoch;
    uint256 hashCurveRoot;
    uint256 hashNullifierRoot;
    uint256 committeeSetHash;

    CFinalityTallyCohortKey()
        : nEpoch(0)
    {
    }

    bool operator<(const CFinalityTallyCohortKey& other) const
    {
        if (nEpoch != other.nEpoch) return nEpoch < other.nEpoch;
        if (hashCurveRoot != other.hashCurveRoot) return hashCurveRoot < other.hashCurveRoot;
        if (hashNullifierRoot != other.hashNullifierRoot) return hashNullifierRoot < other.hashNullifierRoot;
        return committeeSetHash < other.committeeSetHash;
    }
};

struct CFinalityTallyGroupWork
{
    CFinalityTallyGroupKey key;
    std::vector<CFinalityTallyShare> vShares;
    std::vector<uint256> vShareHashes;
    std::vector<CFinalityTallyPlainShare> vLocalPlainShares;
    bool fRecovered;
    int64_t nWeight;
    int64_t nReward;
    uint256 weightBlind;
    uint256 rewardBlind;
    CPedersenCommitment weightCommitment;
    CPedersenCommitment rewardCommitment;

    CFinalityTallyGroupWork()
        : fRecovered(false),
          nWeight(0),
          nReward(0)
    {
    }
};

static bool FinalitySameHashVector(std::vector<uint256> a, std::vector<uint256> b)
{
    std::sort(a.begin(), a.end());
    std::sort(b.begin(), b.end());
    return a == b;
}

static bool FinalityAddCommitment(CPedersenCommitment& aggregate,
                                  bool& fHaveAggregate,
                                  const CPedersenCommitment& commitment)
{
    if (commitment.IsNull())
        return false;
    if (!fHaveAggregate)
    {
        aggregate = commitment;
        fHaveAggregate = true;
        return true;
    }

    CPedersenCommitment combined;
    if (!AddCommitments(aggregate, commitment, combined))
        return false;
    aggregate = combined;
    return true;
}

static bool FinalityAggregateCommitments(const std::vector<CFinalityTallyShare>& vShares,
                                         bool fRewardCommitment,
                                         CPedersenCommitment& aggregateOut)
{
    bool fHaveAggregate = false;
    for (const CFinalityTallyShare& share : vShares)
    {
        const CPedersenCommitment& commitment =
            fRewardCommitment ? share.rewardCommitment : share.stakeWeightCommitment;
        if (!FinalityAddCommitment(aggregateOut, fHaveAggregate, commitment))
            return false;
    }
    return fHaveAggregate;
}

static FinalityTier FinalityDetermineTier(int64_t nActiveWeight, int64_t nWinningWeight)
{
    if (nActiveWeight <= 0 || nWinningWeight < 0 || nWinningWeight > nActiveWeight)
        return FINALITY_NONE;
    if (nWinningWeight * 3 >= nActiveWeight * 2)
        return FINALITY_HARD;
    // Strict majority: `2W > A`. `2W >= A` would admit two blocks at an exact even split.
    if (nWinningWeight * 2 > nActiveWeight)
        return FINALITY_SOFT;
    if (nWinningWeight * 3 >= nActiveWeight)
        return FINALITY_TENTATIVE;
    return FINALITY_NONE;
}

bool BuildCanonicalTransparentFinalityCertificate(
    const std::vector<CFinalityVote>& vVotes,
    CFinalityTallyCertificate& certOut,
    std::string* pstrError,
    size_t nOtherLegVoters,
    int64_t nQuorumReference,
    int nTransparentVoterUnits)
{
    certOut = CFinalityTallyCertificate();
    const auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return false;
    };
    if (pstrError)
        pstrError->clear();
    // The floor counts all of the epoch's voters, including a second (note) leg; the skeleton
    // is still a pure function of the transparent votes.
    const size_t nUnits = nTransparentVoterUnits >= 0 ? (size_t)nTransparentVoterUnits : vVotes.size();
    if (nUnits + nOtherLegVoters < (size_t)FINALITY_MIN_VOTERS)
        return reject("canonical transparent certificate has too few voters");
    // The winner and every transparent field come from these votes, so there has to be
    // at least one. An epoch with none takes the note-only skeleton instead.
    if (vVotes.empty())
        return reject("canonical transparent certificate has no transparent vote");
    if (vVotes.size() > FINALITY_CANONICAL_CERT_MAX_NULLIFIERS)
        return reject("canonical transparent certificate exceeds its vote-set bound");

    const int nEpoch = vVotes[0].nEpoch;
    std::set<uint256> setNullifiers;
    std::map<uint256, int64_t> mapBlockWeight;
    std::map<uint256, int> mapBlockHeight;
    int64_t nActiveWeight = 0;
    int64_t nRewardBudget = 0;
    for (std::vector<CFinalityVote>::const_iterator it = vVotes.begin();
         it != vVotes.end(); ++it)
    {
        const CFinalityVote& vote = *it;
        if (vote.IsPrivate())
            return reject("canonical transparent certificate contains a private vote");
        if (vote.nEpoch != nEpoch || vote.nEpoch < 0 || vote.nHeight < 0 ||
            vote.hashBlock == 0 || vote.nullifier == 0 ||
            vote.nVoteWeight <= 0 || vote.nVoteWeight > MAX_MONEY ||
            vote.nReward < 0 || vote.nReward > MAX_MONEY)
            return reject("canonical transparent certificate contains an invalid vote");
        if (!setNullifiers.insert(vote.nullifier).second)
            return reject("canonical transparent certificate contains a duplicate nullifier");

        std::map<uint256, int>::iterator hit = mapBlockHeight.find(vote.hashBlock);
        if (hit != mapBlockHeight.end() && hit->second != vote.nHeight)
            return reject("canonical transparent certificate has inconsistent target heights");
        mapBlockHeight[vote.hashBlock] = vote.nHeight;

        int64_t& nBlockWeight = mapBlockWeight[vote.hashBlock];
        nBlockWeight = nBlockWeight <= MAX_MONEY - vote.nVoteWeight
            ? nBlockWeight + vote.nVoteWeight : MAX_MONEY;
        nActiveWeight = nActiveWeight <= MAX_MONEY - vote.nVoteWeight
            ? nActiveWeight + vote.nVoteWeight : MAX_MONEY;
        nRewardBudget = nRewardBudget <= MAX_MONEY - vote.nReward
            ? nRewardBudget + vote.nReward : MAX_MONEY;
    }

    uint256 hashWinner;
    int64_t nWinningWeight = 0;
    for (std::map<uint256, int64_t>::const_iterator it = mapBlockWeight.begin();
         it != mapBlockWeight.end(); ++it)
    {
        if (it->second > nWinningWeight ||
            (it->second == nWinningWeight &&
             (hashWinner == 0 || it->first < hashWinner)))
        {
            hashWinner = it->first;
            nWinningWeight = it->second;
        }
    }
    const FinalityTier tier = (FinalityTier)ApplyFinalityStakeQuorum(
        FinalityDetermineTier(nActiveWeight, nWinningWeight), nWinningWeight, nQuorumReference);
    if (hashWinner == 0 || tier == FINALITY_NONE)
        return reject("canonical transparent vote set has no finality decision");

    CFinalityTallyCertificate cert;
    cert.nVersion = 2;
    cert.nEpoch = nEpoch;
    cert.hashBlock = hashWinner;
    cert.nHeight = mapBlockHeight[hashWinner];
    cert.nTier = (int)tier;
    cert.nTransparentActiveWeight = nActiveWeight;
    cert.nTransparentWinningWeight = nWinningWeight;
    cert.nTransparentRewardBudget = nRewardBudget;
    cert.vVoteNullifiers.assign(setNullifiers.begin(), setNullifiers.end());
    cert.MarkCanonicalEnvelope();
    std::string strBasicError;
    if (!cert.IsValidBasic(&strBasicError, nOtherLegVoters))
        return reject("canonical transparent certificate is invalid: " +
                      strBasicError);
    certOut = cert;
    return true;
}

bool BuildNoteOnlyFinalitySkeleton(
    int nEpoch,
    const std::vector<CNoteFinalityVote>& vCountedNoteVotes,
    CFinalityTallyCertificate& certOut,
    std::string* pstrError)
{
    certOut = CFinalityTallyCertificate();
    const auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return false;
    };
    if (pstrError)
        pstrError->clear();
    if (nEpoch < 0)
        return reject("note-only skeleton has no epoch");

    // The covered set can only shrink from the counted set, so a counted set already
    // below the floor can never produce a certificate that clears it.
    std::map<uint256, size_t> mapBlockVotes;
    std::map<uint256, int> mapBlockHeight;
    size_t nEpochVotes = 0;
    for (size_t i = 0; i < vCountedNoteVotes.size(); i++)
    {
        const CNoteFinalityVote& vote = vCountedNoteVotes[i];
        if (vote.nEpoch != nEpoch)
            continue;
        if (vote.hashBlock == 0 || vote.nHeight < 0)
            return reject("note-only skeleton has a vote with no target block");
        std::map<uint256, int>::const_iterator hit = mapBlockHeight.find(vote.hashBlock);
        if (hit != mapBlockHeight.end() && hit->second != vote.nHeight)
            return reject("note-only skeleton has inconsistent target heights");
        mapBlockHeight[vote.hashBlock] = vote.nHeight;
        mapBlockVotes[vote.hashBlock]++;
        nEpochVotes++;
    }
    if (nEpochVotes < (size_t)FINALITY_MIN_VOTERS)
        return reject("note-only skeleton has too few voters");

    // Winner by vote count with a hash tie-break. Consensus rebuilds the tier from the counted
    // votes and takes a note-only certificate only at SOFT or better.
    uint256 hashWinner = 0;
    size_t nWinnerVotes = 0;
    for (std::map<uint256, size_t>::const_iterator it = mapBlockVotes.begin();
         it != mapBlockVotes.end(); ++it)
    {
        if (it->second > nWinnerVotes ||
            (it->second == nWinnerVotes && (hashWinner == 0 || it->first < hashWinner)))
        {
            hashWinner = it->first;
            nWinnerVotes = it->second;
        }
    }
    if (hashWinner == 0)
        return reject("note-only skeleton has no candidate winner");

    const int nWinnerHeight = mapBlockHeight[hashWinner];
    // Pin the epoch-boundary rule the validator applies, so a producer working from a
    // vote set that names a non-boundary block emits nothing instead of a certificate
    // that is rejected at connect.
    if (GetEpochForHeight(nWinnerHeight) != nEpoch ||
        GetEpochBoundaryHeight(nEpoch, nWinnerHeight) != nWinnerHeight)
        return reject("note-only skeleton winner is not this epoch's boundary block");

    // Exactly the fields the fNoteOnly branch of CheckTallyCertificate pins: an empty
    // transparent skeleton, zero transparent weights, no nullifiers, no streak.
    CFinalityTallyCertificate cert;
    cert.nVersion = 2;
    cert.nEpoch = nEpoch;
    cert.hashBlock = hashWinner;
    cert.nHeight = nWinnerHeight;
    cert.nTier = FINALITY_NONE;
    cert.nTransparentActiveWeight = 0;
    cert.nTransparentWinningWeight = 0;
    cert.nTransparentRewardBudget = 0;
    cert.MarkCanonicalEnvelope();
    certOut = cert;
    return true;
}

static uint256 FinalityAutomationContextHash(const std::string& strDomain,
                                             const CFinalityTallyGroupKey& key,
                                             int nSourceIndex,
                                             const std::vector<uint256>& vShareHashes)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << strDomain;
    ss << key.nEpoch;
    ss << key.hashBlock;
    ss << key.hashCurveRoot;
    ss << key.hashNullifierRoot;
    ss << key.committeeSetHash;
    ss << nSourceIndex;
    ss << vShareHashes;
    return ss.GetHash();
}

static uint256 FinalityCertificateAutomationContextHash(const CFinalityTallyCertificate& cert)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova/Finality/TallyCertificateAutomation/v3");
    // Legacy and Boundary-A certificates may have the same logical tally but
    // are authenticated and persisted in different envelope/hash domains.
    // Never let one suppress or replace the other during the transition.
    ss << (unsigned char)(cert.IsCanonicalEnvelope() ? 1 : 0);
    ss << cert.nVersion;
    ss << cert.nEpoch;
    ss << cert.hashBlock;
    ss << cert.nHeight;
    ss << cert.nTier;
    ss << cert.hashCurveRoot;
    ss << cert.hashNullifierRoot;
    ss << cert.committeeSetHash;
    ss << cert.activeWeightCommitment;
    ss << cert.winningWeightCommitment;
    ss << cert.rewardBudgetCommitment;
    ss << cert.nTransparentActiveWeight;
    ss << cert.nTransparentWinningWeight;
    ss << cert.nTransparentRewardBudget;
    ss << cert.vVoteNullifiers;
    ss << cert.vTallyShareHashes;
    // Certificates over different counted note sets are different decisions and must not
    // dedup each other in the pending map.
    ss << cert.hashNoteVoteRoot;
    ss << cert.nNoteVoteCount;
    return ss.GetHash();
}

static bool FinalityVotesHaveSameSemanticIdentity(const CFinalityVote& a,
                                                  const CFinalityVote& b)
{
    // ECDSA may have more than one valid byte representation for the same
    // signed object. Compare the provenance/domain and both signature-free
    // identities, then independently require each signature to verify.
    return a.IsCanonicalEnvelope() == b.IsCanonicalEnvelope() &&
           a.nullifier == b.nullifier && a.GetHash() == b.GetHash() &&
           a.GetSignatureHash() == b.GetSignatureHash() &&
           a.IsValid() && b.IsValid();
}

static bool FinalityTallyCertificateContextExists(
    const CFinalityTallyCertificate& cert,
    const std::map<uint256, CFinalityTallyCertificate>& mapCerts,
    uint256& hashExisting)
{
    uint256 hashContext = FinalityCertificateAutomationContextHash(cert);
    for (const std::pair<const uint256, CFinalityTallyCertificate>& pair : mapCerts)
    {
        if (FinalityCertificateAutomationContextHash(pair.second) == hashContext)
        {
            hashExisting = pair.first;
            return true;
        }
    }
    return false;
}

static void FinalityEraseTallyCertificateContext(
    const CFinalityTallyCertificate& cert,
    std::map<uint256, CFinalityTallyCertificate>& mapCerts)
{
    uint256 hashContext = FinalityCertificateAutomationContextHash(cert);
    for (std::map<uint256, CFinalityTallyCertificate>::iterator it = mapCerts.begin();
         it != mapCerts.end(); )
    {
        if (FinalityCertificateAutomationContextHash(it->second) == hashContext)
            mapCerts.erase(it++);
        else
            ++it;
    }
}

static bool FinalityPartialMatchesGroup(const CFinalityTallyAggregatePartial& partial,
                                        const CFinalityTallyGroupWork& group)
{
    // Partials are built as v3 (D1.1 source-signed); v2 is the pre-signature
    // wire form. Accept both — the source signature is validated separately in
    // AddTallyAggregatePartial, this predicate only tests group membership.
    return (partial.nVersion == 2 || partial.nVersion == 3) &&
           partial.nEpoch == group.key.nEpoch &&
           partial.hashBlock == group.key.hashBlock &&
           partial.hashCurveRoot == group.key.hashCurveRoot &&
           partial.hashNullifierRoot == group.key.hashNullifierRoot &&
           partial.committeeSetHash == group.key.committeeSetHash &&
           FinalitySameHashVector(partial.vTallyShareHashes, group.vShareHashes);
}

static bool LegacyPrivateFinalityTrafficDisabledAtTip()
{
    const int nNextHeight = nBestHeight == std::numeric_limits<int>::max()
        ? nBestHeight : nBestHeight + 1;
    return IsLegacyPrivacyPolicyDisabled() ||
           IsBoundaryAActiveAtHeight(nNextHeight);
}

bool UseCanonicalFinalityTrafficForTip(int nTipHeight)
{
    // Relay traffic targets the next candidate block, so the envelope switches one
    // block before Boundary A; the activation block holds only canonical-envelope objects.
    const int nNextHeight = nTipHeight == std::numeric_limits<int>::max()
        ? nTipHeight : nTipHeight + 1;
    return IsBoundaryAActiveAtHeight(nNextHeight);
}

bool IsFinalityVoteWindowClosedForTip(int nEpoch, int nTipHeight)
{
    const int nCandidateHeight =
        nTipHeight == std::numeric_limits<int>::max()
            ? nTipHeight : nTipHeight + 1;
    if (nCandidateHeight < FORK_HEIGHT_VOTESET_ROOT)
        return true;
    const int nBoundary = GetEpochBoundaryHeight(nEpoch, nCandidateHeight);
    const int64_t nFirstCertificateHeight =
        (int64_t)nBoundary + GetFinalityVoteSetCloseOffset(nBoundary);
    return (int64_t)nCandidateHeight >= nFirstCertificateHeight;
}

static bool CanonicalFinalityTrafficAtTip()
{
    return UseCanonicalFinalityTrafficForTip(nBestHeight);
}

bool OwnVoteNeedsRebroadcast(const CFinalityVote& vote, int nCurrentHeight, bool fConnected,
                             int64_t nNowMs, int64_t nLastRelayMs)
{
    if (fConnected)
        return false;
    if (nCurrentHeight < vote.nHeight ||
        nCurrentHeight >= vote.nHeight + GetFinalityVoteInclusionWindow(vote.nHeight))
        return false;
    return nNowMs - nLastRelayMs >= FINALITY_VOTE_REBROADCAST_MS;
}

// The last identity vote this node produced, kept so it can be relayed again: a vote is
// one-shot and pending sets are memory-only, so a miner that restarted inside the
// inclusion window would otherwise never carry it and the epoch goes SOFT.
static CCriticalSection cs_ownFinalityVote;
static CFinalityVote voteOwnLast;
static bool fHaveOwnVote = false;
static int64_t nOwnVoteLastRelayMs = 0;

static bool PushFinalityVoteMessage(CNode* pnode, const CFinalityVote& vote)
{
    if (CanonicalFinalityTrafficAtTip())
    {
        CCanonicalFinalityVoteEnvelope envelope;
        if (!envelope.FromLogical(vote))
            return false;
        pnode->PushMessage(FINALITY_CANONICAL_VOTE_COMMAND, envelope);
        return true;
    }
    if (vote.IsCanonicalEnvelope())
        return false;
    pnode->PushMessage("fvote", vote);
    return true;
}

static bool PushFinalityTallyCertificateMessage(
    CNode* pnode, const CFinalityTallyCertificate& cert)
{
    if (CanonicalFinalityTrafficAtTip())
    {
        CCanonicalFinalityTallyCertificateEnvelope envelope;
        if (!envelope.FromLogical(cert))
            return false;
        pnode->PushMessage(FINALITY_CANONICAL_TALLY_CERT_COMMAND, envelope);
        return true;
    }
    if (cert.IsCanonicalEnvelope())
        return false;
    pnode->PushMessage("ftcert", cert);
    return true;
}

static void RelayFinalityTallyAggregatePartial(const CFinalityTallyAggregatePartial& partial)
{
    if (LegacyPrivateFinalityTrafficDisabledAtTip())
        return;
    LOCK(cs_vNodes);
    for (CNode* pnode : vNodes)
        pnode->PushMessage("ftpart", partial);
}

void RelayFinalityTallyCertificate(const CFinalityTallyCertificate& cert)
{
    if (cert.HasPrivateWeight() &&
        LegacyPrivateFinalityTrafficDisabledAtTip())
        return;
    LOCK(cs_vNodes);
    for (CNode* pnode : vNodes)
        PushFinalityTallyCertificateMessage(pnode, cert);
}

// One line per note certificate this node builds and admits to its pending set.
static void LogBuiltNoteCertificate(const CFinalityTallyCertificate& cert)
{
    if (!cert.HasNoteWeight())
        return;
    printf("FinalityNoteTally: epoch %d note certificate %s built tier=%d "
           "note_votes=%u transparent_votes=%u signers=%u\n",
           cert.nEpoch, cert.GetHash().ToString().c_str(), cert.nTier,
           (unsigned int)cert.nNoteVoteCount,
           (unsigned int)cert.vVoteNullifiers.size(),
           (unsigned int)cert.vSignerIndexes.size());
}


static bool FinalityRecoverGroupFromPartials(CFinalityTallyGroupWork& group,
                                             const std::vector<CFinalityTallyAggregatePartial>& vPartials,
                                             const CFinalityTallyConfig& config,
                                             const CKey& keyLocal)
{
    std::vector<CFinalityTallyPlainShare> vDecrypted;
    std::set<int> setX;
    for (const CFinalityTallyAggregatePartial& partial : vPartials)
    {
        if (!FinalityPartialMatchesGroup(partial, group))
            continue;

        CFinalityTallyPlainShare plain;
        if (!DecryptFinalityTallyAggregatePartialForRecipient(partial,
                                                              config,
                                                              keyLocal,
                                                              config.nLocalCommitteeIndex,
                                                              plain))
            continue;
        if (plain.nX <= 0 || !setX.insert(plain.nX).second)
            continue;
        vDecrypted.push_back(plain);
        if ((int)vDecrypted.size() >= config.nThresholdM)
            break;
    }

    uint256 weight, reward, weightBlind, rewardBlind;
    if (!RecoverFinalityTallySecrets(vDecrypted, config.nThresholdM,
                                     weight, reward, weightBlind, rewardBlind))
        return false;

    int64_t nWeight = 0;
    int64_t nReward = 0;
    if (!FinalityScalarToMoney(weight, nWeight) ||
        !FinalityScalarToMoney(reward, nReward))
        return false;
    if (!FinalityAggregateCommitments(group.vShares, false, group.weightCommitment) ||
        !FinalityAggregateCommitments(group.vShares, true, group.rewardCommitment))
        return false;

    group.fRecovered = true;
    group.nWeight = nWeight;
    group.nReward = nReward;
    group.weightBlind = weightBlind;
    group.rewardBlind = rewardBlind;
    return true;
}

static bool FinalityBuildAndRelayCertificateForCohort(
    int nEpoch,
    const CFinalityTallyCohortKey& cohort,
    const std::vector<CFinalityTallyGroupKey>& vGroupKeys,
    const std::map<CFinalityTallyGroupKey, CFinalityTallyGroupWork>& mapGroups)
{
    std::map<uint256, CFinalityVote> mapVotesByNullifier;
    std::vector<CFinalityVote> vVotes = g_finalityTracker.GetConnectedEpochVotes(nEpoch);
    for (const CFinalityVote& vote : vVotes)
        mapVotesByNullifier[vote.nullifier] = vote;

    int64_t nTransparentActiveWeight = 0;
    int64_t nTransparentRewardBudget = 0;
    int64_t nPrivateActiveWeight = 0;
    int64_t nPrivateRewardBudget = 0;
    uint256 activeBlind = uint256(0);
    uint256 rewardBlind = uint256(0);
    CPedersenCommitment activeCommitment;
    CPedersenCommitment rewardCommitment;
    bool fHaveActiveCommitment = false;
    bool fHaveRewardCommitment = false;
    std::set<uint256> setVoteNullifiers;
    std::vector<uint256> vTallyShareHashes;
    std::map<uint256, int64_t> mapBlockWeight;
    std::map<uint256, int> mapBlockHeight;

    for (const CFinalityVote& vote : vVotes)
    {
        if (vote.IsPrivate())
            continue;
        setVoteNullifiers.insert(vote.nullifier);
        if (nTransparentActiveWeight <= MAX_MONEY - vote.nVoteWeight)
            nTransparentActiveWeight += vote.nVoteWeight;
        else
            nTransparentActiveWeight = MAX_MONEY;
        if (nTransparentRewardBudget <= MAX_MONEY - vote.nReward)
            nTransparentRewardBudget += vote.nReward;
        else
            nTransparentRewardBudget = MAX_MONEY;
        if (mapBlockWeight[vote.hashBlock] <= MAX_MONEY - vote.nVoteWeight)
            mapBlockWeight[vote.hashBlock] += vote.nVoteWeight;
        else
            mapBlockWeight[vote.hashBlock] = MAX_MONEY;
        mapBlockHeight[vote.hashBlock] = vote.nHeight;
    }

    for (const CFinalityTallyGroupKey& key : vGroupKeys)
    {
        std::map<CFinalityTallyGroupKey, CFinalityTallyGroupWork>::const_iterator itGroup =
            mapGroups.find(key);
        if (itGroup == mapGroups.end() || !itGroup->second.fRecovered)
            return false;
        const CFinalityTallyGroupWork& group = itGroup->second;

        if (nPrivateActiveWeight > MAX_MONEY - group.nWeight ||
            nPrivateRewardBudget > MAX_MONEY - group.nReward)
            return false;
        nPrivateActiveWeight += group.nWeight;
        nPrivateRewardBudget += group.nReward;
        activeBlind = FieldAdd(activeBlind, group.weightBlind);
        rewardBlind = FieldAdd(rewardBlind, group.rewardBlind);
        if (!FinalityAddCommitment(activeCommitment, fHaveActiveCommitment, group.weightCommitment) ||
            !FinalityAddCommitment(rewardCommitment, fHaveRewardCommitment, group.rewardCommitment))
            return false;

        if (mapBlockWeight[group.key.hashBlock] <= MAX_MONEY - group.nWeight)
            mapBlockWeight[group.key.hashBlock] += group.nWeight;
        else
            mapBlockWeight[group.key.hashBlock] = MAX_MONEY;

        std::map<uint256, CBlockIndex*>::iterator miBlock = mapBlockIndex.find(group.key.hashBlock);
        if (miBlock == mapBlockIndex.end())
            return false;
        mapBlockHeight[group.key.hashBlock] = miBlock->second->nHeight;

        for (const CFinalityTallyShare& share : group.vShares)
        {
            std::map<uint256, CFinalityVote>::const_iterator itVote =
                mapVotesByNullifier.find(share.voteNullifier);
            if (itVote == mapVotesByNullifier.end() ||
                !itVote->second.IsPrivate() ||
                itVote->second.hashBlock != share.hashBlock ||
                itVote->second.privateProof.hashCurveRoot != cohort.hashCurveRoot ||
                itVote->second.privateProof.hashNullifierRoot != cohort.hashNullifierRoot)
                return false;
            setVoteNullifiers.insert(share.voteNullifier);
        }

        vTallyShareHashes.insert(vTallyShareHashes.end(),
                                 group.vShareHashes.begin(),
                                 group.vShareHashes.end());
    }

    if (!fHaveActiveCommitment || !fHaveRewardCommitment ||
        nPrivateActiveWeight <= 0 ||
        vTallyShareHashes.empty() ||
        setVoteNullifiers.empty())
        return false;

    uint256 hashBest = 0;
    int64_t nBestWeight = 0;
    for (const std::pair<const uint256, int64_t>& pair : mapBlockWeight)
    {
        if (pair.second > nBestWeight ||
            (pair.second == nBestWeight && (hashBest == 0 || pair.first < hashBest)))
        {
            hashBest = pair.first;
            nBestWeight = pair.second;
        }
    }
    if (hashBest == 0 || !mapBlockHeight.count(hashBest))
        return false;

    int64_t nTotalActive = nTransparentActiveWeight + nPrivateActiveWeight;
    if (nTotalActive <= 0 || nTotalActive > MAX_MONEY)
        return false;
    FinalityTier tier = FinalityDetermineTier(nTotalActive, nBestWeight);
    if (tier == FINALITY_NONE)
        return false;

    uint256 winningBlind = uint256(0);
    CPedersenCommitment winningCommitment;
    int64_t nPrivateWinningWeight = 0;
    bool fHavePrivateWinning = false;
    for (const CFinalityTallyGroupKey& key : vGroupKeys)
    {
        if (key.hashBlock != hashBest)
            continue;
        const CFinalityTallyGroupWork& group = mapGroups.find(key)->second;
        nPrivateWinningWeight = group.nWeight;
        winningBlind = group.weightBlind;
        winningCommitment = group.weightCommitment;
        fHavePrivateWinning = true;
        break;
    }
    std::vector<unsigned char> vchWinningBlind;
    if (!fHavePrivateWinning)
    {
        if (!GenerateBlindingFactor(vchWinningBlind) ||
            !CreatePedersenCommitment(0, vchWinningBlind, winningCommitment))
            return false;
    }
    else
    {
        FinalityScalarToBytesBE(winningBlind, vchWinningBlind);
    }

    std::vector<unsigned char> vchActiveBlind;
    std::vector<unsigned char> vchRewardBlind;
    FinalityScalarToBytesBE(activeBlind, vchActiveBlind);
    FinalityScalarToBytesBE(rewardBlind, vchRewardBlind);

    CFinalityTallyCertificate cert;
    cert.nVersion = 2;
    cert.nEpoch = nEpoch;
    cert.hashBlock = hashBest;
    cert.nHeight = mapBlockHeight[hashBest];
    cert.nTier = (int)tier;
    cert.hashCurveRoot = cohort.hashCurveRoot;
    cert.hashNullifierRoot = cohort.hashNullifierRoot;
    cert.committeeSetHash = cohort.committeeSetHash;
    cert.activeWeightCommitment = activeCommitment;
    cert.winningWeightCommitment = winningCommitment;
    cert.rewardBudgetCommitment = rewardCommitment;
    cert.nTransparentActiveWeight = nTransparentActiveWeight;
    cert.nTransparentWinningWeight = 0;
    for (const CFinalityVote& vote : vVotes)
    {
        if (!vote.IsPrivate() && vote.hashBlock == hashBest)
        {
            if (cert.nTransparentWinningWeight <= MAX_MONEY - vote.nVoteWeight)
                cert.nTransparentWinningWeight += vote.nVoteWeight;
            else
                cert.nTransparentWinningWeight = MAX_MONEY;
        }
    }
    cert.nTransparentRewardBudget = nTransparentRewardBudget;
    cert.vVoteNullifiers.assign(setVoteNullifiers.begin(), setVoteNullifiers.end());
    std::sort(vTallyShareHashes.begin(), vTallyShareHashes.end());
    vTallyShareHashes.erase(std::unique(vTallyShareHashes.begin(), vTallyShareHashes.end()),
                            vTallyShareHashes.end());
    cert.vTallyShareHashes = vTallyShareHashes;

    if (!CreateFinalityAggregateThresholdProofV2(cert,
                                                 nPrivateActiveWeight,
                                                 nPrivateWinningWeight,
                                                 vchActiveBlind,
                                                 vchWinningBlind,
                                                 !fHavePrivateWinning,
                                                 cert.vchAggregateThresholdProof) ||
        !CreateFinalityRewardBudgetProofV2(cert,
                                           nPrivateActiveWeight,
                                           nPrivateRewardBudget,
                                           vchActiveBlind,
                                           vchRewardBlind,
                                           cert.vchRewardBudgetProof))
        return false;

    static std::set<uint256> setProducedCertificateContexts;
    uint256 hashContext = FinalityCertificateAutomationContextHash(cert);
    if (setProducedCertificateContexts.count(hashContext))
        return false;

    if (!g_finalityTracker.AddTallyCertificate(cert))
        return false;

    setProducedCertificateContexts.insert(hashContext);
    RelayFinalityTallyCertificate(cert);
    return true;
}

bool VerifyFinalityThresholdTier(int nTier, int64_t nActive, int64_t nWinning)
{
    if (nActive <= 0 || nWinning < 0 || nWinning > nActive)
        return nTier == FINALITY_NONE;
    if (nTier == FINALITY_HARD)
        return nWinning * 3 >= nActive * 2;
    if (nTier == FINALITY_SOFT)
        return nWinning * 2 > nActive;   // strict majority; see FinalityDetermineTier
    if (nTier == FINALITY_TENTATIVE)
        return nWinning * 3 >= nActive;
    return nTier == FINALITY_NONE;
}

static const uint32_t FINALITY_BPAC_PROOF_V2 = 2;
static const int FINALITY_MONEY_BITS = 63;
static const int FINALITY_TIER_SLACK_BITS = 63;
static const int FINALITY_Q64_BITS = 64;
static const int FINALITY_COIN_REMAINDER_BITS = 27;
static const int FINALITY_SECONDS_REMAINDER_BITS = 17;
static const int FINALITY_REWARD_REMAINDER_BITS = 9;

static std::vector<CSparseEntry>* FinalitySelectWire(std::vector<CSparseEntry>& wl,
                                                     std::vector<CSparseEntry>& wr,
                                                     std::vector<CSparseEntry>& wo,
                                                     char wire)
{
    if (wire == 'L') return &wl;
    if (wire == 'R') return &wr;
    if (wire == 'O') return &wo;
    return NULL;
}

static void FinalityAddWireEqualityConstraint(CR1CSCircuit& circuit,
                                              int lhsGate,
                                              char lhsWire,
                                              int rhsGate,
                                              char rhsWire)
{
    std::vector<CSparseEntry> wl, wr, wo, wv;
    std::vector<CSparseEntry>* pLhs = FinalitySelectWire(wl, wr, wo, lhsWire);
    std::vector<CSparseEntry>* pRhs = FinalitySelectWire(wl, wr, wo, rhsWire);
    if (!pLhs || !pRhs)
        return;
    pLhs->push_back(CSparseEntry(lhsGate, FieldFromUint64(1)));
    pRhs->push_back(CSparseEntry(rhsGate, FieldNeg(FieldFromUint64(1))));
    circuit.AddLinearConstraint(wl, wr, wo, wv, FieldFromUint64(0));
}

static void FinalityAddBooleanRangeConstraints(CR1CSCircuit& circuit, int nStart, int nCount)
{
    for (int i = 0; i < nCount; i++)
    {
        FinalityAddWireEqualityConstraint(circuit, nStart + i, 'L', nStart + i, 'O');
        FinalityAddWireEqualityConstraint(circuit, nStart + i, 'R', nStart + i, 'O');
    }
}

static void FinalityAddBitSumTerms(std::vector<CSparseEntry>& entries,
                                   int nStart,
                                   int nCount,
                                   const uint256& coeff)
{
    uint256 pow2 = FieldFromUint64(1);
    uint256 two = FieldFromUint64(2);
    for (int i = 0; i < nCount; i++)
    {
        entries.push_back(CSparseEntry(nStart + i, FieldMul(coeff, pow2)));
        pow2 = FieldMul(pow2, two);
    }
}

static void FinalityAddBitDecompositionConstraint(CR1CSCircuit& circuit,
                                                  int nBitStart,
                                                  int nBits,
                                                  int nHighVar)
{
    std::vector<CSparseEntry> wl, wr, wo, wv;
    FinalityAddBitSumTerms(wo, nBitStart, nBits, FieldFromUint64(1));
    wv.push_back(CSparseEntry(nHighVar, FieldNeg(FieldFromUint64(1))));
    circuit.AddLinearConstraint(wl, wr, wo, wv, FieldFromUint64(0));
}

static int FinalityAddBitGates(CR1CSCircuit& circuit, int nBits)
{
    int nStart = circuit.nMultConstraints;
    for (int i = 0; i < nBits; i++)
        circuit.AddMultGate();
    return nStart;
}

static uint256 FinalityBlindScalarRaw(const std::vector<unsigned char>& vchBlind)
{
    uint256 out;
    memset(out.begin(), 0, 32);
    if (vchBlind.size() != BLINDING_FACTOR_SIZE)
        return out;
    for (int i = 0; i < 32; i++)
        out.begin()[i] = vchBlind[31 - i];
    return out;
}

static void FinalityInitWitness(const CR1CSCircuit& circuit, CR1CSWitness& witness)
{
    int n = circuit.nPaddedSize;
    witness.aL.assign(n, FieldFromUint64(0));
    witness.aR.assign(n, FieldFromUint64(0));
    witness.aO.assign(n, FieldFromUint64(0));
    witness.v.assign(circuit.nHighLevelVars, FieldFromUint64(0));
    witness.vBlinds.assign(circuit.nHighLevelVars, FieldFromUint64(0));
}

static bool FinalitySetBits(CR1CSWitness& witness, int nStart, int nBits, uint64_t nValue)
{
    if (nBits < 0 || nBits > 64)
        return false;
    if (nBits < 64 && (nValue >> nBits) != 0)
        return false;
    for (int i = 0; i < nBits; i++)
    {
        uint256 bit = FieldFromUint64((nValue >> i) & 1);
        witness.aL[nStart + i] = bit;
        witness.aR[nStart + i] = bit;
        witness.aO[nStart + i] = bit;
    }
    return true;
}

static bool FinalityTierCoefficients(int nTier, uint64_t& nWinningCoeffOut, uint64_t& nActiveCoeffOut)
{
    if (nTier == FINALITY_HARD)
    {
        nWinningCoeffOut = 3;
        nActiveCoeffOut = 2;
        return true;
    }
    if (nTier == FINALITY_SOFT)
    {
        nWinningCoeffOut = 2;
        nActiveCoeffOut = 1;
        return true;
    }
    if (nTier == FINALITY_TENTATIVE)
    {
        nWinningCoeffOut = 3;
        nActiveCoeffOut = 1;
        return true;
    }
    return false;
}

static bool FinalityMulUint64(uint64_t a, uint64_t b, uint64_t& out)
{
    if (b != 0 && a > std::numeric_limits<uint64_t>::max() / b)
        return false;
    out = a * b;
    return true;
}

static uint256 FinalityCertificateProofContextHash(const CFinalityTallyCertificate& cert,
                                                   const std::string& strDomain)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << strDomain;
    ss << cert.nVersion;
    ss << cert.nEpoch;
    ss << cert.hashBlock;
    ss << cert.nHeight;
    ss << cert.nTier;
    ss << cert.nConsecutiveHardCount;
    ss << cert.hashCurveRoot;
    ss << cert.hashNullifierRoot;
    ss << cert.committeeSetHash;
    ss << cert.nTransparentActiveWeight;
    ss << cert.nTransparentWinningWeight;
    ss << cert.nTransparentRewardBudget;
    ss << cert.vVoteNullifiers;
    ss << cert.vTallyShareHashes;
    return FieldReduce(ss.GetHash());
}

static void FinalityAddTranscriptBinding(CR1CSCircuit& circuit, const uint256& binding)
{
    if (circuit.nMultConstraints <= 0)
        return;

    std::vector<CSparseEntry> wl, wr, wo, wv;
    wl.push_back(CSparseEntry(0, binding));
    wl.push_back(CSparseEntry(0, FieldNeg(binding)));
    circuit.AddLinearConstraint(wl, wr, wo, wv, FieldFromUint64(0));
}

struct CFinalityThresholdCircuitLayout
{
    int nActiveBits;
    int nWinningBits;
    int nDiffBits;
    int nActiveCapSlackBits;
    int nWinningCapSlackBits;
    int nTierSlackBits;
};

static CR1CSCircuit BuildFinalityAggregateThresholdCircuit(const CFinalityTallyCertificate& cert,
                                                           bool fRequireZeroPrivateWinning,
                                                           CFinalityThresholdCircuitLayout& layout)
{
    CR1CSCircuit circuit;
    circuit.nHighLevelVars = 2; // private active, private winning

    layout.nActiveBits = FinalityAddBitGates(circuit, FINALITY_MONEY_BITS);
    layout.nWinningBits = FinalityAddBitGates(circuit, FINALITY_MONEY_BITS);
    layout.nDiffBits = FinalityAddBitGates(circuit, FINALITY_MONEY_BITS);
    layout.nActiveCapSlackBits = FinalityAddBitGates(circuit, FINALITY_MONEY_BITS);
    layout.nWinningCapSlackBits = FinalityAddBitGates(circuit, FINALITY_MONEY_BITS);
    layout.nTierSlackBits = -1;
    if (cert.nTier != FINALITY_NONE)
        layout.nTierSlackBits = FinalityAddBitGates(circuit, FINALITY_TIER_SLACK_BITS);

    circuit.PadToNextPow2();
    FinalityAddTranscriptBinding(circuit,
        FinalityCertificateProofContextHash(cert, "Innova/Finality/AggregateThreshold/v2"));

    FinalityAddBooleanRangeConstraints(circuit, layout.nActiveBits, FINALITY_MONEY_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nWinningBits, FINALITY_MONEY_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nDiffBits, FINALITY_MONEY_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nActiveCapSlackBits, FINALITY_MONEY_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nWinningCapSlackBits, FINALITY_MONEY_BITS);
    if (layout.nTierSlackBits >= 0)
        FinalityAddBooleanRangeConstraints(circuit, layout.nTierSlackBits, FINALITY_TIER_SLACK_BITS);

    FinalityAddBitDecompositionConstraint(circuit, layout.nActiveBits, FINALITY_MONEY_BITS, 0);
    FinalityAddBitDecompositionConstraint(circuit, layout.nWinningBits, FINALITY_MONEY_BITS, 1);

    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        wv.push_back(CSparseEntry(0, FieldFromUint64(1)));
        wv.push_back(CSparseEntry(1, FieldNeg(FieldFromUint64(1))));
        FinalityAddBitSumTerms(wo, layout.nDiffBits, FINALITY_MONEY_BITS,
                               FieldNeg(FieldFromUint64(1)));
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldFromUint64(0));
    }

    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        wv.push_back(CSparseEntry(0, FieldFromUint64(1)));
        FinalityAddBitSumTerms(wo, layout.nActiveCapSlackBits, FINALITY_MONEY_BITS,
                               FieldFromUint64(1));
        uint64_t nCap = (uint64_t)(MAX_MONEY - cert.nTransparentActiveWeight);
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldNeg(FieldFromUint64(nCap)));
    }

    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        wv.push_back(CSparseEntry(1, FieldFromUint64(1)));
        FinalityAddBitSumTerms(wo, layout.nWinningCapSlackBits, FINALITY_MONEY_BITS,
                               FieldFromUint64(1));
        uint64_t nCap = (uint64_t)(MAX_MONEY - cert.nTransparentWinningWeight);
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldNeg(FieldFromUint64(nCap)));
    }

    if (fRequireZeroPrivateWinning)
    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        wv.push_back(CSparseEntry(1, FieldFromUint64(1)));
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldFromUint64(0));
    }

    if (cert.nTier != FINALITY_NONE)
    {
        uint64_t nWinningCoeff = 0;
        uint64_t nActiveCoeff = 0;
        if (FinalityTierCoefficients(cert.nTier, nWinningCoeff, nActiveCoeff))
        {
            std::vector<CSparseEntry> wl, wr, wo, wv;
            wv.push_back(CSparseEntry(1, FieldFromUint64(nWinningCoeff)));
            wv.push_back(CSparseEntry(0, FieldNeg(FieldFromUint64(nActiveCoeff))));
            FinalityAddBitSumTerms(wo, layout.nTierSlackBits, FINALITY_TIER_SLACK_BITS,
                                   FieldNeg(FieldFromUint64(1)));
            uint256 c = FieldSub(FieldFromUint64((uint64_t)cert.nTransparentWinningWeight * nWinningCoeff),
                                 FieldFromUint64((uint64_t)cert.nTransparentActiveWeight * nActiveCoeff));
            circuit.AddLinearConstraint(wl, wr, wo, wv, c);
        }
    }

    return circuit;
}

struct CFinalityRewardCircuitLayout
{
    int nActiveBits;
    int nRewardBits;
    int nQ1Bits;
    int nR1Bits;
    int nCoinAgeBits;
    int nR2Bits;
    int nR3Bits;
    int nR1SlackBits;
    int nR2SlackBits;
    int nR3SlackBits;
    int nRewardCapSlackBits;
};

static CR1CSCircuit BuildFinalityRewardBudgetCircuit(const CFinalityTallyCertificate& cert,
                                                     CFinalityRewardCircuitLayout& layout)
{
    CR1CSCircuit circuit;
    circuit.nHighLevelVars = 2; // private active, private reward

    layout.nActiveBits = FinalityAddBitGates(circuit, FINALITY_MONEY_BITS);
    layout.nRewardBits = FinalityAddBitGates(circuit, FINALITY_MONEY_BITS);
    layout.nQ1Bits = FinalityAddBitGates(circuit, FINALITY_Q64_BITS);
    layout.nR1Bits = FinalityAddBitGates(circuit, FINALITY_COIN_REMAINDER_BITS);
    layout.nCoinAgeBits = FinalityAddBitGates(circuit, FINALITY_Q64_BITS);
    layout.nR2Bits = FinalityAddBitGates(circuit, FINALITY_SECONDS_REMAINDER_BITS);
    layout.nR3Bits = FinalityAddBitGates(circuit, FINALITY_REWARD_REMAINDER_BITS);
    layout.nR1SlackBits = FinalityAddBitGates(circuit, FINALITY_COIN_REMAINDER_BITS);
    layout.nR2SlackBits = FinalityAddBitGates(circuit, FINALITY_SECONDS_REMAINDER_BITS);
    layout.nR3SlackBits = FinalityAddBitGates(circuit, FINALITY_REWARD_REMAINDER_BITS);
    layout.nRewardCapSlackBits = FinalityAddBitGates(circuit, FINALITY_MONEY_BITS);

    circuit.PadToNextPow2();
    FinalityAddTranscriptBinding(circuit,
        FinalityCertificateProofContextHash(cert, "Innova/Finality/RewardBudget/v2"));

    FinalityAddBooleanRangeConstraints(circuit, layout.nActiveBits, FINALITY_MONEY_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nRewardBits, FINALITY_MONEY_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nQ1Bits, FINALITY_Q64_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nR1Bits, FINALITY_COIN_REMAINDER_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nCoinAgeBits, FINALITY_Q64_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nR2Bits, FINALITY_SECONDS_REMAINDER_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nR3Bits, FINALITY_REWARD_REMAINDER_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nR1SlackBits, FINALITY_COIN_REMAINDER_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nR2SlackBits, FINALITY_SECONDS_REMAINDER_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nR3SlackBits, FINALITY_REWARD_REMAINDER_BITS);
    FinalityAddBooleanRangeConstraints(circuit, layout.nRewardCapSlackBits, FINALITY_MONEY_BITS);

    FinalityAddBitDecompositionConstraint(circuit, layout.nActiveBits, FINALITY_MONEY_BITS, 0);
    FinalityAddBitDecompositionConstraint(circuit, layout.nRewardBits, FINALITY_MONEY_BITS, 1);

    int nEpochInterval = GetFinalityRewardUnits(cert.nHeight);
    const int64_t nVoteRate = GetFinalityVoteRate(cert.nHeight);
    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        FinalityAddBitSumTerms(wo, layout.nQ1Bits, FINALITY_Q64_BITS,
                               FieldFromUint64((uint64_t)COIN));
        FinalityAddBitSumTerms(wo, layout.nR1Bits, FINALITY_COIN_REMAINDER_BITS,
                               FieldFromUint64(1));
        wv.push_back(CSparseEntry(0, FieldNeg(FieldFromUint64((uint64_t)nEpochInterval))));
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldFromUint64(0));
    }

    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        FinalityAddBitSumTerms(wo, layout.nCoinAgeBits, FINALITY_Q64_BITS,
                               FieldFromUint64(86400));
        FinalityAddBitSumTerms(wo, layout.nR2Bits, FINALITY_SECONDS_REMAINDER_BITS,
                               FieldFromUint64(1));
        FinalityAddBitSumTerms(wo, layout.nQ1Bits, FINALITY_Q64_BITS,
                               FieldNeg(FieldFromUint64(1)));
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldFromUint64(0));
    }

    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        wv.push_back(CSparseEntry(1, FieldFromUint64(365)));
        FinalityAddBitSumTerms(wo, layout.nR3Bits, FINALITY_REWARD_REMAINDER_BITS,
                               FieldFromUint64(1));
        FinalityAddBitSumTerms(wo, layout.nCoinAgeBits, FINALITY_Q64_BITS,
                               FieldNeg(FieldFromUint64((uint64_t)nVoteRate)));
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldFromUint64(0));
    }

    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        FinalityAddBitSumTerms(wo, layout.nR1Bits, FINALITY_COIN_REMAINDER_BITS, FieldFromUint64(1));
        FinalityAddBitSumTerms(wo, layout.nR1SlackBits, FINALITY_COIN_REMAINDER_BITS, FieldFromUint64(1));
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldNeg(FieldFromUint64((uint64_t)COIN - 1)));
    }

    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        FinalityAddBitSumTerms(wo, layout.nR2Bits, FINALITY_SECONDS_REMAINDER_BITS, FieldFromUint64(1));
        FinalityAddBitSumTerms(wo, layout.nR2SlackBits, FINALITY_SECONDS_REMAINDER_BITS, FieldFromUint64(1));
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldNeg(FieldFromUint64(86400 - 1)));
    }

    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        FinalityAddBitSumTerms(wo, layout.nR3Bits, FINALITY_REWARD_REMAINDER_BITS, FieldFromUint64(1));
        FinalityAddBitSumTerms(wo, layout.nR3SlackBits, FINALITY_REWARD_REMAINDER_BITS, FieldFromUint64(1));
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldNeg(FieldFromUint64(365 - 1)));
    }

    {
        std::vector<CSparseEntry> wl, wr, wo, wv;
        wv.push_back(CSparseEntry(1, FieldFromUint64(1)));
        FinalityAddBitSumTerms(wo, layout.nRewardCapSlackBits, FINALITY_MONEY_BITS,
                               FieldFromUint64(1));
        circuit.AddLinearConstraint(wl, wr, wo, wv, FieldNeg(FieldFromUint64((uint64_t)MAX_MONEY)));
    }

    return circuit;
}

static bool FinalitySerializeBPACProofV2(const CBulletproofACProof& proof,
                                         std::vector<unsigned char>& vchProofOut)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << FINALITY_BPAC_PROOF_V2;
    ss << proof;
    vchProofOut.assign(ss.begin(), ss.end());
    return !vchProofOut.empty() && vchProofOut.size() <= BPAC_V3_MAX_PROOF_SIZE;
}

static bool FinalityParseBPACProofV2(const std::vector<unsigned char>& vchProof,
                                     const std::string& strLegacyError,
                                     CBulletproofACProof& proofOut,
                                     std::string* pstrError)
{
    try {
        CDataStream ss(vchProof, SER_NETWORK, PROTOCOL_VERSION);
        uint32_t nVersion = 0;
        ss >> nVersion;
        if (nVersion == 1)
            return FinalityReject(pstrError, strLegacyError);
        if (nVersion != FINALITY_BPAC_PROOF_V2)
            return FinalityReject(pstrError, "unsupported private tally BPAC proof version");
        ss >> proofOut;
        return true;
    } catch (const std::exception&) {
        return FinalityReject(pstrError, "private tally BPAC proof parse failed");
    }
}

bool CreateFinalityAggregateThresholdProofV2(const CFinalityTallyCertificate& cert,
                                             int64_t nPrivateActiveWeight,
                                             int64_t nPrivateWinningWeight,
                                             const std::vector<unsigned char>& vchActiveBlind,
                                             const std::vector<unsigned char>& vchWinningBlind,
                                             bool fRequireZeroPrivateWinning,
                                             std::vector<unsigned char>& vchProofOut)
{
    if (nPrivateActiveWeight < 0 || nPrivateWinningWeight < 0 ||
        nPrivateActiveWeight > MAX_MONEY || nPrivateWinningWeight > MAX_MONEY ||
        nPrivateWinningWeight > nPrivateActiveWeight ||
        vchActiveBlind.size() != BLINDING_FACTOR_SIZE ||
        vchWinningBlind.size() != BLINDING_FACTOR_SIZE)
        return false;
    if (fRequireZeroPrivateWinning && nPrivateWinningWeight != 0)
        return false;
    if (cert.nTransparentActiveWeight < 0 || cert.nTransparentWinningWeight < 0 ||
        cert.nTransparentActiveWeight > MAX_MONEY || cert.nTransparentWinningWeight > MAX_MONEY)
        return false;
    if (nPrivateActiveWeight > MAX_MONEY - cert.nTransparentActiveWeight ||
        nPrivateWinningWeight > MAX_MONEY - cert.nTransparentWinningWeight)
        return false;

    uint64_t nWinningCoeff = 0;
    uint64_t nActiveCoeff = 0;
    if (cert.nTier != FINALITY_NONE)
    {
        if (!FinalityTierCoefficients(cert.nTier, nWinningCoeff, nActiveCoeff))
            return false;
        uint64_t lhs = 0;
        uint64_t rhs = 0;
        if (!FinalityMulUint64(nWinningCoeff,
                               (uint64_t)cert.nTransparentWinningWeight + (uint64_t)nPrivateWinningWeight,
                               lhs) ||
            !FinalityMulUint64(nActiveCoeff,
                               (uint64_t)cert.nTransparentActiveWeight + (uint64_t)nPrivateActiveWeight,
                               rhs))
            return false;
        if (lhs < rhs)
            return false;
    }

    CFinalityThresholdCircuitLayout layout;
    CR1CSCircuit circuit = BuildFinalityAggregateThresholdCircuit(cert,
                                                                  fRequireZeroPrivateWinning,
                                                                  layout);
    CR1CSWitness witness;
    FinalityInitWitness(circuit, witness);
    witness.v[0] = FieldFromUint64((uint64_t)nPrivateActiveWeight);
    witness.v[1] = FieldFromUint64((uint64_t)nPrivateWinningWeight);
    witness.vBlinds[0] = FinalityBlindScalarRaw(vchActiveBlind);
    witness.vBlinds[1] = FinalityBlindScalarRaw(vchWinningBlind);

    uint64_t nDiff = (uint64_t)(nPrivateActiveWeight - nPrivateWinningWeight);
    uint64_t nActiveCapSlack = (uint64_t)(MAX_MONEY - cert.nTransparentActiveWeight - nPrivateActiveWeight);
    uint64_t nWinningCapSlack = (uint64_t)(MAX_MONEY - cert.nTransparentWinningWeight - nPrivateWinningWeight);
    if (!FinalitySetBits(witness, layout.nActiveBits, FINALITY_MONEY_BITS, (uint64_t)nPrivateActiveWeight) ||
        !FinalitySetBits(witness, layout.nWinningBits, FINALITY_MONEY_BITS, (uint64_t)nPrivateWinningWeight) ||
        !FinalitySetBits(witness, layout.nDiffBits, FINALITY_MONEY_BITS, nDiff) ||
        !FinalitySetBits(witness, layout.nActiveCapSlackBits, FINALITY_MONEY_BITS, nActiveCapSlack) ||
        !FinalitySetBits(witness, layout.nWinningCapSlackBits, FINALITY_MONEY_BITS, nWinningCapSlack))
        return false;

    if (layout.nTierSlackBits >= 0)
    {
        uint64_t lhs = 0;
        uint64_t rhs = 0;
        if (!FinalityMulUint64(nWinningCoeff,
                               (uint64_t)cert.nTransparentWinningWeight + (uint64_t)nPrivateWinningWeight,
                               lhs) ||
            !FinalityMulUint64(nActiveCoeff,
                               (uint64_t)cert.nTransparentActiveWeight + (uint64_t)nPrivateActiveWeight,
                               rhs) ||
            lhs < rhs)
            return false;
        uint64_t nTierSlack = lhs - rhs;
        if (!FinalitySetBits(witness, layout.nTierSlackBits, FINALITY_TIER_SLACK_BITS, nTierSlack))
            return false;
    }

    std::vector<std::vector<unsigned char> > vCommitments;
    vCommitments.push_back(cert.activeWeightCommitment.vchCommitment);
    vCommitments.push_back(cert.winningWeightCommitment.vchCommitment);

    CBulletproofACProof proof;
    if (!CreateBulletproofACProof(circuit, witness, vCommitments, proof))
        return false;
    return FinalitySerializeBPACProofV2(proof, vchProofOut);
}

bool CreateFinalityRewardBudgetProofV2(const CFinalityTallyCertificate& cert,
                                       int64_t nPrivateActiveWeight,
                                       int64_t nPrivateRewardBudget,
                                       const std::vector<unsigned char>& vchActiveBlind,
                                       const std::vector<unsigned char>& vchRewardBlind,
                                       std::vector<unsigned char>& vchProofOut)
{
    if (nPrivateActiveWeight < 0 || nPrivateRewardBudget < 0 ||
        nPrivateActiveWeight > MAX_MONEY || nPrivateRewardBudget > MAX_MONEY ||
        vchActiveBlind.size() != BLINDING_FACTOR_SIZE ||
        vchRewardBlind.size() != BLINDING_FACTOR_SIZE)
        return false;

    int nEpochInterval = GetFinalityRewardUnits(cert.nHeight);
    const int64_t nVoteRate = GetFinalityVoteRate(cert.nHeight);
    uint64_t nProduct = 0;
    if (!FinalityMulUint64((uint64_t)nPrivateActiveWeight, (uint64_t)nEpochInterval, nProduct))
        return false;
    uint64_t nQ1 = nProduct / (uint64_t)COIN;
    uint64_t nR1 = nProduct % (uint64_t)COIN;
    uint64_t nCoinAge = nQ1 / 86400;
    uint64_t nR2 = nQ1 % 86400;
    uint64_t nRewardProduct = 0;
    if (!FinalityMulUint64(nCoinAge, (uint64_t)nVoteRate, nRewardProduct))
        return false;
    uint64_t nReward = nRewardProduct / 365;
    uint64_t nR3 = nRewardProduct % 365;
    if (nReward > (uint64_t)MAX_MONEY ||
        nPrivateRewardBudget != (int64_t)nReward ||
        nPrivateRewardBudget != GetFinalityVoteReward(nPrivateActiveWeight, nEpochInterval, nVoteRate))
        return false;

    CFinalityRewardCircuitLayout layout;
    CR1CSCircuit circuit = BuildFinalityRewardBudgetCircuit(cert, layout);
    CR1CSWitness witness;
    FinalityInitWitness(circuit, witness);
    witness.v[0] = FieldFromUint64((uint64_t)nPrivateActiveWeight);
    witness.v[1] = FieldFromUint64((uint64_t)nPrivateRewardBudget);
    witness.vBlinds[0] = FinalityBlindScalarRaw(vchActiveBlind);
    witness.vBlinds[1] = FinalityBlindScalarRaw(vchRewardBlind);

    if (!FinalitySetBits(witness, layout.nActiveBits, FINALITY_MONEY_BITS, (uint64_t)nPrivateActiveWeight) ||
        !FinalitySetBits(witness, layout.nRewardBits, FINALITY_MONEY_BITS, (uint64_t)nPrivateRewardBudget) ||
        !FinalitySetBits(witness, layout.nQ1Bits, FINALITY_Q64_BITS, nQ1) ||
        !FinalitySetBits(witness, layout.nR1Bits, FINALITY_COIN_REMAINDER_BITS, nR1) ||
        !FinalitySetBits(witness, layout.nCoinAgeBits, FINALITY_Q64_BITS, nCoinAge) ||
        !FinalitySetBits(witness, layout.nR2Bits, FINALITY_SECONDS_REMAINDER_BITS, nR2) ||
        !FinalitySetBits(witness, layout.nR3Bits, FINALITY_REWARD_REMAINDER_BITS, nR3) ||
        !FinalitySetBits(witness, layout.nR1SlackBits, FINALITY_COIN_REMAINDER_BITS, (uint64_t)COIN - 1 - nR1) ||
        !FinalitySetBits(witness, layout.nR2SlackBits, FINALITY_SECONDS_REMAINDER_BITS, 86400 - 1 - nR2) ||
        !FinalitySetBits(witness, layout.nR3SlackBits, FINALITY_REWARD_REMAINDER_BITS, 365 - 1 - nR3) ||
        !FinalitySetBits(witness, layout.nRewardCapSlackBits, FINALITY_MONEY_BITS, (uint64_t)(MAX_MONEY - nPrivateRewardBudget)))
        return false;

    std::vector<std::vector<unsigned char> > vCommitments;
    vCommitments.push_back(cert.activeWeightCommitment.vchCommitment);
    vCommitments.push_back(cert.rewardBudgetCommitment.vchCommitment);

    CBulletproofACProof proof;
    if (!CreateBulletproofACProof(circuit, witness, vCommitments, proof))
        return false;
    return FinalitySerializeBPACProofV2(proof, vchProofOut);
}

bool VerifyFinalityAggregateThresholdProofV2(const CFinalityTallyCertificate& cert,
                                             int64_t nMatchedTransparentActiveWeight,
                                             int64_t nMatchedTransparentWinningWeight,
                                             bool fRequireZeroPrivateWinning,
                                             std::string* pstrError)
{
    if (cert.nTransparentActiveWeight != nMatchedTransparentActiveWeight ||
        cert.nTransparentWinningWeight != nMatchedTransparentWinningWeight)
        return FinalityReject(pstrError, "aggregate threshold transparent input mismatch");

    CBulletproofACProof proof;
    if (!FinalityParseBPACProofV2(cert.vchAggregateThresholdProof,
                                  "legacy aggregate threshold opening proof rejected for private certificate",
                                  proof, pstrError))
        return false;

    CFinalityThresholdCircuitLayout layout;
    CR1CSCircuit circuit = BuildFinalityAggregateThresholdCircuit(cert,
                                                                  fRequireZeroPrivateWinning,
                                                                  layout);
    std::vector<std::vector<unsigned char> > vCommitments;
    vCommitments.push_back(cert.activeWeightCommitment.vchCommitment);
    vCommitments.push_back(cert.winningWeightCommitment.vchCommitment);
    if (!VerifyBulletproofACProof(circuit, vCommitments, proof))
        return FinalityReject(pstrError, "aggregate threshold BPAC proof failed");
    return true;
}

bool VerifyFinalityRewardBudgetProofV2(const CFinalityTallyCertificate& cert,
                                       int64_t nMatchedTransparentRewardBudget,
                                       std::string* pstrError)
{
    if (cert.nTransparentRewardBudget != nMatchedTransparentRewardBudget)
        return FinalityReject(pstrError, "transparent reward budget mismatch");

    CBulletproofACProof proof;
    if (!FinalityParseBPACProofV2(cert.vchRewardBudgetProof,
                                  "legacy reward-budget opening proof rejected for private certificate",
                                  proof, pstrError))
        return false;

    CFinalityRewardCircuitLayout layout;
    CR1CSCircuit circuit = BuildFinalityRewardBudgetCircuit(cert, layout);
    std::vector<std::vector<unsigned char> > vCommitments;
    vCommitments.push_back(cert.activeWeightCommitment.vchCommitment);
    vCommitments.push_back(cert.rewardBudgetCommitment.vchCommitment);
    if (!VerifyBulletproofACProof(circuit, vCommitments, proof))
        return FinalityReject(pstrError, "reward-budget BPAC proof failed");
    return true;
}

static bool DeserializeFinalityBindingProof(const std::vector<unsigned char>& vchProof,
                                            CBindingSignature& sigOut)
{
    if (vchProof.empty() || vchProof.size() > BPAC_V3_MAX_PROOF_SIZE)
        return false;
    try {
        CDataStream ss(vchProof, SER_NETWORK, PROTOCOL_VERSION);
        ss >> sigOut;
    } catch (const std::exception&) {
        return false;
    }
    return !sigOut.IsNull() && sigOut.vchSignature.size() == BINDING_SIGNATURE_SIZE;
}

bool CPrivateFinalityVoteProof::IsNull() const
{
    return nProofMode == FINALITY_PROOF_TRANSPARENT || nullifier == 0;
}

bool CPrivateFinalityVoteProof::IsValidBasic(std::string* pstrError) const
{
    if (nVersion != 1)
        return FinalityReject(pstrError, "unsupported private finality proof version");
    if (nProofMode != FINALITY_PROOF_NULLSTAKE_V2 && nProofMode != FINALITY_PROOF_NULLSTAKE_V3_COLD)
        return FinalityReject(pstrError, "invalid private finality proof mode");
    if (nEpoch < 0)
        return FinalityReject(pstrError, "negative private finality epoch");
    if (hashEpochBlock == 0 || hashCurveRoot == 0 || hashNullifierRoot == 0 || nullifier == 0)
        return FinalityReject(pstrError, "private finality proof missing bound roots/nullifier");
    if (stakeWeightCommitment.IsNull())
        return FinalityReject(pstrError, "private finality proof missing weight commitment");
    if (rewardCommitment.IsNull())
        return FinalityReject(pstrError, "private finality proof missing reward commitment");
    if (fcmpProof.IsNull())
        return FinalityReject(pstrError, "private finality proof missing FCMP proof");
    if (vchRewardOutputCommitment.empty() || vchRewardOutputCommitment.size() > 128)
        return FinalityReject(pstrError, "private finality proof invalid reward output commitment");
    {
        CBindingSignature bindingSig;
        if (!DeserializeFinalityBindingProof(vchBindingProof, bindingSig))
            return FinalityReject(pstrError, "private finality proof invalid binding proof");
    }
    if (nProofMode == FINALITY_PROOF_NULLSTAKE_V2)
    {
        if (nullStakeV2Proof.IsNull())
            return FinalityReject(pstrError, "private finality proof missing NullStake V2 proof");
    }
    else if (nProofMode == FINALITY_PROOF_NULLSTAKE_V3_COLD)
    {
        if (nullStakeV3Proof.IsNull())
            return FinalityReject(pstrError, "private finality proof missing NullStake V3 cold proof");
    }
    return true;
}

uint256 CFinalityTallyShare::GetHash() const
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << nVersion;
    ss << nEpoch;
    ss << voteNullifier;
    ss << hashBlock;
    ss << hashCurveRoot;
    ss << hashNullifierRoot;
    ss << committeeSetHash;
    ss << stakeWeightCommitment;
    ss << rewardCommitment;
    ss << vEncryptedRecipientShares;
    ss << vchShareProof;
    return ss.GetHash();
}

bool CFinalityTallyShare::IsValidBasic() const
{
    if (nVersion != 2 || nEpoch < 0 || voteNullifier == 0 || hashBlock == 0)
        return false;
    if (hashCurveRoot == 0 || hashNullifierRoot == 0 || committeeSetHash == 0)
        return false;
    if (stakeWeightCommitment.IsNull() || rewardCommitment.IsNull())
        return false;
    if (vEncryptedRecipientShares.empty() ||
        vEncryptedRecipientShares.size() > FINALITY_MAX_TALLY_COMMITTEE)
        return false;
    for (const std::vector<unsigned char>& vchCiphertext : vEncryptedRecipientShares)
    {
        if (vchCiphertext.empty() || vchCiphertext.size() > BPAC_V3_MAX_PROOF_SIZE)
            return false;
    }
    if (vchShareProof.empty() || vchShareProof.size() > BPAC_V3_MAX_PROOF_SIZE)
        return false;
    return true;
}

uint256 CFinalityTallyAggregatePartial::GetContentDigest() const
{
    // Everything that identifies the partial's content, EXCLUDING vchSourceSig.
    // This is what the source member signs (D1.1) and the equivocation key.
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova/Finality/PartialAuth/v1");
    ss << nVersion;
    ss << nEpoch;
    ss << hashBlock;
    ss << hashCurveRoot;
    ss << hashNullifierRoot;
    ss << committeeSetHash;
    ss << nSourceIndex;
    ss << vTallyShareHashes;
    ss << vEncryptedRecipientPartials;
    return ss.GetHash();
}

uint256 CFinalityTallyAggregatePartial::GetHash() const
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << nVersion;
    ss << nEpoch;
    ss << hashBlock;
    ss << hashCurveRoot;
    ss << hashNullifierRoot;
    ss << committeeSetHash;
    ss << nSourceIndex;
    ss << vTallyShareHashes;
    ss << vEncryptedRecipientPartials;
    if (nVersion >= 3)
        ss << vchSourceSig;
    return ss.GetHash();
}

bool CFinalityTallyAggregatePartial::IsValidBasic() const
{
    if ((nVersion != 2 && nVersion != 3) || nEpoch < 0 || hashBlock == 0 ||
        hashCurveRoot == 0 || hashNullifierRoot == 0 || committeeSetHash == 0)
        return false;
    if (nVersion >= 3 && (vchSourceSig.empty() || vchSourceSig.size() > 80))
        return false;
    if (nSourceIndex < 0 || nSourceIndex >= FINALITY_MAX_TALLY_COMMITTEE)
        return false;
    if (vTallyShareHashes.empty() || vTallyShareHashes.size() > FINALITY_MAX_VOTES)
        return false;
    std::set<uint256> setShareHashes;
    for (const uint256& hashShare : vTallyShareHashes)
    {
        if (hashShare == 0 || !setShareHashes.insert(hashShare).second)
            return false;
    }
    if (vEncryptedRecipientPartials.empty() ||
        vEncryptedRecipientPartials.size() > FINALITY_MAX_TALLY_COMMITTEE)
        return false;
    if (nSourceIndex >= (int)vEncryptedRecipientPartials.size())
        return false;
    for (const std::vector<unsigned char>& vchCiphertext : vEncryptedRecipientPartials)
    {
        if (vchCiphertext.empty() || vchCiphertext.size() > BPAC_V3_MAX_PROOF_SIZE)
            return false;
    }
    return true;
}

// Note-tally fields, appended to both the identity and the signed content. The
// complaint set changes the covered set, so both must commit to it (by complaint hash).
static void FinalityAppendNoteCertFields(CHashWriter& ss,
                                         const uint256& hashNoteVoteRoot,
                                         uint32_t nNoteVoteCount)
{
    ss << hashNoteVoteRoot;
    ss << nNoteVoteCount;
}

uint256 CFinalityTallyCertificate::GetSignatureDigest() const
{
    if (fCanonicalEnvelope)
    {
        CHashWriter canonical(SER_GETHASH, 0);
        canonical << std::string("Innova/Finality/CanonicalTransparentCertificate/v1");
        canonical << (uint32_t)FINALITY_CANONICAL_TALLY_CERT_VERSION;
        canonical << nVersion;
        canonical << nEpoch;
        canonical << hashBlock;
        canonical << nHeight;
        canonical << nTier;
        canonical << nConsecutiveHardCount;
        canonical << hashCurveRoot;
        canonical << hashNullifierRoot;
        canonical << committeeSetHash;
        canonical << nTransparentActiveWeight;
        canonical << nTransparentWinningWeight;
        canonical << nTransparentRewardBudget;
        canonical << vVoteNullifiers;
        if (nVersion >= FINALITY_NOTE_CERT_VERSION)
            FinalityAppendNoteCertFields(canonical, hashNoteVoteRoot, nNoteVoteCount);
        return canonical.GetHash();
    }

    // Everything the committee members sign — the full tally result EXCLUDING
    // the signer-set vectors (so signatures cannot affect the digest they
    // commit to). Domain-separated.
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova/Finality/CertAuth/v1");
    ss << nVersion;
    ss << nEpoch;
    ss << hashBlock;
    ss << nHeight;
    ss << nTier;
    ss << nConsecutiveHardCount;
    ss << hashCurveRoot;
    ss << hashNullifierRoot;
    ss << committeeSetHash;
    ss << activeWeightCommitment;
    ss << winningWeightCommitment;
    ss << rewardBudgetCommitment;
    ss << nTransparentActiveWeight;
    ss << nTransparentWinningWeight;
    ss << nTransparentRewardBudget;
    ss << vVoteNullifiers;
    ss << vTallyShareHashes;
    ss << vchAggregateThresholdProof;
    ss << vchRewardBudgetProof;
    if (nVersion >= FINALITY_NOTE_CERT_VERSION)
        FinalityAppendNoteCertFields(ss, hashNoteVoteRoot, nNoteVoteCount);
    return ss.GetHash();
}

uint256 CFinalityTallyCertificate::GetHash() const
{
    if (fCanonicalEnvelope)
    {
        CHashWriter canonical(SER_GETHASH, 0);
        canonical << std::string("Innova/Finality/CanonicalTransparentCertificateIdentity/v1");
        canonical << (uint32_t)FINALITY_CANONICAL_TALLY_CERT_VERSION;
        canonical << nVersion;
        canonical << nEpoch;
        canonical << hashBlock;
        canonical << nHeight;
        canonical << nTier;
        canonical << nConsecutiveHardCount;
        canonical << hashCurveRoot;
        canonical << hashNullifierRoot;
        canonical << committeeSetHash;
        canonical << nTransparentActiveWeight;
        canonical << nTransparentWinningWeight;
        canonical << nTransparentRewardBudget;
        canonical << vVoteNullifiers;
        if (nVersion >= FINALITY_NOTE_CERT_VERSION)
        {
            FinalityAppendNoteCertFields(canonical, hashNoteVoteRoot, nNoteVoteCount);
            canonical << vSignerIndexes;
            canonical << vSignerSigs;
        }
        return canonical.GetHash();
    }

    CHashWriter ss(SER_GETHASH, 0);
    ss << nVersion;
    ss << nEpoch;
    ss << hashBlock;
    ss << nHeight;
    ss << nTier;
    ss << nConsecutiveHardCount;
    ss << hashCurveRoot;
    ss << hashNullifierRoot;
    if (nVersion >= 2)
        ss << committeeSetHash;
    ss << activeWeightCommitment;
    ss << winningWeightCommitment;
    ss << rewardBudgetCommitment;
    ss << nTransparentActiveWeight;
    ss << nTransparentWinningWeight;
    ss << nTransparentRewardBudget;
    ss << vVoteNullifiers;
    ss << vTallyShareHashes;
    ss << vchAggregateThresholdProof;
    ss << vchRewardBudgetProof;
    if (nVersion >= 3)
    {
        ss << vSignerIndexes;
        ss << vSignerSigs;
    }
    if (nVersion >= FINALITY_NOTE_CERT_VERSION)
        FinalityAppendNoteCertFields(ss, hashNoteVoteRoot, nNoteVoteCount);
    return ss.GetHash();
}

bool CFinalityTallyCertificate::HasPrivateWeight() const
{
    return !activeWeightCommitment.IsNull() ||
           !winningWeightCommitment.IsNull() ||
           !rewardBudgetCommitment.IsNull() ||
           !vTallyShareHashes.empty();
}

bool CFinalityTallyCertificate::HasNoteWeight() const
{
    return nNoteVoteCount > 0 || hashNoteVoteRoot != 0;
}

bool CFinalityTallyCertificate::IsValidBasic(std::string* pstrError,
                                             size_t nOtherLegVoters) const
{
    if (nVersion < 1 || nVersion > FINALITY_NOTE_CERT_VERSION)
        return FinalityReject(pstrError, "unsupported tally certificate version");
    // F2 gate on cert.nHeight, pinned to cert.nEpoch, so the rule depends only on the
    // certificate bytes. Rejects v4 where the note-vote fork is unconfigured.
    if (nVersion >= FINALITY_NOTE_CERT_VERSION && !IsIV5NoteVoteActiveAtHeight(nHeight))
        return FinalityReject(pstrError,
                              "note tally certificate version before note-vote activation");
    if (nEpoch < 0 || nHeight < 0)
        return FinalityReject(pstrError, "invalid tally certificate epoch or height");
    if (hashBlock == 0)
        return FinalityReject(pstrError, "tally certificate missing block hash");
    if (nTier < FINALITY_NONE || nTier > FINALITY_HARD)
        return FinalityReject(pstrError, "invalid tally certificate tier");
    if (nTransparentActiveWeight < 0 || nTransparentWinningWeight < 0 || nTransparentRewardBudget < 0)
        return FinalityReject(pstrError, "negative transparent tally values");
    if (nTransparentActiveWeight > MAX_MONEY || nTransparentWinningWeight > MAX_MONEY || nTransparentRewardBudget > MAX_MONEY)
        return FinalityReject(pstrError, "transparent tally value out of range");
    if (nTransparentWinningWeight > nTransparentActiveWeight)
        return FinalityReject(pstrError, "winning transparent weight exceeds active transparent weight");
    // The nullifier set is the transparent leg only; a v4 certificate may stand entirely
    // on note votes, whose root and count CheckTallyCertificate rebuilds from the
    // connected counted set.
    const bool fNoteLeg = (nVersion >= FINALITY_NOTE_CERT_VERSION) && nNoteVoteCount > 0;
    if (vVoteNullifiers.size() > FINALITY_MAX_VOTES)
        return FinalityReject(pstrError, "invalid tally certificate vote set size");
    if (vVoteNullifiers.empty() && !fNoteLeg)
        return FinalityReject(pstrError, "invalid tally certificate vote set size");
    std::set<uint256> setNullifiers;
    for (const uint256& nf : vVoteNullifiers)
    {
        if (nf == 0 || !setNullifiers.insert(nf).second)
            return FinalityReject(pstrError, "duplicate or zero tally certificate nullifier");
    }
    // The floor counts unique voters: note tags and nullifiers are disjoint domains. Checking
    // only the transparent leg would let a note-only certificate finalize on one voter.
    if (fCanonicalEnvelope &&
        vVoteNullifiers.size() + (fNoteLeg ? (size_t)nNoteVoteCount : 0) + nOtherLegVoters <
            (size_t)FINALITY_MIN_VOTERS)
        return FinalityReject(pstrError,
                              "canonical tally certificate has too few voters");

    // v3 carries a committee signer-set. Structural checks only here;
    // signature verification against the canonical committee for nEpoch happens
    // in CheckTallyCertificate (it needs chain context). v1/v2 must not carry one.
    if (nVersion >= 3)
    {
        if (vSignerIndexes.size() != vSignerSigs.size())
            return FinalityReject(pstrError, "tally certificate signer index/sig count mismatch");
        // An empty signer-set is a structurally-valid in-collection candidate (a
        // member validates the candidate's content before adding its own
        // signature). The lower bound (>= M) is a semantic committee rule
        // enforced in CheckTallyCertificate's committee-signature verification
        // (VerifyMofNCommitteeSignatures), which every block/finality path runs
        // for private v3 certs; only the structural upper bound belongs here.
        if (vSignerIndexes.size() > FINALITY_MAX_TALLY_COMMITTEE)
            return FinalityReject(pstrError, "tally certificate signer-set size out of range");
        uint16_t nPrev = 0; bool fFirst = true;
        for (size_t k = 0; k < vSignerIndexes.size(); k++)
        {
            uint16_t idx = vSignerIndexes[k];
            if (idx >= FINALITY_MAX_TALLY_COMMITTEE)
                return FinalityReject(pstrError, "tally certificate signer index out of range");
            if (!fFirst && idx <= nPrev)
                return FinalityReject(pstrError, "tally certificate signer indexes not strictly ascending");
            nPrev = idx; fFirst = false;
            if (vSignerSigs[k].empty() || vSignerSigs[k].size() > 80)
                return FinalityReject(pstrError, "tally certificate signer signature malformed");
        }
    }
    else if (!vSignerIndexes.empty() || !vSignerSigs.empty())
    {
        return FinalityReject(pstrError, "pre-v3 tally certificate must not carry a signer-set");
    }

    // v4 carries the note-vote leg. Structural bounds only; the root and the count are
    // rebuilt from the connected counted set in CheckTallyCertificate.
    if (nVersion >= FINALITY_NOTE_CERT_VERSION)
    {
        if (nNoteVoteCount > FINALITY_MAX_EPOCH_NOTE_VOTES)
            return FinalityReject(pstrError, "tally certificate note set size out of range");

        // The note side is wholly absent or wholly present; HasNoteWeight() relies on this.
        if ((nNoteVoteCount == 0) != (hashNoteVoteRoot == 0))
            return FinalityReject(pstrError,
                                  "tally certificate note root and count disagree");

        // The retired secp aggregate and the note leg are different tallies; one
        // certificate must not claim both.
        if (HasNoteWeight() && HasPrivateWeight())
            return FinalityReject(pstrError,
                                  "tally certificate carries both legacy private and note weight");

        // Nothing on a v4 certificate is authorized by a committee: every field is
        // rebuilt from the connected chain in CheckTallyCertificate.
        if (!vSignerIndexes.empty() || !vSignerSigs.empty())
            return FinalityReject(pstrError, "note tally certificate must not carry a signer-set");
        if (committeeSetHash != 0)
            return FinalityReject(pstrError, "note tally certificate must not name a committee");
    }
    else if (nNoteVoteCount != 0 || hashNoteVoteRoot != 0)
    {
        return FinalityReject(pstrError, "pre-v4 tally certificate must not carry note fields");
    }

    if (HasPrivateWeight())
    {
        if (nVersion < 2)
            return FinalityReject(pstrError, "private tally certificates require version >= 2");
        if (hashCurveRoot == 0 || hashNullifierRoot == 0)
            return FinalityReject(pstrError, "private tally certificate missing epoch roots");
        if (committeeSetHash == 0)
            return FinalityReject(pstrError, "private tally certificate missing committee set hash");
        if (activeWeightCommitment.IsNull() || winningWeightCommitment.IsNull() || rewardBudgetCommitment.IsNull())
            return FinalityReject(pstrError, "private tally certificate missing aggregate commitments");
        if (vTallyShareHashes.empty())
            return FinalityReject(pstrError, "private tally certificate missing share hashes");
        if (vchAggregateThresholdProof.empty() || vchAggregateThresholdProof.size() > BPAC_V3_MAX_PROOF_SIZE)
            return FinalityReject(pstrError, "private tally certificate invalid aggregate threshold proof");
        if (vchRewardBudgetProof.empty() || vchRewardBudgetProof.size() > BPAC_V3_MAX_PROOF_SIZE)
            return FinalityReject(pstrError, "private tally certificate invalid reward budget proof");
    }
    else if (HasNoteWeight())
    {
        // A note leg carries no weight: one counted note vote is one voter. The
        // transparent threshold below is not its threshold; its tier is checked against
        // the rebuilt voter counts in CheckTallyCertificate.
    }
    else if (nTier != FINALITY_NONE)
    {
        if (nTransparentActiveWeight <= 0)
            return FinalityReject(pstrError, "transparent tally certificate has no active weight");
        if (nTier == FINALITY_HARD &&
            nTransparentWinningWeight * 3 < nTransparentActiveWeight * 2)
            return FinalityReject(pstrError, "transparent hard tally below 2/3 threshold");
        if (nTier == FINALITY_SOFT &&
            nTransparentWinningWeight * 2 <= nTransparentActiveWeight)
            return FinalityReject(pstrError, "transparent soft tally below 1/2 threshold");
        if (nTier == FINALITY_TENTATIVE &&
            nTransparentWinningWeight * 3 < nTransparentActiveWeight)
            return FinalityReject(pstrError, "transparent tentative tally below 1/3 threshold");
    }
    return true;
}


// ---------------------------------------------------------------------------
// CFinalityVote
// ---------------------------------------------------------------------------

uint256 CFinalityVote::GetHash() const
{
    if (fCanonicalEnvelope)
    {
        CHashWriter canonical(SER_GETHASH, 0);
        canonical << std::string("Innova/Finality/CanonicalTransparentVoteIdentity/v1");
        canonical << (uint32_t)FINALITY_CANONICAL_VOTE_VERSION;
        canonical << nEpoch;
        canonical << hashBlock;
        canonical << nHeight;
        canonical << nTime;
        canonical << nVoteWeight;
        canonical << nReward;
        canonical << nullifier;
        canonical << vStakeProof;
        canonical << vchPubKey;
        return canonical.GetHash();
    }

    CHashWriter ss(SER_GETHASH, 0);
    ss << nProofMode;
    ss << nEpoch;
    ss << hashBlock;
    ss << nHeight;
    ss << nTime;
    ss << nVoteWeight;
    ss << nReward;
    ss << nullifier;
    ss << vStakeProof;
    ss << vchPubKey;
    ss << privateProof;
    return ss.GetHash();
}

uint256 CFinalityVote::GetSignatureHash() const
{
    if (fCanonicalEnvelope)
    {
        CHashWriter canonical(SER_GETHASH, 0);
        canonical << std::string("Innova/Finality/CanonicalTransparentVote/v1");
        canonical << (uint32_t)FINALITY_CANONICAL_VOTE_VERSION;
        canonical << nEpoch;
        canonical << hashBlock;
        canonical << nHeight;
        canonical << nTime;
        canonical << nVoteWeight;
        canonical << nReward;
        canonical << nullifier;
        canonical << vStakeProof;
        return canonical.GetHash();
    }

    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova/FinalityVote/v2");
    ss << nProofMode;
    ss << nEpoch;
    ss << hashBlock;
    ss << nHeight;
    ss << nTime;
    ss << nVoteWeight;
    ss << nReward;
    ss << nullifier;
    ss << vStakeProof;
    if (IsPrivate())
        ss << privateProof;
    return ss.GetHash();
}

bool CFinalityVote::Sign(CKey& key)
{
    uint256 hash = GetSignatureHash();

    CPubKey pubkey = key.GetPubKey();
    vchPubKey = std::vector<unsigned char>(pubkey.begin(), pubkey.end());

    if (!key.Sign(hash, vchSig))
        return false;

    return true;
}

bool CFinalityVote::CheckSignature() const
{
    if (IsPrivate())
        return true;

    if (vchPubKey.empty() || vchSig.empty())
        return false;

    CPubKey pubkey(vchPubKey);
    if (!pubkey.IsValid())
        return false;

    uint256 hash = GetSignatureHash();
    if (!pubkey.Verify(hash, vchSig))
        return false;

    return true;
}

bool CFinalityVote::IsValid() const
{
    if (nProofMode != FINALITY_PROOF_TRANSPARENT &&
        nProofMode != FINALITY_PROOF_NULLSTAKE_V2 &&
        nProofMode != FINALITY_PROOF_NULLSTAKE_V3_COLD)
        return false;
    if (nEpoch < 0)
        return false;
    if (nHeight < 0)
        return false;
    if (nReward < 0)
        return false;
    if (hashBlock == 0)
        return false;
    if (nullifier == 0)
        return false;

    if (IsPrivate())
    {
        if (nVoteWeight != 0 || nReward != 0 || !vStakeProof.empty())
            return false;
        if (!vchPubKey.empty() || !vchSig.empty())
            return false;
        if (privateProof.nProofMode != nProofMode ||
            privateProof.nEpoch != nEpoch ||
            privateProof.hashEpochBlock != hashBlock ||
            privateProof.nullifier != nullifier)
            return false;
        if (!privateProof.IsValidBasic())
            return false;
    }
    else
    {
        if (nVoteWeight <= 0)
            return false;
        if (vStakeProof.empty() || vStakeProof.size() > FINALITY_MAX_STAKE_PROOFS)
            return false;
        if (vchPubKey.empty())
            return false;
    }
    if (!CheckSignature())
        return false;
    return true;
}

bool CFinalityVote::IsExpired(int64_t nNow) const
{
    return (nNow - nTime) > FINALITY_VOTE_MAX_AGE;
}


// ---------------------------------------------------------------------------
// CFinalityTracker
// ---------------------------------------------------------------------------

// Note- and epoch-bound nullifier tag for a private vote: folding the epoch in
// lets a stake vote once per epoch but not twice within one.
uint256 FinalityNullifierTag(const std::vector<unsigned char>& vchNullifierPoint, int nEpoch)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova/Finality/NfTag/v1");
    ss << vchNullifierPoint;
    ss << nEpoch;
    return ss.GetHash();
}

// Context the vote nullifier binding proof commits to (no replay across epochs).
uint256 FinalityNullifierBindContext(int nEpoch, const uint256& hashEpochBlock)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova/Finality/NfBindCtx/v1");
    ss << nEpoch;
    ss << hashEpochBlock;
    return ss.GetHash();
}

bool CFinalityTracker::CheckVote(const CFinalityVote& vote, CTxDB& txdb,
                                 std::string* pstrError, const CFinalityVoteContext& ctx,
                                 FinalityResult* pResult) const
{
    const int nContextHeight = ctx.Height();
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return ReturnFinalityResult(pResult, FINALITY_RESULT_INVALID, false);
    };
    auto localState = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    };

    if (pResult)
        *pResult = FINALITY_RESULT_INVALID;

    if (IsPrivateFinalityActiveForEpoch(vote.nEpoch))
        return reject("transparent finality votes are retired for this epoch");
    if (!vote.IsValid())
        return reject("invalid vote structure or signature");
    if (vote.nVoteWeight > MAX_MONEY)
        return reject("vote weight out of range");

    if (GetEpochForHeight(vote.nHeight) != vote.nEpoch ||
        GetEpochBoundaryHeight(vote.nEpoch, vote.nHeight) != vote.nHeight)
        return reject("vote height is not this epoch boundary");

    const int nEffectiveContextHeight = nContextHeight >= 0
        ? nContextHeight
        : (nBestHeight == std::numeric_limits<int>::max()
               ? nBestHeight : nBestHeight + 1);
    // The membership layer the legacy private-finality proof was checked
    // against is gone, so no private vote encoding can be established on any
    // network at any height. It still decodes, so historical objects parse.
    if (vote.IsPrivate())
        return reject("legacy private-finality proofs have no verifiable membership and are permanently invalid");

    // R1: connect-time vote-inclusion window (fork-gated). An epoch-E vote is
    // block-valid only in a containing block within [H_E, H_E + K). vote.nHeight
    // is the epoch BOUNDARY (the vote's target), not the containing block, so the
    // window must be checked against nContextHeight. nContextHeight < 0 is a
    // relay/pre-check context and skips the window. Freezing the connected vote
    // set this way makes the certificate coverage rule (R3) satisfiable and
    // closes the late-"drip"-vote liveness griefing vector.
    if (nContextHeight >= 0 && nContextHeight >= FORK_HEIGHT_VOTESET_ROOT)
    {
        int nBoundary = GetEpochBoundaryHeight(vote.nEpoch, nContextHeight);
        if (nContextHeight < nBoundary ||
            nContextHeight >= nBoundary + GetFinalityVoteInclusionWindow(nBoundary))
            return reject("finality vote outside epoch vote-inclusion window");
    }

    // Relay only: a missing named block is local state. In a chain context the named
    // block must be an ancestor of the carrier, so absence is invalid, not retryable.
    std::map<uint256, CBlockIndex*>::iterator miEpoch = mapBlockIndex.find(vote.hashBlock);
    if (miEpoch == mapBlockIndex.end())
        return ctx.IsRelay() ? localState("epoch block is not known")
                             : reject("epoch block is not known");
    // A null index entry is this node's own corruption in either context, and no peer
    // can induce it, so it stays transient rather than condemning a block.
    if (miEpoch->second == NULL)
        return localState("epoch block index entry is corrupt");
    CBlockIndex* pEpochBlock = miEpoch->second;
    if (pEpochBlock->nHeight != vote.nHeight)
        return reject("epoch block height mismatch");
    if (pEpochBlock->nHeight < FORK_HEIGHT_DAG)
        return reject("finality votes require DAG epoch mode");
    if (!pEpochBlock->IsProofOfWork())
        return reject("finality votes must target proof-of-work epoch blocks");
    // The lookup above is global: it says some block with this hash is indexed, not that
    // it is the epoch boundary of the chain being extended, so a vote naming a
    // sibling-branch boundary block passed it. Bind it to the carrier's own ancestors.
    if (const CBlockIndex* pAnchor = ctx.AnchorTip())
    {
        if (GetFinalityAncestorOnChain(pAnchor, vote.nHeight,
                                       FINALITY_ANCESTOR_MAX_WALK) != pEpochBlock)
            return reject("epoch block is not an ancestor of the including block");
    }

    CPubKey votePubKey(vote.vchPubKey);
    if (!votePubKey.IsValid())
        return reject("invalid vote pubkey");
    CKeyID keyID = votePubKey.GetID();

    CHashWriter expectedNullifier(SER_GETHASH, 0);
    expectedNullifier << vote.vchPubKey;
    expectedNullifier << vote.nEpoch;
    if (vote.nullifier != expectedNullifier.GetHash())
        return reject("nullifier mismatch");

    // Transparent weight floor, gated on the note-vote fork. Read at the boundary the vote
    // names, the same height a note vote's proof uses, so both lanes select the same rung.
    if (IsIV5NoteVoteActiveAtHeight(nEffectiveContextHeight) &&
        vote.nVoteWeight < GetFinalityMinVoteWeight(vote.nHeight))
        return reject("vote weight is below the minimum vote weight");

    int64_t nExpectedReward = GetFinalityVoteRewardAtHeight(vote.nVoteWeight, vote.nHeight);
    if (vote.nReward != nExpectedReward)
        return reject("vote reward mismatch");

    std::set<COutPoint> setSeenOutpoints;
    int64_t nVerifiedWeight = 0;

    for (const COutPoint& outpoint : vote.vStakeProof)
    {
        if (!setSeenOutpoints.insert(outpoint).second)
            return reject("duplicate stake proof outpoint");

        CTxIndex txindex;
        const TxDBReadStatus txIndexStatus =
            txdb.ReadTxIndexStatus(outpoint.hash, txindex);
        if (txIndexStatus == TXDB_READ_NOT_FOUND)
            return reject("stake proof transaction is not known");
        if (txIndexStatus != TXDB_READ_FOUND)
            return localState("stake proof transaction index is corrupt or unreadable");
        CTransaction txPrev;
        if (!txPrev.ReadFromDisk(txindex.pos) || txPrev.GetHash() != outpoint.hash)
            return localState("indexed stake proof transaction body is corrupt or unreadable");
        if (outpoint.n >= txPrev.vout.size() || outpoint.n >= txindex.vSpent.size())
            return reject("stake proof outpoint out of range");
        if (!txindex.vSpent[outpoint.n].IsNull())
            return reject("stake proof outpoint is spent");

        const CTxOut& txout = txPrev.vout[outpoint.n];
        if (txout.nValue <= 0 || !MoneyRange(txout.nValue))
            return reject("stake proof value out of range");

        CKeyID outKeyID;
        if (!ExtractFinalityStakeKeyID(txout.scriptPubKey, outKeyID))
            return reject("stake proof is not transparent P2PKH/P2PK/P2CS");
        if (outKeyID != keyID)
            return reject("stake proof key mismatch");

        CBlock blockFrom;
        if (!blockFrom.ReadFromDisk(txindex.pos.nFile, txindex.pos.nBlockPos, false))
            return localState("stake proof block is unavailable in local block storage");
        std::map<uint256, CBlockIndex*>::iterator miFrom = mapBlockIndex.find(blockFrom.GetHash());
        if (miFrom == mapBlockIndex.end() || miFrom->second == NULL)
            return localState("stake proof block is unavailable in the local block index");
        CBlockIndex* pFrom = miFrom->second;
        // A merged tx's output dates from its accepting block.
        uint256 hashAccepting;
        if (IsMergesetConfigured() && txdb.ReadTxAccept(outpoint.hash, hashAccepting))
        {
            std::map<uint256, CBlockIndex*>::iterator miAccepting = mapBlockIndex.find(hashAccepting);
            if (miAccepting == mapBlockIndex.end() || miAccepting->second == NULL)
                return localState("stake proof accepting block is unavailable in the local block index");
            pFrom = miAccepting->second;
        }
        if (pFrom->nHeight > vote.nHeight)
            return reject("stake proof created after epoch boundary");
        if (pFrom->GetBlockTime() + nStakeMinAge > pEpochBlock->GetBlockTime())
            return reject("stake proof is not mature at epoch boundary");

        if (nVerifiedWeight > MAX_MONEY - txout.nValue)
            nVerifiedWeight = MAX_MONEY;
        else
            nVerifiedWeight += txout.nValue;
    }

    if (nVerifiedWeight != vote.nVoteWeight)
        return reject("vote weight does not match stake proof value");

    return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);
}

bool CFinalityTracker::CheckTallyCertificate(
    const CFinalityTallyCertificate& cert, CTxDB& txdb,
    std::string* pstrError, const std::vector<CFinalityVote>* pvBlockVotes,
    bool fAllowPendingVotes, int nContextHeight, bool fSkipCommitteeSigs,
    FinalityResult* pResult, const CBlockIndex* pindexAnchor) const
{
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return ReturnFinalityResult(pResult, FINALITY_RESULT_INVALID, false);
    };
    auto localState = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    };

    if (pResult)
        *pResult = FINALITY_RESULT_INVALID;

    if (!cert.IsValidBasic(pstrError))
        return false;
    const int nEffectiveContextHeight = nContextHeight >= 0
        ? nContextHeight
        : (nBestHeight == std::numeric_limits<int>::max()
               ? nBestHeight : nBestHeight + 1);
    if (cert.HasPrivateWeight() &&
        (IsLegacyPrivacyPolicyDisabled() ||
         IsBoundaryAActiveAtHeight(nEffectiveContextHeight)))
        return reject("legacy private tally certificates are disabled pending privacy vNext");
    // The note tally is the live private path, so it is gated on its own fork rather
    // than the retired-secp disable above. IsValidBasic already gated on the cert's
    // own boundary height; this pins the containing context too.
    if ((cert.nVersion >= FINALITY_NOTE_CERT_VERSION || cert.HasNoteWeight()) &&
        !IsIV5NoteVoteActiveAtHeight(nEffectiveContextHeight))
        return reject("note tally certificates are not active at this height");
    // The transparent skeleton rebuild below runs only on the canonical envelope.
    if (cert.nVersion >= FINALITY_NOTE_CERT_VERSION && !cert.IsCanonicalEnvelope())
        return reject("note tally certificate must use the canonical envelope");
    if (GetEpochForHeight(cert.nHeight) != cert.nEpoch ||
        GetEpochBoundaryHeight(cert.nEpoch, cert.nHeight) != cert.nHeight)
        return reject("tally certificate height is not this epoch boundary");
    const bool fPrivateEpoch = IsPrivateFinalityActiveForEpoch(cert.nEpoch);
    if (fPrivateEpoch &&
        (cert.nVersion < FINALITY_NOTE_CERT_VERSION || !cert.HasNoteWeight() ||
         cert.HasPrivateWeight() || !cert.vVoteNullifiers.empty() ||
         cert.nTransparentActiveWeight != 0 || cert.nTransparentWinningWeight != 0 ||
         cert.nTransparentRewardBudget != 0 || cert.hashCurveRoot != 0 ||
         cert.hashNullifierRoot != 0 || cert.nConsecutiveHardCount != 0))
        return reject("private-epoch tally certificate must be note-only");

    // From the governance fork, a private tally certificate must carry the committee's
    // M-of-N signatures, gated on the cert's epoch-boundary height; inert while no
    // committee is pinned. Note certificates are exempt (empty signer set, zero hash).
    if (!fSkipCommitteeSigs &&
        cert.HasPrivateWeight() && cert.nHeight >= FORK_HEIGHT_TALLY_GOVERNANCE)
    {
        std::vector<CPubKey> vCommittee;
        int nM = 0;
        uint256 setHash;
        if (!GetCanonicalFinalityCommittee(txdb, cert.nEpoch, vCommittee, nM, setHash))
        {
            // No committee is seated, so a certificate claiming committee
            // authorization has none to claim.
            if (nContextHeight >= 0)
                return reject("no finality committee is seated for this certificate's term");
        }
        else
        {
            std::string strSig;
            if (!CheckTallyCertificateCommitteeSignatures(cert, vCommittee, nM, setHash, &strSig))
                return reject(strSig);
        }
    }

    // R2 (fork-gated): a cert for epoch E is block-valid only at height >= H_E + K
    // (vote window closed) and only for the current or preceding epoch.
    // nContextHeight < 0 (relay/RPC) skips this.
    if (nContextHeight >= 0 && nContextHeight >= FORK_HEIGHT_VOTESET_ROOT)
    {
        int nCertBoundary = GetEpochBoundaryHeight(cert.nEpoch, nContextHeight);
        if (nContextHeight < nCertBoundary + GetFinalityVoteSetCloseOffset(nCertBoundary))
            return reject("tally certificate before epoch vote-inclusion window close");
        int nContextEpoch = GetEpochForHeight(nContextHeight);
        if (cert.nEpoch > nContextEpoch)
            return reject("tally certificate finalizes a future epoch");
        // Staleness bound matches the HARD-confirmation streak depth and stays inside
        // the prune horizon (current-10), so R3's mapEpochVotes is still present.
        if (cert.nEpoch + FINALITY_CONFIRMATION_EPOCHS < nContextEpoch)
            return reject("tally certificate finalizes a stale epoch");
        if (fPrivateEpoch && cert.nEpoch != nContextEpoch)
            return reject("private-epoch certificate carried outside its epoch");
    }

    std::map<uint256, CBlockIndex*>::iterator miEpoch = mapBlockIndex.find(cert.hashBlock);
    if (miEpoch == mapBlockIndex.end())
        return reject("tally certificate block is not known");
    if (miEpoch->second == NULL)
        return localState("tally certificate block index entry is corrupt");
    CBlockIndex* pEpochBlock = miEpoch->second;
    if (pEpochBlock->nHeight != cert.nHeight)
        return reject("tally certificate block height mismatch");
    if (pEpochBlock->nHeight < FORK_HEIGHT_DAG)
        return reject("tally certificates require DAG epoch mode");
    if (!pEpochBlock->IsProofOfWork())
        return reject("tally certificates must target proof-of-work epoch blocks");
    // The lookup above is global; bind the named block to the carrier's ancestors, as
    // CheckVote does. A valid certificate is within (FINALITY_CONFIRMATION_EPOCHS + 1)
    // epochs of its boundary, inside the walk bound.
    if (pindexAnchor &&
        GetFinalityAncestorOnChain(pindexAnchor, cert.nHeight,
                                   FINALITY_ANCESTOR_MAX_WALK) != pEpochBlock)
        return reject("tally certificate block is not an ancestor of the including block");
    if (cert.HasPrivateWeight())
    {
        // Deterministic anchor from the including block's chain context (see CheckVote).
        CEpochState finalizedEpochState;
        const FinalityResult anchorResult = ResolveFinalityAnchorForContext(
            txdb, nContextHeight, GetFinalizedHeight(), finalizedEpochState);
        if (anchorResult == FINALITY_RESULT_INVALID)
            return reject("private tally certificate requires an already-finalized epoch");
        if (anchorResult == FINALITY_RESULT_LOCAL_STATE)
            return localState("private tally certificate requires unavailable finalized epoch state");
        if (cert.hashCurveRoot != finalizedEpochState.hashCurveRoot ||
            cert.hashNullifierRoot != finalizedEpochState.hashNullifierRoot)
            return reject("private tally certificate not anchored to last finalized epoch root");
    }

    LOCK(cs_finality);

    // Fork-gated connect-time rules. fEnforceVoteSet drives R3 coverage equality.
    // fStrictConnectedShares additionally requires consensus mode (no pending
    // relay state), so cert validity resolves shares only from the chain-connected
    // set (restored from LevelDB on restart) and cannot diverge between nodes.
    bool fEnforceVoteSet = (nContextHeight >= 0 && nContextHeight >= FORK_HEIGHT_VOTESET_ROOT);
    bool fStrictConnectedShares = (fEnforceVoteSet && !fAllowPendingVotes);

    int nMatchedVotes = 0;
    int nMatchedPrivateVotes = 0;
    // Voter counts, not weights: the note leg's tier is a plaintext count and mixing a
    // weight ratio with a vote count would compare two different units.
    int nMatchedTransparentVoters = 0;
    int nMatchedTransparentWinners = 0;
    int64_t nTransparentActiveWeight = 0;
    int64_t nTransparentWinningWeight = 0;
    int64_t nTransparentRewardBudget = 0;
    std::vector<CFinalityVote> vMatchedVotes;
    vMatchedVotes.reserve(cert.vVoteNullifiers.size());
    std::set<uint256> setExpectedTallyShareHashes;
    CPedersenCommitment privateActiveCommitment;
    CPedersenCommitment privateWinningCommitment;
    CPedersenCommitment privateRewardCommitment;
    bool fHavePrivateActiveCommitment = false;
    bool fHavePrivateWinningCommitment = false;
    bool fHavePrivateRewardCommitment = false;
    auto addCommitment = [](CPedersenCommitment& aggregate,
                            bool& fHaveAggregate,
                            const CPedersenCommitment& commitment) -> bool {
        if (commitment.IsNull())
            return false;
        if (!fHaveAggregate)
        {
            aggregate = commitment;
            fHaveAggregate = true;
            return true;
        }
        CPedersenCommitment combined;
        if (!AddCommitments(aggregate, commitment, combined))
            return false;
        aggregate = combined;
        return true;
    };

    for (const uint256& nf : cert.vVoteNullifiers)
    {
        CFinalityVote vote;
        bool fHaveVote = false;
        auto itConnected = mapConnectedVotes.find(nf);
        if (itConnected != mapConnectedVotes.end())
        {
            vote = itConnected->second;
            fHaveVote = true;
        }
        if (!fHaveVote && pvBlockVotes)
        {
            for (const CFinalityVote& blockVote : *pvBlockVotes)
            {
                if (blockVote.nullifier == nf)
                {
                    vote = blockVote;
                    fHaveVote = true;
                    break;
                }
            }
        }
        if (!fHaveVote && fAllowPendingVotes)
        {
            auto itPending = mapPendingVotes.find(nf);
            if (itPending != mapPendingVotes.end())
            {
                vote = itPending->second;
                fHaveVote = true;
            }
        }
        if (!fHaveVote)
            return reject("tally certificate references unknown vote nullifier");

        if (vote.nEpoch != cert.nEpoch)
            return reject("tally certificate references vote from different epoch");
        vMatchedVotes.push_back(vote);
        if (vote.IsPrivate())
        {
            if (!cert.HasPrivateWeight())
                return reject("transparent tally certificate references private vote");
            if (vote.privateProof.hashCurveRoot != cert.hashCurveRoot ||
                vote.privateProof.hashNullifierRoot != cert.hashNullifierRoot)
                return reject("private tally certificate root mismatch");
            if (!addCommitment(privateActiveCommitment, fHavePrivateActiveCommitment,
                               vote.privateProof.stakeWeightCommitment))
                return reject("private active aggregate commitment failed");
            if (!addCommitment(privateRewardCommitment, fHavePrivateRewardCommitment,
                               vote.privateProof.rewardCommitment))
                return reject("private reward aggregate commitment failed");
            if (vote.hashBlock == cert.hashBlock &&
                !addCommitment(privateWinningCommitment, fHavePrivateWinningCommitment,
                               vote.privateProof.stakeWeightCommitment))
                return reject("private winning aggregate commitment failed");

            bool fFoundShare = false;
            for (std::map<uint256, CFinalityTallyShare>::const_iterator itShare = mapTallyShares.begin();
                 itShare != mapTallyShares.end(); ++itShare)
            {
                const CFinalityTallyShare& share = itShare->second;
                // Consensus mode resolves shares only from the chain-connected
                // set, never node-local relay/gossip state, so an extra gossiped
                // committee share cannot inflate the expected-share set on one
                // node and flip cert validity (chain split). Relay/miner/RPC
                // (fAllowPendingVotes) still consult the full pool.
                if (fStrictConnectedShares && !setConnectedTallyShares.count(itShare->first))
                    continue;
                if (share.nVersion != 2 ||
                    share.nEpoch != vote.nEpoch ||
                    share.voteNullifier != vote.nullifier ||
                    share.hashBlock != vote.hashBlock ||
                    share.hashCurveRoot != cert.hashCurveRoot ||
                    share.hashNullifierRoot != cert.hashNullifierRoot ||
                    share.committeeSetHash != cert.committeeSetHash ||
                    !(share.stakeWeightCommitment == vote.privateProof.stakeWeightCommitment) ||
                    !(share.rewardCommitment == vote.privateProof.rewardCommitment))
                    continue;
                setExpectedTallyShareHashes.insert(itShare->first);
                fFoundShare = true;
            }
            if (!fFoundShare)
                return reject("private tally certificate missing v2 tally share for vote");
        }
        if (vote.hashBlock == cert.hashBlock && !vote.IsPrivate())
        {
            nMatchedTransparentWinners++;
            if (nTransparentWinningWeight <= MAX_MONEY - vote.nVoteWeight)
                nTransparentWinningWeight += vote.nVoteWeight;
            else
                nTransparentWinningWeight = MAX_MONEY;
        }
        if (!vote.IsPrivate())
        {
            nMatchedTransparentVoters++;
            if (nTransparentActiveWeight <= MAX_MONEY - vote.nVoteWeight)
                nTransparentActiveWeight += vote.nVoteWeight;
            else
                nTransparentActiveWeight = MAX_MONEY;
            if (nTransparentRewardBudget <= MAX_MONEY - vote.nReward)
                nTransparentRewardBudget += vote.nReward;
            else
                nTransparentRewardBudget = MAX_MONEY;
        }
        else
        {
            nMatchedPrivateVotes++;
        }
        nMatchedVotes++;
    }

    // R3 (fork-gated): the certificate must reference exactly the epoch-E votes
    // connected on this chain (mapEpochVotes). Nullifiers are deduped and resolved
    // above, so equal size plus containment is set equality.
    if (fEnforceVoteSet)
    {
        std::map<int, std::vector<CFinalityVote> >::const_iterator itEpoch = mapEpochVotes.find(cert.nEpoch);
        size_t nConnected = (itEpoch != mapEpochVotes.end()) ? itEpoch->second.size() : 0;
        if (cert.vVoteNullifiers.size() != nConnected)
            return reject("tally certificate does not cover the full connected epoch vote set");
        if (itEpoch != mapEpochVotes.end())
        {
            std::set<uint256> setCertNullifiers(cert.vVoteNullifiers.begin(), cert.vVoteNullifiers.end());
            for (const CFinalityVote& v : itEpoch->second)
                if (!setCertNullifiers.count(v.nullifier))
                    return reject("tally certificate omits a connected epoch vote");
        }
    }

    // An all-private epoch matches no transparent vote. The note leg is counted
    // instead, and its own coverage equality is enforced against the connected
    // counted set below.
    if (nMatchedVotes == 0 && !cert.HasNoteWeight())
        return reject("tally certificate matched no votes");
    if (cert.HasPrivateWeight() && nMatchedPrivateVotes == 0)
        return reject("private tally certificate has no private votes");
    if (cert.nTransparentActiveWeight != nTransparentActiveWeight ||
        cert.nTransparentWinningWeight != nTransparentWinningWeight ||
        cert.nTransparentRewardBudget != nTransparentRewardBudget)
        return reject("tally certificate transparent aggregate mismatch");

    // Boundary-A certificates must equal the one canonical transparent result rebuilt from the
    // frozen connected vote set; no alternative tier, root or order is a valid representation.
    if (cert.IsCanonicalEnvelope())
    {
        const bool fNoteCert = cert.HasNoteWeight();
        if (!CanonicalCertificateHasExactEmptyOmittedFields(cert))
            return reject("canonical tally certificate has non-empty omitted fields");
        // An all-private epoch has no transparent skeleton: pin those fields empty and take the
        // winner from the note tier rebuilt below.
        const bool fNoteOnly = fNoteCert && vMatchedVotes.empty();
        if (fNoteOnly)
        {
            if (cert.hashCurveRoot != 0 || cert.hashNullifierRoot != 0 ||
                cert.nConsecutiveHardCount != 0 || !cert.vVoteNullifiers.empty())
                return reject("canonical note-only tally certificate has non-empty transparent skeleton");
            // Note-only certificates need a strict majority for a unique winner:
            // TENTATIVE (1/3) could be held by up to three blocks at once.
            if (cert.nTier < FINALITY_SOFT)
                return reject("canonical note-only tally certificate below the unique-winner tier");
        }
        CFinalityTallyCertificate expected;
        std::string strCanonicalError;
        const bool fHardened = IsFinalityHardeningActiveForEpoch(cert.nEpoch);
        // The note count counts toward the voter floor. It is bounded in IsValidBasic and pinned
        // to the connected counted set by the root check below.
        if (!fNoteOnly &&
            !BuildCanonicalTransparentFinalityCertificate(
                vMatchedVotes, expected, &strCanonicalError,
                fNoteCert ? (size_t)cert.nNoteVoteCount : 0,
                fHardened ? GetFinalityQuorumReference(cert.nEpoch, false) : 0,
                fHardened ? GetTransparentVoterUnits(cert.nEpoch, vMatchedVotes) : -1))
            return reject("canonical tally certificate cannot be rebuilt: " +
                          strCanonicalError);
        if (!fNoteCert)
        {
            if (cert.GetHash() != expected.GetHash() ||
                cert.GetSignatureDigest() != expected.GetSignatureDigest())
                return reject("canonical tally certificate is not the exact deterministic result");
        }
        else if (!fNoteOnly)
        {
            // The transparent skeleton is compared field by field; the note side (root,
            // count, tier) is rebuilt from the counted set below.
            if (cert.hashBlock != expected.hashBlock ||
                cert.nHeight != expected.nHeight ||
                cert.nEpoch != expected.nEpoch ||
                cert.hashCurveRoot != expected.hashCurveRoot ||
                cert.hashNullifierRoot != expected.hashNullifierRoot ||
                cert.nConsecutiveHardCount != expected.nConsecutiveHardCount ||
                cert.nTransparentActiveWeight != expected.nTransparentActiveWeight ||
                cert.nTransparentWinningWeight != expected.nTransparentWinningWeight ||
                cert.nTransparentRewardBudget != expected.nTransparentRewardBudget ||
                cert.vVoteNullifiers != expected.vVoteNullifiers)
                return reject("canonical note tally certificate transparent skeleton is not the deterministic result");
        }
    }

    if (cert.HasPrivateWeight())
    {
        for (const uint256& hashShare : cert.vTallyShareHashes)
        {
            CFinalityTallyShare share;
            std::map<uint256, CFinalityTallyShare>::const_iterator itShare = mapTallyShares.find(hashShare);
            if (itShare == mapTallyShares.end())
                return reject("private tally certificate references unknown tally share");
            if (fStrictConnectedShares && !setConnectedTallyShares.count(hashShare))
                return reject("private tally certificate references unconnected tally share");
            share = itShare->second;
            if (share.committeeSetHash != cert.committeeSetHash)
                return reject("private tally certificate share committee mismatch");
            if (share.hashCurveRoot != cert.hashCurveRoot ||
                share.hashNullifierRoot != cert.hashNullifierRoot)
                return reject("private tally certificate share root mismatch");
        }
        if (setExpectedTallyShareHashes.size() != cert.vTallyShareHashes.size())
            return reject("private tally certificate share set mismatch");
        for (const uint256& hashShare : cert.vTallyShareHashes)
        {
            if (!setExpectedTallyShareHashes.count(hashShare))
                return reject("private tally certificate references unknown tally share");
        }
        bool fRequireZeroPrivateWinning = !fHavePrivateWinningCommitment;
        if (!VerifyFinalityAggregateThresholdProofV2(cert,
                                                     nTransparentActiveWeight,
                                                     nTransparentWinningWeight,
                                                     fRequireZeroPrivateWinning,
                                                     pstrError))
            return false;
        if (!fHavePrivateActiveCommitment ||
            !(cert.activeWeightCommitment == privateActiveCommitment))
            return reject("private active aggregate commitment does not match tallied votes");
        if (!fHavePrivateRewardCommitment ||
            !(cert.rewardBudgetCommitment == privateRewardCommitment))
            return reject("private reward aggregate commitment does not match tallied votes");
        if (fHavePrivateWinningCommitment)
        {
            if (!(cert.winningWeightCommitment == privateWinningCommitment))
                return reject("private winning aggregate commitment does not match tallied votes");
        }
        if (!VerifyFinalityRewardBudgetProofV2(cert,
                                               nTransparentRewardBudget,
                                               pstrError))
            return false;
    }
    else if (cert.HasNoteWeight())
    {
        // The note leg. Every input below is a pure function of the connected chain plus
        // the certificate bytes: the counted note-vote view is rebuilt in full on
        // connect/disconnect/load. No committee is consulted.

        // The COUNTED view, not the raw carried votes. An equivocated tag appears twice
        // among the carried votes and counts for neither instance, so the committed set
        // has to be the one the chain actually counted.
        bool fMissingBody = false;
        const std::vector<CNoteFinalityVote> vCounted =
            GetCountedEpochNoteVotes(cert.nEpoch, &fMissingBody);
        if (fMissingBody)
            return localState("counted note-vote body is missing from local state");

        // Coverage equality by commitment, against this node's connected counted view.
        switch (CheckNoteVoteSetCommitment(vCounted, cert.hashNoteVoteRoot,
                                           cert.nNoteVoteCount))
        {
        case NOTE_VOTE_SET_UNUSABLE:
            return localState("counted note-vote view for this epoch is not one tag per vote");
        case NOTE_VOTE_SET_COUNT:
            return reject("note tally certificate does not cover the full connected note vote set");
        case NOTE_VOTE_SET_ROOT:
            return reject("note tally certificate commits to a different counted note vote set");
        case NOTE_VOTE_SET_OK:
            break;
        }

        // Tier from the plaintext note count; the winning subset is the votes naming this block.
        // No weight enters.
        int nNoteVoters = 0;
        int nNoteWinners = 0;
        GetNoteVoteCounts(vCounted, cert.hashBlock, nNoteVoters, nNoteWinners);
        // The strongest tier the counts support, as the transparent rebuild pins: a
        // weaker but threshold-valid tier is not a second valid representation.
        if (IsFinalityHardeningActiveForEpoch(cert.nEpoch))
            nMatchedTransparentVoters = GetTransparentVoterUnits(
                cert.nEpoch, vMatchedVotes, &cert.hashBlock, &nMatchedTransparentWinners);
        const int64_t nCountVoters = (int64_t)nMatchedTransparentVoters + (int64_t)nNoteVoters;
        const int64_t nCountWinners = (int64_t)nMatchedTransparentWinners + (int64_t)nNoteWinners;
        if (cert.nTier != ApplyFinalityStakeQuorum(
                FinalityDetermineTier(nCountVoters, nCountWinners), nCountWinners,
                GetFinalityQuorumReference(cert.nEpoch, true)))
            return reject("note tally certificate tier does not match the counted voters");
    }
    else
    {
        if (!VerifyFinalityThresholdTier(cert.nTier, nTransparentActiveWeight, nTransparentWinningWeight))
            return reject("transparent tally certificate threshold mismatch");
    }
    return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);
}

bool CFinalityTracker::CheckTallyShare(const CFinalityTallyShare& share,
                                       std::string* pstrError,
                                       const std::vector<CFinalityVote>* pvBlockVotes,
                                       bool fAllowPendingVotes,
                                       int nContextHeight) const
{
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return false;
    };

    if (!share.IsValidBasic())
        return reject("invalid tally share structure");
    const int nEffectiveContextHeight = nContextHeight >= 0
        ? nContextHeight
        : (nBestHeight == std::numeric_limits<int>::max()
               ? nBestHeight : nBestHeight + 1);
    if (IsLegacyPrivacyPolicyDisabled() ||
        IsBoundaryAActiveAtHeight(nEffectiveContextHeight))
        return reject("legacy private tally shares are disabled pending privacy vNext");
    CBindingSignature bindingSig;
    if (!DeserializeFinalityBindingProof(share.vchShareProof, bindingSig))
        return reject("invalid tally share proof encoding");

    int nCurrentEpoch = 0;
    if (nContextHeight >= 0)
    {
        nCurrentEpoch = GetEpochForHeight(nContextHeight);
    }
    else
    {
        CBlockIndex* pBest = pindexBest;
        if (pBest)
            nCurrentEpoch = GetEpochForHeight(pBest->nHeight);
    }
    if (share.nEpoch > nCurrentEpoch + 2)
        return reject("tally share is too far in the future");

    LOCK(cs_finality);
    CFinalityVote vote;
    bool fHaveVote = false;
    auto itConnected = mapConnectedVotes.find(share.voteNullifier);
    if (itConnected != mapConnectedVotes.end())
    {
        vote = itConnected->second;
        fHaveVote = true;
    }
    else if (fAllowPendingVotes)
    {
        auto itPending = mapPendingVotes.find(share.voteNullifier);
        if (itPending != mapPendingVotes.end())
        {
            vote = itPending->second;
            fHaveVote = true;
        }
    }
    if (!fHaveVote && pvBlockVotes)
    {
        for (const CFinalityVote& blockVote : *pvBlockVotes)
        {
            if (blockVote.nullifier == share.voteNullifier)
            {
                vote = blockVote;
                fHaveVote = true;
                break;
            }
        }
    }

    if (!fHaveVote)
        return reject("tally share references unknown vote");
    if (!vote.IsPrivate())
        return reject("tally share references a transparent vote");
    if (vote.nEpoch != share.nEpoch || vote.hashBlock != share.hashBlock)
        return reject("tally share vote binding mismatch");
    if (vote.privateProof.hashCurveRoot != share.hashCurveRoot ||
        vote.privateProof.hashNullifierRoot != share.hashNullifierRoot)
        return reject("tally share root mismatch");
    if (!(vote.privateProof.stakeWeightCommitment == share.stakeWeightCommitment) ||
        !(vote.privateProof.rewardCommitment == share.rewardCommitment))
        return reject("tally share commitment mismatch");
    if (vote.privateProof.vchBindingProof != share.vchShareProof)
        return reject("tally share proof mismatch");

    return true;
}

bool CFinalityTracker::AddTallyShare(const CFinalityTallyShare& share, bool fCheck)
{
    if (fCheck)
    {
        std::string strError;
        if (!CheckTallyShare(share, &strError))
        {
            if (fDebug)
                printf("AddTallyShare: rejected tally share: %s\n", strError.c_str());
            return false;
        }
    }

    LOCK(cs_finality);
    uint256 hashShare = share.GetHash();
    if (mapTallyShares.count(hashShare))
        return false;
    mapTallyShares[hashShare] = share;
    return true;
}

bool CFinalityTracker::CheckTallyAggregatePartial(const CFinalityTallyAggregatePartial& partial,
                                                  std::string* pstrError) const
{
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return false;
    };

    if (!partial.IsValidBasic())
        return reject("invalid tally aggregate partial structure");

    int nCurrentEpoch = 0;
    CBlockIndex* pBest = pindexBest;
    if (pBest)
        nCurrentEpoch = GetEpochForHeight(pBest->nHeight);
    if (partial.nEpoch > nCurrentEpoch + 2)
        return reject("tally aggregate partial is too far in the future");

    // D1.1: when we know the committee set this partial claims (our local
    // config matches its committeeSetHash), authenticate the source member's
    // signature so nSourceIndex is attributable. Partials for an unknown
    // committee skip the signature check (we lack the pubkeys to verify) but
    // still undergo the share-binding checks below.
    {
        CFinalityTallyConfig config = GetFinalityTallyConfig();
        if (config.committeeSetHash == partial.committeeSetHash &&
            !config.vCommitteePubKeys.empty())
        {
            if (partial.nVersion < 3)
                return reject("tally aggregate partial missing source signature");
            if (partial.nSourceIndex >= (int)config.vCommitteePubKeys.size())
                return reject("tally aggregate partial source index out of committee range");
            const CPubKey& pubSource = config.vCommitteePubKeys[partial.nSourceIndex];
            if (!pubSource.IsValid() ||
                !pubSource.Verify(partial.GetContentDigest(), partial.vchSourceSig))
                return reject("tally aggregate partial source signature invalid");
        }
    }

    LOCK(cs_finality);
    for (const uint256& hashShare : partial.vTallyShareHashes)
    {
        std::map<uint256, CFinalityTallyShare>::const_iterator itShare = mapTallyShares.find(hashShare);
        if (itShare == mapTallyShares.end())
            return reject("tally aggregate partial references unknown tally share");
        const CFinalityTallyShare& share = itShare->second;
        if (share.nEpoch != partial.nEpoch ||
            share.hashBlock != partial.hashBlock ||
            share.hashCurveRoot != partial.hashCurveRoot ||
            share.hashNullifierRoot != partial.hashNullifierRoot ||
            share.committeeSetHash != partial.committeeSetHash)
            return reject("tally aggregate partial share binding mismatch");
    }

    // Equivocation detection: a member must not sign two different partial
    // contents for the same (committee, epoch, source). A second, conflicting
    // signed partial is a publishable equivocation; reject the duplicate.
    if (partial.nVersion >= 3)
    {
        std::pair<uint256, std::pair<int,int> > key(partial.committeeSetHash,
            std::make_pair(partial.nEpoch, partial.nSourceIndex));
        std::map<std::pair<uint256, std::pair<int,int> >, uint256>::const_iterator itEq =
            mapTallyPartialBySource.find(key);
        if (itEq != mapTallyPartialBySource.end() && itEq->second != partial.GetContentDigest())
            return reject("tally aggregate partial equivocation: source already signed a different partial");
    }

    return true;
}

bool CFinalityTracker::AddTallyAggregatePartial(const CFinalityTallyAggregatePartial& partial,
                                                bool fCheck)
{
    if (fCheck)
    {
        std::string strError;
        if (!CheckTallyAggregatePartial(partial, &strError))
        {
            if (fDebug)
                printf("AddTallyAggregatePartial: rejected partial: %s\n", strError.c_str());
            return false;
        }
    }

    LOCK(cs_finality);
    uint256 hashPartial = partial.GetHash();
    if (mapTallyAggregatePartials.count(hashPartial))
        return false;
    mapTallyAggregatePartials[hashPartial] = partial;
    if (partial.nVersion >= 3)
    {
        std::pair<uint256, std::pair<int,int> > key(partial.committeeSetHash,
            std::make_pair(partial.nEpoch, partial.nSourceIndex));
        mapTallyPartialBySource[key] = partial.GetContentDigest();
    }
    return true;
}

// Relay policy for the pending set; never consulted by a connect-time verdict.
enum PendingCertificateVerdict
{
    PENDING_CERT_INVALID = 0,
    PENDING_CERT_UNDECIDED = 1,
    PENDING_CERT_VALID = 2,
};

// Judged as the next block on this node's tip would judge it, once the certificate's
// vote-inclusion window is closed there; undecided before that.
static int JudgePendingTallyCertificate(const CFinalityTracker& tracker,
                                        const CFinalityTallyCertificate& cert,
                                        CTxDB& txdb)
{
    LOCK(cs_main);
    const CBlockIndex* pTip = pindexBest;
    if (!pTip || pTip->nHeight == std::numeric_limits<int>::max())
        return PENDING_CERT_UNDECIDED;
    const int nNextHeight = pTip->nHeight + 1;
    if (nNextHeight < FORK_HEIGHT_VOTESET_ROOT ||
        cert.nEpoch > GetEpochForHeight(nNextHeight) ||
        !IsFinalityVoteWindowClosedForTip(cert.nEpoch, pTip->nHeight))
        return PENDING_CERT_UNDECIDED;
    FinalityResult result = FINALITY_RESULT_OK;
    if (tracker.CheckTallyCertificate(cert, txdb, NULL, NULL, false, nNextHeight, false,
                                      &result, pTip))
        return PENDING_CERT_VALID;
    return result == FINALITY_RESULT_INVALID ? PENDING_CERT_INVALID
                                             : PENDING_CERT_UNDECIDED;
}

bool IsTallyCertificateInvalidForNextBlock(const CFinalityTallyCertificate& cert)
{
    CTxDB txdb("r");
    return JudgePendingTallyCertificate(g_finalityTracker, cert, txdb) == PENDING_CERT_INVALID;
}

// Eviction order within one epoch. Undecided certificates rank by coverage first: the
// one a block can carry covers the epoch's whole connected set.
static bool PendingCertificateRanksBelow(int nScoreA, const CFinalityTallyCertificate& a,
                                         int nScoreB, const CFinalityTallyCertificate& b)
{
    if (nScoreA != nScoreB)
        return nScoreA < nScoreB;
    if (nScoreA == PENDING_CERT_UNDECIDED)
    {
        const uint64_t nCoverA = (uint64_t)a.vVoteNullifiers.size() + a.nNoteVoteCount;
        const uint64_t nCoverB = (uint64_t)b.vVoteNullifiers.size() + b.nNoteVoteCount;
        if (nCoverA != nCoverB)
            return nCoverA < nCoverB;
    }
    return FinalityCertificateOutranks(b, a);
}

bool CFinalityTracker::AddTallyCertificate(const CFinalityTallyCertificate& cert, bool fCheck,
                                           bool fRecordFinality, bool* pfDuplicate)
{
    if (pfDuplicate)
        *pfDuplicate = false;
    const uint256 hashContext =
        FinalityCertificateAutomationContextHash(cert);
    uint64_t nDisconnectsAtStart = 0;
    if (!fRecordFinality)
    {
        LOCK(cs_finality);
        nDisconnectsAtStart = nPendingCertsDisconnects;
    }
    // Relay-DoS mitigation: on the relay path, reject an already-known certificate (by hash or by
    // automation-context) BEFORE the expensive CheckTallyCertificate (which runs the uncached bulletproof
    // threshold+budget verification). Otherwise a replayed cert forces a full verification on every
    // delivery. The authoritative dedup + add still run under the lock below; this is a cheap early-out.
    if (fCheck && !fRecordFinality)
    {
        LOCK(cs_finality);
        uint256 hashKnown = cert.GetHash();
        uint256 hashCtx = 0;
        if (mapPendingTallyCertificates.count(hashKnown) ||
            mapConnectedTallyCertificates.count(hashKnown) ||
            FinalityTallyCertificateContextExists(cert, mapPendingTallyCertificates, hashCtx) ||
            mapConnectedTallyCertificateByContext.count(hashContext))
        {
            if (pfDuplicate)
                *pfDuplicate = true;
            return false;
        }
    }

    if (fCheck)
    {
        CTxDB txdb("r");
        std::string strError;
        if (!CheckTallyCertificate(cert, txdb, &strError))
        {
            if (fDebug)
                printf("AddTallyCertificate: rejected tally certificate: %s\n", strError.c_str());
            return false;
        }
    }

    // Pending-set policy: past the window, admit only what a block on this tip could
    // carry, and hold at most FINALITY_PENDING_CERTS_PER_EPOCH per epoch.
    std::map<uint256, int> mapPendingScores;
    if (!fRecordFinality)
    {
        CTxDB txdb("r");
        const int nScore = JudgePendingTallyCertificate(*this, cert, txdb);
        if (fCheck && nScore == PENDING_CERT_INVALID)
        {
            if (fDebug)
                printf("AddTallyCertificate: not relaying tally certificate %s: "
                       "invalid for the next block\n",
                       cert.GetHash().ToString().substr(0, 20).c_str());
            return false;
        }
        mapPendingScores[cert.GetHash()] = nScore;

        std::vector<CFinalityTallyCertificate> vSameEpoch;
        {
            LOCK(cs_finality);
            size_t nSameEpoch = 0;
            for (const auto& pair : mapPendingTallyCertificates)
                if (pair.second.nEpoch == cert.nEpoch)
                    nSameEpoch++;
            if (nSameEpoch >= FINALITY_PENDING_CERTS_PER_EPOCH)
                for (const auto& pair : mapPendingTallyCertificates)
                    if (pair.second.nEpoch == cert.nEpoch)
                        vSameEpoch.push_back(pair.second);
        }
        for (const CFinalityTallyCertificate& held : vSameEpoch)
            mapPendingScores[held.GetHash()] =
                JudgePendingTallyCertificate(*this, held, txdb);
    }

    LOCK(cs_finality);
    uint256 hashCert = cert.GetHash();

    if (!fRecordFinality)
    {
        if (mapPendingTallyCertificates.count(hashCert) ||
            mapConnectedTallyCertificates.count(hashCert))
        {
            if (GetBoolArg("-debugfinalityrelay", false))
                printf("FINALITY relay-duplicate ftcert=%s\n",
                       hashCert.ToString().substr(0, 10).c_str());
            if (pfDuplicate)
                *pfDuplicate = true;
            return false;
        }

        uint256 hashExisting = 0;
        const bool fPendingContext = FinalityTallyCertificateContextExists(
            cert, mapPendingTallyCertificates, hashExisting);
        std::map<uint256, uint256>::const_iterator connectedContext =
            mapConnectedTallyCertificateByContext.find(hashContext);
        if (fPendingContext ||
            connectedContext != mapConnectedTallyCertificateByContext.end())
        {
            if (!fPendingContext)
                hashExisting = connectedContext->second;
            if (GetBoolArg("-debugfinalityrelay", false))
                printf("FINALITY relay-duplicate-context ftcert=%s existing=%s\n",
                       hashCert.ToString().substr(0, 10).c_str(),
                       hashExisting.ToString().substr(0, 10).c_str());
            if (pfDuplicate)
                *pfDuplicate = true;
            return false;
        }
        mapPendingTallyCertificates[hashCert] = cert;
        // Checked against a branch a disconnect has since left: a prune may already
        // have taken its snapshot without this certificate.
        if (nPendingCertsDisconnects != nDisconnectsAtStart)
            fPendingCertsNeedRecheck = true;

        const auto scoreOf = [&](const uint256& hash) -> int {
            std::map<uint256, int>::const_iterator it = mapPendingScores.find(hash);
            return it == mapPendingScores.end() ? (int)PENDING_CERT_UNDECIDED : it->second;
        };
        for (;;)
        {
            std::map<uint256, CFinalityTallyCertificate>::iterator itWorst =
                mapPendingTallyCertificates.end();
            size_t nSameEpoch = 0;
            for (std::map<uint256, CFinalityTallyCertificate>::iterator it =
                     mapPendingTallyCertificates.begin();
                 it != mapPendingTallyCertificates.end(); ++it)
            {
                if (it->second.nEpoch != cert.nEpoch)
                    continue;
                nSameEpoch++;
                if (itWorst == mapPendingTallyCertificates.end() ||
                    PendingCertificateRanksBelow(scoreOf(it->first), it->second,
                                                 scoreOf(itWorst->first), itWorst->second))
                    itWorst = it;
            }
            if (nSameEpoch <= FINALITY_PENDING_CERTS_PER_EPOCH)
                break;
            const bool fEvictedSelf = itWorst->first == hashCert;
            mapPendingTallyCertificates.erase(itWorst);
            if (fEvictedSelf)
                return false;
        }
        return true;
    }

    if (mapConnectedTallyCertificates.count(hashCert))
        return true;

    uint256 hashExisting = 0;
    std::map<uint256, uint256>::const_iterator contextExisting =
        mapConnectedTallyCertificateByContext.find(hashContext);
    if (contextExisting != mapConnectedTallyCertificateByContext.end())
    {
        hashExisting = contextExisting->second;
        if (GetBoolArg("-debugfinalityrelay", false))
            printf("FINALITY connect-duplicate-context ftcert=%s existing=%s\n",
                   hashCert.ToString().substr(0, 10).c_str(),
                   hashExisting.ToString().substr(0, 10).c_str());
        FinalityEraseTallyCertificateContext(cert, mapPendingTallyCertificates);
        // Context-equivalent certificates can differ in proof or signature bytes; pick one by a
        // rule independent of connect order, iteration order, restart or reorg.
        if (!(hashCert < hashExisting))
            return true;

        std::map<uint256, CFinalityTallyCertificate>::iterator itExisting =
            mapConnectedTallyCertificates.find(hashExisting);
        if (itExisting != mapConnectedTallyCertificates.end())
        {
            const int nExistingEpoch = itExisting->second.nEpoch;
            mapConnectedTallyCertificates.erase(itExisting);
            std::map<int, std::vector<CFinalityTallyCertificate> >::iterator eit =
                mapEpochTallyCertificates.find(nExistingEpoch);
            if (eit != mapEpochTallyCertificates.end())
            {
                std::vector<CFinalityTallyCertificate>& vEpoch = eit->second;
                vEpoch.erase(std::remove_if(
                    vEpoch.begin(), vEpoch.end(),
                    [&](const CFinalityTallyCertificate& existing) {
                        return existing.GetHash() == hashExisting;
                    }), vEpoch.end());
                if (vEpoch.empty())
                    mapEpochTallyCertificates.erase(eit);
            }
        }
    }

    mapConnectedTallyCertificates[hashCert] = cert;
    mapConnectedTallyCertificateByContext[hashContext] = hashCert;
    FinalityEraseTallyCertificateContext(cert, mapPendingTallyCertificates);
    for (const uint256& hashShare : cert.vTallyShareHashes)
        setConnectedTallyShares.insert(hashShare);
    mapEpochTallyCertificates[cert.nEpoch].push_back(cert);
    MarkFinalitySummaryDirty(cert.nEpoch);
    return true;
}

void CFinalityTracker::RecordConflictingNullifierVote(const CFinalityVote& vote)
{
    AssertLockHeld(cs_finality);
    // Observability only. Counted when the held vote for this nullifier names a
    // different block; a re-encoding of the same choice is not an equivocation.
    const CFinalityVote* pHeld = NULL;
    std::map<uint256, CFinalityVote>::const_iterator itHeld = mapConnectedVotes.find(vote.nullifier);
    if (itHeld != mapConnectedVotes.end())
        pHeld = &itHeld->second;
    else if ((itHeld = mapPendingVotes.find(vote.nullifier)) != mapPendingVotes.end())
        pHeld = &itHeld->second;
    if (!pHeld || pHeld->hashBlock == vote.hashBlock)
        return;
    if (pHeld->IsCanonicalEnvelope() && vote.IsCanonicalEnvelope() &&
        IsFinalityHardeningActiveForEpoch(vote.nEpoch))
    {
        CFinalityEquivocationEvidence ev;
        if (ev.FromVotes(*pHeld, vote))
            AddPendingEquivocationEvidence(ev);
    }
    std::set<uint256>& setEpoch = mapEpochEquivocatedVoteNullifiers[pHeld->nEpoch];
    if (setEpoch.size() < (size_t)FINALITY_MAX_VOTES)
        setEpoch.insert(vote.nullifier);
    if (fDebug)
        printf("FINALITY equivocation: epoch=%d nullifier=%s held=%s offered=%s connected=%d\n",
               pHeld->nEpoch,
               vote.nullifier.ToString().substr(0, 10).c_str(),
               pHeld->hashBlock.ToString().substr(0, 10).c_str(),
               vote.hashBlock.ToString().substr(0, 10).c_str(),
               mapConnectedVotes.count(vote.nullifier) ? 1 : 0);
}

bool CFinalityTracker::AddVote(const CFinalityVote& vote, bool fCheckStake, bool fRecordFinality)
{
    if (fCheckStake)
    {
        CTxDB txdb("r");
        std::string strError;
        if (!CheckVote(vote, txdb, &strError, CFinalityVoteContext::Relay()))
        {
            if (fDebug)
                printf("AddVote: rejected finality vote: %s\n", strError.c_str());
            return false;
        }
    }

    LOCK(cs_finality);

    uint256 hashVote = vote.GetHash();
    auto itNullifier = mapVoteHashByNullifier.find(vote.nullifier);
    if (itNullifier != mapVoteHashByNullifier.end() && itNullifier->second == hashVote && !fRecordFinality)
    {
        if (GetBoolArg("-debugfinalityrelay", false))
            printf("FINALITY relay-duplicate fvote=%s nullifier=%s\n",
                   hashVote.ToString().substr(0, 10).c_str(),
                   vote.nullifier.ToString().substr(0, 10).c_str());
        return false;
    }
    if (itNullifier != mapVoteHashByNullifier.end() && itNullifier->second != hashVote)
    {
        RecordConflictingNullifierVote(vote);

        if (!fRecordFinality)
            return false;

        if (mapConnectedVotes.count(vote.nullifier))
            return false;

        auto itPending = mapPendingVotes.find(vote.nullifier);
        if (itPending == mapPendingVotes.end())
            return false;

        // A block-connected vote is authoritative over an unconnected relay
        // candidate with the same nullifier. This keeps local pending state
        // from making otherwise-valid blocks node-order dependent.
        mapPendingVotes.erase(itPending);
        itNullifier->second = hashVote;
    }

    CKeyID voterKeyID;
    bool fHasTransparentVoterKey = false;
    if (!vote.IsPrivate())
    {
        CPubKey regPubKey(vote.vchPubKey);
        if (!regPubKey.IsValid())
            return false;
        voterKeyID = regPubKey.GetID();
        fHasTransparentVoterKey = true;
    }

    if (itNullifier == mapVoteHashByNullifier.end())
    {
        // Reject votes for epochs far beyond current chain tip (DoS protection).
        if (!fRecordFinality)
        {
            int nCurrentEpoch = 0;
            CBlockIndex* pBest = pindexBest;
            if (pBest)
                nCurrentEpoch = GetEpochForHeight(pBest->nHeight);
            if (vote.nEpoch > nCurrentEpoch + 2)
                return false;
        }

        if (mapEpochVotes.count(vote.nEpoch) &&
            (int)mapEpochVotes[vote.nEpoch].size() >= FINALITY_MAX_VOTES)
            return false;

        mapVoteHashByNullifier[vote.nullifier] = hashVote;
        mapPendingVotes[vote.nullifier] = vote;
    }

    if (!fRecordFinality)
        return true;

    if (mapConnectedVotes.count(vote.nullifier))
        return true;

    if (fHasTransparentVoterKey &&
        mapEpochVoters.count(vote.nEpoch) && mapEpochVoters[vote.nEpoch].count(voterKeyID))
        return false;

    mapConnectedVotes[vote.nullifier] = vote;
    mapPendingVotes.erase(vote.nullifier);
    mapEpochVotes[vote.nEpoch].push_back(vote);
    if (fHasTransparentVoterKey)
        mapEpochVoters[vote.nEpoch].insert(voterKeyID);
    if (vote.IsPrivate())
        mapEpochPrivateVoteCount[vote.nEpoch]++;
    else
        mapEpochTransparentVoteCount[vote.nEpoch]++;

    int64_t nPrevWeight = mapEpochVoteWeight.count(vote.nEpoch)
                              ? mapEpochVoteWeight[vote.nEpoch]
                              : 0;
    if (!vote.IsPrivate() && vote.nVoteWeight > 0 && nPrevWeight <= MAX_MONEY - vote.nVoteWeight)
        mapEpochVoteWeight[vote.nEpoch] = nPrevWeight + vote.nVoteWeight;
    else if (!vote.IsPrivate())
        mapEpochVoteWeight[vote.nEpoch] = MAX_MONEY;

    MarkFinalitySummaryDirty(vote.nEpoch);
    return true;
}

bool CFinalityTracker::IsFinalized(int nHeight) const
{
    LOCK(cs_finality);
    return nHeight <= nLastFinalizedHeight;
}

bool CFinalityTracker::CheckFinalityThreshold(int nEpoch, bool fLog)
{
    // Prefer aggregate tally certificates. They are the only consensus path
    // that can promote hidden-weight NullStake votes because individual
    // private votes intentionally reveal no clear stake or reward amounts.
    auto itCerts = mapEpochTallyCertificates.find(nEpoch);
    if (itCerts != mapEpochTallyCertificates.end() && !itCerts->second.empty())
    {
        const CFinalityTallyCertificate* pBestCert = NULL;
        for (const CFinalityTallyCertificate& cert : itCerts->second)
        {
            if (!pBestCert ||
                cert.nTier > pBestCert->nTier ||
                (cert.nTier == pBestCert->nTier && cert.GetSignatureDigest() < pBestCert->GetSignatureDigest()))
                pBestCert = &cert;
        }
        // A NONE-tier certificate is treated as absent, as in
        // ComputeDeterministicEpochTier; the vote path below decides.
        if (pBestCert && pBestCert->nTier != FINALITY_NONE)
        {
            // Counted note votes are voters the certificate counted, exactly as
            // ComputeDeterministicEpochTier counts them; reading only the
            // transparent leg reports an all-private epoch as having no voters.
            int nVoterCount = (int)pBestCert->vVoteNullifiers.size() +
                              (int)pBestCert->nNoteVoteCount;
            return ApplyFinalityDecision(nEpoch, pBestCert->hashBlock, pBestCert->nHeight,
                                         (FinalityTier)pBestCert->nTier, nVoterCount,
                                         pBestCert->nTransparentWinningWeight,
                                         pBestCert->nTransparentActiveWeight,
                                         true, fLog);
        }
    }

    int64_t nEpochVoteWeight = mapEpochVoteWeight.count(nEpoch) ? mapEpochVoteWeight[nEpoch] : 0;

    // Dynamic active-weight finality: the denominator is the active
    // committed vote weight included for this epoch. There is intentionally no
    // absolute stake floor after the DAG/finality fork.
    if (nEpochVoteWeight <= 0)
        return false;

    int nVoterCount = mapEpochVoters.count(nEpoch) ? (int)mapEpochVoters[nEpoch].size() : 0;
    const bool fHardened = IsFinalityHardeningActiveForEpoch(nEpoch);
    if (fHardened && mapEpochVotes.count(nEpoch))
        nVoterCount = GetTransparentVoterUnits(nEpoch, mapEpochVotes[nEpoch]);
    if (nVoterCount < FINALITY_MIN_VOTERS)
    {
        nLastFinalityTier = FINALITY_NONE;
        return false;
    }

    if (!mapEpochVotes.count(nEpoch) || mapEpochVotes[nEpoch].empty())
        return false;

    // Select block with highest cumulative vote weight (deterministic tiebreaker by hash)
    std::map<uint256, int64_t> mapBlockVoteWeight;
    std::map<uint256, int> mapBlockHeight;
    for (const CFinalityVote& v : mapEpochVotes[nEpoch])
    {
        if (v.IsPrivate())
            continue;
        if (v.nVoteWeight > 0 && mapBlockVoteWeight[v.hashBlock] <= MAX_MONEY - v.nVoteWeight)
            mapBlockVoteWeight[v.hashBlock] += v.nVoteWeight;
        mapBlockHeight[v.hashBlock] = v.nHeight;
    }

    uint256 hashFinal = 0;
    int64_t nBestBlockWeight = 0;
    for (const auto& p : mapBlockVoteWeight)
    {
        if (p.second > nBestBlockWeight ||
            (p.second == nBestBlockWeight && (hashFinal == 0 || p.first < hashFinal)))
        {
            nBestBlockWeight = p.second;
            hashFinal = p.first;
        }
    }

    if (hashFinal == 0)
        return false;

    // Determine finality tier based on the winning block's weight vs total
    // active epoch vote weight.
    FinalityTier tier = FINALITY_NONE;
    if (nBestBlockWeight * 3 >= nEpochVoteWeight * 2)      // >= 2/3
        tier = FINALITY_HARD;
    else if (nBestBlockWeight * 2 > nEpochVoteWeight)        // > 1/2, strict
        tier = FINALITY_SOFT;
    else if (nBestBlockWeight * 3 >= nEpochVoteWeight)       // >= 1/3
        tier = FINALITY_TENTATIVE;
    if (fHardened)
        tier = (FinalityTier)ApplyFinalityStakeQuorum(tier, nBestBlockWeight,
                                                       GetFinalityQuorumReference(nEpoch, false));

    int nFinalHeight = mapBlockHeight.count(hashFinal) ? mapBlockHeight[hashFinal] : 0;
    return ApplyFinalityDecision(nEpoch, hashFinal, nFinalHeight, tier, nVoterCount,
                                 nBestBlockWeight, nEpochVoteWeight, false, fLog);
}

bool CFinalityTracker::ComputeDeterministicEpochTier(int nEpoch, bool fHaveEpochCert,
                                                     const CFinalityTallyCertificate& epochBestCert,
                                                     int& nTierOut, uint256& hashWinnerOut,
                                                     int& nWinnerHeightOut, int& nVoterCountOut) const
{
    // Pure and deterministic: derived only from the epoch's own committed blocks
    // [H_E, H_E+K). Does not touch the live streak or the global certificate map.
    LOCK(cs_finality);
    nTierOut = FINALITY_NONE; hashWinnerOut = 0; nWinnerHeightOut = 0; nVoterCountOut = 0;

    // Prefer the epoch's own-block tally certificate (not the global map, so a late
    // cert in a later block cannot change the tier on one path only). A NONE-tier
    // certificate is treated as absent.
    if (fHaveEpochCert && epochBestCert.nEpoch == nEpoch &&
        epochBestCert.nTier != FINALITY_NONE)
    {
        nTierOut = epochBestCert.nTier;
        hashWinnerOut = epochBestCert.hashBlock;
        nWinnerHeightOut = epochBestCert.nHeight;
        // A note vote is a voter the certificate counted; leaving it out would report an
        // epoch as having fewer voters than the tier it carries was computed from.
        nVoterCountOut = (int)epochBestCert.vVoteNullifiers.size() +
                         (int)epochBestCert.nNoteVoteCount;
        return nTierOut != FINALITY_NONE;
    }

    std::map<int, int64_t>::const_iterator itW = mapEpochVoteWeight.find(nEpoch);
    int64_t nEpochVoteWeight = (itW != mapEpochVoteWeight.end()) ? itW->second : 0;
    if (nEpochVoteWeight <= 0)
        return false;

    std::map<int, std::set<CKeyID> >::const_iterator itV = mapEpochVoters.find(nEpoch);
    nVoterCountOut = (itV != mapEpochVoters.end()) ? (int)itV->second.size() : 0;
    const bool fHardened = IsFinalityHardeningActiveForEpoch(nEpoch);
    std::map<int, std::vector<CFinalityVote> >::const_iterator itVotes = mapEpochVotes.find(nEpoch);
    if (fHardened && itVotes != mapEpochVotes.end())
        nVoterCountOut = GetTransparentVoterUnits(nEpoch, itVotes->second);
    if (nVoterCountOut < FINALITY_MIN_VOTERS)
        return false;

    if (itVotes == mapEpochVotes.end() || itVotes->second.empty())
        return false;

    std::map<uint256, int64_t> mapBlockVoteWeight;
    std::map<uint256, int> mapBlockHeightLocal;
    for (const CFinalityVote& v : itVotes->second)
    {
        if (v.IsPrivate())
            continue;
        if (v.nVoteWeight > 0 && mapBlockVoteWeight[v.hashBlock] <= MAX_MONEY - v.nVoteWeight)
            mapBlockVoteWeight[v.hashBlock] += v.nVoteWeight;
        mapBlockHeightLocal[v.hashBlock] = v.nHeight;
    }

    int64_t nBestBlockWeight = 0;
    for (const std::pair<const uint256, int64_t>& p : mapBlockVoteWeight)
    {
        if (p.second > nBestBlockWeight ||
            (p.second == nBestBlockWeight && (hashWinnerOut == 0 || p.first < hashWinnerOut)))
        {
            nBestBlockWeight = p.second;
            hashWinnerOut = p.first;
        }
    }
    if (hashWinnerOut == 0)
        return false;

    if (nBestBlockWeight * 3 >= nEpochVoteWeight * 2)
        nTierOut = FINALITY_HARD;
    else if (nBestBlockWeight * 2 > nEpochVoteWeight)
        nTierOut = FINALITY_SOFT;
    else if (nBestBlockWeight * 3 >= nEpochVoteWeight)
        nTierOut = FINALITY_TENTATIVE;
    if (fHardened)
        nTierOut = ApplyFinalityStakeQuorum(nTierOut, nBestBlockWeight,
                                            GetFinalityQuorumReference(nEpoch, false));

    nWinnerHeightOut = mapBlockHeightLocal.count(hashWinnerOut) ? mapBlockHeightLocal[hashWinnerOut] : 0;
    return nTierOut != FINALITY_NONE;
}

bool CFinalityTracker::ApplyFinalityDecision(int nEpoch, const uint256& hashFinal, int nFinalHeight,
                                             FinalityTier tier, int nVoterCount,
                                             int64_t nBestBlockWeight, int64_t nEpochVoteWeight,
                                             bool fFromCertificate, bool fLog)
{
    nLastFinalityTier = tier;

    if (tier >= FINALITY_HARD)
    {
        if (nLastHardEpoch == nEpoch)
        {
            // Same epoch was already counted; keep current streak.
        }
        else if (nLastHardEpoch >= 0 && nEpoch == nLastHardEpoch + 1)
        {
            nConsecutiveHardEpochs++;
            nLastHardEpoch = nEpoch;
        }
        else
        {
            nConsecutiveHardEpochs = 1;
            nLastHardEpoch = nEpoch;
        }

        if (nFinalHeight > nPendingFinalizedHeight)
        {
            nPendingFinalizedHeight = nFinalHeight;
            hashPendingFinalized = hashFinal;
        }

        if (nConsecutiveHardEpochs >= FINALITY_CONFIRMATION_EPOCHS &&
            nPendingFinalizedHeight > nLastFinalizedHeight)
        {
            nLastFinalizedHeight = nPendingFinalizedHeight;
            hashLastFinalized = hashPendingFinalized;
            if (fLog)
                printf("FINALITY: CONFIRMED at height %d after %d consecutive HARD epochs (hash=%s, voters=%d, source=%s)\n",
                       nLastFinalizedHeight, nConsecutiveHardEpochs,
                       hashLastFinalized.ToString().substr(0, 20).c_str(),
                       nVoterCount,
                       fFromCertificate ? "tally-certificate" : "transparent-votes");
        }
        else
        {
            if (fLog)
                printf("FINALITY: Epoch %d HARD (%d/%d confirmations) at height %d (block_weight=%s, epoch_weight=%s, voters=%d, source=%s)\n",
                       nEpoch, nConsecutiveHardEpochs, FINALITY_CONFIRMATION_EPOCHS,
                       nFinalHeight,
                       FormatMoney(nBestBlockWeight).c_str(),
                       FormatMoney(nEpochVoteWeight).c_str(),
                       nVoterCount,
                       fFromCertificate ? "tally-certificate" : "transparent-votes");
        }
        return nConsecutiveHardEpochs >= FINALITY_CONFIRMATION_EPOCHS;
    }
    else
    {
        // Non-HARD epoch breaks the consecutive streak
        nConsecutiveHardEpochs = 0;
        nLastHardEpoch = -1;

        if (tier >= FINALITY_SOFT && fLog)
        {
            printf("FINALITY: Epoch %d SOFT at height %d (block_weight=%s, epoch_weight=%s, voters=%d, source=%s)\n",
                   nEpoch, nFinalHeight,
                   FormatMoney(nBestBlockWeight).c_str(),
                   FormatMoney(nEpochVoteWeight).c_str(),
                   nVoterCount,
                   fFromCertificate ? "tally-certificate" : "transparent-votes");
        }
        else if (tier >= FINALITY_TENTATIVE && fDebug && fLog)
        {
            printf("FINALITY: Epoch %d tentative at height %d (voters=%d, source=%s)\n",
                   nEpoch, nFinalHeight, nVoterCount,
                   fFromCertificate ? "tally-certificate" : "transparent-votes");
        }
    }

    return false;
}

std::vector<CFinalityVote> CFinalityTracker::GetPendingVotes(int nEpoch) const
{
    LOCK(cs_finality);
    std::vector<CFinalityVote> vOut;
    for (std::map<uint256, CFinalityVote>::const_iterator it = mapPendingVotes.begin();
         it != mapPendingVotes.end(); ++it)
        if (it->second.nEpoch == nEpoch)
            vOut.push_back(it->second);
    return vOut;
}

void CFinalityTracker::GetConnectedVoteKeyIDs(std::set<CKeyID>& setOut) const
{
    LOCK(cs_finality);
    for (const auto& pair : mapConnectedVotes)
    {
        if (pair.second.IsPrivate() || pair.second.vchPubKey.empty())
            continue;
        setOut.insert(CPubKey(pair.second.vchPubKey).GetID());
    }
}

std::vector<CFinalityVote> CFinalityTracker::GetEpochVotes(int nEpoch) const
{
    LOCK(cs_finality);
    auto it = mapEpochVotes.find(nEpoch);
    if (it != mapEpochVotes.end())
        return it->second;
    return std::vector<CFinalityVote>();
}

std::vector<CFinalityVote> CFinalityTracker::GetConnectedEpochVotes(int nEpoch) const
{
    LOCK(cs_finality);
    std::vector<CFinalityVote> vVotes;
    std::set<uint256> setNullifiers;

    // Connected (on-chain) votes ONLY. The cert producer must cover exactly the
    // connected set the validator checks under R3; unioning mapPendingVotes (relay
    // state) here would let a single relayed-but-unconnected vote force every cert
    // to over-cover and be rejected at connect -> finality stall.
    std::map<int, std::vector<CFinalityVote> >::const_iterator itEpoch =
        mapEpochVotes.find(nEpoch);
    if (itEpoch != mapEpochVotes.end())
    {
        for (const CFinalityVote& vote : itEpoch->second)
        {
            if (setNullifiers.insert(vote.nullifier).second)
                vVotes.push_back(vote);
        }
    }

    return vVotes;
}

int64_t CFinalityTracker::GetEpochVoteWeight(int nEpoch) const
{
    LOCK(cs_finality);
    auto it = mapEpochVoteWeight.find(nEpoch);
    if (it != mapEpochVoteWeight.end())
        return it->second;
    return 0;
}

int CFinalityTracker::GetEpochVoteCount(int nEpoch) const
{
    LOCK(cs_finality);
    auto it = mapEpochVotes.find(nEpoch);
    if (it != mapEpochVotes.end())
        return (int)it->second.size();
    return 0;
}

int CFinalityTracker::GetEpochVoterCount(int nEpoch) const
{
    LOCK(cs_finality);
    auto it = mapEpochVoters.find(nEpoch);
    if (it != mapEpochVoters.end())
        return (int)it->second.size();
    return 0;
}

void CFinalityTracker::GetEpochVoteModeCounts(int nEpoch, int& nTransparentVotes, int& nPrivateVotes) const
{
    LOCK(cs_finality);
    std::map<int, int>::const_iterator itTransparent = mapEpochTransparentVoteCount.find(nEpoch);
    std::map<int, int>::const_iterator itPrivate = mapEpochPrivateVoteCount.find(nEpoch);
    nTransparentVotes = (itTransparent != mapEpochTransparentVoteCount.end()) ? itTransparent->second : 0;
    nPrivateVotes = (itPrivate != mapEpochPrivateVoteCount.end()) ? itPrivate->second : 0;
}

std::vector<CFinalityTallyCertificate> CFinalityTracker::GetEpochTallyCertificates(int nEpoch) const
{
    LOCK(cs_finality);
    auto it = mapEpochTallyCertificates.find(nEpoch);
    if (it != mapEpochTallyCertificates.end())
        return it->second;
    return std::vector<CFinalityTallyCertificate>();
}

std::vector<CFinalityTallyShare> CFinalityTracker::GetEpochTallyShares(int nEpoch) const
{
    LOCK(cs_finality);
    std::vector<CFinalityTallyShare> vShares;
    for (const auto& pair : mapTallyShares)
    {
        if (pair.second.nEpoch == nEpoch)
            vShares.push_back(pair.second);
    }
    return vShares;
}

std::vector<CFinalityTallyAggregatePartial> CFinalityTracker::GetEpochTallyAggregatePartials(int nEpoch) const
{
    LOCK(cs_finality);
    std::vector<CFinalityTallyAggregatePartial> vPartials;
    for (const auto& pair : mapTallyAggregatePartials)
    {
        if (pair.second.nEpoch == nEpoch)
            vPartials.push_back(pair.second);
    }
    return vPartials;
}

int CFinalityTracker::GetEpochTallyShareCount(int nEpoch) const
{
    LOCK(cs_finality);
    int nCount = 0;
    for (const auto& pair : mapTallyShares)
    {
        if (pair.second.nEpoch == nEpoch)
            nCount++;
    }
    return nCount;
}

int CFinalityTracker::GetEpochTallyAggregatePartialCount(int nEpoch) const
{
    LOCK(cs_finality);
    int nCount = 0;
    for (const auto& pair : mapTallyAggregatePartials)
    {
        if (pair.second.nEpoch == nEpoch)
            nCount++;
    }
    return nCount;
}

std::vector<CKeyID> CFinalityTracker::GetEpochVoters(int nEpoch) const
{
    LOCK(cs_finality);
    std::vector<CKeyID> vVoters;
    auto it = mapEpochVoters.find(nEpoch);
    if (it == mapEpochVoters.end())
        return vVoters;
    vVoters.insert(vVoters.end(), it->second.begin(), it->second.end());
    return vVoters;
}

int CFinalityTracker::GetPendingVoteCount() const
{
    LOCK(cs_finality);
    return (int)mapPendingVotes.size();
}

bool CFinalityTracker::HasVoteNullifier(const uint256& nullifier) const
{
    LOCK(cs_finality);
    return mapVoteHashByNullifier.count(nullifier) != 0;
}

int64_t CFinalityTracker::GetPendingRewardTotal() const
{
    LOCK(cs_finality);
    int64_t nTotal = 0;
    for (const auto& pair : mapPendingVotes)
    {
        if (pair.second.nReward > 0 && nTotal <= MAX_MONEY - pair.second.nReward)
            nTotal += pair.second.nReward;
        else
            nTotal = MAX_MONEY;
    }
    return nTotal;
}

std::vector<CFinalityVote> CFinalityTracker::GetPendingVotesForBlock(int nBlockHeight, unsigned int nMaxVotes) const
{
    LOCK(cs_finality);

    std::vector<CFinalityVote> vVotes;
    int nBlockEpoch = GetEpochForHeight(nBlockHeight);
    if (IsBoundaryAActiveAtHeight(nBlockHeight))
    {
        std::map<int, std::vector<CFinalityVote> >::const_iterator itConnected =
            mapEpochVotes.find(nBlockEpoch);
        const size_t nConnected = itConnected == mapEpochVotes.end()
            ? 0 : itConnected->second.size();
        if (nConnected >= FINALITY_CANONICAL_CERT_MAX_NULLIFIERS)
            return vVotes;
        nMaxVotes = std::min<unsigned int>(
            nMaxVotes,
            FINALITY_CANONICAL_CERT_MAX_NULLIFIERS - nConnected);
    }
    for (const auto& pair : mapPendingVotes)
    {
        const CFinalityVote& vote = pair.second;
        if (vote.IsCanonicalEnvelope() !=
            IsBoundaryAActiveAtHeight(nBlockHeight))
            continue;
        if (vote.nEpoch > nBlockEpoch)
            continue;
        if (vote.nEpoch + 2 < nBlockEpoch)
            continue;
        // R1: only offer a vote whose inclusion window [H_E, H_E+K) covers this
        // block height, so the produced block passes connect-time CheckVote.
        if (nBlockHeight >= FORK_HEIGHT_VOTESET_ROOT)
        {
            int nBoundary = GetEpochBoundaryHeight(vote.nEpoch, nBlockHeight);
            if (nBlockHeight < nBoundary ||
                nBlockHeight >= nBoundary + GetFinalityVoteInclusionWindow(nBoundary))
                continue;
        }
        vVotes.push_back(vote);
        if (vVotes.size() >= nMaxVotes)
            break;
    }
    return vVotes;
}

bool CFinalityTracker::CheckCanonicalVoteSetCapacity(
    const std::vector<CFinalityVote>& vBlockVotes, int nBlockHeight,
    std::string* pstrError) const
{
    if (pstrError)
        pstrError->clear();
    if (!IsBoundaryAActiveAtHeight(nBlockHeight))
        return true;

    LOCK(cs_finality);
    std::map<int, std::set<uint256> > mapEpochNullifiers;
    for (std::vector<CFinalityVote>::const_iterator it = vBlockVotes.begin();
         it != vBlockVotes.end(); ++it)
    {
        std::map<int, std::set<uint256> >::iterator cached =
            mapEpochNullifiers.find(it->nEpoch);
        if (cached == mapEpochNullifiers.end())
        {
            std::set<uint256>& setExisting =
                mapEpochNullifiers[it->nEpoch];
            std::map<int, std::vector<CFinalityVote> >::const_iterator eit =
                mapEpochVotes.find(it->nEpoch);
            if (eit != mapEpochVotes.end())
                for (std::vector<CFinalityVote>::const_iterator vit =
                         eit->second.begin(); vit != eit->second.end(); ++vit)
                    setExisting.insert(vit->nullifier);
            cached = mapEpochNullifiers.find(it->nEpoch);
        }
        std::set<uint256>& setEpoch = cached->second;
        setEpoch.insert(it->nullifier);
        if (setEpoch.size() > FINALITY_CANONICAL_CERT_MAX_NULLIFIERS)
        {
            if (pstrError)
                *pstrError = strprintf(
                    "epoch %d canonical vote set exceeds %u entries",
                    it->nEpoch, FINALITY_CANONICAL_CERT_MAX_NULLIFIERS);
            return false;
        }
    }
    return true;
}

// Whether a block at nBlockHeight may offer cert at all, before any validation.
static bool TallyCertificateOfferableAt(const CFinalityTallyCertificate& cert, int nBlockHeight)
{
    if (cert.IsCanonicalEnvelope() != IsBoundaryAActiveAtHeight(nBlockHeight))
        return false;
    const int nBlockEpoch = GetEpochForHeight(nBlockHeight);
    if (cert.nEpoch > nBlockEpoch)
        return false;
    // Staleness bound aligned with the connect-time R2 rule (and the HARD
    // streak depth) so the miner offers exactly the certs a block can embed.
    if (cert.nEpoch + FINALITY_CONFIRMATION_EPOCHS < nBlockEpoch)
        return false;
    if (IsPrivateFinalityActiveForEpoch(cert.nEpoch) && cert.nEpoch != nBlockEpoch)
        return false;
    // R2: only offer a cert at/after its vote-inclusion window close, matching
    // connect-time CheckTallyCertificate so the produced block validates
    // everywhere.
    if (nBlockHeight >= FORK_HEIGHT_VOTESET_ROOT)
    {
        int nBoundary = GetEpochBoundaryHeight(cert.nEpoch, nBlockHeight);
        if (nBlockHeight < nBoundary + GetFinalityVoteSetCloseOffset(nBoundary))
            return false;
    }
    return true;
}

std::vector<CFinalityTallyCertificate> CFinalityTracker::GetPendingTallyCertificatesForBlock(int nBlockHeight, unsigned int nMaxCerts) const
{
    LOCK(cs_finality);

    std::vector<CFinalityTallyCertificate> vCerts;
    for (const auto& pair : mapPendingTallyCertificates)
    {
        const CFinalityTallyCertificate& cert = pair.second;
        if (!TallyCertificateOfferableAt(cert, nBlockHeight))
            continue;
        vCerts.push_back(cert);
        if (vCerts.size() >= nMaxCerts)
            break;
    }
    return vCerts;
}

std::vector<CFinalityTallyCertificate> CFinalityTracker::SelectTallyCertificatesForBlock(
    CTxDB& txdb, int nBlockHeight, const std::vector<CFinalityVote>* pvBlockVotes,
    const CBlockIndex* pindexPrev, unsigned int nMaxCerts) const
{
    return SelectValidTallyCertificates(
        txdb, nBlockHeight, pvBlockVotes, pindexPrev, nMaxCerts,
        GetPendingTallyCertificatesForBlock(nBlockHeight,
                                            std::numeric_limits<unsigned int>::max()));
}

std::vector<CFinalityTallyCertificate> CFinalityTracker::GetSelfBuiltTallyCertificatesForBlock(
    int nBlockHeight) const
{
    std::vector<CFinalityTallyCertificate> vOut;
    const int nTipHeight = nBlockHeight - 1;
    if (nTipHeight < FORK_HEIGHT_DAG || !UseCanonicalFinalityTrafficForTip(nTipHeight))
        return vOut;
    // The producer's epochs: the previous one, and the current one once its window
    // is closed.
    const int nCurrentEpoch = GetEpochForHeight(nTipHeight);
    std::vector<int> vEpochs;
    if (nCurrentEpoch > 0)
        vEpochs.push_back(nCurrentEpoch - 1);
    if (IsFinalityVoteWindowClosedForTip(nCurrentEpoch, nTipHeight))
        vEpochs.push_back(nCurrentEpoch);
    for (int nEpoch : vEpochs)
    {
        const std::vector<CFinalityTallyCertificate> vBuilt =
            BuildConnectedTallyCertificates(*this, nEpoch, nTipHeight);
        for (const CFinalityTallyCertificate& cert : vBuilt)
        {
            if (!TallyCertificateOfferableAt(cert, nBlockHeight))
                continue;
            {
                // Already carried on this chain.
                LOCK(cs_finality);
                if (mapConnectedTallyCertificates.count(cert.GetHash()) ||
                    mapConnectedTallyCertificateByContext.count(
                        FinalityCertificateAutomationContextHash(cert)))
                    continue;
            }
            vOut.push_back(cert);
        }
    }
    return vOut;
}

std::vector<CFinalityTallyCertificate> CFinalityTracker::SelectTallyCertificatesForTemplate(
    CTxDB& txdb, int nBlockHeight, const std::vector<CFinalityVote>* pvBlockVotes,
    const CBlockIndex* pindexPrev, unsigned int nMaxCerts) const
{
    // The pending set plus what this node builds from its own connected view, so a
    // builder that missed the relay still carries the epoch's certificate.
    std::vector<CFinalityTallyCertificate> vCandidates =
        GetPendingTallyCertificatesForBlock(nBlockHeight,
                                            std::numeric_limits<unsigned int>::max());
    std::set<uint256> setHave;
    for (const CFinalityTallyCertificate& cert : vCandidates)
        setHave.insert(cert.GetHash());
    std::set<uint256> setSelfOnly;
    for (const CFinalityTallyCertificate& cert : GetSelfBuiltTallyCertificatesForBlock(nBlockHeight))
        if (setHave.insert(cert.GetHash()).second)
        {
            vCandidates.push_back(cert);
            setSelfOnly.insert(cert.GetHash());
        }
    const std::vector<CFinalityTallyCertificate> vSelected =
        SelectValidTallyCertificates(txdb, nBlockHeight, pvBlockVotes, pindexPrev, nMaxCerts,
                                     vCandidates);
    if (fDebug)
        for (const CFinalityTallyCertificate& cert : vSelected)
            if (setSelfOnly.count(cert.GetHash()))
                printf("CreateNewBlock: self-built tally certificate %s epoch %d version %d "
                       "tier=%d note_votes=%u signers=%u\n",
                       cert.GetHash().ToString().c_str(), cert.nEpoch, cert.nVersion,
                       cert.nTier, (unsigned int)cert.nNoteVoteCount,
                       (unsigned int)cert.vSignerIndexes.size());
    return vSelected;
}

std::vector<CFinalityTallyCertificate> CFinalityTracker::SelectValidTallyCertificates(
    CTxDB& txdb, int nBlockHeight, const std::vector<CFinalityVote>* pvBlockVotes,
    const CBlockIndex* pindexPrev, unsigned int nMaxCerts,
    const std::vector<CFinalityTallyCertificate>& vCandidates) const
{
    // Validate before capping: a cap over unvalidated candidates lets relay-valid
    // certificates that no block can carry displace the one that it can.
    const bool fNoPrivate = IsLegacyPrivacyPolicyDisabled() ||
                            IsBoundaryAActiveAtHeight(nBlockHeight);
    std::vector<CFinalityTallyCertificate> vValid;
    for (const CFinalityTallyCertificate& cert : vCandidates)
    {
        if (cert.HasPrivateWeight() && fNoPrivate)
            continue;
        std::string strError;
        if (!CheckTallyCertificate(cert, txdb, &strError, pvBlockVotes, false, nBlockHeight,
                                   false, NULL, pindexPrev))
        {
            printf("CreateNewBlock: excluding finality tally certificate %s: %s\n",
                   cert.GetHash().ToString().substr(0, 20).c_str(), strError.c_str());
            continue;
        }
        vValid.push_back(cert);
    }

    // Newest epoch first; within an epoch, the certificate the epoch record selects.
    std::sort(vValid.begin(), vValid.end(),
              [](const CFinalityTallyCertificate& a, const CFinalityTallyCertificate& b) {
                  if (a.nEpoch != b.nEpoch)
                      return a.nEpoch > b.nEpoch;
                  return FinalityCertificateOutranks(a, b);
              });
    std::vector<CFinalityTallyCertificate> vSelected;
    std::set<int> setEpochs;
    std::set<uint256> setSelected;
    for (const CFinalityTallyCertificate& cert : vValid)
    {
        if (vSelected.size() >= nMaxCerts)
            break;
        if (!setEpochs.insert(cert.nEpoch).second)
            continue;
        vSelected.push_back(cert);
        setSelected.insert(cert.GetHash());
    }
    for (const CFinalityTallyCertificate& cert : vValid)
    {
        if (vSelected.size() >= nMaxCerts)
            break;
        if (setSelected.insert(cert.GetHash()).second)
            vSelected.push_back(cert);
    }
    return vSelected;
}

size_t CFinalityTracker::GetPendingTallyCertificateCount(int nEpoch) const
{
    LOCK(cs_finality);
    size_t nCount = 0;
    for (const auto& pair : mapPendingTallyCertificates)
        if (pair.second.nEpoch == nEpoch)
            nCount++;
    return nCount;
}

void CFinalityTracker::PrunePendingTallyCertificates(int nNextHeight)
{
    std::vector<CFinalityTallyCertificate> vRecheck;
    {
        LOCK(cs_finality);
        const int nNextEpoch = GetEpochForHeight(nNextHeight);
        for (std::map<uint256, CFinalityTallyCertificate>::iterator it =
                 mapPendingTallyCertificates.begin();
             it != mapPendingTallyCertificates.end(); )
        {
            if (it->second.nEpoch + FINALITY_CONFIRMATION_EPOCHS < nNextEpoch)
                mapPendingTallyCertificates.erase(it++);
            else
                ++it;
        }
        if (!fPendingCertsNeedRecheck)
            return;
        fPendingCertsNeedRecheck = false;
        for (const auto& pair : mapPendingTallyCertificates)
            vRecheck.push_back(pair.second);
    }

    // After a vote disconnect, re-run the relay check on the current branch and drop what it
    // refuses.
    CTxDB txdb("r");
    std::vector<uint256> vDrop;
    for (const CFinalityTallyCertificate& cert : vRecheck)
        if (!CheckTallyCertificate(cert, txdb, NULL))
            vDrop.push_back(cert.GetHash());
    if (vDrop.empty())
        return;
    LOCK(cs_finality);
    for (const uint256& hash : vDrop)
        mapPendingTallyCertificates.erase(hash);
}

std::vector<CFinalityTallyShare> CFinalityTracker::GetPendingTallySharesForBlock(int nBlockHeight, unsigned int nMaxShares,
                                                                                 const std::vector<CFinalityVote>* pvBlockVotes) const
{
    LOCK(cs_finality);

    std::vector<CFinalityTallyShare> vShares;
    int nBlockEpoch = GetEpochForHeight(nBlockHeight);
    for (const auto& pair : mapTallyShares)
    {
        if (setConnectedTallyShares.count(pair.first))
            continue;
        const CFinalityTallyShare& share = pair.second;
        if (share.nEpoch > nBlockEpoch)
            continue;
        if (share.nEpoch + 2 < nBlockEpoch)
            continue;
        // Only offer shares whose vote is connected or embedded in this block;
        // relay-only votes would fail block-context CheckTallyShare.
        std::string strError;
        if (!CheckTallyShare(share, &strError, pvBlockVotes, false, nBlockHeight))
        {
            if (fDebug)
                printf("GetPendingTallySharesForBlock: skipping share %s: %s\n",
                       pair.first.ToString().substr(0,20).c_str(), strError.c_str());
            continue;
        }
        vShares.push_back(share);
        if (vShares.size() >= nMaxShares)
            break;
    }
    return vShares;
}

bool CFinalityTracker::ConnectBlockVotes(CTxDB& txdb, const uint256& hashBlock,
                                        const std::vector<CFinalityVote>& vVotes,
                                        const CFinalityVoteContext& ctx,
                                        FinalityResult* pResult)
{
    const int nBlockHeight = ctx.Height();
    if (pResult)
        *pResult = FINALITY_RESULT_INVALID;
    if (vVotes.empty())
        return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);

    std::set<uint256> setBlockNullifiers;
    if (!CheckCanonicalVoteSetCapacity(vVotes, nBlockHeight))
        return ReturnFinalityResult(pResult, FINALITY_RESULT_INVALID, false);

    // Complete deterministic preflight before mutating tracker state.  In
    // particular, a bad later vote must not leave earlier votes from the same
    // rejected block visible until the outer transaction-abort recovery runs.
    for (const CFinalityVote& vote : vVotes)
    {
        if (!setBlockNullifiers.insert(vote.nullifier).second)
            return false;

        // An alternative carrier must not overwrite the value already committed for a
        // nullifier. The point read observes the active batch, covering multi-block reorgs.
        bool fExistingCarrier = false;
        {
            LOCK(cs_finality);
            fExistingCarrier =
                mapConnectedVotes.count(vote.nullifier) != 0;
        }
        if (fExistingCarrier)
        {
            CFinalityVote persisted;
            if (!txdb.ReadFinalityVote(vote.nullifier, persisted))
                return ReturnFinalityResult(
                    pResult, FINALITY_RESULT_LOCAL_STATE, false);
            if (!FinalityVotesHaveSameSemanticIdentity(vote, persisted))
                return ReturnFinalityResult(
                    pResult, FINALITY_RESULT_INVALID, false);
        }

        std::string strError;
        FinalityResult checkResult = FINALITY_RESULT_INVALID;
        if (!CheckVote(vote, txdb, &strError, ctx, &checkResult))
        {
            if (fDebug)
                printf("ConnectBlockVotes: rejected vote in block %s: %s\n",
                       hashBlock.ToString().substr(0,20).c_str(), strError.c_str());
            return ReturnFinalityResult(pResult, checkResult, false);
        }
    }

    std::vector<std::vector<CKeyID> > vControlKeys(vVotes.size());
    for (size_t i = 0; i < vVotes.size(); i++)
        if (IsFinalityHardeningActiveForEpoch(vVotes[i].nEpoch) && !vVotes[i].IsPrivate() &&
            !ResolveVoteControlKeys(vVotes[i], txdb, vControlKeys[i]))
            return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    for (size_t i = 0; i < vVotes.size(); i++)
    {
        const CFinalityVote& vote = vVotes[i];
        if (IsFinalityHardeningActiveForEpoch(vote.nEpoch) && !vote.IsPrivate())
            SetVoteControlKeys(vote.nullifier, vControlKeys[i]);
        if (!AddVote(vote, false, true))
            return ReturnFinalityResult(pResult, FINALITY_RESULT_INVALID, false);
        if (!txdb.WriteFinalityVote(vote.nullifier, vote))
            return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    }

    LOCK(cs_finality);
    std::vector<uint256>& vNullifiers = mapBlockConnectedVoteNullifiers[hashBlock];
    vNullifiers.clear();   // idempotent: never append to a stale/reloaded entry
    for (const CFinalityVote& vote : vVotes)
        vNullifiers.push_back(vote.nullifier);
    // Persist the per-block connected-carrier index so the still-connected-elsewhere
    // teardown (DisconnectBlockVotes) and the connect-time coverage rule (R3) stay a
    // pure function of the connected chain across restart: without it a post-restart
    // reorg would mis-tear-down a vote carried by multiple connected DAG blocks and
    // diverge mapEpochVotes from a fresh-sync node.
    if (!txdb.WriteFinalityConnectedVoteBlock(hashBlock, vNullifiers))
    {
        mapBlockConnectedVoteNullifiers.erase(hashBlock);
        return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    }
    int nEarliestEpoch = vVotes[0].nEpoch;
    for (std::vector<CFinalityVote>::const_iterator it = vVotes.begin();
         it != vVotes.end(); ++it)
        nEarliestEpoch = std::min(nEarliestEpoch, it->nEpoch);
    if (!RecomputeFinalityStateFromEpoch(nEarliestEpoch))
        return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);

    return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);
}

bool CFinalityTracker::DisconnectBlockVotes(CTxDB& txdb, const uint256& hashBlock, const std::vector<CFinalityVote>& vVotes)
{
    if (vVotes.empty())
        return true;

    LOCK(cs_finality);
    fPendingCertsNeedRecheck = true;
    nPendingCertsDisconnects++;
    for (const CFinalityVote& vote : vVotes)
    {
        // A vote may be carried by several connected blocks but is recorded once; tear
        // it down only when the last carrier disconnects. Mirrors DisconnectBlockTallyShares.
        bool fStillConnected = false;
        for (const auto& pair : mapBlockConnectedVoteNullifiers)
        {
            if (pair.first == hashBlock)
                continue;
            if (std::find(pair.second.begin(), pair.second.end(), vote.nullifier) != pair.second.end())
            {
                fStillConnected = true;
                break;
            }
        }
        if (fStillConnected)
            continue;

        if (!txdb.EraseFinalityVote(vote.nullifier))
            return false;

        mapPendingVotes.erase(vote.nullifier);
        mapConnectedVotes.erase(vote.nullifier);
        mapVoteHashByNullifier.erase(vote.nullifier);
        mapVoteControlKeys.erase(vote.nullifier);
        if (vote.IsPrivate())
        {
            if (mapEpochPrivateVoteCount.count(vote.nEpoch) && mapEpochPrivateVoteCount[vote.nEpoch] > 0)
                mapEpochPrivateVoteCount[vote.nEpoch]--;
        }
        else
        {
            if (mapEpochTransparentVoteCount.count(vote.nEpoch) && mapEpochTransparentVoteCount[vote.nEpoch] > 0)
                mapEpochTransparentVoteCount[vote.nEpoch]--;
        }

        auto itVotes = mapEpochVotes.find(vote.nEpoch);
        if (itVotes != mapEpochVotes.end())
        {
            uint256 hashVote = vote.GetHash();
            auto& vEpochVotes = itVotes->second;
            vEpochVotes.erase(std::remove_if(vEpochVotes.begin(), vEpochVotes.end(),
                                             [&](const CFinalityVote& v) { return v.GetHash() == hashVote; }),
                              vEpochVotes.end());
            if (vEpochVotes.empty())
                mapEpochVotes.erase(itVotes);
        }

        CPubKey pubkey(vote.vchPubKey);
        if (!vote.IsPrivate() && pubkey.IsValid())
        {
            auto itVoters = mapEpochVoters.find(vote.nEpoch);
            if (itVoters != mapEpochVoters.end())
            {
                itVoters->second.erase(pubkey.GetID());
                if (itVoters->second.empty())
                    mapEpochVoters.erase(itVoters);
            }
        }

        int64_t nPrevWeight = mapEpochVoteWeight.count(vote.nEpoch) ? mapEpochVoteWeight[vote.nEpoch] : 0;
        if (nPrevWeight > vote.nVoteWeight)
            mapEpochVoteWeight[vote.nEpoch] = nPrevWeight - vote.nVoteWeight;
        else
            mapEpochVoteWeight.erase(vote.nEpoch);
        MarkFinalitySummaryDirty(vote.nEpoch);
    }
    mapBlockConnectedVoteNullifiers.erase(hashBlock);
    if (!txdb.EraseFinalityConnectedVoteBlock(hashBlock))
        return false;
    int nEarliestEpoch = vVotes[0].nEpoch;
    for (std::vector<CFinalityVote>::const_iterator it = vVotes.begin();
         it != vVotes.end(); ++it)
        nEarliestEpoch = std::min(nEarliestEpoch, it->nEpoch);
    return RecomputeFinalityStateFromEpoch(nEarliestEpoch);
}

bool CFinalityTracker::CheckNoteVoteForContext(const CNoteFinalityVote& vote, CTxDB& txdb,
                                               std::string* pstrError,
                                               const CFinalityVoteContext& ctx,
                                               FinalityResult* pResult) const
{
    const int nContextHeight = ctx.Height();
    auto reject = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return ReturnFinalityResult(pResult, FINALITY_RESULT_INVALID, false);
    };
    auto localState = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    };

    if (pResult)
        *pResult = FINALITY_RESULT_INVALID;

    const int nEffectiveContextHeight = nContextHeight >= 0
        ? nContextHeight
        : (nBestHeight == std::numeric_limits<int>::max()
               ? nBestHeight : nBestHeight + 1);
    if (!IsIV5NoteVoteActiveAtHeight(nEffectiveContextHeight))
        return reject("note finality votes are not active at this height");

    if (GetEpochForHeight(vote.nHeight) != vote.nEpoch ||
        GetEpochBoundaryHeight(vote.nEpoch, vote.nHeight) != vote.nHeight)
        return reject("note vote height is not this epoch boundary");

    // R1: an epoch-E note vote is block-valid only inside E's own [H_E, H_E+K_note)
    // blocks, which is what freezes the connected vote set a certificate has to cover.
    if (nContextHeight >= 0)
    {
        int nBoundary = GetEpochBoundaryHeight(vote.nEpoch, nContextHeight);
        if (nContextHeight < nBoundary ||
            nContextHeight >= nBoundary + FINALITY_NOTE_VOTE_INCLUSION_WINDOW)
            return reject("note finality vote outside epoch vote-inclusion window");
    }

    // At relay, a missing named block is node-local state, not invalidity. In a chain
    // context the named block must be an indexed ancestor on every node, so a miss is
    // invalid everywhere and must not map to a transient failure.
    std::map<uint256, CBlockIndex*>::iterator miEpoch = mapBlockIndex.find(vote.hashBlock);
    if (miEpoch == mapBlockIndex.end())
        return ctx.IsRelay() ? localState("note vote epoch block is not known")
                             : reject("note vote epoch block is not known");
    // Local corruption in either context, and unreachable by a peer, so it stays transient.
    if (miEpoch->second == NULL)
        return localState("note vote epoch block index entry is corrupt");
    CBlockIndex* pEpochBlock = miEpoch->second;
    if (pEpochBlock->nHeight != vote.nHeight)
        return reject("note vote epoch block height mismatch");
    if (!pEpochBlock->IsProofOfWork())
        return reject("note finality votes must target proof-of-work epoch blocks");
    // Presence in the global index is not membership of this chain: a boundary block from
    // a sibling branch is indexed too.
    if (const CBlockIndex* pAnchor = ctx.AnchorTip())
    {
        if (GetFinalityAncestorOnChain(pAnchor, vote.nHeight,
                                       FINALITY_ANCESTOR_MAX_WALK) != pEpochBlock)
            return reject("note vote epoch block is not an ancestor of the including block");
    }

    // The payload rule (run by ConnectInputs) binds an operation-10 vote to epoch state
    // E-1; the record only has to find that same state. No finalized epoch is required,
    // matching the payload rule.
    CEpochState finalizedEpochState;
    if (nContextHeight >= 0)
    {
        if (vote.nEpoch < 1 || pEpochBlock->pprev == NULL)
            return reject("note vote names an epoch with no predecessor to anchor to");
        if (!txdb.ReadEpochState(vote.nEpoch - 1, finalizedEpochState) ||
            finalizedEpochState.nEpoch != vote.nEpoch - 1 ||
            finalizedEpochState.nHeightEnd != vote.nHeight - 1 ||
            finalizedEpochState.hashBoundaryBlock != pEpochBlock->pprev->GetBlockHash())
            return localState("note vote anchor epoch state is not available on this chain");
    }
    else
    {
        // A note vote anchors to the IV5 root, so an empty legacy curve root is not a
        // reason to skip an epoch. Requiring one refused every vote on a chain with no
        // legacy shielded history -- which is every IV5 chain.
        const FinalityResult anchorResult = ResolveFinalityAnchorForContext(
            txdb, nContextHeight, GetFinalizedHeight(), finalizedEpochState,
            false /* fRequireCurveRoot */,
            true /* fAllowDeepUnfinalizedAnchor */);
        if (anchorResult == FINALITY_RESULT_INVALID)
            return reject("note vote requires an already-finalized epoch");
        if (anchorResult == FINALITY_RESULT_LOCAL_STATE)
            return localState("note vote requires unavailable finalized epoch state");
    }
    if (finalizedEpochState.vchVNextRoot.size() != EPOCHSTATE_VNEXT_DIGEST_SIZE)
        return localState("note vote anchor epoch carries no IV5 tree root");

    std::string strError;
    if (!CheckNoteVote(vote, &strError))
        return reject(strError);

    return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);
}

void CFinalityTracker::IndexNoteVoteCompact(const uint256& hashVote, const CNoteFinalityVote& vote)
{
    CNoteVoteCompact rec;
    rec.nEpoch = vote.nEpoch;
    rec.tag = vote.GetVoteTag();
    rec.identity = GetNoteVoteSemanticIdentity(vote);
    rec.hashBoundary = vote.hashBlock;
    mapNoteVoteCompact[hashVote] = rec;
}

// Same resolution as ResolveNoteVoteCounting, over compact records in carrier-hash order.
void CFinalityTracker::RecomputeNoteVoteCountingForEpoch(int nEpoch)
{
    mapEpochCountedNoteVotes.erase(nEpoch);
    mapEpochEquivocatedNoteVotes.erase(nEpoch);

    std::map<uint256, uint256> mapCounted;      // tag -> vote hash
    std::map<uint256, uint256> mapIdentityByTag;
    std::set<uint256> setEquivocated;
    std::map<int, std::set<uint256> >::const_iterator itCarriers = mapEpochNoteCarriers.find(nEpoch);
    if (itCarriers != mapEpochNoteCarriers.end())
    {
        for (const uint256& hashCarrier : itCarriers->second)
        {
            std::map<uint256, std::vector<uint256> >::const_iterator itBlock =
                mapBlockConnectedNoteVotes.find(hashCarrier);
            if (itBlock == mapBlockConnectedNoteVotes.end())
                continue;
            for (const uint256& hashVote : itBlock->second)
            {
                std::map<uint256, CNoteVoteCompact>::const_iterator it =
                    mapNoteVoteCompact.find(hashVote);
                if (it == mapNoteVoteCompact.end() || it->second.nEpoch != nEpoch)
                    continue;
                const uint256& tag = it->second.tag;
                if (tag == 0)
                    continue;
                std::map<uint256, uint256>::iterator itSeen = mapIdentityByTag.find(tag);
                if (itSeen == mapIdentityByTag.end())
                {
                    mapIdentityByTag.insert(std::make_pair(tag, it->second.identity));
                    mapCounted[tag] = hashVote;
                    continue;
                }
                if (itSeen->second == it->second.identity)
                    continue;
                setEquivocated.insert(tag);
                mapCounted.erase(tag);
            }
        }
    }

    if (!mapCounted.empty())
        mapEpochCountedNoteVotes[nEpoch] = mapCounted;
    if (!setEquivocated.empty())
        mapEpochEquivocatedNoteVotes[nEpoch] = setEquivocated;
    if (nEpoch >= nNoteVotePruneFloor)
    {
        if (mapCounted.empty())
            mapEpochNoteVoteCounts.erase(nEpoch);
        else
            mapEpochNoteVoteCounts[nEpoch] = (int)mapCounted.size();
    }
}

void CFinalityTracker::RecomputeNoteVoteCountingAll()
{
    mapNoteVoteCompact.clear();
    mapEpochNoteCarriers.clear();
    mapEpochCountedNoteVotes.clear();
    mapEpochEquivocatedNoteVotes.clear();
    for (const auto& pair : mapNoteVotesByHash)
        IndexNoteVoteCompact(pair.first, pair.second);
    std::set<int> setEpochs;
    for (const auto& pair : mapBlockConnectedNoteVotes)
    {
        for (const uint256& hashVote : pair.second)
        {
            std::map<uint256, CNoteVoteCompact>::const_iterator it = mapNoteVoteCompact.find(hashVote);
            if (it == mapNoteVoteCompact.end())
                continue;
            mapEpochNoteCarriers[it->second.nEpoch].insert(pair.first);
            setEpochs.insert(it->second.nEpoch);
        }
    }
    for (int nEpoch : setEpochs)
        RecomputeNoteVoteCountingForEpoch(nEpoch);
}

bool CFinalityTracker::ConnectBlockNoteVotes(CTxDB& txdb, const uint256& hashBlock,
                                             const std::vector<CNoteFinalityVote>& vVotes,
                                             const CFinalityVoteContext& ctx,
                                             FinalityResult* pResult,
                                             bool fCheckVotes)
{
    if (pResult)
        *pResult = FINALITY_RESULT_INVALID;
    if (vVotes.empty())
        return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);

    if (vVotes.size() > (size_t)FINALITY_MAX_BLOCK_NOTE_VOTES)
        return ReturnFinalityResult(pResult, FINALITY_RESULT_INVALID, false);
    for (const CNoteFinalityVote& vote : vVotes)
        if (vVotes.size() > (size_t)GetFinalityMaxBlockNoteVotes(vote.nEpoch))
            return ReturnFinalityResult(pResult, FINALITY_RESULT_INVALID, false);

    // In-block tag uniqueness. Unlike a cross-block conflict this is entirely the
    // producer's doing, so it stays block-invalidating.
    std::set<uint256> setBlockTags;
    for (const CNoteFinalityVote& vote : vVotes)
    {
        const uint256 tag = vote.GetVoteTag();
        if (tag == 0 || !setBlockTags.insert(tag).second)
            return ReturnFinalityResult(pResult, FINALITY_RESULT_INVALID, false);
    }

    if (fCheckVotes)
    {
        for (const CNoteFinalityVote& vote : vVotes)
        {
            std::string strError;
            FinalityResult checkResult = FINALITY_RESULT_INVALID;
            if (!CheckNoteVoteForContext(vote, txdb, &strError, ctx, &checkResult))
            {
                if (fDebug)
                    printf("ConnectBlockNoteVotes: rejected vote in block %s: %s\n",
                           hashBlock.ToString().substr(0,20).c_str(), strError.c_str());
                return ReturnFinalityResult(pResult, checkResult, false);
            }
        }
    }

    LOCK(cs_finality);

    // Epoch capacity is measured over distinct tags the epoch has seen at all, counted or
    // dropped: an equivocator must not be able to buy extra slots by conflicting itself.
    std::set<int> setTouched;
    for (const CNoteFinalityVote& vote : vVotes)
        setTouched.insert(vote.nEpoch);
    {
        std::map<int, std::set<uint256> > mapEpochTags;
        for (int nEpoch : setTouched)
        {
            std::map<int, std::set<uint256> >::const_iterator itCarriers =
                mapEpochNoteCarriers.find(nEpoch);
            if (itCarriers == mapEpochNoteCarriers.end())
                continue;
            std::set<uint256>& setEpoch = mapEpochTags[nEpoch];
            for (const uint256& hashCarrier : itCarriers->second)
            {
                if (hashCarrier == hashBlock)
                    continue;
                std::map<uint256, std::vector<uint256> >::const_iterator itBlock =
                    mapBlockConnectedNoteVotes.find(hashCarrier);
                if (itBlock == mapBlockConnectedNoteVotes.end())
                    continue;
                for (const uint256& hashVote : itBlock->second)
                {
                    std::map<uint256, CNoteVoteCompact>::const_iterator it =
                        mapNoteVoteCompact.find(hashVote);
                    if (it != mapNoteVoteCompact.end() && it->second.nEpoch == nEpoch)
                        setEpoch.insert(it->second.tag);
                }
            }
        }
        for (const CNoteFinalityVote& vote : vVotes)
        {
            std::set<uint256>& setEpoch = mapEpochTags[vote.nEpoch];
            setEpoch.insert(vote.GetVoteTag());
            if (setEpoch.size() > FINALITY_MAX_EPOCH_NOTE_VOTES)
                return ReturnFinalityResult(pResult, FINALITY_RESULT_INVALID, false);
        }
    }

    std::vector<uint256> vHashes;
    vHashes.reserve(vVotes.size());
    for (const CNoteFinalityVote& vote : vVotes)
    {
        const uint256 hashVote = vote.GetHash();
        if (!txdb.WriteNoteFinalityVote(hashVote, vote))
            return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
        mapNoteVotesByHash[hashVote] = vote;
        IndexNoteVoteCompact(hashVote, vote);
        vHashes.push_back(hashVote);
    }

    // A stale entry for this carrier (reconnect) leaves its epochs too.
    std::map<uint256, std::vector<uint256> >::const_iterator itOld =
        mapBlockConnectedNoteVotes.find(hashBlock);
    if (itOld != mapBlockConnectedNoteVotes.end())
        for (const uint256& hashVote : itOld->second)
        {
            std::map<uint256, CNoteVoteCompact>::const_iterator it = mapNoteVoteCompact.find(hashVote);
            if (it != mapNoteVoteCompact.end())
                setTouched.insert(it->second.nEpoch);
        }

    std::vector<uint256>& vCarried = mapBlockConnectedNoteVotes[hashBlock];
    vCarried = vHashes;   // idempotent: never append to a stale/reloaded entry
    if (!txdb.WriteFinalityConnectedNoteVoteBlock(hashBlock, vCarried))
    {
        mapBlockConnectedNoteVotes.erase(hashBlock);
        for (int nEpoch : setTouched)
        {
            mapEpochNoteCarriers[nEpoch].erase(hashBlock);
            RecomputeNoteVoteCountingForEpoch(nEpoch);
        }
        return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    }

    for (int nEpoch : setTouched)
        mapEpochNoteCarriers[nEpoch].erase(hashBlock);
    for (const CNoteFinalityVote& vote : vVotes)
        mapEpochNoteCarriers[vote.nEpoch].insert(hashBlock);
    for (int nEpoch : setTouched)
        RecomputeNoteVoteCountingForEpoch(nEpoch);
    return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);
}

bool CFinalityTracker::DisconnectBlockNoteVotes(CTxDB& txdb, const uint256& hashBlock,
                                                const std::vector<CNoteFinalityVote>& vVotes)
{
    LOCK(cs_finality);
    // Remove the carrier index entry the block recorded, even when re-derivation yields
    // an empty list, so a disconnected block is never counted.
    std::set<int> setTouched;
    std::vector<uint256> vRecorded;
    std::map<uint256, std::vector<uint256> >::const_iterator itEntry =
        mapBlockConnectedNoteVotes.find(hashBlock);
    const bool fHadEntry = itEntry != mapBlockConnectedNoteVotes.end();
    if (fHadEntry)
    {
        fPendingCertsNeedRecheck = true;
        nPendingCertsDisconnects++;
        vRecorded = itEntry->second;
        for (const uint256& hashVote : vRecorded)
        {
            std::map<uint256, CNoteVoteCompact>::const_iterator it = mapNoteVoteCompact.find(hashVote);
            if (it != mapNoteVoteCompact.end())
                setTouched.insert(it->second.nEpoch);
        }
    }
    for (const CNoteFinalityVote& vote : vVotes)
        setTouched.insert(vote.nEpoch);
    mapBlockConnectedNoteVotes.erase(hashBlock);
    for (int nEpoch : setTouched)
    {
        std::map<int, std::set<uint256> >::iterator itCarriers = mapEpochNoteCarriers.find(nEpoch);
        if (itCarriers == mapEpochNoteCarriers.end())
            continue;
        itCarriers->second.erase(hashBlock);
        if (itCarriers->second.empty())
            mapEpochNoteCarriers.erase(itCarriers);
    }
    if (fHadEntry && !txdb.EraseFinalityConnectedNoteVoteBlock(hashBlock))
        return false;
    if (vVotes.empty())
    {
        if (fHadEntry)
            for (int nEpoch : setTouched)
                RecomputeNoteVoteCountingForEpoch(nEpoch);
        return true;
    }

    for (const CNoteFinalityVote& vote : vVotes)
    {
        const uint256 hashVote = vote.GetHash();
        // The same vote may be carried by several connected DAG blocks; drop the object
        // only when the last of them is gone, or a partial reorg would lose a vote a
        // surviving block still legitimately carries.
        bool fStillConnected = false;
        std::map<int, std::set<uint256> >::const_iterator itCarriers =
            mapEpochNoteCarriers.find(vote.nEpoch);
        if (itCarriers != mapEpochNoteCarriers.end())
        {
            for (const uint256& hashCarrier : itCarriers->second)
            {
                std::map<uint256, std::vector<uint256> >::const_iterator itBlock =
                    mapBlockConnectedNoteVotes.find(hashCarrier);
                if (itBlock != mapBlockConnectedNoteVotes.end() &&
                    std::find(itBlock->second.begin(), itBlock->second.end(), hashVote) !=
                        itBlock->second.end())
                {
                    fStillConnected = true;
                    break;
                }
            }
        }
        if (fStillConnected)
            continue;
        if (!txdb.EraseNoteFinalityVote(hashVote))
            return false;
        mapNoteVotesByHash.erase(hashVote);
        mapNoteVoteCompact.erase(hashVote);
    }

    for (int nEpoch : setTouched)
        RecomputeNoteVoteCountingForEpoch(nEpoch);
    return true;
}

bool CFinalityTracker::LoadNoteVotes(CTxDB& txdb)
{
    LOCK(cs_finality);
    mapNoteVotesByHash.clear();
    mapBlockConnectedNoteVotes.clear();
    mapEpochNoteVoteCounts.clear();
    nNoteVotePruneFloor = -1;
    if (!txdb.IterateNoteVoteEpochCounts(mapEpochNoteVoteCounts))
        return false;
    if (!mapEpochNoteVoteCounts.empty())
        nNoteVotePruneFloor = mapEpochNoteVoteCounts.rbegin()->first + 1;
    if (!txdb.IterateNoteFinalityVotes(mapNoteVotesByHash))
        return false;
    if (!txdb.IterateFinalityConnectedNoteVoteBlocks(mapBlockConnectedNoteVotes))
        return false;
    // Below the floor the persisted count stands; leftovers of an interrupted prune go
    // with the next one.
    RecomputeNoteVoteCountingAll();
    return true;
}

std::vector<CNoteFinalityVote> CFinalityTracker::GetCountedEpochNoteVotes(int nEpoch,
                                                                          bool* pfMissingBody) const
{
    LOCK(cs_finality);
    if (pfMissingBody)
        *pfMissingBody = false;
    std::vector<CNoteFinalityVote> vVotes;
    std::map<int, std::map<uint256, uint256> >::const_iterator it =
        mapEpochCountedNoteVotes.find(nEpoch);
    if (it == mapEpochCountedNoteVotes.end())
    {
        // Pruned below the floor: the count survives, the bodies do not.
        std::map<int, int>::const_iterator itCount = mapEpochNoteVoteCounts.find(nEpoch);
        if (pfMissingBody && itCount != mapEpochNoteVoteCounts.end() && itCount->second > 0)
            *pfMissingBody = true;
        return vVotes;
    }
    for (const auto& pair : it->second)
    {
        std::map<uint256, CNoteFinalityVote>::const_iterator itVote =
            mapNoteVotesByHash.find(pair.second);
        if (itVote != mapNoteVotesByHash.end())
            vVotes.push_back(itVote->second);
        else if (pfMissingBody)
            *pfMissingBody = true;
    }
    return vVotes;
}

std::map<uint256, uint256> CFinalityTracker::GetCountedEpochNoteVoteView(int nEpoch) const
{
    LOCK(cs_finality);
    std::map<int, std::map<uint256, uint256> >::const_iterator it =
        mapEpochCountedNoteVotes.find(nEpoch);
    return it == mapEpochCountedNoteVotes.end() ? std::map<uint256, uint256>() : it->second;
}

int CFinalityTracker::GetEpochNoteVoteCount(int nEpoch) const
{
    LOCK(cs_finality);
    std::map<int, int>::const_iterator it = mapEpochNoteVoteCounts.find(nEpoch);
    return it == mapEpochNoteVoteCounts.end() ? 0 : it->second;
}

int CFinalityTracker::GetNoteVotePruneFloor(CTxDB& txdb, int nTipHeight)
{
    if (nTipHeight < 0)
        return -1;
    const int nTipEpoch = GetEpochForHeight(nTipHeight);
    if (nTipEpoch <= 0)
        return -1;
    CEpochState state;
    if (!txdb.ReadEpochState(nTipEpoch - 1, state) || state.nEpoch != nTipEpoch - 1 ||
        state.nFinalizedHeightAsOf <= 0)
        return -1;
    const int nFinalizedEpoch = GetEpochForHeight(state.nFinalizedHeightAsOf);
    return std::min(nFinalizedEpoch, nTipEpoch - FINALITY_PRIVATE_QUORUM_LOOKBACK_EPOCHS) - 1;
}

int CFinalityTracker::GetNoteVotePruneFloorApplied() const
{
    LOCK(cs_finality);
    return nNoteVotePruneFloor;
}

int CFinalityTracker::PruneConnectedNoteVotes(CTxDB& txdb, int nFloorEpoch)
{
    LOCK(cs_finality);
    if (nFloorEpoch <= 0 || nFloorEpoch <= nNoteVotePruneFloor)
        return 0;
    std::set<int> setEpochs;
    for (const auto& pair : mapNoteVoteCompact)
        if (pair.second.nEpoch < nFloorEpoch)
            setEpochs.insert(pair.second.nEpoch);
    for (const auto& pair : mapEpochNoteCarriers)
        if (pair.first < nFloorEpoch)
            setEpochs.insert(pair.first);

    // Counts first, so a crash part-way leaves the record a reload keeps.
    for (int nEpoch : setEpochs)
    {
        std::map<int, int>::const_iterator itCount = mapEpochNoteVoteCounts.find(nEpoch);
        if (!txdb.WriteNoteVoteEpochCount(nEpoch,
                                          itCount == mapEpochNoteVoteCounts.end() ? 0 : itCount->second))
            return 0;
    }

    for (int nEpoch : setEpochs)
    {
        std::map<int, std::set<uint256> >::iterator itCarriers = mapEpochNoteCarriers.find(nEpoch);
        if (itCarriers != mapEpochNoteCarriers.end())
        {
            for (const uint256& hashCarrier : itCarriers->second)
            {
                std::map<uint256, std::vector<uint256> >::iterator itBlock =
                    mapBlockConnectedNoteVotes.find(hashCarrier);
                if (itBlock == mapBlockConnectedNoteVotes.end())
                    continue;
                bool fAllBelow = true;
                for (const uint256& hashVote : itBlock->second)
                {
                    std::map<uint256, CNoteVoteCompact>::const_iterator it =
                        mapNoteVoteCompact.find(hashVote);
                    if (it != mapNoteVoteCompact.end() && it->second.nEpoch >= nFloorEpoch)
                        fAllBelow = false;
                }
                if (!fAllBelow)
                    continue;
                txdb.EraseFinalityConnectedNoteVoteBlock(hashCarrier);
                mapBlockConnectedNoteVotes.erase(itBlock);
            }
            mapEpochNoteCarriers.erase(itCarriers);
        }
        mapEpochCountedNoteVotes.erase(nEpoch);
        mapEpochEquivocatedNoteVotes.erase(nEpoch);
    }
    for (std::map<uint256, CNoteVoteCompact>::iterator it = mapNoteVoteCompact.begin();
         it != mapNoteVoteCompact.end(); )
    {
        if (it->second.nEpoch < nFloorEpoch)
        {
            txdb.EraseNoteFinalityVote(it->first);
            mapNoteVotesByHash.erase(it->first);
            mapNoteVoteCompact.erase(it++);
        }
        else
            ++it;
    }
    nNoteVotePruneFloor = nFloorEpoch;
    return (int)setEpochs.size();
}

int CFinalityTracker::GetEpochEquivocatedNoteVoteCount(int nEpoch) const
{
    LOCK(cs_finality);
    std::map<int, std::set<uint256> >::const_iterator it =
        mapEpochEquivocatedNoteVotes.find(nEpoch);
    return it == mapEpochEquivocatedNoteVotes.end() ? 0 : (int)it->second.size();
}

int CFinalityTracker::GetEpochEquivocatedVoteCount(int nEpoch) const
{
    LOCK(cs_finality);
    std::map<int, std::set<uint256> >::const_iterator it =
        mapEpochEquivocatedVoteNullifiers.find(nEpoch);
    return it == mapEpochEquivocatedVoteNullifiers.end() ? 0 : (int)it->second.size();
}

NoteVoteCountingState CFinalityTracker::GetNoteVoteCountingState(
    int nEpoch, const uint256& tag) const
{
    LOCK(cs_finality);
    std::map<int, std::set<uint256> >::const_iterator itEquiv =
        mapEpochEquivocatedNoteVotes.find(nEpoch);
    if (itEquiv != mapEpochEquivocatedNoteVotes.end() && itEquiv->second.count(tag))
        return NOTE_VOTE_EQUIVOCATED;
    std::map<int, std::map<uint256, uint256> >::const_iterator itCounted =
        mapEpochCountedNoteVotes.find(nEpoch);
    if (itCounted != mapEpochCountedNoteVotes.end() && itCounted->second.count(tag))
        return NOTE_VOTE_COUNTED;
    return NOTE_VOTE_UNSEEN;
}

bool CFinalityTracker::ConnectBlockTallyCertificates(
    CTxDB& txdb, const uint256& hashBlock,
    const std::vector<CFinalityTallyCertificate>& vCerts, int nBlockHeight,
    FinalityResult* pResult)
{
    if (pResult)
        *pResult = FINALITY_RESULT_INVALID;
    if (vCerts.empty())
        return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);

    // ConnectBlock indexes the carrier before it runs, so its own ancestor chain is
    // the one every certificate here must name its boundary block on. A carrier this
    // node has not indexed (unit fixtures) has no chain to bind to.
    const CBlockIndex* pindexCarrier = NULL;
    {
        std::map<uint256, CBlockIndex*>::const_iterator itCarrier =
            mapBlockIndex.find(hashBlock);
        if (itCarrier != mapBlockIndex.end())
            pindexCarrier = itCarrier->second;
    }

    std::set<uint256> setBlockCerts;
    for (const CFinalityTallyCertificate& cert : vCerts)
    {
        uint256 hashCert = cert.GetHash();
        if (!setBlockCerts.insert(hashCert).second)
            return false;

        // Strict vote resolution: ConnectBlockVotes has already connected
        // this block's votes, so pending relay state must not be consulted.
        // nBlockHeight drives the fork-gated position/coverage rules (R2/R3).
        std::string strError;
        FinalityResult checkResult = FINALITY_RESULT_INVALID;
        if (!CheckTallyCertificate(cert, txdb, &strError, NULL, false,
                                   nBlockHeight, false, &checkResult, pindexCarrier))
        {
            if (fDebug)
                printf("ConnectBlockTallyCertificates: rejected cert in block %s: %s\n",
                       hashBlock.ToString().substr(0,20).c_str(), strError.c_str());
            return ReturnFinalityResult(pResult, checkResult, false);
        }

        if (!AddTallyCertificate(cert, false, true))
            return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
        if (!txdb.WriteFinalityTallyCertificate(hashCert, cert))
            return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    }

    LOCK(cs_finality);
    std::vector<uint256>& vHashes = mapBlockConnectedTallyCertificates[hashBlock];
    vHashes.clear();   // idempotent: never append to a stale/reloaded entry
    for (const CFinalityTallyCertificate& cert : vCerts)
        vHashes.push_back(cert.GetHash());
    if (!txdb.WriteFinalityConnectedCertBlock(hashBlock, vHashes))
        return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    int nEarliestEpoch = vCerts[0].nEpoch;
    for (std::vector<CFinalityTallyCertificate>::const_iterator it =
             vCerts.begin(); it != vCerts.end(); ++it)
        nEarliestEpoch = std::min(nEarliestEpoch, it->nEpoch);
    if (!RecomputeFinalityStateFromEpoch(nEarliestEpoch))
        return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);

    return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);
}

bool CFinalityTracker::ConnectBlockTallyShares(
    CTxDB& txdb, const uint256& hashBlock,
    const std::vector<CFinalityTallyShare>& vShares, int nBlockHeight,
    FinalityResult* pResult)
{
    if (pResult)
        *pResult = FINALITY_RESULT_INVALID;
    if (vShares.empty())
        return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);

    std::set<uint256> setBlockShares;
    for (const CFinalityTallyShare& share : vShares)
    {
        if (!setBlockShares.insert(share.GetHash()).second)
            return false;
    }

    for (const CFinalityTallyShare& share : vShares)
    {
        uint256 hashShare = share.GetHash();

        // Strict vote resolution: ConnectBlockVotes has already connected
        // this block's votes, so pending relay state must not be consulted.
        std::string strError;
        if (!CheckTallyShare(share, &strError, NULL, false, nBlockHeight))
        {
            if (fDebug)
                printf("ConnectBlockTallyShares: rejected share in block %s: %s\n",
                       hashBlock.ToString().substr(0,20).c_str(), strError.c_str());
            return false;
        }

        bool fHaveShare = false;
        {
            LOCK(cs_finality);
            fHaveShare = mapTallyShares.count(hashShare) != 0;
        }
        if (!fHaveShare && !AddTallyShare(share, false))
            return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
        if (!txdb.WriteFinalityTallyShare(hashShare, share))
            return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    }

    LOCK(cs_finality);
    std::vector<uint256>& vHashes = mapBlockConnectedTallyShares[hashBlock];
    vHashes.clear();   // idempotent: never append to a stale/reloaded entry
    for (const CFinalityTallyShare& share : vShares)
    {
        uint256 hashShare = share.GetHash();
        vHashes.push_back(hashShare);
        setConnectedTallyShares.insert(hashShare);
    }
    // Persist the per-block connected-share index so setConnectedTallyShares and the
    // still-connected-elsewhere teardown survive restart; the connect-time cert
    // share-resolution gate depends on this being a pure function of the chain.
    if (!txdb.WriteFinalityConnectedShareBlock(hashBlock, vHashes))
    {
        mapBlockConnectedTallyShares.erase(hashBlock);
        return ReturnFinalityResult(pResult, FINALITY_RESULT_LOCAL_STATE, false);
    }

    return ReturnFinalityResult(pResult, FINALITY_RESULT_OK, true);
}

bool CFinalityTracker::DisconnectBlockTallyShares(CTxDB& txdb, const uint256& hashBlock, const std::vector<CFinalityTallyShare>& vShares)
{
    if (vShares.empty())
        return true;

    LOCK(cs_finality);
    for (const CFinalityTallyShare& share : vShares)
    {
        uint256 hashShare = share.GetHash();
        bool fStillConnected = false;
        for (const auto& pair : mapBlockConnectedTallyShares)
        {
            if (pair.first == hashBlock)
                continue;
            if (std::find(pair.second.begin(), pair.second.end(), hashShare) != pair.second.end())
            {
                fStillConnected = true;
                break;
            }
        }
        if (!fStillConnected)
        {
            if (!txdb.EraseFinalityTallyShare(hashShare))
                return false;
            mapTallyShares.erase(hashShare);
            setConnectedTallyShares.erase(hashShare);
        }
    }
    mapBlockConnectedTallyShares.erase(hashBlock);
    if (!txdb.EraseFinalityConnectedShareBlock(hashBlock))
        return false;
    return true;
}

bool CFinalityTracker::DisconnectBlockTallyCertificates(CTxDB& txdb, const uint256& hashBlock, const std::vector<CFinalityTallyCertificate>& vCerts)
{
    if (vCerts.empty())
        return true;

    LOCK(cs_finality);
    auto eraseConnectedCertFromMemory = [&](const CFinalityTallyCertificate& certToErase,
                                            const uint256& hashToErase) {
        mapPendingTallyCertificates.erase(hashToErase);
        mapConnectedTallyCertificates.erase(hashToErase);
        const uint256 hashContext =
            FinalityCertificateAutomationContextHash(certToErase);
        std::map<uint256, uint256>::iterator context =
            mapConnectedTallyCertificateByContext.find(hashContext);
        if (context != mapConnectedTallyCertificateByContext.end() &&
            context->second == hashToErase)
            mapConnectedTallyCertificateByContext.erase(context);

        auto itCerts = mapEpochTallyCertificates.find(certToErase.nEpoch);
        if (itCerts != mapEpochTallyCertificates.end())
        {
            auto& vEpochCerts = itCerts->second;
            vEpochCerts.erase(std::remove_if(vEpochCerts.begin(), vEpochCerts.end(),
                                             [&](const CFinalityTallyCertificate& c) { return c.GetHash() == hashToErase; }),
                              vEpochCerts.end());
            if (vEpochCerts.empty())
                mapEpochTallyCertificates.erase(itCerts);
        }
    };

    auto addConnectedCertToMemory = [&](const CFinalityTallyCertificate& certToAdd,
                                        const uint256& hashToAdd) {
        if (mapConnectedTallyCertificates.count(hashToAdd))
            return;

        mapConnectedTallyCertificates[hashToAdd] = certToAdd;
        mapConnectedTallyCertificateByContext[
            FinalityCertificateAutomationContextHash(certToAdd)] = hashToAdd;
        FinalityEraseTallyCertificateContext(certToAdd, mapPendingTallyCertificates);
        for (const uint256& hashShare : certToAdd.vTallyShareHashes)
            setConnectedTallyShares.insert(hashShare);
        mapEpochTallyCertificates[certToAdd.nEpoch].push_back(certToAdd);
    };

    for (const CFinalityTallyCertificate& cert : vCerts)
    {
        uint256 hashCert = cert.GetHash();
        uint256 hashContext = FinalityCertificateAutomationContextHash(cert);
        bool fSameHashStillConnected = false;
        bool fHaveReplacementContext = false;
        uint256 hashReplacement = 0;
        CFinalityTallyCertificate certReplacement;

        for (const auto& pair : mapBlockConnectedTallyCertificates)
        {
            if (pair.first == hashBlock)
                continue;

            for (const uint256& hashOther : pair.second)
            {
                if (hashOther == hashCert)
                {
                    fSameHashStillConnected = true;
                    break;
                }

                CFinalityTallyCertificate certOther;
                auto itConnected = mapConnectedTallyCertificates.find(hashOther);
                if (itConnected != mapConnectedTallyCertificates.end())
                    certOther = itConnected->second;
                else if (!txdb.ReadFinalityTallyCertificate(hashOther, certOther))
                    continue;

                if (FinalityCertificateAutomationContextHash(certOther) == hashContext)
                {
                    if (!fHaveReplacementContext || hashOther < hashReplacement)
                    {
                        certReplacement = certOther;
                        hashReplacement = hashOther;
                        fHaveReplacementContext = true;
                    }
                }
            }

            if (fSameHashStillConnected)
                break;
        }

        if (fSameHashStillConnected)
            continue;

        bool fWasCanonical = mapConnectedTallyCertificates.count(hashCert) != 0;
        if (!txdb.EraseFinalityTallyCertificate(hashCert))
            return false;
        eraseConnectedCertFromMemory(cert, hashCert);

        if (fWasCanonical && fHaveReplacementContext)
            addConnectedCertToMemory(certReplacement, hashReplacement);
        MarkFinalitySummaryDirty(cert.nEpoch);
    }
    mapBlockConnectedTallyCertificates.erase(hashBlock);
    if (!txdb.EraseFinalityConnectedCertBlock(hashBlock))
        return false;
    int nEarliestEpoch = vCerts[0].nEpoch;
    for (std::vector<CFinalityTallyCertificate>::const_iterator it =
             vCerts.begin(); it != vCerts.end(); ++it)
        nEarliestEpoch = std::min(nEarliestEpoch, it->nEpoch);
    return RecomputeFinalityStateFromEpoch(nEarliestEpoch);
}

bool CFinalityTracker::ResolveVoteControlKeys(const CFinalityVote& vote, CTxDB& txdb,
                                              std::vector<CKeyID>& vKeysOut)
{
    vKeysOut.clear();
    if (vote.IsPrivate())
        return true;
    std::set<CKeyID> setKeys;
    for (const COutPoint& outpoint : vote.vStakeProof)
    {
        CTxIndex txindex;
        if (txdb.ReadTxIndexStatus(outpoint.hash, txindex) != TXDB_READ_FOUND)
            return false;
        CTransaction txPrev;
        if (!txPrev.ReadFromDisk(txindex.pos) || txPrev.GetHash() != outpoint.hash ||
            outpoint.n >= txPrev.vout.size())
            return false;
        const CScript& script = txPrev.vout[outpoint.n].scriptPubKey;
        CKeyID keyID;
        if (IsPayToColdStaking(script))
        {
            CKeyID stakerKeyID;
            if (!ExtractColdStakeKeys(script, stakerKeyID, keyID))
                return false;
        }
        else if (!ExtractFinalityStakeKeyID(script, keyID))
            return false;
        setKeys.insert(keyID);
    }
    vKeysOut.assign(setKeys.begin(), setKeys.end());
    return true;
}

bool CFinalityTracker::ResolveMissingVoteControlKeys(
    const std::map<uint256, CFinalityVote>& mapVotes, CTxDB& txdb)
{
    LOCK(cs_finality);
    std::map<uint256, std::vector<CKeyID> > mapNew;
    for (const auto& pair : mapVotes)
    {
        const CFinalityVote& vote = pair.second;
        if (!IsFinalityHardeningActiveForEpoch(vote.nEpoch) || vote.IsPrivate() ||
            mapVoteControlKeys.count(vote.nullifier))
            continue;
        if (!ResolveVoteControlKeys(vote, txdb, mapNew[vote.nullifier]))
            return false;
    }
    for (const auto& pair : mapNew)
        mapVoteControlKeys[pair.first] = pair.second;
    return true;
}

void CFinalityTracker::SetVoteControlKeys(const uint256& nullifier, const std::vector<CKeyID>& vKeys)
{
    LOCK(cs_finality);
    mapVoteControlKeys[nullifier] = vKeys;
}

int CFinalityTracker::GetTransparentVoterUnits(int nEpoch, const std::vector<CFinalityVote>& vVotes,
                                               const uint256* pWinner, int* pnWinnersOut) const
{
    LOCK(cs_finality);
    std::vector<CFinalityVote> vEpoch;
    vEpoch.reserve(vVotes.size());
    for (const CFinalityVote& vote : vVotes)
        if (vote.nEpoch == nEpoch && !vote.IsPrivate())
            vEpoch.push_back(vote);
    if (!IsFinalityHardeningActiveForEpoch(nEpoch))
    {
        if (pnWinnersOut)
        {
            *pnWinnersOut = 0;
            for (const CFinalityVote& vote : vEpoch)
                if (pWinner && vote.hashBlock == *pWinner)
                    (*pnWinnersOut)++;
        }
        return (int)vEpoch.size();
    }
    return CountFinalityVoterClusters(vEpoch, mapVoteControlKeys, pWinner, pnWinnersOut);
}

int64_t CFinalityTracker::GetFinalityCountQuorumValue(int nEpoch) const
{
    LOCK(cs_finality);
    int64_t nValue = 0;
    if (!IsPrivateFinalityActiveForEpoch(nEpoch))
    {
        std::map<int, std::vector<CFinalityVote> >::const_iterator it = mapEpochVotes.find(nEpoch);
        if (it != mapEpochVotes.end())
            nValue = GetTransparentVoterUnits(nEpoch, it->second);
    }
    std::map<int, int>::const_iterator itNote = mapEpochNoteVoteCounts.find(nEpoch);
    if (itNote != mapEpochNoteVoteCounts.end())
        nValue += (int64_t)itNote->second;
    return nValue;
}

int64_t CFinalityTracker::GetFinalityQuorumReference(int nEpoch, bool fCount) const
{
    LOCK(cs_finality);
    if (!IsFinalityHardeningActiveForEpoch(nEpoch))
        return 0;
    if (fCount && IsPrivateFinalityActiveForEpoch(nEpoch))
    {
        std::vector<int64_t> vValues;
        vValues.reserve(FINALITY_PRIVATE_QUORUM_LOOKBACK_EPOCHS);
        for (int i = FINALITY_PRIVATE_QUORUM_LOOKBACK_EPOCHS; i >= 1; i--)
        {
            const int64_t e64 = (int64_t)nEpoch - i;
            vValues.push_back(e64 < 0 ? 0 : GetFinalityCountQuorumValue((int)e64));
        }
        std::sort(vValues.begin(), vValues.end());
        return std::min<int64_t>(vValues[FINALITY_PRIVATE_QUORUM_RANK - 1],
                                 (int64_t)FINALITY_MAX_EPOCH_NOTE_VOTES);
    }
    int64_t nReference = 0;
    for (int e = std::max(0, nEpoch - FINALITY_QUORUM_LOOKBACK_EPOCHS); e < nEpoch; e++)
    {
        int64_t nValue = 0;
        if (fCount)
            nValue = GetFinalityCountQuorumValue(e);
        else
        {
            std::map<int, int64_t>::const_iterator it = mapEpochVoteWeight.find(e);
            if (it != mapEpochVoteWeight.end())
                nValue = it->second;
        }
        nReference = std::max(nReference, nValue);
    }
    return nReference;
}

void CFinalityTracker::AddPendingEquivocationEvidence(const CFinalityEquivocationEvidence& ev)
{
    LOCK(cs_finality);
    CKeyID keyID;
    if (IsPrivateFinalityActiveForEpoch(ev.GetEpoch()))
        return;
    if (!ev.GetKeyID(keyID) || !IsFinalityHardeningActiveForEpoch(ev.GetEpoch()) || !ev.IsValid())
        return;
    const std::pair<int, CKeyID> key(ev.GetEpoch(), keyID);
    if (mapCarriedEquivocationEvidence.count(key) || mapPendingEquivocationEvidence.count(key))
        return;
    if (nMaxPendingEquivocationEvidence == 0)
        return;
    // Full: evict the oldest epoch, never drop newer evidence.
    while (mapPendingEquivocationEvidence.size() >= nMaxPendingEquivocationEvidence)
    {
        auto itOld = mapPendingEquivocationEvidence.begin();
        if (itOld->first.first > key.first)
            return;
        mapPendingEquivocationEvidence.erase(itOld);
    }
    mapPendingEquivocationEvidence[key] = ev;
}

void CFinalityTracker::MarkEquivocationEvidenceCarried(
    const std::vector<CFinalityEquivocationEvidence>& vEvidence, const uint256& hashBlock)
{
    LOCK(cs_finality);
    for (const CFinalityEquivocationEvidence& ev : vEvidence)
    {
        CKeyID keyID;
        if (!ev.GetKeyID(keyID))
            continue;
        const std::pair<int, CKeyID> key(ev.GetEpoch(), keyID);
        mapCarriedEquivocationEvidence[key] = std::make_pair(hashBlock, ev);
        mapPendingEquivocationEvidence.erase(key);
    }
}

void CFinalityTracker::ReturnCarriedEquivocationEvidence(const uint256& hashBlock, int nNextHeight)
{
    std::vector<CFinalityEquivocationEvidence> vReturn;
    {
        LOCK(cs_finality);
        for (auto it = mapCarriedEquivocationEvidence.begin();
             it != mapCarriedEquivocationEvidence.end(); )
        {
            if (it->second.first != hashBlock)
            {
                ++it;
                continue;
            }
            std::vector<CFinalityEquivocationEvidence> vOne(1, it->second.second);
            if (CheckFinalityEquivocationEvidenceForBlock(vOne, nNextHeight))
                vReturn.push_back(it->second.second);
            it = mapCarriedEquivocationEvidence.erase(it);
        }
    }
    for (const CFinalityEquivocationEvidence& ev : vReturn)
        AddPendingEquivocationEvidence(ev);
}

void CFinalityTracker::PruneEquivocationEvidence(int nMinEpoch)
{
    LOCK(cs_finality);
    for (auto it = mapPendingEquivocationEvidence.begin();
         it != mapPendingEquivocationEvidence.end() && it->first.first < nMinEpoch; )
        it = mapPendingEquivocationEvidence.erase(it);
    for (auto it = mapCarriedEquivocationEvidence.begin();
         it != mapCarriedEquivocationEvidence.end() && it->first.first < nMinEpoch; )
        it = mapCarriedEquivocationEvidence.erase(it);
}

void CFinalityTracker::GetEquivocationEvidenceCounts(size_t& nPending, size_t& nCarried) const
{
    LOCK(cs_finality);
    nPending = mapPendingEquivocationEvidence.size();
    nCarried = mapCarriedEquivocationEvidence.size();
}

std::vector<CFinalityEquivocationEvidence>
CFinalityTracker::GetPendingEquivocationEvidenceForBlock(int nBlockHeight) const
{
    LOCK(cs_finality);
    std::vector<CFinalityEquivocationEvidence> vOut;
    for (const auto& pair : mapPendingEquivocationEvidence)
    {
        if (vOut.size() >= (size_t)FINALITY_MAX_BLOCK_EQUIVOCATION_EVIDENCE)
            break;
        std::vector<CFinalityEquivocationEvidence> vOne(1, pair.second);
        if (CheckFinalityEquivocationEvidenceForBlock(vOne, nBlockHeight))
            vOut.push_back(pair.second);
    }
    return vOut;
}

bool CFinalityTracker::LoadVotes(CTxDB& txdb)
{
    std::map<uint256, CFinalityVote> mapVotes;
    if (!txdb.IterateFinalityVotes(mapVotes))
        return false;

    for (const auto& pair : mapVotes)
    {
        if (!AddVote(pair.second, false, true))
            return error("LoadFinalityVotes: FATAL persisted vote could not be restored -- "
                         "-reindex/resync required");
        if (IsFinalityHardeningActiveForEpoch(pair.second.nEpoch) && !pair.second.IsPrivate())
        {
            std::vector<CKeyID> vKeys;
            if (!ResolveVoteControlKeys(pair.second, txdb, vKeys))
                return error("LoadFinalityVotes: FATAL stake proof of a persisted vote is "
                             "unreadable -- -reindex/resync required");
            SetVoteControlKeys(pair.first, vKeys);
        }
    }

    if (!RebuildFinalityState())
        return false;

    if (!mapVotes.empty())
        printf("LoadFinalityVotes: loaded %d connected finality votes\n", (int)mapVotes.size());
    return true;
}

bool CFinalityTracker::LoadTallyShares(CTxDB& txdb)
{
    std::map<uint256, CFinalityTallyShare> mapShares;
    if (!txdb.IterateFinalityTallyShares(mapShares))
        return false;

    for (const auto& pair : mapShares)
        if (!AddTallyShare(pair.second, false))
            return error("LoadFinalityTallyShares: FATAL persisted share could not be "
                         "restored -- -reindex/resync required");

    if (!mapShares.empty())
        printf("LoadFinalityTallyShares: loaded %d relayed tally shares\n", (int)mapShares.size());
    return true;
}

bool CFinalityTracker::PurgeUnresolvableTallyShares(CTxDB& txdb)
{
    LOCK(cs_finality);

    int nPurged = 0;
    for (auto it = mapTallyShares.begin(); it != mapTallyShares.end(); )
    {
        // Never purge a block-connected share: setConnectedTallyShares and the
        // finalityconnsb index still reference it across restart.
        if (setConnectedTallyShares.count(it->first))
        {
            ++it;
            continue;
        }
        std::string strError;
        if (!CheckTallyShare(it->second, &strError, NULL, false))
        {
            printf("PurgeUnresolvableTallyShares: dropping tally share %s: %s\n",
                   it->first.ToString().substr(0,20).c_str(), strError.c_str());
            if (!txdb.EraseFinalityTallyShare(it->first))
                return false;
            setConnectedTallyShares.erase(it->first);
            it = mapTallyShares.erase(it);
            nPurged++;
        }
        else
        {
            ++it;
        }
    }

    if (nPurged > 0)
        printf("PurgeUnresolvableTallyShares: purged %d unresolvable tally shares\n", nPurged);
    return true;
}

bool CFinalityTracker::LoadTallyCertificates(CTxDB& txdb)
{
    std::map<uint256, CFinalityTallyCertificate> mapCerts;
    if (!txdb.IterateFinalityTallyCertificates(mapCerts))
        return false;

    for (const auto& pair : mapCerts)
        if (!AddTallyCertificate(pair.second, false, true))
            return error("LoadFinalityTallyCertificates: FATAL persisted certificate could "
                         "not be restored -- -reindex/resync required");

    if (!RebuildFinalityState())
        return false;

    if (!mapCerts.empty())
        printf("LoadFinalityTallyCertificates: loaded %d connected tally certificates\n", (int)mapCerts.size());
    return true;
}

void CFinalityTracker::MarkFinalitySummaryDirty(int nEpoch)
{
    AssertLockHeld(cs_finality);
    if (nFinalitySummaryDirtyFromEpoch < 0 ||
        nEpoch < nFinalitySummaryDirtyFromEpoch)
        nFinalitySummaryDirtyFromEpoch = nEpoch;
}

void CFinalityTracker::ResetFinalitySummary()
{
    AssertLockHeld(cs_finality);
    nLastFinalizedHeight = 0;
    hashLastFinalized = 0;
    nLastFinalityTier = FINALITY_NONE;
    nConsecutiveHardEpochs = 0;
    nLastHardEpoch = -1;
    nPendingFinalizedHeight = 0;
    hashPendingFinalized = 0;
}

void CFinalityTracker::CaptureFinalitySummary(
    CFinalitySummarySnapshot& snapshot) const
{
    AssertLockHeld(cs_finality);
    snapshot.nFinalizedHeight = nLastFinalizedHeight;
    snapshot.hashFinalized = hashLastFinalized;
    snapshot.nTier = nLastFinalityTier;
    snapshot.nConsecutiveHardEpochs = nConsecutiveHardEpochs;
    snapshot.nLastHardEpoch = nLastHardEpoch;
    snapshot.nPendingFinalizedHeight = nPendingFinalizedHeight;
    snapshot.hashPendingFinalized = hashPendingFinalized;
}

void CFinalityTracker::RestoreFinalitySummary(
    const CFinalitySummarySnapshot& snapshot)
{
    AssertLockHeld(cs_finality);
    nLastFinalizedHeight = snapshot.nFinalizedHeight;
    hashLastFinalized = snapshot.hashFinalized;
    nLastFinalityTier = snapshot.nTier;
    nConsecutiveHardEpochs = snapshot.nConsecutiveHardEpochs;
    nLastHardEpoch = snapshot.nLastHardEpoch;
    nPendingFinalizedHeight = snapshot.nPendingFinalizedHeight;
    hashPendingFinalized = snapshot.hashPendingFinalized;
}

bool CFinalityTracker::RecomputeFinalityStateFromEpoch(int nRequestedEpoch)
{
    AssertLockHeld(cs_finality);

    int nReplayFrom = nRequestedEpoch;
    if (nFinalitySummaryDirtyFromEpoch >= 0)
        nReplayFrom = std::min(nReplayFrom,
                               nFinalitySummaryDirtyFromEpoch);

    std::map<int, CFinalitySummarySnapshot>::iterator eraseFrom =
        mapFinalitySummaryAfterEpoch.lower_bound(nReplayFrom);
    if (eraseFrom == mapFinalitySummaryAfterEpoch.begin())
        ResetFinalitySummary();
    else
    {
        std::map<int, CFinalitySummarySnapshot>::iterator previous = eraseFrom;
        --previous;
        RestoreFinalitySummary(previous->second);
    }
    mapFinalitySummaryAfterEpoch.erase(eraseFrom,
                                       mapFinalitySummaryAfterEpoch.end());

    std::set<int> setEpochs;
    for (std::map<int, std::vector<CFinalityVote> >::const_iterator it =
             mapEpochVotes.lower_bound(nReplayFrom);
         it != mapEpochVotes.end(); ++it)
        setEpochs.insert(it->first);
    for (std::map<int, std::vector<CFinalityTallyCertificate> >::const_iterator it =
             mapEpochTallyCertificates.lower_bound(nReplayFrom);
         it != mapEpochTallyCertificates.end(); ++it)
        setEpochs.insert(it->first);

    for (std::set<int>::const_iterator it = setEpochs.begin();
         it != setEpochs.end(); ++it)
    {
        CheckFinalityThreshold(*it, false);
        CaptureFinalitySummary(mapFinalitySummaryAfterEpoch[*it]);
    }
    nFinalitySummaryDirtyFromEpoch = -1;
    return true;
}

bool CFinalityTracker::RebuildFinalityState()
{
    LOCK(cs_finality);

    // Finalization state must be a pure function of the connected votes and
    // certificates; re-merge the persisted carrier-backed set before replaying.
    if (!ReloadConnectedFinalityFromDB())
        return false;

    mapFinalitySummaryAfterEpoch.clear();
    int nFirstEpoch = std::numeric_limits<int>::max();
    if (!mapEpochVotes.empty())
        nFirstEpoch = std::min(nFirstEpoch, mapEpochVotes.begin()->first);
    if (!mapEpochTallyCertificates.empty())
        nFirstEpoch = std::min(nFirstEpoch,
                               mapEpochTallyCertificates.begin()->first);
    if (nFirstEpoch == std::numeric_limits<int>::max())
    {
        ResetFinalitySummary();
        nFinalitySummaryDirtyFromEpoch = -1;
        return true;
    }
    nFinalitySummaryDirtyFromEpoch = nFirstEpoch;
    return RecomputeFinalityStateFromEpoch(nFirstEpoch);
}

bool CFinalityTracker::ReloadConnectedFinalityFromDB()
{
    AssertLockHeld(cs_finality);

    CTxDB txdb("r");

    // The LevelDB stores hold only connected objects, so re-merge with
    // fRecordFinality=true as LoadVotes does. fCheck=false: the finalized-epoch
    // anchor is not yet rebuilt.
    std::map<uint256, CFinalityVote> mapVotes;
    if (!txdb.IterateFinalityVotes(mapVotes))
        return false;

    std::map<uint256, CFinalityTallyCertificate> mapCerts;
    if (!txdb.IterateFinalityTallyCertificates(mapCerts))
        return false;

    std::map<uint256, std::vector<uint256> > mapVoteBlocks;
    if (!txdb.IterateFinalityConnectedVoteBlocks(mapVoteBlocks))
        return false;
    std::map<uint256, CFinalityTallyShare> mapPersistedShares;
    if (!txdb.IterateFinalityTallyShares(mapPersistedShares))
        return false;
    std::map<uint256, std::vector<uint256> > mapShareBlocks;
    if (!txdb.IterateFinalityConnectedShareBlocks(mapShareBlocks))
        return false;
    std::map<uint256, std::vector<uint256> > mapCertBlocks;
    if (!txdb.IterateFinalityConnectedCertBlocks(mapCertBlocks))
        return false;

    std::set<uint256> setCanonicalBlocks;
    if (!mapVoteBlocks.empty() || !mapShareBlocks.empty() ||
        !mapCertBlocks.empty())
    {
        uint256 hashBest;
        if (!txdb.ReadHashBestChain(hashBest))
            return error("ReloadConnectedFinalityFromDB: best-chain pointer is missing; "
                         "-reindex/resync required");
        std::map<uint256, CBlockIndex*>::const_iterator itBest =
            mapBlockIndex.find(hashBest);
        if (itBest == mapBlockIndex.end() || itBest->second == NULL)
            return error("ReloadConnectedFinalityFromDB: best-chain block %s is missing; "
                         "-reindex/resync required",
                         hashBest.ToString().substr(0,20).c_str());
        for (const CBlockIndex* pindex = itBest->second; pindex != NULL;
             pindex = pindex->pprev)
        {
            if (!setCanonicalBlocks.insert(pindex->GetBlockHash()).second)
                return error("ReloadConnectedFinalityFromDB: cycle in persisted best chain; "
                             "-reindex/resync required");
        }
    }

    // Replay each recorded carrier through the connect-time decoder, or a paired but wrong
    // index becomes trusted after restart.
    const auto loadActiveCarrier = [&](const uint256& hashBlock,
                                       CBlock& activeOut,
                                       int& nHeightOut) -> bool {
        std::map<uint256, CBlockIndex*>::const_iterator mi =
            mapBlockIndex.find(hashBlock);
        if (!setCanonicalBlocks.count(hashBlock) ||
            mi == mapBlockIndex.end() || mi->second == NULL ||
            mi->second->nHeight < FORK_HEIGHT_DAG ||
            !mi->second->IsProofOfWork())
            return error("ReloadConnectedFinalityFromDB: carrier block %s is missing "
                         "from the post-DAG block index; -reindex/resync required",
                         hashBlock.ToString().substr(0,20).c_str());
        CBlock block;
        if (!block.ReadFromDisk(mi->second, true))
            return error("ReloadConnectedFinalityFromDB: carrier block %s cannot be read; "
                         "-reindex/resync required",
                         hashBlock.ToString().substr(0,20).c_str());
        // Finality carriers live only in vtx[0], identical in every DAG active view,
        // so decode the original coinbase without requiring the active-set marker.
        activeOut = block;
        nHeightOut = mi->second->nHeight;
        return true;
    };
    const auto sameCert = [](const CFinalityTallyCertificate& a,
                             const CFinalityTallyCertificate& b) -> bool {
        if (a.IsCanonicalEnvelope() != b.IsCanonicalEnvelope())
            return false;
        CDataStream sa(SER_DISK, CLIENT_VERSION);
        CDataStream sb(SER_DISK, CLIENT_VERSION);
        sa << a;
        sb << b;
        return sa.size() == sb.size() &&
               std::equal(sa.begin(), sa.end(), sb.begin());
    };
    const auto sameShare = [](const CFinalityTallyShare& a,
                              const CFinalityTallyShare& b) -> bool {
        CDataStream sa(SER_DISK, CLIENT_VERSION);
        CDataStream sb(SER_DISK, CLIENT_VERSION);
        sa << a;
        sb << b;
        return sa.size() == sb.size() &&
               std::equal(sa.begin(), sa.end(), sb.begin());
    };

    // Restore the per-block connected-carrier indexes so teardown and coverage rules
    // survive restart. setConnectedTallyShares comes from the share index, which also
    // covers shares not yet referenced by a connected cert.
    std::set<uint256> setReferencedVotes;
    for (const auto& pair : mapVoteBlocks)
    {
        CBlock activeBlock;
        int nCarrierHeight = -1;
        if (!loadActiveCarrier(pair.first, activeBlock, nCarrierHeight))
            return false;
        std::vector<CFinalityVote> vExtracted;
        FinalityEnvelopeDecodeResult failure = FINALITY_ENVELOPE_NO_MATCH;
        if (!ExtractFinalityVotesFromBlockForHeight(
                activeBlock, nCarrierHeight, vExtracted, &failure))
            return error("ReloadConnectedFinalityFromDB: vote carrier %s has an invalid "
                         "height-selected envelope (decode=%d); -reindex/resync required",
                         pair.first.ToString().substr(0,20).c_str(), (int)failure);
        std::vector<uint256> vExtractedNullifiers;
        for (std::vector<CFinalityVote>::const_iterator it = vExtracted.begin();
             it != vExtracted.end(); ++it)
            vExtractedNullifiers.push_back(it->nullifier);
        if (vExtractedNullifiers != pair.second)
            return error("ReloadConnectedFinalityFromDB: vote carrier %s index does not "
                         "match its active block; -reindex/resync required",
                         pair.first.ToString().substr(0,20).c_str());
        for (std::vector<uint256>::const_iterator it = pair.second.begin();
             it != pair.second.end(); ++it)
        {
            std::map<uint256, CFinalityVote>::const_iterator persisted =
                mapVotes.find(*it);
            if (persisted == mapVotes.end())
                return error("ReloadConnectedFinalityFromDB: vote carrier references "
                             "missing vote; -reindex/resync required");
            const size_t n = it - pair.second.begin();
            if (!FinalityVotesHaveSameSemanticIdentity(
                    vExtracted[n], persisted->second))
                return error("ReloadConnectedFinalityFromDB: vote carrier logical value/"
                             "provenance mismatch; -reindex/resync required");
            setReferencedVotes.insert(*it);
        }
    }
    if (setReferencedVotes.size() != mapVotes.size())
        return error("ReloadConnectedFinalityFromDB: unpaired vote/carrier records; "
                     "-reindex/resync required");

    std::set<uint256> setConnectedSharesNew = setConnectedTallyShares;
    for (const auto& pair : mapShareBlocks)
    {
        CBlock activeBlock;
        int nCarrierHeight = -1;
        if (!loadActiveCarrier(pair.first, activeBlock, nCarrierHeight))
            return false;
        const std::vector<CFinalityTallyShare> vExtracted =
            ExtractFinalityTallySharesFromBlock(activeBlock);
        std::vector<uint256> vExtractedHashes;
        for (std::vector<CFinalityTallyShare>::const_iterator it =
                 vExtracted.begin(); it != vExtracted.end(); ++it)
            vExtractedHashes.push_back(it->GetHash());
        if (vExtractedHashes != pair.second)
            return error("ReloadConnectedFinalityFromDB: tally-share carrier %s index "
                         "does not match its active block; -reindex/resync required",
                         pair.first.ToString().substr(0,20).c_str());
        for (std::vector<uint256>::const_iterator it = pair.second.begin();
             it != pair.second.end(); ++it)
        {
            std::map<uint256, CFinalityTallyShare>::const_iterator persisted =
                mapPersistedShares.find(*it);
            if (persisted == mapPersistedShares.end())
                return error("ReloadConnectedFinalityFromDB: share carrier references "
                             "missing share; -reindex/resync required");
            const size_t n = it - pair.second.begin();
            if (!sameShare(vExtracted[n], persisted->second))
                return error("ReloadConnectedFinalityFromDB: share carrier logical "
                             "value mismatch; -reindex/resync required");
            setConnectedSharesNew.insert(*it);
        }
    }

    std::set<uint256> setReferencedCerts;
    for (const auto& pair : mapCertBlocks)
    {
        CBlock activeBlock;
        int nCarrierHeight = -1;
        if (!loadActiveCarrier(pair.first, activeBlock, nCarrierHeight))
            return false;
        std::vector<CFinalityTallyCertificate> vExtracted;
        FinalityEnvelopeDecodeResult failure = FINALITY_ENVELOPE_NO_MATCH;
        if (!ExtractFinalityTallyCertificatesFromBlockForHeight(
                activeBlock, nCarrierHeight, vExtracted, &failure))
            return error("ReloadConnectedFinalityFromDB: certificate carrier %s has an "
                         "invalid height-selected envelope (decode=%d); -reindex/resync required",
                         pair.first.ToString().substr(0,20).c_str(), (int)failure);
        std::vector<uint256> vExtractedHashes;
        for (std::vector<CFinalityTallyCertificate>::const_iterator it =
                 vExtracted.begin(); it != vExtracted.end(); ++it)
            vExtractedHashes.push_back(it->GetHash());
        if (vExtractedHashes != pair.second)
            return error("ReloadConnectedFinalityFromDB: certificate carrier %s index "
                         "does not match its active block; -reindex/resync required",
                         pair.first.ToString().substr(0,20).c_str());
        for (std::vector<uint256>::const_iterator it = pair.second.begin();
             it != pair.second.end(); ++it)
        {
            std::map<uint256, CFinalityTallyCertificate>::const_iterator persisted =
                mapCerts.find(*it);
            if (persisted == mapCerts.end())
                return error("ReloadConnectedFinalityFromDB: certificate carrier references "
                             "missing certificate; -reindex/resync required");
            const size_t n = it - pair.second.begin();
            if (!sameCert(vExtracted[n], persisted->second))
                return error("ReloadConnectedFinalityFromDB: certificate carrier logical "
                             "value/provenance mismatch; -reindex/resync required");
            setReferencedCerts.insert(*it);
        }
    }
    if (setReferencedCerts.size() != mapCerts.size())
        return error("ReloadConnectedFinalityFromDB: unpaired certificate/carrier records; "
                     "-reindex/resync required");

    // Merge only after every persisted record has been tied back to its exact
    // active carrier.  A failed integrity check leaves no additional tracker
    // state synthesized from corrupt disk records.
    if (!ResolveMissingVoteControlKeys(mapVotes, txdb))
        return error("ReloadConnectedFinalityFromDB: stake proof of a persisted vote is "
                     "unreadable; -reindex/resync required");
    for (const auto& pair : mapVotes)
    {
        if (mapVoteHashByNullifier.count(pair.second.nullifier))
            continue;
        if (!AddVote(pair.second, false, true))
            return false;
    }
    for (const auto& pair : mapCerts)
    {
        if (mapConnectedTallyCertificates.count(pair.first))
            continue;
        if (!AddTallyCertificate(pair.second, false, true))
            return false;
    }
    mapBlockConnectedVoteNullifiers = mapVoteBlocks;
    mapBlockConnectedTallyShares = mapShareBlocks;
    mapBlockConnectedTallyCertificates = mapCertBlocks;
    setConnectedTallyShares.swap(setConnectedSharesNew);
    return true;
}

bool CFinalityTracker::RestoreCommittedStateAfterAbort()
{
    {
        LOCK(cs_finality);
        nLastFinalizedHeight = 0;
        hashLastFinalized = 0;
        nLastFinalityTier = FINALITY_NONE;
        nConsecutiveHardEpochs = 0;
        nLastHardEpoch = -1;
        nPendingFinalizedHeight = 0;
        hashPendingFinalized = 0;
        mapFinalitySummaryAfterEpoch.clear();
        nFinalitySummaryDirtyFromEpoch = -1;

        mapEpochVotes.clear();
        mapEpochVoteWeight.clear();
        mapVoteHashByNullifier.clear();
        mapPendingVotes.clear();
        mapConnectedVotes.clear();
        mapVoteControlKeys.clear();
        mapBlockConnectedVoteNullifiers.clear();
        mapNoteVotesByHash.clear();
        mapBlockConnectedNoteVotes.clear();
        mapEpochCountedNoteVotes.clear();
        mapEpochEquivocatedNoteVotes.clear();
        mapNoteVoteCompact.clear();
        mapEpochNoteCarriers.clear();
        mapEpochNoteVoteCounts.clear();
        nNoteVotePruneFloor = -1;
        mapEpochEquivocatedVoteNullifiers.clear();
        mapEpochVoters.clear();
        mapEpochTransparentVoteCount.clear();
        mapEpochPrivateVoteCount.clear();
        mapTallyShares.clear();
        setConnectedTallyShares.clear();
        mapTallyAggregatePartials.clear();
        mapTallyPartialBySource.clear();
        mapBlockConnectedTallyShares.clear();
        mapPendingTallyCertificates.clear();
        mapConnectedTallyCertificates.clear();
        mapConnectedTallyCertificateByContext.clear();
        mapEpochTallyCertificates.clear();
        mapBlockConnectedTallyCertificates.clear();
        // Carriers from the aborted batch may not be durable: re-offer all carried evidence.
        for (const auto& pair : mapCarriedEquivocationEvidence)
            if (!mapPendingEquivocationEvidence.count(pair.first))
                mapPendingEquivocationEvidence[pair.first] = pair.second.second;
        mapCarriedEquivocationEvidence.clear();
    }

    CTxDB txdb("r");
    if (!LoadVotes(txdb) || !LoadNoteVotes(txdb) || !LoadTallyShares(txdb) ||
        !LoadTallyCertificates(txdb))
        return error("RestoreCommittedStateAfterAbort: committed finality state could not "
                     "be reconstructed; restart with -reindex/resync");
    return true;
}

void CFinalityTracker::PruneOldEpochs(int nCurrentEpoch)
{
    LOCK(cs_finality);
    int nMinEpoch = nCurrentEpoch - 10;
    if (nMinEpoch < 0)
        nMinEpoch = 0;

    // Connected finality is consensus/reorg state: prune only relay/automation
    // objects with no block carrier.
    for (std::map<uint256, CFinalityVote>::iterator it =
             mapPendingVotes.begin(); it != mapPendingVotes.end(); )
    {
        if (it->second.nEpoch < nMinEpoch)
        {
            std::map<uint256, uint256>::iterator hit =
                mapVoteHashByNullifier.find(it->first);
            if (hit != mapVoteHashByNullifier.end() &&
                hit->second == it->second.GetHash() &&
                !mapConnectedVotes.count(it->first))
                mapVoteHashByNullifier.erase(hit);
            mapPendingVotes.erase(it++);
        }
        else
            ++it;
    }

    PruneEquivocationEvidence(nMinEpoch);

    for (auto it = mapEpochEquivocatedVoteNullifiers.begin();
         it != mapEpochEquivocatedVoteNullifiers.end(); )
    {
        if (it->first < nMinEpoch)
            it = mapEpochEquivocatedVoteNullifiers.erase(it);
        else
            ++it;
    }

    for (auto it = mapTallyShares.begin(); it != mapTallyShares.end(); )
    {
        if (it->second.nEpoch < nMinEpoch &&
            !setConnectedTallyShares.count(it->first))
        {
            it = mapTallyShares.erase(it);
        }
        else
            ++it;
    }

    for (auto it = mapTallyAggregatePartials.begin(); it != mapTallyAggregatePartials.end(); )
    {
        if (it->second.nEpoch < nMinEpoch)
            it = mapTallyAggregatePartials.erase(it);
        else
            ++it;
    }

    for (std::map<uint256, CFinalityTallyCertificate>::iterator it =
             mapPendingTallyCertificates.begin();
         it != mapPendingTallyCertificates.end(); )
    {
        if (it->second.nEpoch < nMinEpoch)
            mapPendingTallyCertificates.erase(it++);
        else
            ++it;
    }
}


// ---------------------------------------------------------------------------
// P2P Message Processing
// ---------------------------------------------------------------------------

// Retired-vote drops per peer for the tip's epoch. No misbehaviour score: a 5.2.0.4 peer
// still follows the same chain.
static CCriticalSection cs_retiredVoteDrops;
static int g_nRetiredVoteDropEpoch = -1;
static std::map<CAddress, int> g_mapRetiredVoteDrops;

static int CurrentTipEpochForRelay()
{
    CBlockIndex* pBest = pindexBest;
    return pBest ? GetEpochForHeight(pBest->nHeight) : 0;
}

static bool PeerRetiredVoteDropsExhausted(const CNode* pfrom)
{
    LOCK(cs_retiredVoteDrops);
    const int nEpoch = CurrentTipEpochForRelay();
    if (nEpoch != g_nRetiredVoteDropEpoch)
    {
        g_nRetiredVoteDropEpoch = nEpoch;
        g_mapRetiredVoteDrops.clear();
    }
    std::map<CAddress, int>::const_iterator it = g_mapRetiredVoteDrops.find(pfrom->addr);
    return it != g_mapRetiredVoteDrops.end() && it->second >= FINALITY_PRIVATE_FVOTE_DROP_LIMIT;
}

static void RecordPeerRetiredVoteDrop(const CNode* pfrom)
{
    LOCK(cs_retiredVoteDrops);
    if (g_mapRetiredVoteDrops.size() > 4096)
        g_mapRetiredVoteDrops.clear();
    g_mapRetiredVoteDrops[pfrom->addr]++;
}

bool ProcessMessageFinality(CNode* pfrom, const std::string& strCommand, CDataStream& vRecv)
{
    if (strCommand == "fvote" || strCommand == FINALITY_CANONICAL_VOTE_COMMAND)
    {
        const bool fCanonicalCommand =
            strCommand == FINALITY_CANONICAL_VOTE_COMMAND;
        if (fCanonicalCommand != CanonicalFinalityTrafficAtTip())
            return false;
        if (PeerRetiredVoteDropsExhausted(pfrom))
            return false;

        CFinalityVote vote;
        if (fCanonicalCommand)
        {
            CCanonicalFinalityVoteEnvelope envelope;
            try {
                vRecv >> envelope;
            } catch (const std::exception&) {
                return false;
            }
            if (!vRecv.empty() || !envelope.ToLogical(vote))
                return false;
        }
        else
        {
            vRecv >> vote;
            vote.fCanonicalEnvelope = false;
        }

        if (IsPrivateFinalityActiveForEpoch(vote.nEpoch))
        {
            RecordPeerRetiredVoteDrop(pfrom);
            return false;
        }

        if (vote.IsPrivate() &&
            LegacyPrivateFinalityTrafficDisabledAtTip())
            return false;

        // Cheap checks first (before expensive ECDSA signature verification)
        if (vote.nEpoch < 0 || vote.nHeight < 0)
            return false;
        if (vote.hashBlock == 0 || vote.nullifier == 0)
            return false;
        if (!vote.IsPrivate() && (vote.nVoteWeight <= 0 || vote.vchPubKey.empty()))
            return false;
        if (vote.IsPrivate() && (vote.nVoteWeight != 0 || vote.nReward != 0 || !vote.vchPubKey.empty()))
            return false;
        // Reject future-timestamped votes (prevents permanent nullifier squatting)
        if (vote.nTime > GetAdjustedTime() + 300)
            return false;
        if (vote.IsExpired(GetAdjustedTime()))
            return false;

        // Epoch range check (cheap: avoids ECDSA on far-future votes)
        {
            int nCurrentEpoch = 0;
            CBlockIndex* pBest = pindexBest;
            if (pBest)
                nCurrentEpoch = GetEpochForHeight(pBest->nHeight);
            if (vote.nEpoch > nCurrentEpoch + 2)
                return false;
        }

        // Now do expensive ECDSA signature verification
        if (!vote.IsValid())
        {
            printf("ProcessMessageFinality: invalid vote from peer %s\n",
                   pfrom->addr.ToString().c_str());
            return false;
        }

        if (g_finalityTracker.AddVote(vote))
        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
            {
                if (pnode == pfrom)
                    continue;
                PushFinalityVoteMessage(pnode, vote);
            }
        }

        return true;
    }
    else if (strCommand == "ftshare")
    {
        if (LegacyPrivateFinalityTrafficDisabledAtTip())
            return false;
        CFinalityTallyShare share;
        vRecv >> share;

        if (!share.IsValidBasic())
            return false;

        int nCurrentEpoch = 0;
        {
            CBlockIndex* pBest = pindexBest;
            if (pBest)
                nCurrentEpoch = GetEpochForHeight(pBest->nHeight);
        }
        if (share.nEpoch > nCurrentEpoch + 2)
            return false;

        if (g_finalityTracker.AddTallyShare(share))
        {
            CTxDB txdb("r+");
            txdb.WriteFinalityTallyShare(share.GetHash(), share);

            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
            {
                if (pnode == pfrom)
                    continue;
                pnode->PushMessage("ftshare", share);
            }
        }

        return true;
    }
    else if (strCommand == "ftpart")
    {
        if (LegacyPrivateFinalityTrafficDisabledAtTip())
            return false;
        CFinalityTallyAggregatePartial partial;
        vRecv >> partial;

        if (!partial.IsValidBasic())
            return false;

        int nCurrentEpoch = 0;
        {
            CBlockIndex* pBest = pindexBest;
            if (pBest)
                nCurrentEpoch = GetEpochForHeight(pBest->nHeight);
        }
        if (partial.nEpoch > nCurrentEpoch + 2)
            return false;

        if (g_finalityTracker.AddTallyAggregatePartial(partial))
        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
            {
                if (pnode == pfrom)
                    continue;
                pnode->PushMessage("ftpart", partial);
            }
        }

        return true;
    }
    else if (strCommand == "ftcert" ||
             strCommand == FINALITY_CANONICAL_TALLY_CERT_COMMAND)
    {
        const bool fCanonicalCommand =
            strCommand == FINALITY_CANONICAL_TALLY_CERT_COMMAND;
        if (fCanonicalCommand != CanonicalFinalityTrafficAtTip())
            return false;

        CFinalityTallyCertificate cert;
        if (fCanonicalCommand)
        {
            CCanonicalFinalityTallyCertificateEnvelope envelope;
            try {
                vRecv >> envelope;
            } catch (const std::exception&) {
                return false;
            }
            if (!vRecv.empty() || !envelope.ToLogical(cert))
                return false;
        }
        else
        {
            vRecv >> cert;
            cert.fCanonicalEnvelope = false;
        }

        if (cert.HasPrivateWeight() &&
            LegacyPrivateFinalityTrafficDisabledAtTip())
            return false;

        if (cert.nEpoch < 0 || cert.nHeight < 0 || cert.hashBlock == 0)
            return false;
        if (!cert.IsValidBasic())
            return false;

        int nCurrentEpoch = 0;
        {
            CBlockIndex* pBest = pindexBest;
            if (pBest)
                nCurrentEpoch = GetEpochForHeight(pBest->nHeight);
        }
        if (cert.nEpoch > nCurrentEpoch + 2)
            return false;

        if (g_finalityTracker.AddTallyCertificate(cert))
        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
            {
                if (pnode == pfrom)
                    continue;
                PushFinalityTallyCertificateMessage(pnode, cert);
            }
        }

        return true;
    }
    else if (strCommand == "fvreq")
    {
        int nEpoch;
        vRecv >> nEpoch;

        // Validate epoch range (prevent amplification from arbitrary epoch requests)
        int nCurrentEpoch = 0;
        {
            CBlockIndex* pBest = pindexBest;
            if (pBest)
                nCurrentEpoch = GetEpochForHeight(pBest->nHeight);
        }
        if (nEpoch < 0 || nEpoch > nCurrentEpoch + 1)
            return false;
        if (IsPrivateFinalityActiveForEpoch(nEpoch))
            return true;

        // Rate limit: max 1 fvreq per 5 seconds per peer
        static std::map<CAddress, int64_t> mapLastFvreq;
        int64_t nNow = GetTimeMillis();
        if (mapLastFvreq.count(pfrom->addr) && nNow - mapLastFvreq[pfrom->addr] < 5000)
            return false;
        mapLastFvreq[pfrom->addr] = nNow;

        // Bound map size to prevent memory growth from many peers
        if (mapLastFvreq.size() > 1000)
            mapLastFvreq.clear();

        // Connected votes, then the relayed ones no block has carried yet: a peer that
        // restarted inside an inclusion window lost its pending set, and if it is the
        // only miner those votes reach no block unless it asks for them again.
        std::vector<CFinalityVote> votes = g_finalityTracker.GetEpochVotes(nEpoch);
        std::set<uint256> setServed;
        for (const CFinalityVote& vote : votes)
        {
            if (vote.IsPrivate() &&
                LegacyPrivateFinalityTrafficDisabledAtTip())
                continue;
            setServed.insert(vote.nullifier);
            PushFinalityVoteMessage(pfrom, vote);
        }
        std::vector<CFinalityVote> pending = g_finalityTracker.GetPendingVotes(nEpoch);
        for (const CFinalityVote& vote : pending)
        {
            if (setServed.count(vote.nullifier))
                continue;
            if (vote.IsPrivate() &&
                LegacyPrivateFinalityTrafficDisabledAtTip())
                continue;
            PushFinalityVoteMessage(pfrom, vote);
        }
        if (!LegacyPrivateFinalityTrafficDisabledAtTip())
        {
            std::vector<CFinalityTallyShare> shares =
                g_finalityTracker.GetEpochTallyShares(nEpoch);
            for (const CFinalityTallyShare& share : shares)
                pfrom->PushMessage("ftshare", share);
            std::vector<CFinalityTallyAggregatePartial> partials =
                g_finalityTracker.GetEpochTallyAggregatePartials(nEpoch);
            for (const CFinalityTallyAggregatePartial& partial : partials)
                pfrom->PushMessage("ftpart", partial);
        }
        std::vector<CFinalityTallyCertificate> certs = g_finalityTracker.GetEpochTallyCertificates(nEpoch);
        for (const CFinalityTallyCertificate& cert : certs)
        {
            if (cert.HasPrivateWeight() &&
                LegacyPrivateFinalityTrafficDisabledAtTip())
                continue;
            PushFinalityTallyCertificateMessage(pfrom, cert);
        }

        return true;
    }

    return false;
}

static bool ProcessFinalityTallyCommitteeEpoch(int nEpoch,
                                               const CFinalityTallyConfig& config,
                                               const CKey& keyLocal)
{
    if (nEpoch < 0)
        return false;

    bool fDidWork = false;
    std::map<CFinalityTallyGroupKey, CFinalityTallyGroupWork> mapGroups;
    std::vector<CFinalityTallyShare> vShares = g_finalityTracker.GetEpochTallyShares(nEpoch);
    for (const CFinalityTallyShare& share : vShares)
    {
        if (share.nVersion != 2 ||
            share.committeeSetHash != config.committeeSetHash ||
            !share.IsValidBasic())
            continue;

        CFinalityTallyGroupKey key;
        key.nEpoch = share.nEpoch;
        key.hashBlock = share.hashBlock;
        key.hashCurveRoot = share.hashCurveRoot;
        key.hashNullifierRoot = share.hashNullifierRoot;
        key.committeeSetHash = share.committeeSetHash;
        CFinalityTallyGroupWork& group = mapGroups[key];
        group.key = key;
        group.vShares.push_back(share);
        group.vShareHashes.push_back(share.GetHash());

        CFinalityTallyPlainShare plain;
        if (DecryptFinalityTallyShareForRecipient(share,
                                                  config,
                                                  keyLocal,
                                                  config.nLocalCommitteeIndex,
                                                  plain))
            group.vLocalPlainShares.push_back(plain);
    }

    std::vector<CFinalityTallyAggregatePartial> vPartials =
        g_finalityTracker.GetEpochTallyAggregatePartials(nEpoch);
    static std::set<uint256> setProducedPartialContexts;

    for (std::pair<const CFinalityTallyGroupKey, CFinalityTallyGroupWork>& pair : mapGroups)
    {
        CFinalityTallyGroupWork& group = pair.second;
        std::sort(group.vShareHashes.begin(), group.vShareHashes.end());
        group.vShareHashes.erase(std::unique(group.vShareHashes.begin(), group.vShareHashes.end()),
                                 group.vShareHashes.end());
        if (group.vLocalPlainShares.empty())
            continue;

        bool fHaveLocalPartial = false;
        for (const CFinalityTallyAggregatePartial& partial : vPartials)
        {
            if (partial.nSourceIndex == config.nLocalCommitteeIndex &&
                FinalityPartialMatchesGroup(partial, group))
            {
                fHaveLocalPartial = true;
                break;
            }
        }

        uint256 hashPartialContext = FinalityAutomationContextHash(
            "Innova/Finality/TallyPartialAutomation/v2",
            group.key,
            config.nLocalCommitteeIndex,
            group.vShareHashes);
        if (!fHaveLocalPartial && !setProducedPartialContexts.count(hashPartialContext))
        {
            CFinalityTallyPlainShare aggregate;
            if (AggregateFinalityTallyPlainShares(group.vLocalPlainShares, aggregate))
            {
                CFinalityTallyAggregatePartial partial;
                partial.nVersion = 2;
                partial.nEpoch = group.key.nEpoch;
                partial.hashBlock = group.key.hashBlock;
                partial.hashCurveRoot = group.key.hashCurveRoot;
                partial.hashNullifierRoot = group.key.hashNullifierRoot;
                partial.committeeSetHash = group.key.committeeSetHash;
                partial.vTallyShareHashes = group.vShareHashes;
                if (BuildEncryptedFinalityTallyAggregatePartial(partial,
                                                                 aggregate,
                                                                 config,
                                                                 keyLocal) &&
                    g_finalityTracker.AddTallyAggregatePartial(partial))
                {
                    setProducedPartialContexts.insert(hashPartialContext);
                    vPartials.push_back(partial);
                    RelayFinalityTallyAggregatePartial(partial);
                    fDidWork = true;
                }
            }
        }
    }

    std::map<CFinalityTallyCohortKey, std::vector<CFinalityTallyGroupKey> > mapCohorts;
    for (std::pair<const CFinalityTallyGroupKey, CFinalityTallyGroupWork>& pair : mapGroups)
    {
        CFinalityTallyGroupWork& group = pair.second;
        if (!FinalityRecoverGroupFromPartials(group, vPartials, config, keyLocal))
            continue;

        CFinalityTallyCohortKey cohort;
        cohort.nEpoch = group.key.nEpoch;
        cohort.hashCurveRoot = group.key.hashCurveRoot;
        cohort.hashNullifierRoot = group.key.hashNullifierRoot;
        cohort.committeeSetHash = group.key.committeeSetHash;
        mapCohorts[cohort].push_back(group.key);
    }

    for (const std::pair<const CFinalityTallyCohortKey, std::vector<CFinalityTallyGroupKey> >& pair : mapCohorts)
    {
        if (FinalityBuildAndRelayCertificateForCohort(nEpoch,
                                                      pair.first,
                                                      pair.second,
                                                      mapGroups))
            fDidWork = true;
    }

    return fDidWork;
}

// --- F2 note tally automation -----------------------------------------------------
// Production side only: consensus reads only the certificate in a block and re-derives its
// inputs, so a stale producer yields a pending certificate, not a chain split.
bool BuildNoteTallyCertificate(int nEpoch,
                               const std::vector<CFinalityVote>& vConnectedTransparent,
                               const std::vector<CNoteFinalityVote>& vCounted,
                               CFinalityTallyCertificate& certOut,
                               std::string* pstrError,
                               const CFinalityTracker* pTracker)
{
    auto fail = [&](const std::string& strReason) -> bool {
        if (pstrError)
            *pstrError = strReason;
        return false;
    };
    if (nEpoch < 0)
        return fail("negative epoch");
    // The COUNTED view, never the raw carried votes: an equivocated tag appears twice
    // among the carried set and every coverage routine hard-fails on a repeated tag.
    if (vCounted.empty())
        return fail("no counted note votes");

    // The winner and the transparent fields are the canonical transparent result. The
    // note leg's voters count toward its floor, so one transparent voter plus note votes
    // still has a skeleton; the validator rebuilds exactly this.
    CFinalityTallyCertificate skeleton;
    std::string strError;
    bool fNoteOnly = false;
    size_t nNoteVoters = 0;
    for (size_t i = 0; i < vCounted.size(); i++)
        if (vCounted[i].nEpoch == nEpoch)
            nNoteVoters++;
    const bool fHardened = pTracker && IsFinalityHardeningActiveForEpoch(nEpoch);
    if (!BuildCanonicalTransparentFinalityCertificate(
            vConnectedTransparent, skeleton, &strError, nNoteVoters,
            fHardened ? pTracker->GetFinalityQuorumReference(nEpoch, false) : 0,
            fHardened ? pTracker->GetTransparentVoterUnits(nEpoch, vConnectedTransparent) : -1))
    {
        // Only an epoch with NO transparent vote falls through to the note-only skeleton.
        if (!vConnectedTransparent.empty())
            return fail("no transparent skeleton: " + strError);
        if (!BuildNoteOnlyFinalitySkeleton(nEpoch, vCounted, skeleton, &strError))
            return fail("no note-only skeleton: " + strError);
        fNoteOnly = true;
    }
    const uint256 hashWinner = skeleton.hashBlock;

    std::vector<uint256> vCountedTags;
    if (!GetNoteVoteSetTags(vCounted, vCountedTags) || vCountedTags.empty())
        return fail("counted note votes are not one tag per vote");
    if (skeleton.vVoteNullifiers.size() + vCountedTags.size() <
        (size_t)FINALITY_MIN_VOTERS)
        return fail("too few voters");

    // Tier from the plaintext voter counts, as CheckTallyCertificate derives it.
    int nNoteVoterCount = 0;
    int nNoteWinners = 0;
    GetNoteVoteCounts(vCounted, hashWinner, nNoteVoterCount, nNoteWinners);
    int nTransparentVoters = 0;
    int nTransparentWinners = 0;
    for (size_t i = 0; i < vConnectedTransparent.size(); i++)
    {
        if (vConnectedTransparent[i].nEpoch != nEpoch ||
            vConnectedTransparent[i].IsPrivate())
            continue;
        nTransparentVoters++;
        if (vConnectedTransparent[i].hashBlock == hashWinner)
            nTransparentWinners++;
    }
    if (fHardened)
        nTransparentVoters = pTracker->GetTransparentVoterUnits(
            nEpoch, vConnectedTransparent, &hashWinner, &nTransparentWinners);
    const int64_t nCountWinners = (int64_t)nTransparentWinners + (int64_t)nNoteWinners;
    const FinalityTier tier = (FinalityTier)ApplyFinalityStakeQuorum(
        FinalityDetermineTier((int64_t)nTransparentVoters + (int64_t)nNoteVoterCount, nCountWinners),
        nCountWinners, fHardened ? pTracker->GetFinalityQuorumReference(nEpoch, true) : 0);
    if (tier == FINALITY_NONE)
        return fail("no tier");
    // Consensus takes a note-only certificate only at an exclusive share.
    if (fNoteOnly && tier < FINALITY_SOFT)
        return fail("note-only tier below the unique-winner tier");

    CFinalityTallyCertificate cert = skeleton;
    cert.nVersion = FINALITY_NOTE_CERT_VERSION;
    cert.committeeSetHash = 0;
    cert.nTier = (int)tier;
    cert.hashNoteVoteRoot = ComputeNoteVoteSetRoot(vCountedTags);
    cert.nNoteVoteCount = (uint32_t)vCountedTags.size();
    cert.vSignerIndexes.clear();
    cert.vSignerSigs.clear();
    if (!cert.IsValidBasic(&strError))
        return fail("certificate is invalid: " + strError);
    certOut = cert;
    return true;
}

std::vector<CFinalityTallyCertificate> BuildConnectedTallyCertificates(
    const CFinalityTracker& tracker, int nEpoch, int nTipHeight,
    std::string* pstrTransparentError, std::string* pstrNoteError)
{
    std::vector<CFinalityTallyCertificate> vOut;
    if (nEpoch < 0)
        return vOut;
    const std::vector<CFinalityVote> vConnected = tracker.GetConnectedEpochVotes(nEpoch);
    CFinalityTallyCertificate cert;
    const bool fHardened = IsFinalityHardeningActiveForEpoch(nEpoch);
    if (BuildCanonicalTransparentFinalityCertificate(
            vConnected, cert, pstrTransparentError, 0,
            fHardened ? tracker.GetFinalityQuorumReference(nEpoch, false) : 0,
            fHardened ? tracker.GetTransparentVoterUnits(nEpoch, vConnected) : -1))
        vOut.push_back(cert);
    if (IsIV5NoteVoteActiveAtHeight(nTipHeight + 1) &&
        BuildNoteTallyCertificate(nEpoch, vConnected, tracker.GetCountedEpochNoteVotes(nEpoch),
                                  cert, pstrNoteError, &tracker))
        vOut.push_back(cert);
    return vOut;
}

// Any node builds the epoch's certificates from its connected view; no seat or tally
// key is involved. AddTallyCertificate runs the same relay-mode check a peer runs, so a
// producer holding a stale view keeps the certificate out of its pending set.
static bool ProduceConnectedTallyCertificatesEpoch(int nEpoch, int nTipHeight)
{
    std::string strTransparentError;
    std::string strNoteError;
    const std::vector<CFinalityTallyCertificate> vBuilt = BuildConnectedTallyCertificates(
        g_finalityTracker, nEpoch, nTipHeight, &strTransparentError, &strNoteError);
    if (fDebug && !strTransparentError.empty())
        printf("ProcessFinalityTallyCommittee: canonical epoch %d not ready: %s\n",
               nEpoch, strTransparentError.c_str());
    if (fDebug && !strNoteError.empty() && strNoteError != "no counted note votes")
        printf("ProduceNoteTallyCertificateEpoch: epoch %d: %s\n", nEpoch,
               strNoteError.c_str());
    bool fDidWork = false;
    for (const CFinalityTallyCertificate& cert : vBuilt)
    {
        if (fDebug && cert.HasNoteWeight())
            printf("ProduceNoteTallyCertificateEpoch: epoch %d tier=%d note_votes=%u "
                   "transparent_votes=%u\n",
                   nEpoch, cert.nTier, (unsigned int)cert.nNoteVoteCount,
                   (unsigned int)cert.vVoteNullifiers.size());
        if (!g_finalityTracker.AddTallyCertificate(cert))
            continue;
        LogBuiltNoteCertificate(cert);
        RelayFinalityTallyCertificate(cert);
        fDidWork = true;
    }
    return fDidWork;
}

bool ProcessFinalityTallyCommittee()
{
    // Called from the staking loop and the finality voter; one writer at a time. A cycle that
    // finds the pass running waits for the next one.
    static CCriticalSection cs_tallyAutomation;
    TRY_LOCK(cs_tallyAutomation, lockAutomation);
    if (!lockAutomation)
        return false;

    int nCurrentEpoch = -1;
    int nTipHeight = -1;
    {
        LOCK(cs_main);
        if (!pindexBest || pindexBest->nHeight < FORK_HEIGHT_DAG)
            return false;
        nTipHeight = pindexBest->nHeight;
        nCurrentEpoch = GetEpochForHeight(nTipHeight);
    }

    // At A-1 the next candidate requires the new domain: build a transparent
    // certificate from the frozen connected vote set, and publish it only after
    // construction and validation both succeed.
    if (UseCanonicalFinalityTrafficForTip(nTipHeight))
    {
        // Epochs whose vote sets are frozen: the previous one, and the current one once
        // its inclusion window is closed. Templates build the same set
        // (GetSelfBuiltTallyCertificatesForBlock).
        bool fDidWork = false;
        if (nCurrentEpoch > 0)
            fDidWork |= ProduceConnectedTallyCertificatesEpoch(nCurrentEpoch - 1, nTipHeight);
        if (IsFinalityVoteWindowClosedForTip(nCurrentEpoch, nTipHeight))
            fDidWork |= ProduceConnectedTallyCertificatesEpoch(nCurrentEpoch, nTipHeight);
        return fDidWork;
    }

    if (LegacyPrivateFinalityTrafficDisabledAtTip())
        return false;
    CFinalityTallyConfig config = GetFinalityTallyConfig();
    if (!config.CanProduceCertificates())
        return false;

    CKey keyLocal;
    if (!GetFinalityTallyPrivateKey(keyLocal))
        return false;

    bool fDidWork = false;
    // The previous epoch's vote-inclusion window is always closed (we are a full
    // epoch past it), so its connected vote set is frozen and a cert built from it
    // satisfies the connect-time coverage rule (R3).
    if (nCurrentEpoch > 0)
        fDidWork |= ProcessFinalityTallyCommitteeEpoch(nCurrentEpoch - 1, config, keyLocal);
    // Build the current epoch's cert only once its window has closed
    // (tip >= H_E + K). Before that the connected set is still growing, and any
    // cert would be rejected at connect by the coverage rule (R3) and the cert
    // position floor (R2). Pre-fork, retain the prior unconditional behavior.
    bool fCurrentWindowClosed =
        IsFinalityVoteWindowClosedForTip(nCurrentEpoch, nTipHeight);
    if (fCurrentWindowClosed)
        fDidWork |= ProcessFinalityTallyCommitteeEpoch(nCurrentEpoch, config, keyLocal);
    return fDidWork;
}

int CountDecryptableFinalityTallyShares(int nEpoch)
{
    CFinalityTallyConfig config = GetFinalityTallyConfig();
    if (!config.CanProduceCertificates())
        return 0;

    CKey keyLocal;
    if (!GetFinalityTallyPrivateKey(keyLocal))
        return 0;

    int nCount = 0;
    std::vector<CFinalityTallyShare> vShares = g_finalityTracker.GetEpochTallyShares(nEpoch);
    for (const CFinalityTallyShare& share : vShares)
    {
        if (share.committeeSetHash != config.committeeSetHash)
            continue;
        CFinalityTallyPlainShare plain;
        if (DecryptFinalityTallyShareForRecipient(share,
                                                  config,
                                                  keyLocal,
                                                  config.nLocalCommitteeIndex,
                                                  plain))
            nCount++;
    }
    return nCount;
}


// ---------------------------------------------------------------------------
// Vote scheduling
// ---------------------------------------------------------------------------

static CFinalityVoteSchedule g_finalityVoteSchedule;
static boost::mutex g_mutexFinalityVoteWake;
static boost::condition_variable g_condFinalityVoteWake;
// Edge-triggered and consumed by the waiter; a level would spin for the rest of the epoch.
static bool g_fFinalityVoteWakePending = false;
// Sticky, set once by the shutdown path under the same mutex. Unlike fShutdown
// it is read under that mutex, so a waiter cannot miss it and re-enter the wait.
static bool g_fFinalityVoteStop = false;

CFinalityVoteSchedule& GetFinalityVoteSchedule()
{
    return g_finalityVoteSchedule;
}

void NotifyFinalityTipChanged(int nHeight)
{
    if (nHeight < FORK_HEIGHT_FINALITY)
        return;

    int nEpoch = GetEpochForHeight(nHeight);
    int nBoundary = GetEpochBoundaryHeight(nEpoch, nHeight);

    bool fWake = false;
    {
        boost::unique_lock<boost::mutex> lock(g_mutexFinalityVoteWake);
        if (g_finalityVoteSchedule.OnTipChanged(nHeight, nEpoch, nBoundary,
                                                GetFinalityVoteProducerWindow(nHeight),
                                                GetFinalityVoteEmitOffset(nHeight)))
        {
            g_fFinalityVoteWakePending = true;
            fWake = true;
        }
    }
    if (fWake)
        g_condFinalityVoteWake.notify_all();
}

void WaitForFinalityVoteWork(int64_t nTimeoutMs)
{
    boost::unique_lock<boost::mutex> lock(g_mutexFinalityVoteWake);
    // Never wait once shutdown is latched: the static condition variable would be destroyed
    // under the waiter and boost aborts.
    if (g_fFinalityVoteStop || g_fFinalityVoteWakePending)
    {
        g_fFinalityVoteWakePending = false;
        return;
    }
    g_condFinalityVoteWake.timed_wait(lock,
        boost::posix_time::milliseconds(nTimeoutMs));
    g_fFinalityVoteWakePending = false;
}

bool FinalityVoterShouldStop()
{
    boost::unique_lock<boost::mutex> lock(g_mutexFinalityVoteWake);
    return g_fFinalityVoteStop;
}

void StopFinalityVoter()
{
    {
        boost::unique_lock<boost::mutex> lock(g_mutexFinalityVoteWake);
        g_fFinalityVoteStop = true;
    }
    // Both waiters on this variable: the voter loop, and post-DAG the staking loop.
    g_condFinalityVoteWake.notify_all();

    // Called before Finalise() takes cs_main, so a pass already inside cs_main
    // can finish and reach the stop check at the top of its loop.
    int64_t nStart = GetTimeMillis();
    while (vnThreadsRunning[THREAD_FINALITY_VOTER] > 0)
    {
        if (GetTimeMillis() - nStart > FINALITY_VOTER_STOP_TIMEOUT_MS)
        {
            printf("StopFinalityVoter : ThreadFinalityVoter still running after "
                   "%d ms\n", (int)FINALITY_VOTER_STOP_TIMEOUT_MS);
            return;
        }
        MilliSleep(20);
    }
}

FinalityVoteClaim ClaimFinalityVote(int nTipHeight, int& nEpochOut)
{
    boost::unique_lock<boost::mutex> lock(g_mutexFinalityVoteWake);
    return g_finalityVoteSchedule.Claim(nTipHeight,
                                        GetFinalityVoteProducerWindow(nTipHeight),
                                        FINALITY_VOTE_ATTEMPTS_PER_EPOCH,
                                        nEpochOut,
                                        GetFinalityVoteEmitOffset(nTipHeight));
}

void ReleaseFinalityVote(int nEpoch, bool fProduced)
{
    boost::unique_lock<boost::mutex> lock(g_mutexFinalityVoteWake);
    g_finalityVoteSchedule.Release(nEpoch, fProduced);
}

// ---------------------------------------------------------------------------
// Finality Voter Thread
// ---------------------------------------------------------------------------

static void RebroadcastOwnVoteIfUncarried(int nCurrentHeight)
{
    CFinalityVote vote;
    int64_t nLastRelayMs = 0;
    {
        LOCK(cs_ownFinalityVote);
        if (!fHaveOwnVote)
            return;
        vote = voteOwnLast;
        nLastRelayMs = nOwnVoteLastRelayMs;
    }
    if (IsPrivateFinalityActiveForEpoch(vote.nEpoch))
        return;
    bool fConnected = false;
    const std::vector<CFinalityVote> vConnected = g_finalityTracker.GetEpochVotes(vote.nEpoch);
    for (size_t i = 0; i < vConnected.size() && !fConnected; i++)
        fConnected = vConnected[i].nullifier == vote.nullifier;
    if (!OwnVoteNeedsRebroadcast(vote, nCurrentHeight, fConnected, GetTimeMillis(), nLastRelayMs))
        return;
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
            PushFinalityVoteMessage(pnode, vote);
    }
    {
        LOCK(cs_ownFinalityVote);
        nOwnVoteLastRelayMs = GetTimeMillis();
    }
    printf("FinalityVoter: re-relayed the epoch %d vote; no block has carried it yet (height %d)\n",
           vote.nEpoch, nCurrentHeight);
}

// This node's latest note vote, for one re-prove when its boundary leaves the active
// chain or the vote is evicted while the window is still open.
static CCriticalSection cs_ownNoteVote;
static int g_nOwnNoteVoteEpoch = -1;
static uint256 g_hashOwnNoteVoteBoundary = 0;
static uint256 g_ownNoteVoteKeyImage = 0;
static bool g_fOwnNoteVoteReproved = false;

void RecordOwnNoteVote(int nEpoch, const uint256& hashBoundary, const uint256& keyImage)
{
    LOCK(cs_ownNoteVote);
    if (g_nOwnNoteVoteEpoch != nEpoch)
        g_fOwnNoteVoteReproved = false;
    g_nOwnNoteVoteEpoch = nEpoch;
    g_hashOwnNoteVoteBoundary = hashBoundary;
    g_ownNoteVoteKeyImage = keyImage;
}

int GetOwnNoteVoteEpoch()
{
    LOCK(cs_ownNoteVote);
    return g_nOwnNoteVoteEpoch;
}

uint256 GetOwnNoteVoteKeyImage()
{
    LOCK(cs_ownNoteVote);
    return g_ownNoteVoteKeyImage;
}

static bool OwnNoteVoteNeedsReprove(int nTipHeight)
{
    int nEpoch;
    uint256 hashBoundary, keyImage;
    {
        LOCK(cs_ownNoteVote);
        if (g_nOwnNoteVoteEpoch < 0 || g_fOwnNoteVoteReproved)
            return false;
        nEpoch = g_nOwnNoteVoteEpoch;
        hashBoundary = g_hashOwnNoteVoteBoundary;
        keyImage = g_ownNoteVoteKeyImage;
    }
    if (!IsPrivateFinalityActiveForEpoch(nEpoch) || GetEpochForHeight(nTipHeight) != nEpoch)
        return false;
    const int nBoundary = GetEpochBoundaryHeight(nEpoch, nTipHeight);
    if (nTipHeight + 1 >= nBoundary + FINALITY_NOTE_VOTE_INCLUSION_WINDOW)
        return false;
    bool fNeeds = false;
    {
        LOCK(cs_main);
        const CBlockIndex* pBoundary = FindBlockByHeight(nBoundary);
        if (!pBoundary || pBoundary->GetBlockHash() != hashBoundary)
            fNeeds = true;
    }
    if (!fNeeds)
    {
        bool fInPool = false;
        {
            LOCK(mempool.cs);
            fInPool = mempool.mapPrivacyVNextNullifier.count(keyImage) != 0;
        }
        if (!fInPool)
        {
            CTxDB txdb("r");
            CPrivacyVNextNullifierSpent spent;
            fNeeds = txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent) == TXDB_READ_NOT_FOUND;
        }
    }
    if (fNeeds)
    {
        LOCK(cs_ownNoteVote);
        g_fOwnNoteVoteReproved = true;
    }
    return fNeeds;
}

static void FinalityVoterLoop()
{
    const bool fVotingDisabled = GetBoolArg("-nofinalityvoting", false);
    if (fVotingDisabled)
        printf("ThreadFinalityVoter: voting disabled\n");

    int64_t nPollMs = FINALITY_VOTER_POLL_MS_PRE_DAG;
    int64_t nLastTallyPassMs = 0;
    int nLastPruneEpoch = -1;

    while (!fShutdown && !FinalityVoterShouldStop())
    {
        // Woken by the tip hook. The timeout only bounds the tally pass and shutdown check; the
        // latch decides whether this node owes a vote.
        WaitForFinalityVoteWork(nPollMs);

        if (fShutdown || FinalityVoterShouldStop())
            break;

        // Once per epoch, whatever the vote outcome; under cs_main so it never interleaves
        // with a block connect.
        {
            LOCK(cs_main);
            if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_DAG)
            {
                const int nTipEpoch = GetEpochForHeight(pindexBest->nHeight);
                if (nTipEpoch != nLastPruneEpoch)
                {
                    nLastPruneEpoch = nTipEpoch;
                    g_finalityTracker.PruneOldEpochs(nTipEpoch);
                    CTxDB txdbPrune;
                    const int nFloor = CFinalityTracker::GetNoteVotePruneFloor(
                        txdbPrune, pindexBest->nHeight);
                    const int nPruned = g_finalityTracker.PruneConnectedNoteVotes(txdbPrune, nFloor);
                    if (nPruned > 0 && fDebug)
                        printf("FinalityVoter: pruned note-vote bodies of %d epochs below %d\n",
                               nPruned, nFloor);
                }
            }
        }

        if (fVotingDisabled)
        {
            nPollMs = FINALITY_VOTER_POLL_MS_PRE_DAG;
            continue;
        }

        if (IsInitialBlockDownload())
            continue;

        int nCurrentHeight = 0;
        {
            LOCK(cs_main);
            if (!pindexBest)
                continue;
            nCurrentHeight = pindexBest->nHeight;
        }

        nPollMs = GetFinalityVoterPollMs(nCurrentHeight);

        if (nCurrentHeight < FORK_HEIGHT_FINALITY)
            continue;

        // Tally ahead of the vote-window gates (a certificate is built once the window
        // closes) so a vote-only node without -staking still tallies; rate-limited
        // separately from the vote poll.
        if (nCurrentHeight >= FORK_HEIGHT_DAG &&
            GetTimeMillis() - nLastTallyPassMs >= FINALITY_VOTER_POLL_MS_PRE_DAG)
        {
            nLastTallyPassMs = GetTimeMillis();
            ProcessFinalityTallyCommittee();
        }

        // A tip advance may have arrived while this pass was busy; the latch
        // carries it, so claim against the tip as it stands now.
        NotifyFinalityTipChanged(nCurrentHeight);

        RebroadcastOwnVoteIfUncarried(nCurrentHeight);

        if (OwnNoteVoteNeedsReprove(nCurrentHeight))
        {
            printf("FinalityVoter: own note vote for epoch %d left the chain or the pool; "
                   "proving once more\n", GetOwnNoteVoteEpoch());
            ProduceFinalityVote();
        }

        int nClaimedEpoch = -1;
        if (ClaimFinalityVote(nCurrentHeight, nClaimedEpoch) != FINALITY_VOTE_CLAIM_OK)
            continue;

        bool fProduced = ProduceFinalityVote();
        ReleaseFinalityVote(nClaimedEpoch, fProduced);
        if (fProduced)
            g_finalityTracker.PruneOldEpochs(nClaimedEpoch);
    }
}

void ThreadFinalityVoter(void* parg)
{
    printf("ThreadFinalityVoter started\n");
    // Accounted so StopFinalityVoter can prove the waiter is gone before the
    // static condition variable it sleeps on is destroyed.
    try
    {
        vnThreadsRunning[THREAD_FINALITY_VOTER]++;
        FinalityVoterLoop();
        // Logged before the count drops, so a debug.log that reports the voter
        // stopped is proof it was gone before shutdown continued.
        printf("ThreadFinalityVoter stopped\n");
        vnThreadsRunning[THREAD_FINALITY_VOTER]--;
    }
    catch (std::exception& e) {
        vnThreadsRunning[THREAD_FINALITY_VOTER]--;
        PrintException(&e, "ThreadFinalityVoter()");
    } catch (...) {
        vnThreadsRunning[THREAD_FINALITY_VOTER]--;
        PrintException(NULL, "ThreadFinalityVoter()");
    }
}

static std::string GetFinalityVoteModeArg()
{
    std::string strMode = ToLowerASCII(GetArg("-finalityvotemode", "auto"));
    if (strMode != "auto" && strMode != "transparent" && strMode != "note" &&
        strMode != "nullstake" && strMode != "nullstakecold")
    {
        printf("WARNING: Unknown -finalityvotemode '%s', using auto\n", strMode.c_str());
        strMode = "auto";
    }
    return strMode;
}

FinalityVoteLane GetFinalityVoteLaneForMode(const std::string& strVoteMode)
{
    return GetFinalityVoteLaneForEpoch(strVoteMode, -1);
}

FinalityVoteLane GetFinalityVoteLaneForEpoch(const std::string& strVoteMode, int nEpoch)
{
    if (strVoteMode == "note" || strVoteMode == "nullstake" ||
        strVoteMode == "nullstakecold")
        return FINALITY_VOTE_LANE_ANONYMOUS;
    const bool fPrivate = IsPrivateFinalityActiveForEpoch(nEpoch);
    if (strVoteMode == "transparent")
        return fPrivate ? FINALITY_VOTE_LANE_NONE : FINALITY_VOTE_LANE_IDENTITY;
    // auto (and anything normalised to it).
    return fPrivate ? FINALITY_VOTE_LANE_ANONYMOUS : FINALITY_VOTE_LANE_IDENTITY;
}

std::string GetConfiguredFinalityVoteMode()
{
    return GetFinalityVoteModeArg();
}

int GetFinalityNextVoteEpoch()
{
    const CBlockIndex* pTip = pindexBest;
    if (!pTip)
        return -1;
    return GetEpochForHeight(pTip->nHeight + 1);
}

FinalityVoteLane GetConfiguredFinalityVoteLane()
{
    return GetFinalityVoteLaneForEpoch(GetFinalityVoteModeArg(), GetFinalityNextVoteEpoch());
}

// The lane latch. A node emits in one lane per epoch and never returns to the identity
// lane once it has emitted anonymously; the one permitted move is identity to anonymous
// at the private-finality fork.
static CCriticalSection cs_voteEmissionLane;
static FinalityVoteLane g_emittedVoteLane = FINALITY_VOTE_LANE_NONE;
static int g_nEmittedVoteLaneEpoch = -1;
// Persisted across restarts: the last pre-fork identity-lane epoch and the drawn first
// note-vote epoch.
static int g_nIdentityHistoryEpoch = -1;
static int g_nForkSkipUntilEpoch = -1;

static void PersistVoteLaneHistory(int nIdentityEpoch, int nSkipUntilEpoch)
{
    CTxDB txdb("r+");
    if (!txdb.WriteFinalityLaneHistory(nIdentityEpoch, nSkipUntilEpoch))
        printf("FINALITY vote lane history write failed\n");
}

static bool IsLaneForkTransitionLocked(FinalityVoteLane lane, int nEpoch)
{
    return g_emittedVoteLane == FINALITY_VOTE_LANE_IDENTITY &&
           !IsPrivateFinalityActiveForEpoch(g_nEmittedVoteLaneEpoch) &&
           lane == FINALITY_VOTE_LANE_ANONYMOUS &&
           IsPrivateFinalityActiveForEpoch(nEpoch);
}

static bool VoteLaneAllowsLocked(FinalityVoteLane lane, int nEpoch)
{
    if (lane == FINALITY_VOTE_LANE_NONE)
        return false;
    if (lane != GetFinalityVoteLaneForEpoch(GetFinalityVoteModeArg(), nEpoch))
        return false;
    if (lane == FINALITY_VOTE_LANE_IDENTITY && IsPrivateFinalityActiveForEpoch(nEpoch))
        return false;
    if (g_emittedVoteLane == FINALITY_VOTE_LANE_NONE || g_emittedVoteLane == lane)
        return true;
    return IsLaneForkTransitionLocked(lane, nEpoch);
}

bool FinalityVoteEmissionLaneAllows(FinalityVoteLane lane, int nEpoch)
{
    LOCK(cs_voteEmissionLane);
    return VoteLaneAllowsLocked(lane, nEpoch);
}

bool RecordFinalityVoteEmission(FinalityVoteLane lane, int nEpoch)
{
    bool fPersist = false;
    int nIdentityEpoch = -1, nSkipUntil = -1;
    {
        LOCK(cs_voteEmissionLane);
        if (!VoteLaneAllowsLocked(lane, nEpoch))
        {
            printf("FINALITY vote emission refused: lane=%d epoch=%d configured=%d "
                   "already-emitted=%d\n", (int)lane, nEpoch,
                   (int)GetFinalityVoteLaneForEpoch(GetFinalityVoteModeArg(), nEpoch),
                   (int)g_emittedVoteLane);
            return false;
        }
        if (IsLaneForkTransitionLocked(lane, nEpoch))
        {
            g_emittedVoteLane = lane;
            g_nEmittedVoteLaneEpoch = nEpoch;
            printf("FINALITY lane transition at private-finality fork: epoch=%d\n", nEpoch);
        }
        else if (g_emittedVoteLane == FINALITY_VOTE_LANE_NONE)
        {
            g_emittedVoteLane = lane;
            g_nEmittedVoteLaneEpoch = nEpoch;
            printf("FINALITY vote lane latched: lane=%s epoch=%d\n",
                   lane == FINALITY_VOTE_LANE_ANONYMOUS ? "anonymous" : "identity",
                   nEpoch);
        }
        if (lane == FINALITY_VOTE_LANE_IDENTITY && IsPrivateFinalityConfigured() &&
            !IsPrivateFinalityActiveForEpoch(nEpoch) && nEpoch > g_nIdentityHistoryEpoch)
        {
            g_nIdentityHistoryEpoch = nEpoch;
            fPersist = true;
            nIdentityEpoch = g_nIdentityHistoryEpoch;
            nSkipUntil = g_nForkSkipUntilEpoch;
        }
    }
    if (fPersist)
        PersistVoteLaneHistory(nIdentityEpoch, nSkipUntil);
    return true;
}

// A node that voted with its identity skips 0-6 private epochs before its first note vote,
// so the switch at the fork does not time-link the two lanes. Survives a restart.
bool FinalityForkTransitionSkipActive(int nEpoch)
{
    int nIdentityEpoch = -1, nSkipUntil = -1;
    {
        LOCK(cs_voteEmissionLane);
        if (!IsPrivateFinalityActiveForEpoch(nEpoch))
            return false;
        if (g_nForkSkipUntilEpoch >= 0)
            return nEpoch < g_nForkSkipUntilEpoch;
        const bool fIdentityLatch = g_emittedVoteLane == FINALITY_VOTE_LANE_IDENTITY &&
                                    !IsPrivateFinalityActiveForEpoch(g_nEmittedVoteLaneEpoch);
        const bool fIdentityHistory = g_emittedVoteLane == FINALITY_VOTE_LANE_NONE &&
                                      g_nIdentityHistoryEpoch >= 0 &&
                                      !IsPrivateFinalityActiveForEpoch(g_nIdentityHistoryEpoch);
        if (!fIdentityLatch && !fIdentityHistory)
            return false;
        g_nForkSkipUntilEpoch = nEpoch + GetRandInt(7);
        printf("FINALITY first note vote deferred to epoch %d\n", g_nForkSkipUntilEpoch);
        nIdentityEpoch = g_nIdentityHistoryEpoch;
        nSkipUntil = g_nForkSkipUntilEpoch;
    }
    PersistVoteLaneHistory(nIdentityEpoch, nSkipUntil);
    return nEpoch < nSkipUntil;
}

void LoadFinalityVoteLaneHistory()
{
    int nIdentityEpoch = -1, nSkipUntil = -1;
    {
        CTxDB txdb("r");
        if (!txdb.ReadFinalityLaneHistory(nIdentityEpoch, nSkipUntil))
            return;
    }
    LOCK(cs_voteEmissionLane);
    g_nIdentityHistoryEpoch = nIdentityEpoch;
    g_nForkSkipUntilEpoch = nSkipUntil;
}

FinalityVoteLane GetEmittedFinalityVoteLane()
{
    LOCK(cs_voteEmissionLane);
    return g_emittedVoteLane;
}

int GetEmittedFinalityVoteEpoch()
{
    LOCK(cs_voteEmissionLane);
    return g_nEmittedVoteLaneEpoch;
}

void ResetFinalityVoteEmissionLane()
{
    LOCK(cs_voteEmissionLane);
    g_emittedVoteLane = FINALITY_VOTE_LANE_NONE;
    g_nEmittedVoteLaneEpoch = -1;
    g_nForkSkipUntilEpoch = -1;
    g_nIdentityHistoryEpoch = -1;
}

bool FinalityVoteModeAllowsPrivateNote(const std::string& strVoteMode,
                                       bool fIsMofN)
{
    if (strVoteMode == "nullstake")
        return !fIsMofN;
    if (strVoteMode == "nullstakecold")
        return fIsMofN;
    return false;
}

static bool SerializeBindingProof(const CBindingSignature& sig,
                                  std::vector<unsigned char>& vchOut)
{
    if (sig.IsNull())
        return false;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << sig;
    vchOut.assign(ss.begin(), ss.end());
    return !vchOut.empty();
}

static bool ProducePrivateNullStakeFinalityVote(CTxDB& txdb,
                                                CBlockIndex* pEpochBlock,
                                                int nCurrentEpoch,
                                                int nEpochHeight,
                                                const CFinalityTallyConfig& tallyConfig,
                                                const std::string& strVoteMode)
{
    if (!pEpochBlock)
        return false;
    if (LegacyPrivateFinalityTrafficDisabledAtTip())
        return false;
    if (!tallyConfig.CanRelayPrivateVotes())
        return false;

    // Anchor to the SAME deterministic finalized epoch the including block (the next
    // block on the tip) will validate against -- not the live tip -- so the produced
    // private vote is accepted by every node (matches CheckVote's GetFinalizedEpochStateAsOf).
    CEpochState finalizedEpochState;
    int nIncludingHeight = (pindexBest ? pindexBest->nHeight + 1 : nEpochHeight);
    if (!g_dagManager.GetFinalizedEpochStateAsOf(nIncludingHeight, finalizedEpochState))
        return false;

    CCurveTree finalizedCurveTree;
    if (!txdb.ReadCurveTreeAtEpoch(finalizedEpochState.nEpoch, finalizedCurveTree))
        return false;
    if (!finalizedCurveTree.IsEmpty())
        finalizedCurveTree.RebuildParentNodes();
    if (finalizedCurveTree.GetRoot() == 0 ||
        finalizedCurveTree.GetRoot() != finalizedEpochState.hashCurveRoot)
        return false;

    LOCK(pwalletMain->cs_shielded);
    if (pwalletMain->mapShieldedSpendingKeys.empty())
        return false;

    for (std::map<CShieldedPaymentAddress, CShieldedSpendingKey>::iterator itKey =
             pwalletMain->mapShieldedSpendingKeys.begin();
         itKey != pwalletMain->mapShieldedSpendingKeys.end(); ++itKey)
    {
        CShieldedFullViewingKey fvk;
        if (!DeriveShieldedFullViewingKey(itKey->second, fvk))
            continue;

        std::vector<size_t> vNoteOrder;
        vNoteOrder.reserve(pwalletMain->vShieldedNotes.size());
        for (size_t i = 0; i < pwalletMain->vShieldedNotes.size(); i++)
            vNoteOrder.push_back(i);
        std::sort(vNoteOrder.begin(), vNoteOrder.end(),
                  [](size_t a, size_t b) {
                      return pwalletMain->vShieldedNotes[a].note.nValue >
                             pwalletMain->vShieldedNotes[b].note.nValue;
                  });

        for (size_t nNoteIndex : vNoteOrder)
        {
            CWallet::CShieldedWalletNote& wnote = pwalletMain->vShieldedNotes[nNoteIndex];
            if (wnote.fSpent || wnote.note.nValue <= 0 || wnote.nHeight <= 0)
                continue;

            CBlockIndex* pNoteBlock = pindexBest;
            while (pNoteBlock && pNoteBlock->nHeight > wnote.nHeight)
                pNoteBlock = pNoteBlock->pprev;
            if (!pNoteBlock || pNoteBlock->nHeight != wnote.nHeight)
                continue;

            const bool fPinnedKernel = pEpochBlock->nHeight >= FORK_HEIGHT_KERNEL_PINNING;

            unsigned int nBlockTimeFrom = pNoteBlock->GetBlockTime();
            if (fPinnedKernel)
            {
                // Pinned kernels claim the synthetic age for every note; real
                // note age is unprovable in-circuit and must not leak here.
                nBlockTimeFrom = (unsigned int)((int64_t)pEpochBlock->nTime - NULLSTAKE_PINNED_AGE);
            }
            else if (nBlockTimeFrom + nStakeMinAge > (unsigned int)pEpochBlock->GetBlockTime())
                continue;

            if (wnote.note.vchBlind.empty())
                wnote.note.GenerateBlindingFactor();

            // Note-bound nullifier point; the proof (attached below) ties it to
            // stakeWeightCommitment.
            std::vector<unsigned char> vchNfPoint;
            if (!ComputeNullifierPoint(wnote.note.vchBlind, vchNfPoint))
                continue;
            uint256 voteNullifier = FinalityNullifierTag(vchNfPoint, nCurrentEpoch);
            if (g_finalityTracker.HasVoteNullifier(voteNullifier))
                continue;

            CPedersenCommitment stakeCommitment;
            if (!wnote.note.GetPedersenCommitment(stakeCommitment))
                continue;

            // Detect whether this note is an M-of-N cold-stake note -- its curve-tree leaf is
            // cv3 = cv_plain + D*J for some delegation D this wallet minted -- and whether this wallet
            // holds >= M of that delegation's staker-set member secret keys (needed to co-produce the
            // half-aggregated vote). membershipLeaf is the REAL leaf (cv3 for M-of-N, cv_plain for the
            // 1-of-1/V2 case); the vote's stakeWeightCommitment stays cv_plain either way, so the J term
            // never enters the tally. The note carries no D, so trial-match the wallet's delegations.
            bool fIsMofN = false;
            CPedersenCommitment membershipLeaf = stakeCommitment;
            uint256 mofnD;
            std::vector<std::vector<unsigned char> > mofnSet;
            unsigned int mofnM = 0;
            std::vector<unsigned char> mofnOwner;
            std::vector<uint256> mofnSecrets;
            for (std::map<uint256, CMofNDelegation>::const_iterator itD =
                     pwalletMain->mapMofNDelegations.begin();
                 itD != pwalletMain->mapMofNDelegations.end(); ++itD)
            {
                if (itD->second.nThresholdM == 0)
                    continue;
                CPedersenCommitment cv3try;
                if (!CreateNullStakeMofNCommitment(wnote.note.nValue, wnote.note.vchBlind,
                                                   itD->first, cv3try))
                    continue;
                if (finalizedCurveTree.FindLeafIndex(cv3try) < 0)
                    continue;
                std::vector<uint256> secrets;
                for (size_t s = 0; s < itD->second.vStakerSet.size(); s++)
                {
                    std::map<std::vector<unsigned char>, uint256>::const_iterator itK =
                        pwalletMain->mapMofNMemberKeys.find(itD->second.vStakerSet[s]);
                    if (itK != pwalletMain->mapMofNMemberKeys.end())
                        secrets.push_back(itK->second);
                }
                if (secrets.size() < itD->second.nThresholdM)
                    continue;
                secrets.resize(itD->second.nThresholdM);
                fIsMofN = true;
                membershipLeaf = cv3try;
                mofnD = itD->first;
                mofnSet = itD->second.vStakerSet;
                mofnM = itD->second.nThresholdM;
                mofnOwner = itD->second.vchPkOwner;
                mofnSecrets = secrets;
                break;
            }

            // Explicit modes select exactly one proof generation: NullStake
            // uses a plain shielded note and V2, while NullStake cold uses an
            // M-of-N delegated note and V3. Auto may select either note kind.
            if (!FinalityVoteModeAllowsPrivateNote(strVoteMode, fIsMofN))
                continue;

            int64_t nLeafIdx = finalizedCurveTree.FindLeafIndex(membershipLeaf);
            if (nLeafIdx < 0)
                continue;

            CFCMPProof fcmpProof;
            // Retired: a private vote carried a legacy path proof and that layer
            // is gone, so the vote can no longer be produced over a legacy note.
            continue;

            uint64_t nStakeModifier = pEpochBlock->pprev ?
                                      pEpochBlock->pprev->nStakeModifier :
                                      pEpochBlock->nStakeModifier;
            unsigned int nTxPrevOffset = 0;
            unsigned int nVoutN = fPinnedKernel ? 0 : wnote.nPosition;
            unsigned int nTxTimePrev = fPinnedKernel ? nBlockTimeFrom : (unsigned int)pNoteBlock->nTime;
            unsigned int nBaseTime = (unsigned int)GetAdjustedTime();
            if (nBaseTime < (unsigned int)pEpochBlock->GetBlockTime())
                nBaseTime = (unsigned int)pEpochBlock->GetBlockTime();

            // Pinned mode: nTimeTx is fixed to the epoch block time, so there is
            // exactly one kernel evaluation per note per epoch (no time search).
            unsigned int nSearchInterval = fPinnedKernel ? 1 : FINALITY_PRIVATE_VOTE_SEARCH_INTERVAL;
            for (unsigned int n = 0; n < nSearchInterval; n++)
            {
                unsigned int nTimeTx = fPinnedKernel ? pEpochBlock->nTime : (nBaseTime + n);
                int64_t nWeight = GetWeight((int64_t)nBlockTimeFrom, (int64_t)nTimeTx);
                bool fKernelOk = fIsMofN
                    ? CheckShieldedStakeKernelHashV3(pEpochBlock->nBits, nStakeModifier, nBlockTimeFrom,
                                                     nTxPrevOffset, nTxTimePrev, nVoutN, nTimeTx,
                                                     wnote.note.nValue, nWeight)
                    : CheckShieldedStakeKernelHashV2(pEpochBlock->nBits, nStakeModifier, nBlockTimeFrom,
                                                     nTxPrevOffset, nTxTimePrev, nVoutN, nTimeTx,
                                                     wnote.note.nValue, nWeight);
                if (!fKernelOk)
                    continue;

                // M-of-N builds the half-aggregated V3 kernel proof over the cv3 leaf (it re-derives
                // cv_plain internally); the 1-of-1 path builds the V2 proof over cv_plain. Either way the
                // vote's stakeWeightCommitment below is cv_plain.
                CNullStakeKernelProofV2 nullStakeProof;
                CNullStakeKernelProofV3 nullStakeProofV3;
                if (fIsMofN)
                {
                    // Hidden-signer tier: opt-in (-b2chidden) once the chain is past the B2C fork.
                    // mofnSecrets already holds exactly mofnM member secrets (resized above).
                    bool fB2CHidden = GetBoolArg("-b2chidden", false) &&
                                      pEpochBlock->nHeight >= FORK_HEIGHT_NULLSTAKE_B2C;
                    bool fBuilt = fB2CHidden
                        ? CreateNullStakeB2CHiddenKernelProofV3(wnote.note.nValue, wnote.note.vchBlind,
                              membershipLeaf, pEpochBlock->nBits, nStakeModifier, nBlockTimeFrom,
                              nTxPrevOffset, nTxTimePrev, nVoutN, nTimeTx, mofnSet, mofnM, mofnOwner,
                              mofnD, mofnSecrets, nullStakeProofV3)
                        : CreateNullStakeMofNKernelProofV3(wnote.note.nValue, wnote.note.vchBlind,
                              membershipLeaf, pEpochBlock->nBits, nStakeModifier, nBlockTimeFrom,
                              nTxPrevOffset, nTxTimePrev, nVoutN, nTimeTx, mofnSet, mofnM, mofnOwner,
                              mofnD, mofnSecrets, nullStakeProofV3);
                    if (!fBuilt)
                        continue;
                }
                else if (!CreateNullStakeKernelProofV2(wnote.note.nValue,
                                                       wnote.note.vchBlind,
                                                       stakeCommitment,
                                                       pEpochBlock->nBits,
                                                       nStakeModifier,
                                                       nBlockTimeFrom,
                                                       nTxPrevOffset,
                                                       nTxTimePrev,
                                                       nVoutN,
                                                       nTimeTx,
                                                       nullStakeProof))
                    continue;

                std::vector<unsigned char> vchRewardBlind;
                if (!GenerateBlindingFactor(vchRewardBlind))
                    continue;

                int64_t nPrivateReward = GetFinalityVoteRewardAtHeight(wnote.note.nValue,
                                                                       nEpochHeight);
                CPedersenCommitment rewardCommitment;
                if (!CreatePedersenCommitment(nPrivateReward, vchRewardBlind, rewardCommitment))
                    continue;

                int nVoteMode = fIsMofN ? FINALITY_PROOF_NULLSTAKE_V3_COLD
                                        : FINALITY_PROOF_NULLSTAKE_V2;
                CFinalityVote vote;
                vote.nProofMode = nVoteMode;
                vote.nEpoch = nCurrentEpoch;
                vote.hashBlock = pEpochBlock->GetBlockHash();
                vote.nHeight = nEpochHeight;
                vote.nTime = nTimeTx;
                vote.nVoteWeight = 0;
                vote.nReward = 0;
                vote.nullifier = voteNullifier;

                vote.privateProof.nVersion = 1;
                vote.privateProof.nProofMode = nVoteMode;
                vote.privateProof.nEpoch = nCurrentEpoch;
                vote.privateProof.hashEpochBlock = vote.hashBlock;
                vote.privateProof.hashCurveRoot = finalizedEpochState.hashCurveRoot;
                vote.privateProof.hashNullifierRoot = finalizedEpochState.hashNullifierRoot;
                vote.privateProof.nullifier = vote.nullifier;
                // cv_plain (J-free) for BOTH modes: keeps the whole tally + nullifier-binding + share path
                // identical to V2 for M-of-N. The cv3 leaf is reconstructed only at verify-time membership.
                vote.privateProof.stakeWeightCommitment = stakeCommitment;
                vote.privateProof.rewardCommitment = rewardCommitment;
                vote.privateProof.fcmpProof = fcmpProof;
                if (fIsMofN)
                    vote.privateProof.nullStakeV3Proof = nullStakeProofV3;
                else
                    vote.privateProof.nullStakeV2Proof = nullStakeProof;
                vote.privateProof.vchRewardOutputCommitment = rewardCommitment.vchCommitment;

                // Bind the nullifier to the staked note (NF tied to stakeCommitment).
                vote.privateProof.vchNullifierPoint = vchNfPoint;
                uint256 nfCtx = FinalityNullifierBindContext(nCurrentEpoch, vote.hashBlock);
                if (!CreateNullifierBindingProof(wnote.note.nValue, wnote.note.vchBlind,
                                                 stakeCommitment, vchNfPoint, nfCtx,
                                                 vote.privateProof.vchNullifierBindingProof))
                    continue;

                CHashWriter bindingHasher(SER_GETHASH, 0);
                bindingHasher << std::string("Innova/Finality/PrivateRewardBinding/v1");
                bindingHasher << vote.nullifier;
                bindingHasher << rewardCommitment;
                uint256 hashBinding = bindingHasher.GetHash();
                CBindingSignature bindingSig;
                std::vector<std::vector<unsigned char> > vInputBlinds(1, wnote.note.vchBlind);
                std::vector<std::vector<unsigned char> > vOutputBlinds(1, vchRewardBlind);
                if (!CreateBindingSignature(vInputBlinds, vOutputBlinds,
                                            hashBinding, bindingSig) ||
                    !VerifyBindingSignature(std::vector<CPedersenCommitment>(1, stakeCommitment),
                                            std::vector<CPedersenCommitment>(1, rewardCommitment),
                                            wnote.note.nValue - nPrivateReward,
                                            hashBinding,
                                            bindingSig) ||
                    !SerializeBindingProof(bindingSig, vote.privateProof.vchBindingProof))
                    continue;

                CFinalityTallyShare share;
                share.nVersion = 2;
                share.nEpoch = vote.nEpoch;
                share.voteNullifier = vote.nullifier;
                share.hashBlock = vote.hashBlock;
                share.hashCurveRoot = vote.privateProof.hashCurveRoot;
                share.hashNullifierRoot = vote.privateProof.hashNullifierRoot;
                share.committeeSetHash = tallyConfig.committeeSetHash;
                share.stakeWeightCommitment = vote.privateProof.stakeWeightCommitment;
                share.rewardCommitment = vote.privateProof.rewardCommitment;
                share.vchShareProof = vote.privateProof.vchBindingProof;
                if (!BuildEncryptedFinalityTallyShares(share,
                                                       wnote.note.nValue,
                                                       nPrivateReward,
                                                       wnote.note.vchBlind,
                                                       vchRewardBlind,
                                                       tallyConfig))
                    continue;

                if (!g_finalityTracker.AddVote(vote))
                    continue;

                if (g_finalityTracker.AddTallyShare(share, false))
                {
                    CTxDB txdbWrite("r+");
                    txdbWrite.WriteFinalityTallyShare(share.GetHash(), share);
                }

                printf("ProduceFinalityVote: private nullstake epoch=%d height=%d note=%s\n",
                       nCurrentEpoch, nEpochHeight,
                       wnote.txhash.ToString().substr(0,10).c_str());

                LOCK(cs_vNodes);
                for (CNode* pnode : vNodes)
                {
                    PushFinalityVoteMessage(pnode, vote);
                    pnode->PushMessage("ftshare", share);
                }
                return true;
            }
        }
    }

    return false;
}


// ---------------------------------------------------------------------------
// IV5 Note Finality Votes
// ---------------------------------------------------------------------------

bool ProduceFinalityVote()
{
    if (!pwalletMain)
        return false;

    LOCK2(cs_main, pwalletMain->cs_wallet);

    if (!pindexBest)
        return false;

    int nCurrentHeight = pindexBest->nHeight;
    int nCurrentEpoch = GetEpochForHeight(nCurrentHeight);

    // Name the boundary block on the tip's own pprev chain, the chain the carrier is validated
    // against; a DAG-score pick could name a sibling branch and lose the single-shot note vote.
    int nEpochHeight = GetEpochBoundaryHeight(nCurrentEpoch, nCurrentHeight);
    CBlockIndex* pEpochBlock = FindBlockByHeight(nEpochHeight);
    if (!pEpochBlock || pEpochBlock->nHeight != nEpochHeight)
        return false;

    std::string strVoteMode = GetFinalityVoteModeArg();
    CFinalityTallyConfig tallyConfig = GetFinalityTallyConfig();
    // One lane per node per epoch: an identity vote and a note vote from one node link the
    // tag to the wallet. A private epoch has no identity lane.
    const bool fPrivateEpoch = IsPrivateFinalityActiveForEpoch(nCurrentEpoch);
    const FinalityVoteLane lane = GetFinalityVoteLaneForEpoch(strVoteMode, nCurrentEpoch);
    if (lane == FINALITY_VOTE_LANE_NONE)
    {
        static int nLastNoLaneEpoch = -1;
        if (nLastNoLaneEpoch != nCurrentEpoch)
        {
            nLastNoLaneEpoch = nCurrentEpoch;
            printf("ProduceFinalityVote: -finalityvotemode=%s casts no vote in private-finality "
                   "epoch %d (transparent finality voting is retired)\n",
                   strVoteMode.c_str(), nCurrentEpoch);
        }
        return false;
    }
    bool fAllowPrivate = (lane == FINALITY_VOTE_LANE_ANONYMOUS) && !fPrivateEpoch &&
                           FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_ANONYMOUS, nCurrentEpoch) &&
                           !LegacyPrivateFinalityTrafficDisabledAtTip() &&
                           ((strVoteMode == "nullstake") ||
                            (strVoteMode == "nullstakecold")) &&
                           tallyConfig.CanRelayPrivateVotes();
    bool fAllowTransparent = (lane == FINALITY_VOTE_LANE_IDENTITY) && !fPrivateEpoch &&
                             FinalityVoteEmissionLaneAllows(FINALITY_VOTE_LANE_IDENTITY, nCurrentEpoch);

    struct CFinalityVoteCoinGroup
    {
        int64_t nWeight;
        std::vector<COutPoint> vOutpoints;
        CKey key;
        bool fHaveKey;
        CFinalityVoteCoinGroup() : nWeight(0), fHaveKey(false) {}
    };

    std::map<CKeyID, CFinalityVoteCoinGroup> mapGroups;
    CTxDB txdb("r");

    // Both anonymous tiers, each self-gated: the legacy nullstake vote where allowed and the
    // IV5 note vote. Reached only from the anonymous-lane exit below.
    // Private epochs: every mode with an anonymous lane casts the note vote; auto votes
    // only with notes designated for voting.
    const bool fNoteMode = strVoteMode == "note" ||
                           (fPrivateEpoch && (strVoteMode == "auto" ||
                                              strVoteMode == "nullstake" ||
                                              strVoteMode == "nullstakecold"));
    const bool fDesignatedOnly = strVoteMode == "auto";
    const bool fAllowNoteVote = (lane == FINALITY_VOTE_LANE_ANONYMOUS) &&
                                fNoteMode &&
                                FinalityVoteEmissionLaneAllows(
                                    FINALITY_VOTE_LANE_ANONYMOUS, nCurrentEpoch) &&
                                IsIV5NoteVoteActiveAtHeight(nCurrentHeight + 1) &&
                                !FinalityForkTransitionSkipActive(nCurrentEpoch);

    auto castPrivateVotes = [&]() -> bool {
        bool fCast = fAllowPrivate && ProducePrivateNullStakeFinalityVote(
                         txdb, pEpochBlock, nCurrentEpoch, nEpochHeight,
                         tallyConfig, strVoteMode);
        if (fAllowNoteVote)
        {
            // Latch the lane before proving, not after: the whole point of the latch is
            // that this node never appears in both lanes for one epoch, and proving takes
            // seconds during which the identity lane must already be closed.
            if (!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_ANONYMOUS, nCurrentEpoch))
                return fCast;
            uint256 keyImage = 0;
            std::string strNoteError;
            if (ProducePrivacyVNextNoteVote(txdb, pEpochBlock, nCurrentHeight + 1,
                                            keyImage, strNoteError, fDesignatedOnly))
            {
                fCast = true;
                RecordOwnNoteVote(nCurrentEpoch, pEpochBlock->GetBlockHash(), keyImage);
            }
            else if (fDebug)
                printf("ProduceFinalityVote: no IV5 note vote for epoch %d: %s\n",
                       nCurrentEpoch, strNoteError.c_str());
        }
        return fCast;
    };

    // The one branch point between the lanes. Everything below this line is the
    // identity lane and returns without touching the anonymous one.
    if (!fAllowTransparent)
        return castPrivateVotes();

    std::vector<COutput> vCoins;
    pwalletMain->AvailableCoins(vCoins);
    // Heaviest outputs first: a stake proof holds at most FINALITY_MAX_STAKE_PROOFS
    // outpoints. Weights are read once up front, not per comparison.
    std::vector<std::pair<int64_t, size_t> > vByWeight;
    vByWeight.reserve(vCoins.size());
    for (size_t nCoin = 0; nCoin < vCoins.size(); nCoin++)
    {
        const COutput& coin = vCoins[nCoin];
        const int64_t nValue = (coin.tx && coin.i >= 0 && (unsigned int)coin.i < coin.tx->vout.size())
                                   ? coin.tx->vout[coin.i].nValue
                                   : 0;
        vByWeight.push_back(std::make_pair(nValue, nCoin));
    }
    std::stable_sort(vByWeight.begin(), vByWeight.end(),
                     [](const std::pair<int64_t, size_t>& a, const std::pair<int64_t, size_t>& b) {
                         return a.first > b.first;
                     });

    for (const std::pair<int64_t, size_t>& weighted : vByWeight)
    {
        const COutput& out = vCoins[weighted.second];
        const CWalletTx* wtx = out.tx;
        unsigned int nOut = out.i;
        if (!wtx || nOut >= wtx->vout.size())
            continue;
        if ((int)out.nDepth <= 0)
            continue;

        const CTxOut& txout = wtx->vout[nOut];
        if (txout.nValue <= 0 || txout.nValue > MAX_MONEY)
            continue;

        CKeyID keyID;
        if (!ExtractFinalityStakeKeyID(txout.scriptPubKey, keyID))
            continue;

        CKey key;
        if (!pwalletMain->GetKey(keyID, key))
            continue;

        CTxIndex txindex;
        if (!txdb.ReadTxIndex(wtx->GetHash(), txindex))
            continue;
        if (nOut >= txindex.vSpent.size() || !txindex.vSpent[nOut].IsNull())
            continue;

        CBlock blockFrom;
        if (!blockFrom.ReadFromDisk(txindex.pos.nFile, txindex.pos.nBlockPos, false))
            continue;
        // Mirror the validator's boundary rule: a proof minted after the epoch
        // boundary rejects the whole vote, so never group one in.
        std::map<uint256, CBlockIndex*>::iterator miFrom = mapBlockIndex.find(blockFrom.GetHash());
        if (miFrom == mapBlockIndex.end() || miFrom->second == NULL)
            continue;
        // A merged tx's output dates from its accepting block.
        const CBlockIndex* pFrom = miFrom->second;
        uint256 hashAccepting;
        if (IsMergesetConfigured() && txdb.ReadTxAccept(wtx->GetHash(), hashAccepting))
        {
            std::map<uint256, CBlockIndex*>::iterator miAccepting = mapBlockIndex.find(hashAccepting);
            if (miAccepting == mapBlockIndex.end() || miAccepting->second == NULL)
                continue;
            pFrom = miAccepting->second;
        }
        if (pFrom->nHeight > nEpochHeight)
            continue;
        if (pFrom->GetBlockTime() + nStakeMinAge > pEpochBlock->GetBlockTime())
            continue;

        CFinalityVoteCoinGroup& group = mapGroups[keyID];
        if (group.vOutpoints.size() >= FINALITY_MAX_STAKE_PROOFS)
            continue;
        if (!group.fHaveKey)
        {
            group.key = key;
            group.fHaveKey = true;
        }
        group.vOutpoints.push_back(COutPoint(wtx->GetHash(), nOut));
        if (group.nWeight <= MAX_MONEY - txout.nValue)
            group.nWeight += txout.nValue;
        else
            group.nWeight = MAX_MONEY;
    }

    CFinalityVoteCoinGroup* pBestGroup = NULL;
    for (auto& pair : mapGroups)
    {
        if (!pair.second.fHaveKey || pair.second.vOutpoints.empty())
            continue;
        if (!pBestGroup || pair.second.nWeight > pBestGroup->nWeight)
            pBestGroup = &pair.second;
    }

    if (!pBestGroup || pBestGroup->nWeight <= 0)
        return false;

    CHashWriter nullifierHash(SER_GETHASH, 0);
    CPubKey pubkey = pBestGroup->key.GetPubKey();
    nullifierHash << std::vector<unsigned char>(pubkey.begin(), pubkey.end());
    nullifierHash << nCurrentEpoch;
    uint256 nullifier = nullifierHash.GetHash();

    CFinalityVote vote;
    vote.nEpoch = nCurrentEpoch;
    vote.hashBlock = pEpochBlock->GetBlockHash();
    vote.nHeight = nEpochHeight;
    vote.nTime = GetAdjustedTime();
    vote.nVoteWeight = pBestGroup->nWeight;
    vote.nReward = GetFinalityVoteRewardAtHeight(vote.nVoteWeight, nEpochHeight);
    vote.nullifier = nullifier;
    vote.vStakeProof = pBestGroup->vOutpoints;

    // Authenticate the Boundary-A logical schema itself.  The runtime marker
    // is deliberately set before signing and is not part of legacy bytes.
    if (IsBoundaryAActiveAtHeight(nCurrentHeight + 1))
        vote.MarkCanonicalEnvelope();

    if (!vote.Sign(pBestGroup->key))
        return false;

    // Latch the lane before the vote enters the tracker: an fvreq serves tracker
    // votes, so a vote this node must not emit must not be recorded either.
    if (!RecordFinalityVoteEmission(FINALITY_VOTE_LANE_IDENTITY, nCurrentEpoch))
        return false;

    if (!g_finalityTracker.AddVote(vote))
        return false;

    printf("ProduceFinalityVote: epoch=%d height=%d weight=%s\n",
           nCurrentEpoch, nEpochHeight, FormatMoney(pBestGroup->nWeight).c_str());

    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
        {
            PushFinalityVoteMessage(pnode, vote);
        }
    }
    {
        LOCK(cs_ownFinalityVote);
        voteOwnLast = vote;
        fHaveOwnVote = true;
        nOwnVoteLastRelayMs = GetTimeMillis();
    }

    return true;
}
