// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef INNOVA_SWEEPEXPOSED_H
#define INNOVA_SWEEPEXPOSED_H

#include "key.h"
#include "script.h"

#include <functional>
#include <set>
#include <string>
#include <vector>

class CTransaction;
class COutPoint;

enum SweepExposure
{
    EXPOSURE_NONE = 0,
    EXPOSURE_P2PK,          // output script carries the public key
    EXPOSURE_P2PKH_SPENT,   // key hash whose public key a scriptSig has published
};

const char* SweepExposureName(SweepExposure e);

// Adds the key ID of every public key a transaction publishes: scriptSig pushes and P2PK outputs.
void CollectPublishedKeys(const CTransaction& tx, std::set<CKeyID>& setOut);

// Same for a single scriptSig.
void CollectScriptSigKeys(const CScript& scriptSig, std::set<CKeyID>& setOut);

SweepExposure ClassifyExposure(const CScript& scriptPubKey, const std::set<CKeyID>& setPublished);

// Inserts the key IDs of both the compressed and uncompressed forms of pk.
void AddPublishedKey(const CPubKey& pk, std::set<CKeyID>& setOut);

// True for an output sweepexposed must never spend: the collateralnode amount or a registered outpoint.
bool IsSweepCollateral(const COutPoint& outpoint, int64_t nValue, int64_t nCollateralValue, const std::set<COutPoint>& setRegistered);

// Splits n inputs into consecutive batches of at most nMaxInputs.
std::vector<std::vector<size_t> > PlanSweepBatches(size_t n, size_t nMaxInputs);

// Runs fnBatch for batches 0..nBatches-1 and stops at the first that throws.
// Returns the number that completed; on a failure strError/nCode carry its message and RPC code (0 if none).
size_t RunSweepBatches(size_t nBatches, const std::function<void(size_t)>& fnBatch, std::string& strError, int& nCode);

#endif
