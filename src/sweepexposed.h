// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef INNOVA_SWEEPEXPOSED_H
#define INNOVA_SWEEPEXPOSED_H

#include "key.h"
#include "script.h"

#include <set>
#include <vector>

class CTransaction;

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

// Splits n inputs into consecutive batches of at most nMaxInputs.
std::vector<std::vector<size_t> > PlanSweepBatches(size_t n, size_t nMaxInputs);

#endif
