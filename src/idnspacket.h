// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef INNOVA_IDNSPACKET_H
#define INNOVA_IDNSPACKET_H

#include <stddef.h>
#include <stdint.h>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

static const size_t IDNS_MAX_UDP = 512;
static const size_t IDNS_HEADER_SIZE = 12;
static const size_t IDNS_MAX_LABELS = 10;
static const size_t IDNS_MAX_TOKENS = 64;
static const uint32_t IDNS_DEFAULT_TTL = 24 * 3600;

enum IDnsLookupResult
{
    IDNS_LOOKUP_MISSING = 0,
    IDNS_LOOKUP_FOUND = 1,
    IDNS_LOOKUP_BUSY = 2,
};

struct CIDnsZoneConfig
{
    std::string strGwSuffix;                       // lowercase, leading dot, or empty
    std::set<std::string> setAllowedTld;           // lowercase, no dot
    std::map<std::string, std::string> mapLocal;   // single-label name -> value
};

// key is the dotted lowercase name without the "dns:" prefix
typedef std::function<IDnsLookupResult(const std::string& key, std::string& value)> IDnsLookupFn;
// returns a value in [0, n); empty keeps record order
typedef std::function<int(int n)> IDnsRandFn;

// Builds the reply to one UDP request. Returns the reply length (at most
// min(nOutCap, IDNS_MAX_UDP)), or 0 when no reply must be sent.
size_t IDnsBuildResponse(const uint8_t* pReq, size_t nReq, uint8_t* pOut, size_t nOutCap,
                         const CIDnsZoneConfig& config, const IDnsLookupFn& lookup,
                         const IDnsRandFn& rand);

// The sub-tokens of KEY in a name value ("A=1.2.3.4,5.6.7.8|TTL=60"); fSplit=false
// returns the whole value of KEY as one token.
std::vector<std::string> IDnsValueTokens(const std::string& strValue, const std::string& strKey, bool fSplit);

// "|"/whitespace separated TLD list, e.g. ".coin|.inn".
std::set<std::string> ParseIDnsAllowedTlds(const std::string& str);

// name=value lines; lines starting below '0' or with ';' are skipped.
std::map<std::string, std::string> ParseIDnsLocalConfig(const std::string& strContent);

std::string NormalizeIDnsGwSuffix(const std::string& str);

// Per-source budget: exponential decay over 64 s ticks, in 64-byte units.
class CIDnsRateLimiter
{
public:
    static const size_t SLOTS = 8 * 1024;
    static const uint16_t THRESHOLD = 300;

    explicit CIDnsRateLimiter(uint32_t nSeed);
    // True when this source may be answered now.
    bool Allow(uint32_t nAddr, int64_t nNow);
    void Charge(uint32_t nAddr, size_t nBytes);

private:
    struct Slot { uint16_t nTick; uint16_t nSize; };
    std::vector<Slot> vSlots;
    uint32_t nMul;
    Slot& Find(uint32_t nAddr);
};

#endif // INNOVA_IDNSPACKET_H
