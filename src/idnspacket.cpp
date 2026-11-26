// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "idnspacket.h"

#include <algorithm>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#ifdef WIN32
#include <winsock2.h>
#ifndef AF_INET6
#define AF_INET6 23
#endif
int inet_pton(int af, const char* src, void* dst);
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

namespace {

const uint16_t QR_BIT = 0x8000;
const uint16_t TC_BIT = 0x0200;
const uint16_t RD_BIT = 0x0100;

const uint16_t RCODE_FORMERR = 1;
const uint16_t RCODE_SERVFAIL = 2;
const uint16_t RCODE_NXDOMAIN = 3;
const uint16_t RCODE_NOTIMP = 4;

const uint16_t TYPE_A = 1;
const uint16_t TYPE_NS = 2;
const uint16_t TYPE_CNAME = 5;
const uint16_t TYPE_PTR = 12;
const uint16_t TYPE_HINFO = 13;
const uint16_t TYPE_MX = 15;
const uint16_t TYPE_TXT = 16;
const uint16_t TYPE_AAAA = 28;
const uint16_t TYPE_ANY = 255;

uint16_t Get16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }

void Put16(std::vector<uint8_t>& v, uint16_t x)
{
    v.push_back((uint8_t)(x >> 8));
    v.push_back((uint8_t)x);
}

void Put32(std::vector<uint8_t>& v, uint32_t x)
{
    Put16(v, (uint16_t)(x >> 16));
    Put16(v, (uint16_t)x);
}

std::vector<std::string> Split(const std::string& s, char sep, size_t nMax)
{
    std::vector<std::string> out;
    size_t i = 0;
    while (i <= s.size() && out.size() < nMax)
    {
        size_t j = s.find(sep, i);
        if (j == std::string::npos)
            j = s.size();
        if (j > i)
            out.push_back(s.substr(i, j - i));
        i = j + 1;
    }
    return out;
}

// Text name to wire form; false when a label is empty, over 63 bytes, or the name over 255.
bool EncodeName(const std::string& strName, std::vector<uint8_t>& out)
{
    std::string s = strName;
    if (!s.empty() && s[s.size() - 1] == '.')
        s.erase(s.size() - 1);
    std::vector<uint8_t> v;
    if (!s.empty())
    {
        size_t i = 0;
        while (true)
        {
            size_t j = s.find('.', i);
            if (j == std::string::npos)
                j = s.size();
            const size_t n = j - i;
            if (n == 0 || n > 63)
                return false;
            v.push_back((uint8_t)n);
            v.insert(v.end(), s.begin() + i, s.begin() + j);
            if (j == s.size())
                break;
            i = j + 1;
        }
    }
    v.push_back(0);
    if (v.size() > 255)
        return false;
    out.insert(out.end(), v.begin(), v.end());
    return true;
}

class Reply
{
public:
    Reply(uint8_t* p, size_t cap) : pOut(p), nCap(cap), nLen(0), nAn(0), nNs(0), fTruncated(false) {}

    bool Append(const std::vector<uint8_t>& v)
    {
        if (fTruncated || v.size() > nCap - nLen)
        {
            fTruncated = true;
            return false;
        }
        if (!v.empty())
            memcpy(pOut + nLen, &v[0], v.size());
        nLen += v.size();
        return true;
    }

    uint8_t* pOut;
    size_t nCap;
    size_t nLen;
    uint16_t nAn;
    uint16_t nNs;
    bool fTruncated;
};

bool BuildRdata(uint16_t qtype, const std::string& tok, std::vector<uint8_t>& rd)
{
    switch (qtype)
    {
    case TYPE_A:
    {
        uint8_t a[4];
        if (inet_pton(AF_INET, tok.c_str(), a) != 1)
            return false;
        rd.assign(a, a + 4);
        return true;
    }
    case TYPE_AAAA:
    {
        uint8_t a[16];
        if (inet_pton(AF_INET6, tok.c_str(), a) != 1)
            return false;
        rd.assign(a, a + 16);
        return true;
    }
    case TYPE_NS:
    case TYPE_CNAME:
    case TYPE_PTR:
        return EncodeName(tok, rd);
    case TYPE_MX:
    {
        std::string host = tok;
        long nPri = 1;
        const size_t c = tok.find(':');
        if (c != std::string::npos)
        {
            host = tok.substr(0, c);
            nPri = strtol(tok.c_str() + c + 1, NULL, 10);
            if (nPri < 0 || nPri > 0xffff)
                return false;
        }
        Put16(rd, (uint16_t)nPri);
        return EncodeName(host, rd);
    }
    case TYPE_TXT:
    {
        size_t i = 0;
        do
        {
            const size_t n = std::min<size_t>(255, tok.size() - i);
            rd.push_back((uint8_t)n);
            rd.insert(rd.end(), tok.begin() + i, tok.begin() + i + n);
            i += n;
        } while (i < tok.size());
        return true;
    }
    default:
        return false;
    }
}

const char* TypeKey(uint16_t qtype)
{
    switch (qtype)
    {
    case TYPE_A: return "A";
    case TYPE_NS: return "NS";
    case TYPE_CNAME: return "CNAME";
    case TYPE_PTR: return "PTR";
    case TYPE_MX: return "MX";
    case TYPE_TXT: return "TXT";
    case TYPE_AAAA: return "AAAA";
    default: return NULL;
    }
}

// Appends RRs of qtype from strValue; returns the number written.
uint16_t AppendRecords(Reply& reply, uint16_t nOwner, uint16_t qtype, uint32_t nTtl,
                       const std::string& strValue, const IDnsRandFn& rand)
{
    const char* key = TypeKey(qtype);
    if (key == NULL)
        return 0;
    std::vector<std::string> toks = IDnsValueTokens(strValue, key, true);
    if (rand)
        for (int i = (int)toks.size(); i > 1; --i)
        {
            const int r = rand(i);
            if (r >= 0 && r < i)
                std::swap(toks[r], toks[i - 1]);
        }
    uint16_t n = 0;
    for (size_t t = 0; t < toks.size(); ++t)
    {
        std::vector<uint8_t> rd;
        if (!BuildRdata(qtype, toks[t], rd) || rd.size() > 0xffff)
            continue;
        std::vector<uint8_t> rr;
        Put16(rr, nOwner);
        Put16(rr, qtype);
        Put16(rr, 1);
        Put32(rr, nTtl);
        Put16(rr, (uint16_t)rd.size());
        rr.insert(rr.end(), rd.begin(), rd.end());
        if (!reply.Append(rr))
            break;
        ++n;
    }
    return n;
}

uint32_t ValueTtl(const std::string& strValue)
{
    const std::vector<std::string> v = IDnsValueTokens(strValue, "TTL", false);
    if (v.empty())
        return IDNS_DEFAULT_TTL;
    errno = 0;
    const long long n = strtoll(v[0].c_str(), NULL, 10);
    if (errno != 0 || n < 0)
        return 0;
    return n > 0x7fffffffLL ? 0x7fffffffU : (uint32_t)n;
}

std::string JoinFrom(const std::vector<std::string>& labels, size_t s)
{
    std::string r;
    for (size_t i = s; i < labels.size(); ++i)
    {
        if (i > s)
            r += '.';
        r += labels[i];
    }
    return r;
}

std::string ToLowerAscii(const std::string& s)
{
    std::string r = s;
    for (size_t i = 0; i < r.size(); ++i)
        if (r[i] >= 'A' && r[i] <= 'Z')
            r[i] = (char)(r[i] - 'A' + 'a');
    return r;
}

} // namespace

std::vector<std::string> IDnsValueTokens(const std::string& strValue, const std::string& strKey, bool fSplit)
{
    std::vector<std::string> out;
    std::string buf = strValue;
    char mainsep = '|';
    if (!buf.empty() && buf[0] == '~')
    {
        if (buf.size() < 2)
            return out;
        mainsep = buf[1];
        buf = buf.substr(2);
    }
    const std::vector<std::string> fields = Split(buf, mainsep, (size_t)-1);
    for (size_t f = 0; f < fields.size(); ++f)
    {
        const size_t eq = fields[f].find('=');
        if (eq == std::string::npos || fields[f].compare(0, eq, strKey) != 0 || eq != strKey.size())
            continue;
        std::string val = fields[f].substr(eq + 1);
        if (!fSplit)
        {
            out.push_back(val);
            return out;
        }
        char sep = ',';
        if (!val.empty() && val[0] == '~')
        {
            if (val.size() < 2)
                return out;
            sep = val[1];
            val = val.substr(2);
        }
        return Split(val, sep, IDNS_MAX_TOKENS);
    }
    return out;
}

std::set<std::string> ParseIDnsAllowedTlds(const std::string& str)
{
    std::set<std::string> out;
    std::string cur;
    for (size_t i = 0; i <= str.size(); ++i)
    {
        const char c = i < str.size() ? str[i] : '|';
        if (c == '|' || (unsigned char)c <= 0x20)
        {
            size_t d = cur.rfind('.');
            std::string tld = d == std::string::npos ? cur : cur.substr(d + 1);
            if (!tld.empty())
                out.insert(ToLowerAscii(tld));
            cur.clear();
        }
        else
            cur += c;
    }
    return out;
}

std::map<std::string, std::string> ParseIDnsLocalConfig(const std::string& strContent)
{
    std::map<std::string, std::string> out;
    size_t i = 0;
    while (i < strContent.size())
    {
        size_t j = strContent.find('\n', i);
        if (j == std::string::npos)
            j = strContent.size();
        std::string line = strContent.substr(i, j - i);
        i = j + 1;
        while (!line.empty() && (unsigned char)line[line.size() - 1] < 0x20)
            line.erase(line.size() - 1);
        if (line.empty() || line[0] < '0' || line[0] == ';')
            continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0)
            continue;
        out[ToLowerAscii(line.substr(0, eq))] = line.substr(eq + 1);
    }
    return out;
}

std::string NormalizeIDnsGwSuffix(const std::string& str)
{
    std::string s = ToLowerAscii(str);
    while (!s.empty() && s[s.size() - 1] == '.')
        s.erase(s.size() - 1);
    if (s.empty())
        return s;
    if (s[0] != '.')
        s = "." + s;
    return s;
}

size_t IDnsBuildResponse(const uint8_t* pReq, size_t nReq, uint8_t* pOut, size_t nOutCap,
                         const CIDnsZoneConfig& config, const IDnsLookupFn& lookup,
                         const IDnsRandFn& rand)
{
    if (pReq == NULL || pOut == NULL || nReq < IDNS_HEADER_SIZE)
        return 0;
    const size_t nCap = std::min(nOutCap, IDNS_MAX_UDP);
    if (nCap < IDNS_HEADER_SIZE)
        return 0;

    const uint16_t nId = Get16(pReq);
    const uint16_t nFlags = Get16(pReq + 2);
    if (nFlags & QR_BIT)
        return 0; // never answer a response
    const uint16_t nQd = Get16(pReq + 4);
    const uint16_t nAnIn = Get16(pReq + 6);
    const uint16_t nNsIn = Get16(pReq + 8);
    const uint16_t nOpcode = (nFlags >> 11) & 0xf;

    Reply reply(pOut, nCap);
    reply.nLen = IDNS_HEADER_SIZE;
    uint16_t nRcode = 0;
    bool fQuestion = false;
    uint16_t qtype = 0;
    std::vector<std::string> labels;
    std::vector<uint16_t> offsets;

    do
    {
        if (nOpcode != 0)
        {
            nRcode = RCODE_NOTIMP;
            break;
        }
        if (nQd != 1 || nAnIn != 0 || nNsIn != 0 || (nFlags & TC_BIT))
        {
            nRcode = RCODE_FORMERR;
            break;
        }
        size_t pos = IDNS_HEADER_SIZE;
        size_t nNameLen = 1;
        bool fBad = false;
        while (true)
        {
            if (pos >= nReq)
            {
                fBad = true;
                break;
            }
            const uint8_t len = pReq[pos];
            if (len == 0)
            {
                ++pos;
                break;
            }
            if ((len & 0xc0) || labels.size() >= IDNS_MAX_LABELS || len > nReq - pos - 1)
            {
                fBad = true;
                break;
            }
            nNameLen += 1 + len;
            if (nNameLen > 255)
            {
                fBad = true;
                break;
            }
            std::string label((const char*)pReq + pos + 1, len);
            for (size_t k = 0; k < label.size(); ++k)
            {
                const unsigned char c = (unsigned char)label[k];
                if (c <= 0x20 || c >= 0x7f || c == '.')
                    fBad = true;
            }
            if (fBad)
                break;
            offsets.push_back((uint16_t)pos);
            labels.push_back(ToLowerAscii(label));
            pos += 1 + len;
        }
        if (fBad || nReq - pos < 4)
        {
            nRcode = RCODE_FORMERR;
            break;
        }
        qtype = Get16(pReq + pos);
        const uint16_t qclass = Get16(pReq + pos + 2);
        pos += 4;
        // The question is echoed as received; it fits, being under 512 bytes.
        if (pos > nCap)
        {
            nRcode = RCODE_FORMERR;
            break;
        }
        memcpy(pOut + IDNS_HEADER_SIZE, pReq + IDNS_HEADER_SIZE, pos - IDNS_HEADER_SIZE);
        reply.nLen = pos;
        fQuestion = true;
        if (qclass != 1)
        {
            nRcode = RCODE_NOTIMP;
            break;
        }

        // Cut the gateway suffix.
        if (!config.strGwSuffix.empty())
        {
            const std::string key = JoinFrom(labels, 0);
            const std::string& gw = config.strGwSuffix;
            if (key.size() > gw.size() && key.compare(key.size() - gw.size(), gw.size(), gw) == 0)
            {
                size_t nDots = 0;
                for (size_t k = 0; k < gw.size(); ++k)
                    nDots += gw[k] == '.';
                labels.resize(labels.size() - nDots);
            }
            else if (key == gw.substr(1))
                labels.clear();
        }
        if (labels.empty())
        {
            nRcode = RCODE_NXDOMAIN;
            break;
        }

        std::string value;
        size_t s = 0;
        bool fFound = false;
        if (labels.size() == 1)
        {
            std::map<std::string, std::string>::const_iterator it = config.mapLocal.find(labels[0]);
            if (it != config.mapLocal.end())
            {
                value = it->second;
                fFound = true;
            }
        }
        if (!fFound)
        {
            if (!config.setAllowedTld.empty() &&
                (labels.size() < 2 || !config.setAllowedTld.count(labels.back())))
            {
                nRcode = RCODE_NXDOMAIN;
                break;
            }
            if (!lookup)
            {
                nRcode = RCODE_SERVFAIL;
                break;
            }
            s = labels.size() >= 2 ? labels.size() - 2 : 0;
            IDnsLookupResult r = lookup(JoinFrom(labels, s), value);
            bool fReferral = false;
            while (r == IDNS_LOOKUP_FOUND && s > 0)
            {
                const std::vector<std::string> sd = IDnsValueTokens(value, "SD", true);
                bool fDown = false;
                for (size_t k = 0; k < sd.size() && !fDown; ++k)
                    fDown = sd[k] == labels[s - 1];
                if (fDown)
                {
                    --s;
                    r = lookup(JoinFrom(labels, s), value);
                    continue;
                }
                // No delegation down: refer to this level's NS, else answer for it.
                const uint16_t nOwner = 0xc000 | offsets[s];
                reply.nNs = AppendRecords(reply, nOwner, TYPE_NS, ValueTtl(value), value, rand);
                fReferral = reply.nNs > 0;
                break;
            }
            if (r == IDNS_LOOKUP_BUSY)
            {
                nRcode = RCODE_SERVFAIL;
                reply.nNs = 0;
                reply.nLen = pos;
                break;
            }
            if (r != IDNS_LOOKUP_FOUND)
            {
                nRcode = RCODE_NXDOMAIN;
                break;
            }
            if (fReferral)
                break;
        }

        const uint32_t nTtl = ValueTtl(value);
        if (qtype == TYPE_ANY)
        {
            // RFC 8482 minimal answer.
            std::vector<uint8_t> rr;
            Put16(rr, 0xc000 | IDNS_HEADER_SIZE);
            Put16(rr, TYPE_HINFO);
            Put16(rr, 1);
            Put32(rr, nTtl);
            Put16(rr, 9);
            rr.push_back(7);
            const char* cpu = "RFC8482";
            rr.insert(rr.end(), cpu, cpu + 7);
            rr.push_back(0);
            if (reply.Append(rr))
                reply.nAn = 1;
        }
        else
            reply.nAn = AppendRecords(reply, 0xc000 | IDNS_HEADER_SIZE, qtype, nTtl, value, rand);
    } while (false);

    uint16_t nOutFlags = QR_BIT | (uint16_t)(nOpcode << 11) | (nFlags & RD_BIT) | (nRcode & 0xf);
    if (reply.fTruncated)
        nOutFlags |= TC_BIT;
    pOut[0] = (uint8_t)(nId >> 8);
    pOut[1] = (uint8_t)nId;
    pOut[2] = (uint8_t)(nOutFlags >> 8);
    pOut[3] = (uint8_t)nOutFlags;
    pOut[4] = 0;
    pOut[5] = fQuestion ? 1 : 0;
    pOut[6] = (uint8_t)(reply.nAn >> 8);
    pOut[7] = (uint8_t)reply.nAn;
    pOut[8] = (uint8_t)(reply.nNs >> 8);
    pOut[9] = (uint8_t)reply.nNs;
    pOut[10] = 0;
    pOut[11] = 0;
    return reply.nLen;
}

CIDnsRateLimiter::CIDnsRateLimiter(uint32_t nSeed) : vSlots(SLOTS), nMul(nSeed | 1)
{
    for (size_t i = 0; i < vSlots.size(); ++i)
        vSlots[i].nTick = vSlots[i].nSize = 0;
}

CIDnsRateLimiter::Slot& CIDnsRateLimiter::Find(uint32_t nAddr)
{
    uint32_t h = nAddr * nMul;
    h ^= h >> 16;
    h += h >> 8;
    return vSlots[h & (SLOTS - 1)];
}

bool CIDnsRateLimiter::Allow(uint32_t nAddr, int64_t nNow)
{
    Slot& slot = Find(nAddr);
    const uint16_t nTick = (uint16_t)(nNow >> 6);
    const uint16_t dt = (uint16_t)(nTick - slot.nTick);
    uint32_t nSize = (dt > 15 ? 0 : slot.nSize >> dt) + 1;
    slot.nSize = (uint16_t)std::min<uint32_t>(nSize, 0xffff);
    slot.nTick = nTick;
    return slot.nSize <= THRESHOLD;
}

void CIDnsRateLimiter::Charge(uint32_t nAddr, size_t nBytes)
{
    Slot& slot = Find(nAddr);
    const uint32_t nSize = slot.nSize + (uint32_t)std::min<size_t>(nBytes >> 6, 0xffff);
    slot.nSize = (uint16_t)std::min<uint32_t>(nSize, 0xffff);
}
