// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "sweepexposed.h"
#include "main.h"
#include "json/json_spirit_utils.h"

namespace {

bool IsPubKeyShaped(const std::vector<unsigned char>& v)
{
    if (v.size() == 33)
        return v[0] == 0x02 || v[0] == 0x03;
    if (v.size() == 65)
        return v[0] == 0x04 || v[0] == 0x06 || v[0] == 0x07;
    return false;
}

}

const char* SweepExposureName(SweepExposure e)
{
    switch (e)
    {
    case EXPOSURE_P2PK: return "p2pk";
    case EXPOSURE_P2PKH_SPENT: return "p2pkh-spent";
    default: return "none";
    }
}

void AddPublishedKey(const CPubKey& pk, std::set<CKeyID>& setOut)
{
    if (!pk.IsFullyValid())
        return;
    setOut.insert(pk.GetID());
    if (pk.IsCompressed())
    {
        CPubKey full = pk;
        if (full.Decompress() && full.size() == 65)
            setOut.insert(full.GetID());
    }
    else if (pk.size() == 65)
    {
        std::vector<unsigned char> u(pk.begin(), pk.end());
        u[0] = 0x04;
        setOut.insert(CPubKey(u).GetID());
        std::vector<unsigned char> c(u.begin(), u.begin() + 33);
        c[0] = (u[64] & 1) ? 0x03 : 0x02;
        setOut.insert(CPubKey(c).GetID());
    }
}

void CollectScriptSigKeys(const CScript& scriptSig, std::set<CKeyID>& setOut)
{
    CScript::const_iterator pc = scriptSig.begin();
    opcodetype op;
    std::vector<unsigned char> v;
    while (pc < scriptSig.end())
    {
        if (!scriptSig.GetOp(pc, op, v))
            return;
        if (!IsPubKeyShaped(v))
            continue;
        AddPublishedKey(CPubKey(v), setOut);
    }
}

void CollectPublishedKeys(const CTransaction& tx, std::set<CKeyID>& setOut)
{
    for (unsigned int i = 0; i < tx.vin.size(); i++)
        CollectScriptSigKeys(tx.vin[i].scriptSig, setOut);
    for (unsigned int i = 0; i < tx.vout.size(); i++)
    {
        txnouttype type;
        std::vector<std::vector<unsigned char> > vSol;
        if (Solver(tx.vout[i].scriptPubKey, type, vSol) && type == TX_PUBKEY && !vSol.empty())
            AddPublishedKey(CPubKey(vSol[0]), setOut);
    }
}

SweepExposure ClassifyExposure(const CScript& scriptPubKey, const std::set<CKeyID>& setPublished)
{
    txnouttype type;
    std::vector<std::vector<unsigned char> > vSol;
    if (!Solver(scriptPubKey, type, vSol) || vSol.empty())
        return EXPOSURE_NONE;
    if (type == TX_PUBKEY)
        return EXPOSURE_P2PK;
    if (type == TX_PUBKEYHASH && vSol[0].size() == 20
        && setPublished.count(CKeyID(uint160(vSol[0]))))
        return EXPOSURE_P2PKH_SPENT;
    return EXPOSURE_NONE;
}

bool IsSweepCollateral(const COutPoint& outpoint, int64_t nValue, int64_t nCollateralValue, const std::set<COutPoint>& setRegistered)
{
    return nValue == nCollateralValue || setRegistered.count(outpoint) > 0;
}

std::vector<std::vector<size_t> > PlanSweepBatches(size_t n, size_t nMaxInputs)
{
    std::vector<std::vector<size_t> > v;
    if (nMaxInputs == 0)
        return v;
    for (size_t i = 0; i < n; i++)
    {
        if (i % nMaxInputs == 0)
            v.push_back(std::vector<size_t>());
        v.back().push_back(i);
    }
    return v;
}

size_t RunSweepBatches(size_t nBatches, const std::function<void(size_t)>& fnBatch, std::string& strError, int& nCode)
{
    nCode = 0;
    for (size_t i = 0; i < nBatches; i++)
    {
        try
        {
            fnBatch(i);
        }
        catch (const json_spirit::Object& obj)
        {
            const json_spirit::Value& m = json_spirit::find_value(obj, "message");
            strError = m.type() == json_spirit::str_type ? m.get_str() : "unknown error";
            const json_spirit::Value& c = json_spirit::find_value(obj, "code");
            if (c.type() == json_spirit::int_type)
                nCode = c.get_int();
            return i;
        }
        catch (const std::exception& e)
        {
            strError = e.what();
            return i;
        }
    }
    return nBatches;
}
