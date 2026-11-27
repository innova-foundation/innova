// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "idnsrecord.h"

#include <string.h>

#include <array>
#include <map>
#include <mutex>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

#include "privacy_vnext/rust/include/nyx_pq.h"
#include "util.h"

const char* IDNS_SEALED_NAME_TAG = "idnsenc1:";
const char* IDNS_SEALED_RECIPIENT_TAG = "idnsenc1r:";
const char* IDNS_RECIPIENT_KEY_TAG = "idnsrk1:";

namespace
{

const size_t SLOT_LEN = 4 + NYX_MLKEM768_CT + 32 + NYX_AEAD_TAG;
const size_t HEADER_LEN = 2 + 32 + NYX_AEAD_NONCE;
const uint8_t X25519_BASE[32] = {9};

struct Wipe
{
    void* p;
    size_t n;
    Wipe(void* pIn, size_t nIn) : p(pIn), n(nIn) {}
    ~Wipe() { OPENSSL_cleanse(p, n); }
};

bool StartsWith(const std::string& s, const char* prefix)
{
    return s.compare(0, strlen(prefix), prefix) == 0;
}

bool DecodeBody(const std::string& strValue, const char* tag, std::vector<unsigned char>& out,
                std::string& strErr)
{
    if (!StartsWith(strValue, tag))
    {
        strErr = "wrong sealed record tag";
        return false;
    }
    const std::string strBody = strValue.substr(strlen(tag));
    bool fInvalid = false;
    out = DecodeBase64(strBody.c_str(), &fInvalid);
    if (fInvalid || out.empty() ||
        EncodeBase64(&out[0], out.size()) != strBody)
    {
        strErr = "sealed record is not canonical base64";
        return false;
    }
    return true;
}

std::vector<unsigned char> NameAd(const char* tag, const std::vector<unsigned char>& vchName)
{
    std::vector<unsigned char> ad(tag, tag + strlen(tag));
    ad.insert(ad.end(), vchName.begin(), vchName.end());
    return ad;
}

// The key depends only on the public name, so derivations are cached.
const size_t NAME_KEY_CACHE_MAX = 1024;
std::mutex csNameKeyCache;
std::map<std::vector<unsigned char>, std::array<uint8_t, 32> > mapNameKeyCache;

bool NameKey(const std::vector<unsigned char>& vchName, uint8_t key[32])
{
    {
        std::lock_guard<std::mutex> lock(csNameKeyCache);
        auto it = mapNameKeyCache.find(vchName);
        if (it != mapNameKeyCache.end())
        {
            memcpy(key, it->second.data(), 32);
            return true;
        }
    }
    static const char SALT[] = "innova-idns-enc1";
    if (PKCS5_PBKDF2_HMAC(vchName.empty() ? "" : (const char*)&vchName[0], vchName.size(),
                          (const unsigned char*)SALT, sizeof(SALT) - 1,
                          IDNS_ENC1_PBKDF2_ITERATIONS, EVP_sha256(), 32, key) != 1)
        return false;
    std::lock_guard<std::mutex> lock(csNameKeyCache);
    if (mapNameKeyCache.size() >= NAME_KEY_CACHE_MAX)
        mapNameKeyCache.clear();
    std::array<uint8_t, 32> a;
    memcpy(a.data(), key, 32);
    mapNameKeyCache[vchName] = a;
    return true;
}

void Hint(const uint8_t x25519[32], uint8_t out[4])
{
    uint8_t h[32];
    SHA256(x25519, 32, h);
    memcpy(out, h, 4);
}

bool WrapKey(const std::vector<unsigned char>& vchName, const uint8_t* header,
             const uint8_t dh[32], const uint8_t ss[32], const uint8_t rx[32], uint8_t out[32])
{
    static const char INFO[] = "innova-idns-enc1r";
    uint8_t ikm[64];
    Wipe w(ikm, sizeof(ikm));
    memcpy(ikm, dh, 32);
    memcpy(ikm + 32, ss, 32);
    std::vector<unsigned char> info(INFO, INFO + sizeof(INFO) - 1);
    info.insert(info.end(), rx, rx + 32);
    info.insert(info.end(), vchName.begin(), vchName.end());
    return nyx_hkdf_sha256(header, HEADER_LEN, ikm, sizeof(ikm), &info[0], info.size(), out, 32) == 0;
}

} // namespace

std::string CIDnsRecipientKey::ToString() const
{
    std::vector<unsigned char> v(x25519, x25519 + 32);
    v.insert(v.end(), ek.begin(), ek.end());
    return std::string(IDNS_RECIPIENT_KEY_TAG) + HexStr(v.begin(), v.end());
}

bool CIDnsRecipientKey::FromString(const std::string& str, std::string& strErr)
{
    if (!StartsWith(str, IDNS_RECIPIENT_KEY_TAG))
    {
        strErr = "recipient key must start with idnsrk1:";
        return false;
    }
    const std::string strHex = str.substr(strlen(IDNS_RECIPIENT_KEY_TAG));
    if (strHex.size() != 2 * (32 + NYX_MLKEM768_EK) || !IsHex(strHex))
    {
        strErr = "recipient key has the wrong length";
        return false;
    }
    const std::vector<unsigned char> v = ParseHex(strHex);
    memcpy(x25519, &v[0], 32);
    ek.assign(v.begin() + 32, v.end());
    return true;
}

CIDnsRecipientSecret::CIDnsRecipientSecret()
{
    memset(x25519, 0, sizeof(x25519));
    memset(kemSeed, 0, sizeof(kemSeed));
}

CIDnsRecipientSecret::~CIDnsRecipientSecret()
{
    OPENSSL_cleanse(x25519, sizeof(x25519));
    OPENSSL_cleanse(kemSeed, sizeof(kemSeed));
}

bool IsIDnsSealedFamily(const std::string& strValue)
{
    return StartsWith(strValue, "idnsenc");
}

bool IsIDnsSealedToRecipients(const std::string& strValue)
{
    return StartsWith(strValue, IDNS_SEALED_RECIPIENT_TAG);
}

bool SealIDnsNameRecord(const std::vector<unsigned char>& vchName, const std::string& strPlain,
                        std::string& strValueOut, std::string& strErr)
{
    strValueOut.clear();
    if (strPlain.empty() || strPlain.size() > IDNS_SEALED_MAX_PLAINTEXT)
    {
        strErr = "sealed record plaintext is empty or too long";
        return false;
    }
    uint8_t key[32];
    Wipe w(key, sizeof(key));
    if (!NameKey(vchName, key))
    {
        strErr = "key derivation failed";
        return false;
    }
    std::vector<unsigned char> body(NYX_AEAD_NONCE + strPlain.size() + NYX_AEAD_TAG);
    const std::vector<unsigned char> ad = NameAd(IDNS_SEALED_NAME_TAG, vchName);
    if (nyx_random(&body[0], NYX_AEAD_NONCE) != 0 ||
        nyx_aead_seal(key, &body[0], &ad[0], ad.size(), (const uint8_t*)strPlain.data(),
                      strPlain.size(), &body[NYX_AEAD_NONCE]) != 0)
    {
        strErr = "sealing failed";
        return false;
    }
    strValueOut = std::string(IDNS_SEALED_NAME_TAG) + EncodeBase64(&body[0], body.size());
    return true;
}

bool OpenIDnsNameRecord(const std::vector<unsigned char>& vchName, const std::string& strValue,
                        std::string& strPlainOut, std::string& strErr)
{
    strPlainOut.clear();
    std::vector<unsigned char> body;
    if (!DecodeBody(strValue, IDNS_SEALED_NAME_TAG, body, strErr))
        return false;
    if (body.size() <= NYX_AEAD_NONCE + NYX_AEAD_TAG)
    {
        strErr = "sealed record is too short";
        return false;
    }
    uint8_t key[32];
    Wipe w(key, sizeof(key));
    if (!NameKey(vchName, key))
    {
        strErr = "key derivation failed";
        return false;
    }
    const size_t nCt = body.size() - NYX_AEAD_NONCE;
    std::vector<unsigned char> pt(nCt - NYX_AEAD_TAG);
    const std::vector<unsigned char> ad = NameAd(IDNS_SEALED_NAME_TAG, vchName);
    if (nyx_aead_open(key, &body[0], &ad[0], ad.size(), &body[NYX_AEAD_NONCE], nCt, &pt[0]) != 0)
    {
        strErr = "sealed record does not open under this name";
        return false;
    }
    strPlainOut.assign(pt.begin(), pt.end());
    return true;
}

bool DeriveIDnsRecipientSecret(const unsigned char* pSecret, size_t nSecret,
                               CIDnsRecipientSecret& secretOut)
{
    static const char SALT[] = "innova-idns-rk1";
    static const char INFO[] = "x25519 mlkem768";
    uint8_t okm[96];
    Wipe w(okm, sizeof(okm));
    if (!pSecret || nSecret < 32 ||
        nyx_hkdf_sha256((const uint8_t*)SALT, sizeof(SALT) - 1, pSecret, nSecret,
                        (const uint8_t*)INFO, sizeof(INFO) - 1, okm, sizeof(okm)) != 0)
        return false;
    memcpy(secretOut.x25519, okm, 32);
    memcpy(secretOut.kemSeed, okm + 32, 64);
    return true;
}

bool GetIDnsRecipientKey(const CIDnsRecipientSecret& secret, CIDnsRecipientKey& keyOut)
{
    keyOut.ek.assign(NYX_MLKEM768_EK, 0);
    return nyx_x25519(secret.x25519, X25519_BASE, keyOut.x25519) == 0 &&
           nyx_mlkem768_ek_from_seed(secret.kemSeed, &keyOut.ek[0]) == 0;
}

bool SealIDnsRecipientRecord(const std::vector<unsigned char>& vchName, const std::string& strPlain,
                             const std::vector<CIDnsRecipientKey>& vRecipients,
                             std::string& strValueOut, std::string& strErr)
{
    strValueOut.clear();
    if (strPlain.empty() || strPlain.size() > IDNS_SEALED_MAX_PLAINTEXT)
    {
        strErr = "sealed record plaintext is empty or too long";
        return false;
    }
    if (vRecipients.empty() || vRecipients.size() > IDNS_SEALED_MAX_RECIPIENTS)
    {
        strErr = strprintf("between 1 and %u recipients", (unsigned)IDNS_SEALED_MAX_RECIPIENTS);
        return false;
    }
    uint8_t cek[32], ephSk[32];
    Wipe w1(cek, sizeof(cek)), w2(ephSk, sizeof(ephSk));
    std::vector<unsigned char> rec(HEADER_LEN);
    rec[0] = 1;
    rec[1] = (unsigned char)vRecipients.size();
    if (nyx_random(cek, 32) != 0 || nyx_x25519_keygen(ephSk, &rec[2]) != 0 ||
        nyx_random(&rec[34], NYX_AEAD_NONCE) != 0)
    {
        strErr = "randomness failed";
        return false;
    }
    static const uint8_t ZERO_NONCE[NYX_AEAD_NONCE] = {0};
    for (size_t i = 0; i < vRecipients.size(); i++)
    {
        const CIDnsRecipientKey& r = vRecipients[i];
        if (r.ek.size() != NYX_MLKEM768_EK)
        {
            strErr = "recipient key has the wrong length";
            return false;
        }
        std::vector<unsigned char> slot(SLOT_LEN);
        uint8_t dh[32], ss[32], wk[32];
        Wipe a(dh, 32), b(ss, 32), c(wk, 32);
        Hint(r.x25519, &slot[0]);
        if (nyx_x25519(ephSk, r.x25519, dh) != 0 ||
            nyx_mlkem768_encaps(&r.ek[0], &slot[4], ss) != 0 ||
            !WrapKey(vchName, &rec[0], dh, ss, r.x25519, wk) ||
            nyx_aead_seal(wk, ZERO_NONCE, &slot[0], 4 + NYX_MLKEM768_CT, cek, 32,
                          &slot[4 + NYX_MLKEM768_CT]) != 0)
        {
            strErr = "recipient wrap failed";
            return false;
        }
        rec.insert(rec.end(), slot.begin(), slot.end());
    }
    std::vector<unsigned char> ad = NameAd(IDNS_SEALED_RECIPIENT_TAG, vchName);
    ad.insert(ad.end(), rec.begin(), rec.end());
    const size_t nOff = rec.size();
    rec.resize(nOff + strPlain.size() + NYX_AEAD_TAG);
    if (nyx_aead_seal(cek, &rec[34], &ad[0], ad.size(), (const uint8_t*)strPlain.data(),
                      strPlain.size(), &rec[nOff]) != 0)
    {
        strErr = "sealing failed";
        return false;
    }
    strValueOut = std::string(IDNS_SEALED_RECIPIENT_TAG) + EncodeBase64(&rec[0], rec.size());
    return true;
}

bool CheckIDnsRecipientRecord(const std::string& strValue, size_t& nRecipientsOut, std::string& strErr)
{
    nRecipientsOut = 0;
    std::vector<unsigned char> rec;
    if (!DecodeBody(strValue, IDNS_SEALED_RECIPIENT_TAG, rec, strErr))
        return false;
    if (rec.size() < HEADER_LEN || rec[0] != 1 || rec[1] == 0 ||
        rec[1] > IDNS_SEALED_MAX_RECIPIENTS ||
        rec.size() <= HEADER_LEN + rec[1] * SLOT_LEN + NYX_AEAD_TAG)
    {
        strErr = "malformed recipient record";
        return false;
    }
    nRecipientsOut = rec[1];
    return true;
}

bool OpenIDnsRecipientRecord(const std::vector<unsigned char>& vchName, const std::string& strValue,
                             const CIDnsRecipientSecret& secret,
                             std::string& strPlainOut, std::string& strErr)
{
    strPlainOut.clear();
    strErr.clear();
    size_t n = 0;
    if (!CheckIDnsRecipientRecord(strValue, n, strErr))
        return false;
    std::vector<unsigned char> rec;
    DecodeBody(strValue, IDNS_SEALED_RECIPIENT_TAG, rec, strErr);
    uint8_t myPk[32], myHint[4];
    if (nyx_x25519(secret.x25519, X25519_BASE, myPk) != 0)
    {
        strErr = "recipient key derivation failed";
        return false;
    }
    Hint(myPk, myHint);
    static const uint8_t ZERO_NONCE[NYX_AEAD_NONCE] = {0};
    const size_t nSlots = HEADER_LEN + n * SLOT_LEN;
    for (size_t i = 0; i < n; i++)
    {
        const uint8_t* slot = &rec[HEADER_LEN + i * SLOT_LEN];
        if (memcmp(slot, myHint, 4) != 0)
            continue;
        uint8_t dh[32], ss[32], wk[32], cek[32];
        Wipe a(dh, 32), b(ss, 32), c(wk, 32), d(cek, 32);
        if (nyx_x25519(secret.x25519, &rec[2], dh) != 0 ||
            nyx_mlkem768_decaps(secret.kemSeed, slot + 4, ss) != 0 ||
            !WrapKey(vchName, &rec[0], dh, ss, myPk, wk) ||
            nyx_aead_open(wk, ZERO_NONCE, slot, 4 + NYX_MLKEM768_CT,
                          slot + 4 + NYX_MLKEM768_CT, 32 + NYX_AEAD_TAG, cek) != 0)
            continue;
        std::vector<unsigned char> ad = NameAd(IDNS_SEALED_RECIPIENT_TAG, vchName);
        ad.insert(ad.end(), rec.begin(), rec.begin() + nSlots);
        const size_t nCt = rec.size() - nSlots;
        std::vector<unsigned char> pt(nCt - NYX_AEAD_TAG);
        if (nyx_aead_open(cek, &rec[34], &ad[0], ad.size(), &rec[nSlots], nCt,
                          pt.empty() ? NULL : &pt[0]) != 0)
        {
            strErr = "recipient record body does not open";
            return false;
        }
        strPlainOut.assign(pt.begin(), pt.end());
        return true;
    }
    return false;
}

bool IsIDnsIpfsCid(const std::string& str)
{
    static const char* B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (str.size() == 46 && str.compare(0, 2, "Qm") == 0)
        return str.find_first_not_of(B58) == std::string::npos;
    if (str.size() >= 10 && str.size() <= 120 && str[0] == 'b')
        return str.find_first_not_of("abcdefghijklmnopqrstuvwxyz234567", 1) == std::string::npos;
    return false;
}
