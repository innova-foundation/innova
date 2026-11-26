// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef INN_IDNSRECORD_H
#define INN_IDNSRECORD_H

#include <stdint.h>
#include <string>
#include <vector>

// Sealed IDNS name values. Consensus only bounds their length.
//
//   idnsenc1:<base64(nonce12 || aead)>
//     key = PBKDF2-HMAC-SHA256(name, "innova-idns-enc1", 50000); ad = tag || name.
//     Readable by anyone who knows the name; hides the value from enumeration.
//
//   idnsenc1r:<base64(1 || n || eph32 || nonce12 || n * slot || aead)>
//     slot = hint4 || kemct1088 || wrap48. Hybrid X25519 + ML-KEM-768 per recipient
//     wraps a random content key; ad binds the tag, the name and the header.
//
// A recipient key is "idnsrk1:<hex(x25519pk32 || mlkem768ek1184)>", derived from a
// wallet key so it needs no storage.

extern const char* IDNS_SEALED_NAME_TAG;       // "idnsenc1:"
extern const char* IDNS_SEALED_RECIPIENT_TAG;  // "idnsenc1r:"
extern const char* IDNS_RECIPIENT_KEY_TAG;     // "idnsrk1:"
static const size_t IDNS_SEALED_MAX_RECIPIENTS = 8;
static const size_t IDNS_SEALED_MAX_PLAINTEXT = 4096;
static const int IDNS_ENC1_PBKDF2_ITERATIONS = 50000;

struct CIDnsRecipientKey
{
    uint8_t x25519[32];
    std::vector<uint8_t> ek;   // ML-KEM-768 encapsulation key

    std::string ToString() const;
    bool FromString(const std::string& str, std::string& strErr);
};

struct CIDnsRecipientSecret
{
    uint8_t x25519[32];
    uint8_t kemSeed[64];

    CIDnsRecipientSecret();
    ~CIDnsRecipientSecret();
};

// True for any value of the sealed families, valid or not.
bool IsIDnsSealedFamily(const std::string& strValue);
bool IsIDnsSealedToRecipients(const std::string& strValue);

bool SealIDnsNameRecord(const std::vector<unsigned char>& vchName, const std::string& strPlain,
                        std::string& strValueOut, std::string& strErr);
bool OpenIDnsNameRecord(const std::vector<unsigned char>& vchName, const std::string& strValue,
                        std::string& strPlainOut, std::string& strErr);

// Recipient key material from 32 secret bytes (a wallet private key).
bool DeriveIDnsRecipientSecret(const unsigned char* pSecret, size_t nSecret,
                               CIDnsRecipientSecret& secretOut);
bool GetIDnsRecipientKey(const CIDnsRecipientSecret& secret, CIDnsRecipientKey& keyOut);

bool SealIDnsRecipientRecord(const std::vector<unsigned char>& vchName, const std::string& strPlain,
                             const std::vector<CIDnsRecipientKey>& vRecipients,
                             std::string& strValueOut, std::string& strErr);
// False with strErr empty when the record is well formed but not addressed to this key.
bool OpenIDnsRecipientRecord(const std::vector<unsigned char>& vchName, const std::string& strValue,
                             const CIDnsRecipientSecret& secret,
                             std::string& strPlainOut, std::string& strErr);
// Structural check of an idnsenc1r value; nRecipientsOut is its slot count.
bool CheckIDnsRecipientRecord(const std::string& strValue, size_t& nRecipientsOut, std::string& strErr);

// IPFS CID: v0 ("Qm" + 44 base58) or v1 base32 ("b" + lowercase base32).
bool IsIDnsIpfsCid(const std::string& str);

#endif // INN_IDNSRECORD_H
