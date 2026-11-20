#ifndef INNOVA_TEST_CN_CAPSULE_UTIL_H
#define INNOVA_TEST_CN_CAPSULE_UTIL_H

#include "../cn_payee.h"
#include "../privacy_vnext_ffi.h"

#include <cstring>
#include <string>
#include <vector>

inline PrivacyVNextDigest TestCNScalar(unsigned char fill, unsigned char tag)
{
    PrivacyVNextDigest d;
    d.fill(0);
    d[0] = fill;
    d[1] = tag;
    return d;
}

inline PrivacyVNextDigest TestCNGenesis()
{
    PrivacyVNextDigest genesis;
    std::memcpy(genesis.data(), GetGenesisBlockHash().begin(), 32);
    return genesis;
}

// A canonical capsule to index 0 of a seed filled with `fill`.
inline bool MakeTestCNCapsule(const uint256& id, unsigned char fill, uint8_t nKind,
                              std::vector<unsigned char>& bytes, PrivacyVNextDerivedKeys& keys,
                              std::string& error)
{
    PrivacyVNextDigest seed;
    seed.fill(fill);
    const PrivacyVNextDigest genesis = TestCNGenesis();
    if (!DerivePrivacyVNextKeys(seed, genesis, 0, PrivacyVNextLocalNetworkId(), 0, keys, error))
        return false;
    CCNPayoutCapsule capsule;
    capsule.nNetwork = PrivacyVNextLocalNetworkId();
    capsule.nKind = nKind;
    capsule.id = id;
    capsule.nonce = uint256(1000 + fill);
    const uint256 context = CNPayoutTemplateContext(capsule);
    PrivacyVNextDigest input;
    std::memcpy(input.data(), context.begin(), 32);
    PrivacyVNextEncryptedOutput out;
    if (!EncryptPrivacyVNextNote(capsule.nNetwork, 0, 0, genesis, keys.spendPublic, keys.viewPublic,
                                 TestCNScalar(fill, 1), TestCNScalar(fill, 2), TestCNScalar(fill, 3),
                                 1, TestCNScalar(fill, 4), TestCNScalar(1, 0), input, out, error))
        return false;
    capsule.owner = out.leaf.owner;
    capsule.noteEphemeral = out.noteEphemeral;
    capsule.tweakEphemeral = out.tweakEphemeral;
    capsule.vchCiphertext = out.vchRecipientCiphertext;
    bytes = capsule.Encode();
    return true;
}

#endif
