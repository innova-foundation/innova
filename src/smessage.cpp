// Copyright (c) 2014 The Denarius developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/*
Notes:
    Running with -debug could leave to and from address hashes and public keys in the log.


    parameters:
        -nosmsg             Disable secure messaging (fNoSmsg)
        -debugsmsg          Show extra debug messages (fDebugSmsg)
        -smsgscanchain      Scan the block chain for public key addresses on startup


    Wallet Locked
        A copy of each incoming message is stored in bucket files ending in _wl.dat
        wl (wallet locked) bucket files are deleted if they expire, like normal buckets
        When the wallet is unlocked all the messages in wl files are scanned.


    Address Whitelist
        Owned Addresses are stored in smsgAddresses vector
        Saved to smsg.ini
        Modify options using the smsglocalkeys rpc command or edit the smsg.ini file (with client closed)


*/

#include "smessage.h"
#include "nyxkeyring.h"
#include "nyxidentity.h"

#include <stdint.h>
#include <time.h>
#include <deque>
#include <map>
#include <set>
#include <stdexcept>
#include <sstream>
#include <errno.h>
#include <functional>

#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/sha.h>
#include <openssl/aes.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <boost/lexical_cast.hpp>
#include <boost/algorithm/string/predicate.hpp>


#include "base58.h"
#include "db.h"
#include "main.h"
#include "init.h" // pwalletMain
#include "openssl_compat.h"
#include "txdb.h"
#include "dandelion.h"


#include "lz4/lz4.c"

#include "xxhash/xxhash.h"
#include "xxhash/xxhash.c"
#include "nyxembed.h"
#include "nyxsafety.h"
#include "nyxext.h"
#include "nyxgroup.h"
#include "nyxpo.h"

#include <algorithm>


namespace fs = boost::filesystem;

// TODO: For buckets older than current, only need to store no. messages and hash in memory

boost::signals2::signal<void (SecMsgStored& inboxHdr)>  NotifySecMsgInboxChanged;
boost::signals2::signal<void (SecMsgStored& outboxHdr)> NotifySecMsgOutboxChanged;
boost::signals2::signal<void ()> NotifySecMsgWalletUnlocked;
boost::signals2::signal<void (std::string)> NotifySecMsgTyping;

bool fSecMsgEnabled = false;

std::map<int64_t, SecMsgBucket> smsgBuckets;
std::vector<SecMsgAddress>      smsgAddresses;
SecMsgOptions                   smsgOptions;

uint32_t nPeerIdCounter = 1;



CCriticalSection cs_smsg;
CCriticalSection cs_smsgDB;
CCriticalSection cs_smsgStem;
std::map<uint256, SmsgStemEntry> mapSmsgStemState;

leveldb::DB *smsgDB = NULL;

bool fNyxV2 = false;
unsigned int nNyxMaxParts = NYX_MAX_PARTS;
bool fNyxPoTestVerify = false;

// Guards the v2 reassemblers, the po store and the delivered list; taken after cs_smsg.
static CCriticalSection cs_nyxv2;
static NyxReassembler nyxPrivParts(NYX_POOL_PRIVATE);
static NyxReassembler nyxPubParts(NYX_POOL_PUBLIC);
static NyxPoStore nyxPoStore;
static std::set<std::string> setPoRelayed;
static std::vector<NyxV2Delivered> vNyxDelivered;
static std::set<std::string> setNyxDelivered;
static const size_t NYX_DELIVERED_KEEP = 256;
static const size_t NYX_DELIVERED_IDS_MAX = 65536;
static std::deque<std::pair<int64_t, std::string> > qNyxDelivered;

static int SecureMsgScanV2(unsigned char* pHeader, unsigned char* pPayload, uint32_t nPayload);
static void SecureMsgV2PublicIntake(CNode* pfrom, unsigned char* pHeader, unsigned char* pPayload, uint32_t nPayload,
                                    const std::string* pWantAddr);
static void SecureMsgV2HandlePoGet(CNode* pfrom, const std::vector<unsigned char>& vchData);
static void SecureMsgV2HandlePo(CNode* pfrom, std::vector<unsigned char>& vchData);
static void SecureMsgV2Init();
static void SecureMsgV2Housekeeping();

static inline int SecureMemcmp(const void *a, const void *b, size_t len)
{
    return CRYPTO_memcmp(a, b, len);
}

namespace
{
    struct SecureMsgHMACInput
    {
        const unsigned char* pData;
        size_t nBytes;
    };

    bool SecureMsgHMACSHA256(HMAC_CTX* ctx,
                             const unsigned char* pKey,
                             int nKeyBytes,
                             const SecureMsgHMACInput* pInputs,
                             size_t nInputs,
                             unsigned char hashOut[32])
    {
        if (!ctx || !pKey || nKeyBytes <= 0 || !pInputs || !hashOut)
            return false;

        memset(hashOut, 0, 32);
        if (!HMAC_Init_ex(ctx, pKey, nKeyBytes, EVP_sha256(), NULL))
            return false;

        for (size_t i = 0; i < nInputs; ++i)
        {
            if (pInputs[i].nBytes == 0)
                continue;
            if (!pInputs[i].pData ||
                !HMAC_Update(ctx, pInputs[i].pData, pInputs[i].nBytes))
            {
                return false;
            }
        }

        unsigned int nBytes = 0;
        if (!HMAC_Final(ctx, hashOut, &nBytes) || nBytes != 32)
        {
            OPENSSL_cleanse(hashOut, 32);
            return false;
        }
        return true;
    }

    bool SecureMsgComputeProofHashWithContext(HMAC_CTX* ctx,
                                               const SecureMessage& smsg,
                                               const unsigned char* pPayload,
                                               uint32_t nPayload,
                                               bool fLegacySinglePayload,
                                               unsigned char hashOut[32])
    {
        if (nPayload != 0 && !pPayload)
            return false;

        uint32_t nonse = 0;
        memcpy(&nonse, smsg.nonse, sizeof(nonse));

        unsigned char civ[32];
        for (size_t i = 0; i < sizeof(civ); i += sizeof(nonse))
            memcpy(civ + i, &nonse, sizeof(nonse));

        const unsigned char* pHeader = smsg.Header();
        SecureMsgHMACInput inputs[3] = {
            {pHeader + 4, SMSG_HDR_LEN - 4},
            {pPayload, nPayload},
            {pPayload, fLegacySinglePayload ? 0 : nPayload}
        };
        const bool fOk = SecureMsgHMACSHA256(ctx, civ, sizeof(civ),
                                             inputs, 3, hashOut);
        OPENSSL_cleanse(civ, sizeof(civ));
        return fOk;
    }

    bool SecureMsgProofMeetsTarget(const unsigned char hash[32])
    {
        // Preserve the v1 proof target exactly: two trailing zero bytes and
        // at least one clear bit among bits 0, 1, and 2 of the prior byte.
        return hash[31] == 0 && hash[30] == 0 &&
               ((~hash[29]) & ((1 << 0) | (1 << 1) | (1 << 2)));
    }
}

bool SecureMsgComputeProofHash(const SecureMessage& smsg,
                               const unsigned char* pPayload,
                               uint32_t nPayload,
                               unsigned char hashOut[32])
{
    HMAC_CTX* ctx = HMAC_CTX_new();
    if (!ctx)
        return false;

    const bool fOk = SecureMsgComputeProofHashWithContext(
        ctx, smsg, pPayload, nPayload, false, hashOut);
    HMAC_CTX_free(ctx);
    return fOk;
}

uint32_t SecureMsgPayloadCap(const unsigned char* pHeader)
{
    return SecureMsgIsV2(pHeader) ? SMSG_V2_MAX_PAYLOAD : SMSG_MAX_MSG_WORST;
}

bool SecureMsgIsV2(const unsigned char* pHeader)
{
    return ((const SecureMessage*)pHeader)->version[0] == 2;
}

bool SecureMsgPeerV2(const CNode* pnode)
{
    return fNyxV2 && pnode->nVersion >= NYX_V2_PROTO && pnode->smsgData.fV2;
}

bool SecureMsgProofMeetsTargetFor(const unsigned char* pHeader, const unsigned char hash[32])
{
    const SecureMessage* psmsg = (const SecureMessage*)pHeader;
    if (!SecureMsgProofMeetsTarget(hash))
        return false;
    if (psmsg->version[0] == 2 && psmsg->version[1] == 1)
        return (hash[29] & 0x03) == 0;
    return true;
}

bool SecureMsgComputeMessageMAC(const unsigned char key[32],
                                const SecureMessage& smsg,
                                const unsigned char* pPayload,
                                uint32_t nPayload,
                                unsigned char macOut[32])
{
    if (!key || (nPayload != 0 && !pPayload) || !macOut)
        return false;

    HMAC_CTX* ctx = HMAC_CTX_new();
    if (!ctx)
        return false;

    // Hash the exact timestamp bytes carried in the existing v1 header.
    // This keeps the transcript and wire layout unchanged.
    const SecureMsgHMACInput inputs[2] = {
        {reinterpret_cast<const unsigned char*>(&smsg.timestamp),
         sizeof(smsg.timestamp)},
        {pPayload, nPayload}
    };
    const bool fOk = SecureMsgHMACSHA256(ctx, key, 32, inputs, 2, macOut);
    HMAC_CTX_free(ctx);
    return fOk;
}

bool SecureMsgVerifyMessageMAC(const unsigned char key[32],
                               const SecureMessage& smsg,
                               const unsigned char* pPayload,
                               uint32_t nPayload)
{
    unsigned char mac[32];
    if (!SecureMsgComputeMessageMAC(key, smsg, pPayload, nPayload, mac))
        return false;

    const bool fMatch = SecureMemcmp(mac, smsg.mac, sizeof(mac)) == 0;
    OPENSSL_cleanse(mac, sizeof(mac));
    return fMatch;
}

namespace
{
    CCriticalSection cs_smsgThreadState;
    int nSmsgThreads = 0;
    const int SMSG_THREAD_STOP_WAIT_MS = 5000;

    class SmsgThreadGuard
    {
    public:
        SmsgThreadGuard()
        {
            LOCK(cs_smsgThreadState);
            nSmsgThreads++;
        }

        ~SmsgThreadGuard()
        {
            LOCK(cs_smsgThreadState);
            if (nSmsgThreads > 0)
                nSmsgThreads--;
        }
    };

    bool WaitForSmsgThreads(int waitMs)
    {
        int waited = 0;
        while (waited < waitMs)
        {
            {
                LOCK(cs_smsgThreadState);
                if (nSmsgThreads == 0)
                    return true;
            }
            MilliSleep(100);
            waited += 100;
        }
        return false;
    }
}

static const uint64_t SMSG_FILE_MAX_BYTES = 2147483647ULL;
static const unsigned int SMSG_FILE_MAX_INDEX = 10000;

static bool IsValidBucketTime(int64_t bucket)
{
    if (bucket <= 0)
        return false;

    int64_t now = GetTime();

    static const int64_t FUTURE_TOLERANCE = 3600;
    if (bucket > now + FUTURE_TOLERANCE)
        return false;

    static const int64_t PAST_TOLERANCE = SMSG_RETENTION + 86400;
    if (bucket < now - PAST_TOLERANCE)
        return false;

    return true;
}

static std::string BuildSmsgFileName(int64_t bucket, unsigned int fileId, bool walletLocked)
{
    if (!IsValidBucketTime(bucket))
    {
        printf("BuildSmsgFileName: invalid bucket time %" PRId64"\n", bucket);
        return "";
    }

    char buf[64];
    if (walletLocked)
        snprintf(buf, sizeof(buf), "%" PRId64"_%02u_wl.dat", bucket, fileId);
    else
        snprintf(buf, sizeof(buf), "%" PRId64"_%02u.dat", bucket, fileId);
    return std::string(buf);
}

static bool SelectSmsgFile(const fs::path& pathSmsgDir, int64_t bucket, uint32_t payloadBytes, bool walletLocked, unsigned int& fileId, fs::path& fullpath)
{
    uint64_t nNeed = SMSG_HDR_LEN + payloadBytes;
    for (unsigned int i = 1; i < SMSG_FILE_MAX_INDEX; ++i)
    {
        std::string fileName = BuildSmsgFileName(bucket, i, walletLocked);
        if (fileName.empty())
            return false;
        fs::path candidate = pathSmsgDir / fileName;
        uint64_t existing = 0;

        if (fs::exists(candidate))
        {
            if (!fs::is_regular_file(candidate))
                continue;
            try {
                existing = fs::file_size(candidate);
            } catch (const fs::filesystem_error&)
            {
                continue;
            };
        }

        if (existing > SMSG_FILE_MAX_BYTES)
            continue;

        if (existing + nNeed > SMSG_FILE_MAX_BYTES)
            continue;

        fileId = i;
        fullpath = candidate;
        return true;
    }

    return false;
}


bool SecMsgCrypter::SetKey(const std::vector<unsigned char>& vchNewKey, unsigned char* chNewIV)
{

    if (vchNewKey.size() < sizeof(chKey))
        return false;

    return SetKey(&vchNewKey[0], chNewIV);
};

bool SecMsgCrypter::SetKey(const unsigned char* chNewKey, unsigned char* chNewIV)
{
    // -- for EVP_aes_256_cbc() key must be 256 bit, iv must be 128 bit.
    memcpy(&chKey[0], chNewKey, sizeof(chKey));
    memcpy(chIV, chNewIV, sizeof(chIV));

    fKeySet = true;
    return true;
};

bool SecMsgCrypter::Encrypt(unsigned char* chPlaintext, uint32_t nPlain, std::vector<unsigned char> &vchCiphertext)
{
    if (!fKeySet)
        return false;

    // -- max ciphertext len for a n bytes of plaintext is n + AES_BLOCK_SIZE - 1 bytes
    int nLen = nPlain;

    int nCLen = nLen + AES_BLOCK_SIZE, nFLen = 0;
    vchCiphertext = std::vector<unsigned char> (nCLen);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return false;

    bool fOk = true;
    if (fOk) fOk = EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, &chKey[0], &chIV[0]);
    if (fOk) fOk = EVP_EncryptUpdate(ctx, &vchCiphertext[0], &nCLen, chPlaintext, nLen);
    if (fOk) fOk = EVP_EncryptFinal_ex(ctx, (&vchCiphertext[0])+nCLen, &nFLen);
    EVP_CIPHER_CTX_free(ctx);

    if (!fOk)
        return false;

    vchCiphertext.resize(nCLen + nFLen);

    return true;
};

bool SecMsgCrypter::Decrypt(unsigned char* chCiphertext, uint32_t nCipher, std::vector<unsigned char>& vchPlaintext)
{
    if (!fKeySet)
        return false;

    // plaintext will always be equal to or lesser than length of ciphertext
    int nPLen = nCipher, nFLen = 0;

    vchPlaintext.resize(nCipher);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return false;

    bool fOk = true;
    if (fOk) fOk = EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, &chKey[0], &chIV[0]);
    if (fOk) fOk = EVP_DecryptUpdate(ctx, &vchPlaintext[0], &nPLen, &chCiphertext[0], nCipher);
    if (fOk) fOk = EVP_DecryptFinal_ex(ctx, (&vchPlaintext[0])+nPLen, &nFLen);
    EVP_CIPHER_CTX_free(ctx);

    if (!fOk)
        return false;

    vchPlaintext.resize(nPLen + nFLen);

    return true;
};

std::pair<std::set<SecMsgToken>::iterator, bool> SecMsgBucket::insertToken(const SecMsgToken& token)
{
    setRefused.erase(token);
    std::pair<std::set<SecMsgToken>::iterator, bool> r = setTokens.insert(token);
    if (r.second && token.fV2)
        nV2Live++;
    return r;
}

void SecMsgBucket::eraseToken(std::set<SecMsgToken>::iterator it)
{
    if (it->fV2 && nV2Live > 0)
        nV2Live--;
    setTokens.erase(it);
}

static const size_t SMSG_REFUSED_MAX = 4096;

bool SecMsgBucket::refuseToken(const SecMsgToken& token)
{
    if (fCompacted || setRefused.size() >= SMSG_REFUSED_MAX || setTokens.count(token)
        || !setRefused.insert(token).second)
        return false;
    hashCompare();
    return true;
}

void SecMsgBucket::hashCompare()
{
    void* state = XXH32_init(1);
    std::set<SecMsgToken>::const_iterator a = setTokens.begin(), b = setRefused.begin();
    while (a != setTokens.end() || b != setRefused.end())
    {
        if (b == setRefused.end() || (a != setTokens.end() && *a < *b))
            XXH32_update(state, (a++)->sample, 8);
        else
            XXH32_update(state, (b++)->sample, 8);
    }
    hashCmp = XXH32_digest(state);
}

void SecMsgBucket::clearTokens()
{
    setTokens.clear();
    nV2Live = 0;
}

void SecMsgBucket::hashBucket()
{
    if (fDebugSmsg)
        printf("SecMsgBucket::hashBucket()\n");

    timeChanged = GetTime();

    std::set<SecMsgToken>::iterator it;

    void* state = XXH32_init(1);
    void* stateV1 = XXH32_init(1);

    for (it = setTokens.begin(); it != setTokens.end(); ++it)
    {
        XXH32_update(state, it->sample, 8);
        if (!it->fV2)
            XXH32_update(stateV1, it->sample, 8);
    };

    hash = XXH32_digest(state);
    if (!setRefused.empty())
        hashCompare();
    const uint32_t hashV1New = XXH32_digest(stateV1);
    const uint32_t nV1 = (uint32_t)setTokens.size() - nV2Live;

    // A v2-only arrival must not re-advertise the bucket to v1 peers.
    if (!fNyxV2 || hashV1New != hashV1 || nV1 != nCountV1Hashed)
        timeChangedV1 = timeChanged;
    hashV1 = hashV1New;
    nCountV1Hashed = nV1;

    if (fDebugSmsg)
        printf("Hashed %" PRIszu" messages, hash %u\n", setTokens.size(), hash);
};

bool SecMsgBucket::compact(int64_t nBucketTime)
{
    if (fCompacted)
        return false;

    nTokenCount = (uint32_t)setTokens.size();
    nTokenCountV1 = nTokenCount - nV2Live;

    clearTokens();

    fCompacted = true;

    if (fDebugSmsg)
        printf("Compacted bucket %" PRId64", stored count %u, freed token memory.\n", nBucketTime, nTokenCount);

    return true;
}

bool SecMsgBucket::expand(int64_t nBucketTime)
{
    if (!fCompacted)
        return true;

    if (!IsValidBucketTime(nBucketTime))
    {
        printf("SecMsgBucket::expand() - invalid bucket time %" PRId64"\n", nBucketTime);
        return false;
    }

    if (fDebugSmsg)
        printf("Expanding bucket %" PRId64" from disk.\n", nBucketTime);

    fs::path pathSmsgDir = GetDataDir() / "smsgStore";

    for (unsigned int fileId = 1; fileId < SMSG_FILE_MAX_INDEX; ++fileId)
    {
        std::string fileName = BuildSmsgFileName(nBucketTime, fileId, false);
        if (fileName.empty())
            return false;
        fs::path fullPath = pathSmsgDir / fileName;

        if (!fs::exists(fullPath))
        {
            if (fileId == 1)
            {
                if (fDebugSmsg)
                    printf("No bucket file found for %" PRId64".\n", nBucketTime);
            }
            break;
        }

        FILE *fp;
        if (!(fp = fopen(fullPath.string().c_str(), "rb")))
        {
            printf("SecMsgBucket::expand() - Error opening file %s: %s\n", fileName.c_str(), strerror(errno));
            continue;
        }

        SecureMessage smsg;
        for (;;)
        {
            long int ofs = ftell(fp);
            SecMsgToken token;
            token.offset = ofs;
            token.fileId = fileId;
            errno = 0;

            if (fread(smsg.Header(), sizeof(unsigned char), SMSG_HDR_LEN, fp) != (size_t)SMSG_HDR_LEN)
            {
                if (errno != 0)
                    printf("SecMsgBucket::expand() - fread header failed: %s\n", strerror(errno));
                break;
            }

            token.timestamp = smsg.GetTimestamp();

            if (smsg.nPayload < 8)
            {
                printf("SecMsgBucket::expand() - nPayload %u too small, file may be corrupted\n", smsg.nPayload);
                break;
            }

            if (smsg.nPayload > SecureMsgPayloadCap(smsg.Header()))
            {
                printf("SecMsgBucket::expand() - nPayload %u exceeds max %u, file may be corrupted\n",
                       smsg.nPayload, SecureMsgPayloadCap(smsg.Header()));
                break;
            }
            token.fV2 = SecureMsgIsV2(smsg.Header()) ? 1 : 0;

            if (fread(token.sample, sizeof(unsigned char), 8, fp) != 8)
            {
                printf("SecMsgBucket::expand() - fread sample failed: %s\n", strerror(errno));
                break;
            }

            if (fseek(fp, smsg.nPayload - 8, SEEK_CUR) != 0)
            {
                printf("SecMsgBucket::expand() - fseek failed: %s\n", strerror(errno));
                break;
            }

            if (token.fV2 && !fNyxV2)
                continue;

            insertToken(token);

            if (setTokens.size() >= 100000)
            {
                printf("SecMsgBucket::expand() - token limit reached (100000), stopping load\n");
                fclose(fp);
                fCompacted = false;
                nTokenCount = 0;
                nTokenCountV1 = 0;
                return true;
            }
        }

        fclose(fp);
    }

    fCompacted = false;
    nTokenCount = 0;
    nTokenCountV1 = 0;

    if (fDebugSmsg)
        printf("Expanded bucket %" PRId64", loaded %" PRIszu" tokens.\n", nBucketTime, setTokens.size());

    return true;
}


bool SecMsgDB::Open(const char* pszMode)
{
    if (smsgDB)
    {
        pdb = smsgDB;
        return true;
    };

    bool fCreate = strchr(pszMode, 'c');

    fs::path fullpath = GetDataDir() / "smsgDB";

    if (!fCreate
        && (!fs::exists(fullpath)
            || !fs::is_directory(fullpath)))
    {
        printf("SecMsgDB::open() - DB does not exist.\n");
        return false;
    };

    leveldb::Options options;
    options.create_if_missing = fCreate;
    leveldb::Status s = leveldb::DB::Open(options, fullpath.string(), &smsgDB);

    if (!s.ok())
    {
        printf("SecMsgDB::open() - Error opening db: %s.\n", s.ToString().c_str());
        return false;
    };

    pdb = smsgDB;

    return true;
};


class SecMsgBatchScanner : public leveldb::WriteBatch::Handler
{
public:
    std::string needle;
    bool* deleted;
    std::string* foundValue;
    bool foundEntry;

    SecMsgBatchScanner() : foundEntry(false) {}

    virtual void Put(const leveldb::Slice& key, const leveldb::Slice& value)
    {
        if (key.ToString() == needle)
        {
            foundEntry = true;
            *deleted = false;
            *foundValue = value.ToString();
        };
    };

    virtual void Delete(const leveldb::Slice& key)
    {
        if (key.ToString() == needle)
        {
            foundEntry = true;
            *deleted = true;
        };
    };
};

// When performing a read, if we have an active batch we need to check it first
// before reading from the database, as the rest of the code assumes that once
// a database transaction begins reads are consistent with it. It would be good
// to change that assumption in future and avoid the performance hit, though in
// practice it does not appear to be large.
bool SecMsgDB::ScanBatch(const CDataStream& key, std::string* value, bool* deleted) const
{
    if (!activeBatch)
        return false;

    *deleted = false;
    SecMsgBatchScanner scanner;
    scanner.needle = key.str();
    scanner.deleted = deleted;
    scanner.foundValue = value;
    leveldb::Status s = activeBatch->Iterate(&scanner);
    if (!s.ok())
    {
        printf("SecMsgDB ScanBatch error: %s\n", s.ToString().c_str());
        return false;
    };

    return scanner.foundEntry;
}

bool SecMsgDB::TxnBegin()
{
    if (activeBatch)
        return true;
    activeBatch = new leveldb::WriteBatch();
    return true;
};

bool SecMsgDB::TxnCommit(bool fSync)
{
    if (!activeBatch)
        return false;

    leveldb::WriteOptions writeOptions;
    writeOptions.sync = fSync;
    leveldb::Status status = pdb->Write(writeOptions, activeBatch);
    delete activeBatch;
    activeBatch = NULL;

    if (!status.ok())
    {
        printf("SecMsgDB batch commit failure: %s\n", status.ToString().c_str());
        return false;
    };

    return true;
};

bool SecMsgDB::TxnAbort()
{
    delete activeBatch;
    activeBatch = NULL;
    return true;
};

bool SecMsgDB::ReadPK(CKeyID& addr, CPubKey& pubkey)
{
    if (!pdb)
        return false;

    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey.reserve(sizeof(addr) + 2);
    ssKey << 'p';
    ssKey << 'k';
    ssKey << addr;
    std::string strValue;

    bool readFromDb = true;
    if (activeBatch)
    {
        // -- check activeBatch first
        bool deleted = false;
        readFromDb = ScanBatch(ssKey, &strValue, &deleted) == false;
        if (deleted)
            return false;
    };

    if (readFromDb)
    {
        leveldb::Status s = pdb->Get(leveldb::ReadOptions(), ssKey.str(), &strValue);
        if (!s.ok())
        {
            if (s.IsNotFound())
                return false;
            printf("LevelDB read failure: %s\n", s.ToString().c_str());
            return false;
        };
    };

    try {
        CDataStream ssValue(strValue.data(), strValue.data() + strValue.size(), SER_DISK, CLIENT_VERSION);
        ssValue >> pubkey;
    } catch (std::exception& e) {
        printf("SecMsgDB::ReadPK() unserialize threw: %s.\n", e.what());
        return false;
    }

    return true;
};

bool SecMsgDB::WritePK(CKeyID& addr, CPubKey& pubkey)
{
    if (!pdb)
        return false;

    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey.reserve(sizeof(addr) + 2);
    ssKey << 'p';
    ssKey << 'k';
    ssKey << addr;
    CDataStream ssValue(SER_DISK, CLIENT_VERSION);
    ssValue.reserve(sizeof(pubkey));
    ssValue << pubkey;

    if (activeBatch)
    {
        activeBatch->Put(ssKey.str(), ssValue.str());
        return true;
    };

    leveldb::WriteOptions writeOptions;
    writeOptions.sync = true;
    leveldb::Status s = pdb->Put(writeOptions, ssKey.str(), ssValue.str());
    if (!s.ok())
    {
        printf("SecMsgDB write failure: %s\n", s.ToString().c_str());
        return false;
    };

    return true;
};

bool SecMsgDB::ExistsPK(CKeyID& addr)
{
    if (!pdb)
        return false;

    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey.reserve(sizeof(addr)+2);
    ssKey << 'p';
    ssKey << 'k';
    ssKey << addr;
    std::string unused;

    if (activeBatch)
    {
        bool deleted;
        if (ScanBatch(ssKey, &unused, &deleted) && !deleted)
        {
            return true;
        };
    };

    leveldb::Status s = pdb->Get(leveldb::ReadOptions(), ssKey.str(), &unused);
    return s.IsNotFound() == false;
};


bool SecMsgDB::NextSmesg(leveldb::Iterator* it, std::string& prefix, unsigned char* chKey, SecMsgStored& smsgStored)
{
    if (!pdb)
        return false;

    if (!it->Valid()) // first run
        it->Seek(prefix);
    else
        it->Next();

    if (!(it->Valid()
          && it->key().size() == 18
          && memcmp(it->key().data(), prefix.data(), 2) == 0))
        return false;

    memcpy(chKey, it->key().data(), 18);

    try {
        CDataStream ssValue(it->value().data(), it->value().data() + it->value().size(), SER_DISK, CLIENT_VERSION);
        ssValue >> smsgStored;
    } catch (std::exception& e) {
        printf("SecMsgDB::NextSmesg() unserialize threw: %s.\n", e.what());
        return false;
    }

    return true;
};

bool SecMsgDB::NextSmesgKey(leveldb::Iterator* it, std::string& prefix, unsigned char* chKey)
{
    if (!pdb)
        return false;

    if (!it->Valid()) // first run
        it->Seek(prefix);
    else
        it->Next();

    if (!(it->Valid()
          && it->key().size() == 18
          && memcmp(it->key().data(), prefix.data(), 2) == 0))
        return false;

    memcpy(chKey, it->key().data(), 18);

    return true;
};

bool SecMsgDB::ReadSmesg(unsigned char* chKey, SecMsgStored& smsgStored)
{
    if (!pdb)
        return false;

    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey.write((const char*)chKey, 18);
    std::string strValue;

    bool readFromDb = true;
    if (activeBatch)
    {
        // -- check activeBatch first
        bool deleted = false;
        readFromDb = ScanBatch(ssKey, &strValue, &deleted) == false;
        if (deleted)
            return false;
    };

    if (readFromDb)
    {
        leveldb::Status s = pdb->Get(leveldb::ReadOptions(), ssKey.str(), &strValue);
        if (!s.ok())
        {
            if (s.IsNotFound())
                return false;
            printf("LevelDB read failure: %s\n", s.ToString().c_str());
            return false;
        };
    };

    try {
        CDataStream ssValue(strValue.data(), strValue.data() + strValue.size(), SER_DISK, CLIENT_VERSION);
        ssValue >> smsgStored;
    } catch (std::exception& e) {
        printf("SecMsgDB::ReadSmesg() unserialize threw: %s.\n", e.what());
        return false;
    }

    return true;
};

bool SecMsgDB::WriteSmesg(unsigned char* chKey, SecMsgStored& smsgStored)
{
    if (!pdb)
        return false;

    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey.write((const char*)chKey, 18);
    CDataStream ssValue(SER_DISK, CLIENT_VERSION);
    ssValue << smsgStored;

    if (activeBatch)
    {
        activeBatch->Put(ssKey.str(), ssValue.str());
        return true;
    };

    leveldb::WriteOptions writeOptions;
    writeOptions.sync = true;
    leveldb::Status s = pdb->Put(writeOptions, ssKey.str(), ssValue.str());
    if (!s.ok())
    {
        printf("SecMsgDB write failed: %s\n", s.ToString().c_str());
        return false;
    };

    return true;
};

bool SecMsgDB::ExistsSmesg(unsigned char* chKey)
{
    if (!pdb)
        return false;

    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey.write((const char*)chKey, 18);
    std::string unused;

    if (activeBatch)
    {
        bool deleted;
        if (ScanBatch(ssKey, &unused, &deleted) && !deleted)
        {
            return true;
        };
    };

    leveldb::Status s = pdb->Get(leveldb::ReadOptions(), ssKey.str(), &unused);
    return s.IsNotFound() == false;
    return true;
};

bool SecMsgDB::EraseSmesg(unsigned char* chKey)
{
    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey.write((const char*)chKey, 18);

    if (activeBatch)
    {
        activeBatch->Delete(ssKey.str());
        return true;
    };

    leveldb::WriteOptions writeOptions;
    writeOptions.sync = true;
    leveldb::Status s = pdb->Delete(writeOptions, ssKey.str());

    if (s.ok() || s.IsNotFound())
        return true;
    printf("SecMsgDB erase failed: %s\n", s.ToString().c_str());
    return false;
};

void SecureMsgPushIgnores(const std::vector<std::pair<uint32_t, int64_t> >& vIgnore)
{
    if (vIgnore.empty())
        return;
    AssertLockNotHeld(cs_smsg);
    LOCK(cs_vNodes);
    for (const auto& ig : vIgnore)
    {
        for (CNode* pnode : vNodes)
        {
            if (pnode->smsgData.nPeerId != ig.first)
                continue;
            pnode->smsgData.ignoreUntil = ig.second;

            std::vector<unsigned char> vchData(8);
            memcpy(&vchData[0], &ig.second, 8);
            pnode->PushMessage("smsgIgnore", vchData);

            if (fDebugSmsg)
                printf("This node will ignore peer %u until %" PRId64".\n", ig.first, ig.second);
            break;
        };
    };
}

unsigned int SecureMsgPeerLockCount(uint32_t nPeerId)
{
    AssertLockHeld(cs_smsg);
    unsigned int n = 0;
    for (std::map<int64_t, SecMsgBucket>::const_iterator it = smsgBuckets.begin(); it != smsgBuckets.end(); ++it)
        if (it->second.nLockCount > 0 && it->second.nLockPeerId == nPeerId)
            ++n;
    return n;
}

void SecureMsgBucketTick(int64_t now)
{
    int64_t cutoffTime = now - SMSG_RETENTION;
    int64_t currentBucket = now - (now % SMSG_BUCKET_LEN);

    std::vector<std::pair<uint32_t, int64_t> > vIgnore;
    {
        LOCK(cs_smsg);
        std::map<int64_t, SecMsgBucket>::iterator it;
        it = smsgBuckets.begin();

        while (it != smsgBuckets.end())
        {
            //if (fDebugSmsg)
            //    printf("Checking bucket %" PRId64", size %" PRIszu" \n", it->first, it->second.getTokenCount());
            if (it->first < cutoffTime)
            {
                if (fDebugSmsg)
                    printf("Removing bucket %" PRId64" \n", it->first);
                std::string fileName = boost::lexical_cast<std::string>(it->first) + "_01.dat";
                fs::path fullPath = GetDataDir() / "smsgStore" / fileName;
                if (fs::exists(fullPath))
                {
                    try {
                        fs::remove(fullPath);
                    } catch (const fs::filesystem_error& ex)
                    {
                        printf("Error removing bucket file %s.\n", ex.what());
                    };
                } else
                    printf("Path %s does not exist \n", fullPath.string().c_str());

                // -- look for a wl file, it stores incoming messages when wallet is locked
                fileName = boost::lexical_cast<std::string>(it->first) + "_01_wl.dat";
                fullPath = GetDataDir() / "smsgStore" / fileName;
                if (fs::exists(fullPath))
                {
                    try {
                        fs::remove(fullPath);
                    } catch (const fs::filesystem_error& ex)
                    {
                        printf("Error removing wallet locked file %s.\n", ex.what());
                    };
                };

                smsgBuckets.erase(it++);
            } else
            {
                // -- tick down nLockCount, so will eventually expire if peer never sends data
                if (it->second.nLockCount > 0)
                {
                    it->second.nLockCount--;

                    if (it->second.nLockCount == 0)     // lock timed out
                    {
                        uint32_t    nPeerId     = it->second.nLockPeerId;
                        int64_t     ignoreUntil = GetTime() + SMSG_TIME_IGNORE;

                        if (fDebugSmsg)
                            printf("Lock on bucket %" PRId64" for peer %u timed out.\n", it->first, nPeerId);
                        vIgnore.push_back(std::make_pair(nPeerId, ignoreUntil));
                        it->second.nLockPeerId = 0;
                    }; // if (it->second.nLockCount == 0)
                };

                if (it->first < currentBucket && it->second.nLockCount == 0)
                {
                    it->second.compact(it->first);
                }

                ++it;
            }; // ! if (it->first < cutoffTime)
        };
    }; // LOCK(cs_smsg);

    // cs_vNodes and cs_vSend are taken only after cs_smsg is released
    SecureMsgPushIgnores(vIgnore);
}

void ThreadSecureMsg(void* parg)
{
    // -- bucket management thread
    RenameThread("innova-smsg"); // Make this thread recognisable
    SmsgThreadGuard threadGuard;

    uint32_t delay = 0;

    while (fSecMsgEnabled)
    {
        // shutdown thread waits 5 seconds, this should be less
        MilliSleep(1000); // milliseconds

        if (!fSecMsgEnabled) // check again after sleep
            break;

        // Dandelion++ stem timeout check (every second)
        SecureMsgCheckStemTimeouts();
        SecureMsgGroupCatchUp();

        delay++;
        if (delay < SMSG_THREAD_DELAY) // check every SMSG_THREAD_DELAY seconds
            continue;

        SecureMsgV2Housekeeping();
        delay = 0;

        int64_t now = GetTime();

        if (fDebugSmsg)
            printf("SecureMsgThread %" PRId64" \n", now);

        SecureMsgBucketTick(now);
    };

    printf("ThreadSecureMsg exited.\n");
};

void ThreadSecureMsgPow(void* parg)
{
    // -- proof of work thread
    RenameThread("innova-smsg-pow"); // Make this thread recognisable
    SmsgThreadGuard threadGuard;

    int rv;
    std::vector<unsigned char> vchKey;
    SecMsgStored smsgStored;

    std::string sPrefix("qm");
    unsigned char chKey[18];


    while (fSecMsgEnabled)
    {
        // -- sleep at end, then fSecMsgEnabled is tested on wake

        SecMsgDB dbOutbox;
        leveldb::Iterator* it = NULL;
        {
            LOCK(cs_smsgDB);

            // -- fifo (smallest key first)
            if (dbOutbox.Open("cr+"))
                it = dbOutbox.pdb->NewIterator(leveldb::ReadOptions());
        }
        if (it == NULL)
        {
            MilliSleep(1000);
            continue;
        }
        // -- break up lock, SecureMsgSetHash will take long

        for (;;)
        {
            {
                LOCK(cs_smsgDB);
                if (!dbOutbox.NextSmesg(it, sPrefix, chKey, smsgStored))
                    break;
            }

            unsigned char* pHeader = &smsgStored.vchMessage[0];
            unsigned char* pPayload = &smsgStored.vchMessage[SMSG_HDR_LEN];
            SecureMessage* psmsg = (SecureMessage*) pHeader;

            // -- do proof of work
            rv = SecureMsgSetHash(pHeader, pPayload, psmsg->nPayload);
            if (rv == 2)
                break; // /eave message in db, if terminated due to shutdown

            // -- message is removed here, no matter what
            {
                LOCK(cs_smsgDB);
                dbOutbox.EraseSmesg(chKey);
            }
            if (rv != 0)
            {
                printf("SecMsgPow: Could not get proof of work hash, message removed.\n");
                continue;
            };

            // Dandelion++ stem relay: try stem first, fluff if stem fails
            bool fStemmed = false;
            if (dandelionState.IsEnabled())
            {
                fStemmed = SecureMsgStemRelay(pHeader, pPayload, psmsg->nPayload);
                if (fStemmed && fDebugSmsg)
                    printf("SecMsgPow: message in Dandelion++ stem phase\n");
            }

            if (!fStemmed)
            {
                // No Dandelion++ or stem failed — store immediately (fluff)
                LOCK(cs_smsg);
                if (SecureMsgStore(pHeader, pPayload, psmsg->nPayload, true) != 0)
                {
                    printf("SecMsgPow: Could not place message in buckets, message removed.\n");
                    continue;
                };
            }

            // -- test if message was sent to self
            if (SecureMsgScanMessage(pHeader, pPayload, psmsg->nPayload, true) != 0)
            {
                // message recipient is not this node (or failed)
            };
        };

        {
            LOCK(cs_smsgDB);
            delete it;
        }

        // -- shutdown thread waits 5 seconds, this should be less
        MilliSleep(1000); // milliseconds
    };

    printf("ThreadSecureMsgPow exited.\n");
};


std::string getTimeString(int64_t timestamp, char *buffer, size_t nBuffer)
{
    struct tm* dt;
    time_t t = timestamp;
    dt = localtime(&t);

    strftime(buffer, nBuffer, "%Y-%m-%d %H:%M:%S %z", dt); // %Z shows long strings on windows
    return std::string(buffer); // copies the null-terminated character sequence
};

std::string fsReadable(uint64_t nBytes)
{
    char buffer[128];
    if (nBytes >= 1024ll*1024ll*1024ll*1024ll)
        snprintf(buffer, sizeof(buffer), "%.2f TB", nBytes/1024.0/1024.0/1024.0/1024.0);
    else
    if (nBytes >= 1024*1024*1024)
        snprintf(buffer, sizeof(buffer), "%.2f GB", nBytes/1024.0/1024.0/1024.0);
    else
    if (nBytes >= 1024*1024)
        snprintf(buffer, sizeof(buffer), "%.2f MB", nBytes/1024.0/1024.0);
    else
    if (nBytes >= 1024)
        snprintf(buffer, sizeof(buffer), "%.2f KB", nBytes/1024.0);
    else
        snprintf(buffer, sizeof(buffer), "%" PRIu64" bytes", nBytes);
    return std::string(buffer);
};

int SecureMsgBuildBucketSet()
{
    /*
        Build the bucket set by scanning the files in the smsgStore dir.

        smsgBuckets should be empty
    */

    if (fDebugSmsg)
        printf("SecureMsgBuildBucketSet()\n");

    int64_t  now            = GetTime();
    uint32_t nFiles         = 0;
    uint32_t nMessages      = 0;

    fs::path pathSmsgDir = GetDataDir() / "smsgStore";
    fs::directory_iterator itend;


    if (!fs::exists(pathSmsgDir)
        || !fs::is_directory(pathSmsgDir))
    {
        printf("Message store directory does not exist.\n");
        return 0; // not an error
    }


    for (fs::directory_iterator itd(pathSmsgDir) ; itd != itend ; ++itd)
    {
        if (!fs::is_regular_file(itd->status()))
            continue;

        std::string fileType = (*itd).path().extension().string();

        if (fileType.compare(".dat") != 0)
            continue;

        std::string fileName = (*itd).path().filename().string();


        if (fDebugSmsg)
            printf("Processing file: %s.\n", fileName.c_str());

        nFiles++;

        // time_noFile.dat
        size_t sep = fileName.find_first_of("_");
        if (sep == std::string::npos)
            continue;

        size_t ext = fileName.rfind(".dat");
        if (ext == std::string::npos || ext <= sep + 1)
            continue;

        std::string stime = fileName.substr(0, sep);
        std::string sFileId = fileName.substr(sep + 1, ext - (sep + 1));

        if (boost::algorithm::ends_with(sFileId, "_wl"))
            continue;

        unsigned int fileId = 1;
        try {
            fileId = boost::lexical_cast<unsigned int>(sFileId);
        } catch (const boost::bad_lexical_cast&)
        {
            continue;
        }

        int64_t fileTime = boost::lexical_cast<int64_t>(stime);

        if (fileTime < now - SMSG_RETENTION)
        {
            printf("Dropping file %s, expired.\n", fileName.c_str());
            try {
                fs::remove((*itd).path());
            } catch (const fs::filesystem_error& ex)
            {
                printf("Error removing bucket file %s, %s.\n", fileName.c_str(), ex.what());
            };
            continue;
        };

        if (boost::algorithm::ends_with(fileName, "_wl.dat"))
        {
            if (fDebugSmsg)
                printf("Skipping wallet locked file: %s.\n", fileName.c_str());
            continue;
        };


        SecureMessage smsg;
        std::set<SecMsgToken>& tokenSet = smsgBuckets[fileTime].setTokens;

        {
            LOCK(cs_smsg);
            FILE *fp;

            if (!(fp = fopen((*itd).path().string().c_str(), "rb")))
            {
                printf("Error opening file: %s\n", strerror(errno));
                continue;
            };

            for (;;)
            {
                long int ofs = ftell(fp);
                SecMsgToken token;
                token.offset = ofs;
                token.fileId = fileId;
                errno = 0;
                if (fread(smsg.Header(), sizeof(unsigned char), SMSG_HDR_LEN, fp) != (size_t)SMSG_HDR_LEN)
                {
                    if (errno != 0)
                    {
                        printf("fread header failed: %s\n", strerror(errno));
                    } else
                    {
                        //printf("End of file.\n");
                    };
                    break;
                };
                token.timestamp = smsg.GetTimestamp();

                if (smsg.nPayload < 8)
                {
                    printf("SecureMsgBuildBucketSet() - nPayload %u too small, file may be corrupted\n", smsg.nPayload);
                    break;
                }

                if (smsg.nPayload > SecureMsgPayloadCap(smsg.Header()))
                {
                    printf("SecureMsgBuildBucketSet() - nPayload %u too large, file may be corrupted\n", smsg.nPayload);
                    break;
                }
                token.fV2 = SecureMsgIsV2(smsg.Header()) ? 1 : 0;

                if (fread(token.sample, sizeof(unsigned char), 8, fp) != 8)
                {
                    printf("fread data failed: %s\n", strerror(errno));
                    break;
                };

                if (fseek(fp, smsg.nPayload-8, SEEK_CUR) != 0)
                {
                    printf("fseek, strerror: %s.\n", strerror(errno));
                    break;
                };

                if (token.fV2 && !fNyxV2)
                    continue;
                smsgBuckets[fileTime].insertToken(token);
            };

            fclose(fp);
        };
        smsgBuckets[fileTime].hashBucket();

        nMessages += tokenSet.size();

        if (fDebugSmsg)
            printf("Bucket %" PRId64" contains %" PRIszu" messages.\n", fileTime, tokenSet.size());
    };

    printf("Processed %u files, loaded %" PRIszu" buckets containing %u messages.\n", nFiles, smsgBuckets.size(), nMessages);

    return 0;
};

int SecureMsgAddWalletAddresses()
{
    if (fDebugSmsg)
        printf("SecureMsgAddWalletAddresses()\n");

    uint32_t nAdded = 0;
    BOOST_FOREACH(const PAIRTYPE(CTxDestination, std::string)& entry, pwalletMain->mapAddressBook)
    {
        if (!IsMine(*pwalletMain, entry.first))
            continue;

        CBitcoinAddress coinAddress(entry.first);
        if (!coinAddress.IsValid())
            continue;

        std::string address;
        std::string strPublicKey;
        address = coinAddress.ToString();


        bool fExists        = 0;
        for (std::vector<SecMsgAddress>::iterator it = smsgAddresses.begin(); it != smsgAddresses.end(); ++it)
        {
            if (address != it->sAddress)
                continue;
            fExists = 1;
            break;
        };

        if (fExists)
            continue;

        bool recvEnabled    = smsgOptions.fNewAddressRecv;
        bool recvAnon       = smsgOptions.fNewAddressAnon;

        smsgAddresses.push_back(SecMsgAddress(address, recvEnabled, recvAnon));
        nAdded++;
    };

    if (fDebugSmsg)
        printf("Added %u addresses to whitelist.\n", nAdded);

    return 0;
};


int SecureMsgReadIni()
{
    if (!fSecMsgEnabled)
        return false;

    if (fDebugSmsg)
        printf("SecureMsgReadIni()\n");

    fs::path fullpath = GetDataDir() / "smsg.ini";


    FILE *fp;
    errno = 0;
    if (!(fp = fopen(fullpath.string().c_str(), "r")))
    {
        printf("Error opening file: %s\n", strerror(errno));
        return 1;
    };

    char cLine[512];
    char *pName, *pValue;

    char cAddress[64];
    int addrRecv, addrRecvAnon;

    while (fgets(cLine, 512, fp))
    {
        cLine[strcspn(cLine, "\n")] = '\0';
        cLine[strcspn(cLine, "\r")] = '\0';
        cLine[511] = '\0'; // for safety

        // -- check that line contains a name value pair and is not a comment, or section header
        if (cLine[0] == '#' || cLine[0] == '[' || strcspn(cLine, "=") < 1)
            continue;

        if (!(pName = strtok(cLine, "="))
            || !(pValue = strtok(NULL, "=")))
            continue;

        if (strcmp(pName, "newAddressRecv") == 0)
        {
            smsgOptions.fNewAddressRecv = (strcmp(pValue, "true") == 0) ? true : false;
        } else
        if (strcmp(pName, "newAddressAnon") == 0)
        {
            smsgOptions.fNewAddressAnon = (strcmp(pValue, "true") == 0) ? true : false;
        } else
        if (strcmp(pName, "key") == 0)
        {
            // cAddress is 64 bytes; reserve one byte for sscanf's terminating NUL.
            int rv = sscanf(pValue, "%63[^|]|%d|%d", cAddress, &addrRecv, &addrRecvAnon);
            if (rv == 3)
            {
                smsgAddresses.push_back(SecMsgAddress(std::string(cAddress), addrRecv, addrRecvAnon));
            } else
            {
                printf("Could not parse key line %s, rv %d.\n", pValue, rv);
            }
        } else
        {
            printf("Unknown setting name: '%s'.", pName);
        };
    };

    printf("Loaded %" PRIszu" addresses.\n", smsgAddresses.size());

    fclose(fp);

    return 0;
};

int SecureMsgWriteIni()
{
    if (!fSecMsgEnabled)
        return false;

    if (fDebugSmsg)
        printf("SecureMsgWriteIni()\n");

    fs::path fullpath = GetDataDir() / "smsg.ini~";

    FILE *fp;
    errno = 0;
    if (!(fp = fopen(fullpath.string().c_str(), "w")))
    {
        printf("Error opening file: %s\n", strerror(errno));
        return 1;
    };

    if (fwrite("[Options]\n", sizeof(char), 10, fp) != 10)
    {
        printf("fwrite error: %s\n", strerror(errno));
        fclose(fp);
        return false;
    };

    if (fprintf(fp, "newAddressRecv=%s\n", smsgOptions.fNewAddressRecv ? "true" : "false") < 0
        || fprintf(fp, "newAddressAnon=%s\n", smsgOptions.fNewAddressAnon ? "true" : "false") < 0)
    {
        printf("fprintf error: %s\n", strerror(errno));
        fclose(fp);
        return false;
    }

    if (fwrite("\n[Keys]\n", sizeof(char), 8, fp) != 8)
    {
        printf("fwrite error: %s\n", strerror(errno));
        fclose(fp);
        return false;
    };
    for (std::vector<SecMsgAddress>::iterator it = smsgAddresses.begin(); it != smsgAddresses.end(); ++it)
    {
        errno = 0;
        if (fprintf(fp, "key=%s|%d|%d\n", it->sAddress.c_str(), it->fReceiveEnabled, it->fReceiveAnon) < 0)
        {
            printf("fprintf error: %s\n", strerror(errno));
            continue;
        };
    };


    fclose(fp);


    try {
        fs::path finalpath = GetDataDir() / "smsg.ini";
        fs::rename(fullpath, finalpath);
    } catch (const fs::filesystem_error& ex)
    {
        printf("Error renaming file %s, %s.\n", fullpath.string().c_str(), ex.what());
    };
    return 0;
};


/** called from AppInit2() in init.cpp */
bool SecureMsgStart(bool fDontStart, bool fScanChain)
{
    if (fDontStart)
    {
        printf("Secure messaging not started.\n");
        return false;
    };

    printf("Secure messaging starting.\n");

    fSecMsgEnabled = true;

    if (SecureMsgReadIni() != 0)
        printf("Failed to read smsg.ini\n");

    if (smsgAddresses.size() < 1)
    {
        printf("No address keys loaded.\n");
        if (SecureMsgAddWalletAddresses() != 0)
            printf("Failed to load addresses from wallet.\n");
    };

    if (fScanChain)
    {
        SecureMsgScanBlockChain();
    };

    SecureMsgV2Init();

    if (SecureMsgBuildBucketSet() != 0)
    {
        printf("SecureMsg could not load bucket sets, secure messaging disabled.\n");
        fSecMsgEnabled = false;
        return false;
    };

    // -- start threads
    if (!NewThread(ThreadSecureMsg, NULL)
        || !NewThread(ThreadSecureMsgPow, NULL))
    {
        printf("SecureMsg could not start threads, secure messaging disabled.\n");
        fSecMsgEnabled = false;
        return false;
    };

    return true;
};

/** called from Shutdown() in init.cpp */
bool SecureMsgShutdown()
{
    if (!fSecMsgEnabled)
        return false;

    printf("Stopping secure messaging.\n");


    if (SecureMsgWriteIni() != 0)
        printf("Failed to save smsg.ini\n");

    fSecMsgEnabled = false;

    if (!WaitForSmsgThreads(SMSG_THREAD_STOP_WAIT_MS))
        printf("SecureMsgShutdown: smsg threads did not stop in time.\n");

    if (smsgDB)
    {
        LOCK(cs_smsgDB);
        delete smsgDB;
        smsgDB = NULL;
    };

    // -- main program will wait 5 seconds for threads to terminate.

    return true;
};

bool SecureMsgEnable()
{
    // -- start secure messaging at runtime
    if (fSecMsgEnabled)
    {
        printf("SecureMsgEnable: secure messaging is already enabled.\n");
        return false;
    };

    {
        LOCK(cs_smsg);
        fSecMsgEnabled = true;

        smsgAddresses.clear(); // should be empty already
        if (SecureMsgReadIni() != 0)
            printf("Failed to read smsg.ini\n");

        if (smsgAddresses.size() < 1)
        {
            printf("No address keys loaded.\n");
            if (SecureMsgAddWalletAddresses() != 0)
                printf("Failed to load addresses from wallet.\n");
        };

        smsgBuckets.clear(); // should be empty already

        if (SecureMsgBuildBucketSet() != 0)
        {
            printf("SecureMsgEnable: could not load bucket sets, secure messaging disabled.\n");
            fSecMsgEnabled = false;
            return false;
        };

    }; // LOCK(cs_smsg);

    // -- start threads
    if (!NewThread(ThreadSecureMsg, NULL)
        || !NewThread(ThreadSecureMsgPow, NULL))
    {
        printf("SecureMsgEnable could not start threads, secure messaging disabled.\n");
        fSecMsgEnabled = false;
        return false;
    };

    // -- ping each peer, don't know which have messaging enabled
    {
        LOCK(cs_vNodes);
        BOOST_FOREACH(CNode* pnode, vNodes)
        {
            pnode->PushMessage("smsgPing");
            pnode->PushMessage("smsgPong"); // Send pong as have missed initial ping sent by peer when it connected
        };
    }

    printf("Secure messaging enabled.\n");
    return true;
};

bool SecureMsgDisable()
{
    // -- stop secure messaging at runtime
    if (!fSecMsgEnabled)
    {
        printf("SecureMsgDisable: secure messaging is already disabled.\n");
        return false;
    };

    {
        LOCK(cs_smsg);
        fSecMsgEnabled = false;

        // -- clear smsgBuckets
        std::map<int64_t, SecMsgBucket>::iterator it;
        it = smsgBuckets.begin();
        for (it = smsgBuckets.begin(); it != smsgBuckets.end(); ++it)
        {
            it->second.clearTokens();
        };
        smsgBuckets.clear();

        if (SecureMsgWriteIni() != 0)
            printf("Failed to save smsg.ini\n");

        smsgAddresses.clear();

    }; // LOCK(cs_smsg);

    // -- tell each smsg enabled peer that this node is disabling
    {
        LOCK(cs_vNodes);
        BOOST_FOREACH(CNode* pnode, vNodes)
        {
            if (!pnode->smsgData.fEnabled)
                continue;

            pnode->PushMessage("smsgDisabled");
            pnode->smsgData.fEnabled = false;
        };
    }

    if (!WaitForSmsgThreads(SMSG_THREAD_STOP_WAIT_MS))
        printf("SecureMsgDisable: timed out waiting for threads to stop.\n");

    if (smsgDB)
    {
        LOCK(cs_smsgDB);
        delete smsgDB;
        smsgDB = NULL;
    };


    printf("Secure messaging disabled.\n");
    return true;
};


bool SecureMsgReceiveData(CNode* pfrom, std::string strCommand, CDataStream& vRecv)
{
    /*
        Called from ProcessMessage
        Runs in ThreadMessageHandler2
    */

    if (fDebugSmsg)
        printf("SecureMsgReceiveData() %s %s.\n", pfrom->addrName.c_str(), strCommand.c_str());

    {
        // break up?
        LOCK(cs_smsg);

        if (strCommand == "smsgInv")
        {
            std::vector<unsigned char> vchData;
            vRecv >> vchData;

            if (vchData.size() < 4 || vchData.size() > 8192)
            {
                pfrom->Misbehaving(1, "smsgInv invalid size");
                return false; // invalid smsgInv size (min 4, max 8KB)
            };

            int64_t now = GetTime();

            if (now < pfrom->smsgData.ignoreUntil)
            {
                if (fDebugSmsg)
                    printf("Node is ignoring peer %u until %" PRId64".\n", pfrom->smsgData.nPeerId, pfrom->smsgData.ignoreUntil);
                return false;
            };

            const bool fPeerV2      = SecureMsgPeerV2(pfrom);
            uint32_t nBuckets       = smsgBuckets.size();
            uint32_t nLocked        = 0;    // no. of locked buckets on this node
            uint32_t nInvBuckets;           // no. of bucket headers sent by peer in smsgInv
            memcpy(&nInvBuckets, &vchData[0], 4);
            if (fDebugSmsg)
                printf("Remote node sent %d bucket headers, this has %d.\n", nInvBuckets, nBuckets);


            // -- Check no of buckets:
            if (nInvBuckets > (SMSG_RETENTION / SMSG_BUCKET_LEN) + 1) // +1 for some leeway
            {
                printf("Peer sent more bucket headers than possible %u, %u.\n", nInvBuckets, (SMSG_RETENTION / SMSG_BUCKET_LEN));
                pfrom->Misbehaving(1, "smsgInv too many bucket headers");
                return false;
            };

            if (vchData.size() < 4 + nInvBuckets*16)
            {
                printf("Remote node did not send enough data.\n");
                pfrom->Misbehaving(1, "smsgInv truncated bucket headers");
                return false;
            };

            std::vector<unsigned char> vchDataOut;
            vchDataOut.reserve(4 + 8 * nInvBuckets); // reserve max possible size
            vchDataOut.resize(4);
            uint32_t nShowBuckets = 0;


            unsigned char *p = &vchData[4];
            for (uint32_t i = 0; i < nInvBuckets; ++i)
            {
                int64_t time;
                uint32_t ncontent, hash;
                memcpy(&time, p, 8);
                memcpy(&ncontent, p+8, 4);
                memcpy(&hash, p+12, 4);

                p += 16;

                // Check time valid:
                if (time < now - SMSG_RETENTION)
                {
                    if (fDebugSmsg)
                        printf("Not interested in peer bucket %" PRId64", has expired.\n", time);

                    if (time < now - SMSG_RETENTION - SMSG_TIME_LEEWAY)
                        pfrom->Misbehaving(1, "smsgInv expired bucket beyond leeway");
                    continue;
                };
                if (time > now + SMSG_TIME_LEEWAY)
                {
                    if (fDebugSmsg)
                        printf("Not interested in peer bucket %" PRId64", in the future.\n", time);
                    pfrom->Misbehaving(1, "smsgInv future bucket time");
                    continue;
                };

                if (ncontent < 1)
                {
                    if (fDebugSmsg)
                        printf("Peer sent empty bucket, ignore %" PRId64" %u %u.\n", time, ncontent, hash);
                    continue;
                };

                if (time % SMSG_BUCKET_LEN != 0)
                {
                    pfrom->Misbehaving(1, "smsgInv unaligned bucket time");
                    continue;
                };

                // Lookup only: a peer's inv must not create bucket entries.
                std::map<int64_t, SecMsgBucket>::iterator itb = smsgBuckets.find(time);
                const SecMsgBucket* pBkt = itb == smsgBuckets.end() ? NULL : &itb->second;

                if (fDebugSmsg)
                {
                    printf("peer bucket %" PRId64" %u %u.\n", time, ncontent, hash);
                    printf("this bucket %" PRId64" %u %u.\n", time, pBkt ? pBkt->getTokenCount() : 0, pBkt ? pBkt->hash : 0);
                };

                if (pBkt && pBkt->nLockCount > 0)
                {
                    if (fDebugSmsg)
                        printf("Bucket is locked %u, waiting for peer %u to send data.\n", pBkt->nLockCount, pBkt->nLockPeerId);
                    nLocked++;
                    continue;
                };

                // -- if this node has more than the peer node, peer node will pull from this
                //    if then peer node has more this node will pull fom peer
                // Use getTokenCount() to work with compacted buckets
                uint32_t nThisCount = !pBkt ? 0 : fPeerV2 ? pBkt->getCmpCount() : pBkt->getTokenCount(true);
                uint32_t nThisHash = !pBkt ? 0 : fPeerV2 ? pBkt->getCmpHash() : pBkt->hashV1;
                if (nThisCount < ncontent
                    || (nThisCount == ncontent
                        && nThisHash != hash)) // if same amount in buckets check hash
                {
                    if (fDebugSmsg)
                        printf("Requesting contents of bucket %" PRId64".\n", time);

                    uint32_t sz = vchDataOut.size();
                    vchDataOut.resize(sz + 8);
                    memcpy(&vchDataOut[sz], &time, 8);

                    nShowBuckets++;
                };
            };

            // TODO: should include hash?
            memcpy(&vchDataOut[0], &nShowBuckets, 4);
            if (vchDataOut.size() > 4)
            {
                pfrom->PushMessage("smsgShow", vchDataOut);
            } else
            if (nLocked < 1) // Don't report buckets as matched if any are locked
            {
                // -- peer has no buckets we want, don't send them again until something changes
                //    peer will still request buckets from this node if needed (< ncontent)
                vchDataOut.resize(8);
                memcpy(&vchDataOut[0], &now, 8);
                pfrom->PushMessage("smsgMatch", vchDataOut);
                if (fDebugSmsg)
                    printf("Sending smsgMatch, %" PRId64".\n", now);
            };

        } else
        if (strCommand == "smsgShow")
        {
            std::vector<unsigned char> vchData;
            vRecv >> vchData;

            if (vchData.size() < 4)
                return false;

            uint32_t nBuckets;
            memcpy(&nBuckets, &vchData[0], 4);

            if (nBuckets > (SMSG_RETENTION / SMSG_BUCKET_LEN) + 1)
                return false;

            if ((uint64_t)vchData.size() < 4 + (uint64_t)nBuckets * 8)
                return false;

            if (fDebugSmsg)
                printf("smsgShow: peer wants to see content of %u buckets.\n", nBuckets);

            std::map<int64_t, SecMsgBucket>::iterator itb;
            std::set<SecMsgToken>::iterator it;

            std::vector<unsigned char> vchDataOut;
            int64_t time;
            unsigned char* pIn = &vchData[4];
            for (uint32_t i = 0; i < nBuckets; ++i, pIn += 8)
            {
                memcpy(&time, pIn, 8);

                itb = smsgBuckets.find(time);
                if (itb == smsgBuckets.end())
                {
                    if (fDebugSmsg)
                        printf("Don't have bucket %" PRId64".\n", time);
                    continue;
                };

                // Expand compacted bucket if needed before accessing tokens
                (*itb).second.expand(time);

                std::set<SecMsgToken>& tokenSet = (*itb).second.setTokens;
                const bool fPeerV2 = SecureMsgPeerV2(pfrom);
                const size_t nShow = (*itb).second.getTokenCount(!fPeerV2);

                try {
                    vchDataOut.resize(8 + 16 * nShow);
                } catch (std::exception& e) {
                    printf("vchDataOut.resize %" PRIszu" threw: %s.\n", 8 + 16 * nShow, e.what());
                    continue;
                };
                memcpy(&vchDataOut[0], &time, 8);

                unsigned char* p = &vchDataOut[8];
                for (it = tokenSet.begin(); it != tokenSet.end(); ++it)
                {
                    if (it->fV2 && !fPeerV2)
                        continue;
                    memcpy(p, &it->timestamp, 8);
                    memcpy(p+8, &it->sample, 8);

                    p += 16;
                };
                pfrom->PushMessage("smsgHave", vchDataOut);
            };


        } else
        if (strCommand == "smsgHave")
        {
            // -- peer has these messages in bucket
            std::vector<unsigned char> vchData;
            vRecv >> vchData;

            if (vchData.size() < 8)
                return false;

            int64_t now = GetTime();
            if (now < pfrom->smsgData.ignoreUntil)
                return false;

            int n = (vchData.size() - 8) / 16;

            int64_t time;
            memcpy(&time, &vchData[0], 8);

            // -- Check time valid:
            if (time < now - SMSG_RETENTION)
            {
                if (fDebugSmsg)
                    printf("Not interested in peer bucket %" PRId64", has expired.\n", time);
                return false;
            };
            if (time > now + SMSG_TIME_LEEWAY)
            {
                if (fDebugSmsg)
                    printf("Not interested in peer bucket %" PRId64", in the future.\n", time);
                pfrom->Misbehaving(1, "smsgShow future bucket time");
                return false;
            };
            if (time % SMSG_BUCKET_LEN != 0)
            {
                pfrom->Misbehaving(1, "smsgHave unaligned bucket time");
                return false;
            };

            std::map<int64_t, SecMsgBucket>::iterator itb = smsgBuckets.find(time);
            if (itb != smsgBuckets.end() && itb->second.nLockCount > 0)
            {
                if (fDebugSmsg)
                    printf("Bucket %" PRId64" lock count %u, waiting for message data from peer %u.\n", time, itb->second.nLockCount, itb->second.nLockPeerId);
                return false;
            };

            if (SecureMsgPeerLockCount(pfrom->smsgData.nPeerId) >= SMSG_MAX_PEER_LOCKS)
                return false;

            if (fDebugSmsg)
                printf("Sifting through bucket %" PRId64".\n", time);

            SecMsgBucket* pBkt = itb == smsgBuckets.end() ? NULL : &itb->second;
            // Expand compacted bucket if needed before accessing tokens
            if (pBkt)
                pBkt->expand(time);

            std::vector<unsigned char> vchDataOut;
            vchDataOut.resize(8);
            memcpy(&vchDataOut[0], &vchData[0], 8);

            SecMsgToken token;
            unsigned char* p = &vchData[8];

            for (int i = 0; i < n; ++i)
            {
                memcpy(&token.timestamp, p, 8);
                memcpy(&token.sample, p+8, 8);

                if (!pBkt || (!pBkt->setTokens.count(token) && !pBkt->setRefused.count(token)))
                {
                    int nd = vchDataOut.size();
                    try {
                        vchDataOut.resize(nd + 16);
                    } catch (std::exception& e) {
                        printf("vchDataOut.resize %d threw: %s.\n", nd + 16, e.what());
                        p += 16;
                        continue;
                    };

                    memcpy(&vchDataOut[nd], p, 16);
                };

                p += 16;
            };

            if (vchDataOut.size() > 8)
            {
                if (fDebugSmsg)
                {
                    printf("Asking peer for  %" PRIszu" messages.\n", (vchDataOut.size() - 8) / 16);
                    printf("Locking bucket %" PRId64" for peer %u.\n", time, pfrom->smsgData.nPeerId);
                };
                SecMsgBucket& bkt = smsgBuckets[time];
                bkt.nLockCount   = 3; // lock this bucket for at most 3 * SMSG_THREAD_DELAY seconds, unset when peer sends smsgMsg
                bkt.nLockPeerId  = pfrom->smsgData.nPeerId;
                pfrom->PushMessage("smsgWant", vchDataOut);
            };
        } else
        if (strCommand == "smsgWant")
        {
            std::vector<unsigned char> vchData;
            vRecv >> vchData;

            if (vchData.size() < 8)
                return false;

            std::vector<unsigned char> vchOne;
            std::vector<unsigned char> vchBunch;

            vchBunch.resize(4+8); // nmessages + bucketTime

            int n = (vchData.size() - 8) / 16;

            int64_t time;
            uint32_t nBunch = 0;
            memcpy(&time, &vchData[0], 8);

            std::map<int64_t, SecMsgBucket>::iterator itb;
            itb = smsgBuckets.find(time);
            if (itb == smsgBuckets.end())
            {
                if (fDebugSmsg)
                    printf("Don't have bucket %" PRId64".\n", time);
                return false;
            };

            // Expand compacted bucket if needed before accessing tokens
            itb->second.expand(time);

            std::set<SecMsgToken>& tokenSet = itb->second.setTokens;
            std::set<SecMsgToken>::iterator it;
            SecMsgToken token;
            unsigned char* p = &vchData[8];
            for (int i = 0; i < n; ++i)
            {
                memcpy(&token.timestamp, p, 8);
                memcpy(&token.sample, p+8, 8);

                it = tokenSet.find(token);
                if (it == tokenSet.end() || (it->fV2 && !SecureMsgPeerV2(pfrom)))
                {
                    if (fDebugSmsg)
                        printf("Don't have wanted message %" PRId64".\n", token.timestamp);
                } else
                {
                    //printf("Have message at %" PRId64".\n", it->offset); // DEBUG
                    token.offset = it->offset;
                    token.fileId = it->fileId;
                    //printf("winb before SecureMsgRetrieve %" PRId64".\n", token.timestamp);

                    // -- place in vchOne so if SecureMsgRetrieve fails it won't corrupt vchBunch
                    if (SecureMsgRetrieve(token, vchOne) == 0)
                    {
                        nBunch++;
                        vchBunch.insert(vchBunch.end(), vchOne.begin(), vchOne.end()); // append
                    } else
                    {
                        printf("SecureMsgRetrieve failed %" PRId64".\n", token.timestamp);
                    };

                    if (nBunch >= 500
                        || vchBunch.size() >= 96000)
                    {
                        if (fDebugSmsg)
                            printf("Break bunch %u, %" PRIszu".\n", nBunch, vchBunch.size());
                        break; // end here, peer will send more want messages if needed.
                    };
                };
                p += 16;
            };

            if (nBunch > 0)
            {
                if (fDebugSmsg)
                    printf("Sending block of %u messages for bucket %" PRId64".\n", nBunch, time);

                memcpy(&vchBunch[0], &nBunch, 4);
                memcpy(&vchBunch[4], &time, 8);
                pfrom->PushMessage("smsgMsg", vchBunch);
            };
        } else
        if (strCommand == "smsgMsg")
        {
            std::vector<unsigned char> vchData;
            vRecv >> vchData;

            if (fDebugSmsg)
                printf("smsgMsg vchData.size() %" PRIszu".\n", vchData.size());

            if (GetTime() < pfrom->smsgData.ignoreUntil)
                return false;

            SecureMsgReceive(pfrom, vchData);
        } else
        if (strCommand == "smsgStem")
        {
            // Dandelion++ stem message: single PoW'd message (header + payload)
            std::vector<unsigned char> vchData;
            vRecv >> vchData;

            if (fDebugSmsg)
                printf("smsgStem received from %s, size %" PRIszu"\n",
                       pfrom->addrName.c_str(), vchData.size());

            SecureMsgHandleStem(pfrom, vchData);
        } else
        if (strCommand == "smsgMatch")
        {
            std::vector<unsigned char> vchData;
            vRecv >> vchData;


            if (vchData.size() < 8)
            {
                printf("smsgMatch, not enough data %" PRIszu".\n", vchData.size());
                pfrom->Misbehaving(1, "smsgMatch truncated payload");
                return false;
            };

            int64_t time;
            memcpy(&time, &vchData[0], 8);

            int64_t now = GetTime();
            if (time > now + SMSG_TIME_LEEWAY)
            {
                printf("Warning: Peer buckets matched in the future: %" PRId64".\nEither this node or the peer node has the incorrect time set.\n", time);
                if (fDebugSmsg)
                    printf("Peer match time set to now.\n");
                time = now;
            };

            pfrom->smsgData.lastMatched = time;

            if (fDebugSmsg)
                printf("Peer buckets matched at %" PRId64".\n", time);

        } else
        if (strCommand == "smsgPing")
        {
            // -- smsgPing is the initial message, send reply
            pfrom->PushMessage("smsgPong");
        } else
        if (strCommand == "smsgPong")
        {
            if (fDebugSmsg)
                printf("Peer replied, secure messaging enabled.\n");

            pfrom->smsgData.fEnabled = true;
        } else
        if (strCommand == "smsgDisabled")
        {
            // -- peer has disabled secure messaging.

            pfrom->smsgData.fEnabled = false;

            if (fDebugSmsg)
                printf("Peer %u has disabled secure messaging.\n", pfrom->smsgData.nPeerId);

        } else
        if (strCommand == "smsgIgnore")
        {
            // -- peer is reporting that it will ignore this node until time.
            //    Ignore peer too
            std::vector<unsigned char> vchData;
            vRecv >> vchData;

            if (vchData.size() < 8)
            {
                printf("smsgIgnore, not enough data %" PRIszu".\n", vchData.size());
                pfrom->Misbehaving(1, "smsgIgnore truncated payload");
                return false;
            };

            int64_t time;
            memcpy(&time, &vchData[0], 8);

            // Extends only: a peer must not clear this node's ignore of it.
            if (time > pfrom->smsgData.ignoreUntil)
                pfrom->smsgData.ignoreUntil = time;

            if (fDebugSmsg)
                printf("Peer %u is ignoring this node until %" PRId64", ignore peer too.\n", pfrom->smsgData.nPeerId, time);
        } else
        if (strCommand == "smsgV2")
        {
            if (fNyxV2 && pfrom->nVersion >= NYX_V2_PROTO && !pfrom->smsgData.fV2)
            {
                pfrom->smsgData.fV2 = true;
                pfrom->smsgData.lastMatched = 0;
            }
        } else
        if (strCommand == "smsgPoGet")
        {
            if (SecureMsgPeerV2(pfrom))
            {
                std::vector<unsigned char> vchData;
                vRecv >> vchData;
                SecureMsgV2HandlePoGet(pfrom, vchData);
            }
        } else
        if (strCommand == "smsgPo")
        {
            if (SecureMsgPeerV2(pfrom))
            {
                std::vector<unsigned char> vchData;
                vRecv >> vchData;
                SecureMsgV2HandlePo(pfrom, vchData);
            }
        } else
        if (strCommand == "smsgTyping")
        {
            // Accepted and ignored: nothing here sends one, but older peers do. Never
            // surfaced to the UI, since the from-address is peer-controlled.
            if (fDebugSmsg)
                printf("Ignoring smsgTyping from peer %u.\n", pfrom->smsgData.nPeerId);
        } else
        {
            // Unknown message
        };

    }; //  LOCK(cs_smsg);

    return true;
};

std::string SecureMsgPlaintext(const MessageData& msg)
{
    if (msg.vchMessage.empty())
        return std::string();
    return std::string((const char*)&msg.vchMessage[0], msg.vchMessage.size() - 1);
}

void SecureMsgCollectEmbedRemovals(std::vector<std::pair<std::string, std::string> >& out)
{
    out.clear();
    LOCK(cs_smsgDB);
    SecMsgDB db;
    if (!db.Open("cr+"))
        return;
    static const char* prefixes[2] = {"im", "nm"};
    for (int k = 0; k < 2; k++)
    {
        std::string sPrefix(prefixes[k]);
        unsigned char chKey[18];
        SecMsgStored smsgStored;
        leveldb::Iterator* it = db.pdb->NewIterator(leveldb::ReadOptions());
        while (db.NextSmesg(it, sPrefix, chKey, smsgStored))
        {
            unsigned char* pHeader = NULL;
            unsigned char* pPayload = NULL;
            uint32_t nPayload = 0;
            MessageData msg;
            std::string addr = k == 0 ? smsgStored.sAddrTo : smsgStored.sAddrOutbox;
            if (!SecureMsgSplitStored(smsgStored.vchMessage, pHeader, pPayload, nPayload)
                || SecureMsgDecrypt(false, addr, pHeader, pPayload, nPayload, msg) != 0
                || msg.sFromAddress == "anon")
                continue;
            std::string text, ext, id;
            NyxSplitPlain(SecureMsgPlaintext(msg), text, ext);
            if (NyxDecodeRemoval(ext, id))
                out.push_back(std::make_pair(msg.sFromAddress, id));
        }
        delete it;
    }
}

void SecureMsgCollectSentTo(std::set<std::string>& out)
{
    out.clear();
    LOCK(cs_smsgDB);
    SecMsgDB db;
    if (!db.Open("cr+"))
        return;
    std::string sPrefix("nm");
    unsigned char chKey[18];
    SecMsgStored smsgStored;
    leveldb::Iterator* it = db.pdb->NewIterator(leveldb::ReadOptions());
    while (db.NextSmesg(it, sPrefix, chKey, smsgStored))
        out.insert(smsgStored.sAddrTo);
    delete it;
}

void SecureMsgCollectAddressBook(std::set<std::string>& out)
{
    out.clear();
    if (!pwalletMain)
        return;
    LOCK(pwalletMain->cs_wallet);
    for (const auto& pair : pwalletMain->mapAddressBook)
        out.insert(CBitcoinAddress(pair.first).ToString());
}

int SecureMsgSenderState(const std::string& from, const std::set<std::string>& sentTo,
                         const std::set<std::string>& book)
{
    return NyxClassifySender(from, sentTo.count(from) != 0, book.count(from) != 0,
                             NyxIsAccepted(from), NyxIsBlocked(from));
}

int SecureMsgDiscardFrom(const std::string& addr)
{
    int n = 0;
    LOCK(cs_smsgDB);
    SecMsgDB db;
    if (!db.Open("cr+"))
        return 0;
    std::vector<std::vector<unsigned char> > vErase;
    std::string sPrefix("im");
    unsigned char chKey[18];
    SecMsgStored smsgStored;
    leveldb::Iterator* it = db.pdb->NewIterator(leveldb::ReadOptions());
    while (db.NextSmesg(it, sPrefix, chKey, smsgStored))
    {
        unsigned char* pHeader = NULL;
        unsigned char* pPayload = NULL;
        uint32_t nPayload = 0;
        MessageData msg;
        if (SecureMsgSplitStored(smsgStored.vchMessage, pHeader, pPayload, nPayload)
            && SecureMsgDecrypt(false, smsgStored.sAddrTo, pHeader, pPayload, nPayload, msg) == 0
            && msg.sFromAddress == addr)
            vErase.push_back(std::vector<unsigned char>(chKey, chKey + 18));
    }
    delete it;
    for (size_t i = 0; i < vErase.size(); i++)
        if (db.EraseSmesg(&vErase[i][0]))
            n++;
    return n;
}

int SecureMsgRemoveEmbed(const std::string& id, std::string& sError)
{
    if (!NyxIsHexId(id))
    {
        sError = "Invalid embed id.";
        return 1;
    }
    std::string from, to;
    {
        LOCK(cs_smsgDB);
        SecMsgDB db;
        if (!db.Open("cr+"))
        {
            sError = "Could not open DB.";
            return 1;
        }
        std::string sPrefix("nm");
        unsigned char chKey[18];
        SecMsgStored smsgStored;
        leveldb::Iterator* it = db.pdb->NewIterator(leveldb::ReadOptions());
        while (from.empty() && db.NextSmesg(it, sPrefix, chKey, smsgStored))
        {
            unsigned char* pHeader = NULL;
            unsigned char* pPayload = NULL;
            uint32_t nPayload = 0;
            MessageData msg;
            if (!SecureMsgSplitStored(smsgStored.vchMessage, pHeader, pPayload, nPayload)
                || SecureMsgDecrypt(false, smsgStored.sAddrOutbox, pHeader, pPayload, nPayload, msg) != 0
                || msg.sFromAddress == "anon")
                continue;
            std::string text, ext;
            NyxEmbed e;
            NyxSplitPlain(SecureMsgPlaintext(msg), text, ext);
            if (NyxDecodeEmbed(ext, e) && e.id == id)
            {
                from = msg.sFromAddress;
                to = smsgStored.sAddrTo;
            }
        }
        delete it;
    }
    if (from.empty())
    {
        sError = "No sent message carries that embed id.";
        return 1;
    }
    std::string plain = NyxRemovalPlain(id);
    return SecureMsgSend(from, to, plain, sError);
}

// Visit every inbox and outbox message that decrypts. fn returns false to stop.
static void NyxForEachStored(const std::function<bool(bool fMine, const unsigned char* chKey, const SecMsgStored&, const MessageData&)>& fn)
{
    LOCK(cs_smsgDB);
    SecMsgDB db;
    if (!db.Open("cr+"))
        return;
    static const char* prefixes[2] = {"im", "nm"};
    for (int k = 0; k < 2; k++)
    {
        std::string sPrefix(prefixes[k]);
        unsigned char chKey[18];
        SecMsgStored smsgStored;
        leveldb::Iterator* it = db.pdb->NewIterator(leveldb::ReadOptions());
        bool fStop = false;
        while (!fStop && db.NextSmesg(it, sPrefix, chKey, smsgStored))
        {
            unsigned char* pHeader = NULL;
            unsigned char* pPayload = NULL;
            uint32_t nPayload = 0;
            MessageData msg;
            std::string addr = k == 0 ? smsgStored.sAddrTo : smsgStored.sAddrOutbox;
            if (!SecureMsgSplitStored(smsgStored.vchMessage, pHeader, pPayload, nPayload)
                || SecureMsgDecrypt(false, addr, pHeader, pPayload, nPayload, msg) != 0)
                continue;
            fStop = !fn(k == 1, chKey, smsgStored, msg);
        }
        delete it;
        if (fStop)
            return;
    }
}

void SecureMsgCollectConversation(const std::string& counterpart, std::vector<NyxThreadMsg>& out,
                                  std::vector<bool>& mine)
{
    std::vector<std::pair<NyxThreadMsg, bool> > v;
    NyxForEachStored([&](bool fMine, const unsigned char*, const SecMsgStored& st, const MessageData& msg) {
        if ((fMine ? st.sAddrTo : msg.sFromAddress) != counterpart)
            return true;
        NyxThreadMsg m;
        std::string full = SecureMsgPlaintext(msg);
        m.sender = msg.sFromAddress;
        m.ts = msg.timestamp;
        m.mid = NyxMessageId(m.sender, m.ts, full);
        NyxSplitPlain(full, m.text, m.ext);
        if (!m.ext.empty() && msg.sFromAddress != "anon" && NyxParseRecords(m.ext).fGroup)
            return true;
        v.push_back(std::make_pair(m, fMine));
        return true;
    });
    std::stable_sort(v.begin(), v.end(), [](const std::pair<NyxThreadMsg, bool>& a, const std::pair<NyxThreadMsg, bool>& b) {
        return a.first.ts < b.first.ts;
    });
    out.clear();
    mine.clear();
    for (const auto& p : v)
    {
        out.push_back(p.first);
        mine.push_back(p.second);
    }
}

bool SecureMsgFindByMid(const std::string& mid, NyxStoredRef& ref)
{
    if (!NyxIsHexId(mid))
        return false;
    bool fFound = false;
    int maxSeq = 0;
    NyxForEachStored([&](bool fMine, const unsigned char*, const SecMsgStored& st, const MessageData& msg) {
        std::string full = SecureMsgPlaintext(msg), text, ext;
        NyxSplitPlain(full, text, ext);
        if (fMine)
        {
            NyxRecords r = NyxParseRecords(ext);
            if (r.fEdit && r.edit.mid == mid)
                maxSeq = std::max(maxSeq, r.edit.seq);
        }
        if (!fFound && NyxMessageId(msg.sFromAddress, msg.timestamp, full) == mid)
        {
            fFound = true;
            ref.sender = msg.sFromAddress;
            ref.counterpart = fMine ? st.sAddrTo : msg.sFromAddress;
            ref.myAddr = fMine ? msg.sFromAddress : st.sAddrTo;
            ref.text = text;
            ref.timestamp = msg.timestamp;
            ref.fMine = fMine;
            if (msg.sFromAddress != "anon")
            {
                NyxRecords r = NyxParseRecords(ext);
                if (r.fGroup)
                {
                    ref.gid = r.group.gid;
                    ref.text = NyxStripGroupFallback(text);
                }
            }
        }
        return true;
    });
    ref.maxEditSeq = maxSeq;
    return fFound;
}

int SecureMsgWipeMid(const std::string& signer, const std::string& mid)
{
    if (signer.empty() || signer == "anon" || !NyxIsHexId(mid))
        return 0;
    std::vector<std::vector<unsigned char> > vErase;
    NyxForEachStored([&](bool, const unsigned char* chKey, const SecMsgStored&, const MessageData& msg) {
        if (msg.sFromAddress == signer
            && NyxMessageId(msg.sFromAddress, msg.timestamp, SecureMsgPlaintext(msg)) == mid)
            vErase.push_back(std::vector<unsigned char>(chKey, chKey + 18));
        return true;
    });
    int n = 0;
    LOCK(cs_smsgDB);
    SecMsgDB db;
    if (!db.Open("cr+"))
        return 0;
    for (size_t i = 0; i < vErase.size(); i++)
    {
        SecMsgStored st;
        if (db.ReadSmesg(&vErase[i][0], st))
        {
            // Overwrite before erase so the record is not left intact in the live table.
            std::fill(st.vchMessage.begin(), st.vchMessage.end(), 0);
            db.WriteSmesg(&vErase[i][0], st);
        }
        if (db.EraseSmesg(&vErase[i][0]))
            n++;
    }
    return n;
}

static bool NyxLookupForControl(const std::string& mid, NyxStoredRef& ref, std::string& sError)
{
    if (!SecureMsgFindByMid(mid, ref))
    {
        sError = "No stored message has that id.";
        return false;
    }
    if (ref.counterpart == "anon" || ref.myAddr.empty())
    {
        sError = "Anonymous messages cannot be replied to, reacted to, edited or deleted.";
        return false;
    }
    return true;
}

int SecureMsgSendReply(const std::string& mid, const std::string& body, std::string& sError)
{
    NyxStoredRef ref;
    if (!NyxLookupForControl(mid, ref, sError))
        return 1;
    NyxReply r;
    r.mid = mid;
    r.quote = ref.text;
    if (!ref.gid.empty())
        return body.empty() ? (sError = "Reply is empty.", 1)
                            : SecureMsgGroupSend(ref.gid, body, std::vector<std::string>(1, NyxEncodeReply(r)), sError);
    std::string plain = NyxReplyPlain(body, r, std::string(), SMSG_MAX_MSG_BYTES);
    if (body.empty() || plain.empty())
    {
        sError = "Reply is empty or too long.";
        return 1;
    }
    return SecureMsgSend(ref.myAddr, ref.counterpart, plain, sError);
}

int SecureMsgSendReact(const std::string& mid, const std::string& emoji, bool fAdd, std::string& sError)
{
    NyxStoredRef ref;
    if (!NyxLookupForControl(mid, ref, sError))
        return 1;
    NyxReact k;
    k.mid = mid;
    k.fAdd = fAdd;
    k.emoji = emoji;
    std::string plain = NyxReactPlain(k);
    if (plain.empty())
    {
        sError = "Not a reaction emoji.";
        return 1;
    }
    if (!ref.gid.empty())
    {
        std::string text, rec;
        NyxSplitPlain(plain, text, rec);
        return SecureMsgGroupSend(ref.gid, text, std::vector<std::string>(1, rec), sError);
    }
    return SecureMsgSend(ref.myAddr, ref.counterpart, plain, sError);
}

int SecureMsgSendEdit(const std::string& mid, const std::string& body, std::string& sError)
{
    NyxStoredRef ref;
    if (!NyxLookupForControl(mid, ref, sError))
        return 1;
    if (!ref.fMine)
    {
        sError = "Only the sender can edit a message.";
        return 1;
    }
    if (GetTime() > ref.timestamp + NYX_EDIT_WINDOW)
    {
        sError = "Messages can be edited for 48 hours.";
        return 1;
    }
    NyxEdit e;
    e.mid = mid;
    e.seq = ref.maxEditSeq + 1;
    if (e.seq > 255)
    {
        sError = "Edit limit reached.";
        return 1;
    }
    std::string plain = NyxEditPlain(body, e, SMSG_MAX_MSG_BYTES);
    if (plain.empty())
    {
        sError = "Edit is empty or too long.";
        return 1;
    }
    if (!ref.gid.empty())
        return SecureMsgGroupSend(ref.gid, NYX_EDITED_PREFIX + body, std::vector<std::string>(1, NyxEncodeEdit(e)), sError);
    return SecureMsgSend(ref.myAddr, ref.counterpart, plain, sError);
}

int SecureMsgSendDelete(const std::string& mid, std::string& sError)
{
    NyxStoredRef ref;
    if (!NyxLookupForControl(mid, ref, sError))
        return 1;
    if (!ref.fMine)
    {
        sError = "Only the sender can delete a message for everyone.";
        return 1;
    }
    std::string plain = NyxDeletePlain(mid);
    int rv = ref.gid.empty() ? SecureMsgSend(ref.myAddr, ref.counterpart, plain, sError)
                             : SecureMsgGroupSend(ref.gid, NYX_DELETED_TEXT, std::vector<std::string>(1, NyxEncodeDelete(mid)), sError);
    if (rv == 0)
        SecureMsgWipeMid(ref.myAddr, mid);
    return rv;
}

// Typing goes only to peers that showed they parse Nyx records: a typing record from them this
// session, or a stored message from them carrying a reply/reaction/edit/delete/group record.
// v5.0 wallets send none of these, so they never receive an empty typing message.
static CCriticalSection cs_typingPeers;
static std::set<std::string> setTypingPeers;

static bool NyxPeerReadsRecords(const std::string& addr)
{
    {
        LOCK(cs_typingPeers);
        if (setTypingPeers.count(addr))
            return true;
    }
    bool fFound = false;
    NyxForEachStored([&](bool fMine, const unsigned char*, const SecMsgStored&, const MessageData& msg) {
        if (fMine || msg.sFromAddress != addr)
            return true;
        std::string text, ext;
        NyxSplitPlain(SecureMsgPlaintext(msg), text, ext);
        if (ext.empty())
            return true;
        NyxRecords r = NyxParseRecords(ext);
        fFound = r.fReply || r.fReact || r.fEdit || r.fDelete || r.fGroup;
        return !fFound;
    });
    if (fFound)
    {
        LOCK(cs_typingPeers);
        setTypingPeers.insert(addr);
    }
    return fFound;
}

bool SecureMsgSendTyping(const std::string& addrFrom, const std::string& addrTo)
{
    // Opt-in only: an extra encrypted message that reveals activity timing to the contact.
    if (!fSecMsgEnabled || !fNyxTyping || addrFrom.empty() || addrFrom == "anon" || addrTo.empty()
        || !pwalletMain || pwalletMain->IsLocked() || NyxIsBlocked(addrTo))
        return false;
    std::set<std::string> sentTo;
    SecureMsgCollectSentTo(sentTo);
    if (!NyxIsAccepted(addrTo) && !sentTo.count(addrTo))
        return false;
    if (!NyxPeerReadsRecords(addrTo))
        return false;
    static CCriticalSection cs_typing;
    static std::map<std::string, int64_t> lastSent;
    {
        LOCK(cs_typing);
        int64_t& t = lastSent[addrFrom + ">" + addrTo];
        if (GetTime() - t < NYX_TYPING_SEND_INTERVAL)
            return false;
        t = GetTime();
    }
    std::string from = addrFrom, to = addrTo, err;
    std::string plain = NyxComposePlain(std::string(), NyxEncodeTyping(true));
    return SecureMsgSend(from, to, plain, err, 0, false) == 0;
}

struct NyxGroupRow
{
    NyxGroupEvent ev;
    NyxThreadMsg msg;
    bool fMine;
    std::string myAddr;
};

static void NyxCollectGroupRows(std::vector<NyxGroupRow>& out)
{
    out.clear();
    NyxForEachStored([&](bool fMine, const unsigned char*, const SecMsgStored& st, const MessageData& msg) {
        if (msg.sFromAddress == "anon")
            return true;
        std::string full = SecureMsgPlaintext(msg), text, ext;
        NyxSplitPlain(full, text, ext);
        if (ext.empty())
            return true;
        NyxRecords r = NyxParseRecords(ext);
        if (!r.fGroup)
            return true;
        NyxGroupRow row;
        row.ev.sender = msg.sFromAddress;
        row.ev.ts = msg.timestamp;
        row.ev.mid = NyxMessageId(msg.sFromAddress, msg.timestamp, full);
        row.ev.rec = r.group;
        row.msg.sender = msg.sFromAddress;
        row.msg.ts = msg.timestamp;
        row.msg.mid = row.ev.mid;
        row.msg.text = NyxStripGroupFallback(text);
        row.msg.ext = ext;
        row.fMine = fMine;
        row.myAddr = fMine ? msg.sFromAddress : st.sAddrTo;
        out.push_back(row);
        return true;
    });
}

static std::string GroupKey(const std::string& gid)
{
    return "grp" + gid;
}

static void NyxGroupViews(const std::vector<NyxGroupRow>& rows, std::map<std::string, NyxGroupState>& states,
                          std::vector<NyxGroupView>& out)
{
    std::vector<NyxGroupEvent> ev;
    std::map<std::string, std::set<std::string> > mine;
    std::map<std::string, int64_t> last;
    for (const NyxGroupRow& r : rows)
    {
        ev.push_back(r.ev);
        mine[r.ev.rec.gid].insert(r.myAddr);
        last[r.ev.rec.gid] = std::max(last[r.ev.rec.gid], r.ev.ts);
    }
    states = NyxBuildGroups(ev);
    std::set<std::string> sentTo, book;
    SecureMsgCollectSentTo(sentTo);
    SecureMsgCollectAddressBook(book);
    out.clear();
    for (const auto& p : states)
    {
        const NyxGroupState& g = p.second;
        NyxGroupView v;
        v.gid = g.gid;
        v.name = g.name;
        v.owner = g.owner;
        v.creator = g.creator;
        v.createTime = g.createTime;
        v.rnd = g.rnd;
        v.members = g.members;
        v.epoch = g.epoch;
        v.fFrozen = g.fFrozen;
        v.lastTs = last[g.gid];
        for (const std::string& a : mine[g.gid])
            if (g.IsMember(a))
            {
                v.myAddr = a;
                v.fMember = true;
                break;
            }
        if (v.myAddr.empty() && !mine[g.gid].empty())
            v.myAddr = *mine[g.gid].begin();
        const bool fOwnerMe = mine[g.gid].count(g.owner) != 0;
        v.fHidden = NyxIsBlocked(GroupKey(g.gid)) || NyxIsBlocked(g.owner);
        v.fRequest = !fOwnerMe && !NyxIsAccepted(GroupKey(g.gid))
                     && SecureMsgSenderState(g.owner, sentTo, book) != NYX_SENDER_KNOWN;
        out.push_back(v);
    }
}

void SecureMsgCollectGroups(std::vector<NyxGroupView>& out)
{
    std::vector<NyxGroupRow> rows;
    NyxCollectGroupRows(rows);
    std::map<std::string, NyxGroupState> states;
    NyxGroupViews(rows, states, out);
}

static void NyxGroupCatchUpTo(const NyxGroupState& st, const std::vector<NyxGroupRow>& rows,
                             const std::string& local, const std::string& peer,
                             const NyxGroupRec& rec, int64_t received)
{
    if (local == peer || !st.IsMember(local) || !st.IsMember(peer) || NyxIsBlocked(peer)
        || NyxIsBlocked(GroupKey(st.gid)))
        return;
    // An unsigned roster needs creator evidence before automatic replies.
    if (st.epoch == 0)
    {
        bool trusted = false;
        for (const auto& row : rows)
            if (row.ev.sender == st.creator && row.ev.rec.gid == st.gid
                && (NyxEncodeGroup(row.ev.rec) == st.chain.front()
                    || std::find(row.ev.rec.chain.begin(), row.ev.rec.chain.end(), st.chain.front())
                       != row.ev.rec.chain.end()))
            {
                trusted = true;
                break;
            }
        if (!trusted)
            return;
    }
    NyxGroupView view;
    if (!SecureMsgGetGroup(st.gid, view) || view.fRequest || view.fHidden)
        return;
    NyxGroupRec hint;
    if (!NyxGroupCatchUpHint(st, peer, rec, received, GetTime(), hint))
        return;
    const auto replies = NyxGroupCatchUpRecords(st, hint.epoch, hint.prev, SMSG_MAX_MSG_BYTES - 400);
    for (const auto& reply : replies)
    {
        std::string from = local, to = peer, error;
        std::string plain = NyxGroupPlain(st.name, "", reply, std::vector<std::string>(), SMSG_MAX_MSG_BYTES);
        if (!plain.empty())
            SecureMsgSend(from, to, plain, error, 0, false);
    }
}

static void NyxGroupCatchUpReceive(const std::vector<NyxGroupRow>& rows, const std::string& local,
                                  const std::string& peer, const NyxGroupRec& rec, int64_t received)
{
    std::vector<NyxGroupEvent> events;
    for (const auto& row : rows)
        if (row.ev.rec.gid == rec.gid)
            events.push_back(row.ev);
    const auto states = NyxBuildGroups(events);
    const auto it = states.find(rec.gid);
    if (it != states.end())
        NyxGroupCatchUpTo(it->second, rows, local, peer, rec, received);
}

static const int64_t NYX_GROUP_CATCHUP_INTERVAL = 60;
static const int NYX_GROUP_CATCHUP_BURST = 16;

struct NyxLegacyGroupCatchUp
{
    std::string local, peer;
    NyxGroupRec rec;
    int64_t received;
};
static CCriticalSection cs_groupCatchUp;
static std::vector<NyxLegacyGroupCatchUp> groupCatchUp;

static void NyxQueueGroupCatchUp(const std::string& local, const std::string& peer,
                                const NyxGroupRec& rec, int64_t received)
{
    if (local == peer)
        return;
    LOCK(cs_groupCatchUp);
    for (auto& pending : groupCatchUp)
        if (pending.local == local && pending.peer == peer && pending.rec.gid == rec.gid)
        {
            pending.rec = rec;
            pending.received = received;
            return;
        }
    if (groupCatchUp.size() < 256)
        groupCatchUp.push_back(NyxLegacyGroupCatchUp{local, peer, rec, received});
}

void SecureMsgGroupCatchUp()
{
    if (!fSecMsgEnabled || !pwalletMain || pwalletMain->IsLocked())
        return;
    std::vector<NyxLegacyGroupCatchUp> pending;
    {
        LOCK(cs_groupCatchUp);
        pending.swap(groupCatchUp);
    }
    if (pending.empty())
        return;
    // Per (peer, group): a few distinct heads per interval, never the same head twice.
    struct CatchUpBudget { int64_t start; int count; std::set<std::string> heads; };
    static std::map<std::string, CatchUpBudget> mapLastReply;
    const int64_t now = GetTime();
    for (auto it = mapLastReply.begin(); it != mapLastReply.end();)
        it = now - it->second.start >= NYX_GROUP_CATCHUP_INTERVAL ? mapLastReply.erase(it) : std::next(it);
    std::vector<NyxGroupRow> rows;
    bool fRows = false;
    for (const auto& request : pending)
    {
        CatchUpBudget& budget = mapLastReply.emplace(request.peer + "|" + request.rec.gid,
                                                     CatchUpBudget{now, 0, {}}).first->second;
        const std::string head = std::to_string(request.rec.epoch) + "|" + request.rec.prev;
        if (budget.count >= NYX_GROUP_CATCHUP_BURST || !budget.heads.insert(head).second)
            continue;
        budget.count++;
        if (!fRows)
        {
            NyxCollectGroupRows(rows);
            fRows = true;
        }
        NyxGroupCatchUpReceive(rows, request.local, request.peer, request.rec, request.received);
    }
}

static bool NyxLoadGroupState(const std::string& gid, NyxGroupState& out, std::string& sError)
{
    std::vector<NyxGroupRow> rows;
    NyxCollectGroupRows(rows);
    std::map<std::string, NyxGroupState> states;
    std::vector<NyxGroupView> views;
    NyxGroupViews(rows, states, views);
    auto it = states.find(gid);
    if (it == states.end())
    {
        sError = "Unknown group.";
        return false;
    }
    out = it->second;
    bool pending = false;
    std::set<std::pair<std::string, std::string> > requested;
    for (const auto& row : rows)
        if (NyxGroupRosterPending(out, row.ev.sender, row.ev.rec))
        {
            pending = true;
            if (!row.fMine && requested.insert(std::make_pair(row.myAddr, row.ev.sender)).second)
                NyxGroupCatchUpTo(out, rows, row.myAddr, row.ev.sender, row.ev.rec, GetTime());
        }
    if (pending)
    {
        sError = "Group roster catch-up required; retry after the missing changes arrive.";
        return false;
    }
    return true;
}

bool SecureMsgGetGroup(const std::string& gid, NyxGroupView& out)
{
    std::vector<NyxGroupView> v;
    SecureMsgCollectGroups(v);
    for (const NyxGroupView& g : v)
        if (g.gid == gid)
        {
            out = g;
            return true;
        }
    return false;
}

void SecureMsgCollectGroupThread(const std::string& gid, std::vector<NyxThreadMsg>& out, std::vector<bool>& mine)
{
    out.clear();
    mine.clear();
    std::vector<NyxGroupRow> rows;
    NyxCollectGroupRows(rows);
    std::map<std::string, NyxGroupState> states;
    std::vector<NyxGroupView> views;
    NyxGroupViews(rows, states, views);
    auto st = states.find(gid);
    if (st == states.end())
        return;
    for (const NyxGroupView& v : views)
        if (v.gid == gid && (v.fRequest || v.fHidden))
            return;
    std::stable_sort(rows.begin(), rows.end(), [](const NyxGroupRow& a, const NyxGroupRow& b) {
        return a.ev.ts != b.ev.ts ? a.ev.ts < b.ev.ts : a.ev.mid < b.ev.mid;
    });
    std::set<std::string> seen;
    for (const NyxGroupRow& r : rows)
    {
        if (r.ev.rec.gid != gid || r.ev.rec.op != NYX_GOP_MSG || !seen.insert(r.ev.mid).second)
            continue;
        if (NyxIsBlocked(r.ev.sender) || !NyxGroupMsgAllowed(st->second, r.ev.sender, r.ev.ts, r.ev.rec.epoch, r.ev.rec.prev, false))
            continue;
        out.push_back(r.msg);
        mine.push_back(r.fMine);
    }
}

static bool NyxIsOwnAddress(const std::string& a)
{
    CBitcoinAddress addr(a);
    CKeyID id;
    return addr.IsValid() && addr.GetKeyID(id) && pwalletMain && pwalletMain->HaveKey(id);
}

// One copy per recipient, all with the same timestamp so every copy has the same mid.
static int NyxGroupFanout(const std::string& from, const std::string& name, const std::string& body,
                          const NyxGroupRec& rec, const std::vector<std::string>& extra,
                          const std::vector<std::string>& to, std::string& sError)
{
    std::string plain = NyxGroupPlain(name, body, rec, extra, SMSG_MAX_MSG_BYTES);
    if (plain.empty())
    {
        sError = "Group message is empty, invalid or too long.";
        return 1;
    }
    if (to.empty())
    {
        sError = "The group has no other members.";
        return 1;
    }
    int64_t ts = GetTime();
    int nOk = 0;
    std::string firstErr;
    for (const std::string& m : to)
    {
        std::string f = from, t = m, p = plain, err;
        if (SecureMsgSend(f, t, p, err, ts, nOk == 0) == 0)
            nOk++;
        else if (firstErr.empty())
            firstErr = m + ": " + err;
    }
    if (nOk == 0)
    {
        sError = firstErr;
        return 1;
    }
    if (!firstErr.empty())
        sError = "Not delivered to every member. " + firstErr;
    return 0;
}

static std::vector<std::string> Others(const std::vector<std::string>& members, const std::string& me)
{
    std::vector<std::string> v;
    for (const std::string& m : members)
        if (m != me)
            v.push_back(m);
    return v;
}

static bool NyxLoadGroup(const std::string& gid, NyxGroupView& g, bool fOwner, std::string& sError)
{
    if (!NyxIsGroupId(gid) || !SecureMsgGetGroup(gid, g))
    {
        sError = "Unknown group.";
        return false;
    }
    if (!g.fMember)
    {
        sError = "You are not a member of this group.";
        return false;
    }
    if (fOwner && g.myAddr != g.owner)
    {
        sError = "Only the group owner can do that.";
        return false;
    }
    if (g.fFrozen)
    {
        sError = "Group history conflict: the owner signed two different changes. The group is frozen.";
        return false;
    }
    return true;
}

static bool NyxGroupSignAs(const std::string& addr, NyxGroupRec& rec, std::string& sError)
{
    CKeyID id;
    CKey key;
    if (!pwalletMain || pwalletMain->IsLocked() || !CBitcoinAddress(addr).GetKeyID(id) || !pwalletMain->GetKey(id, key))
    {
        sError = "The signing key is not available; unlock the wallet.";
        return false;
    }
    unsigned char d[32];
    NyxGroupDigest(rec, d);
    uint256 h;
    memcpy(h.begin(), d, 32);
    std::vector<unsigned char> sig;
    if (!key.SignCompact(h, sig) || sig.size() != 65)
    {
        sError = "Signing failed.";
        return false;
    }
    rec.sig = HexStr(sig.begin(), sig.end());
    return true;
}

// Next chained op from the owner, or a leave from signer: pinned to the head, signed, checked against the state.
static bool NyxGroupSignNext(const std::string& gid, int op, const std::string& arg, NyxGroupState& st,
                             NyxGroupRec& rec, std::string& sError, const std::string& signer = std::string())
{
    if (!NyxLoadGroupState(gid, st, sError))
        return false;
    if (op != NYX_GOP_LEAVE && st.epoch >= NYX_GROUP_OPS_MAX)
    {
        sError = "This group has reached its change limit; create a new group.";
        return false;
    }
    rec = NyxGroupRec();
    rec.gid = gid;
    rec.epoch = op == NYX_GOP_LEAVE ? st.epoch : st.epoch + 1;
    rec.op = op;
    rec.prev = st.head;
    if (op == NYX_GOP_RENAME)
        rec.name = NyxCleanText(arg, NYX_GROUP_NAME_MAX);
    else if (op != NYX_GOP_LEAVE)
        rec.addr = arg;
    if (!NyxGroupSignAs(op == NYX_GOP_LEAVE ? signer : st.owner, rec, sError))
        return false;
    NyxGroupState t = st;
    if (!NyxGroupApply(t, st.owner, GetTime(), rec))
    {
        sError = "That change is not allowed for this group.";
        return false;
    }
    st = t;
    return true;
}

int SecureMsgGroupCreate(const std::string& from, const std::string& name, const std::vector<std::string>& members,
                         std::string& gid, std::string& sError)
{
    if (!NyxIsOwnAddress(from))
    {
        sError = "The sending address is not in this wallet.";
        return 1;
    }
    NyxGroupRec rec;
    rec.op = NYX_GOP_ROSTER;
    rec.name = NyxCleanText(name, NYX_GROUP_NAME_MAX);
    rec.members.push_back(from);
    for (const std::string& m : members)
    {
        if (!CBitcoinAddress(m).IsValid())
        {
            sError = "Invalid member address " + m + ".";
            return 1;
        }
        if (std::find(rec.members.begin(), rec.members.end(), m) == rec.members.end())
            rec.members.push_back(m);
    }
    if (rec.members.size() < 2)
    {
        sError = "A group needs at least one other member.";
        return 1;
    }
    if (rec.members.size() > NYX_GROUP_MAX)
    {
        sError = strprintf("A group holds at most %u members including you.", (unsigned)NYX_GROUP_MAX);
        return 1;
    }
    unsigned char rnd[16];
    GetRandBytes(rnd, sizeof(rnd));
    rec.creator = from;
    rec.createTime = GetTime();
    rec.rnd = HexStr(rnd, rnd + sizeof(rnd));
    rec.gid = NyxNewGroupId(from, rec.createTime, rnd, rec.name, rec.members);
    gid = rec.gid;
    return NyxGroupFanout(from, rec.name, strprintf("created the group with %u members", (unsigned)rec.members.size()),
                          rec, std::vector<std::string>(), Others(rec.members, from), sError);
}

int SecureMsgGroupSend(const std::string& gid, const std::string& body, const std::vector<std::string>& extraRecs,
                       std::string& sError)
{
    NyxGroupView g;
    if (!NyxLoadGroup(gid, g, false, sError))
        return 1;
    if (g.fRequest || g.fHidden)
    {
        sError = "Accept the group invite first.";
        return 1;
    }
    NyxGroupRec rec;
    rec.gid = gid;
    NyxGroupState st;
    if (!NyxLoadGroupState(gid, st, sError))
        return 1;
    if (st.fFrozen || !st.IsMember(g.myAddr))
    {
        sError = "Group history changed; reload the group before sending.";
        return 1;
    }
    rec.epoch = st.epoch;
    rec.prev = st.head;
    rec.op = NYX_GOP_MSG;
    return NyxGroupFanout(g.myAddr, st.name, body, rec, extraRecs, Others(st.members, g.myAddr), sError);
}

// A chained op travels with every leave the owner knows, so recipients that missed a leave still converge.
static int NyxGroupSendOp(const std::string& from, const std::string& name, const std::string& body,
                          const NyxGroupState& st, const NyxGroupRec& op, const std::vector<std::string>& to,
                          std::string& sError)
{
    if (to.empty())
        return 0;
    if (st.leaves.empty())
        return NyxGroupFanout(from, name, body, op, std::vector<std::string>(), to, sError);
    std::vector<std::string> recs = st.leaves;
    recs.push_back(NyxEncodeGroup(op));
    std::vector<NyxGroupRec> bundles = NyxGroupChainBundles(op.gid, recs, SMSG_MAX_MSG_BYTES - 400);
    for (size_t i = 0; i < bundles.size(); i++)
        if (NyxGroupFanout(from, name, i + 1 == bundles.size() ? body : "", bundles[i], std::vector<std::string>(), to,
                           sError) != 0)
            return 1;
    return 0;
}

int SecureMsgGroupAdd(const std::string& gid, const std::string& addr, std::string& sError)
{
    NyxGroupView g;
    if (!NyxLoadGroup(gid, g, true, sError))
        return 1;
    if (!CBitcoinAddress(addr).IsValid() || std::find(g.members.begin(), g.members.end(), addr) != g.members.end())
    {
        sError = "Invalid address or already a member.";
        return 1;
    }
    if (g.members.size() >= NYX_GROUP_MAX)
    {
        sError = strprintf("A group holds at most %u members.", (unsigned)NYX_GROUP_MAX);
        return 1;
    }
    NyxGroupState st;
    NyxGroupRec add;
    if (!NyxGroupSignNext(gid, NYX_GOP_ADD, addr, st, add, sError))
        return 1;
    // The new member gets the whole signed chain; everyone else gets the add.
    const size_t budget = SMSG_MAX_MSG_BYTES - 400;
    std::vector<std::string> recs = st.chain;
    recs.insert(recs.end(), st.leaves.begin(), st.leaves.end());
    std::vector<NyxGroupRec> bundles = NyxGroupChainBundles(gid, recs, budget);
    for (size_t i = 0; i < bundles.size(); i++)
        if (NyxGroupFanout(g.myAddr, st.name, i == 0 ? "added you to the group" : "", bundles[i],
                           std::vector<std::string>(), std::vector<std::string>(1, addr), sError) != 0)
            return 1;
    return NyxGroupSendOp(g.myAddr, g.name, "added " + addr, st, add, Others(g.members, g.myAddr), sError);
}

static int NyxGroupOpSimple(const std::string& gid, int op, const std::string& arg, bool fOwner,
                            const std::string& body, std::string& sError)
{
    NyxGroupView g;
    if (!NyxLoadGroup(gid, g, fOwner, sError))
        return 1;
    NyxGroupRec rec;
    NyxGroupState st;
    if (op == NYX_GOP_LEAVE && g.myAddr == g.owner && g.members.size() > 1)
    {
        sError = "Hand ownership to another member before leaving.";
        return 1;
    }
    if (!NyxGroupSignNext(gid, op, arg, st, rec, sError, g.myAddr))
        return 1;
    // A removed member is still in g.members, so it receives its removal.
    std::vector<std::string> to = Others(g.members, g.myAddr);
    const std::string name = op == NYX_GOP_RENAME ? rec.name : g.name;
    if (op == NYX_GOP_LEAVE)
        return to.empty() ? 0 : NyxGroupFanout(g.myAddr, name, body, rec, std::vector<std::string>(), to, sError);
    return NyxGroupSendOp(g.myAddr, name, body, st, rec, to, sError);
}

int SecureMsgGroupRemove(const std::string& gid, const std::string& addr, std::string& sError)
{
    return NyxGroupOpSimple(gid, NYX_GOP_REMOVE, addr, true, "removed " + addr, sError);
}

int SecureMsgGroupLeave(const std::string& gid, std::string& sError)
{
    return NyxGroupOpSimple(gid, NYX_GOP_LEAVE, std::string(), false, "left the group", sError);
}

int SecureMsgGroupRename(const std::string& gid, const std::string& name, std::string& sError)
{
    return NyxGroupOpSimple(gid, NYX_GOP_RENAME, name, true, "renamed the group", sError);
}

int SecureMsgGroupSetOwner(const std::string& gid, const std::string& addr, std::string& sError)
{
    return NyxGroupOpSimple(gid, NYX_GOP_OWNER, addr, true, "made " + addr + " the owner", sError);
}

bool SecureMsgGroupAccept(const std::string& gid)
{
    return NyxIsGroupId(gid) && NyxAccept(GroupKey(gid));
}

bool SecureMsgGroupHide(const std::string& gid)
{
    return NyxIsGroupId(gid) && NyxBlock(GroupKey(gid));
}

bool SecureMsgSendData(CNode* pto, bool fSendTrickle)
{
    /*
        Called from ProcessMessage
        Runs in ThreadMessageHandler2
    */

    //printf("SecureMsgSendData() %s.\n", pto->addrName.c_str());


    int64_t now = GetTime();

    if (pto->smsgData.lastSeen == 0)
    {
        // -- first contact
        {
            LOCK(cs_smsg);
            pto->smsgData.nPeerId = nPeerIdCounter++;
        }
        if (fDebugSmsg)
            printf("SecureMsgSendData() new node %s, peer id %u.\n", pto->addrName.c_str(), pto->smsgData.nPeerId);
        // -- Send smsgPing once, do nothing until receive 1st smsgPong (then set fEnabled)
        pto->PushMessage("smsgPing");
        if (fNyxV2 && pto->nVersion >= NYX_V2_PROTO)
            pto->PushMessage("smsgV2");
        pto->smsgData.lastSeen = GetTime();
        return true;
    } else
    if (!pto->smsgData.fEnabled
        || now - pto->smsgData.lastSeen < SMSG_SEND_DELAY
        || now < pto->smsgData.ignoreUntil)
    {
        return true;
    };

    // -- When nWakeCounter == 0, resend bucket inventory.
    if (pto->smsgData.nWakeCounter < 1)
    {
        pto->smsgData.lastMatched = 0;
        pto->smsgData.nWakeCounter = 10 + GetRandInt(300);  // set to a random time between [10, 300] * SMSG_SEND_DELAY seconds

        if (fDebugSmsg)
            printf("SecureMsgSendData(): nWakeCounter expired, sending bucket inventory to %s.\n"
                   "Now %" PRId64" next wake counter %u\n", pto->addrName.c_str(), now, pto->smsgData.nWakeCounter);
    };
    pto->smsgData.nWakeCounter--;

    {
        LOCK(cs_smsg);
        std::map<int64_t, SecMsgBucket>::iterator it;

        uint32_t nBuckets = smsgBuckets.size();
        if (nBuckets > 0) // no need to send keep alive pkts, coin messages already do that
        {
            std::vector<unsigned char> vchData;
            // should reserve?
            vchData.reserve(4 + nBuckets*16); // timestamp + size + hash

            uint32_t nBucketsShown = 0;
            vchData.resize(4);

            const bool fPeerV2 = SecureMsgPeerV2(pto);
            unsigned char* p = &vchData[4];
            for (it = smsgBuckets.begin(); it != smsgBuckets.end(); ++it)
            {
                SecMsgBucket &bkt = it->second;

                // Use getTokenCount() to work with compacted buckets
                uint32_t nMessages = bkt.getTokenCount(!fPeerV2);
                int64_t timeChanged = fPeerV2 ? bkt.timeChanged : bkt.timeChangedV1;

                if (timeChanged < pto->smsgData.lastMatched         // peer has this bucket
                    || nMessages < 1)                               // this bucket is empty
                    continue;


                uint32_t hash = fPeerV2 ? bkt.hash : bkt.hashV1;

                try {
                    vchData.resize(vchData.size() + 16);
                } catch (std::exception& e) {
                    printf("vchData.resize %" PRIszu" threw: %s.\n", vchData.size() + 16, e.what());
                    continue;
                };
                memcpy(p, &it->first, 8);
                memcpy(p+8, &nMessages, 4);
                memcpy(p+12, &hash, 4);

                p += 16;
                nBucketsShown++;
                //if (fDebug)
                //    printf("Sending bucket %" PRId64", size %d \n", it->first, it->second.size());
            };

            if (vchData.size() > 4)
            {
                memcpy(&vchData[0], &nBucketsShown, 4);
                if (fDebugSmsg)
                    printf("Sending %d bucket headers.\n", nBucketsShown);

                pto->PushMessage("smsgInv", vchData);
            };
        };
    }

    pto->smsgData.lastSeen = GetTime();

    return true;
};


static int SecureMsgInsertAddress(CKeyID& hashKey, CPubKey& pubKey, SecMsgDB& addrpkdb)
{
    /* insert key hash and public key to addressdb

        should have LOCK(cs_smsg) where db is opened

        returns
            0 success
            1 error
            4 address is already in db
    */


    if (addrpkdb.ExistsPK(hashKey))
    {
        //printf("DB already contains public key for address.\n");
        CPubKey cpkCheck;
        if (!addrpkdb.ReadPK(hashKey, cpkCheck))
        {
            printf("addrpkdb.Read failed.\n");
        } else
        {
            if (cpkCheck != pubKey)
                printf("DB already contains existing public key that does not match .\n");
        };
        return 4;
    };

    if (!addrpkdb.WritePK(hashKey, pubKey))
    {
        printf("Write pair failed.\n");
        return 1;
    };

    return 0;
};

int SecureMsgInsertAddress(CKeyID& hashKey, CPubKey& pubKey)
{
    int rv;
    {
        LOCK(cs_smsgDB);
        SecMsgDB addrpkdb;

        if (!addrpkdb.Open("cr+"))
            return 1;

        rv = SecureMsgInsertAddress(hashKey, pubKey, addrpkdb);
    }
    return rv;
};


static bool ScanBlock(CBlock& block, CTxDB& txdb, SecMsgDB& addrpkdb,
                      uint32_t& nTransactions, uint32_t& nInputs, uint32_t& nPubkeys, uint32_t& nDuplicates)
{
    AssertLockHeld(cs_smsgDB);

    valtype vch;
    opcodetype opcode;

    // -- only scan inputs of standard txns and coinstakes

    BOOST_FOREACH(CTransaction& tx, block.vtx)
    {
        std::string sReason;
        // - harvest public keys from coinstake txns
        if (tx.IsCoinStake())
        {
            const CTxOut& txout = tx.vout[1];
            CScript::const_iterator pc = txout.scriptPubKey.begin();
            while (pc < txout.scriptPubKey.end())
            {
                if (!txout.scriptPubKey.GetOp(pc, opcode, vch))
                    break;

                if (vch.size() == 33) // pubkey
                {
                    CPubKey pubKey(vch);

                    if (!pubKey.IsValid()
                        || !pubKey.IsCompressed())
                    {
                        printf("Public key is invalid,\n");
                        continue;
                    };

                    CKeyID addrKey = pubKey.GetID();
                    switch (SecureMsgInsertAddress(addrKey, pubKey, addrpkdb))
                    {
                        case 0: nPubkeys++; break;      // added key
                        case 4: nDuplicates++; break;   // duplicate key
                    }
                    break;
                };
            };
            nInputs++;
        } else
        if (IsStandardTx(tx, sReason))
        {
            for (uint32_t i = 0; i < tx.vin.size(); i++)
            {
                CScript *script = &tx.vin[i].scriptSig;
                CScript::const_iterator pc = script->begin();
                CScript::const_iterator pend = script->end();

                uint256 prevoutHash;
                CKey key;

                while (pc < pend)
                {
                    if (!script->GetOp(pc, opcode, vch))
                        break;
                    // -- opcode is the length of the following data, compressed public key is always 33
                    if (opcode == 33)
                    {
                        CPubKey pubKey(vch);

                        if (!pubKey.IsValid()
                            || !pubKey.IsCompressed())
                        {
                            printf("Public key is invalid.\n");
                            continue;
                        };

                        CKeyID addrKey = pubKey.GetID();
                        switch (SecureMsgInsertAddress(addrKey, pubKey, addrpkdb))
                        {
                            case 0: nPubkeys++; break;      // added key
                            case 4: nDuplicates++; break;   // duplicate key
                        }
                        break;
                    };

                };
                nInputs++;
            };
        };
        nTransactions++;

        if (nTransactions % 10000 == 0) // for ScanChainForPublicKeys
        {
            printf("Scanning transaction no. %u.\n", nTransactions);
        };
    };
    return true;
};


bool SecureMsgScanBlock(CBlock& block)
{
    /*
    scan block for public key addresses
    called from ProcessMessage() in main where strCommand == "block"
    */

    if (fDebugSmsg)
        printf("SecureMsgScanBlock().\n");

    uint32_t nTransactions  = 0;
    uint32_t nInputs        = 0;
    uint32_t nPubkeys       = 0;
    uint32_t nDuplicates    = 0;

    {
        LOCK(cs_smsgDB);
        CTxDB txdb("r");

        SecMsgDB addrpkdb;
        if (!addrpkdb.Open("cw")
            || !addrpkdb.TxnBegin())
            return false;

        ScanBlock(block, txdb, addrpkdb,
                  nTransactions, nInputs, nPubkeys, nDuplicates);

        // A rescan rebuilds this key cache; an fsync per block capped sync at ~5 blocks/s.
        addrpkdb.TxnCommit(false);
    }

    if (fDebugSmsg)
        printf("Found %u transactions, %u inputs, %u new public keys, %u duplicates.\n", nTransactions, nInputs, nPubkeys, nDuplicates);

    return true;
};

bool ScanChainForPublicKeys(CBlockIndex* pindexStart)
{
    printf("Scanning block chain for public keys.\n");
    int64_t nStart = GetTimeMillis();

    if (fDebugSmsg)
        printf("From height %u.\n", pindexStart->nHeight);

    // -- public keys are in txin.scriptSig
    //    matching addresses are in scriptPubKey of txin's referenced output

    uint32_t nBlocks        = 0;
    uint32_t nTransactions  = 0;
    uint32_t nInputs        = 0;
    uint32_t nPubkeys       = 0;
    uint32_t nDuplicates    = 0;

    {
        LOCK(cs_smsgDB);

        CTxDB txdb("r");

        SecMsgDB addrpkdb;
        if (!addrpkdb.Open("cw")
            || !addrpkdb.TxnBegin())
            return false;

        CBlockIndex* pindex = pindexStart;
        while (pindex)
        {
            nBlocks++;
            CBlock block;
            block.ReadFromDisk(pindex, true);

            ScanBlock(block, txdb, addrpkdb,
                      nTransactions, nInputs, nPubkeys, nDuplicates);

            pindex = pindex->pnext;
        };

        addrpkdb.TxnCommit();
    };

    printf("Scanned %u blocks, %u transactions, %u inputs\n", nBlocks, nTransactions, nInputs);
    printf("Found %u public keys, %u duplicates.\n", nPubkeys, nDuplicates);
    printf("Took %" PRId64" ms\n", GetTimeMillis() - nStart);

    return true;
};

bool SecureMsgScanBlockChain()
{
    TRY_LOCK(cs_main, lockMain);
    if (lockMain)
    {
        CBlockIndex *pindexScan = pindexGenesisBlock;
        if (pindexScan == NULL)
        {
            printf("Error: pindexGenesisBlock not set.\n");
            return false;
        };


        try { // -- in try to catch errors opening db,
            if (!ScanChainForPublicKeys(pindexScan))
                return false;
        } catch (std::exception& e)
        {
            printf("ScanChainForPublicKeys() threw: %s.\n", e.what());
            return false;
        };
    } else
    {
        printf("ScanChainForPublicKeys() Could not lock main.\n");
        return false;
    };

    return true;
};

bool SecureMsgScanBuckets()
{
    if (fDebugSmsg)
        printf("SecureMsgScanBuckets()\n");

    if (!fSecMsgEnabled
        || pwalletMain->IsLocked())
        return false;

    int64_t  mStart         = GetTimeMillis();
    int64_t  now            = GetTime();
    uint32_t nFiles         = 0;
    uint32_t nMessages      = 0;
    uint32_t nFoundMessages = 0;

    fs::path pathSmsgDir = GetDataDir() / "smsgStore";
    fs::directory_iterator itend;

    if (!fs::exists(pathSmsgDir)
        || !fs::is_directory(pathSmsgDir))
    {
        printf("Message store directory does not exist.\n");
        return 0; // not an error
    };

    SecureMessage smsg;
    std::vector<unsigned char> vchData;

    for (fs::directory_iterator itd(pathSmsgDir) ; itd != itend ; ++itd)
    {
        if (!fs::is_regular_file(itd->status()))
            continue;

        std::string fileType = (*itd).path().extension().string();

        if (fileType.compare(".dat") != 0)
            continue;

        std::string fileName = (*itd).path().filename().string();


        if (fDebugSmsg)
            printf("Processing file: %s.\n", fileName.c_str());

        nFiles++;

        // time_noFile.dat
        size_t sep = fileName.find_first_of("_");
        if (sep == std::string::npos)
            continue;

        std::string stime = fileName.substr(0, sep);

        int64_t fileTime = boost::lexical_cast<int64_t>(stime);

        if (fileTime < now - SMSG_RETENTION)
        {
            printf("Dropping file %s, expired.\n", fileName.c_str());
            try {
                fs::remove((*itd).path());
            } catch (const fs::filesystem_error& ex)
            {
                printf("Error removing bucket file %s, %s.\n", fileName.c_str(), ex.what());
            };
            continue;
        };

        if (boost::algorithm::ends_with(fileName, "_wl.dat"))
        {
            if (fDebugSmsg)
                printf("Skipping wallet locked file: %s.\n", fileName.c_str());
            continue;
        };

        {
            LOCK(cs_smsg);
            FILE *fp;
            errno = 0;
            if (!(fp = fopen((*itd).path().string().c_str(), "rb")))
            {
                printf("Error opening file: %s\n", strerror(errno));
                continue;
            };

            for (;;)
            {
                errno = 0;
                if (fread(smsg.Header(), sizeof(unsigned char), SMSG_HDR_LEN, fp) != (size_t)SMSG_HDR_LEN)
                {
                    if (errno != 0)
                    {
                        printf("fread header failed: %s\n", strerror(errno));
                    } else
                    {
                        //printf("End of file.\n");
                    };
                    break;
                };

                if (smsg.nPayload > SecureMsgPayloadCap(smsg.Header()))
                {
                    printf("Stored nPayload %u out of range, file may be corrupted\n", smsg.nPayload);
                    break;
                };

                try {
                    vchData.resize(smsg.nPayload);
                } catch (std::exception& e)
                {
                    printf("SecureMsgWalletUnlocked(): Could not resize vchData, %u, %s\n", smsg.nPayload, e.what());
                    fclose(fp);
                    return 1;
                };

                if (fread(&vchData[0], sizeof(unsigned char), smsg.nPayload, fp) != smsg.nPayload)
                {
                    printf("fread data failed: %s\n", strerror(errno));
                    break;
                };

                if (SecureMsgIsV2(smsg.Header()) && !fNyxV2)
                    continue;

                // -- don't report to gui,
                int rv = SecureMsgScanMessage(smsg.Header(), &vchData[0], smsg.nPayload, false);

                if (rv == 0)
                {
                    nFoundMessages++;
                } else
                if (rv != 0)
                {
                    // SecureMsgScanMessage failed
                };

                nMessages ++;
            };

            fclose(fp);

            // -- remove wl file when scanned
            try {
                fs::remove((*itd).path());
            } catch (const boost::filesystem::filesystem_error& ex)
            {
                printf("Error removing wl file %s - %s\n", fileName.c_str(), ex.what());
                return 1;
            };
        };
    };

    printf("Processed %u files, scanned %u messages, received %u messages.\n", nFiles, nMessages, nFoundMessages);
    printf("Took %" PRId64" ms\n", GetTimeMillis() - mStart);

    return true;
}


int SecureMsgWalletUnlocked()
{
    /*
    When the wallet is unlocked scan messages received while wallet was locked.
    */
    if (!fSecMsgEnabled)
        return 0;


    printf("SecureMsgWalletUnlocked()\n");

    if (pwalletMain->IsLocked())
    {
        printf("Error: Wallet is locked.\n");
        return 1;
    };

    if (fNyxV2)
        NyxIdTryLoad();

    int64_t  now            = GetTime();
    uint32_t nFiles         = 0;
    uint32_t nMessages      = 0;
    uint32_t nFoundMessages = 0;

    fs::path pathSmsgDir = GetDataDir() / "smsgStore";
    fs::directory_iterator itend;

    if (!fs::exists(pathSmsgDir)
        || !fs::is_directory(pathSmsgDir))
    {
        printf("Message store directory does not exist.\n");
        return 0; // not an error
    };

    SecureMessage smsg;
    std::vector<unsigned char> vchData;

    for (fs::directory_iterator itd(pathSmsgDir) ; itd != itend ; ++itd)
    {
        if (!fs::is_regular_file(itd->status()))
            continue;

        std::string fileName = (*itd).path().filename().string();

        if (!boost::algorithm::ends_with(fileName, "_wl.dat"))
            continue;

        if (fDebugSmsg)
            printf("Processing file: %s.\n", fileName.c_str());

        nFiles++;

        // time_noFile_wl.dat
        size_t sep = fileName.find_first_of("_");
        if (sep == std::string::npos)
            continue;

        std::string stime = fileName.substr(0, sep);

        int64_t fileTime = boost::lexical_cast<int64_t>(stime);

        if (fileTime < now - SMSG_RETENTION)
        {
            printf("Dropping wallet locked file %s, expired.\n", fileName.c_str());
            try {
                fs::remove((*itd).path());
            } catch (const boost::filesystem::filesystem_error& ex)
            {
                printf("Error removing wl file %s - %s\n", fileName.c_str(), ex.what());
                return 1;
            };
            continue;
        };

        {
            LOCK(cs_smsg);
            FILE *fp;
            errno = 0;
            if (!(fp = fopen((*itd).path().string().c_str(), "rb")))
            {
                printf("Error opening file: %s\n", strerror(errno));
                continue;
            };

            for (;;)
            {
                errno = 0;
                if (fread(smsg.Header(), sizeof(unsigned char), SMSG_HDR_LEN, fp) != (size_t)SMSG_HDR_LEN)
                {
                    if (errno != 0)
                    {
                        printf("fread header failed: %s\n", strerror(errno));
                    } else
                    {
                        //printf("End of file.\n");
                    };
                    break;
                };

                if (smsg.nPayload > SecureMsgPayloadCap(smsg.Header()))
                {
                    printf("Stored nPayload %u out of range, file may be corrupted\n", smsg.nPayload);
                    break;
                };

                try {
                    vchData.resize(smsg.nPayload);
                } catch (std::exception& e)
                {
                    printf("SecureMsgWalletUnlocked(): Could not resize vchData, %u, %s\n", smsg.nPayload, e.what());
                    fclose(fp);
                    return 1;
                };

                if (fread(&vchData[0], sizeof(unsigned char), smsg.nPayload, fp) != smsg.nPayload)
                {
                    printf("fread data failed: %s\n", strerror(errno));
                    break;
                };

                if (SecureMsgIsV2(smsg.Header()) && !fNyxV2)
                    continue;

                // -- don't report to gui,
                int rv = SecureMsgScanMessage(smsg.Header(), &vchData[0], smsg.nPayload, false);

                if (rv == 0)
                {
                    nFoundMessages++;
                } else
                if (rv != 0)
                {
                    // SecureMsgScanMessage failed
                };

                nMessages ++;
            };

            fclose(fp);

            // -- remove wl file when scanned
            try {
                fs::remove((*itd).path());
            } catch (const boost::filesystem::filesystem_error& ex)
            {
                printf("Error removing wl file %s - %s\n", fileName.c_str(), ex.what());
                return 1;
            };
        };
    };

    printf("Processed %u files, scanned %u messages, received %u messages.\n", nFiles, nMessages, nFoundMessages);

    // -- notify gui
    NotifySecMsgWalletUnlocked();

    return 0;
};

int SecureMsgWalletKeyChanged(std::string sAddress, std::string sLabel, ChangeType mode)
{
    if (!fSecMsgEnabled)
        return 0;

    printf("SecureMsgWalletKeyChanged()\n");

    {
        LOCK(cs_smsg);

        switch(mode)
        {
            case CT_NEW:
                for (const SecMsgAddress& addr : smsgAddresses)
                {
                    if (addr.sAddress == sAddress)
                        return 0;
                }
                smsgAddresses.push_back(SecMsgAddress(sAddress, smsgOptions.fNewAddressRecv, smsgOptions.fNewAddressAnon));
                break;
            case CT_DELETED:
                for (std::vector<SecMsgAddress>::iterator it = smsgAddresses.begin(); it != smsgAddresses.end(); ++it)
                {
                    if (sAddress != it->sAddress)
                        continue;
                    smsgAddresses.erase(it);
                    break;
                };
                break;
            default:
                break;
        }

    }; // LOCK(cs_smsg);


    return 0;
};

bool fNyxTyping = false;

// Typing records are never stored. True when the message was one.
static bool NyxHandleTyping(const std::string& addressTo, unsigned char* pHeader, unsigned char* pPayload,
                            uint32_t nPayload, bool reportToGui)
{
    MessageData msg;
    std::string addr = addressTo;
    if (SecureMsgDecrypt(false, addr, pHeader, pPayload, nPayload, msg) != 0)
        return false;
    std::string text, ext;
    NyxSplitPlain(SecureMsgPlaintext(msg), text, ext);
    if (ext.empty() || ext[0] != 'T')
        return false;
    bool fOn = false;
    if (!NyxDecodeTyping(ext, fOn))
        return true;
    if (msg.sFromAddress != "anon")
    {
        LOCK(cs_typingPeers);
        setTypingPeers.insert(msg.sFromAddress);
    }
    int64_t age = GetTime() - msg.timestamp;
    if (!fNyxTyping || !reportToGui || !fOn || msg.sFromAddress == "anon"
        || age > NYX_TYPING_MAX_AGE || age < -NYX_TYPING_MAX_AGE || NyxIsBlocked(msg.sFromAddress))
        return true;
    std::set<std::string> sentTo;
    SecureMsgCollectSentTo(sentTo);
    if (NyxIsAccepted(msg.sFromAddress) || sentTo.count(msg.sFromAddress))
        NotifySecMsgTyping(msg.sFromAddress);
    return true;
}

int SecureMsgScanMessage(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload, bool reportToGui)
{
    /*
    Check if message belongs to this node.
    If so add to inbox db.

    if !reportToGui don't fire NotifySecMsgInboxChanged
     - loads messages received when wallet locked in bulk.

    returns
        0 success,
        1 error
        2 no match
        3 wallet is locked - message stored for scanning later.
    */

    if (fDebugSmsg)
        printf("SecureMsgScanMessage()\n");

    if (pwalletMain->IsLocked())
    {
        if (fDebugSmsg)
            printf("ScanMessage: Wallet is locked, storing message to scan later.\n");

        int rv;
        if ((rv = SecureMsgStoreUnscanned(pHeader, pPayload, nPayload)) != 0)
            return 1;

        return 3;
    };

    if (SecureMsgIsV2(pHeader))
        return SecureMsgScanV2(pHeader, pPayload, nPayload);

    std::string addressTo;
    MessageData msg; // placeholder
    bool fOwnMessage = false;

    for (std::vector<SecMsgAddress>::iterator it = smsgAddresses.begin(); it != smsgAddresses.end(); ++it)
    {
        if (!it->fReceiveEnabled)
            continue;

        CBitcoinAddress coinAddress(it->sAddress);
        addressTo = coinAddress.ToString();

        if (!it->fReceiveAnon)
        {
            // -- have to do full decrypt to see address from
            if (SecureMsgDecrypt(false, addressTo, pHeader, pPayload, nPayload, msg) == 0)
            {
                if (fDebugSmsg)
                    printf("Decrypted message with %s.\n", addressTo.c_str());

                if (msg.sFromAddress.compare("anon") != 0)
                    fOwnMessage = true;
                break;
            };
        } else
        {

            if (SecureMsgDecrypt(true, addressTo, pHeader, pPayload, nPayload, msg) == 0)
            {
                if (fDebugSmsg)
                    printf("Decrypted message with %s.\n", addressTo.c_str());

                fOwnMessage = true;
                break;
            };
        }
    };

    if (fOwnMessage && NyxHasBlocked())
    {
        // An anon-enabled match decrypts only the header; the sender needs a full decrypt.
        MessageData full;
        if (SecureMsgDecrypt(false, addressTo, pHeader, pPayload, nPayload, full) == 0
            && NyxIsBlocked(full.sFromAddress))
            return 0;
    }

    if (fOwnMessage && NyxHandleTyping(addressTo, pHeader, pPayload, nPayload, reportToGui))
        return 0;

    if (fOwnMessage)
    {
        // -- save to inbox
        SecureMessage* psmsg = (SecureMessage*) pHeader;
        std::string sPrefix("im");
        unsigned char chKey[18];
        memcpy(&chKey[0],  sPrefix.data(),    2);
        memcpy(&chKey[2],  &psmsg->timestamp, 8);
        memcpy(&chKey[10], pPayload,          8);

        SecMsgStored smsgInbox;
        smsgInbox.timeReceived  = GetTime();
        smsgInbox.status        = (SMSG_MASK_UNREAD) & 0xFF;
        smsgInbox.sAddrTo       = addressTo;

        // -- data may not be contiguous
        try {
            smsgInbox.vchMessage.resize(SMSG_HDR_LEN + nPayload);
        } catch (std::exception& e) {
            printf("SecureMsgScanMessage(): Could not resize vchData, %u, %s\n", SMSG_HDR_LEN + nPayload, e.what());
            return 1;
        };
        memcpy(&smsgInbox.vchMessage[0], pHeader, SMSG_HDR_LEN);
        memcpy(&smsgInbox.vchMessage[SMSG_HDR_LEN], pPayload, nPayload);

        bool fNew = false;
        {
            LOCK(cs_smsgDB);
            SecMsgDB dbInbox;

            if (dbInbox.Open("cw"))
            {
                if (dbInbox.ExistsSmesg(chKey))
                {
                    if (fDebugSmsg)
                        printf("Message already exists in inbox db.\n");
                } else
                {
                    fNew = dbInbox.WriteSmesg(chKey, smsgInbox);

                    if (reportToGui)
                        NotifySecMsgInboxChanged(smsgInbox);
                    printf("SecureMsg saved to inbox, received with %s.\n", addressTo.c_str());
                };
            };
        }

        // A signed delete wipes the sender's original.
        MessageData full;
        std::string text, ext;
        if (SecureMsgDecrypt(false, addressTo, pHeader, pPayload, nPayload, full) == 0
            && full.sFromAddress != "anon")
        {
            NyxSplitPlain(SecureMsgPlaintext(full), text, ext);
            NyxRecords r = NyxParseRecords(ext);
            if (fNew && r.fGroup)
                NyxQueueGroupCatchUp(addressTo, full.sFromAddress, r.group, smsgInbox.timeReceived);
            if (r.fDelete)
                SecureMsgWipeMid(full.sFromAddress, r.delMid);
        }
    };

    return 0;
};

int SecureMsgGetLocalKey(CKeyID& ckid, CPubKey& cpkOut)
{
    if (fDebugSmsg)
        printf("SecureMsgGetLocalKey()\n");

    CKey key;
    if (!pwalletMain->GetKey(ckid, key))
        return 4;

    cpkOut = key.GetPubKey();

    if (!cpkOut.IsValid()
        || !cpkOut.IsCompressed())
    {
        printf("Public key is invalid %s.\n", ValueString(cpkOut.Raw()).c_str());
        return 1;
    };

    return 0;
};

int SecureMsgGetLocalPublicKey(std::string& strAddress, std::string& strPublicKey)
{
    /* returns
        0 success,
        1 error
        2 invalid address
        3 address does not refer to a key
        4 address not in wallet
    */

    CBitcoinAddress address;
    if (!address.SetString(strAddress))
        return 2; // Invalid coin address

    CKeyID keyID;
    if (!address.GetKeyID(keyID))
        return 3;

    int rv;
    CPubKey pubKey;
    if ((rv = SecureMsgGetLocalKey(keyID, pubKey)) != 0)
        return rv;

    strPublicKey = EncodeBase58(pubKey.Raw());

    return 0;
};

int SecureMsgGetStoredKey(CKeyID& ckid, CPubKey& cpkOut)
{
    /* returns
        0 success,
        1 error
        2 public key not in database
    */
    if (fDebugSmsg)
        printf("SecureMsgGetStoredKey().\n");

    {
        LOCK(cs_smsgDB);
        SecMsgDB addrpkdb;

        if (!addrpkdb.Open("r"))
            return 1;

        if (!addrpkdb.ReadPK(ckid, cpkOut))
        {
            //printf("addrpkdb.Read failed: %s.\n", coinAddress.ToString().c_str());
            return 2;
        };
    }

    return 0;
};

int SecureMsgAddAddress(std::string& address, std::string& publicKey)
{
    /*
        Add address and matching public key to the database
        address and publicKey are in base58

        returns
            0 success
            1 error
            2 publicKey is invalid
            3 publicKey != address
            4 address is already in db
            5 address is invalid
    */

    CBitcoinAddress coinAddress(address);

    if (!coinAddress.IsValid())
    {
        printf("Address is not valid: %s.\n", address.c_str());
        return 5;
    };

    CKeyID hashKey;

    if (!coinAddress.GetKeyID(hashKey))
    {
        printf("coinAddress.GetKeyID failed: %s.\n", coinAddress.ToString().c_str());
        return 5;
    };

    std::vector<unsigned char> vchTest;
    DecodeBase58(publicKey, vchTest);
    CPubKey pubKey(vchTest);

    // -- check that public key matches address hash
    CPubKey pubKeyT(pubKey);
    if (!pubKeyT.IsValid())
    {
        printf("SetPubKey failed.\n");
        return 2;
    };

    CKeyID keyIDT = pubKeyT.GetID();

    CBitcoinAddress addressT(address);

    if (addressT.ToString().compare(address) != 0)
    {
        printf("Public key does not hash to address, addressT %s.\n", addressT.ToString().c_str());
        return 3;
    };

    return SecureMsgInsertAddress(hashKey, pubKey);
};

int SecureMsgRetrieve(SecMsgToken &token, std::vector<unsigned char>& vchData)
{
    if (fDebugSmsg)
        printf("SecureMsgRetrieve() %" PRId64".\n", token.timestamp);

    // -- has cs_smsg lock from SecureMsgReceiveData

    fs::path pathSmsgDir = GetDataDir() / "smsgStore";

    //printf("token.offset %" PRId64".\n", token.offset); // DEBUG
    int64_t bucket = token.timestamp - (token.timestamp % SMSG_BUCKET_LEN);
    unsigned int fileId = token.fileId > 0 ? token.fileId : 1;
    std::string fileName = BuildSmsgFileName(bucket, fileId, false);
    fs::path fullpath = pathSmsgDir / fileName;

    //printf("bucket %" PRId64".\n", bucket);
    //printf("bucket lld %lld.\n", bucket);
    //printf("fileName %s.\n", fileName.c_str());

    FILE *fp;
    errno = 0;
    if (!(fp = fopen(fullpath.string().c_str(), "rb")))
    {
        printf("Error opening file: %s\nPath %s\n", strerror(errno), fullpath.string().c_str());
        return 1;
    };

    errno = 0;
    if (fseek(fp, token.offset, SEEK_SET) != 0)
    {
        printf("fseek, strerror: %s.\n", strerror(errno));
        fclose(fp);
        return 1;
    };

    SecureMessage smsg;
    errno = 0;
    if (fread(smsg.Header(), sizeof(unsigned char), SMSG_HDR_LEN, fp) != (size_t)SMSG_HDR_LEN)
    {
        printf("fread header failed: %s\n", strerror(errno));
        fclose(fp);
        return 1;
    };

    if (smsg.nPayload > SecureMsgPayloadCap(smsg.Header()) || (SecureMsgIsV2(smsg.Header()) && !fNyxV2))
    {
        printf("SecureMsgRetrieve(): stored nPayload %u refused\n", smsg.nPayload);
        fclose(fp);
        return 1;
    };

    try {
        vchData.resize(SMSG_HDR_LEN + smsg.nPayload);
    } catch (std::exception& e) {
        printf("SecureMsgRetrieve(): Could not resize vchData, %u, %s\n", SMSG_HDR_LEN + smsg.nPayload, e.what());
        return 1;
    };

    memcpy(&vchData[0], smsg.Header(), SMSG_HDR_LEN);
    errno = 0;
    if (fread(&vchData[SMSG_HDR_LEN], sizeof(unsigned char), smsg.nPayload, fp) != smsg.nPayload)
    {
        printf("fread data failed: %s. Wanted %u bytes.\n", strerror(errno), smsg.nPayload);
        fclose(fp);
        return 1;
    };


    fclose(fp);

    return 0;
};

int SecureMsgReceive(CNode* pfrom, std::vector<unsigned char>& vchData)
{
    if (fDebugSmsg)
        printf("SecureMsgReceive().\n");

    if (vchData.size() < 12) // nBunch4 + timestamp8
    {
        printf("Error: not enough data.\n");
        return 1;
    };

    uint32_t nBunch;
    int64_t bktTime;

    memcpy(&nBunch, &vchData[0], 4);
    memcpy(&bktTime, &vchData[4], 8);


    // -- check bktTime ()
    //    bucket may not exist yet - will be created when messages are added
    int64_t now = GetTime();
    if (bktTime > now + SMSG_TIME_LEEWAY)
    {
        if (fDebugSmsg)
            printf("bktTime > now.\n");
        // misbehave?
        return 1;
    } else
    if (bktTime < now - SMSG_RETENTION)
    {
        if (fDebugSmsg)
            printf("bktTime < now - SMSG_RETENTION.\n");
        // misbehave?
        return 1;
    };

    std::map<int64_t, SecMsgBucket>::iterator itb;

    if (nBunch == 0 || nBunch > 500)
    {
        printf("Error: Invalid no. messages received in bunch %u, for bucket %" PRId64".\n", nBunch, bktTime);
        pfrom->Misbehaving(1, "smsgData invalid bunch size");

        // A failed delivery keeps the lock, so it times out and the peer is ignored.
        return 1;
    };

    uint32_t n = 12;
    bool fFailed = false;

    for (uint32_t i = 0; i < nBunch; ++i)
    {
        // Unsigned, so an n past the end wraps instead of comparing small.
        if (n > vchData.size() || vchData.size() - n < SMSG_HDR_LEN)
        {
            printf("Error: not enough data sent, n = %u.\n", n);
            pfrom->Misbehaving(1, "smsgData short bunch");
            fFailed = true;
            break;
        };

        SecureMessage* psmsg = (SecureMessage*) &vchData[n];

        // nPayload is peer-supplied; the payload must be fully buffered before the
        // validator reads it.
        const uint64_t nDeclared =
            (uint64_t)SMSG_HDR_LEN + (uint64_t)psmsg->nPayload;
        if ((uint64_t)(vchData.size() - n) < nDeclared)
        {
            printf("Error: message payload runs past the data sent, n = %u.\n", n);
            pfrom->Misbehaving(1, "smsgData truncated message");
            fFailed = true;
            break;
        };

        if (fNyxV2 && psmsg->version[0] == 2 && !SecureMsgPeerV2(pfrom))
        {
            n += (uint32_t)nDeclared;
            continue;
        };

        int rv;
        if ((rv = SecureMsgValidate(&vchData[n], &vchData[n + SMSG_HDR_LEN], psmsg->nPayload)) != 0)
        {
            // message dropped
            if (rv == 2) // invalid proof of work
            {
                pfrom->Misbehaving(10, "smsgData invalid proof of work");
            } else
            {
                pfrom->Misbehaving(1, "smsgData invalid message");
            };
            continue;
        };

        if (psmsg->version[0] == 2 && psmsg->version[1] == 1)
        {
            SecureMsgV2PublicIntake(pfrom, &vchData[n], &vchData[n + SMSG_HDR_LEN], psmsg->nPayload, NULL);
            {
                const int64_t ts = psmsg->GetTimestamp();
                const int64_t bkt = ts - (ts % SMSG_BUCKET_LEN);
                LOCK(cs_smsg);
                SecMsgBucket& b = smsgBuckets[bkt];
                b.expand(bkt);
                b.refuseToken(SecMsgToken(ts, &vchData[n + SMSG_HDR_LEN], psmsg->nPayload, 0, 1, 1));
            }
            n += (uint32_t)nDeclared;
            continue;
        };

        // -- store message, but don't hash bucket
        if (SecureMsgStore(&vchData[n], &vchData[n + SMSG_HDR_LEN], psmsg->nPayload, false) != 0)
        {
            // message dropped
            break; // continue?
        };

        if (SecureMsgScanMessage(&vchData[n], &vchData[n + SMSG_HDR_LEN], psmsg->nPayload, true) != 0)
        {
            // message recipient is not this node (or failed)
        };

        n += (uint32_t)nDeclared;   // bounded against the buffer above
    };

    // -- if messages have been added, bucket must exist now
    itb = smsgBuckets.find(bktTime);
    if (itb == smsgBuckets.end())
    {
        if (fDebugSmsg)
            printf("Don't have bucket %" PRId64".\n", bktTime);
        return 1;
    };

    itb->second.hashBucket();
    if (fFailed)
        return 1;

    // Only the peer the bucket is locked for releases it.
    if (itb->second.nLockCount > 0 && itb->second.nLockPeerId == pfrom->smsgData.nPeerId)
    {
        itb->second.nLockCount  = 0;
        itb->second.nLockPeerId = 0;
    };

    return 0;
};

int SecureMsgStoreUnscanned(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload)
{
    /*
    When the wallet is locked a copy of each received message is stored to be scanned later if wallet is unlocked
    */

    if (fDebugSmsg)
        printf("SecureMsgStoreUnscanned()\n");

    if (!pHeader
        || !pPayload)
    {
        printf("Error: null pointer to header or payload.\n");
        return 1;
    };

    SecureMessage* psmsg = (SecureMessage*) pHeader;

    fs::path pathSmsgDir;
    try {
        pathSmsgDir = GetDataDir() / "smsgStore";
        fs::create_directory(pathSmsgDir);
    } catch (const boost::filesystem::filesystem_error& ex)
    {
        printf("Error: Failed to create directory %s - %s\n", pathSmsgDir.string().c_str(), ex.what());
        return 1;
    };

    int64_t now = GetTime();
    if (psmsg->GetTimestamp() > now + SMSG_TIME_LEEWAY)
    {
        printf("Message > now.\n");
        return 1;
    } else
    if (psmsg->GetTimestamp() < now - SMSG_RETENTION)
    {
        printf("Message < SMSG_RETENTION.\n");
        return 1;
    };

    const int64_t nMsgTimeA = psmsg->GetTimestamp();
    int64_t bucket = nMsgTimeA - (nMsgTimeA % SMSG_BUCKET_LEN);

    unsigned int fileId = 1;
    fs::path fullpath;
    if (!SelectSmsgFile(pathSmsgDir, bucket, nPayload, true, fileId, fullpath))
    {
        printf("SecureMsgStoreUnscanned: could not select storage file.\n");
        return 1;
    }

    FILE *fp;
    errno = 0;
    if (!(fp = fopen(fullpath.string().c_str(), "ab")))
    {
        printf("Error opening file: %s\n", strerror(errno));
        return 1;
    };

    if (fwrite(pHeader, sizeof(unsigned char), SMSG_HDR_LEN, fp) != (size_t)SMSG_HDR_LEN
        || fwrite(pPayload, sizeof(unsigned char), nPayload, fp) != nPayload)
    {
        printf("fwrite failed: %s\n", strerror(errno));
        fclose(fp);
        return 1;
    };

    fflush(fp);
#ifndef WIN32
    fsync(fileno(fp));
#else
    _commit(_fileno(fp));
#endif
    fclose(fp);

    return 0;
};


int SecureMsgStore(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload, bool fUpdateBucket)
{
    if (fDebugSmsg)
        printf("SecureMsgStore()\n");

    if (!pHeader
        || !pPayload)
    {
        printf("Error: null pointer to header or payload.\n");
        return 1;
    };

    SecureMessage* psmsg = (SecureMessage*) pHeader;


    long int ofs;
    fs::path pathSmsgDir;
    try {
        pathSmsgDir = GetDataDir() / "smsgStore";
        fs::create_directory(pathSmsgDir);
    } catch (const boost::filesystem::filesystem_error& ex)
    {
        printf("Error: Failed to create directory %s - %s\n", pathSmsgDir.string().c_str(), ex.what());
        return 1;
    };

    int64_t now = GetTime();
    if (psmsg->GetTimestamp() > now + SMSG_TIME_LEEWAY)
    {
        printf("Message > now.\n");
        return 1;
    } else
    if (psmsg->GetTimestamp() < now - SMSG_RETENTION)
    {
        printf("Message < SMSG_RETENTION.\n");
        return 1;
    };

    const int64_t nMsgTimeB = psmsg->GetTimestamp();
    int64_t bucket = nMsgTimeB - (nMsgTimeB % SMSG_BUCKET_LEN);

    {
        LOCK(cs_smsg);

        unsigned int fileId = 1;
        fs::path fullpath;
        if (!SelectSmsgFile(pathSmsgDir, bucket, nPayload, false, fileId, fullpath))
        {
            printf("SecureMsgStore: could not select storage file.\n");
            return 1;
        }

        SecMsgToken token(psmsg->GetTimestamp(), pPayload, nPayload, 0, fileId, SecureMsgIsV2(pHeader) ? 1 : 0);

        // Expand compacted bucket if needed before accessing tokens
        smsgBuckets[bucket].expand(bucket);

        std::set<SecMsgToken>& tokenSet = smsgBuckets[bucket].setTokens;
        std::set<SecMsgToken>::iterator it;
        it = tokenSet.find(token);
        if (it != tokenSet.end())
        {
            printf("Already have message.\n");
            if (fDebugSmsg)
            {
                printf("nPayload: %u\n", nPayload);
                printf("bucket: %" PRId64"\n", bucket);

                printf("message ts: %" PRId64, token.timestamp);
                std::vector<unsigned char> vchShow;
                vchShow.resize(8);
                memcpy(&vchShow[0], token.sample, 8);
                printf(" sample %s\n", ValueString(vchShow).c_str());
                /*
                printf("\nmessages in bucket:\n");
                for (it = tokenSet.begin(); it != tokenSet.end(); ++it)
                {
                    printf("message ts: %" PRId64, (*it).timestamp);
                    vchShow.resize(8);
                    memcpy(&vchShow[0], (*it).sample, 8);
                    printf(" sample %s\n", ValueString(vchShow).c_str());
                };
                */
            };
            return 1;
        };

        FILE *fp;
        errno = 0;
        if (!(fp = fopen(fullpath.string().c_str(), "ab")))
        {
            printf("Error opening file: %s\n", strerror(errno));
            return 1;
        };

        // -- on windows ftell will always return 0 after fopen(ab), call fseek to set.
        errno = 0;
        if (fseek(fp, 0, SEEK_END) != 0)
        {
            printf("Error fseek failed: %s\n", strerror(errno));
            fclose(fp);
            return 1;
        };


        ofs = ftell(fp);

        token.offset = ofs;
        std::pair<std::set<SecMsgToken>::iterator, bool> insertResult;
        try {
            insertResult = smsgBuckets[bucket].insertToken(token);
        } catch (const std::exception& e) {
            printf("SecureMsgStore: token insert failed: %s\n", e.what());
            fclose(fp);
            return 1;
        }

        if (fwrite(pHeader, sizeof(unsigned char), SMSG_HDR_LEN, fp) != (size_t)SMSG_HDR_LEN
            || fwrite(pPayload, sizeof(unsigned char), nPayload, fp) != nPayload)
        {
            printf("fwrite failed: %s\n", strerror(errno));
            if (insertResult.second)
                smsgBuckets[bucket].eraseToken(insertResult.first);
            fclose(fp);
            return 1;
        };

        fflush(fp);
#ifndef WIN32
        fsync(fileno(fp));
#else
        _commit(_fileno(fp));
#endif
        fclose(fp);

        if (fUpdateBucket)
            smsgBuckets[bucket].hashBucket();
    };

    //if (fDebugSmsg)
    printf("SecureMsg added to bucket %" PRId64".\n", bucket);
    return 0;
};

int SecureMsgStore(SecureMessage& smsg, bool fUpdateBucket)
{
    return SecureMsgStore(smsg.Header(), smsg.pPayload, smsg.nPayload, fUpdateBucket);
};

int SecureMsgValidate(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload)
{
    /*
    returns
        0 success
        1 error
        2 invalid hash
        3 checksum mismatch
        4 invalid version
        5 payload is too large
    */
    SecureMessage* psmsg = (SecureMessage*) pHeader;

    if (psmsg->version[0] == 2 && fNyxV2)
    {
        if (psmsg->version[1] > 1 || psmsg->flags != 0)
            return 4;
        if (nPayload > SMSG_V2_MAX_PAYLOAD)
            return 5;
        if (nPayload < SMSG_V2_PUBLIC_MIN)
            return 1;
        if (psmsg->version[1] == 1)
        {
            static const unsigned char zero[33] = {0};
            if (memcmp(psmsg->iv, zero, sizeof(psmsg->iv)) != 0 || memcmp(psmsg->cpkR, zero, sizeof(psmsg->cpkR)) != 0)
                return 4;
            unsigned char mac[32];
            SHA256_CTX ctxMac;
            SHA256_Init(&ctxMac);
            SHA256_Update(&ctxMac, psmsg->timestamp, sizeof(psmsg->timestamp));
            SHA256_Update(&ctxMac, pPayload, nPayload);
            SHA256_Final(mac, &ctxMac);
            if (SecureMemcmp(mac, psmsg->mac, 32) != 0)
                return 3;
        }
    } else
    {
        if (psmsg->version[0] != 1)
            return 4;

        if (nPayload > SMSG_MAX_MSG_WORST)
            return 5;
    }

    unsigned char sha256Hash[32];

    uint32_t nonse;
    memcpy(&nonse, &psmsg->nonse[0], 4);

    if (fDebugSmsg)
        printf("SecureMsgValidate() nonse %u.\n", nonse);

    HMAC_CTX* ctx = HMAC_CTX_new();
    if (!ctx)
    {
        if (fDebugSmsg)
            printf("HMAC context allocation failed.\n");
        return 1;
    }

    bool fHmacOk = SecureMsgComputeProofHashWithContext(
        ctx, *psmsg, pPayload, nPayload, false, sha256Hash);
    bool fChecksumMatch = fHmacOk &&
        SecureMemcmp(psmsg->hash, sha256Hash, 4) == 0;
    bool fLegacyTranscript = false;

    // OpenSSL < 1.1 receivers historically checked header || payload while
    // all senders generated header || payload || payload.  Prefer the sender
    // transcript, then accept the one-pass form only as a receive fallback.
    if (fHmacOk && !fChecksumMatch && psmsg->version[0] == 1)
    {
        fHmacOk = SecureMsgComputeProofHashWithContext(
            ctx, *psmsg, pPayload, nPayload, true, sha256Hash);
        fChecksumMatch = fHmacOk &&
            SecureMemcmp(psmsg->hash, sha256Hash, 4) == 0;
        fLegacyTranscript = fChecksumMatch;
    }
    HMAC_CTX_free(ctx);

    if (!fHmacOk)
    {
        if (fDebugSmsg)
            printf("HMAC error.\n");
        return 1;
    }

    if (!fChecksumMatch)
    {
        if (fDebugSmsg)
            printf("Checksum mismatch.\n");
        return 3;
    }

    if (!SecureMsgProofMeetsTargetFor(pHeader, sha256Hash))
        return 2;

    if (fDebugSmsg)
    {
        if (fLegacyTranscript)
            printf("Hash Valid (legacy single-payload transcript).\n");
        else
            printf("Hash Valid.\n");
    }
    return 0;
};

int SecureMsgSetHash(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload)
{
    /*  proof of work and checksum

        May run in a thread, if shutdown detected, return.

        returns:
            0 success
            1 error
            2 stopped due to node shutdown

    */

    SecureMessage* psmsg = (SecureMessage*) pHeader;

    int64_t nStart = GetTimeMillis();
    unsigned char sha256Hash[32];
    bool found = false;
    uint32_t nonse = 0;
    HMAC_CTX* ctx = HMAC_CTX_new();
    if (ctx)
    {
        for (;;)
        {
            if (!fSecMsgEnabled)
                break;

            memcpy(&psmsg->nonse[0], &nonse, 4);
            if (!SecureMsgComputeProofHashWithContext(
                    ctx, *psmsg, pPayload, nPayload, false, sha256Hash))
            {
                break;
            }

            if (SecureMsgProofMeetsTargetFor(pHeader, sha256Hash))
            {
                found = true;
                break;
            }

            if (nonse >= 4294967295U)
            {
                if (fDebugSmsg)
                    printf("No match %u\n", nonse);
                break;
            }
            nonse++;
        }
        HMAC_CTX_free(ctx);
    }

    if (!fSecMsgEnabled)
    {
        if (fDebugSmsg)
            printf("SecureMsgSetHash() stopped, shutdown detected.\n");
        return 2;
    };

    if (!found)
    {
        if (fDebugSmsg)
            printf("SecureMsgSetHash() failed, took %" PRId64" ms, nonse %u\n", GetTimeMillis() - nStart, nonse);
        return 1;
    };

    memcpy(psmsg->hash, sha256Hash, 4);
    //memcpy(psmsg->hash, &vchHash[0], 4);

    if (fDebugSmsg)
        printf("SecureMsgSetHash() took %" PRId64" ms, nonse %u\n", GetTimeMillis() - nStart, nonse);

    return 0;
};

int SecureMsgEncrypt(SecureMessage& smsg, std::string& addressFrom, std::string& addressTo, std::string& message, int64_t nTimestamp)
{
    /* Create a secure message

        Using similar method to bitmessage.
        If bitmessage is secure this should be too.
        https://bitmessage.org/wiki/Encryption

        Some differences:
        bitmessage seems to use curve sect283r1
        *coin addresses use secp256k1

        returns
            2       message is too long.
            3       addressFrom is invalid.
            4       addressTo is invalid.
            5       Could not get public key for addressTo.
            6       ECDH_compute_key failed
            7       Could not get private key for addressFrom.
            8       Could not allocate memory.
            9       Could not compress message data.
            10      Could not generate MAC.
            11      Encrypt failed.
    */

    if (fDebugSmsg)
        printf("SecureMsgEncrypt(%s, %s, ...)\n", addressFrom.c_str(), addressTo.c_str());


    if (message.size() > SMSG_MAX_MSG_BYTES)
    {
        printf("Message is too long, %" PRIszu".\n", message.size());
        return 2;
    };

    smsg.version[0] = 1;
    smsg.version[1] = 1;
    smsg.flags      = 0;    // reserved; no reader assigns meaning to it yet
    smsg.SetTimestamp(nTimestamp ? nTimestamp : GetTime());


    bool fSendAnonymous;
    CBitcoinAddress coinAddrFrom;
    CKeyID ckidFrom;
    CKey keyFrom;

    if (addressFrom.compare("anon") == 0)
    {
        fSendAnonymous = true;

    } else
    {
        fSendAnonymous = false;

        if (!coinAddrFrom.SetString(addressFrom))
        {
            printf("addressFrom is not valid.\n");
            return 3;
        };

        if (!coinAddrFrom.GetKeyID(ckidFrom))
        {
            printf("coinAddrFrom.GetKeyID failed: %s.\n", coinAddrFrom.ToString().c_str());
            return 3;
        };
    };


    CBitcoinAddress coinAddrDest;
    CKeyID ckidDest;

    if (!coinAddrDest.SetString(addressTo))
    {
        printf("addressTo is not valid.\n");
        return 4;
    };

    if (!coinAddrDest.GetKeyID(ckidDest))
    {
        printf("coinAddrDest.GetKeyID failed: %s.\n", coinAddrDest.ToString().c_str());
        return 4;
    };

    // -- public key K is the destination address
    CPubKey cpkDestK;
    if (SecureMsgGetStoredKey(ckidDest, cpkDestK) != 0
        && SecureMsgGetLocalKey(ckidDest, cpkDestK) != 0) // maybe it's a local key (outbox?)
    {
        printf("Could not get public key for destination address.\n");
        return 5;
    };


    // -- Generate 16 random bytes as IV.
    RandAddSeedPerfmon();
    if (RAND_bytes(&smsg.iv[0], 16) != 1)
    {
        printf("SecureMsgEncrypt: RAND_bytes failed for IV generation\n");
        return 11;
    }
    // The IV stays fully random: it travels in cleartext, and any counter in it would let
    // observers order and count one sender's messages.


    // -- Generate a new random EC key pair with private key called r and public key called R.
    CKey keyR;
    keyR.MakeNewKey(true); // make compressed key

    CECKey ecKeyR;
    ecKeyR.SetSecretBytes(keyR.begin());

    // -- Do an EC point multiply with public key K and private key r. This gives you public key P.
    CECKey ecKeyK;
    if (!ecKeyK.SetPubKey(cpkDestK))
    {
        printf("Could not set pubkey for K: %s.\n", ValueString(cpkDestK.Raw()).c_str());
        return 4; // address to is invalid
    };

    // Validate destination public key is on curve
    {
        EC_KEY *eccheck = ecKeyK.GetECKey();
        if (eccheck && !EC_KEY_check_key(eccheck))
        {
            printf("SecureMsgEncrypt: destination pubkey failed on-curve validation\n");
            return 4;
        }
    }

    std::vector<unsigned char> vchP;
    vchP.resize(32);
    EC_KEY* pkeyr = ecKeyR.GetECKey();
    EC_KEY* pkeyK = ecKeyK.GetECKey();

    // always seems to be 32, worth checking?
    //int field_size = EC_GROUP_get_degree(EC_KEY_get0_group(pkeyr));
    //int secret_len = (field_size+7)/8;
    //printf("secret_len %d.\n", secret_len);

    // -- ECDH_compute_key returns the same P if fed compressed or uncompressed public keys
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    ECDH_set_method(pkeyr, ECDH_OpenSSL());
#else
     EC_KEY_set_method(pkeyr, EC_KEY_OpenSSL());
#endif
    int lenP = ECDH_compute_key(&vchP[0], 32, EC_KEY_get0_public_key(pkeyK), pkeyr, NULL);

    if (lenP != 32)
    {
        printf("ECDH_compute_key failed, lenP: %d.\n", lenP);
        return 6;
    };

    CPubKey cpkR = keyR.GetPubKey();
    if (!cpkR.IsValid()
        || !cpkR.IsCompressed())
    {
        printf("Could not get public key for key R.\n");
        return 1;
    };

    memcpy(smsg.cpkR, &cpkR.Raw()[0], 33);


    // -- Use public key P and calculate the SHA512 hash H.
    //    The first 32 bytes of H are called key_e and the last 32 bytes are called key_m.
    std::vector<unsigned char> vchHashed;
    vchHashed.resize(64); // 512
    SHA512(&vchP[0], vchP.size(), (unsigned char*)&vchHashed[0]);
    std::vector<unsigned char> key_e(&vchHashed[0], &vchHashed[0]+32);
    std::vector<unsigned char> key_m(&vchHashed[32], &vchHashed[32]+32);


    std::vector<unsigned char> vchPayload;
    std::vector<unsigned char> vchCompressed;
    unsigned char* pMsgData;
    uint32_t lenMsgData;

    uint32_t lenMsg = message.size();
    if (lenMsg > 128)
    {
        // -- only compress if over 128 bytes
        int worstCase = LZ4_compressBound(message.size());
        try {
            vchCompressed.resize(worstCase);
        } catch (std::exception& e) {
            printf("vchCompressed.resize %u threw: %s.\n", worstCase, e.what());
            return 8;
        };

        int lenComp = LZ4_compress((char*)message.c_str(), (char*)&vchCompressed[0], lenMsg);
        if (lenComp < 1)
        {
            printf("Could not compress message data.\n");
            return 9;
        };

        pMsgData = &vchCompressed[0];
        lenMsgData = lenComp;

    } else
    {
        // -- no compression
        pMsgData = (unsigned char*)message.c_str();
        lenMsgData = lenMsg;
    };

    if (fSendAnonymous)
    {
        try {
            vchPayload.resize(SMSG_PL_HDR_LEN_ANON + lenMsgData);
        } catch (std::exception& e) {
            printf("vchPayload.resize %u threw: %s.\n", SMSG_PL_HDR_LEN_ANON + lenMsgData, e.what());
            return 8;
        };

        memcpy(&vchPayload[SMSG_PL_HDR_LEN_ANON], pMsgData, lenMsgData);

        vchPayload[0] = 250; // id as anonymous message
        // -- next 4 bytes are unused - there to ensure encrypted payload always > 8 bytes
        memcpy(&vchPayload[5], &lenMsg, 4); // length of uncompressed plain text
    } else
    {
        try {
            vchPayload.resize(SMSG_PL_HDR_LEN + lenMsgData);
        } catch (std::exception& e) {
            printf("vchPayload.resize %u threw: %s.\n", SMSG_PL_HDR_LEN + lenMsgData, e.what());
            return 8;
        };
        memcpy(&vchPayload[SMSG_PL_HDR_LEN], pMsgData, lenMsgData);
        // -- compact signature proves ownership of from address and allows the public key to be recovered, recipient can always reply.
        if (!pwalletMain->GetKey(ckidFrom, keyFrom))
        {
            printf("Could not get private key for addressFrom.\n");
            return 7;
        };

        // -- sign the plaintext
        std::vector<unsigned char> vchSignature;
        vchSignature.resize(65);
        keyFrom.SignCompact(Hash(message.begin(), message.end()), vchSignature);

        // -- Save some bytes by sending address raw
        vchPayload[0] = (static_cast<CBitcoinAddress_B*>(&coinAddrFrom))->getVersion(); // vchPayload[0] = coinAddrDest.nVersion;
        memcpy(&vchPayload[1], (static_cast<CKeyID_B*>(&ckidFrom))->GetPPN(), 20); // memcpy(&vchPayload[1], ckidDest.pn, 20);

        memcpy(&vchPayload[1+20], &vchSignature[0], vchSignature.size());
        memcpy(&vchPayload[1+20+65], &lenMsg, 4); // length of uncompressed plain text
    };


    SecMsgCrypter crypter;
    crypter.SetKey(key_e, smsg.iv);
    std::vector<unsigned char> vchCiphertext;

    if (!crypter.Encrypt(&vchPayload[0], vchPayload.size(), vchCiphertext))
    {
        printf("crypter.Encrypt failed.\n");
        return 11;
    };

    try {
        smsg.pPayload = new unsigned char[vchCiphertext.size()];
    } catch (std::exception& e)
    {
        printf("Could not allocate pPayload, exception: %s.\n", e.what());
        return 8;
    };

    memcpy(smsg.pPayload, &vchCiphertext[0], vchCiphertext.size());
    smsg.nPayload = vchCiphertext.size();


    // -- Calculate a 32 byte MAC with HMACSHA256, using key_m as salt
    //    Message authentication code, (hash of timestamp + destination + payload)
    if (!SecureMsgComputeMessageMAC(&key_m[0], smsg, smsg.pPayload,
                                    smsg.nPayload, smsg.mac))
    {
        printf("Could not generate MAC.\n");
        return 10;
    };

    // Cleanse key material from memory
    OPENSSL_cleanse(&vchP[0], vchP.size());
    OPENSSL_cleanse(&vchHashed[0], vchHashed.size());
    OPENSSL_cleanse(&key_e[0], key_e.size());
    OPENSSL_cleanse(&key_m[0], key_m.size());

    return 0;
};

// ---------------------------------------------------------------------------
// Dandelion++ Stem Relay for Secure Messages
// ---------------------------------------------------------------------------

bool SecureMsgStemRelay(unsigned char* pHeader, unsigned char* pPayload, uint32_t nPayload)
{
    if (!dandelionState.IsEnabled())
        return false;

    // Compute message hash for stem state tracking
    CHashWriter hasher(SER_GETHASH, 0);
    hasher.write((const char*)pHeader, SMSG_HDR_LEN);
    hasher.write((const char*)pPayload, nPayload);
    uint256 msgHash = hasher.GetHash();

    // Build the stem message payload: raw header + payload (no framing)
    std::vector<unsigned char> vchStem(SMSG_HDR_LEN + nPayload);
    memcpy(&vchStem[0], pHeader, SMSG_HDR_LEN);
    memcpy(&vchStem[SMSG_HDR_LEN], pPayload, nPayload);

    // Track in stem state for timeout fallback (capped at 10K entries)
    {
        LOCK(cs_smsgStem);
        if (mapSmsgStemState.size() >= 10000)
            return false; // stem state full — let caller fluff directly
        SmsgStemEntry entry;
        entry.vchMessage = vchStem;
        entry.nStemStartTime = GetTime();
        // Randomize stem timeout per-message (30-60s) to prevent timing correlation
        unsigned char rndByte[1];
        if (RAND_bytes(rndByte, 1) == 1)
            entry.nStemStartTime -= (rndByte[0] % 15); // effectively 30-45s timeout with base 45s
        entry.fRelayed = false;
        mapSmsgStemState[msgHash] = entry;
    }

    // Select stem peer and relay
    LOCK(cs_vNodes);
    std::vector<int> vPeerIds;
    for (CNode* pnode : vNodes)
        vPeerIds.push_back(pnode->GetId());

    dandelionRouter.UpdateEpoch(GetTime(), vPeerIds);
    int nStemPeerId = dandelionRouter.GetStemPeer(uint256());

    if (nStemPeerId < 0)
    {
        // No stem peer available — clean up and let caller fluff
        LOCK(cs_smsgStem);
        mapSmsgStemState.erase(msgHash);
        return false;
    }

    for (CNode* pnode : vNodes)
    {
        if (pnode->GetId() == nStemPeerId && !pnode->fDisconnect &&
            pnode->hSocket != INVALID_SOCKET && pnode->fRelayTxes)
        {
            pnode->PushMessage("smsgStem", vchStem);
            {
                LOCK(cs_smsgStem);
                if (mapSmsgStemState.count(msgHash))
                    mapSmsgStemState[msgHash].fRelayed = true;
            }
            if (fDebugSmsg)
                printf("SecureMsgStemRelay: stem to peer %d (hash=%s)\n",
                       nStemPeerId, msgHash.ToString().substr(0, 16).c_str());
            return true;
        }
    }

    // Stem peer not usable — clean up and let caller fluff
    {
        LOCK(cs_smsgStem);
        mapSmsgStemState.erase(msgHash);
    }
    if (fDebugSmsg)
        printf("SecureMsgStemRelay: stem peer unavailable, fluff fallback peer=%d hash=%s\n",
               nStemPeerId, msgHash.ToString().substr(0, 16).c_str());
    return false;
}

bool SecureMsgHandleStem(CNode* pfrom, std::vector<unsigned char>& vchData)
{
    // Validate: must be header + at least one whole ciphertext block
    if (vchData.size() < SMSG_HDR_LEN + SMSG_MIN_PAYLOAD_LEN)
    {
        printf("SecureMsgHandleStem: message too small (%zu)\n", vchData.size());
        return false;
    }

    unsigned char* pHeader = &vchData[0];
    unsigned char* pPayload = &vchData[SMSG_HDR_LEN];
    uint32_t nPayload = vchData.size() - SMSG_HDR_LEN;
    SecureMessage* psmsg = (SecureMessage*)pHeader;

    // v2 objects are relayed through buckets only.
    if (fNyxV2 && psmsg->version[0] == 2)
        return false;

    // Validate PoW (light penalty for stem — protocol upgrade tolerance)
    if (SecureMsgValidate(pHeader, pPayload, nPayload) != 0)
    {
        printf("SecureMsgHandleStem: PoW validation failed\n");
        pfrom->Misbehaving(1, "smsgStem invalid proof of work");
        return false;
    }

    // Compute message hash
    CHashWriter hasher(SER_GETHASH, 0);
    hasher.write((const char*)pHeader, SMSG_HDR_LEN);
    hasher.write((const char*)pPayload, nPayload);
    uint256 msgHash = hasher.GetHash();

    // Check if we've already seen this message (prevent loops)
    {
        LOCK(cs_smsgStem);
        if (mapSmsgStemState.count(msgHash))
            return true; // already processed
    }

    // A stem hop may be the recipient: deliver locally, relay unchanged.
    if (!pwalletMain->IsLocked())
        SecureMsgScanMessage(pHeader, pPayload, nPayload, true);

    // Decide: continue stem or fluff?
    CDandelionTxState dummyState;
    bool shouldFluff = dandelionRouter.ShouldFluff(dummyState);

    if (!shouldFluff && dandelionState.IsEnabled())
    {
        // Continue stem: forward to our stem peer
        if (SecureMsgStemRelay(pHeader, pPayload, nPayload))
        {
            if (fDebugSmsg)
                printf("SecureMsgHandleStem: stem continuation (hash=%s)\n",
                       msgHash.ToString().substr(0, 16).c_str());
            return true;
        }
        // Stem relay failed — fall through to fluff
    }

    // Fluff: store in bucket system for normal relay
    {
        LOCK(cs_smsg);
        if (SecureMsgStore(pHeader, pPayload, nPayload, true) != 0)
        {
            printf("SecureMsgHandleStem: could not store message in buckets\n");
            return false;
        }
    }

    // Scan for self-delivery
    SecureMsgScanMessage(pHeader, pPayload, nPayload, true);

    if (fDebugSmsg)
        printf("SecureMsgHandleStem: fluffed message (hash=%s)\n",
               msgHash.ToString().substr(0, 16).c_str());

    return true;
}

void SecureMsgCheckStemTimeouts()
{
    // Collect timed-out entries under cs_smsgStem, then release BEFORE taking cs_smsg.
    // This prevents ABBA deadlock: P2P handler holds cs_smsg then cs_smsgStem,
    // so we must NOT hold cs_smsgStem while taking cs_smsg.
    // Lock ordering: cs_smsg > cs_smsgStem (always)

    std::vector<SmsgStemEntry> vExpired;

    {
        LOCK(cs_smsgStem);
        int64_t nNow = GetTime();

        for (auto it = mapSmsgStemState.begin(); it != mapSmsgStemState.end(); )
        {
            if (nNow - it->second.nStemStartTime >= SMSG_STEM_TIMEOUT)
            {
                vExpired.push_back(it->second);
                it = mapSmsgStemState.erase(it);
            }
            else
            {
                ++it;
            }
        }
    }
    // cs_smsgStem released — safe to take cs_smsg now

    for (SmsgStemEntry& entry : vExpired)
    {
        unsigned char* pH = NULL;
        unsigned char* pP = NULL;
        uint32_t nP = 0;
        if (!SecureMsgSplitStored(entry.vchMessage, pH, pP, nP))
            continue;

        {
            LOCK(cs_smsg);
            SecureMsgStore(pH, pP, nP, true);
        }
        SecureMsgScanMessage(pH, pP, nP, true);

        if (fDebugSmsg)
            printf("SecureMsgCheckStemTimeouts: fluffed timed-out stem\n");
    }
}


int SecureMsgSend(std::string& addressFrom, std::string& addressTo, std::string& message, std::string& sError,
                  int64_t nTimestamp, bool fOutbox)
{
    /* Encrypt secure message, and place it on the network
        Make a copy of the message to sender's first address and place in send queue db
        proof of work thread will pick up messages from  send queue db

    */

    if (fDebugSmsg)
        printf("SecureMsgSend(%s, %s, ...)\n", addressFrom.c_str(), addressTo.c_str());

    // Fail closed when messaging is off; otherwise the message is queued but never sent
    // (no PoW thread) while callers report success.
    if (!fSecMsgEnabled)
    {
        sError = "Secure messaging is disabled on this node. "
                 "Set smsg=1 in innova.conf (or run smsgenable) to turn it on.";
        printf("SecureMsgSend: refused, secure messaging is disabled.\n");
        return 12;
    };

    if (pwalletMain->IsLocked())
    {
        sError = "Wallet is locked, wallet must be unlocked to send and recieve messages.";
        printf("Wallet is locked, wallet must be unlocked to send and recieve messages.\n");
        return 1;
    };

    if (message.size() > SMSG_MAX_MSG_BYTES)
    {
        std::ostringstream oss;
        oss << message.size() << " > " << SMSG_MAX_MSG_BYTES;
        sError = "Message is too long, " + oss.str();
        printf("Message is too long, %" PRIszu".\n", message.size());
        return 1;
    };


    int rv;
    SecureMessage smsg;

    if ((rv = SecureMsgEncrypt(smsg, addressFrom, addressTo, message, nTimestamp)) != 0)
    {
        printf("SecureMsgSend(), encrypt for recipient failed.\n");

        switch(rv)
        {
            case 2:  sError = "Message is too long.";                       break;
            case 3:  sError = "Invalid addressFrom.";                       break;
            case 4:  sError = "Invalid addressTo.";                         break;
            case 5:  sError = "Could not get public key for addressTo.";    break;
            case 6:  sError = "ECDH_compute_key failed.";                   break;
            case 7:  sError = "Could not get private key for addressFrom."; break;
            case 8:  sError = "Could not allocate memory.";                 break;
            case 9:  sError = "Could not compress message data.";           break;
            case 10: sError = "Could not generate MAC.";                    break;
            case 11: sError = "Encrypt failed.";                            break;
            default: sError = "Unspecified Error.";                         break;
        };

        return rv;
    };


    // -- Place message in send queue, proof of work will happen in a thread.
    //    The last 8 bytes sample the ciphertext, matching SecMsgToken and the inbox key
    //    in SecureMsgScanMessage (never &smsg.pPayload, a heap address).
    std::string sPrefix("qm");
    unsigned char chKey[18];
    memcpy(&chKey[0],  sPrefix.data(),  2);
    memcpy(&chKey[2],  &smsg.timestamp, 8);
    if (smsg.nPayload < 8 || !smsg.pPayload)
    {
        sError = "Encrypted payload is too short to key.";
        return 1;
    };
    memcpy(&chKey[10], smsg.pPayload,   8);

    SecMsgStored smsgSQ;

    smsgSQ.timeReceived  = GetTime();
    smsgSQ.sAddrTo       = addressTo;

    try {
        smsgSQ.vchMessage.resize(SMSG_HDR_LEN + smsg.nPayload);
    } catch (std::exception& e) {
        printf("smsgSQ.vchMessage.resize %u threw: %s.\n", SMSG_HDR_LEN + smsg.nPayload, e.what());
        sError = "Could not allocate memory.";
        return 8;
    };

    memcpy(&smsgSQ.vchMessage[0], smsg.Header(), SMSG_HDR_LEN);
    memcpy(&smsgSQ.vchMessage[SMSG_HDR_LEN], smsg.pPayload, smsg.nPayload);

    {
        LOCK(cs_smsgDB);
        SecMsgDB dbSendQueue;
        if (dbSendQueue.Open("cw"))
        {
            dbSendQueue.WriteSmesg(chKey, smsgSQ);
        };
    }

    // Dandelion++ stem relay happens AFTER PoW in ThreadSecureMsgPow (not here).
    // See SecureMsgStemRelay() for the proper stem implementation.

    // TODO: only update outbox when proof of work thread is done.

    //  -- for outbox create a copy encrypted for owned address
    //     if the wallet is encrypted private key needed to decrypt will be unavailable

    if (!fOutbox)
        return 0;

    if (fDebugSmsg)
        printf("Encrypting message for outbox.\n");

    std::string addressOutbox = "None";
    CBitcoinAddress coinAddrOutbox;

    BOOST_FOREACH(const PAIRTYPE(CTxDestination, std::string)& entry, pwalletMain->mapAddressBook)
    {
        // -- get first owned address
        if (!IsMine(*pwalletMain, entry.first))
            continue;

        const CBitcoinAddress& address = entry.first;

        addressOutbox = address.ToString();
        if (!coinAddrOutbox.SetString(addressOutbox)) // test valid
            continue;
        break;
    };

    if (addressOutbox == "None")
    {
        printf("Warning: SecureMsgSend() could not find an address to encrypt outbox message with.\n");
    } else
    {
        if (fDebugSmsg)
            printf("Encrypting a copy for outbox, using address %s\n", addressOutbox.c_str());

        SecureMessage smsgForOutbox;
        if ((rv = SecureMsgEncrypt(smsgForOutbox, addressFrom, addressOutbox, message, smsg.GetTimestamp())) != 0)
        {
            printf("SecureMsgSend(), encrypt for outbox failed, %d.\n", rv);
        } else
        {
            // -- save sent message to db
            std::string sPrefix("nm");
            unsigned char chKey[18];
            memcpy(&chKey[0],  sPrefix.data(),           2);
            memcpy(&chKey[2],  &smsgForOutbox.timestamp, 8);
            if (smsgForOutbox.nPayload < 8 || !smsgForOutbox.pPayload)
            {
                printf("SecureMsgSend(), outbox payload too short to key.\n");
                return 1;
            };
            memcpy(&chKey[10], smsgForOutbox.pPayload,   8);   // sample

            SecMsgStored smsgOutbox;

            smsgOutbox.timeReceived  = GetTime();
            smsgOutbox.sAddrTo       = addressTo;
            smsgOutbox.sAddrOutbox   = addressOutbox;

            try {
                smsgOutbox.vchMessage.resize(SMSG_HDR_LEN + smsgForOutbox.nPayload);
            } catch (std::exception& e) {
                printf("smsgOutbox.vchMessage.resize %u threw: %s.\n", SMSG_HDR_LEN + smsgForOutbox.nPayload, e.what());
                sError = "Could not allocate memory.";
                return 8;
            };
            memcpy(&smsgOutbox.vchMessage[0], smsgForOutbox.Header(), SMSG_HDR_LEN);
            memcpy(&smsgOutbox.vchMessage[SMSG_HDR_LEN], smsgForOutbox.pPayload, smsgForOutbox.nPayload);


            {
                LOCK(cs_smsgDB);
                SecMsgDB dbSent;

                if (dbSent.Open("cw"))
                {
                    dbSent.WriteSmesg(chKey, smsgOutbox);
                    NotifySecMsgOutboxChanged(smsgOutbox);
                };
            }
        };
    };

    if (fDebugSmsg)
        printf("Secure message queued for sending to %s.\n", addressTo.c_str());

    return 0;
};


int SecureMsgDecrypt(bool fTestOnly, std::string& address, unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload, MessageData& msg)
{
    /* Decrypt secure message

        address is the owned address to decrypt with.

        validate first in SecureMsgValidate

        returns
            1       Error
            2       Unknown version number
            3       Decrypt address is not valid.
            8       Could not allocate memory
    */

    if (fDebugSmsg)
        printf("SecureMsgDecrypt(), using %s, testonly %d.\n", address.c_str(), fTestOnly);

    if (!pHeader
        || !pPayload)
    {
        printf("Error: null pointer to header or payload.\n");
        return 1;
    };

    // Callers compute nPayload as vchMessage.size() - SMSG_HDR_LEN; recheck so a short
    // record cannot reach the decoder. The smallest payload is one AES-CBC block.
    if (nPayload < SMSG_MIN_PAYLOAD_LEN)
    {
        printf("Error: payload is too short, %u.\n", nPayload);
        return 1;
    };

    SecureMessage* psmsg = (SecureMessage*) pHeader;


    if (psmsg->version[0] != 1)
    {
        printf("Unknown version number.\n");
        return 2;
    };



    // -- Fetch private key k, used to decrypt
    CBitcoinAddress coinAddrDest;
    CKeyID ckidDest;
    CKey keyDest;
    if (!coinAddrDest.SetString(address))
    {
        printf("Address is not valid.\n");
        return 3;
    };
    if (!coinAddrDest.GetKeyID(ckidDest))
    {
        printf("coinAddrDest.GetKeyID failed: %s.\n", coinAddrDest.ToString().c_str());
        return 3;
    };
    if (!pwalletMain->GetKey(ckidDest, keyDest))
    {
        printf("Could not get private key for addressDest.\n");
        return 3;
    };



    CPubKey cpkR(psmsg->cpkR, psmsg->cpkR+33);
    if (!cpkR.IsValid())
    {
        printf("Could not get public key for key R.\n");
        return 1;
    };

    // Validate ephemeral public key is on the curve (prevent invalid-curve attacks)
    {
        EC_KEY *eckey = EC_KEY_new_by_curve_name(NID_secp256k1);
        if (eckey)
        {
            const unsigned char *pbegin = cpkR.begin();
            if (!o2i_ECPublicKey(&eckey, &pbegin, cpkR.size()) ||
                !EC_KEY_check_key(eckey))
            {
                EC_KEY_free(eckey);
                printf("SecureMsgDecrypt: ephemeral public key failed on-curve validation\n");
                return 1;
            }
            EC_KEY_free(eckey);
        }
    }

    CECKey ecKeyR;
    if (!ecKeyR.SetPubKey(cpkR))
    {
        printf("Could not set pubkey for R: %s.\n", ValueString(cpkR.Raw()).c_str());
        return 1;
    };

    CECKey ecKeyDest;
    ecKeyDest.SetSecretBytes(keyDest.begin());




    // -- Do an EC point multiply with private key k and public key R. This gives you public key P.
    std::vector<unsigned char> vchP;
    vchP.resize(32);
    EC_KEY* pkeyk = ecKeyDest.GetECKey();
    EC_KEY* pkeyR = ecKeyR.GetECKey();

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    ECDH_set_method(pkeyk, ECDH_OpenSSL());
#else
     EC_KEY_set_method(pkeyk, EC_KEY_OpenSSL());
#endif
    int lenPdec = ECDH_compute_key(&vchP[0], 32, EC_KEY_get0_public_key(pkeyR), pkeyk, NULL);

    if (lenPdec != 32)
    {
        printf("ECDH_compute_key failed, lenPdec: %d.\n", lenPdec);
        return 1;
    };


    // -- Use public key P to calculate the SHA512 hash H.
    //    The first 32 bytes of H are called key_e and the last 32 bytes are called key_m.
    std::vector<unsigned char> vchHashedDec;
    vchHashedDec.resize(64);    // 512 bits
    SHA512(&vchP[0], vchP.size(), (unsigned char*)&vchHashedDec[0]);
    std::vector<unsigned char> key_e(&vchHashedDec[0], &vchHashedDec[0]+32);
    std::vector<unsigned char> key_m(&vchHashedDec[32], &vchHashedDec[32]+32);


    // -- Message authentication code, (hash of timestamp + destination + payload)
    if (!SecureMsgVerifyMessageMAC(&key_m[0], *psmsg, pPayload, nPayload))
    {
        if (fDebugSmsg)
            printf("MAC does not match.\n"); // expected if message is not to address on node

        return 1;
    };

    if (fTestOnly)
        return 0;

    SecMsgCrypter crypter;
    crypter.SetKey(key_e, psmsg->iv);
    std::vector<unsigned char> vchPayload;
    if (!crypter.Decrypt(pPayload, nPayload, vchPayload))
    {
        printf("Decrypt failed.\n");
        return 1;
    };

    msg.timestamp = psmsg->GetTimestamp();
    uint32_t lenData;
    uint32_t lenPlain;

    unsigned char* pMsgData;
    bool fFromAnonymous;

    // The MAC does not cover the IV, so a relay can choose the first plaintext block
    // (byte 0 = branch, bytes 5-8 = declared length). Bound both against the decryption.
    if (vchPayload.empty())
    {
        printf("Decrypted payload is empty.\n");
        return 1;
    };

    if ((uint32_t)vchPayload[0] == 250)
    {
        fFromAnonymous = true;
        if (vchPayload.size() < SMSG_PL_HDR_LEN_ANON)
        {
            printf("Decrypted anon payload is too short, %" PRIszu".\n", vchPayload.size());
            return 1;
        };
        lenData = vchPayload.size() - SMSG_PL_HDR_LEN_ANON;
        memcpy(&lenPlain, &vchPayload[5], 4);
        pMsgData = &vchPayload[SMSG_PL_HDR_LEN_ANON];
    } else
    {
        fFromAnonymous = false;
        if (vchPayload.size() < SMSG_PL_HDR_LEN)
        {
            printf("Decrypted payload is too short, %" PRIszu".\n", vchPayload.size());
            return 1;
        };
        lenData = vchPayload.size() - SMSG_PL_HDR_LEN;
        memcpy(&lenPlain, &vchPayload[1+20+65], 4);
        pMsgData = &vchPayload[SMSG_PL_HDR_LEN];
    };

    // A sender can never legitimately declare more plaintext than the input cap,
    // and an uncompressed body must actually be present in the buffer.
    if (lenPlain > SMSG_MAX_MSG_BYTES)
    {
        printf("Declared plaintext length is too large, %u.\n", lenPlain);
        return 1;
    };

    if (lenPlain <= 128 && lenPlain > lenData)
    {
        printf("Declared plaintext length %u exceeds the %u bytes carried.\n", lenPlain, lenData);
        return 1;
    };

    try {
        msg.vchMessage.resize(lenPlain + 1);
    } catch (std::exception& e) {
        printf("msg.vchMessage.resize %u threw: %s.\n", lenPlain + 1, e.what());
        return 8;
    };


    if (lenPlain > 128)
    {
        // -- decompress
        if (LZ4_decompress_safe((char*) pMsgData, (char*) &msg.vchMessage[0], lenData, lenPlain) != (int) lenPlain)
        {
            printf("Could not decompress message data.\n");
            return 1;
        };
    } else
    {
        // -- plaintext
        memcpy(&msg.vchMessage[0], pMsgData, lenPlain);
    };

    msg.vchMessage[lenPlain] = '\0';

    if (fFromAnonymous)
    {
        // -- Anonymous sender
        msg.sFromAddress = "anon";
    } else
    {
        std::vector<unsigned char> vchUint160;
        vchUint160.resize(20);

        memcpy(&vchUint160[0], &vchPayload[1], 20);

        uint160 ui160(vchUint160);
        CKeyID ckidFrom(ui160);

        CBitcoinAddress coinAddrFrom;
        coinAddrFrom.Set(ckidFrom);
        if (!coinAddrFrom.IsValid())
        {
            printf("From Addess is invalid.\n");
            return 1;
        };

        std::vector<unsigned char> vchSig;
        vchSig.resize(65);

        memcpy(&vchSig[0], &vchPayload[1+20], 65);

        CPubKey cpkFromSig;
        cpkFromSig.RecoverCompact(Hash(msg.vchMessage.begin(), msg.vchMessage.end()-1), vchSig);
        if (!cpkFromSig.IsValid())
        {
            printf("Signature validation failed.\n");
            return 1;
        };

        // -- get address for the compressed public key
        CBitcoinAddress coinAddrFromSig;
        coinAddrFromSig.Set(cpkFromSig.GetID());

        if (!(coinAddrFrom == coinAddrFromSig))
        {
            printf("Signature validation failed.\n");
            return 1;
        };


        int rv = 5;
        try {
            rv = SecureMsgInsertAddress(ckidFrom, cpkFromSig);
        } catch (std::exception& e) {
            printf("SecureMsgInsertAddress(), exception: %s.\n", e.what());
            //return 1;
        };

        switch(rv)
        {
            case 0:
                printf("Sender public key added to db.\n");
                break;
            case 4:
                printf("Sender public key already in db.\n");
                break;
            default:
                printf("Error adding sender public key to db.\n");
                break;
        };

        msg.sFromAddress = coinAddrFrom.ToString();
    };

    // Cleanse key material from memory
    OPENSSL_cleanse(&vchP[0], vchP.size());
    OPENSSL_cleanse(&vchHashedDec[0], vchHashedDec.size());
    OPENSSL_cleanse(&key_e[0], key_e.size());
    OPENSSL_cleanse(&key_m[0], key_m.size());

    if (fDebugSmsg)
        printf("Decrypted message for %s.\n", address.c_str());

    return 0;
};

int SecureMsgDecrypt(bool fTestOnly, std::string& address, SecureMessage& smsg, MessageData& msg)
{
    return SecureMsgDecrypt(fTestOnly, address, smsg.Header(), smsg.pPayload, smsg.nPayload, msg);
};

bool SecureMsgSplitStored(std::vector<unsigned char>& vchMessage,
                          unsigned char*& pHeaderOut,
                          unsigned char*& pPayloadOut,
                          uint32_t& nPayloadOut)
{
    pHeaderOut  = NULL;
    pPayloadOut = NULL;
    nPayloadOut = 0;

    if (vchMessage.size() < SMSG_HDR_LEN + SMSG_MIN_PAYLOAD_LEN)
        return false;

    pHeaderOut  = &vchMessage[0];
    pPayloadOut = &vchMessage[SMSG_HDR_LEN];
    nPayloadOut = (uint32_t)(vchMessage.size() - SMSG_HDR_LEN);
    return true;
};

// ---------------------------------------------------------------------------
// Nyx v2 wire layer: {2,0} private parts, {2,1} public objects
// ---------------------------------------------------------------------------

static int SecureMsgV2Seal(const CPubKey& cpkDest, std::vector<unsigned char>& vchPlain, SecureMessage& smsg)
{
    if (RAND_bytes(&smsg.iv[0], 16) != 1)
        return 11;

    CKey keyR;
    keyR.MakeNewKey(true);
    CECKey ecKeyR;
    ecKeyR.SetSecretBytes(keyR.begin());

    CECKey ecKeyK;
    if (!ecKeyK.SetPubKey(cpkDest))
        return 4;
    EC_KEY* pkeyK = ecKeyK.GetECKey();
    if (!pkeyK || !EC_KEY_check_key(pkeyK))
        return 4;

    EC_KEY* pkeyr = ecKeyR.GetECKey();
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    ECDH_set_method(pkeyr, ECDH_OpenSSL());
#else
    EC_KEY_set_method(pkeyr, EC_KEY_OpenSSL());
#endif
    unsigned char P[32];
    if (ECDH_compute_key(P, 32, EC_KEY_get0_public_key(pkeyK), pkeyr, NULL) != 32)
        return 6;

    CPubKey cpkR = keyR.GetPubKey();
    if (!cpkR.IsValid() || !cpkR.IsCompressed())
        return 1;
    memcpy(smsg.cpkR, &cpkR.Raw()[0], 33);

    unsigned char H[64];
    SHA512(P, sizeof(P), H);

    int rv = 0;
    SecMsgCrypter crypter;
    crypter.SetKey(H, smsg.iv);
    std::vector<unsigned char> vchCipher;
    if (vchPlain.empty() || !crypter.Encrypt(&vchPlain[0], vchPlain.size(), vchCipher))
        rv = 11;
    else
    {
        smsg.pPayload = new unsigned char[vchCipher.size()];
        memcpy(smsg.pPayload, &vchCipher[0], vchCipher.size());
        smsg.nPayload = vchCipher.size();
        if (!SecureMsgComputeMessageMAC(H + 32, smsg, smsg.pPayload, smsg.nPayload, smsg.mac))
            rv = 10;
    }
    OPENSSL_cleanse(P, sizeof(P));
    OPENSSL_cleanse(H, sizeof(H));
    return rv;
}

static bool SecureMsgV2Open(const CKey& keyDest, unsigned char* pHeader, unsigned char* pPayload, uint32_t nPayload,
                            std::vector<unsigned char>& vchPlain)
{
    SecureMessage* psmsg = (SecureMessage*)pHeader;
    if (nPayload < SMSG_MIN_PAYLOAD_LEN)
        return false;

    CPubKey cpkR(psmsg->cpkR, psmsg->cpkR + 33);
    if (!cpkR.IsValid())
        return false;
    CECKey ecKeyR;
    if (!ecKeyR.SetPubKey(cpkR))
        return false;
    EC_KEY* pkeyR = ecKeyR.GetECKey();
    if (!pkeyR || !EC_KEY_check_key(pkeyR))
        return false;

    CECKey ecKeyDest;
    ecKeyDest.SetSecretBytes(keyDest.begin());
    EC_KEY* pkeyk = ecKeyDest.GetECKey();
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    ECDH_set_method(pkeyk, ECDH_OpenSSL());
#else
    EC_KEY_set_method(pkeyk, EC_KEY_OpenSSL());
#endif
    unsigned char P[32];
    if (ECDH_compute_key(P, 32, EC_KEY_get0_public_key(pkeyR), pkeyk, NULL) != 32)
        return false;

    unsigned char H[64];
    SHA512(P, sizeof(P), H);
    bool fOk = SecureMsgVerifyMessageMAC(H + 32, *psmsg, pPayload, nPayload);
    if (fOk)
    {
        SecMsgCrypter crypter;
        crypter.SetKey(H, psmsg->iv);
        fOk = crypter.Decrypt(pPayload, nPayload, vchPlain);
    }
    OPENSSL_cleanse(P, sizeof(P));
    OPENSSL_cleanse(H, sizeof(H));
    return fOk;
}

static std::string NyxPeerOwner(const CNode* pfrom)
{
    return pfrom ? "p" + boost::lexical_cast<std::string>(pfrom->smsgData.nPeerId) : std::string("self");
}

// cs_nyxv2 held.
static bool SecureMsgV2Dispatch(const std::string& addrTo, const NyxFrame& f, const std::vector<unsigned char>& body)
{
    if (body.empty() || NyxPoIsPublicType(body[0]))
        return false;
    const std::string id(addrTo + std::string((const char*)f.msgid, 16));
    const int64_t now = GetTime();
    while (!qNyxDelivered.empty()
           && (qNyxDelivered.size() >= NYX_DELIVERED_IDS_MAX || now - qNyxDelivered.front().first > SMSG_RETENTION))
    {
        setNyxDelivered.erase(qNyxDelivered.front().second);
        qNyxDelivered.pop_front();
    }
    if (!setNyxDelivered.insert(id).second)
        return false;
    qNyxDelivered.push_back(std::make_pair(now, id));

    NyxV2Delivered d;
    d.sAddrTo = addrTo;
    d.msgid = HexStr(f.msgid, f.msgid + 16);
    d.type = body[0];
    d.nLen = body.size();
    memcpy(d.hash, f.totalHash, 32);
    d.timeReceived = GetTime();
    vNyxDelivered.push_back(d);
    if (vNyxDelivered.size() > NYX_DELIVERED_KEEP)
        vNyxDelivered.erase(vNyxDelivered.begin());
    printf("Nyx v2 message %s complete for %s, %u bytes, type %u.\n", d.msgid.c_str(), addrTo.c_str(), d.nLen, d.type);
    return true;
}

static int SecureMsgScanV2(unsigned char* pHeader, unsigned char* pPayload, uint32_t nPayload)
{
    SecureMessage* psmsg = (SecureMessage*)pHeader;
    if (!fNyxV2 || psmsg->version[1] != 0)
        return 2;

    for (std::vector<SecMsgAddress>::iterator it = smsgAddresses.begin(); it != smsgAddresses.end(); ++it)
    {
        if (!it->fReceiveEnabled)
            continue;
        CBitcoinAddress coinAddress(it->sAddress);
        CKeyID ckid;
        CKey key;
        if (!coinAddress.GetKeyID(ckid) || !pwalletMain->GetKey(ckid, key))
            continue;

        std::vector<unsigned char> vchPlain;
        if (!SecureMsgV2Open(key, pHeader, pPayload, nPayload, vchPlain))
            continue;

        NyxFrame f;
        if (vchPlain.empty() || NyxParseFrame(&vchPlain[0], vchPlain.size(), f) != NYX_FRAME_OK)
            return 1;

        const std::string addrTo = coinAddress.ToString();
        std::vector<unsigned char> body;
        bool fNew = false;
        {
            LOCK(cs_nyxv2);
            if (setNyxDelivered.count(addrTo + std::string((const char*)f.msgid, 16)))
                return 0;
            if (nyxPrivParts.Add(addrTo, f, GetTime(), body) == NYX_RA_COMPLETE)
                fNew = SecureMsgV2Dispatch(addrTo, f, body);
        }
        if (fNew)
            NyxSessOnPrivate(addrTo, body);
        return 0;
    }
    return 2;
}

static void NyxPoPersist(const std::string& key, const NyxPoStore::Record* rec)
{
    LOCK(cs_smsgDB);
    SecMsgDB db;
    if (!db.Open("cw"))
        return;
    if (!rec)
    {
        db.pdb->Delete(leveldb::WriteOptions(), key);
        return;
    }
    std::string v;
    v.append((const char*)&rec->nLastSeen, 8);
    v.push_back((char)rec->vParts.size());
    for (size_t i = 0; i < rec->vParts.size(); ++i)
    {
        const uint32_t n = rec->vParts[i].size();
        v.append((const char*)&n, 4);
        v.append((const char*)&rec->vParts[i][0], n);
    }
    db.pdb->Put(leveldb::WriteOptions(), key, v);
}

// Reassembles the body carried by a list of stored public parts.
static bool NyxPoBodyFromParts(const std::vector<std::vector<unsigned char> >& vParts, std::vector<unsigned char>& body,
                               NyxPoInfo& info)
{
    body.clear();
    for (size_t i = 0; i < vParts.size(); ++i)
    {
        NyxFrame f;
        if (vParts[i].size() <= SMSG_HDR_LEN
            || NyxParseFrame(&vParts[i][SMSG_HDR_LEN], vParts[i].size() - SMSG_HDR_LEN, f) != NYX_FRAME_OK
            || f.partIdx != i || f.partCount != vParts.size())
            return false;
        body.insert(body.end(), f.pBody, f.pBody + f.nBody);
    }
    NyxSenderAuth auth;
    return NyxUnwrapSenderAuth(body, auth) && NyxPoParse(&body[0], body.size(), info) == 0;
}

bool SecureMsgPoDecodeRecord(const std::string& v, NyxPoStore::Record& rec)
{
    rec = NyxPoStore::Record();
    if (v.size() < 9)
        return false;
    memcpy(&rec.nLastSeen, v.data(), 8);
    const unsigned int nParts = (unsigned char)v[8];
    size_t off = 9;
    if (nParts < 1 || nParts > NYX_MAX_PARTS)
        return false;
    for (unsigned int i = 0; i < nParts; ++i)
    {
        uint32_t n;
        if (v.size() - off < 4)
            return false;
        memcpy(&n, v.data() + off, 4);
        off += 4;
        if (n > SMSG_HDR_LEN + SMSG_V2_MAX_PAYLOAD || v.size() - off < n)
            return false;
        rec.vParts.push_back(std::vector<unsigned char>(v.begin() + off, v.begin() + off + n));
        off += n;
    }
    std::vector<unsigned char> body;
    return NyxPoBodyFromParts(rec.vParts, body, rec.info);
}

// cs_nyxv2 held.
static void NyxPoHeld(const uint8_t addrHash[20], NyxRelayHeld& held)
{
    std::vector<const NyxPoStore::Record*> vRec;
    nyxPoStore.Get(addrHash, vRec);
    for (size_t i = 0; i < vRec.size(); ++i)
    {
        if (!vRec[i]->fVerified)
            continue;
        std::vector<unsigned char> body;
        NyxPoInfo info;
        if (!NyxPoBodyFromParts(vRec[i]->vParts, body, info))
            continue;
        uint8_t h[32];
        NyxHash(body, h);
        if (info.type == NYX_PO_KEYRING)
        {
            NyxKeyring k;
            if (NyxParseKeyring(&body[0], body.size(), k) == 0)
            {
                held.keyrings.push_back(k);
                held.keyringHashes.push_back(NyxBytes(h, h + 32));
            }
        }
        else if (info.type == NYX_PO_CERT)
        {
            NyxCert c;
            if (NyxParseCert(&body[0], body.size(), c) == 0)
            {
                held.certs[NyxId(c.deviceId)] = c;
                held.certHashes[NyxId(c.deviceId)] = NyxBytes(h, h + 32);
            }
        }
    }
}

// cs_nyxv2 held.
static int NyxPoContextVerify(const std::vector<unsigned char>& body, const uint8_t addrHash[20])
{
    if (NyxPoHookInstalled())
        return NyxPoVerify(body);
    NyxRelayHeld held;
    NyxPoHeld(addrHash, held);
    return NyxRelayVerify(held, body);
}

// After a verified keyring: record revocations and keep only the recent chain. cs_nyxv2 held.
static void NyxPoAfterKeyring(const uint8_t addrHash[20])
{
    std::vector<const NyxPoStore::Record*> vRec;
    nyxPoStore.Get(addrHash, vRec);
    uint32_t maxEpoch = 0, tip = 0, prevEpoch = 0, prevTip = 0;
    for (size_t i = 0; i < vRec.size(); ++i)
        if (vRec[i]->fVerified && vRec[i]->info.type == NYX_PO_KEYRING)
            maxEpoch = std::max(maxEpoch, vRec[i]->info.epoch);
    for (size_t i = 0; i < vRec.size(); ++i)
    {
        const NyxPoInfo& in = vRec[i]->info;
        if (!vRec[i]->fVerified || in.type != NYX_PO_KEYRING)
            continue;
        if (in.epoch == maxEpoch)
            tip = std::max(tip, in.seq);
        else if (in.epoch > prevEpoch || (in.epoch == prevEpoch && in.seq > prevTip))
        {
            prevEpoch = in.epoch;
            prevTip = in.seq;
        }
    }
    NyxRelayHeld held;
    NyxPoHeld(addrHash, held);
    const std::set<std::string> rev = NyxRelayRevoked(held);
    std::vector<std::string> vRemove;
    for (size_t i = 0; i < vRec.size(); ++i)
    {
        const NyxPoInfo& in = vRec[i]->info;
        if (in.type != NYX_PO_KEYRING)
            continue;
        const bool fKeep = (in.epoch == maxEpoch && in.seq + NYX_KR_MAX_SEQ_JUMP > tip)
                        || (in.epoch == prevEpoch && in.seq == prevTip && vRec[i]->fVerified);
        if (!fKeep)
            vRemove.push_back(NyxPoStore::Key(in));
    }
    for (size_t i = 0; i < vRec.size(); ++i)
    {
        const NyxPoInfo& in = vRec[i]->info;
        if (in.type != NYX_PO_KEYRING && rev.count(std::string((const char*)in.deviceId, 16)))
            vRemove.push_back(NyxPoStore::Key(in));
    }
    for (size_t i = 0; i < vRemove.size(); ++i)
        nyxPoStore.Remove(vRemove[i]);
}

size_t SecureMsgPoRevokedCount(const uint8_t addrHash[20])
{
    LOCK(cs_nyxv2);
    NyxRelayHeld held;
    NyxPoHeld(addrHash, held);
    return NyxRelayRevoked(held).size();
}

void SecureMsgPoExpire(int64_t nNow)
{
    std::vector<std::string> vErased;
    {
        LOCK(cs_nyxv2);
        nyxPoStore.Expire(nNow);
        vErased = nyxPoStore.TakeErased();
        for (size_t i = 0; i < vErased.size(); ++i)
            setPoRelayed.erase(vErased[i]);
    }
    for (size_t i = 0; i < vErased.size(); ++i)
        NyxPoPersist(vErased[i], NULL);
}

// Promote held unverified objects of an address that now verify. cs_nyxv2 held.
static void NyxPoReverify(const uint8_t addrHash[20], int64_t nNow,
                          std::vector<std::vector<std::vector<unsigned char> > >& vRelay)
{
    for (int pass = 0; pass < 8; ++pass)
    {
        bool fChanged = false;
        std::vector<const NyxPoStore::Record*> vRec;
        nyxPoStore.Get(addrHash, vRec);
        std::vector<std::pair<NyxPoInfo, std::vector<std::vector<unsigned char> > > > vTry;
        for (size_t i = 0; i < vRec.size(); ++i)
            if (!vRec[i]->fVerified)
                vTry.push_back(std::make_pair(vRec[i]->info, vRec[i]->vParts));
        // The held view is rebuilt only after the store changed, not per candidate.
        NyxRelayHeld held;
        bool fHeld = false;
        for (size_t i = 0; i < vTry.size(); ++i)
        {
            std::vector<unsigned char> body;
            NyxPoInfo info;
            const std::string key = NyxPoStore::Key(vTry[i].first);
            if (!NyxPoBodyFromParts(vTry[i].second, body, info))
                continue;
            int v;
            if (NyxPoHookInstalled())
                v = NyxPoVerify(body);
            else
            {
                if (!fHeld)
                {
                    held = NyxRelayHeld();
                    NyxPoHeld(addrHash, held);
                    fHeld = true;
                }
                v = NyxRelayVerify(held, body);
            }
            if (v != NYX_PO_UNVERIFIED)
                fHeld = false;
            if (v == NYX_PO_BAD)
            {
                nyxPoStore.Remove(key);
                fChanged = true;
            }
            else if (v == NYX_PO_OK)
            {
                if (nyxPoStore.Put(info, vTry[i].second, nNow, true))
                {
                    setPoRelayed.insert(key);
                    NyxPoPersist(key, nyxPoStore.Find(key));
                    vRelay.push_back(vTry[i].second);
                    if (info.type == NYX_PO_KEYRING)
                        NyxPoAfterKeyring(addrHash);
                }
                fChanged = true;
            }
        }
        if (!fChanged)
            break;
    }
}

static int NyxPoTypeOrder(const NyxPoInfo& a)
{
    return a.type == NYX_PO_KEYRING ? 0 : a.type == NYX_PO_CERT ? 1 : 2;
}

static bool NyxPoLoadLess(const std::pair<std::string, NyxPoStore::Record>& a,
                          const std::pair<std::string, NyxPoStore::Record>& b)
{
    const NyxPoInfo &x = a.second.info, &y = b.second.info;
    if (NyxPoTypeOrder(x) != NyxPoTypeOrder(y))
        return NyxPoTypeOrder(x) < NyxPoTypeOrder(y);
    if (x.epoch != y.epoch)
        return x.epoch < y.epoch;
    return x.seq < y.seq;
}

static void NyxPoLoad()
{
    std::vector<std::pair<std::string, NyxPoStore::Record> > vLoaded;
    {
        LOCK(cs_smsgDB);
        SecMsgDB db;
        if (!db.Open("cw"))
            return;
        leveldb::Iterator* it = db.pdb->NewIterator(leveldb::ReadOptions());
        for (it->Seek("po"); it->Valid() && it->key().starts_with("po"); it->Next())
        {
            NyxPoStore::Record rec;
            if (SecureMsgPoDecodeRecord(it->value().ToString(), rec))
                vLoaded.push_back(std::make_pair(it->key().ToString(), rec));
        }
        delete it;
    }
    // Keyrings first, then certs, then bundles, so each verifies against what it depends on.
    std::sort(vLoaded.begin(), vLoaded.end(), NyxPoLoadLess);

    std::set<std::string> setAddr;
    std::vector<std::string> vStale;
    LOCK(cs_nyxv2);
    for (size_t i = 0; i < vLoaded.size(); ++i)
    {
        std::vector<unsigned char> body;
        NyxPoInfo info;
        if (!NyxPoBodyFromParts(vLoaded[i].second.vParts, body, info) || NyxPoStore::Key(info) != vLoaded[i].first)
        {
            vStale.push_back(vLoaded[i].first);
            continue;
        }
        const int v = NyxPoContextVerify(body, info.addrHash);
        if (v == NYX_PO_BAD)
        {
            vStale.push_back(vLoaded[i].first);
            continue;
        }
        vLoaded[i].second.fVerified = v == NYX_PO_OK;
        nyxPoStore.Load(vLoaded[i].first, vLoaded[i].second);
        if (vLoaded[i].second.fVerified)
            setPoRelayed.insert(vLoaded[i].first);
        if (info.type == NYX_PO_KEYRING && vLoaded[i].second.fVerified && !NyxPoHookInstalled())
            NyxPoAfterKeyring(info.addrHash);
        setAddr.insert(std::string((const char*)info.addrHash, 20));
    }
    if (!NyxPoHookInstalled())
        for (std::set<std::string>::const_iterator it = setAddr.begin(); it != setAddr.end(); ++it)
        {
            std::vector<std::vector<std::vector<unsigned char> > > vUnused;
            NyxPoReverify((const uint8_t*)it->data(), GetTime(), vUnused);
        }
    std::vector<std::string> vDropped = nyxPoStore.TakeErased();
    vDropped.insert(vDropped.end(), vStale.begin(), vStale.end());
    for (size_t i = 0; i < vDropped.size(); ++i)
    {
        setPoRelayed.erase(vDropped[i]);
        if (!nyxPoStore.Find(vDropped[i]))
            NyxPoPersist(vDropped[i], NULL);
    }
}

// Validated {2,1} part from pfrom (NULL when published locally); cs_smsg held.
static void SecureMsgV2PublicIntake(CNode* pfrom, unsigned char* pHeader, unsigned char* pPayload, uint32_t nPayload,
                                    const std::string* pWantAddr)
{
    NyxFrame f;
    if (NyxParseFrame(pPayload, nPayload, f) != NYX_FRAME_OK)
    {
        if (pfrom)
            pfrom->Misbehaving(1, "smsg public part malformed");
        return;
    }

    std::vector<unsigned char> raw(pHeader, pHeader + SMSG_HDR_LEN);
    raw.insert(raw.end(), pPayload, pPayload + nPayload);
    std::vector<unsigned char> body;
    std::vector<std::vector<unsigned char> > vRaws;
    NyxAddResult r;
    {
        LOCK(cs_nyxv2);
        r = nyxPubParts.Add(NyxPeerOwner(pfrom), f, GetTime(), body, &raw, &vRaws);
    }
    if (r == NYX_RA_MISMATCH && pfrom)
        pfrom->Misbehaving(1, "smsg public part disagrees with its set");
    if (r != NYX_RA_COMPLETE)
        return;

    NyxPoInfo info;
    if (!NyxPoIsPublicType(body[0]) || NyxPoParse(&body[0], body.size(), info) != 0)
        return;
    if (pWantAddr && memcmp(pWantAddr->data(), info.addrHash, 20) != 0)
        return;
    const int64_t nNowPo = GetTime();
    if (info.ts > (uint64_t)(nNowPo + NYX_PO_TIME_LEEWAY) || (info.expiry && info.expiry <= (uint64_t)nNowPo))
        return;

    std::vector<std::string> vErased;
    std::vector<std::vector<std::vector<unsigned char> > > vRelay;
    bool fRelay, fStored = false;
    {
        LOCK(cs_nyxv2);
        const int v = NyxPoContextVerify(body, info.addrHash);
        if (v == NYX_PO_BAD)
            return;
        fRelay = v == NYX_PO_OK;
        const std::string key = NyxPoStore::Key(info);
        if (nyxPoStore.Put(info, vRaws, GetTime(), fRelay))
        {
            fStored = true;
            NyxPoPersist(key, nyxPoStore.Find(key));
            if (fRelay)
                setPoRelayed.insert(key);
            else
                setPoRelayed.erase(key);
            if (fRelay && !NyxPoHookInstalled())
            {
                if (info.type == NYX_PO_KEYRING)
                    NyxPoAfterKeyring(info.addrHash);
                NyxPoReverify(info.addrHash, GetTime(), vRelay);
            }
        }
        vErased = nyxPoStore.TakeErased();
        for (size_t i = 0; i < vErased.size(); ++i)
            setPoRelayed.erase(vErased[i]);
    }
    for (size_t i = 0; i < vErased.size(); ++i)
        NyxPoPersist(vErased[i], NULL);

    if (fRelay && fStored)
        NyxIdOnPublic(info, body, pfrom != NULL);
    if (fRelay)
        vRelay.push_back(vRaws);
    for (size_t j = 0; j < vRelay.size(); ++j)
        for (size_t i = 0; i < vRelay[j].size(); ++i)
            SecureMsgStore(&vRelay[j][i][0], &vRelay[j][i][SMSG_HDR_LEN], vRelay[j][i].size() - SMSG_HDR_LEN, true);
}

void SecureMsgPoCollect(const uint8_t addrHash[20], NyxPinInput& out, std::vector<NyxBytes>* pBundles)
{
    out = NyxPinInput();
    LOCK(cs_nyxv2);
    std::vector<const NyxPoStore::Record*> vRec;
    nyxPoStore.Get(addrHash, vRec);
    for (size_t i = 0; i < vRec.size(); ++i)
    {
        std::vector<unsigned char> body;
        NyxPoInfo info;
        if (!vRec[i]->fVerified || !NyxPoBodyFromParts(vRec[i]->vParts, body, info))
            continue;
        if (info.type == NYX_PO_KEYRING)
            out.keyrings.push_back(body);
        else if (info.type == NYX_PO_CERT)
            out.certs.push_back(body);
        else if (pBundles)
            pBundles->push_back(body);
    }
}

static void SecureMsgV2HandlePoGet(CNode* pfrom, const std::vector<unsigned char>& vchData)
{
    if (vchData.size() != 20)
    {
        pfrom->Misbehaving(1, "smsgPoGet invalid size");
        return;
    }
    const int64_t now = GetTime();
    if (now - pfrom->smsgData.nPoGetWindow >= 60)
    {
        pfrom->smsgData.nPoGetWindow = now;
        pfrom->smsgData.nPoGetCount = 0;
        pfrom->smsgData.nPoGetBytes = 0;
        pfrom->smsgData.setPoServed.clear();
    }
    if (++pfrom->smsgData.nPoGetCount > NYX_PO_GETS_PER_MIN
        || !pfrom->smsgData.setPoServed.insert(std::string((const char*)&vchData[0], 20)).second)
        return;

    std::vector<unsigned char> vchOut(vchData.begin(), vchData.end());
    vchOut.resize(24);
    uint32_t nObj = 0;
    {
        LOCK(cs_nyxv2);
        std::vector<const NyxPoStore::Record*> vRec;
        nyxPoStore.Get(&vchData[0], vRec);
        for (size_t i = 0; i < vRec.size(); ++i)
        {
            if (!setPoRelayed.count(NyxPoStore::Key(vRec[i]->info)))
                continue;
            const std::vector<std::vector<unsigned char> >& vParts = vRec[i]->vParts;
            uint64_t nAdd = 0;
            for (size_t j = 0; j < vParts.size(); ++j)
                nAdd += 4 + vParts[j].size();
            if (nObj + vParts.size() > NYX_PO_MAX_OBJECTS || vchOut.size() + nAdd > NYX_PO_MAX_MSG)
                break;
            for (size_t j = 0; j < vParts.size(); ++j)
            {
                const uint32_t n = vParts[j].size();
                vchOut.insert(vchOut.end(), (const unsigned char*)&n, (const unsigned char*)&n + 4);
                vchOut.insert(vchOut.end(), vParts[j].begin(), vParts[j].end());
                nObj++;
            }
        }
    }
    memcpy(&vchOut[20], &nObj, 4);
    if (pfrom->smsgData.nPoGetBytes + vchOut.size() > NYX_PO_BYTES_PER_MIN)
        return;
    pfrom->smsgData.nPoGetBytes += vchOut.size();
    pfrom->PushMessage("smsgPo", vchOut);
}

static void SecureMsgV2HandlePo(CNode* pfrom, std::vector<unsigned char>& vchData)
{
    if (vchData.size() < 24 || vchData.size() > 24 + NYX_PO_MAX_MSG)
        return;
    const std::string addr((const char*)&vchData[0], 20);
    std::map<std::string, int64_t>::iterator itWant = pfrom->smsgData.mapPoWanted.find(addr);
    if (itWant == pfrom->smsgData.mapPoWanted.end())
        return;
    const bool fFresh = GetTime() - itWant->second <= NYX_PO_WANTED_TTL;
    pfrom->smsgData.mapPoWanted.erase(itWant);
    if (!fFresh)
        return;

    uint32_t nObj;
    memcpy(&nObj, &vchData[20], 4);
    if (nObj > NYX_PO_MAX_OBJECTS)
    {
        pfrom->Misbehaving(1, "smsgPo too many objects");
        return;
    }
    size_t off = 24;
    for (uint32_t i = 0; i < nObj; ++i)
    {
        uint32_t n;
        if (vchData.size() - off < 4)
            break;
        memcpy(&n, &vchData[off], 4);
        off += 4;
        if (n < SMSG_HDR_LEN || vchData.size() - off < n
            || ((SecureMessage*)&vchData[off])->nPayload != n - SMSG_HDR_LEN)
        {
            pfrom->Misbehaving(1, "smsgPo malformed object");
            return;
        }
        unsigned char* pHeader = &vchData[off];
        SecureMessage* psmsg = (SecureMessage*)pHeader;
        const int64_t nTs = psmsg->GetTimestamp(), now = GetTime();
        if (nTs > now + NYX_PO_TIME_LEEWAY || nTs < now - (int64_t)SMSG_RETENTION)
        {
            off += n;
            continue;
        }
        if (psmsg->version[0] != 2 || psmsg->version[1] != 1
            || SecureMsgValidate(pHeader, pHeader + SMSG_HDR_LEN, n - SMSG_HDR_LEN) != 0)
            pfrom->Misbehaving(1, "smsgPo invalid object");
        else
            SecureMsgV2PublicIntake(pfrom, pHeader, pHeader + SMSG_HDR_LEN, n - SMSG_HDR_LEN, &addr);
        off += n;
    }
}

static int NyxV2Prove(SecureMessage& smsg)
{
    if (SecureMsgSetHash(smsg.Header(), smsg.pPayload, smsg.nPayload) != 0)
        return 1;
    return SecureMsgValidate(smsg.Header(), smsg.pPayload, smsg.nPayload) == 0 ? 0 : 1;
}

int SecureMsgV2SendPrivate(const std::string& addressTo, const std::vector<unsigned char>& body,
                           std::string& msgidHex, std::string& sError)
{
    if (!fSecMsgEnabled || !fNyxV2)
    {
        sError = "Nyx v2 is not enabled (-nyxv2=1).";
        return 1;
    }
    if (body.empty() || body.size() > (size_t)nNyxMaxParts * NYX_PART_BODY_MAX)
    {
        sError = "Body must be 1.." + boost::lexical_cast<std::string>(nNyxMaxParts * NYX_PART_BODY_MAX) + " bytes.";
        return 1;
    }
    std::vector<unsigned char> inner = body;
    NyxSenderAuth auth;
    if (!NyxUnwrapSenderAuth(inner, auth))
    {
        sError = "Malformed sender auth slot.";
        return 1;
    }
    if (NyxPoIsPublicType(inner[0]))
    {
        sError = "Public body types cannot be sent privately.";
        return 1;
    }

    CBitcoinAddress coinAddrDest;
    CKeyID ckidDest;
    CPubKey cpkDest;
    if (!coinAddrDest.SetString(addressTo) || !coinAddrDest.GetKeyID(ckidDest))
    {
        sError = "Invalid destination address.";
        return 1;
    }
    if (SecureMsgGetStoredKey(ckidDest, cpkDest) != 0 && SecureMsgGetLocalKey(ckidDest, cpkDest) != 0)
    {
        sError = "No public key for the destination address.";
        return 1;
    }

    unsigned char msgid[16];
    GetRandBytes(msgid, sizeof(msgid));
    std::vector<std::vector<unsigned char> > vFrames;
    if (!NyxSplit(body, vFrames, msgid, nNyxMaxParts))
    {
        sError = "Could not split body.";
        return 1;
    }
    msgidHex = HexStr(msgid, msgid + 16);

    const int64_t nTime = GetTime();
    for (size_t i = 0; i < vFrames.size(); ++i)
    {
        SecureMessage smsg;
        smsg.version[0] = 2;
        smsg.version[1] = 0;
        smsg.SetTimestamp(nTime);
        if (SecureMsgV2Seal(cpkDest, vFrames[i], smsg) != 0 || NyxV2Prove(smsg) != 0)
        {
            sError = "Could not seal or prove part " + boost::lexical_cast<std::string>(i) + ".";
            return 1;
        }
        if (SecureMsgStore(smsg, true) != 0)
        {
            sError = "Could not store part " + boost::lexical_cast<std::string>(i) + ".";
            return 1;
        }
        if (SecureMsgGetLocalKey(ckidDest, cpkDest) == 0)
            SecureMsgScanMessage(smsg.Header(), smsg.pPayload, smsg.nPayload, true);
    }
    return 0;
}

int SecureMsgV2PublishPublic(const std::vector<unsigned char>& body, std::string& sError)
{
    if (!fSecMsgEnabled || !fNyxV2)
    {
        sError = "Nyx v2 is not enabled (-nyxv2=1).";
        return 1;
    }
    NyxPoInfo info;
    std::vector<unsigned char> inner = body;
    NyxSenderAuth auth;
    if (!NyxUnwrapSenderAuth(inner, auth) || NyxPoParse(&inner[0], inner.size(), info) != 0)
    {
        sError = "Body is not a well-formed public object.";
        return 1;
    }
    unsigned char msgid[16];
    GetRandBytes(msgid, sizeof(msgid));
    std::vector<std::vector<unsigned char> > vFrames;
    if (!NyxSplit(body, vFrames, msgid, nNyxMaxParts))
    {
        sError = "Could not split body.";
        return 1;
    }

    const int64_t nTime = GetTime();
    std::vector<std::vector<unsigned char> > vObjects;
    for (size_t i = 0; i < vFrames.size(); ++i)
    {
        SecureMessage smsg;
        smsg.version[0] = 2;
        smsg.version[1] = 1;
        smsg.SetTimestamp(nTime);
        smsg.nPayload = vFrames[i].size();
        smsg.pPayload = new unsigned char[smsg.nPayload];
        memcpy(smsg.pPayload, &vFrames[i][0], smsg.nPayload);
        SHA256_CTX ctx;
        SHA256_Init(&ctx);
        SHA256_Update(&ctx, smsg.timestamp, sizeof(smsg.timestamp));
        SHA256_Update(&ctx, smsg.pPayload, smsg.nPayload);
        SHA256_Final(smsg.mac, &ctx);
        if (NyxV2Prove(smsg) != 0)
        {
            sError = "Could not prove part " + boost::lexical_cast<std::string>(i) + ".";
            return 1;
        }
        std::vector<unsigned char> raw(smsg.Header(), smsg.Header() + SMSG_HDR_LEN);
        raw.insert(raw.end(), smsg.pPayload, smsg.pPayload + smsg.nPayload);
        vObjects.push_back(raw);
    }

    LOCK(cs_smsg);
    for (size_t i = 0; i < vObjects.size(); ++i)
        SecureMsgV2PublicIntake(NULL, &vObjects[i][0], &vObjects[i][SMSG_HDR_LEN],
                                vObjects[i].size() - SMSG_HDR_LEN, NULL);
    return 0;
}

int SecureMsgPoGet(const std::vector<unsigned char>& addrHash20)
{
    if (!fNyxV2 || addrHash20.size() != 20)
        return 0;
    int nSent = 0;
    const std::string addr((const char*)&addrHash20[0], 20);
    const int64_t now = GetTime();
    LOCK(cs_vNodes);
    for (CNode* pnode : vNodes)
    {
        if (!pnode->smsgData.fEnabled || !SecureMsgPeerV2(pnode))
            continue;
        std::map<std::string, int64_t>& mWant = pnode->smsgData.mapPoWanted;
        for (std::map<std::string, int64_t>::iterator it = mWant.begin(); it != mWant.end();)
            if (now - it->second > NYX_PO_WANTED_TTL)
                mWant.erase(it++);
            else
                ++it;
        if (!mWant.count(addr) && mWant.size() >= NYX_PO_WANTED_MAX)
            continue;
        mWant[addr] = now;
        pnode->PushMessage("smsgPoGet", addrHash20);
        nSent++;
    }
    return nSent;
}

void SecureMsgPoList(std::vector<NyxPoListEntry>& out)
{
    out.clear();
    LOCK(cs_nyxv2);
    std::vector<std::pair<std::string, const NyxPoStore::Record*> > vAll;
    nyxPoStore.All(vAll);
    for (size_t i = 0; i < vAll.size(); ++i)
    {
        const NyxPoStore::Record& r = *vAll[i].second;
        NyxPoListEntry e;
        e.addrHash = HexStr(r.info.addrHash, r.info.addrHash + 20);
        e.type = r.info.type;
        e.epoch = r.info.epoch;
        e.seq = r.info.seq;
        e.nParts = r.vParts.size();
        e.lastSeen = r.nLastSeen;
        e.fRelayed = setPoRelayed.count(vAll[i].first) > 0;
        out.push_back(e);
    }
}

void SecureMsgV2Delivered(std::vector<NyxV2Delivered>& out)
{
    LOCK(cs_nyxv2);
    out = vNyxDelivered;
}

void SecureMsgV2Progress(std::vector<NyxSetProgress>& vPriv, std::vector<NyxSetProgress>& vPub,
                         uint64_t& nPrivBytes, uint64_t& nPubBytes)
{
    LOCK(cs_nyxv2);
    nyxPrivParts.List(vPriv);
    nyxPubParts.List(vPub);
    nPrivBytes = nyxPrivParts.NodeBytes();
    nPubBytes = nyxPubParts.NodeBytes();
}

static int NyxPoVerifyTestOk(const std::vector<uint8_t>&)
{
    return NYX_PO_OK;
}

NyxSenderAuthPolicy nyxSenderAuthPolicy;

bool NyxLoadSenderAuthPolicy(std::string& error)
{
    error.clear();
    NyxSenderAuthPolicy policy;
    int64_t minimum, limit;
    const std::string topics = GetArg("-nyxauthtopics", "public-bundles");
    if (!ParseInt64(GetArg("-nyxauthminvalue", "100000000"), &minimum) || minimum < 0
        || !ParseInt64(GetArg("-nyxauthperepoch", "100"), &limit) || limit < 1 || limit > UINT32_MAX
        || (topics != "public-bundles" && topics != "open-posting"))
    {
        error = "Invalid Nyx sender auth policy: minvalue >= 0, perepoch 1..4294967295, "
                "topics public-bundles or open-posting";
        return false;
    }
    policy.minNoteValue = minimum;
    policy.perEpochLimit = (uint32_t)limit;
    policy.requireOpenPosting = topics == "open-posting";
    nyxSenderAuthPolicy = policy;
    return true;
}

static void SecureMsgV2Init()
{
    fNyxV2 = GetBoolArg("-nyxv2", false);
    int64_t n = GetArg("-nyxmaxparts", NYX_MAX_PARTS);
    nNyxMaxParts = (unsigned int)std::max<int64_t>(1, std::min<int64_t>(NYX_MAX_PARTS, n));
    fNyxPoTestVerify = fRegTest && GetBoolArg("-nyxpotestverify", false);
    NyxPoSetVerifyHook(fNyxPoTestVerify ? NyxPoVerifyTestOk : NULL);
    if (fNyxV2)
    {
        NyxPoLoad();
        NyxIdTryLoad();
    }
}

// Expiry and peer-disconnect cleanup, from ThreadSecureMsg.
static void SecureMsgV2Housekeeping()
{
    if (!fNyxV2)
        return;
    std::set<std::string> setLive;
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
            setLive.insert(NyxPeerOwner(pnode));
    }
    {
        LOCK(cs_nyxv2);
        const int64_t now = GetTime();
        nyxPrivParts.Expire(now);
        nyxPubParts.Expire(now);
        std::vector<NyxSetProgress> vPub;
        nyxPubParts.List(vPub);
        for (size_t i = 0; i < vPub.size(); ++i)
            if (vPub[i].owner != "self" && !setLive.count(vPub[i].owner))
                nyxPubParts.FreeOwner(vPub[i].owner);
    }
    SecureMsgPoExpire(GetTime());
    NyxIdHousekeeping();
}
