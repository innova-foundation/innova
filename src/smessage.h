// Copyright (c) 2014 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef SEC_MESSAGE_H
#define SEC_MESSAGE_H

#include <leveldb/db.h>
#include <leveldb/write_batch.h>
#include <set>

#include "net.h"
#include "db.h"
#include "wallet.h"
#include "lz4/lz4.h"
#include "nyxparts.h"
#include "nyxpo.h"


const unsigned int SMSG_HDR_LEN         = 104;               // length of unencrypted header, 4 + 2 + 1 + 8 + 16 + 33 + 32 + 4 +4
const unsigned int SMSG_PL_HDR_LEN      = 1+20+65+4;         // length of encrypted header in payload
const unsigned int SMSG_PL_HDR_LEN_ANON = 1+4+4;             // same header with the from-address and signature omitted

// Smallest payload any encrypt can emit: one AES-CBC block. Anything shorter is
// a truncated record, and subtracting a header length from it wraps.
const unsigned int SMSG_MIN_PAYLOAD_LEN = 16;

const unsigned int SMSG_BUCKET_LEN      = 60 * 10;           // in seconds
const unsigned int SMSG_RETENTION       = 60 * 60 * 48;      // in seconds
const unsigned int SMSG_SEND_DELAY      = 2;                 // in seconds, SecureMsgSendData will delay this long between firing
const unsigned int SMSG_THREAD_DELAY    = 20;

const unsigned int SMSG_TIME_LEEWAY     = 60;
const unsigned int SMSG_TIME_IGNORE     = 90;                // seconds that a peer is ignored for if they fail to deliver messages for a smsgWant
const unsigned int SMSG_MAX_PEER_LOCKS  = 16;                // buckets one peer may hold locked at once


const unsigned int SMSG_MAX_MSG_BYTES   = 4096;              // the user input part

// max size of payload worst case compression
const unsigned int SMSG_MAX_MSG_WORST = LZ4_COMPRESSBOUND(SMSG_MAX_MSG_BYTES+SMSG_PL_HDR_LEN);

const unsigned int SMSG_V2_MAX_PAYLOAD = 4352;
const unsigned int SMSG_V2_PUBLIC_MIN = NYX_FRAME_PREFIX + 1;

static_assert(NYX_FRAME_PREFIX + NYX_PART_BODY_MAX + 16 <= SMSG_V2_MAX_PAYLOAD, "v2 part must fit one object");
static_assert(NYX_MAX_PARTS * NYX_PART_BODY_MAX == NYX_MAX_BODY, "v2 body cap");

// Dandelion++ for smsg: stem relay timeout before fluff fallback
const unsigned int SMSG_STEM_TIMEOUT = 45;  // seconds — shorter than tx stem (messages are less frequent)



#define SMSG_MASK_UNREAD            (1 << 0)



extern bool fSecMsgEnabled;

class SecMsgStored;

// Inbox db changed, called with lock cs_smsgDB held.
extern boost::signals2::signal<void (SecMsgStored& inboxHdr)> NotifySecMsgInboxChanged;

// Outbox db changed, called with lock cs_smsgDB held.
extern boost::signals2::signal<void (SecMsgStored& outboxHdr)> NotifySecMsgOutboxChanged;

// Wallet Unlocked, called after all messages received while locked have been processed.
extern boost::signals2::signal<void ()> NotifySecMsgWalletUnlocked;

// Typing notification received from a peer.
extern boost::signals2::signal<void (std::string senderAddr)> NotifySecMsgTyping;


class SecMsgBucket;
class SecMsgAddress;
class SecMsgOptions;

extern std::map<int64_t, SecMsgBucket>  smsgBuckets;
extern std::vector<SecMsgAddress>       smsgAddresses;
extern SecMsgOptions                    smsgOptions;

extern CCriticalSection cs_smsg;            // all except inbox and outbox
extern CCriticalSection cs_smsgDB;



#pragma pack(push, 1)
class SecureMessage
{
public:
    SecureMessage()
    {
        // Zero the whole header: every byte of it is broadcast, so none of it
        // may be left uninitialised. flags in particular is never assigned by
        // any writer and never consulted by any reader.
        memset(hash, 0, sizeof(hash));
        memset(version, 0, sizeof(version));
        flags     = 0;
        memset(timestamp, 0, sizeof(timestamp));
        memset(iv, 0, sizeof(iv));
        memset(cpkR, 0, sizeof(cpkR));
        memset(mac, 0, sizeof(mac));
        memset(nonse, 0, sizeof(nonse));
        nPayload = 0;
        pPayload = NULL;
    };

    int64_t GetTimestamp() const
    {
        int64_t nValue;
        memcpy(&nValue, timestamp, sizeof(nValue));
        return nValue;
    }

    void SetTimestamp(int64_t nValue)
    {
        memcpy(timestamp, &nValue, sizeof(nValue));
    }

    // The header is the first SMSG_HDR_LEN bytes of the object, not of hash[].
    unsigned char* Header() { return reinterpret_cast<unsigned char*>(this); }
    const unsigned char* Header() const { return reinterpret_cast<const unsigned char*>(this); }

    ~SecureMessage()
    {
        if (pPayload)
            delete[] pPayload;
        pPayload = NULL;
    };

    unsigned char   hash[4];
    unsigned char   version[2];
    unsigned char   flags;
    // Bytes, not int64_t: the struct is packed and offset 7 is misaligned. Layout is
    // unchanged (offset 7, 8 bytes, raw 104-byte header copy); use the accessors below.
    unsigned char   timestamp[8];
    unsigned char   iv[16];
    unsigned char   cpkR[33];
    unsigned char   mac[32];
    unsigned char   nonse[4];
    uint32_t        nPayload;
    unsigned char*  pPayload;

};
#pragma pack(pop)
static_assert(offsetof(SecureMessage, hash) == 0 && offsetof(SecureMessage, pPayload) == SMSG_HDR_LEN,
              "SecureMessage header must be the leading SMSG_HDR_LEN bytes");


class MessageData
{
// -- Decrypted SecureMessage data
public:
    int64_t                     timestamp;
    std::string                 sToAddress;
    std::string                 sFromAddress;
    std::vector<unsigned char>  vchMessage;         // null terminated plaintext
};


class SecMsgToken
{
public:
    SecMsgToken(int64_t ts, unsigned char* p, int np, long int o, uint16_t fileNo=1, uint8_t v2=0)
    {
        timestamp = ts;
        fileId = fileNo;
        fV2 = v2;

        if (np < 8) // payload will always be > 8, just make sure
            memset(sample, 0, 8);
        else
            memcpy(sample, p, 8);
        offset = o;
    };

    SecMsgToken()
    {
        timestamp = 0;
        fileId = 1;
        fV2 = 0;
        memset(sample, 0, 8);
        offset = 0;
    };

    ~SecMsgToken() {};

    bool operator <(const SecMsgToken& y) const
    {
        // pack and memcmp from timesent?
        if (timestamp == y.timestamp)
            return memcmp(sample, y.sample, 8) < 0;
        return timestamp < y.timestamp;
    }

    int64_t                     timestamp;    // doesn't need to be full 64 bytes?
    uint16_t                    fileId;
    unsigned char               sample[8];    // first 8 bytes of payload - a hash
    int64_t                     offset;       // offset
    uint8_t                     fV2;          // from the header; not part of ordering

};


class SecMsgBucket
{
public:
    SecMsgBucket()
    {
        timeChanged     = 0;
        timeChangedV1   = 0;
        hash            = 0;
        hashV1          = 0;
        nV2Live         = 0;
        nTokenCountV1   = 0;
        nCountV1Hashed  = 0;
        nLockCount      = 0;
        nLockPeerId     = 0;
        nTokenCount     = 0;
        hashCmp         = 0;
        fCompacted      = false;
    };
    ~SecMsgBucket() {};

    void hashBucket();

    bool compact(int64_t nBucketTime);
    bool expand(int64_t nBucketTime);
    bool isCompacted() const { return fCompacted; }
    uint32_t getTokenCount(bool fV1Only = false) const
    {
        if (fCompacted)
            return fV1Only ? nTokenCountV1 : nTokenCount;
        return (uint32_t)setTokens.size() - (fV1Only ? nV2Live : 0);
    }
    std::pair<std::set<SecMsgToken>::iterator, bool> insertToken(const SecMsgToken& token);
    void eraseToken(std::set<SecMsgToken>::iterator it);
    void clearTokens();
    bool refuseToken(const SecMsgToken& token);
    uint32_t getCmpCount() const { return getTokenCount() + (uint32_t)setRefused.size(); }
    uint32_t getCmpHash() const { return setRefused.empty() ? hash : hashCmp; }

    int64_t                     timeChanged;
    int64_t                     timeChangedV1;  // last change visible to v1 peers
    uint32_t                    hash;           // token set should get ordered the same on each node
    uint32_t                    hashV1;         // v1 tokens only
    uint32_t                    nLockCount;     // set when smsgWant first sent, unset at end of smsgMsg, ticks down in ThreadSecureMsg()
    uint32_t                    nLockPeerId;    // id of peer that bucket is locked for
    std::set<SecMsgToken>       setTokens;
    std::set<SecMsgToken>       setRefused;     // public parts received but not held; count as seen in inv comparison
    uint32_t                    hashCmp;        // hash over setTokens and setRefused

private:
    void hashCompare();

    uint32_t                    nTokenCount;    // Token count when compacted (memory optimization)
    uint32_t                    nTokenCountV1;
    uint32_t                    nV2Live;
    uint32_t                    nCountV1Hashed; // v1 count at the last hashBucket
    bool                        fCompacted;     // True if setTokens has been cleared to save memory

};


// -- get at the data
class CBitcoinAddress_B : public CBitcoinAddress
{
public:
    unsigned char getVersion()
    {
        return nVersion;
    }
};

class CKeyID_B : public CKeyID
{
public:
    unsigned int* GetPPN()
    {
        return pn;
    }
};


class SecMsgAddress
{
public:
    SecMsgAddress() {};
    SecMsgAddress(std::string sAddr, bool receiveOn, bool receiveAnon)
    {
        sAddress            = sAddr;
        fReceiveEnabled     = receiveOn;
        fReceiveAnon        = receiveAnon;
    };

    std::string     sAddress;
    bool            fReceiveEnabled;
    bool            fReceiveAnon;

    IMPLEMENT_SERIALIZE
    (
        READWRITE(this->sAddress);
        READWRITE(this->fReceiveEnabled);
        READWRITE(this->fReceiveAnon);
    );
};

class SecMsgOptions
{
public:
    SecMsgOptions()
    {
        // -- default options
        fNewAddressRecv = true;
        fNewAddressAnon = true;
    }

    bool fNewAddressRecv;
    bool fNewAddressAnon;
};


class SecMsgCrypter
{
private:
    unsigned char chKey[32];
    unsigned char chIV[16];
    bool fKeySet;
public:

    SecMsgCrypter()
    {
        // Try to keep the key data out of swap (and be a bit over-careful to keep the IV that we don't even use out of swap)
        // Note that this does nothing about suspend-to-disk (which will put all our key data on disk)
        // Note as well that at no point in this program is any attempt made to prevent stealing of keys by reading the memory of the running process.
        LockedPageManager::Instance().LockRange(&chKey[0], sizeof chKey);
        LockedPageManager::Instance().LockRange(&chIV[0], sizeof chIV);
        fKeySet = false;
    }

    ~SecMsgCrypter()
    {
        // clean key
        memset(&chKey, 0, sizeof chKey);
        memset(&chIV, 0, sizeof chIV);
        fKeySet = false;

        LockedPageManager::Instance().UnlockRange(&chKey[0], sizeof chKey);
        LockedPageManager::Instance().UnlockRange(&chIV[0], sizeof chIV);
    }

    bool SetKey(const std::vector<unsigned char>& vchNewKey, unsigned char* chNewIV);
    bool SetKey(const unsigned char* chNewKey, unsigned char* chNewIV);
    bool Encrypt(unsigned char* chPlaintext, uint32_t nPlain, std::vector<unsigned char> &vchCiphertext);
    bool Decrypt(unsigned char* chCiphertext, uint32_t nCipher, std::vector<unsigned char>& vchPlaintext);
};


class SecMsgStored
{
public:
    int64_t                         timeReceived;
    char                            status;         // read etc
    uint16_t                        folderId;
    std::string                     sAddrTo;        // when in owned addr, when sent remote addr
    std::string                     sAddrOutbox;    // owned address this copy was encrypted with
    std::vector<unsigned char>      vchMessage;     // message header + encryped payload

    IMPLEMENT_SERIALIZE
    (
        READWRITE(this->timeReceived);
        READWRITE(this->status);
        READWRITE(this->folderId);
        READWRITE(this->sAddrTo);
        READWRITE(this->sAddrOutbox);
        READWRITE(this->vchMessage);
    );
};

class SecMsgDB
{
public:
    SecMsgDB()
    {
        activeBatch = NULL;
    };

    ~SecMsgDB()
    {
        // -- deletes only data scoped to this TxDB object.

        if (activeBatch)
            delete activeBatch;
    };

    bool Open(const char* pszMode="r+");

    bool ScanBatch(const CDataStream& key, std::string* value, bool* deleted) const;

    bool TxnBegin();
    bool TxnCommit(bool fSync = true);
    bool TxnAbort();

    bool ReadPK(CKeyID& addr, CPubKey& pubkey);
    bool WritePK(CKeyID& addr, CPubKey& pubkey);
    bool ExistsPK(CKeyID& addr);

    bool NextSmesg(leveldb::Iterator* it, std::string& prefix, unsigned char* vchKey, SecMsgStored& smsgStored);
    bool NextSmesgKey(leveldb::Iterator* it, std::string& prefix, unsigned char* vchKey);
    bool ReadSmesg(unsigned char* chKey, SecMsgStored& smsgStored);
    bool WriteSmesg(unsigned char* chKey, SecMsgStored& smsgStored);
    bool ExistsSmesg(unsigned char* chKey);
    bool EraseSmesg(unsigned char* chKey);

    leveldb::DB *pdb;       // points to the global instance
    leveldb::WriteBatch *activeBatch;

};

std::string getTimeString(int64_t timestamp, char *buffer, size_t nBuffer);
std::string fsReadable(uint64_t nBytes);


int SecureMsgBuildBucketSet();
void SecureMsgBucketTick(int64_t now);
// Buckets currently locked for this peer; cs_smsg must be held.
unsigned int SecureMsgPeerLockCount(uint32_t nPeerId);
int SecureMsgAddWalletAddresses();

int SecureMsgReadIni();
int SecureMsgWriteIni();

bool SecureMsgStart(bool fDontStart, bool fScanChain);
bool SecureMsgShutdown();

bool SecureMsgEnable();
bool SecureMsgDisable();

bool SecureMsgReceiveData(CNode* pfrom, std::string strCommand, CDataStream& vRecv);
bool SecureMsgSendData(CNode* pto, bool fSendTrickle);


bool SecureMsgScanBlock(CBlock& block);
bool ScanChainForPublicKeys(CBlockIndex* pindexStart);
bool SecureMsgScanBlockChain();
bool SecureMsgScanBuckets();


int SecureMsgWalletUnlocked();
int SecureMsgWalletKeyChanged(std::string sAddress, std::string sLabel, ChangeType mode);

int SecureMsgScanMessage(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload, bool reportToGui);

int SecureMsgGetStoredKey(CKeyID& ckid, CPubKey& cpkOut);
int SecureMsgGetLocalKey(CKeyID& ckid, CPubKey& cpkOut);
int SecureMsgInsertAddress(CKeyID& hashKey, CPubKey& pubKey);
int SecureMsgGetLocalPublicKey(std::string& strAddress, std::string& strPublicKey);

int SecureMsgAddAddress(std::string& address, std::string& publicKey);

int SecureMsgRetrieve(SecMsgToken &token, std::vector<unsigned char>& vchData);

int SecureMsgReceive(CNode* pfrom, std::vector<unsigned char>& vchData);

int SecureMsgStoreUnscanned(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload);
int SecureMsgStore(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload, bool fUpdateBucket);
int SecureMsgStore(SecureMessage& smsg, bool fUpdateBucket);



int SecureMsgSend(std::string& addressFrom, std::string& addressTo, std::string& message, std::string& sError,
                  int64_t nTimestamp = 0, bool fOutbox = true);

/** Dandelion++ stem relay for a single PoW'd message.
 *  Returns true if stem relay succeeded, false if should fluff immediately. */
bool SecureMsgStemRelay(unsigned char* pHeader, unsigned char* pPayload, uint32_t nPayload);

/** Process an incoming smsgStem message (Dandelion++ stem phase). */
bool SecureMsgHandleStem(CNode* pfrom, std::vector<unsigned char>& vchData);

/** Check stem timeouts and fluff expired messages. */
void SecureMsgCheckStemTimeouts();

/** Stem state: tracks messages in the Dandelion++ stem phase */
struct SmsgStemEntry {
    std::vector<unsigned char> vchMessage;  // header + payload
    int64_t nStemStartTime;
    bool fRelayed;  // true if we've already relayed to our stem peer
};

extern CCriticalSection cs_smsgStem;
extern std::map<uint256, SmsgStemEntry> mapSmsgStemState;

/** Opt-in typing record inside an encrypted SMSG; off unless fNyxTyping. */
bool SecureMsgSendTyping(const std::string& addrFrom, const std::string& addrTo);
extern bool fNyxTyping;

/** Full decrypted plaintext, including any nyx extension after the NUL. */
std::string SecureMsgPlaintext(const MessageData& msg);
/** Embed removals stored in the inbox and outbox, as (verified sender, embed id). */
void SecureMsgCollectEmbedRemovals(std::vector<std::pair<std::string, std::string> >& out);
/** Recipients of every outbox message. */
void SecureMsgCollectSentTo(std::set<std::string>& out);
/** Address book entries as address strings. Takes cs_wallet; call without cs_smsgDB held. */
void SecureMsgCollectAddressBook(std::set<std::string>& out);
/** NyxSenderState for an incoming sender: blocked, known (sent to, address book, accepted) or request. */
int SecureMsgSenderState(const std::string& from, const std::set<std::string>& sentTo,
                         const std::set<std::string>& book);
/** Erase inbox messages from addr; returns the count. */
int SecureMsgDiscardFrom(const std::string& addr);
/** Send a removal for an embed this wallet sent, to that message's recipient. */
int SecureMsgRemoveEmbed(const std::string& id, std::string& sError);

struct NyxThreadMsg;
/** Messages exchanged with counterpart, oldest first; mine[i] is true for outbox copies. */
void SecureMsgCollectConversation(const std::string& counterpart, std::vector<NyxThreadMsg>& out,
                                  std::vector<bool>& mine);
struct NyxStoredRef
{
    std::string sender, counterpart, myAddr, text, gid;
    int64_t timestamp;
    bool fMine;
    int maxEditSeq;     // highest edit seq this wallet sent for it
    NyxStoredRef() : timestamp(0), fMine(false), maxEditSeq(0) {}
};
bool SecureMsgFindByMid(const std::string& mid, NyxStoredRef& ref);
/** Erase stored copies of mid whose authenticated sender is signer; returns the count. */
int SecureMsgWipeMid(const std::string& signer, const std::string& mid);
int SecureMsgSendReply(const std::string& mid, const std::string& body, std::string& sError);
int SecureMsgSendReact(const std::string& mid, const std::string& emoji, bool fAdd, std::string& sError);
int SecureMsgSendEdit(const std::string& mid, const std::string& body, std::string& sError);
/** Sends the delete to the recipient and wipes this wallet's copy. */
int SecureMsgSendDelete(const std::string& mid, std::string& sError);

struct NyxGroupState;
struct NyxGroupView
{
    std::string gid, name, owner, myAddr, creator, rnd;
    std::vector<std::string> members;
    int64_t createTime;
    int epoch;
    bool fMember, fRequest, fHidden, fFrozen;
    int64_t lastTs;
    NyxGroupView() : createTime(0), epoch(0), fMember(false), fRequest(false), fHidden(false), fFrozen(false), lastTs(0) {}
};
/** Groups this wallet belongs or belonged to; fRequest when the owner is not a known contact. */
void SecureMsgCollectGroups(std::vector<NyxGroupView>& out);
bool SecureMsgGetGroup(const std::string& gid, NyxGroupView& out);
/** Process queued catch-up outside cs_smsg and cs_smsgDB. */
void SecureMsgGroupCatchUp();
/** Group messages after applying roster, replies, reactions, edits and deletes; deduplicated by mid. */
void SecureMsgCollectGroupThread(const std::string& gid, std::vector<NyxThreadMsg>& out, std::vector<bool>& mine);
int SecureMsgGroupCreate(const std::string& from, const std::string& name, const std::vector<std::string>& members,
                         std::string& gid, std::string& sError);
int SecureMsgGroupSend(const std::string& gid, const std::string& body, const std::vector<std::string>& extraRecs,
                       std::string& sError);
int SecureMsgGroupAdd(const std::string& gid, const std::string& addr, std::string& sError);
int SecureMsgGroupRemove(const std::string& gid, const std::string& addr, std::string& sError);
int SecureMsgGroupLeave(const std::string& gid, std::string& sError);
int SecureMsgGroupRename(const std::string& gid, const std::string& name, std::string& sError);
int SecureMsgGroupSetOwner(const std::string& gid, const std::string& addr, std::string& sError);
/** Accept or hide a group invite; stored as "grp<gid>" in nyxcontacts.dat. */
bool SecureMsgGroupAccept(const std::string& gid);
bool SecureMsgGroupHide(const std::string& gid);


/** Canonical v1 proof transcript: header[4..103] || payload || payload. */
bool SecureMsgComputeProofHash(const SecureMessage& smsg,
                               const unsigned char* pPayload,
                               uint32_t nPayload,
                               unsigned char hashOut[32]);

/** Canonical v1 authentication transcript: timestamp wire bytes || payload. */
bool SecureMsgComputeMessageMAC(const unsigned char key[32],
                                const SecureMessage& smsg,
                                const unsigned char* pPayload,
                                uint32_t nPayload,
                                unsigned char macOut[32]);
bool SecureMsgVerifyMessageMAC(const unsigned char key[32],
                               const SecureMessage& smsg,
                               const unsigned char* pPayload,
                               uint32_t nPayload);

int SecureMsgValidate(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload);

extern bool fNyxV2;
extern unsigned int nNyxMaxParts;
extern bool fNyxPoTestVerify;

/** Largest payload a stored or relayed object of this header's version may carry. */
uint32_t SecureMsgPayloadCap(const unsigned char* pHeader);
bool SecureMsgIsV2(const unsigned char* pHeader);
/** Whether v2 objects may be offered to or accepted from this peer. */
bool SecureMsgPeerV2(const CNode* pnode);
bool SecureMsgProofMeetsTargetFor(const unsigned char* pHeader, const unsigned char hash[32]);

struct NyxV2Delivered
{
    std::string sAddrTo;
    std::string msgid;
    uint8_t type;
    uint32_t nLen;
    uint8_t hash[32];
    int64_t timeReceived;
};
/** Bodies completed by the private reassembler, newest last (debug surface until the session layer). */
void SecureMsgV2Delivered(std::vector<NyxV2Delivered>& out);
void SecureMsgV2Progress(std::vector<NyxSetProgress>& vPriv, std::vector<NyxSetProgress>& vPub,
                         uint64_t& nPrivBytes, uint64_t& nPubBytes);
/** Split body into {2,0} parts to addressTo, prove each and store for relay. */
int SecureMsgV2SendPrivate(const std::string& addressTo, const std::vector<unsigned char>& body,
                           std::string& msgidHex, std::string& sError);
/** Split body into {2,1} parts, prove each and run them through the public intake. */
int SecureMsgV2PublishPublic(const std::vector<unsigned char>& body, std::string& sError);
/** Ask v2 peers for the public objects of addrHash20. */
int SecureMsgPoGet(const std::vector<unsigned char>& addrHash20);
struct NyxPoListEntry
{
    std::string addrHash;
    uint8_t type;
    uint32_t epoch, seq, nParts;
    int64_t lastSeen;
    bool fRelayed;
};
void SecureMsgPoList(std::vector<NyxPoListEntry>& out);
/** Expires public objects older than the keep window. */
void SecureMsgPoExpire(int64_t nNow);
/** Revoked device ids the relay derives from the keyrings it holds for an address. */
size_t SecureMsgPoRevokedCount(const uint8_t addrHash[20]);
/** Decode one persisted public object record; false on any bound or parse failure. */
bool SecureMsgPoDecodeRecord(const std::string& v, NyxPoStore::Record& rec);
struct NyxPinInput;
/** Verified keyrings and certs (and optionally bundles) held for an address. */
void SecureMsgPoCollect(const uint8_t addrHash[20], NyxPinInput& out, std::vector<std::vector<uint8_t> >* pBundles = NULL);
int SecureMsgSetHash(unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload);

int SecureMsgEncrypt(SecureMessage& smsg, std::string& addressFrom, std::string& addressTo, std::string& message, int64_t nTimestamp = 0);

int SecureMsgDecrypt(bool fTestOnly, std::string& address, unsigned char *pHeader, unsigned char *pPayload, uint32_t nPayload, MessageData& msg);
int SecureMsgDecrypt(bool fTestOnly, std::string& address, SecureMessage& smsg, MessageData& msg);

/** Split a stored record (header || payload) into the pointers SecureMsgDecrypt
 *  wants. Returns false when the record is too short to hold both, which is what
 *  makes size() - SMSG_HDR_LEN wrap at the call sites that read the database. */
bool SecureMsgSplitStored(std::vector<unsigned char>& vchMessage,
                          unsigned char*& pHeaderOut,
                          unsigned char*& pPayloadOut,
                          uint32_t& nPayloadOut);



#endif // SEC_MESSAGE_H
