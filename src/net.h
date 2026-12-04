// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef BITCOIN_NET_H
#define BITCOIN_NET_H

#include <algorithm>
#include <atomic>
#include <deque>
#include <array>
#include <atomic>
#include <boost/array.hpp>
#include <boost/foreach.hpp>
#include <openssl/rand.h>

#ifndef WIN32
#include <arpa/inet.h>
#endif

#include "core.h"
#include "mruset.h"
#include "netbase.h"
#include "protocol.h"
#include "addrman.h"
#include "bloom.h"

class CNode;
class CBlockLocator;
class CBlockIndex;
extern int nBestHeight;


/** Time between pings automatically sent out for latency probing and keepalive (in seconds). */
/** Outbound slots the connection opener may fill; also the inbound reserve. */
static const int MAX_OUTBOUND_CONNECTIONS = 16;
static const int PING_INTERVAL = 2 * 60;
/** Time after which to disconnect, after waiting for a ping response (or inactivity). */
static const int TIMEOUT_INTERVAL = 20 * 60;

// Blocks a peer may have in flight. Every path that requests a block must consult this window.
static const size_t MAX_BLOCKS_IN_FLIGHT_PER_PEER = 128;

inline unsigned int ReceiveFloodSize() { return 1000*GetArg("-maxreceivebuffer", 50*1000); }
static const unsigned int DEFAULT_MAX_SEND_BUFFER = 64 * 1000; // kB per peer
inline unsigned int SendBufferSize() { return 1000*GetArg("-maxsendbuffer", DEFAULT_MAX_SEND_BUFFER); }
bool SendDrainUnblocksGetData(size_t nBefore, size_t nAfter, size_t nLimit);
inline unsigned int ReceiveFloodHardSize()
{
    unsigned int nSoft = ReceiveFloodSize();
    return nSoft > 0x7fffffffU ? 0xffffffffU : nSoft * 2;
}
inline int64_t ReceiveFloodDrainWindow()
{
    int64_t nWindow = GetArg("-receiveflooddrainwindow", 30);
    if (nWindow < 5)
        nWindow = 5;
    if (nWindow > 300)
        nWindow = 300;
    return nWindow;
}

void AddOneShot(std::string strDest);
// Fixed seeds are added after this many seconds with an empty address table or no outbound
// peer, and again at the same interval while there is still none.
static const int64_t FIXED_SEED_WAIT = 60;
// The DNS seed is asked again while outbound peers number fewer than DNS_SEED_MIN_OUTBOUND,
// after a delay that doubles from DNS_SEED_RETRY_MIN to DNS_SEED_RETRY_MAX seconds.
static const int DNS_SEED_MIN_OUTBOUND = 2;
static const int64_t DNS_SEED_RETRY_MIN = 60;
static const int64_t DNS_SEED_RETRY_MAX = 3600;
int64_t NextDNSSeedRetryDelay(int64_t nDelay);
bool ShouldRetryDNSSeed(int nOutbound);
bool ShouldAddFixedSeeds(size_t nAddrman, int nOutbound, int64_t nSinceStart,
                         int64_t nSinceLastAdd, bool fTestChain);
bool FixedSeedAllowed(const CNetAddr& addr);
bool OpenNetworkConnectionSimple(const CAddress& addrConnect, const char *strDest = NULL);
bool RecvLine(SOCKET hSocket, std::string& strLine);
bool GetMyExternalIP(CNetAddr& ipRet);
void AddressCurrentlyConnected(const CService& addr);
bool IsBadPort(uint16_t port);
CNode* FindNode(const CNetAddr& ip);
CNode* FindNode(const CSubNet& subNet);
CNode* FindNode(const std::string& addrName);
CNode* FindNode(const CService& ip);
//CNode* ConnectNode(CAddress addrConnect, const char *strDest = NULL);
CNode* ConnectNode(CAddress addrConnect, const char *strDest = NULL, bool colLateralMaster=false);
void MapPort();
unsigned short GetListenPort();
bool BindListenPort(const CService &bindAddr, std::string& strError=REF(std::string()), bool fWhitelisted = false);
void StartTor(void* parg);
void StartNode(void* parg);
bool StartStakeMiner();
// Signals the node threads and waits a bounded time for them; false if any is left.
bool StopNodeThreads();
// Names of the node threads still counted as running, comma separated.
std::string ThreadsStillRunning();
bool StopNode();
void SocketSendData(CNode *pnode);

// Signals for message handling
struct CNodeSignals
{
    boost::signals2::signal<bool (CNode*)> ProcessMessages;
    boost::signals2::signal<bool (CNode*, bool)> SendMessages;
};

CNodeSignals& GetNodeSignals();

typedef int NodeId;

enum
{
    LOCAL_NONE,   // unknown
    LOCAL_IF,     // address a local interface listens on
    LOCAL_BIND,   // address explicit bound to
    LOCAL_UPNP,   // address reported by UPnP
    LOCAL_HTTP,   // address reported by whatismyip.com and similar
    LOCAL_MANUAL, // address explicitly specified (-externalip=)

    LOCAL_MAX
};

void SetLimited(enum Network net, bool fLimited = true);
bool IsLimited(enum Network net);
bool IsLimited(const CNetAddr& addr);
bool AddLocal(const CService& addr, int nScore = LOCAL_NONE);
bool AddLocal(const CNetAddr& addr, int nScore = LOCAL_NONE);
bool SeenLocal(const CService& addr);
bool IsLocal(const CService& addr);
bool GetLocal(CService &addr, const CNetAddr *paddrPeer = NULL);
bool IsReachable(const CNetAddr &addr);
void SetReachable(enum Network net, bool fFlag = true);
CAddress GetLocalAddress(const CNetAddr *paddrPeer = NULL);

extern std::vector<std::string> vAddedNodes;
extern CCriticalSection cs_vAddedNodes;

enum
{
    MSG_TX = 1,
    MSG_BLOCK,
    // Nodes may always request a MSG_FILTERED_BLOCK in a getdata, however,
    // MSG_FILTERED_BLOCK should not appear in any invs except as a part of getdata.
    MSG_FILTERED_BLOCK,
    MSG_TXLOCK_REQUEST,
    MSG_TXLOCK_VOTE,
    MSG_SPORK,
    MSG_COLLATERALNODE_WINNER
};



/** Thread types */
enum threadId
{
    THREAD_SOCKETHANDLER,
    THREAD_OPENCONNECTIONS,
    THREAD_MESSAGEHANDLER,
    THREAD_RPCLISTENER,
    THREAD_UPNP,
    THREAD_DNSSEED,
    THREAD_ADDEDCONNECTIONS,
    THREAD_DUMPADDRESS,
    THREAD_RPCHANDLER,
    THREAD_STAKE_MINER,
    THREAD_TORNET,
    THREAD_ONIONSEED,
    THREAD_FINALITY_VOTER,
    THREAD_MIX,

    THREAD_MAX
};

extern bool fDiscover;
extern bool fUseUPnP;
extern uint64_t nLocalServices;
extern uint64_t nLocalHostNonce;
extern CAddress addrSeenByPeer;
extern std::array<std::atomic<int>, THREAD_MAX> vnThreadsRunning;
extern CAddrMan addrman;

extern std::vector<CNode*> vNodes;
extern CCriticalSection cs_vNodes;
extern std::map<CInv, CDataStream> mapRelay;
extern std::deque<std::pair<int64_t, CInv> > vRelayExpiration;
extern CCriticalSection cs_mapRelay;
extern std::map<CInv, int64_t> mapAlreadyAskedFor;
extern CCriticalSection cs_mapAlreadyAskedFor;
/** Cap on mapAlreadyAskedFor; every writer of the map must honour it. */
static const size_t MAX_ASKFOR_SIZE = 50000;
/** Entries kept free for block asks: non-block asks stop at MAX_ASKFOR_SIZE minus this. */
static const size_t MAX_ASKFOR_BLOCK_RESERVE = 10000;

extern NodeId nLastNodeId;
extern CCriticalSection cs_nLastNodeId;

/** Orphan-pool hooks, defined in main.cpp. OrphanBlocksNodeDestroyed runs at CNode destruction;
 *  IsOrphanBlockRequestSuppressed gates every block request path. */
void OrphanBlocksNodeDestroyed(NodeId owner);
bool IsOrphanBlockRequestSuppressed(const uint256& hash);

/** Collateralnode hook, defined in collateralnode.cpp: retires the peer's iseg rate-limit slot. */
void CollateralnodeNodeDestroyed(NodeId id);

struct LocalServiceInfo {
    int nScore;
    int nPort;
};

extern CCriticalSection cs_mapLocalHost;
extern std::map<CNetAddr, LocalServiceInfo> mapLocalHost;

class CNodeStateStats
{
public:
    int nMisbehavior;
    int nSyncHeight;
    int nCommonHeight;
    std::vector<int> vHeightInFlight;
};

class CNodeStats
{
public:
    NodeId nodeid;
    uint64_t nServices;
    int64_t nLastSend;
    int64_t nLastRecv;
    uint64_t nSendBytes;
    uint64_t nRecvBytes;
    int64_t nTimeConnected;
    int64_t nTimeOffset;
    std::string addrName;
    int nVersion;
    int nTypeInd;
    std::string strSubVer;
    bool fInbound;
    int nChainHeight;
    int nBestKnownHeight;
    std::string hashBestKnownBlock;
    int64_t nLastBlockRecv;
    int64_t nLastHeightUpdate;
    int nBlocksInFlight;
    int nAskForSize;
    int nMisbehavior;
    bool fSyncNode;
    bool fWhitelisted;
    double dPingTime;
    double dPingWait;
    std::string addrLocal;
};




// Addr messages a peer may send: refills at ADDR_TOKENS_PER_SECOND up to ADDR_TOKEN_BUCKET_MAX;
// a getaddr this node sends grants a full bucket.
static const double ADDR_TOKENS_PER_SECOND = 0.1;
static const double ADDR_TOKEN_BUCKET_MAX = 1000.0;

class CAddrTokenBucket
{
public:
    CAddrTokenBucket() : dTokens(1.0), nLastUs(0) {}
    void Refill(int64_t nNowUs)
    {
        if (nLastUs != 0 && nNowUs > nLastUs && dTokens < ADDR_TOKEN_BUCKET_MAX)
            dTokens = std::min(ADDR_TOKEN_BUCKET_MAX, dTokens + (nNowUs - nLastUs) * ADDR_TOKENS_PER_SECOND / 1e6);
        if (nNowUs > nLastUs)
            nLastUs = nNowUs;
    }
    bool Take()
    {
        if (dTokens < 1.0)
            return false;
        dTokens -= 1.0;
        return true;
    }
    void Grant(double d) { dTokens += d; }
    double Tokens() const { return dTokens; }

private:
    double dTokens;
    int64_t nLastUs;
};

// Body cap before the peer's version is known, and the receive buffer growth step.
static const unsigned int MAX_PREHANDSHAKE_MESSAGE_SIZE = 64 * 1024;
static const unsigned int RECV_BUFFER_CHUNK = 256 * 1024;

class CNetMessage {
public:
    bool in_data;                   // parsing header (false) or data (true)

    CDataStream hdrbuf;             // partially received header
    CMessageHeader hdr;             // complete header
    unsigned int nHdrPos;

    CDataStream vRecv;              // received message data
    unsigned int nDataPos;

    int64_t nTime;                  // time (in microseconds) of message receipt.
    unsigned int nMaxSize;          // largest body this message may declare

    CNetMessage(int nTypeIn, int nVersionIn, unsigned int nMaxSizeIn = MAX_SIZE)
        : hdrbuf(nTypeIn, nVersionIn), vRecv(nTypeIn, nVersionIn) {
        hdrbuf.resize(24);
        in_data = false;
        nHdrPos = 0;
        nDataPos = 0;
        nTime = 0;
        nMaxSize = nMaxSizeIn;
    }

    bool complete() const
    {
        if (!in_data)
            return false;
        return (hdr.nMessageSize == nDataPos);
    }

    void SetVersion(int nVersionIn)
    {
        hdrbuf.SetVersion(nVersionIn);
        vRecv.SetVersion(nVersionIn);
    }

    int readHeader(const char *pch, unsigned int nBytes);
    int readData(const char *pch, unsigned int nBytes);
};




class SecMsgNode
{
public:
    SecMsgNode()
    {
        lastSeen        = 0;
        lastMatched     = 0;
        ignoreUntil     = 0;
        nWakeCounter    = 0;
        nPeerId         = 0;
        fEnabled        = false;
        fV2             = false;
        nPoGetWindow    = 0;
        nPoGetCount     = 0;
        nPoGetBytes     = 0;
    };

    ~SecMsgNode() {};

    int64_t                     lastSeen;
    int64_t                     lastMatched;
    int64_t                     ignoreUntil;
    uint32_t                    nWakeCounter;
    uint32_t                    nPeerId;
    bool                        fEnabled;
    bool                        fV2;            // peer sent smsgV2
    int64_t                     nPoGetWindow;
    uint32_t                    nPoGetCount;
    uint64_t                    nPoGetBytes;
    std::set<std::string>       setPoServed;    // addr hashes served this window
    std::map<std::string, int64_t> mapPoWanted; // addr hashes asked of this peer, by request time

};

typedef enum BanReason
{
    BanReasonUnknown          = 0,
    BanReasonNodeMisbehaving  = 1,
    BanReasonManuallyAdded    = 2
} BanReason;

class CBanEntry
{
public:
    static const int CURRENT_VERSION=1;
    int nVersion;
    int64_t nCreateTime;
    int64_t nBanUntil;
    uint8_t banReason;

    CBanEntry()
    {
        SetNull();
    }

    CBanEntry(int64_t nCreateTimeIn)
    {
        SetNull();
        nCreateTime = nCreateTimeIn;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action, int nType, int nVersion) {
        unsigned int nSerSize = 0;
        READWRITE(this->nVersion);
        nVersion = this->nVersion;
        READWRITE(nCreateTime);
        READWRITE(nBanUntil);
        READWRITE(banReason);
    }

    void SetNull()
    {
        nVersion = CBanEntry::CURRENT_VERSION;
        nCreateTime = 0;
        nBanUntil = 0;
        banReason = BanReasonUnknown;
    }

    std::string banReasonToString()
    {
        switch (banReason) {
            case BanReasonNodeMisbehaving:
                return "node misbehaving";
            case BanReasonManuallyAdded:
                return "manually added";
            default:
                return "unknown";
        }
    }
};

typedef std::map<CSubNet, CBanEntry> banmap_t;

/** Information about a peer */
class CNode
{
public:
    // socket
    uint64_t nServices;
    SOCKET hSocket;
    CDataStream ssSend;
    size_t nSendSize; // total size of all vSendMsg entries
    size_t nSendOffset; // offset inside the first vSendMsg already sent
    std::deque<CSerializeData> vSendMsg;
    CCriticalSection cs_vSend;
    CCriticalSection cs_vRecv;
	std::deque<CInv> vRecvGetData;
    std::deque<CNetMessage> vRecvMsg;
    CCriticalSection cs_vRecvMsg;
    int nRecvVersion;

    int64_t nLastSend;
    int64_t nLastRecv;

    uint64_t nSendBytes;
    uint64_t nRecvBytes;

    int64_t nLastSendEmpty;
    int64_t nTimeConnected;
    int64_t nLastDseg;
    CAddress addr;
    std::string addrName;
    CService addrLocal;
    int nVersion;
    std::string strSubVer;
    bool fWhitelisted; // This peer can bypass DoS banning.
    bool fOneShot;
    bool fClient;
    bool fInbound;
    bool fVerified;
    bool fNetworkNode;
    bool fSuccessfullyConnected;
    // Consecutive rounds this peer's queue could not be dispatched because
    // cs_vRecvMsg was held elsewhere. Reset on the first successful round.
    int64_t nRecvDispatchMisses;
    // Consecutive ProcessMessages calls that returned to service pending getdata
    // without touching the inbound queue.
    int64_t nGetDataDeferrals;
    bool fDisconnect;
	// We use fRelayTxes for two purposes -
    // a) it allows us to not relay tx invs before receiving the peer's version message
    // b) the peer may tell us in their version message that we should not relay tx invs
    //    until they have initialized their bloom filter.
    bool fRelayTxes;
    bool fPreferHeaders;
    bool fColLateralMaster;
    CBloomFilter* pfilter;
    CCriticalSection cs_filter;
    CSemaphoreGrant grantOutbound;
    int nRefCount;
	NodeId id;
protected:
    // Denial-of-service detection/prevention
    // Key is IP address, value is banned-until-time
    static banmap_t setBanned;
    static CCriticalSection cs_setBanned;
    static bool setBannedIsDirty;

    // Whitelisted ranges. Any node connecting from these is automatically
    // whitelisted (as well as those connecting to whitelisted binds).
    static std::vector<CSubNet> vWhitelistedRange;
    static CCriticalSection cs_vWhitelistedRange;

    // Whitelisted ranges. Any node connecting from these is automatically
    // whitelisted (as well as those connecting to whitelisted binds).
    //static std::vector<CSubNet> vWhitelistedRange;
    //static CCriticalSection cs_vWhitelistedRange;

	std::vector<std::string> vecRequestsFulfilled; //keep track of what client has asked for

public:
    uint256 hashContinue;
    CBlockIndex* pindexLastGetBlocksBegin;
    std::vector<CBlockIndex*> getBlocksIndex;
    std::vector<uint256> getBlocksHash;
    uint256 hashLastGetBlocksEnd;
    int64_t nLastGetBlocksTime;
    int64_t nLastOrphanGetBlocksTime;
    int64_t nLastStallRecovery;
    int64_t nLastDAGTipsAsk;
    int64_t nDAGTipsAskPending; // send time of our unanswered getdagtips, 0 if none
    int nDAGTipsAsksOutstanding; // getdagtips sent minus dagtips received
    uint64_t nTxInvCount;
    int nChainHeight;
    int nBestKnownHeight;
    uint256 hashBestKnownBlock;
    int64_t nLastHeightUpdate;
    bool fStartSync;
    int64_t nLastBlockRecv;
    int64_t nLastBlockDelivered; // accepted block deliveries only
    int64_t nLastBlockCatchupTime;
    int64_t nRecvFloodHardStart;
    int64_t nLastRecvFloodLog;

    int nBlocksReceivedInBatch;
    int nExpectedBatchSize;
    bool fPrefetchSent;
    uint256 hashLastBlockInBatch;
	int nMisbehavior;
    mutable CCriticalSection cs_nMisbehavior;

    // flood relay
    std::vector<CAddress> vAddrToSend;
    mruset<CAddress> setAddrKnown;
    bool fGetAddr;
    CAddrTokenBucket addrTokens;
    bool fWantsAddrV2;
    std::set<uint256> setKnown;

    // inventory based relay
    mruset<CInv> setInventoryKnown;
    // Migration-shaped txs received in the current one-minute window.
    int64_t nMigrationWindowStart;
    unsigned int nMigrationInWindow;
    std::vector<CInv> vInventoryToSend;
    std::set<CInv> setInventoryForce;
    CCriticalSection cs_inventory;
    std::multimap<int64_t, CInv> mapAskFor;
    size_t nQueuedBlockAsks; // block entries in mapAskFor
    std::multiset<uint256> setQueuedBlockAsks; // block hashes in mapAskFor; nQueuedBlockAsks counts distinct
    // Where the next getdata pass resumes while the gap gate holds for this
    // peer. Zero means the front of the queue, which is the only value an
    // ungated peer ever has.
    int64_t nAskForScanFrom;

    std::set<uint256> setBlocksInFlight;
    std::map<uint256, int64_t> mapBlockInFlightSince;
    // Summary of the two request maps, written by the owning thread and read without its lock.
    std::atomic<int64_t> nInFlightNewest{0};
    std::atomic<bool> fAskForPending{false};

    // Header-linked run from an indexed block toward this peer's orphan gap,
    // oldest first, and the next entry to request. Requested one in-flight
    // window at a time, ahead of the gated queue.
    std::vector<uint256> vAncestryFill;
    size_t nAncestryFillNext;
    int64_t nAncestryFillRequested;
    // Headers request for that run, queued until the next SendMessages pass.
    CBlockIndex* pindexAncestryFrom;
    uint256 hashAncestryStop;

    // Header-linked run from an indexed block, the fetch source for an ungated peer, and the
    // first entry not yet held. Tail height and request times drive the next getheaders.
    std::vector<uint256> vHeaderFetch;
    size_t nHeaderFetchNext;
    int nHeaderFetchTailHeight;
    int64_t nGetHeadersSent;
    // First getheaders since the last headers reply; the getblocks fallback waits on it.
    int64_t nGetHeadersFirstSent;
    bool fGetHeadersOutstanding;
    // Chain height at this peer's last stall recovery; unchanged at the next one means
    // answered headers brought nothing, and getblocks is used as well.
    int nStallRecoveryHeight;
    // Last sync round asked from this node's best block: time, chain height then, and the
    // count of consecutive rounds that began at an unchanged height.
    int64_t nSyncRoundSent;
    int nSyncRoundHeight;
    int nSyncRoundIdle;
    // Requests this peer let expire, with their request time, released once per pass.
    std::vector<std::pair<uint256, int64_t> > vExpiredBlockRequests;

    // getdaghdrs: open request time, exhausted flag, serve-rate bucket.
    int64_t nDAGHeadersRequestMs;
    bool fDAGHeadersExhausted;
    int64_t nDAGHeadersServeTokens;
    int64_t nDAGHeadersServeTimeMs;

    SecMsgNode smsgData;

    // Ping time measurement:
    // The pong reply we're expecting, or 0 if no pong expected.
    uint64_t nPingNonceSent;
    // Time (in usec) the last ping was sent, or 0 if no ping was ever sent.
    int64_t nPingUsecStart;
    // Last measured round-trip time.
    int64_t nPingUsecTime;
    // Whether a ping is requested.
    bool fPingQueued;

    uint64_t nInvCount;        // Count of inv items in current window
    int64_t nInvWindowStart;   // Start time of current rate limit window (seconds)

    CNode(SOCKET hSocketIn, CAddress addrIn, std::string addrNameIn = "", bool fInboundIn=false) : ssSend(SER_NETWORK, INIT_PROTO_VERSION), setAddrKnown(5000)
    {
        nServices = 0;
        hSocket = hSocketIn;
        nRecvVersion = INIT_PROTO_VERSION;
        nLastSend = 0;
        nLastRecv = 0;
        nSendBytes = 0;
        nRecvBytes = 0;
        nLastSendEmpty = GetTime();
        nTimeConnected = GetTime();
        addr = addrIn;
        addrName = addrNameIn == "" ? addr.ToStringIPPort() : addrNameIn;
        nVersion = 0;
        strSubVer = "";
        fOneShot = false;
        fClient = false; // set by version message
        fInbound = fInboundIn;
        fVerified = false;
        fWhitelisted = false;
        fNetworkNode = false;
        fSuccessfullyConnected = false;
        nRecvDispatchMisses = 0;
        nGetDataDeferrals = 0;
        fDisconnect = false;
        nRefCount = 0;
        {
            LOCK(cs_nLastNodeId);
            id = nLastNodeId++;
        }
        nAskForScanFrom = 0;
        nQueuedBlockAsks = 0;
        nAncestryFillNext = 0;
        nHeaderFetchNext = 0;
        nHeaderFetchTailHeight = -1;
        nGetHeadersSent = 0;
        nGetHeadersFirstSent = 0;
        fGetHeadersOutstanding = false;
        nStallRecoveryHeight = -1;
        nSyncRoundSent = 0;
        nSyncRoundHeight = -1;
        nSyncRoundIdle = 0;
        nDAGHeadersRequestMs = 0;
        fDAGHeadersExhausted = false;
        nDAGHeadersServeTokens = 0;
        nDAGHeadersServeTimeMs = 0;
        nAncestryFillRequested = 0;
        pindexAncestryFrom = NULL;
        hashAncestryStop = 0;
        nSendSize = 0;
        nSendOffset = 0;
        hashContinue = 0;
        pindexLastGetBlocksBegin = 0;
        hashLastGetBlocksEnd = 0;
        nLastGetBlocksTime = 0;
        nLastOrphanGetBlocksTime = 0;
        nLastStallRecovery = 0;
        nLastDAGTipsAsk = 0;
        nDAGTipsAskPending = 0;
        nDAGTipsAsksOutstanding = 0;
        nTxInvCount = 0;
        nChainHeight = -1;
        nBestKnownHeight = -1;
        hashBestKnownBlock = 0;
        nLastHeightUpdate = 0;
        fStartSync = false;
        nLastBlockRecv = 0;
        nLastBlockDelivered = 0;
        nLastBlockCatchupTime = 0;
        nRecvFloodHardStart = 0;
        nLastRecvFloodLog = 0;
        nBlocksReceivedInBatch = 0;
        nExpectedBatchSize = 0;
        fPrefetchSent = false;
        hashLastBlockInBatch = 0;
        fGetAddr = false;
        fWantsAddrV2 = false;
        nMisbehavior = 0;
        setInventoryKnown.max_size(SendBufferSize() / 1000);
        nMigrationWindowStart = 0;
        nMigrationInWindow = 0;
        nPingNonceSent = 0;
        nPingUsecStart = 0;
        nPingUsecTime = 0;
        fPingQueued = false;
        nInvCount = 0;
        nInvWindowStart = GetTime();
        fColLateralMaster = false;
        fRelayTxes = false;
        fPreferHeaders = false;
        pfilter = NULL;
        nLastDseg = GetTime();

        if (hSocket != INVALID_SOCKET)
            PushVersion();
    }

    ~CNode()
    {
        // No thread can name this id again, so the pool may retire its
        // departure marker and the iseg limiter its slot.
        OrphanBlocksNodeDestroyed(id);
        CollateralnodeNodeDestroyed(id);
        if (hSocket != INVALID_SOCKET)
        {
            closesocket(hSocket);
            hSocket = INVALID_SOCKET;
        }
        if (pfilter)
        {
            delete pfilter;
            pfilter = NULL;
        }
    }

private:
    CNode(const CNode&);
    void operator=(const CNode&);

    // Network usage totals
    static CCriticalSection cs_totalBytesRecv;
    static CCriticalSection cs_totalBytesSent;
    static uint64_t nTotalBytesRecv;
    static uint64_t nTotalBytesSent;

    // outbound limit & stats
    static uint64_t nMaxOutboundTotalBytesSentInCycle;
    static uint64_t nMaxOutboundCycleStartTime;
    static uint64_t nMaxOutboundLimit;
    static uint64_t nMaxOutboundTimeframe;
public:
	NodeId GetId() const {
      return id;
    }

    int GetRefCount()
    {
        assert(nRefCount >= 0);
        return nRefCount;
    }

    // requires LOCK(cs_vRecvMsg)
    unsigned int GetTotalRecvSize()
    {
        unsigned int total = 0;
        for (const CNetMessage &msg : vRecvMsg)
            total += msg.vRecv.size() + 24;
        return total;
    }

    // requires LOCK(cs_vRecvMsg)
    bool ReceiveMsgBytes(const char *pch, unsigned int nBytes, bool* pfCompleted = NULL);

    // requires LOCK(cs_vRecvMsg)
    void SetRecvVersion(int nVersionIn)
    {
        nRecvVersion = nVersionIn;
        for (CNetMessage &msg : vRecvMsg)
            msg.SetVersion(nVersionIn);
    }

    CNode* AddRef()
    {
        nRefCount++;
        return this;
    }

    void Release()
    {
        nRefCount--;
    }



    void AddAddressKnown(const CAddress& addr)
    {
        setAddrKnown.insert(addr);
    }

    void PushAddress(const CAddress& addr)
    {
        // Known checking here is only to save space from duplicates.
        // SendMessages will filter it again for knowns that were added
        // after addresses were pushed.
        static const size_t MAX_ADDR_TO_SEND = 1000;
        if (addr.IsValid() && !setAddrKnown.count(addr) && vAddrToSend.size() < MAX_ADDR_TO_SEND)
            vAddrToSend.push_back(addr);
    }


    void AddInventoryKnown(const CInv& inv)
    {
        {
            LOCK(cs_inventory);
            setInventoryKnown.insert(inv);
        }
    }

    void PushInventory(const CInv& inv)
    {
        {
            LOCK(cs_inventory);
            static const size_t MAX_INV_TO_SEND = 50000;
            if (!setInventoryKnown.count(inv) && vInventoryToSend.size() < MAX_INV_TO_SEND)
                vInventoryToSend.push_back(inv);
        }
    }

    void PushInventoryForce(const CInv& inv)
    {
        {
            LOCK(cs_inventory);
            static const size_t MAX_INV_TO_SEND = 50000;
            setInventoryForce.insert(inv);
            if (vInventoryToSend.size() < MAX_INV_TO_SEND)
                vInventoryToSend.push_back(inv);
        }
    }

    void AskFor(const CInv& inv)
    {
        // Suppressed orphan blocks are not requested by any path; the headers path re-asks every round.
        if (inv.type == MSG_BLOCK && IsOrphanBlockRequestSuppressed(inv.hash))
        {
            if (fDebugNet)
                printf("askfor %s suppressed: the orphan pool can never hold it\n",
                       inv.ToString().c_str());
            return;
        }

        LOCK(cs_mapAlreadyAskedFor);
        const bool fBlockAsk = (inv.type == MSG_BLOCK || inv.type == MSG_FILTERED_BLOCK);
        if (mapAlreadyAskedFor.size() >= MAX_ASKFOR_SIZE ||
            (!fBlockAsk && !mapAlreadyAskedFor.count(inv) &&
             mapAlreadyAskedFor.size() >= MAX_ASKFOR_SIZE - MAX_ASKFOR_BLOCK_RESERVE))
        {
            if (fDebugNet)
                printf("AskFor: mapAlreadyAskedFor full (%u entries), skipping %s\n",
                       (unsigned int)mapAlreadyAskedFor.size(), inv.ToString().c_str());
            return;
        }

        // We're using mapAskFor as a priority queue,
        // the key is the earliest time the request can be sent
        int64_t& nRequestTime = mapAlreadyAskedFor[inv];
        if (fDebugNet)
            printf("askfor %s   %lld (%s)\n", inv.ToString().c_str(), (long long)nRequestTime, DateTimeStrFormat("%H:%M:%S", nRequestTime/1000000).c_str());

        // Make sure not to reuse time indexes to keep things in the same order
        int64_t nNow = (GetTime() - 1) * 1000000;
        static int64_t nLastTime;
        ++nLastTime;
        nNow = std::max(nNow, nLastTime);
        nLastTime = nNow;

        bool fBlockRequest = (inv.type == MSG_BLOCK || inv.type == MSG_FILTERED_BLOCK);
        if (fBlockRequest)
        {
            ExpireBlockInFlight();
            if (setBlocksInFlight.count(inv.hash))
                return;

            static const int64_t BLOCK_ASK_RETRY_US = 1000000;
            static const int64_t BLOCK_ASK_DEFER_US = 250000;
            if (setBlocksInFlight.size() >= MAX_BLOCKS_IN_FLIGHT_PER_PEER)
                nRequestTime = std::max(nRequestTime + BLOCK_ASK_RETRY_US, nNow + BLOCK_ASK_DEFER_US);
            else
                nRequestTime = std::max(nRequestTime + BLOCK_ASK_RETRY_US, nNow);
        }
        else
        {
            nRequestTime = std::max(nRequestTime + 10 * 1000000, nNow);
        }
        mapAskFor.insert(std::make_pair(nRequestTime, inv));
        if (fBlockAsk)
        {
            if (!setQueuedBlockAsks.count(inv.hash))
                ++nQueuedBlockAsks;
            setQueuedBlockAsks.insert(inv.hash);
        }
        PublishRequestState();
    }

    std::multimap<int64_t, CInv>::iterator EraseAsk(std::multimap<int64_t, CInv>::iterator it)
    {
        if (it->second.type == MSG_BLOCK || it->second.type == MSG_FILTERED_BLOCK)
        {
            std::multiset<uint256>::iterator itQueued = setQueuedBlockAsks.find(it->second.hash);
            if (itQueued != setQueuedBlockAsks.end())
            {
                setQueuedBlockAsks.erase(itQueued);
                if (!setQueuedBlockAsks.count(it->second.hash) && nQueuedBlockAsks > 0)
                    --nQueuedBlockAsks;
            }
        }
        return mapAskFor.erase(it);
    }

    void PublishRequestState()
    {
        int64_t nNewest = 0;
        for (std::map<uint256, int64_t>::const_iterator it = mapBlockInFlightSince.begin(); it != mapBlockInFlightSince.end(); ++it)
            nNewest = std::max(nNewest, it->second);
        nInFlightNewest.store(nNewest, std::memory_order_relaxed);
        fAskForPending.store(!mapAskFor.empty(), std::memory_order_relaxed);
    }

    // Safe from any thread: reads only the published summary.
    bool HasPublishedLiveRequest(int64_t nNow) const
    {
        const int64_t nNewest = nInFlightNewest.load(std::memory_order_relaxed);
        return (nNewest > 0 && nNow - nNewest <= BlockInFlightTimeout()) ||
               fAskForPending.load(std::memory_order_relaxed);
    }



    void BeginMessage(const char* pszCommand) EXCLUSIVE_LOCK_FUNCTION(cs_vSend)
    {
        ENTER_CRITICAL_SECTION(cs_vSend);
        assert(ssSend.size() == 0);
        ssSend << CMessageHeader(pszCommand, 0);
        if (fDebugNet)
            printf("net: to %s: %s ", this->addr.ToString().c_str(), pszCommand);
    }

    void AbortMessage() UNLOCK_FUNCTION(cs_vSend)
    {
        ssSend.clear();

        LEAVE_CRITICAL_SECTION(cs_vSend);

        if (fDebugNet)
            printf("(aborted)\n");
    }

    void EndMessage() UNLOCK_FUNCTION(cs_vSend)
    {
        if (mapArgs.count("-dropmessagestest") && GetRand(atoi(mapArgs["-dropmessagestest"])) == 0)
        {
            printf("dropmessages DROPPING SEND MESSAGE\n");
            AbortMessage();
            return;
        }

        if (ssSend.size() == 0)
            return;

        // Set the size
        unsigned int nSize = ssSend.size() - CMessageHeader::HEADER_SIZE;
        memcpy((char*)&ssSend[CMessageHeader::MESSAGE_SIZE_OFFSET], &nSize, sizeof(nSize));

        // Set the checksum
        uint256 hash = Hash(ssSend.begin() + CMessageHeader::HEADER_SIZE, ssSend.end());
        unsigned int nChecksum = 0;
        memcpy(&nChecksum, &hash, sizeof(nChecksum));
        assert(ssSend.size () >= CMessageHeader::CHECKSUM_OFFSET + sizeof(nChecksum));
        memcpy((char*)&ssSend[CMessageHeader::CHECKSUM_OFFSET], &nChecksum, sizeof(nChecksum));

        if (fDebugNet) {
            printf("(%d bytes)\n", nSize);
        }

        std::deque<CSerializeData>::iterator it = vSendMsg.insert(vSendMsg.end(), CSerializeData());
        ssSend.GetAndClear(*it);
        nSendSize += (*it).size();

        // If write queue empty, attempt "optimistic write"
        if (it == vSendMsg.begin())
            SocketSendData(this);

        LEAVE_CRITICAL_SECTION(cs_vSend);
    }

    bool SendBufferFull();
    void PushVersion();


    void PushMessage(const char* pszCommand)
    {
        try
        {
            BeginMessage(pszCommand);
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1>
    void PushMessage(const char* pszCommand, const T1& a1)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6, typename T7>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6, const T7& a7)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6 << a7;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6, typename T7, typename T8>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6, const T7& a7, const T8& a8)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6 << a7 << a8;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6, typename T7, typename T8, typename T9>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6, const T7& a7, const T8& a8, const T9& a9)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6 << a7 << a8 << a9;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6, typename T7, typename T8, typename T9, typename T10>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6, const T7& a7, const T8& a8, const T9& a9, const T10& a10)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6 << a7 << a8 << a9 << a10;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6, typename T7, typename T8, typename T9, typename T10, typename T11, typename T12>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6, const T7& a7, const T8& a8, const T9& a9, const T10& a10, const T11& a11, const T12& a12)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6 << a7 << a8 << a9 << a10 << a11 << a12;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    bool HasFulfilledRequest(std::string strRequest)
    {
        for (std::string& type : vecRequestsFulfilled)
        {
            if(type == strRequest) return true;
        }
        return false;
    }

    void FulfilledRequest(std::string strRequest)
    {
        if(HasFulfilledRequest(strRequest)) return;
        vecRequestsFulfilled.push_back(strRequest);
    }

    void PushGetBlocks(CBlockIndex* pindexBegin, uint256 hashEnd);
    void PushGetBlocksForOrphan(CBlockIndex* pindexBegin, uint256 hashEnd);

    void UpdateBestKnownBlock(int nHeight, const uint256& hashBlock)
    {
        if (nHeight < 0)
            return;
        if (nHeight > nBestKnownHeight || (nHeight == nBestKnownHeight && hashBlock != 0))
        {
            nBestKnownHeight = nHeight;
            if (hashBlock != 0)
                hashBestKnownBlock = hashBlock;
            nLastHeightUpdate = GetTime();
        }
    }

    static int64_t BlockInFlightTimeout()
    {
        int64_t nTimeout = GetArg("-blockinflighttimeout", 30);
        if (nTimeout < 5)
            nTimeout = 5;
        if (nTimeout > 600)
            nTimeout = 600;
        return nTimeout;
    }

    bool HasLiveBlockInFlight(int64_t nNow) const
    {
        const int64_t nTimeout = BlockInFlightTimeout();
        for (std::map<uint256, int64_t>::const_iterator it = mapBlockInFlightSince.begin(); it != mapBlockInFlightSince.end(); ++it)
            if (nNow - it->second <= nTimeout)
                return true;
        return false;
    }

    void ExpireBlockInFlight(int64_t nNow = GetTime(), int64_t nTimeoutIn = 0)
    {
        const int64_t nTimeout = nTimeoutIn > 0 ? nTimeoutIn : BlockInFlightTimeout();
        for (std::map<uint256, int64_t>::iterator it = mapBlockInFlightSince.begin(); it != mapBlockInFlightSince.end(); )
        {
            if (nNow - it->second > nTimeout)
            {
                if (vExpiredBlockRequests.size() < 4 * MAX_BLOCKS_IN_FLIGHT_PER_PEER)
                    vExpiredBlockRequests.push_back(*it);
                setBlocksInFlight.erase(it->first);
                it = mapBlockInFlightSince.erase(it);
            }
            else
            {
                ++it;
            }
        }
    }

    bool IsBlockInFlight(const uint256& hashBlock)
    {
        ExpireBlockInFlight();
        return setBlocksInFlight.count(hashBlock) > 0;
    }

    void MarkBlockInFlight(const uint256& hashBlock)
    {
        ExpireBlockInFlight();
        setBlocksInFlight.insert(hashBlock);
        mapBlockInFlightSince[hashBlock] = GetTime();
        PublishRequestState();
    }

    void ClearBlockInFlight(const uint256& hashBlock)
    {
        setBlocksInFlight.erase(hashBlock);
        mapBlockInFlightSince.erase(hashBlock);
        PublishRequestState();
    }

    bool HeaderFetchActive() const
    {
        return nHeaderFetchNext < vHeaderFetch.size();
    }

    void PushGetHeaders(const CBlockLocator& locator, const uint256& hashStop);

    bool ShouldRequestBlockCatchup(int64_t nMinInterval = 5)
    {
        int64_t nNow = GetTime();
        if (nLastBlockCatchupTime != 0 && nNow - nLastBlockCatchupTime < nMinInterval)
            return false;
        nLastBlockCatchupTime = nNow;
        return true;
    }

    bool IsSubscribed(unsigned int nChannel);
    void Subscribe(unsigned int nChannel, unsigned int nHops=0);
    void CancelSubscribe(unsigned int nChannel);
    void CloseSocketDisconnect(const char* pszReason = NULL);

    // Set fDisconnect and log why. A peer flagged before its version is dispatched
    // never has it read and is only reaped at the handshake timeout, so the site and
    // time since connect are recorded.
    void MarkDisconnect(const char* pszReason)
    {
        if (!fDisconnect && fDebugNet)
            printf("markdisconnect: %s peer=%s version=%d age=%" PRId64"s "
                   "recvqueue=%u misbehavior=%d\n",
                   pszReason ? pszReason : "unspecified", addr.ToString().c_str(),
                   nVersion, GetTime() - nTimeConnected,
                   (unsigned int)vRecvMsg.size(), nMisbehavior);
        fDisconnect = true;
    }
	void Cleanup();

    // Denial-of-service detection/prevention
    // The idea is to detect peers that are behaving
    // badly and disconnect/ban them, but do it in a
    // one-coding-mistake-won't-shatter-the-entire-network
    // way.
    // IMPORTANT:  There should be nothing I can give a
    // node that it will forward on that will make that
    // node's peers drop it. If there is, an attacker
    // can isolate a node and/or try to split the network.
    // Dropping a node for sending stuff that is invalid
    // now but might be valid in a later version is also
    // dangerous, because it can cause a network split
    // between nodes running old code and nodes running
    // new code.
    static void ClearBanned(); // needed for unit testing
    static bool IsBanned(CNetAddr ip);
    static bool IsBanned(CSubNet subnet);
    static void Ban(const CNetAddr &ip, const BanReason &banReason, int64_t bantimeoffset = 0, bool sinceUnixEpoch = false);
    static void Ban(const CSubNet &subNet, const BanReason &banReason, int64_t bantimeoffset = 0, bool sinceUnixEpoch = false);
    static bool Unban(const CNetAddr &ip);
    static bool Unban(const CSubNet &ip);
    static void GetBanned(banmap_t &banmap);
    static void SetBanned(const banmap_t &banmap);

    //!check is the banlist has unwritten changes
    static bool BannedSetIsDirty();
    //!set the "dirty" flag for the banlist
    static void SetBannedSetDirty(bool dirty=true);
    //!clean unused entires (if bantime has expired)
    static void SweepBanned();

    bool Misbehaving(int howmuch, const std::string& reason = ""); // 1 == a little, 100 == a lot

    void copyStats(CNodeStats &stats);

    static bool IsWhitelistedRange(const CNetAddr& ip);
    static void AddWhitelistedRange(const CSubNet& subnet);

    // Network stats
    static void RecordBytesRecv(uint64_t bytes);
    static void RecordBytesSent(uint64_t bytes);

    static uint64_t GetTotalBytesRecv();
    static uint64_t GetTotalBytesSent();

    //!set the max outbound target in bytes
    static void SetMaxOutboundTarget(uint64_t limit);
    static uint64_t GetMaxOutboundTarget();

    //!set the timeframe for the max outbound target
    static void SetMaxOutboundTimeframe(uint64_t timeframe);
    static uint64_t GetMaxOutboundTimeframe();

    //!check if the outbound target is reached
    // if param historicalBlockServingLimit is set true, the function will
    // response true if the limit for serving historical blocks has been reached
    static bool OutboundTargetReached(bool historicalBlockServingLimit);

    //!response the bytes left in the current max outbound cycle
    // in case of no limit, it will always response 0
    static uint64_t GetOutboundTargetBytesLeft();

    //!response the time in second left in the current max outbound cycle
    // in case of no limit, it will always response 0
    static uint64_t GetMaxOutboundTimeLeftInCycle();
};

inline void RelayInventory(const CInv& inv, bool fForce = false)
{
    // Put on lists to offer to the other nodes
    int nPeers = 0;
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
        {
            if (fForce)
                pnode->PushInventoryForce(inv);
            else
                pnode->PushInventory(inv);
            nPeers++;
        }
    }
    if (inv.type == MSG_TX && (fDebugNet || GetBoolArg("-debugtxrelay", false)))
        printf("TXRELAY fanout tx=%s peers=%d force=%d\n",
               inv.hash.ToString().substr(0,10).c_str(), nPeers, fForce);
}

class CTransaction;
void RelayTransaction(const CTransaction& tx, const uint256& hash);
void RelayTransaction(const CTransaction& tx, const uint256& hash, bool fForceRelay);
void RelayTransaction(const CTransaction& tx, const uint256& hash, const CDataStream& ss);
void RelayTransaction(const CTransaction& tx, const uint256& hash, const CDataStream& ss, bool fForceRelay);
void RelayTransactionLockReq(const CTransaction& tx, const uint256& hash, bool relayToAll=false);
void RelayCollaTeralElectionEntry(const CTxIn vin, const CService addr, const std::vector<unsigned char> vchSig, const int64_t nNow, const CPubKey pubkey, const CPubKey pubkey2, const int count, const int current, const int64_t lastUpdated, const int protocolVersion, const uint256 attestationKeyImage = 0, const std::string strPoolPayout = "");
void SendCollaTeralElectionEntry(const CTxIn vin, const CService addr, const std::vector<unsigned char> vchSig, const int64_t nNow, const CPubKey pubkey, const CPubKey pubkey2, const int count, const int current, const int64_t lastUpdated, const int protocolVersion, const uint256 attestationKeyImage = 0, const std::string strPoolPayout = "");
void RelayCollaTeralElectionEntryPing(const CTxIn vin, const std::vector<unsigned char> vchSig, const int64_t nNow, const bool stop);
void SendCollaTeralElectionEntryPing(const CTxIn vin, const std::vector<unsigned char> vchSig, const int64_t nNow, const bool stop);


/** Access to the banlist database (banlist.dat) */
class CBanDB
{
private:
    boost::filesystem::path pathBanlist;
public:
    CBanDB();
    bool Write(const banmap_t& banSet);
    bool Read(banmap_t& banSet);
};

void DumpBanlist();

bool FetchBlockForStaking(const uint256& hashBlock);

#endif
