// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "db.h"
#include "txdb.h"
#include "net.h"
#include "blockprofile.h"
#include "nullsend_driver.h"
#include "init.h"
#include "strlcpy.h"
#include "addrman.h"
#include "ui_interface.h"
#include "collateral.h"
#include "collateralnode.h"
#include "dandelion.h"
#include "shielded.h"
#ifdef USE_NATIVETOR
#include "idnsdescriptor.h"     // NATIVETOR_SOCKS_PORT
#include "tor/anonymize.h"
#endif
#include <sys/stat.h>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <algorithm>

#ifdef WIN32
#include <string.h>
#endif

#ifdef USE_UPNP
#include <miniupnpc/miniwget.h>
#include <miniupnpc/miniupnpc.h>
#include <miniupnpc/upnpcommands.h>
#include <miniupnpc/upnperrors.h>
#endif

using namespace std;
using namespace boost;

namespace fs = boost::filesystem;

#ifdef USE_NATIVETOR
extern "C" {
    int tor_main(int argc, char *argv[]);
}
#endif

// Dump data of peers.dat and banlist.dat every 15 minutes (900s)
#define DUMP_DATA_INTERVAL 900


static const int CONNECTION_RATE_LIMIT_WINDOW = 60;      // Window size in seconds
static const int CONNECTION_RATE_LIMIT_MAX = 5;          // Max connections per IP per window
static CCriticalSection cs_connectionRateLimit;
static std::map<CNetAddr, std::vector<int64_t> > mapConnectionAttempts;

static const int MAX_INBOUND_PER_NETGROUP = 4;           // Max inbound connections per /16 subnet

void ThreadMessageHandler2(void* parg);
void ThreadSocketHandler2(void* parg);
void ThreadOpenConnections2(void* parg);
void ThreadOpenAddedConnections2(void* parg);
#ifdef USE_UPNP
void ThreadMapPort2(void* parg);
#endif
void ThreadDNSAddressSeed2(void* parg);

extern bool fRegTest;
bool OpenNetworkConnection(const CAddress& addrConnect, CSemaphoreGrant *grantOutbound = NULL, const char *strDest = NULL, bool fOneShot = false);

struct ListenSocket {
    SOCKET socket;
    bool whitelisted;

    ListenSocket(SOCKET socket, bool whitelisted) : socket(socket), whitelisted(whitelisted) {}
};

//
// Global state variables
//
bool fDiscover = true;
bool fUseUPnP = false;
bool fAddressesInitialized = false;
uint64_t nLocalServices = NODE_NETWORK;
CCriticalSection cs_mapLocalHost;
map<CNetAddr, LocalServiceInfo> mapLocalHost;
static bool vfReachable[NET_MAX] = {};
static bool vfLimited[NET_MAX] = {};
static CNode* pnodeLocalHost = NULL;
static CNode* pnodeSync = NULL;
static CCriticalSection cs_pnodeSync;  // Protects pnodeSync pointer
CAddress addrSeenByPeer(CService("0.0.0.0", 0), nLocalServices);
uint64_t nLocalHostNonce = 0;
std::array<std::atomic<int>, THREAD_MAX> vnThreadsRunning{};
static std::vector<ListenSocket> vhListenSocket;
CAddrMan addrman;

vector<CNode*> vNodes;
CCriticalSection cs_vNodes;
// Peers are addressed by id in the DoS scorer and in the per-peer orphan accounting.
// The counter starts above zero so a default-constructed NodeId is not a live peer.
NodeId nLastNodeId = 1;
CCriticalSection cs_nLastNodeId;
map<CInv, CDataStream> mapRelay;
deque<pair<int64_t, CInv> > vRelayExpiration;
CCriticalSection cs_mapRelay;
map<CInv, int64_t> mapAlreadyAskedFor;
// mutex for mapAlreadyAskedFor
CCriticalSection cs_mapAlreadyAskedFor;

static deque<string> vOneShots;
CCriticalSection cs_vOneShots;

set<CNetAddr> setservAddNodeAddresses;
CCriticalSection cs_setservAddNodeAddresses;

vector<std::string> vAddedNodes;
CCriticalSection cs_vAddedNodes;

static CSemaphore *semOutbound = NULL;

// Signals for message handling
static CNodeSignals g_signals;
CNodeSignals& GetNodeSignals() { return g_signals; }

void AddOneShot(string strDest)
{
    LOCK(cs_vOneShots);
    vOneShots.push_back(strDest);
}

unsigned short GetListenPort()
{
    return (unsigned short)(GetArg("-port", GetDefaultPort()));
}


void InterruptRPCConnections();

void CNode::PushGetBlocks(CBlockIndex* pindexBegin, uint256 hashEnd)
{
    int64_t nNow = GetTime();

    if (pindexBegin == pindexLastGetBlocksBegin && hashEnd == hashLastGetBlocksEnd) {
        if (nNow - nLastGetBlocksTime < 5)
            return;
    }

    pindexLastGetBlocksBegin = pindexBegin;
    hashLastGetBlocksEnd = hashEnd;
    nLastGetBlocksTime = nNow;

    for (size_t i = 0; i < getBlocksIndex.size(); i++)
        if (getBlocksIndex[i] == pindexBegin && getBlocksHash[i] == hashEnd)
            return;
    getBlocksIndex.push_back(pindexBegin);
    getBlocksHash.push_back(hashEnd);
}

// Each orphan names its own root, so the pair throttle above never matches: one per second.
void CNode::PushGetBlocksForOrphan(CBlockIndex* pindexBegin, uint256 hashEnd)
{
    const int64_t nNow = GetTime();
    if (nLastOrphanGetBlocksTime > 0 && nNow - nLastOrphanGetBlocksTime < 1)
        return;
    nLastOrphanGetBlocksTime = nNow;
    PushGetBlocks(pindexBegin, hashEnd);
}


// find 'best' local address for a particular peer
bool GetLocal(CService& addr, const CNetAddr *paddrPeer)
{
    if (fNoListen)
        return false;

    int nBestScore = -1;
    int nBestReachability = -1;
    {
        LOCK(cs_mapLocalHost);
        for (map<CNetAddr, LocalServiceInfo>::iterator it = mapLocalHost.begin(); it != mapLocalHost.end(); it++)
        {
            int nScore = (*it).second.nScore;
            int nReachability = (*it).first.GetReachabilityFrom(paddrPeer);
            if (nReachability > nBestReachability || (nReachability == nBestReachability && nScore > nBestScore))
            {
                addr = CService((*it).first, (*it).second.nPort);
                nBestReachability = nReachability;
                nBestScore = nScore;
            }
        }
    }
    return nBestScore >= 0;
}

// get best local address for a particular peer as a CAddress
CAddress GetLocalAddress(const CNetAddr *paddrPeer)
{
    CAddress ret(CService("0.0.0.0",0),0);
    CService addr;
    if (GetLocal(addr, paddrPeer))
    {
        ret = CAddress(addr);
        ret.nServices = nLocalServices;
        ret.nTime = GetAdjustedTime();
    }
    return ret;
}

bool RecvLine(SOCKET hSocket, string& strLine)
{
    strLine = "";
    while (true)
    {
        char c;
        int nBytes = recv(hSocket, &c, 1, 0);
        if (nBytes > 0)
        {
            if (c == '\n')
                continue;
            if (c == '\r')
                return true;
            strLine += c;
            if (strLine.size() >= 9000)
                return true;
        }
        else if (nBytes <= 0)
        {
            if (fShutdown)
                return false;
            if (nBytes < 0)
            {
                int nErr = WSAGetLastError();
                if (nErr == WSAEMSGSIZE)
                    continue;
                if (nErr == WSAEWOULDBLOCK || nErr == WSAEINTR || nErr == WSAEINPROGRESS)
                {
                    MilliSleep(10);
                    continue;
                }
            }
            if (!strLine.empty())
                return true;
            if (nBytes == 0)
            {
                // socket closed
                printf("socket closed\n");
                return false;
            }
            else
            {
                // socket error
                int nErr = WSAGetLastError();
                printf("recv failed: %d\n", nErr);
                return false;
            }
        }
    }
}

// used when scores of local addresses may have changed
// pushes better local address to peers
void static AdvertizeLocal()
{
    LOCK(cs_vNodes);
    for (CNode* pnode : vNodes)
    {
        if (pnode->fSuccessfullyConnected)
        {
            CAddress addrLocal = GetLocalAddress(&pnode->addr);
            if (addrLocal.IsRoutable() && (CService)addrLocal != (CService)pnode->addrLocal)
            {
                pnode->PushAddress(addrLocal);
                pnode->addrLocal = addrLocal;
            }
        }
    }
}

void SetReachable(enum Network net, bool fFlag)
{
    LOCK(cs_mapLocalHost);
    vfReachable[net] = fFlag;
    if (net == NET_IPV6 && fFlag)
        vfReachable[NET_IPV4] = true;
}

// learn a new local address
bool AddLocal(const CService& addr, int nScore)
{
    if (!addr.IsRoutable())
        return false;

    if (!fDiscover && nScore < LOCAL_MANUAL)
        return false;

    if (IsLimited(addr))
        return false;

    printf("AddLocal(%s,%i)\n", addr.ToString().c_str(), nScore);

    {
        LOCK(cs_mapLocalHost);
        bool fAlready = mapLocalHost.count(addr) > 0;
        LocalServiceInfo &info = mapLocalHost[addr];
        if (!fAlready || nScore >= info.nScore) {
            info.nScore = nScore + (fAlready ? 1 : 0);
            info.nPort = addr.GetPort();
        }
        SetReachable(addr.GetNetwork());
    }

    AdvertizeLocal();

    return true;
}

bool AddLocal(const CNetAddr &addr, int nScore)
{
    return AddLocal(CService(addr, GetListenPort()), nScore);
}

/** Make a particular network entirely off-limits (no automatic connects to it) */
void SetLimited(enum Network net, bool fLimited)
{
    if (net == NET_UNROUTABLE)
        return;
    LOCK(cs_mapLocalHost);
    vfLimited[net] = fLimited;
}

bool IsLimited(enum Network net)
{
    LOCK(cs_mapLocalHost);
    return vfLimited[net];
}

bool IsLimited(const CNetAddr &addr)
{
    return IsLimited(addr.GetNetwork());
}

/** vote for a local address */
bool SeenLocal(const CService& addr)
{
    {
        LOCK(cs_mapLocalHost);
        if (mapLocalHost.count(addr) == 0)
            return false;
        mapLocalHost[addr].nScore++;
    }

    AdvertizeLocal();

    return true;
}

/** check whether a given address is potentially local */
bool IsLocal(const CService& addr)
{
    LOCK(cs_mapLocalHost);
    return mapLocalHost.count(addr) > 0;
}

/** check whether a given address is in a network we can probably connect to */
bool IsReachable(const CNetAddr& addr)
{
    LOCK(cs_mapLocalHost);
    enum Network net = addr.GetNetwork();
    return vfReachable[net] && !vfLimited[net];
}

#if 0
bool GetMyExternalIP2(const CService& addrConnect, const char* pszGet, const char* pszKeyword, CNetAddr& ipRet)
{
    SOCKET hSocket;
	bool bProxyConnectionFailed = false;
	int ntimeout = 1000;
    if (!ConnectSocket(addrConnect, hSocket, ntimeout, &bProxyConnectionFailed))
        return error("GetMyExternalIP() : connection to %s failed", addrConnect.ToString().c_str());

    send(hSocket, pszGet, strlen(pszGet), MSG_NOSIGNAL);

    string strLine;
    while (RecvLine(hSocket, strLine))
    {
        if (strLine.empty()) // HTTP response is separated from headers by blank line
        {
            while (true)
            {
                if (!RecvLine(hSocket, strLine))
                {
                    closesocket(hSocket);
                    return false;
                }
                if (pszKeyword == NULL)
                    break;
                if (strLine.find(pszKeyword) != string::npos)
                {
                    strLine = strLine.substr(strLine.find(pszKeyword) + strlen(pszKeyword));
                    break;
                }
            }
            closesocket(hSocket);
            if (strLine.find("<") != string::npos)
                strLine = strLine.substr(0, strLine.find("<"));
            strLine = strLine.substr(strspn(strLine.c_str(), " \t\n\r"));
            while (strLine.size() > 0 && isspace(strLine[strLine.size()-1]))
                strLine.resize(strLine.size()-1);
            CService addr(strLine,0,true);
            printf("GetMyExternalIP() received [%s] %s\n", strLine.c_str(), addr.ToString().c_str());
            if (!addr.IsValid() || !addr.IsRoutable())
                return false;
            ipRet.SetIP(addr);
            return true;
        }
    }
    closesocket(hSocket);
    return error("GetMyExternalIP() : connection closed");
}

// We now get our external IP from the IRC server first and only use this as a backup
bool GetMyExternalIP(CNetAddr& ipRet)
{
    CService addrConnect;
    const char* pszGet = NULL;
    const char* pszKeyword = NULL;

    for (int nLookup = 0; nLookup <= 1; nLookup++)
    for (int nHost = 1; nHost <= 2; nHost++)
    {
        // We should be phasing out our use of sites like these.  If we need
        // replacements, we should ask for volunteers to put this simple
        // php file on their web server that prints the client IP:
        //  <?php echo $_SERVER["REMOTE_ADDR"]; ?>
        if (nHost == 1)
        {
            addrConnect = CService("91.198.22.70",80); // checkip.dyndns.org

            if (nLookup == 1)
            {
                CService addrIP("checkip.dyndns.org", 80, true);
                if (addrIP.IsValid())
                    addrConnect = addrIP;
            }

            pszGet = "GET / HTTP/1.1\r\n"
                     "Host: checkip.dyndns.org\r\n"
                     "User-Agent: Innova\r\n"
                     "Connection: close\r\n"
                     "\r\n";

            pszKeyword = "Address:";
        }
        else if (nHost == 2)
        {
            addrConnect = CService("74.208.43.192", 80); // www.showmyip.com

            if (nLookup == 1)
            {
                CService addrIP("www.showmyip.com", 80, true);
                if (addrIP.IsValid())
                    addrConnect = addrIP;
            }

            pszGet = "GET /simple/ HTTP/1.1\r\n"
                     "Host: www.showmyip.com\r\n"
                     "User-Agent: Innova\r\n"
                     "Connection: close\r\n"
                     "\r\n";

            pszKeyword = NULL; // Returns just IP address
        }

        if (GetMyExternalIP2(addrConnect, pszGet, pszKeyword, ipRet))
            return true;
    }

    return false;
}
#endif

/*--------------------------------------------------------------------------*/
// from file stun.cpp
int GetExternalIPbySTUN(uint64_t rnd, struct sockaddr_in *mapped, const char **srv);

/*--------------------------------------------------------------------------*/
bool GetMyExternalIP_STUN(CNetAddr& ipRet) {
    struct sockaddr_in mapped;
    uint64_t rnd = GetRand(~0LL);
    const char *srv;
    int rc = GetExternalIPbySTUN(rnd, &mapped, &srv);
    if(rc > 0) {
        ipRet = CNetAddr(mapped.sin_addr);
        CNetAddr addrLocalHost;
        printf("GetExternalIPbySTUN() returned %s in attempt %u; flags=%x; Server=%s\n", addrLocalHost.ToStringIP().c_str(), rc >> 8, (uint8_t)rc, srv);
        return true;
    }
    return false;
} // GetMyExternalIP_STUN

void ThreadGetMyExternalIP(void* parg)
{
    // Make this thread recognisable as the external IP detection thread
    RenameThread("innova-ext-ip");

    CNetAddr addrLocalHost;
    if (GetMyExternalIP_STUN(addrLocalHost)) //GetMyExternalIP by STUN instead now
    {
        //printf("GetMyExternalIP() returned %s\n", addrLocalHost.ToStringIP().c_str());
        AddLocal(addrLocalHost, LOCAL_HTTP);
    }
}





void AddressCurrentlyConnected(const CService& addr)
{
    addrman.Connected(addr);
}





uint64_t CNode::nTotalBytesRecv = 0;
uint64_t CNode::nTotalBytesSent = 0;
CCriticalSection CNode::cs_totalBytesRecv;
CCriticalSection CNode::cs_totalBytesSent;

uint64_t CNode::nMaxOutboundLimit = 0;
uint64_t CNode::nMaxOutboundTotalBytesSentInCycle = 0;
uint64_t CNode::nMaxOutboundTimeframe = 60*60*24; //1 day
uint64_t CNode::nMaxOutboundCycleStartTime = 0;

bool IsBadPort(uint16_t port)
{
    switch (port) {
    case 1: case 7: case 9: case 11: case 13: case 15: case 17: case 19: case 20: case 21:
    case 22: case 23: case 25: case 37: case 42: case 43: case 53: case 69: case 77: case 79:
    case 87: case 95: case 101: case 102: case 103: case 104: case 109: case 110: case 111:
    case 113: case 115: case 117: case 119: case 123: case 135: case 137: case 139: case 143:
    case 161: case 179: case 389: case 427: case 465: case 512: case 513: case 514: case 515:
    case 526: case 530: case 531: case 532: case 540: case 548: case 554: case 556: case 563:
    case 587: case 601: case 636: case 989: case 990: case 993: case 995: case 1719: case 1720:
    case 1723: case 2049: case 3659: case 4045: case 5060: case 5061: case 6000: case 6566:
    case 6665: case 6666: case 6667: case 6668: case 6669: case 6697: case 10080:
        return true;
    }
    return false;
}

CNode* FindNode(const CNetAddr& ip)
{
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
            if ((CNetAddr)pnode->addr == ip)
                return (pnode);
    }
    return NULL;
}

CNode* FindNode(const CSubNet& subNet)
{
    vector<CNode*> vNodesCopy;
    {
        LOCK(cs_vNodes);
        vNodesCopy = vNodes;
    }

    for (CNode* pnode : vNodesCopy)
        if (pnode && subNet.Match((CNetAddr)pnode->addr))
            return (pnode);
    return NULL;
}

CNode* FindNode(const std::string& addrName)
{
    LOCK(cs_vNodes);
    for (CNode* pnode : vNodes)
        if (pnode->addrName == addrName)
            return (pnode);
    return NULL;
}

CNode* FindNode(const CService& addr)
{
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
            if ((CService)pnode->addr == addr)
                return (pnode);
    }
    return NULL;
}

CNode* ConnectNode(CAddress addrConnect, const char *pszDest, bool colLateralMaster)
{
    if (pszDest == NULL) {
        if (IsLocal(addrConnect))
            return NULL;

        // Look for an existing connection
        CNode* pnode = FindNode((CService)addrConnect);
        if (pnode)
        {

        if(colLateralMaster)
                pnode->fColLateralMaster = true;
            pnode->AddRef();

            pnode->PushMessage("mktinv", GetTime() - (7 * 24 * 60 * 60));

            return pnode;
        }
    }


    /// debug print
        if (fDebugNet) printf("net: trying connection %s lastseen=%.1fhrs\n",
        pszDest ? pszDest : addrConnect.ToString().c_str(),
        pszDest ? 0 : (double)(GetAdjustedTime() - addrConnect.nTime)/3600.0);

    // Connect
    SOCKET hSocket;
    bool proxyConnectionFailed = false;
    if (pszDest ? ConnectSocketByName(addrConnect, hSocket, pszDest, GetDefaultPort(), nConnectTimeout, &proxyConnectionFailed) :
                  ConnectSocket(addrConnect, hSocket, nConnectTimeout, &proxyConnectionFailed))
    {
        if (!IsSelectableSocket(hSocket)) {
            printf("Cannot create connection: non-selectable socket created (fd >= FD_SETSIZE ?)\n");
            closesocket(hSocket);
            return NULL;
        }
        addrman.Attempt(addrConnect);

        if (fDebugNet) printf("net: connected %s\n", pszDest ? pszDest : addrConnect.ToString().c_str());

        // Set to non-blocking
#ifdef WIN32
        u_long nOne = 1;
        if (ioctlsocket(hSocket, FIONBIO, &nOne) == SOCKET_ERROR)
            printf("ConnectSocket() : ioctlsocket non-blocking setting failed, error %d\n", WSAGetLastError());
#else
        if (fcntl(hSocket, F_SETFL, O_NONBLOCK) == SOCKET_ERROR)
            printf("ConnectSocket() : fcntl non-blocking setting failed, error %d\n", errno);
#endif

        // Add node
        CNode* pnode = new CNode(hSocket, addrConnect, pszDest ? pszDest : "", false);
        pnode->AddRef();

        {
            LOCK(cs_vNodes);
            vNodes.push_back(pnode);
        }

        if(colLateralMaster)
                pnode->fColLateralMaster = true;
        pnode->nTimeConnected = GetTime();
        return pnode;
    } else if (!proxyConnectionFailed) {
        // If connecting to the node failed, and failure is not caused by a problem connecting to
        // the proxy, mark this as an attempt.
        addrman.Attempt(addrConnect);
    }

    return NULL;
}

void CNode::CloseSocketDisconnect(const char* pszReason)
{
    bool fWasDisconnecting = fDisconnect;
    fDisconnect = true;

    dandelionRouter.OnStemPeerDisconnect(GetId());

    if (hSocket != INVALID_SOCKET)
    {
        printf("Net() Disconnecting node %s%s%s\n",
               addrName.c_str(),
               pszReason && pszReason[0] ? " reason=" : "",
               pszReason && pszReason[0] ? pszReason : "");
        closesocket(hSocket);
        hSocket = INVALID_SOCKET;

        // in case this fails, we'll empty the recv buffer when the CNode is deleted
        TRY_LOCK(cs_vRecvMsg, lockRecv);
        if (lockRecv)
            vRecvMsg.clear();
    }
    else if (!fWasDisconnecting && pszReason && pszReason[0])
    {
        printf("Net() Marking node %s disconnected reason=%s\n",
               addrName.c_str(), pszReason);
    }
}

void CNode::Cleanup()
{
}


void CNode::PushVersion()
{
    /// when NTP implemented, change to just nTime = GetAdjustedTime()
    int64_t nTime = (fInbound ? GetAdjustedTime() : GetTime());
    CAddress addrYou = (addr.IsRoutable() && !IsProxy(addr) ? addr : CAddress(CService("0.0.0.0",0)));
    CAddress addrMe = GetLocalAddress(&addr);
    RAND_bytes((unsigned char*)&nLocalHostNonce, sizeof(nLocalHostNonce));
    printf("send version message: version %d, blocks=%d, us=%s, them=%s, peer=%s\n", PROTOCOL_VERSION, nBestHeight, addrMe.ToString().c_str(), addrYou.ToString().c_str(), addr.ToString().c_str());
    PushMessage("version", PROTOCOL_VERSION, nLocalServices, nTime, addrYou, addrMe,
                nLocalHostNonce, FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, std::vector<string>()), nBestHeight);
}





banmap_t CNode::setBanned;
CCriticalSection CNode::cs_setBanned;
bool CNode::setBannedIsDirty;

void CNode::ClearBanned()
{
    LOCK(cs_setBanned);
    setBanned.clear();
    setBannedIsDirty = true;
}

bool CNode::IsBanned(CNetAddr ip)
{
    bool fResult = false;
    {
        LOCK(cs_setBanned);
        for (banmap_t::iterator it = setBanned.begin(); it != setBanned.end(); it++)
        {
            CSubNet subNet = (*it).first;
            CBanEntry banEntry = (*it).second;

            if(subNet.Match(ip) && GetTime() < banEntry.nBanUntil)
                fResult = true;
        }
    }
    return fResult;
}

bool CNode::IsBanned(CSubNet subnet)
{
    bool fResult = false;
    {
        LOCK(cs_setBanned);
        banmap_t::iterator i = setBanned.find(subnet);
        if (i != setBanned.end()) {
            CBanEntry banEntry = (*i).second;
            if (GetTime() < banEntry.nBanUntil)
                fResult = true;
        }
    }
    return fResult;
}

void CNode::Ban(const CNetAddr& addr, const BanReason &banReason, int64_t bantimeoffset, bool sinceUnixEpoch)
{
    CSubNet subNet(addr);
    Ban(subNet, banReason, bantimeoffset, sinceUnixEpoch);
}

void CNode::Ban(const CSubNet& subNet, const BanReason &banReason, int64_t bantimeoffset, bool sinceUnixEpoch) {
    CBanEntry banEntry(GetTime());
    banEntry.banReason = banReason;
    if (bantimeoffset <= 0)
    {
        bantimeoffset = GetArg("-bantime", 60*60*24); // Default 24-hour ban
        sinceUnixEpoch = false;
    }
    banEntry.nBanUntil = (sinceUnixEpoch ? 0 : GetTime() )+bantimeoffset;

    LOCK(cs_setBanned);
    if (setBanned[subNet].nBanUntil < banEntry.nBanUntil)
        setBanned[subNet] = banEntry;

    setBannedIsDirty = true;
}

bool CNode::Unban(const CNetAddr &addr)
{
    CSubNet subNet(addr);
    return Unban(subNet);
}

bool CNode::Unban(const CSubNet &subNet)
{
    LOCK(cs_setBanned);
    if (setBanned.erase(subNet))
    {
        setBannedIsDirty = true;
        return true;
    }
    return false;
}

void CNode::GetBanned(banmap_t &banMap)
{
    LOCK(cs_setBanned);
    // Sweep the banlist so expired bans are not returned
    SweepBanned();
    banMap = setBanned; //create a thread safe copy
}

void CNode::SetBanned(const banmap_t &banMap)
{
    LOCK(cs_setBanned);
    setBanned = banMap;
    setBannedIsDirty = true;
}

void CNode::SweepBanned()
{
    int64_t now = GetTime();

    LOCK(cs_setBanned);
    banmap_t::iterator it = setBanned.begin();
    while(it != setBanned.end())
    {
        CBanEntry banEntry = (*it).second;
        if(now > banEntry.nBanUntil)
        {
            setBanned.erase(it++);
            setBannedIsDirty = true;
        }
        else
            ++it;
    }
}

bool CNode::BannedSetIsDirty()
{
    LOCK(cs_setBanned);
    return setBannedIsDirty;
}

void CNode::SetBannedSetDirty(bool dirty)
{
    LOCK(cs_setBanned); //reuse setBanned lock for the isDirty flag
    setBannedIsDirty = dirty;
}


std::vector<CSubNet> CNode::vWhitelistedRange;
CCriticalSection CNode::cs_vWhitelistedRange;

bool CNode::IsWhitelistedRange(const CNetAddr& addr)
{
    LOCK(cs_vWhitelistedRange);
    for (const CSubNet& subnet : vWhitelistedRange) {
        if (subnet.Match(addr))
            return true;
    }
    return false;
}

void CNode::AddWhitelistedRange(const CSubNet& subnet)
{
    LOCK(cs_vWhitelistedRange);
    vWhitelistedRange.push_back(subnet);
}

//Whitelisted peers/nodes
//std::vector<CSubNet> CNode::vWhitelistedRange;
//CCriticalSection CNode::cs_vWhitelistedRange;
/*
bool CNode::IsWhitelistedRange(const CNetAddr &addr) {
    LOCK(cs_vWhitelistedRange);
    BOOST_FOREACH(const CSubNet& subnet, vWhitelistedRange) {
        if (subnet.Match(addr))
            return true;
    }
    return false;
}

void CNode::AddWhitelistedRange(const CSubNet &subnet) {
    LOCK(cs_vWhitelistedRange);
    vWhitelistedRange.push_back(subnet);
}
 */

bool CNode::Misbehaving(int howmuch, const std::string& reason)
{
    CSubNet subNet(addr);
    if (addr.IsLocal())
    {
        printf("Warning: Local node %s misbehaving (delta: %d)%s%s!\n",
               addrName.c_str(), howmuch,
               reason.empty() ? "" : " reason=", reason.empty() ? "" : reason.c_str());
        return false;
    }

    int nCurrentMisbehavior;
    {
        LOCK(cs_nMisbehavior);
        nMisbehavior += howmuch;
        nCurrentMisbehavior = nMisbehavior;
    }

    if (nCurrentMisbehavior >= GetArg("-banscore", 100))
    {
        // A whitelisted address may front many peers (a relay): disconnect, don't ban.
        if (fWhitelisted)
        {
            printf("Misbehaving: whitelisted %s (%d -> %d) DISCONNECTING, not banned%s%s\n",
                   addr.ToString().c_str(), nCurrentMisbehavior-howmuch, nCurrentMisbehavior,
                   reason.empty() ? "" : " reason=", reason.empty() ? "" : reason.c_str());
            CloseSocketDisconnect(reason.empty() ? "misbehaving" : reason.c_str());
            return true;
        }
        printf("Misbehaving: %s (%d -> %d) DISCONNECTING%s%s\n",
               addr.ToString().c_str(), nCurrentMisbehavior-howmuch, nCurrentMisbehavior,
               reason.empty() ? "" : " reason=", reason.empty() ? "" : reason.c_str());
        // Use the canonical ban writer: CBanEntry(int64_t) sets nCreateTime, not
        // nBanUntil, and does not mark the ban set dirty.
        Ban(subNet, BanReasonNodeMisbehaving,
            GetArg("-bantime", 60*60*24));
        CloseSocketDisconnect(reason.empty() ? "misbehaving" : reason.c_str());
        return true;
    } else
        printf("Misbehaving: %s (%d -> %d)%s%s\n",
               addr.ToString().c_str(), nCurrentMisbehavior-howmuch, nCurrentMisbehavior,
               reason.empty() ? "" : " reason=", reason.empty() ? "" : reason.c_str());
    return false;
}

#undef X
#define X(name) stats.name = name
void CNode::copyStats(CNodeStats &stats)
{
	stats.nodeid = this->GetId();
    X(nServices);
    X(nLastSend);
    X(nLastRecv);
    X(nTimeConnected);
    X(addrName);
    X(nVersion);
    X(strSubVer);
    X(fInbound);
    X(nChainHeight);
    X(nBestKnownHeight);
    stats.hashBestKnownBlock = hashBestKnownBlock.ToString();
    X(nLastBlockRecv);
    X(nLastHeightUpdate);
    // Read only: expiry belongs to the message thread, which owns the in-flight state.
    stats.nBlocksInFlight = (int)setBlocksInFlight.size();
    stats.nAskForSize = (int)mapAskFor.size();
    X(nMisbehavior);
    {
        LOCK(cs_vSend);
        X(nSendBytes);
    }
    {
        LOCK(cs_vRecv);
        X(nRecvBytes);
    }
    X(fWhitelisted);

    // It is common for nodes with good ping times to suddenly become lagged,
    // due to a new block arriving or other large transfer.
    // Merely reporting pingtime might fool the caller into thinking the node was still responsive,
    // since pingtime does not update until the ping is complete, which might take a while.
    // So, if a ping is taking an unusually long time in flight,
    // the caller can immediately detect that this is happening.
    int64_t nPingUsecWait = 0;
    if ((0 != nPingNonceSent) && (0 != nPingUsecStart)) {
        nPingUsecWait = GetTimeMicros() - nPingUsecStart;
    }

    // Raw ping time is in microseconds, but show it to user as whole seconds (Bitcoin users should be well used to small numbers with many decimal places by now :)
    stats.dPingTime = (((double)nPingUsecTime) / 1e6);
    stats.dPingWait = (((double)nPingUsecWait) / 1e6);

    // Leave string empty if addrLocal invalid (not filled in yet)
    stats.addrLocal = addrLocal.IsValid() ? addrLocal.ToString() : "";
}
#undef X

void CNode::RecordBytesRecv(uint64_t bytes)
{
    LOCK(cs_totalBytesRecv);
    nTotalBytesRecv += bytes;
}

void CNode::RecordBytesSent(uint64_t bytes)
{
    LOCK(cs_totalBytesSent);
    nTotalBytesSent += bytes;

    uint64_t now = GetTime();
    if (nMaxOutboundCycleStartTime + nMaxOutboundTimeframe < now)
    {
        // timeframe expired, reset cycle
        nMaxOutboundCycleStartTime = now;
        nMaxOutboundTotalBytesSentInCycle = 0;
    }

    // TODO, exclude whitebind peers
    nMaxOutboundTotalBytesSentInCycle += bytes;
}

void CNode::SetMaxOutboundTarget(uint64_t limit)
{
    LOCK(cs_totalBytesSent);
    uint64_t recommendedMinimum = (nMaxOutboundTimeframe / 600) * MAX_BLOCK_SIZE;
    nMaxOutboundLimit = limit;

    if (limit < recommendedMinimum)
        printf("Max outbound target is very small (%llu) and will be overshot. Recommended minimum is %llu\n.",
               (unsigned long long)nMaxOutboundLimit,
               (unsigned long long)recommendedMinimum);
}

uint64_t CNode::GetMaxOutboundTarget()
{
    LOCK(cs_totalBytesSent);
    return nMaxOutboundLimit;
}

uint64_t CNode::GetMaxOutboundTimeframe()
{
    LOCK(cs_totalBytesSent);
    return nMaxOutboundTimeframe;
}

uint64_t CNode::GetMaxOutboundTimeLeftInCycle()
{
    LOCK(cs_totalBytesSent);
    if (nMaxOutboundLimit == 0)
        return 0;

    if (nMaxOutboundCycleStartTime == 0)
        return nMaxOutboundTimeframe;

    uint64_t cycleEndTime = nMaxOutboundCycleStartTime + nMaxOutboundTimeframe;
    uint64_t now = GetTime();
    return (cycleEndTime < now) ? 0 : cycleEndTime - GetTime();
}

void CNode::SetMaxOutboundTimeframe(uint64_t timeframe)
{
    LOCK(cs_totalBytesSent);
    if (nMaxOutboundTimeframe != timeframe)
    {
        // reset measure-cycle in case of changing
        // the timeframe
        nMaxOutboundCycleStartTime = GetTime();
    }
    nMaxOutboundTimeframe = timeframe;
}

bool CNode::OutboundTargetReached(bool historicalBlockServingLimit)
{
    LOCK(cs_totalBytesSent);
    if (nMaxOutboundLimit == 0)
        return false;

    if (historicalBlockServingLimit)
    {
        // keep a large enought buffer to at least relay each block once
        uint64_t timeLeftInCycle = GetMaxOutboundTimeLeftInCycle();
        uint64_t buffer = timeLeftInCycle / 600 * MAX_BLOCK_SIZE;
        if (buffer >= nMaxOutboundLimit || nMaxOutboundTotalBytesSentInCycle >= nMaxOutboundLimit - buffer)
            return true;
    }
    else if (nMaxOutboundTotalBytesSentInCycle >= nMaxOutboundLimit)
        return true;

    return false;
}

uint64_t CNode::GetOutboundTargetBytesLeft()
{
    LOCK(cs_totalBytesSent);
    if (nMaxOutboundLimit == 0)
        return 0;

    return (nMaxOutboundTotalBytesSentInCycle >= nMaxOutboundLimit) ? 0 : nMaxOutboundLimit - nMaxOutboundTotalBytesSentInCycle;
}

uint64_t CNode::GetTotalBytesRecv()
{
    LOCK(cs_totalBytesRecv);
    return nTotalBytesRecv;
}

uint64_t CNode::GetTotalBytesSent()
{
    LOCK(cs_totalBytesSent);
    return nTotalBytesSent;
}

// requires LOCK(cs_vRecvMsg)
// Wakes the message handler when a message completes; the flag persists until consumed.
// Signalled under cs_vRecvMsg; the handler waits with no per-node lock held.
static std::mutex g_mutexMsgHandlerWake;
static std::condition_variable g_condMsgHandlerWake;
static bool g_fMsgHandlerWake = false;

bool CNode::SendBufferFull()
{
    LOCK(cs_vSend);
    return nSendSize >= SendBufferSize();
}

bool SendDrainUnblocksGetData(size_t nBefore, size_t nAfter, size_t nLimit)
{
    return nBefore >= nLimit && nAfter < nLimit;
}

static void WakeMessageHandler()
{
    {
        std::lock_guard<std::mutex> lock(g_mutexMsgHandlerWake);
        g_fMsgHandlerWake = true;
    }
    g_condMsgHandlerWake.notify_one();
}

bool CNode::ReceiveMsgBytes(const char *pch, unsigned int nBytes, bool* pfCompleted)
{
    const unsigned int nArrived = nBytes;
    while (nBytes > 0) {

        // get current incomplete message, or create a new one
        if (vRecvMsg.empty() ||
            vRecvMsg.back().complete())
            vRecvMsg.push_back(CNetMessage(SER_NETWORK, nRecvVersion,
                                           nVersion == 0 ? MAX_PREHANDSHAKE_MESSAGE_SIZE : MAX_SIZE));

        CNetMessage& msg = vRecvMsg.back();

        // absorb network data
        int handled;
        const bool fWasHeader = !msg.in_data;
        if (!msg.in_data)
            handled = msg.readHeader(pch, nBytes);
        else
            handled = msg.readData(pch, nBytes);

        if (handled < 0)
        {
            // A parse failure disconnects the peer, so name which half rejected it
            // and how far it had got: a header that will not deserialize and a body
            // that overran its stated length are different faults.
            printf("recvmsg: parse failed peer=%s in=%s hdrpos=%u datapos=%u size=%u "
                   "cmd=%s arrived=%u left=%u\n",
                   addr.ToString().c_str(), fWasHeader ? "header" : "data",
                   msg.nHdrPos, msg.nDataPos, msg.in_data ? msg.hdr.nMessageSize : 0,
                   msg.in_data ? msg.hdr.GetCommand().c_str() : "?", nArrived, nBytes);
            return false;
        }

        pch += handled;
        nBytes -= handled;

        if (msg.complete())
        {
            msg.nTime = GetTimeMicros();
            // Reported rather than signalled here: the caller holds cs_vRecvMsg, and a handler
            // woken now would reach this peer while the lock is still held and lose the race.
            if (pfCompleted)
                *pfCompleted = true;
        }
        else if (fDebugNet)
            printf("recvmsg: incomplete peer=%s cmd=%s hdrpos=%u datapos=%u of %u "
                   "(arrived=%u, queued=%u)\n",
                   addr.ToString().c_str(),
                   msg.in_data ? msg.hdr.GetCommand().c_str() : "<header>",
                   msg.nHdrPos, msg.nDataPos, msg.in_data ? msg.hdr.nMessageSize : 0,
                   nArrived, (unsigned int)vRecvMsg.size());
    }

    return true;
}

int CNetMessage::readHeader(const char *pch, unsigned int nBytes)
{
    // copy data to temporary parsing buffer
    unsigned int nRemaining = 24 - nHdrPos;
    unsigned int nCopy = std::min(nRemaining, nBytes);

    memcpy(&hdrbuf[nHdrPos], pch, nCopy);
    nHdrPos += nCopy;

    // if header incomplete, exit
    if (nHdrPos < 24)
        return nCopy;

    // deserialize to CMessageHeader
    try {
        hdrbuf >> hdr;
    }
    catch (std::exception &e) {
        return -1;
    }

    if (hdr.nMessageSize > MAX_SIZE || hdr.nMessageSize > nMaxSize)
            return -1;

    // The body buffer grows as bytes arrive, not from the declared size.
    in_data = true;

    return nCopy;
}

int CNetMessage::readData(const char *pch, unsigned int nBytes)
{
    if (nDataPos >= hdr.nMessageSize)
        return -1;
    unsigned int nRemaining = hdr.nMessageSize - nDataPos;
    unsigned int nCopy = std::min(nRemaining, nBytes);

    if (vRecv.size() < nDataPos + nCopy)
        vRecv.resize(std::min(hdr.nMessageSize, nDataPos + nCopy + RECV_BUFFER_CHUNK));

    if (nCopy > 0)
        memcpy(&vRecv[nDataPos], pch, nCopy);
    nDataPos += nCopy;

    return nCopy;
}









// requires LOCK(cs_vSend)
void SocketSendData(CNode *pnode)
{
    std::deque<CSerializeData>::iterator it = pnode->vSendMsg.begin();

    while (it != pnode->vSendMsg.end()) {
        const CSerializeData &data = *it;
        if (data.size() <= pnode->nSendOffset)
        {
            printf("DEBUG-DISCONNECT SocketSendData corrupt state data=%zu offset=%zu peer=%s\n",
                   data.size(), (size_t)pnode->nSendOffset, pnode->addr.ToString().c_str());
            pnode->CloseSocketDisconnect("send-corrupt-state");
            return;
        }
        int nBytes = send(pnode->hSocket, &data[pnode->nSendOffset], data.size() - pnode->nSendOffset, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (nBytes > 0) {
            pnode->nLastSend = GetTime();
            pnode->nSendOffset += nBytes;

            pnode->nSendBytes += nBytes;
            pnode->RecordBytesSent(nBytes);

            if (pnode->nSendOffset == data.size()) {
                pnode->nSendOffset = 0;
                pnode->nSendSize -= data.size();
                it++;
            } else {
                // could not send full message; stop sending more
                break;
            }
        } else {
            if (nBytes < 0) {
                // error
                int nErr = WSAGetLastError();
                if (nErr != WSAEWOULDBLOCK && nErr != WSAEMSGSIZE && nErr != WSAEINTR && nErr != WSAEINPROGRESS)
                {
                    printf("DEBUG-DISCONNECT send-error %d peer=%s\n", nErr, pnode->addr.ToString().c_str());
                    pnode->CloseSocketDisconnect("send-error");
                }
            }
            else if (nBytes > 100000) // 100,000 Bytes
            {
                // error
                int nErr = WSAGetLastError();
                if (nErr != WSAEWOULDBLOCK && nErr != WSAEMSGSIZE && nErr != WSAEINTR && nErr != WSAEINPROGRESS)
                {
                    if (!pnode->fDisconnect)
                        printf("Closing send socket, output too large %d\n", nErr);
                    pnode->CloseSocketDisconnect("send-output-too-large");
                }
            }
            // couldn't send anything at all
            break;
        }
    }

    if (it == pnode->vSendMsg.end()) {
        if (pnode->nSendOffset != 0 || pnode->nSendSize != 0)
        {
            printf("SocketSendData: warning - queue empty but nSendOffset=%zu nSendSize=%zu, resetting\n",
                   (size_t)pnode->nSendOffset, (size_t)pnode->nSendSize);
            pnode->nSendOffset = 0;
            pnode->nSendSize = 0;
        }
    }
    pnode->vSendMsg.erase(pnode->vSendMsg.begin(), it);
}

static list<CNode*> vNodesDisconnected;

static void AcceptConnection(const ListenSocket& hListenSocket) {

    struct sockaddr_storage sockaddr;
    socklen_t len = sizeof(sockaddr);
    SOCKET hSocket = accept(hListenSocket.socket, (struct sockaddr *) &sockaddr, &len);
    CAddress addr;
    int nInbound = 0;
    // Reserve outbound slots to prevent eclipse attacks
    // Reserve no more than the outbound opener actually uses, so the two agree.
    int nMaxOutbound = min((int)GetArg("-maxoutbound", MAX_OUTBOUND_CONNECTIONS),
                           (int)GetArg("-maxconnections", 125));
    int nMaxInbound = GetArg("-maxconnections", 125) - nMaxOutbound;

    if (hSocket != INVALID_SOCKET)
        if (!addr.SetSockAddr((const struct sockaddr *) &sockaddr))
            printf("Warning: Unknown socket family\n");

    bool whitelisted = hListenSocket.whitelisted || CNode::IsWhitelistedRange(addr);

    vector<CNode*> vNodesCopy;
    {
        LOCK(cs_vNodes);
        vNodesCopy = vNodes;
    }

    for (CNode *pnode : vNodesCopy)
        if (pnode && pnode->fInbound)
            nInbound++;

    if (hSocket == INVALID_SOCKET) {
        int nErr = WSAGetLastError();
        if (nErr != WSAEWOULDBLOCK)
            printf("socket error accept failed: %d\n", nErr);
        return;
    }

    if (!IsSelectableSocket(hSocket)) {
        printf("connection from %s dropped: non-selectable socket\n", addr.ToString().c_str());
        CloseSocket(hSocket);
        return;
    }

    if (CNode::IsBanned(addr) && !whitelisted) {
        printf("connection from %s dropped (banned)\n", addr.ToString().c_str());
        CloseSocket(hSocket);
        return;
    }

    if (!whitelisted)
    {
        LOCK(cs_connectionRateLimit);
        int64_t nNow = GetTime();
        CNetAddr netAddr = addr;

        std::vector<int64_t>& vAttempts = mapConnectionAttempts[netAddr];
        vAttempts.erase(std::remove_if(vAttempts.begin(), vAttempts.end(),
            [nNow](int64_t t) { return (nNow - t) > CONNECTION_RATE_LIMIT_WINDOW; }), vAttempts.end());

        if ((int)vAttempts.size() >= CONNECTION_RATE_LIMIT_MAX)
        {
            printf("connection from %s dropped (rate limit: %d connections in %d seconds)\n",
                   addr.ToString().c_str(), CONNECTION_RATE_LIMIT_MAX, CONNECTION_RATE_LIMIT_WINDOW);
            CloseSocket(hSocket);
            return;
        }

        vAttempts.push_back(nNow);

        static int64_t nLastCleanup = 0;
        if (nNow - nLastCleanup > 300)
        {
            for (auto it = mapConnectionAttempts.begin(); it != mapConnectionAttempts.end(); )
            {
                if (it->second.empty())
                    it = mapConnectionAttempts.erase(it);
                else
                    ++it;
            }
            nLastCleanup = nNow;
        }
    }

    if (nInbound >= nMaxInbound) {
        printf("connection from %s dropped (inbound full: %d/%d, %d reserved for outbound)\n",
               addr.ToString().c_str(), nInbound, nMaxInbound, nMaxOutbound);
        CloseSocket(hSocket);
        return;
    }

    if (!whitelisted)
    {
        std::vector<unsigned char> vchNetGroup = addr.GetGroup();
        int nSameNetGroup = 0;

        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
            {
                if (pnode && pnode->fInbound)
                {
                    std::vector<unsigned char> vchPeerGroup = pnode->addr.GetGroup();
                    if (vchPeerGroup == vchNetGroup)
                        nSameNetGroup++;
                }
            }
        }

        if (nSameNetGroup >= MAX_INBOUND_PER_NETGROUP)
        {
            printf("connection from %s dropped (too many from same /16 subnet: %d/%d)\n",
                   addr.ToString().c_str(), nSameNetGroup, MAX_INBOUND_PER_NETGROUP);
            CloseSocket(hSocket);
            return;
        }
    }

        CNode *pnode = new CNode(hSocket, addr, "", true);
        if(!pnode) return;

        pnode->AddRef();
        pnode->fWhitelisted = whitelisted;
        pnode->nTimeConnected = GetTime();
        {
            LOCK(cs_vNodes);
            vNodes.push_back(pnode);
        }
    }

void ThreadSocketHandler(void* parg)
{
    // Make this thread recognisable as the networking thread
    RenameThread("innova-net");

    try
    {
        vnThreadsRunning[THREAD_SOCKETHANDLER]++;
        ThreadSocketHandler2(parg);
        vnThreadsRunning[THREAD_SOCKETHANDLER]--;
    }
    catch (std::exception& e) {
        vnThreadsRunning[THREAD_SOCKETHANDLER]--;
        PrintException(&e, "ThreadSocketHandler()");
    } catch (...) {
        vnThreadsRunning[THREAD_SOCKETHANDLER]--;
        throw; // support pthread_cancel()
    }
    printf("ThreadSocketHandler exited\n");
}

void ThreadSocketHandler2(void* parg)
{
    printf("ThreadSocketHandler started\n");
    list<CNode*> vNodesDisconnected;
    unsigned int nPrevNodeCount = 0;

    while (true)
    {
        //
        // Disconnect nodes
        //
        {
            LOCK(cs_vNodes);
            // Disconnect unused nodes
            vector<CNode*> vNodesCopy = vNodes;
            for (CNode* pnode : vNodesCopy)
            {
                if (pnode->fDisconnect ||
                    (pnode->GetRefCount() <= 0 && pnode->vRecvMsg.empty() && pnode->nSendSize == 0 && pnode->ssSend.empty()))
                {
                    if (!pnode->fDisconnect)
                        printf("DEBUG-DISCONNECT cleanup-loop ref=%d recvEmpty=%d sendSize=%zu ssEmpty=%d peer=%s\n",
                               pnode->GetRefCount(), pnode->vRecvMsg.empty(), pnode->nSendSize, pnode->ssSend.empty(),
                               pnode->addr.ToString().c_str());
                    // remove from vNodes
                    vNodes.erase(remove(vNodes.begin(), vNodes.end(), pnode), vNodes.end());

                    // Release the orphan pool records this peer owns (NodeIds are not
                    // reused). Recorded, not released here: cs_main precedes cs_vNodes.
                    OrphanBlocksNodeDisconnected(pnode->GetId());

                    // release outbound grant (if any)
                    pnode->grantOutbound.Release();

                    // close socket and cleanup
                    pnode->CloseSocketDisconnect();
                    pnode->Cleanup();

                    // hold in disconnected pool until all refs are released
                    if (pnode->fNetworkNode || pnode->fInbound)
                        pnode->Release();
                    vNodesDisconnected.push_back(pnode);
                }
            }

            // Delete disconnected nodes
            list<CNode*> vNodesDisconnectedCopy = vNodesDisconnected;
            BOOST_FOREACH(CNode* pnode, vNodesDisconnectedCopy)
            {
                // wait until threads are done using it
                if (pnode->GetRefCount() <= 0)
                {
                    bool fDelete = false;
                    {
                        TRY_LOCK(pnode->cs_vSend, lockSend);
                        if (lockSend)
                        {
                            TRY_LOCK(pnode->cs_vRecvMsg, lockRecv);
                            if (lockRecv)
                            {
                                TRY_LOCK(pnode->cs_inventory, lockInv);
                                if (lockInv)
                                    fDelete = true;
                            }
                        }
                    }
                    if (fDelete)
                    {
                        vNodesDisconnected.remove(pnode);
                        delete pnode;
                    }
                }
            }
        }
        if (vNodes.size() != nPrevNodeCount)
        {
            nPrevNodeCount = vNodes.size();
            uiInterface.NotifyNumConnectionsChanged(vNodes.size());
        }


        //
        // Find which sockets have data to receive
        //
        struct timeval timeout;
        timeout.tv_sec  = 0;
        timeout.tv_usec = 50000; // frequency to poll pnode->vSend

        fd_set fdsetRecv;
        fd_set fdsetSend;
        fd_set fdsetError;
        FD_ZERO(&fdsetRecv);
        FD_ZERO(&fdsetSend);
        FD_ZERO(&fdsetError);
        SOCKET hSocketMax = 0;
        bool have_fds = false;

        for (const ListenSocket& hListenSocket : vhListenSocket) {
            FD_SET(hListenSocket.socket, &fdsetRecv);
            hSocketMax = max(hSocketMax, hListenSocket.socket);
            have_fds = true;
        }

        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
            {
                if (pnode->hSocket == INVALID_SOCKET)
                    continue;
                {
                    TRY_LOCK(pnode->cs_vSend, lockSend);
                    if (lockSend && !pnode->vSendMsg.empty())
                        FD_SET(pnode->hSocket, &fdsetSend);
                }
                // Read regardless of the write queue: two peers with data queued for each
                // other otherwise deadlock. Receive-flood backpressure already limits reads.
                FD_SET(pnode->hSocket, &fdsetRecv);
                FD_SET(pnode->hSocket, &fdsetError);
                hSocketMax = max(hSocketMax, pnode->hSocket);
                have_fds = true;
            }
        }

        vnThreadsRunning[THREAD_SOCKETHANDLER]--;
        int nSelect = select(have_fds ? hSocketMax + 1 : 0,
                             &fdsetRecv, &fdsetSend, &fdsetError, &timeout);
        vnThreadsRunning[THREAD_SOCKETHANDLER]++;
        if (fShutdown)
            return;
        if (nSelect == SOCKET_ERROR)
        {
            if (have_fds)
            {
                int nErr = WSAGetLastError();
                printf("socket select error %d\n", nErr);
                for (unsigned int i = 0; i <= hSocketMax; i++)
                    FD_SET(i, &fdsetRecv);
            }
            FD_ZERO(&fdsetSend);
            FD_ZERO(&fdsetError);
            MilliSleep(timeout.tv_usec/1000);
        }


        //
        // Accept new connections
        //
        for (const ListenSocket& hListenSocket : vhListenSocket) {
            if (hListenSocket.socket != INVALID_SOCKET && FD_ISSET(hListenSocket.socket, &fdsetRecv)) {
                AcceptConnection(hListenSocket);
            }
        }


        //
        // Service each socket
        //
        vector<CNode*> vNodesCopy;
        {
            LOCK(cs_vNodes);
            vNodesCopy = vNodes;
            for (CNode* pnode : vNodesCopy)
                pnode->AddRef();
        }
        for (CNode* pnode : vNodesCopy)
        {
            if (fShutdown)
                return;

            //
            // Receive
            //
            if (pnode->hSocket == INVALID_SOCKET)
                continue;
            bool fCompletedMsg = false;
            if (FD_ISSET(pnode->hSocket, &fdsetRecv) || FD_ISSET(pnode->hSocket, &fdsetError))
            {
                TRY_LOCK(pnode->cs_vRecvMsg, lockRecv);
                if (lockRecv)
                {
                    unsigned int nRecvQueueSize = pnode->GetTotalRecvSize();
                    if (nRecvQueueSize > ReceiveFloodSize()) {
                        int64_t nNow = GetTime();
                        if (nRecvQueueSize > ReceiveFloodHardSize())
                        {
                            if (pnode->nRecvFloodHardStart == 0)
                                pnode->nRecvFloodHardStart = nNow;
                            if (nNow - pnode->nRecvFloodHardStart >= ReceiveFloodDrainWindow())
                            {
                                if (!pnode->fDisconnect)
                                    printf("DEBUG-DISCONNECT recv-flood-hard queued=%u soft=%u hard=%u age=%" PRId64"s peer=%s\n",
                                           nRecvQueueSize, ReceiveFloodSize(), ReceiveFloodHardSize(),
                                           nNow - pnode->nRecvFloodHardStart, pnode->addr.ToString().c_str());
                                pnode->CloseSocketDisconnect("recv-flood-hard");
                            }
                        }
                        else
                        {
                            pnode->nRecvFloodHardStart = 0;
                        }
                        if (!pnode->fDisconnect && fDebug &&
                            (pnode->nLastRecvFloodLog == 0 || nNow - pnode->nLastRecvFloodLog >= 5))
                        {
                            pnode->nLastRecvFloodLog = nNow;
                            printf("recv-backpressure queued=%u soft=%u hard=%u peer=%s\n",
                                   nRecvQueueSize, ReceiveFloodSize(), ReceiveFloodHardSize(),
                                   pnode->addr.ToString().c_str());
                        }
                    }
                    else {
                        pnode->nRecvFloodHardStart = 0;
                        // typical socket buffer is 8K-64K
                        char pchBuf[0x10000];
                        int nBytes = recv(pnode->hSocket, pchBuf, sizeof(pchBuf), MSG_DONTWAIT);
                        if (nBytes > 0)
                        {
                            if (!pnode->ReceiveMsgBytes(pchBuf, nBytes, &fCompletedMsg)) {
                                printf("DEBUG-DISCONNECT ReceiveMsgBytes failed peer=%s\n", pnode->addr.ToString().c_str());
                                pnode->CloseSocketDisconnect("recv-parse-failed");
                            }
                            pnode->nLastRecv = GetTime();
                            pnode->nRecvBytes += nBytes;
                            pnode->RecordBytesRecv(nBytes);
                        }
                        else if (nBytes == 0)
                        {
                            // socket closed gracefully
                            if (!pnode->fDisconnect)
                                printf("DEBUG-DISCONNECT socket-closed-by-peer peer=%s\n", pnode->addr.ToString().c_str());
                            pnode->CloseSocketDisconnect("socket-closed-by-peer");
                        }
                        else if (nBytes < 0)
                        {
                            // error
                            int nErr = WSAGetLastError();
                            if (nErr != WSAEWOULDBLOCK && nErr != WSAEMSGSIZE && nErr != WSAEINTR && nErr != WSAEINPROGRESS)
                            {
                                if (!pnode->fDisconnect)
                                    printf("DEBUG-DISCONNECT recv-error %d peer=%s\n", nErr, pnode->addr.ToString().c_str());
                                pnode->CloseSocketDisconnect("recv-error");
                            }
                        }
                        else if (nBytes > 500000) // 500,000 Bytes
                        {
                            // error
                            int nErr = WSAGetLastError();
                            if (nErr != WSAEWOULDBLOCK && nErr != WSAEMSGSIZE && nErr != WSAEINTR && nErr != WSAEINPROGRESS)
                            {
                                if (!pnode->fDisconnect)
                                    printf("DEBUG-DISCONNECT output-too-large %d peer=%s\n", nErr, pnode->addr.ToString().c_str());
                                pnode->CloseSocketDisconnect("output-too-large");
                            }
                        }
                    }
                }
            }
            // After cs_vRecvMsg is released, so the handler this wakes can take it at once.
            if (fCompletedMsg)
                WakeMessageHandler();

            //
            // Send
            //
            if (pnode->hSocket == INVALID_SOCKET)
                continue;
            if (FD_ISSET(pnode->hSocket, &fdsetSend))
            {
                bool fDrained = false;
                {
                    TRY_LOCK(pnode->cs_vSend, lockSend);
                    if (lockSend)
                    {
                        const size_t nBefore = pnode->nSendSize;
                        SocketSendData(pnode);
                        fDrained = SendDrainUnblocksGetData(nBefore, pnode->nSendSize, SendBufferSize());
                    }
                }
                if (fDrained)
                    WakeMessageHandler();
            }

            //
            // Inactivity checking
            //
            int64_t nTime = GetTime();
            if (nTime - pnode->nTimeConnected > 60)
            {
                if (pnode->nLastRecv == 0 || pnode->nLastSend == 0)
                {
                    printf("socket no message in first 60 seconds, %d %d\n", pnode->nLastRecv != 0, pnode->nLastSend != 0);
                    printf("DEBUG-DISCONNECT initial-handshake-timeout peer=%s\n", pnode->addr.ToString().c_str());
                    pnode->fDisconnect = true;
                }
                else if (pnode->nVersion == 0 && nTime - pnode->nTimeConnected > 90)
                {
                    printf("socket handshake timeout: peer %s did not send version within 90s\n",
                           pnode->addr.ToString().c_str());
                    printf("DEBUG-DISCONNECT version-handshake-timeout peer=%s\n", pnode->addr.ToString().c_str());
                    pnode->fDisconnect = true;
                }
                else if (nTime - pnode->nLastSend > TIMEOUT_INTERVAL)
                {
                    printf("socket sending timeout: %" PRId64"s\n", nTime - pnode->nLastSend);
                    printf("DEBUG-DISCONNECT send-timeout peer=%s\n", pnode->addr.ToString().c_str());
                    pnode->fDisconnect = true;
                }
                else if (nTime - pnode->nLastRecv > TIMEOUT_INTERVAL)
                {
                    printf("socket receive timeout: %" PRId64"s\n", nTime - pnode->nLastRecv);
                    printf("DEBUG-DISCONNECT recv-timeout peer=%s\n", pnode->addr.ToString().c_str());
                    pnode->fDisconnect = true;
                }
                else if (pnode->nPingNonceSent && pnode->nPingUsecStart + TIMEOUT_INTERVAL * 1000000 < GetTimeMicros())
                {
                    printf("ping timeout: %fs\n", 0.000001 * (GetTimeMicros() - pnode->nPingUsecStart));
                    printf("DEBUG-DISCONNECT ping-timeout peer=%s\n", pnode->addr.ToString().c_str());
                    pnode->fDisconnect = true;
                }

                if (!pnode->fDisconnect && pnode->nVersion != 0 &&
                    nTime - pnode->nLastRecv > 90 && nTime - pnode->nTimeConnected > 90)
                {
                    char probe = 0;
                    int nSent = send(pnode->hSocket, &probe, 0, MSG_DONTWAIT);
                    if (nSent < 0)
                    {
                        int nErr = WSAGetLastError();
                        if (nErr != WSAEWOULDBLOCK && nErr != WSAEINPROGRESS)
                        {
                            printf("keepalive: dead socket detected for %s (err=%d, silent=%ds), disconnecting\n",
                                   pnode->addr.ToString().c_str(), nErr, (int)(nTime - pnode->nLastRecv));
                            printf("DEBUG-DISCONNECT keepalive-dead-socket peer=%s\n", pnode->addr.ToString().c_str());
                            pnode->fDisconnect = true;
                        }
                    }
                }
            }
        }
        {
            LOCK(cs_vNodes);
            BOOST_FOREACH(CNode* pnode, vNodesCopy)
                pnode->Release();
        }

        MilliSleep(10);
    }
}









#ifdef USE_UPNP
void ThreadMapPort(void* parg)
{
    // Make this thread recognisable as the UPnP thread
    RenameThread("innova-UPnP");

    try
    {
        vnThreadsRunning[THREAD_UPNP]++;
        ThreadMapPort2(parg);
        vnThreadsRunning[THREAD_UPNP]--;
    }
    catch (std::exception& e) {
        vnThreadsRunning[THREAD_UPNP]--;
        PrintException(&e, "ThreadMapPort()");
    } catch (...) {
        vnThreadsRunning[THREAD_UPNP]--;
        PrintException(NULL, "ThreadMapPort()");
    }
    printf("ThreadMapPort exited\n");
}

void ThreadMapPort2(void* parg)
{
    printf("ThreadMapPort started\n");

    std::string port = strprintf("%u", GetListenPort());
    const char * multicastif = 0;
    const char * minissdpdpath = 0;
    struct UPNPDev * devlist = 0;
    char lanaddr[64];

#ifndef UPNPDISCOVER_SUCCESS
    /* miniupnpc 1.5 */
    devlist = upnpDiscover(2000, multicastif, minissdpdpath, 0);
#else
    #if MINIUPNPC_API_VERSION >= 14
        /* miniupnpc API_VERSION 14 and above requires ttl as arg */
        int error = 0;
        devlist = upnpDiscover(2000, multicastif, minissdpdpath, 0, 0, 2, &error);
    #else
        /* miniupnpc 1.6 and above */
        int error = 0;
        devlist = upnpDiscover(2000, multicastif, minissdpdpath, 0, 0, &error);
    #endif

#endif

    struct UPNPUrls urls;
    struct IGDdatas data;
    int r;
    char wanaddr[40] = "";

#if MINIUPNPC_API_VERSION >= 18
    r = UPNP_GetValidIGD(devlist, &urls, &data, lanaddr, sizeof(lanaddr), wanaddr, sizeof(wanaddr));
#else
    r = UPNP_GetValidIGD(devlist, &urls, &data, lanaddr, sizeof(lanaddr));
#endif
    if (r == 1)
    {
        if (fDiscover) {
            char externalIPAddress[40];
            r = UPNP_GetExternalIPAddress(urls.controlURL, data.first.servicetype, externalIPAddress);
            if(r != UPNPCOMMAND_SUCCESS)
                printf("UPnP: GetExternalIPAddress() returned %d\n", r);
            else
            {
                if(externalIPAddress[0])
                {
                    printf("UPnP: ExternalIPAddress = %s\n", externalIPAddress);
                    AddLocal(CNetAddr(externalIPAddress), LOCAL_UPNP);
                }
                else
                    printf("UPnP: GetExternalIPAddress failed.\n");
            }
        }

        string strDesc = "Innova " + FormatFullVersion();
#ifndef UPNPDISCOVER_SUCCESS
        /* miniupnpc 1.5 */
        r = UPNP_AddPortMapping(urls.controlURL, data.first.servicetype,
                            port.c_str(), port.c_str(), lanaddr, strDesc.c_str(), "TCP", 0);
#else
        /* miniupnpc 1.6 */
        r = UPNP_AddPortMapping(urls.controlURL, data.first.servicetype,
                            port.c_str(), port.c_str(), lanaddr, strDesc.c_str(), "TCP", 0, "0");
#endif

        if(r!=UPNPCOMMAND_SUCCESS)
            printf("AddPortMapping(%s, %s, %s) failed with code %d (%s)\n",
                port.c_str(), port.c_str(), lanaddr, r, strupnperror(r));
        else
            printf("UPnP Port Mapping successful.\n");
        int i = 1;
        while (true)
        {
            if (fShutdown || !fUseUPnP)
            {
                r = UPNP_DeletePortMapping(urls.controlURL, data.first.servicetype, port.c_str(), "TCP", 0);
                printf("UPNP_DeletePortMapping() returned : %d\n", r);
                freeUPNPDevlist(devlist); devlist = 0;
                FreeUPNPUrls(&urls);
                return;
            }
            if (i % 600 == 0) // Refresh every 20 minutes
            {
#ifndef UPNPDISCOVER_SUCCESS
                /* miniupnpc 1.5 */
                r = UPNP_AddPortMapping(urls.controlURL, data.first.servicetype,
                                    port.c_str(), port.c_str(), lanaddr, strDesc.c_str(), "TCP", 0);
#else
                /* miniupnpc 1.6 */
                r = UPNP_AddPortMapping(urls.controlURL, data.first.servicetype,
                                    port.c_str(), port.c_str(), lanaddr, strDesc.c_str(), "TCP", 0, "0");
#endif

                if(r!=UPNPCOMMAND_SUCCESS)
                    printf("AddPortMapping(%s, %s, %s) failed with code %d (%s)\n",
                        port.c_str(), port.c_str(), lanaddr, r, strupnperror(r));
                else
                    printf("UPnP Port Mapping successful.\n");;
            }
            MilliSleep(2000);
            i++;
        }
    } else {
        printf("No valid UPnP IGDs found\n");
        freeUPNPDevlist(devlist); devlist = 0;
        if (r != 0)
            FreeUPNPUrls(&urls);
        while (true)
        {
            if (fShutdown || !fUseUPnP)
                return;
            MilliSleep(2000);
        }
    }
}

void MapPort()
{
    if (fUseUPnP && vnThreadsRunning[THREAD_UPNP] < 1)
    {
        if (!NewThread(ThreadMapPort, NULL))
            printf("Error: ThreadMapPort(ThreadMapPort) failed\n");
    }
}
#else
void MapPort()
{
    // Intentionally left blank.
}
#endif



/* Tor implementation ---------------------------------*/

// hidden service seeds
static const char *strMainNetOnionSeed[][1] = {
    {NULL}
};

static const char *strTestNetOnionSeed[][1] = {
    {NULL}
};

#ifdef USE_NATIVETOR
void ThreadOnionSeed(void* parg)
{
    if(fNativeTor)
    {
        // Make this thread recognisable as the Tor Onion Thread
        RenameThread("toronion");

        static const char *(*strOnionSeed)[1] = fTestNet ? strTestNetOnionSeed : strMainNetOnionSeed;

        int found = 0;
        printf("Loading addresses from .onion seeds\n");

        for (unsigned int seed_idx = 0; strOnionSeed[seed_idx][0] != NULL; seed_idx++) {
            CNetAddr parsed;
            if (!parsed.SetSpecial(strOnionSeed[seed_idx][0]))
            {
                throw runtime_error("ThreadOnionSeed() : invalid .onion seed");
            }
            int nOneDay = 24*3600;
            CAddress addr = CAddress(CService(parsed, GetDefaultPort()));
            addr.nTime = GetTime() - 3*nOneDay - GetRand(4*nOneDay); // use a random age between 3 and 7 days old
            found++;
            addrman.Add(addr, parsed);
        }

        printf("%d addresses found from .onion seeds\n", found);
    }
};
#endif




// DNS seeds
// Each pair gives a source name and a seed name.
// The first name is used as information source for addrman.
// The second name should resolve to a list of seed addresses.

static const char *strDNSSeed[][2] = {
    {"seed.innova-foundation.com", "seed.innova-foundation.com"}
};

static const char *strDNSSeedTestnet[][2] = {
    {"45.32.163.106", "45.32.163.106"},
    {"140.82.30.110", "140.82.30.110"},
    {"45.77.116.255", "45.77.116.255"},
    {"207.246.116.250", "207.246.116.250"}
};


void ThreadDNSAddressSeed(void* parg)
{
    if(!fNativeTor)
    {
        // Make this thread recognisable as the DNS seeding thread
        RenameThread("innova-dnsseed");

        try
        {
            vnThreadsRunning[THREAD_DNSSEED]++;
            ThreadDNSAddressSeed2(parg);
            vnThreadsRunning[THREAD_DNSSEED]--;
        }
        catch (std::exception& e) {
            vnThreadsRunning[THREAD_DNSSEED]--;
            PrintException(&e, "ThreadDNSAddressSeed()");
        } catch (...) {
            vnThreadsRunning[THREAD_DNSSEED]--;
            throw; // support pthread_cancel()
        }
        printf("ThreadDNSAddressSeed exited\n");
    }
};

int64_t NextDNSSeedRetryDelay(int64_t nDelay)
{
    if (nDelay < DNS_SEED_RETRY_MIN)
        return DNS_SEED_RETRY_MIN;
    return std::min(nDelay * 2, DNS_SEED_RETRY_MAX);
}

bool ShouldRetryDNSSeed(int nOutbound)
{
    return nOutbound < DNS_SEED_MIN_OUTBOUND;
}

static int QueryDNSSeeds()
{
    int found = 0;
    const char *(*seeds)[2];
    unsigned int nSeeds;
    if (fTestNet) {
        seeds = strDNSSeedTestnet;
        nSeeds = ARRAYLEN(strDNSSeedTestnet);
    } else {
        seeds = strDNSSeed;
        nSeeds = ARRAYLEN(strDNSSeed);
    }

    for (unsigned int seed_idx = 0; seed_idx < nSeeds; seed_idx++) {
        if (fShutdown)
            break;
        if (HaveNameProxy()) {
            AddOneShot(seeds[seed_idx][1]);
        } else {
            vector<CNetAddr> vaddr;
            vector<CAddress> vAdd;
            if (LookupHost(seeds[seed_idx][1], vaddr))
            {
                for (CNetAddr& ip : vaddr)
                {
                    int nOneDay = 24*3600;
                    CAddress addr = CAddress(CService(ip, GetDefaultPort()));
                    addr.nTime = GetTime() - 3*nOneDay - GetRand(4*nOneDay);
                    vAdd.push_back(addr);
                    found++;
                }
            }
            // A lookup has no timeout and is not waited on at shutdown.
            if (fShutdown)
                break;
            addrman.Add(vAdd, CNetAddr(seeds[seed_idx][0], true));
        }
    }
    return found;
}

void ThreadDNSAddressSeed2(void* parg)
{
    if(!fNativeTor)
    {
        printf("ThreadDNSAddressSeed started\n");
        printf("Loading addresses from DNS seeds (could take a while)\n");
        vnThreadsRunning[THREAD_DNSSEED]--;
        const int nFirst = QueryDNSSeeds();
        vnThreadsRunning[THREAD_DNSSEED]++;
        if (fShutdown)
            return;
        printf("%d addresses found from DNS seeds\n", nFirst);

        if (fRegTest || (mapArgs.count("-connect") && mapMultiArgs["-connect"].size() > 0))
            return;

        // No repeated clearnet lookups behind a proxy or with clearnet limited.
        proxyType proxy;
        if (!HaveNameProxy() && (GetProxy(NET_IPV4, proxy) || GetProxy(NET_IPV6, proxy) ||
                                 (IsLimited(NET_IPV4) && IsLimited(NET_IPV6))))
            return;

        // Asked again, with a doubling delay, while the node has fewer than two outbound peers.
        int64_t nDelay = 0;
        while (!fShutdown)
        {
            nDelay = NextDNSSeedRetryDelay(nDelay);
            vnThreadsRunning[THREAD_DNSSEED]--;
            for (int64_t nWaited = 0; nWaited < nDelay && !fShutdown; nWaited++)
                MilliSleep(1000);
            vnThreadsRunning[THREAD_DNSSEED]++;
            if (fShutdown)
                break;

            int nOutbound = 0;
            {
                LOCK(cs_vNodes);
                for (CNode* pnode : vNodes)
                    if (!pnode->fInbound)
                        nOutbound++;
            }
            if (!ShouldRetryDNSSeed(nOutbound))
            {
                nDelay = 0;
                continue;
            }
            vnThreadsRunning[THREAD_DNSSEED]--;
            const int nFound = QueryDNSSeeds();
            vnThreadsRunning[THREAD_DNSSEED]++;
            printf("DNS seed retry: outbound=%d, %d addresses found, next in %" PRId64"s\n",
                   nOutbound, nFound, NextDNSSeedRetryDelay(nDelay));
        }
    }
};









unsigned int pnSeed[] =
{
    0xb5285081,  // 129.80.40.181 (seed.innova-foundation.com), DNS-fail fallback only
};



void DumpAddresses()
{
    int64_t nStart = GetTimeMillis();

    CAddrDB adb;
    adb.Write(addrman);

    printf("Flushed %d addresses to peers.dat  %" PRId64"ms\n",
           addrman.size(), GetTimeMillis() - nStart);
}

// Dump the peers.dat and banlist.dat together
void DumpData()
{
    DumpAddresses();
    DumpCollateralnodeAnnouncements();

    if (CNode::BannedSetIsDirty())
        printf("Banned set is dirty, writing banlist...\n");
        DumpBanlist();

}

void ThreadDumpAddress2(void* parg)
{
    vnThreadsRunning[THREAD_DUMPADDRESS]++;
    while (!fShutdown)
    {
        DumpData();
        vnThreadsRunning[THREAD_DUMPADDRESS]--;
        MilliSleep(600000);
        vnThreadsRunning[THREAD_DUMPADDRESS]++;
    }
    vnThreadsRunning[THREAD_DUMPADDRESS]--;
}

void ThreadDumpAddress(void* parg)
{
    // Make this thread recognisable as the address dumping thread
    RenameThread("innova-adrdump");

    try
    {
        ThreadDumpAddress2(parg);
    }
    catch (std::exception& e) {
        PrintException(&e, "ThreadDumpAddress()");
    }
    printf("ThreadDumpAddress exited\n");
}

void ThreadOpenConnections(void* parg)
{
    // Make this thread recognisable as the connection opening thread
    RenameThread("innova-opencon");

    try
    {
        vnThreadsRunning[THREAD_OPENCONNECTIONS]++;
        ThreadOpenConnections2(parg);
        vnThreadsRunning[THREAD_OPENCONNECTIONS]--;
    }
    catch (std::exception& e) {
        vnThreadsRunning[THREAD_OPENCONNECTIONS]--;
        PrintException(&e, "ThreadOpenConnections()");
    } catch (...) {
        vnThreadsRunning[THREAD_OPENCONNECTIONS]--;
        PrintException(NULL, "ThreadOpenConnections()");
    }
    printf("ThreadOpenConnections exited\n");
}

void static ProcessOneShot()
{
    string strDest;
    {
        LOCK(cs_vOneShots);
        if (vOneShots.empty())
            return;
        strDest = vOneShots.front();
        vOneShots.pop_front();
    }
    CAddress addr;
    CSemaphoreGrant grant(*semOutbound, true);
    if (grant) {
        if (!OpenNetworkConnection(addr, &grant, strDest.c_str(), true))
            AddOneShot(strDest);
    }
}

void static ThreadStakeMiner(void* parg)
{
    printf("ThreadStakeMiner started\n");
    CWallet* pwallet = (CWallet*)parg;
    try
    {
        vnThreadsRunning[THREAD_STAKE_MINER]++;
        StakeMiner(pwallet);
        vnThreadsRunning[THREAD_STAKE_MINER]--;
    }
    catch (std::exception& e) {
        vnThreadsRunning[THREAD_STAKE_MINER]--;
        PrintException(&e, "ThreadStakeMiner()");
    } catch (...) {
        vnThreadsRunning[THREAD_STAKE_MINER]--;
        PrintException(NULL, "ThreadStakeMiner()");
    }
    printf("ThreadStakeMiner exiting, %d threads remaining\n", vnThreadsRunning[THREAD_STAKE_MINER].load());
}

bool ShouldAddFixedSeeds(size_t nAddrman, int nOutbound, int64_t nSinceStart,
                         int64_t nSinceLastAdd, bool fTestChain)
{
    if (fTestChain || nSinceStart <= FIXED_SEED_WAIT)
        return false;
    return (nAddrman == 0 || nOutbound == 0) && nSinceLastAdd > FIXED_SEED_WAIT;
}

// A fixed seed is added or dialled only on a network the node may reach directly.
bool FixedSeedAllowed(const CNetAddr& addr)
{
    return !fNativeTor && addr.IsRoutable() && !IsLimited(addr);
}

void ThreadOpenConnections2(void* parg)
{
    printf("ThreadOpenConnections started\n");

    // Connect to specific addresses
    if (mapArgs.count("-connect") && mapMultiArgs["-connect"].size() > 0)
    {
        for (int64_t nLoop = 0;; nLoop++)
        {
            ProcessOneShot();
            BOOST_FOREACH(string strAddr, mapMultiArgs["-connect"])
            {
                CAddress addr;
                OpenNetworkConnection(addr, NULL, strAddr.c_str());
                for (int i = 0; i < 10 && i < nLoop; i++)
                {
                    MilliSleep(500);
                    if (fShutdown)
                        return;
                }
            }
            MilliSleep(500);
        }
    }

    // Initiate network connections
    int64_t nStart = GetTime();
    int64_t nLastFixedSeeds = 0;
    while (true)
    {
        ProcessOneShot();

        vnThreadsRunning[THREAD_OPENCONNECTIONS]--;
        MilliSleep(500);
        vnThreadsRunning[THREAD_OPENCONNECTIONS]++;
        if (fShutdown)
            return;


        vnThreadsRunning[THREAD_OPENCONNECTIONS]--;
        CSemaphoreGrant grant(*semOutbound);
        vnThreadsRunning[THREAD_OPENCONNECTIONS]++;
        if (fShutdown)
            return;

        int nOutboundNow = 0;
        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
                if (!pnode->fInbound)
                    nOutboundNow++;
        }

        // Fixed seeds: an empty table, or a table that has produced no outbound peer.
        if (ShouldAddFixedSeeds(addrman.size(), nOutboundNow, GetTime() - nStart,
                                GetTime() - nLastFixedSeeds, fTestNet || fRegTest))
        {
            nLastFixedSeeds = GetTime();
            std::vector<CAddress> vAdd;
            for (unsigned int i = 0; i < ARRAYLEN(pnSeed); i++)
            {
                // It'll only connect to one or two seed nodes because once it connects,
                // it'll get a pile of addresses with newer timestamps.
                // Seed nodes are given a random 'last seen time' of between one and two
                // weeks ago.
                const int64_t nOneWeek = 7*24*60*60;
                struct in_addr ip;
                memcpy(&ip, &pnSeed[i], sizeof(ip));
                CAddress addr(CService(ip, GetDefaultPort()));
                addr.nTime = GetTime()-GetRand(nOneWeek)-nOneWeek;
                if (FixedSeedAllowed(addr))
                    vAdd.push_back(addr);
            }
            if (!vAdd.empty())
            {
                const bool fDial = addrman.size() > 0;
                addrman.Add(vAdd, CNetAddr("127.0.0.1"));
                printf("Adding %u fixed seeds: outbound=%d addrman=%d\n", (unsigned int)vAdd.size(),
                       nOutboundNow, addrman.size());
                // A populated table may not select the seed for a long time: dial one directly.
                if (fDial && OpenNetworkConnection(vAdd[GetRand(vAdd.size())], &grant))
                    continue;
            }
        }

        //
        // Choose an address to connect to based on most recently seen
        //
        CAddress addrConnect;

        // Only connect out to one peer per network group (/16 for IPv4).
        // Do this here so we don't have to critsect vNodes inside mapAddresses critsect.
        int nOutbound = 0;
        set<vector<unsigned char> > setConnected;
        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes) {
                if (!pnode->fInbound) {
                    setConnected.insert(pnode->addr.GetGroup());
                    nOutbound++;
                }
            }
        }

        int64_t nANow = GetAdjustedTime();

        if (IsInitialBlockDownload())
        {
            int nCNSyncSlots = GetArg("-cnsyncslots", 4);
            int nCNConnected = 0;
            {
                LOCK(cs_vNodes);
                for (CNode* pnode : vNodes)
                {
                    if (pnode->fColLateralMaster && !pnode->fInbound)
                        nCNConnected++;
                }
            }

            if (nCNConnected < nCNSyncSlots)
            {
                // Try to connect to a known collateral node for faster sync
                LOCK(cs_collateralnodes);
                for (CCollateralNode& mn : vecCollateralnodes)
                {
                    if (!mn.IsEnabled())
                        continue;
                    if (setConnected.count(mn.addr.GetGroup()))
                        continue;

                    addrConnect = CAddress(mn.addr);
                    if (addrConnect.IsValid())
                    {
                        if (fDebug)
                            printf("CN-assisted sync: connecting to collateral node %s\n", addrConnect.ToString().c_str());
                        OpenNetworkConnection(addrConnect, &grant, NULL, false);
                        break;
                    }
                }
                // If we connected to a CN, continue the outer loop
                if (addrConnect.IsValid())
                    continue;
            }
        }

        // A pass draws at most 100 addresses, or a few per known address when the table is
        // small: with one or two addresses that were all tried recently, every draw is skipped
        // below and 100 selections per pass kept ThreadOpenConnections at a full core.
        const int nMaxTries = std::min(100, std::max(2, 4 * (int)addrman.size()));
        int nTries = 0;
        while (true)
        {
            // use an nUnkBias between 10 (no outgoing connections) and 90 (8 outgoing connections)
            CAddress addr = addrman.Select(10 + min(nOutbound,8)*10);

            // if we selected an invalid address, restart
            if (!addr.IsValid() || setConnected.count(addr.GetGroup()) || IsLocal(addr))
                break;

            // If we didn't find an appropriate destination after trying enough addresses fetched from
            // addrman, stop this loop, and let the outer loop run again (which sleeps, adds seed nodes,
            // recalculates already-connected network ranges, ...) before trying new addrman addresses.
            nTries++;
            if (nTries > nMaxTries)
                break;

            if (IsLimited(addr))
                continue;

            // only consider very recently tried nodes after 30 failed attempts
            if (nANow - addr.nLastTry < 600 && nTries < 30)
                continue;

            // deprioritise well-known service ports
            if (IsBadPort(addr.GetPort()) && nTries < 50)
                continue;

            addrConnect = addr;
            break;
        }

        if (addrConnect.IsValid())
            OpenNetworkConnection(addrConnect, &grant);
    }
}

void ThreadOpenAddedConnections(void* parg)
{
    // Make this thread recognisable as the connection opening thread
    RenameThread("innova-opencon");

    try
    {
        vnThreadsRunning[THREAD_ADDEDCONNECTIONS]++;
        ThreadOpenAddedConnections2(parg);
        vnThreadsRunning[THREAD_ADDEDCONNECTIONS]--;
    }
    catch (std::exception& e) {
        vnThreadsRunning[THREAD_ADDEDCONNECTIONS]--;
        PrintException(&e, "ThreadOpenAddedConnections()");
    } catch (...) {
        vnThreadsRunning[THREAD_ADDEDCONNECTIONS]--;
        PrintException(NULL, "ThreadOpenAddedConnections()");
    }
    printf("ThreadOpenAddedConnections exited\n");
}

void ThreadOpenAddedConnections2(void* parg)
{
    {
        LOCK(cs_vAddedNodes);
        vAddedNodes = mapMultiArgs["-addnode"];
    }

    if (HaveNameProxy()) {
        while(true) {
            list<string> lAddresses(0);
            {
                LOCK(cs_vAddedNodes);
                for (string& strAddNode : vAddedNodes)
                    lAddresses.push_back(strAddNode);
            }
            for (string& strAddNode : lAddresses) {
                CAddress addr;
                CSemaphoreGrant grant(*semOutbound);
                OpenNetworkConnection(addr, &grant, strAddNode.c_str());
                MilliSleep(500);
            }
			if (fShutdown)
                return;
            vnThreadsRunning[THREAD_ADDEDCONNECTIONS]--;
            MilliSleep(120000); // Retry every 2 minutes
			vnThreadsRunning[THREAD_ADDEDCONNECTIONS]++;
            if (fShutdown)
                return;
        }
    }

    for (unsigned int i = 0; true; i++)
    {
        list<string> lAddresses(0);
        {
            LOCK(cs_vAddedNodes);
            for (string& strAddNode : vAddedNodes)
                lAddresses.push_back(strAddNode);
        }

        list<vector<CService> > lservAddressesToAdd(0);
        for (string& strAddNode : lAddresses)
        {
            vector<CService> vservNode(0);
            if(Lookup(strAddNode.c_str(), vservNode, GetDefaultPort(), fNameLookup, 0))
            {
                lservAddressesToAdd.push_back(vservNode);
                {
                    LOCK(cs_setservAddNodeAddresses);
                    for (CService& serv : vservNode)
                        setservAddNodeAddresses.insert(serv);
                }
            }
        }
        // Attempt to connect to each IP for each addnode entry until at least one is successful per addnode entry
        // (keeping in mind that addnode entries can have many IPs if fNameLookup)
        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
                for (list<vector<CService> >::iterator it = lservAddressesToAdd.begin(); it != lservAddressesToAdd.end(); it++)
                    for (CService& addrNode : *(it))
                        if (pnode->addr == addrNode)
                        {
                            it = lservAddressesToAdd.erase(it);
                            it--;
                            break;
                        }
        }
        for (vector<CService>& vserv : lservAddressesToAdd)
        {
            CSemaphoreGrant grant(*semOutbound);
            OpenNetworkConnection(CAddress(vserv[i % vserv.size()]), &grant);
            MilliSleep(500);
			if (fShutdown)
                return;
        }
		vnThreadsRunning[THREAD_ADDEDCONNECTIONS]--;
        MilliSleep(120000); // Retry every 2 minutes
        vnThreadsRunning[THREAD_ADDEDCONNECTIONS]++;
        if (fShutdown)
            return;
    }
}

// if successful, this moves the passed grant to the constructed node
bool OpenNetworkConnection(const CAddress& addrConnect, CSemaphoreGrant *grantOutbound, const char *strDest, bool fOneShot)
{
    //
    // Initiate outbound network connection
    //
    if (fShutdown)
        return false;
    if (!strDest) {
        if (IsLocal(addrConnect) ||
            FindNode((CService) addrConnect) || CNode::IsBanned(addrConnect) ||
            FindNode(addrConnect.ToStringIPPort()))
            return false;
    } else if (FindNode(strDest))
        return false;

    vnThreadsRunning[THREAD_OPENCONNECTIONS]--;
    CNode* pnode = ConnectNode(addrConnect, strDest);
    vnThreadsRunning[THREAD_OPENCONNECTIONS]++;
    if (fShutdown)
        return false;
    if (!pnode)
        return false;
    if (grantOutbound)
        grantOutbound->MoveTo(pnode->grantOutbound);
    pnode->fNetworkNode = true;
    if (fOneShot)
        pnode->fOneShot = true;

    return true;
}

// Open a network connection without one-shot semantics (used by collateralnode auto-connect)
bool OpenNetworkConnectionSimple(const CAddress& addrConnect, const char *strDest)
{
    if (fShutdown)
        return false;
    if (!strDest) {
        if (IsLocal(addrConnect) ||
            FindNode((CService) addrConnect) || CNode::IsBanned(addrConnect) ||
            FindNode(addrConnect.ToStringIPPort()))
            return false;
    } else if (FindNode(strDest))
        return false;

    CNode* pnode = ConnectNode(addrConnect, strDest);
    if (!pnode)
        return false;
    pnode->fNetworkNode = true;
    return true;
}



// for now, use a very simple selection metric: the node from which we received
// most recently
// patch: use pingtime, e.g. 200ms * -1 = -200, so 10ms *-1 = -10 would win.
static int64_t NodeSyncScore(const CNode *pnode) {
    if (pnode->nPingUsecTime > 0)
        return pnode->nPingUsecTime * -1;
    return pnode->nLastRecv;
}

void static StartSync(const vector<CNode*> &vNodes) {
    CNode *pnodeNewSync = NULL;
    int64_t nBestScore = 0;

    // fImporting and fReindex are accessed out of cs_main here, but only
    // as an optimization - they are checked again in SendMessages.
    if (fImporting || fReindex)
        return;

    // Iterate over all nodes
    BOOST_FOREACH(CNode* pnode, vNodes) {
        // check preconditions for allowing a sync
        if (!pnode->fClient && !pnode->fOneShot &&
            !pnode->fDisconnect && pnode->fSuccessfullyConnected &&
            (pnode->nChainHeight > (nBestHeight - 144))) {
            // if ok, compare node's score with the best so far
            int64_t nScore = NodeSyncScore(pnode);
            if (pnodeNewSync == NULL || nScore > nBestScore) {
                pnodeNewSync = pnode;
                nBestScore = nScore;
            }
        }
    }
    // if a new sync candidate was found, start sync!
    if (pnodeNewSync) {
        pnodeNewSync->fStartSync = true;
        {
            LOCK(cs_pnodeSync);
            pnodeSync = pnodeNewSync;
        }
    }
}




void ThreadMessageHandler(void* parg)
{
    // Make this thread recognisable as the message handling thread
    RenameThread("innova-msghand");

    try
    {
        vnThreadsRunning[THREAD_MESSAGEHANDLER]++;
        ThreadMessageHandler2(parg);
        vnThreadsRunning[THREAD_MESSAGEHANDLER]--;
    }
    catch (std::exception& e) {
        vnThreadsRunning[THREAD_MESSAGEHANDLER]--;
        PrintException(&e, "ThreadMessageHandler()");
    } catch (...) {
        vnThreadsRunning[THREAD_MESSAGEHANDLER]--;
        PrintException(NULL, "ThreadMessageHandler()");
    }
    printf("ThreadMessageHandler exited\n");
}

void ThreadMessageHandler2(void* parg)
{
    printf("ThreadMessageHandler started\n");
    SetThreadPriority(THREAD_PRIORITY_BELOW_NORMAL);
    while (!fShutdown)
    {
		bool fHaveSyncNode = false;

        vector<CNode*> vNodesCopy;
        CNode* pnodeSyncCopy = NULL;
        {
            LOCK(cs_pnodeSync);
            pnodeSyncCopy = pnodeSync;
        }
        {
            LOCK(cs_vNodes);
            vNodesCopy = vNodes;
			BOOST_FOREACH(CNode* pnode, vNodesCopy) {
                pnode->AddRef();
                if (pnode == pnodeSyncCopy && pnode->nLastRecv > GetTime() - 5)
                    fHaveSyncNode = true;
            }
        }

		if (!fHaveSyncNode)
            StartSync(vNodesCopy);

        // Before the per-peer loop: everything below holds a peer's cs_vSend.
        if (!vNodesCopy.empty())
            SendMessagesGlobal();

        // Ungated on the peer count: a node that has just lost the peer holding
        // its orphans has no park and no SendMessages pass left to release them.
        PeriodicOrphanPoolSweep();
        MaybeFinishInitialBlockDownload();
        PeriodicHeavierTipRetry();

        bool fSleep = true;

        // Poll the connected nodes for messages
        CNode* pnodeTrickle = NULL;
        if (!vNodesCopy.empty())
            pnodeTrickle = vNodesCopy[GetRand(vNodesCopy.size())];
        BOOST_FOREACH(CNode* pnode, vNodesCopy)
        {
            if (pnode->fDisconnect)
                continue;

            // Receive messages
            {
                TRY_LOCK(pnode->cs_vRecvMsg, lockRecv);
                // Both threads TRY_LOCK cs_vRecvMsg, so a peer can starve (never getting
                // its version dispatched). Count consecutive misses per peer.
                if (!lockRecv)
                {
                    pnode->nRecvDispatchMisses++;
                    BlockProfileNoteDispatchMiss();
                    if (fDebugNet && (pnode->nRecvDispatchMisses % 500) == 0)
                        printf("dispatch: cs_vRecvMsg missed %" PRId64" consecutive times peer=%s "
                               "version=%d queued=%u\n",
                               pnode->nRecvDispatchMisses, pnode->addr.ToString().c_str(),
                               pnode->nVersion, (unsigned int)pnode->vRecvMsg.size());
                }
                if (lockRecv)
                {
                    if (pnode->nRecvDispatchMisses > 0)
                    {
                        if (fDebugNet && pnode->nRecvDispatchMisses >= 50)
                            printf("dispatch: recovered after %" PRId64" misses peer=%s version=%d\n",
                                   pnode->nRecvDispatchMisses, pnode->addr.ToString().c_str(),
                                   pnode->nVersion);
                        pnode->nRecvDispatchMisses = 0;
                    }
                    if (!ProcessMessages(pnode))
                        pnode->CloseSocketDisconnect("process-message-failed");

                    bool fCompleteRecvMsg = !pnode->vRecvMsg.empty() && pnode->vRecvMsg[0].complete();
                    bool fRunnableGetData = !pnode->vRecvGetData.empty() && !pnode->SendBufferFull();
                    if (fCompleteRecvMsg || fRunnableGetData)
                        fSleep = false; // no sleep for the weak
                }
            }

            boost::this_thread::interruption_point();

            if (fShutdown)
                return;

            // Send messages
            {
                TRY_LOCK(pnode->cs_vSend, lockSend);
                if (lockSend)
                    SendMessages(pnode, pnode == pnodeTrickle);
            }
            pnode->PublishRequestState();
            if (fShutdown)
                return;
        }

        {
            LOCK(cs_vNodes);
            BOOST_FOREACH(CNode* pnode, vNodesCopy)
                pnode->Release();
        }

        // Wait until a message completes, for at most 100 ms.
        // Reduce vnThreadsRunning so StopNode has permission to exit while
        // we're waiting, but we must always check fShutdown after doing this.
        vnThreadsRunning[THREAD_MESSAGEHANDLER]--;
        if (fSleep)
        {
            const std::chrono::steady_clock::time_point tWaitStart =
                std::chrono::steady_clock::now();
            {
                std::unique_lock<std::mutex> lock(g_mutexMsgHandlerWake);
                g_condMsgHandlerWake.wait_for(lock, std::chrono::milliseconds(100),
                                              [] { return g_fMsgHandlerWake; });
                g_fMsgHandlerWake = false;
            }
            BlockProfileNoteHandlerWait(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - tWaitStart).count());
        }
        if (fRequestShutdown)
            StartShutdown();
        vnThreadsRunning[THREAD_MESSAGEHANDLER]++;
        if (fShutdown)
            return;
    }
}






bool BindListenPort(const CService &addrBind, string& strError, bool fWhitelisted)
{
    strError = "";
    int nOne = 1;

#ifdef WIN32
    // Initialize Windows Sockets
    WSADATA wsadata;
    int ret = WSAStartup(MAKEWORD(2,2), &wsadata);
    if (ret != NO_ERROR)
    {
        strError = strprintf("Error: TCP/IP socket library failed to start (WSAStartup returned error %d)", ret);
        printf("%s\n", strError.c_str());
        return false;
    }
#endif

    // Create socket for listening for incoming connections
    struct sockaddr_storage sockaddr;
    socklen_t len = sizeof(sockaddr);
    if (!addrBind.GetSockAddr((struct sockaddr*)&sockaddr, &len))
    {
        strError = strprintf("Error: bind address family for %s not supported", addrBind.ToString().c_str());
        printf("%s\n", strError.c_str());
        return false;
    }

    SOCKET hListenSocket = socket(((struct sockaddr*)&sockaddr)->sa_family, SOCK_STREAM, IPPROTO_TCP);
    if (hListenSocket == INVALID_SOCKET)
    {
        strError = strprintf("Error: Couldn't open socket for incoming connections (socket returned error %d)", WSAGetLastError());
        printf("%s\n", strError.c_str());
        return false;
    }
    if (!IsSelectableSocket(hListenSocket))
    {
        strError = "Error: Couldn't create a listenable socket for incoming connections";
        printf("%s\n", strError.c_str());
        return false;
    }

#ifdef SO_NOSIGPIPE
    // Different way of disabling SIGPIPE on BSD
    setsockopt(hListenSocket, SOL_SOCKET, SO_NOSIGPIPE, (void*)&nOne, sizeof(int));
#endif

#ifndef WIN32
    // Allow binding if the port is still in TIME_WAIT state after
    // the program was closed and restarted.  Not an issue on windows.
    setsockopt(hListenSocket, SOL_SOCKET, SO_REUSEADDR, (void*)&nOne, sizeof(int));
#endif


#ifdef WIN32
    // Set to non-blocking, incoming connections will also inherit this
    if (ioctlsocket(hListenSocket, FIONBIO, (u_long*)&nOne) == SOCKET_ERROR)
#else
    if (fcntl(hListenSocket, F_SETFL, O_NONBLOCK) == SOCKET_ERROR)
#endif
    {
        strError = strprintf("Error: Couldn't set properties on socket for incoming connections (error %d)", WSAGetLastError());
        printf("%s\n", strError.c_str());
        return false;
    }

    // some systems don't have IPV6_V6ONLY but are always v6only; others do have the option
    // and enable it by default or not. Try to enable it, if possible.
    if (addrBind.IsIPv6()) {
#ifdef IPV6_V6ONLY
#ifdef WIN32
        setsockopt(hListenSocket, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&nOne, sizeof(int));
#else
        setsockopt(hListenSocket, IPPROTO_IPV6, IPV6_V6ONLY, (void*)&nOne, sizeof(int));
#endif
#endif
#ifdef WIN32
        int nProtLevel = 10 /* PROTECTION_LEVEL_UNRESTRICTED */;
        int nParameterId = 23 /* IPV6_PROTECTION_LEVEl */;
        // this call is allowed to fail
        setsockopt(hListenSocket, IPPROTO_IPV6, nParameterId, (const char*)&nProtLevel, sizeof(int));
#endif
    }

    if (::bind(hListenSocket, (struct sockaddr*)&sockaddr, len) == SOCKET_ERROR)
    {
        int nErr = WSAGetLastError();
        if (nErr == WSAEADDRINUSE)
            strError = strprintf(_("Unable to bind to %s on this computer. Innova is probably already running."), addrBind.ToString().c_str());
        else
            strError = strprintf(_("Unable to bind to %s on this computer (bind returned error %d, %s)"), addrBind.ToString().c_str(), nErr, strerror(nErr));
        printf("%s\n", strError.c_str());
        return false;
    }
    printf("Bound to %s\n", addrBind.ToString().c_str());

    // Listen for incoming connections
    if (listen(hListenSocket, SOMAXCONN) == SOCKET_ERROR)
    {
        strError = strprintf("Error: Listening for incoming connections failed (listen returned error %d)", WSAGetLastError());
        printf("%s\n", strError.c_str());
        return false;
    }

    vhListenSocket.push_back(ListenSocket(hListenSocket, fWhitelisted));

    if (addrBind.IsRoutable() && fDiscover && !fWhitelisted)
        AddLocal(addrBind, LOCAL_BIND);

    return true;
}


void static Discover()
{
    if (!fDiscover || fNativeTor)
        return;

#ifdef WIN32
    // Get local host IP
    char pszHostName[1000] = "";
    if (gethostname(pszHostName, sizeof(pszHostName)) != SOCKET_ERROR)
    {
        vector<CNetAddr> vaddr;
        if (LookupHost(pszHostName, vaddr))
        {
            BOOST_FOREACH (const CNetAddr &addr, vaddr)
            {
                AddLocal(addr, LOCAL_IF);
            }
        }
    }
#else
    // Get local host ip
    struct ifaddrs* myaddrs;
    if (getifaddrs(&myaddrs) == 0)
    {
        for (struct ifaddrs* ifa = myaddrs; ifa != NULL; ifa = ifa->ifa_next)
        {
            if (ifa->ifa_addr == NULL) continue;
            if ((ifa->ifa_flags & IFF_UP) == 0) continue;
            if (strcmp(ifa->ifa_name, "lo") == 0) continue;
            if (strcmp(ifa->ifa_name, "lo0") == 0) continue;
            if (ifa->ifa_addr->sa_family == AF_INET)
            {
                struct sockaddr_in* s4 = (struct sockaddr_in*)(ifa->ifa_addr);
                CNetAddr addr(s4->sin_addr);
                if (AddLocal(addr, LOCAL_IF))
                    printf("IPv4 %s: %s\n", ifa->ifa_name, addr.ToString().c_str());
            }
            else if (ifa->ifa_addr->sa_family == AF_INET6)
            {
                struct sockaddr_in6* s6 = (struct sockaddr_in6*)(ifa->ifa_addr);
                CNetAddr addr(s6->sin6_addr);
                if (AddLocal(addr, LOCAL_IF))
                    printf("IPv6 %s: %s\n", ifa->ifa_name, addr.ToString().c_str());
            }
        }
        freeifaddrs(myaddrs);
    }
#endif

    // Don't use external IPv4 discovery, when -onlynet="IPv6"
    if (!IsLimited(NET_IPV4))
        NewThread(ThreadGetMyExternalIP, NULL);
}

static char *convert_str(const std::string &s) {
    size_t len = s.size() + 1;
    char *pc = new char[len];
    std::strncpy(pc, s.c_str(), len);
    pc[len - 1] = '\0';
    return pc;
}

#ifdef USE_NATIVETOR
// Start Tor Threads
static void run_tor() {
  if(fNativeTor)
  {
      printf("Tor Onion Thread Started!\n");

      // The vendored tor is stock upstream; the DataDirectory and hidden service are
      // passed on argv instead of patched in.
      const std::string torDataDir = anonymize_tor_data_directory();
      const std::string onionDir = anonymize_service_directory();
      const std::string logDecl = "notice file " + torDataDir + "/tor.log";
      const std::string torrc = torDataDir + "/torrc";
      const std::string socksPort = strprintf("%d", NATIVETOR_SOCKS_PORT);

      // Forward the onion's virtual port to the port innovad actually listens on.
      const std::string hsPort = strprintf("%u 127.0.0.1:%u",
                                           GetListenPort(), GetListenPort());

      std::vector<std::string> args;
      args.push_back("tor");
      args.push_back("--Log");               args.push_back(logDecl);
      args.push_back("--SocksPort");         args.push_back(socksPort);
      args.push_back("--DataDirectory");     args.push_back(torDataDir);
      args.push_back("--HiddenServiceDir");  args.push_back(onionDir);
      args.push_back("--HiddenServicePort"); args.push_back(hsPort);

      // Each mix role gets an onion service of its own, never the node's: a mix endpoint on
      // the P2P onion would tie the coordinator or directory to this node.
      const char* vMixRoles[2] = { "coordinator", "directory" };
      const int vMixPorts[2] = { (int)GetArg("-mixcoordinatorport", 0),
                                 (int)GetArg("-mixdirectoryport", 0) };
      for (int i = 0; i < 2; ++i) {
          if (vMixPorts[i] <= 0 || vMixPorts[i] > 65535)
              continue;
          args.push_back("--HiddenServiceDir");
          args.push_back(GetMixOnionServiceDir(vMixRoles[i]).string());
          args.push_back("--HiddenServicePort");
          args.push_back(strprintf("%d 127.0.0.1:%d", vMixPorts[i], vMixPorts[i]));
      }

      // Bridges are passthrough only; none are hardcoded.
      // find(), not operator[]: this runs on the onion thread and must not insert.
      static const std::vector<std::string> noBridges;
      std::map<std::string, std::vector<std::string> >::const_iterator itBridges =
          mapMultiArgs.find("-torbridge");
      const std::vector<std::string>& bridges =
          (itBridges == mapMultiArgs.end()) ? noBridges : itBridges->second;
      if (!bridges.empty()) {
          struct stat sb;
          std::string clientTransportPlugin;
          if ((stat("obfs4proxy", &sb) == 0 && (sb.st_mode & S_IXUSR)) ||
              !std::system("which obfs4proxy > /dev/null 2>&1")) {
              clientTransportPlugin = "obfs4 exec /usr/bin/obfs4proxy";
          } else if (stat("obfs4proxy.exe", &sb) == 0 && (sb.st_mode & S_IXUSR)) {
              clientTransportPlugin = "obfs4 exec obfs4proxy.exe";
          }
          if (!clientTransportPlugin.empty()) {
              printf("Using OBFS4.\n");
              args.push_back("--ClientTransportPlugin");
              args.push_back(clientTransportPlugin);
          }
          args.push_back("--UseBridges");
          args.push_back("1");
          for (std::vector<std::string>::const_iterator it = bridges.begin();
               it != bridges.end(); ++it) {
              args.push_back("--Bridge");
              args.push_back(*it);
          }
      }

      args.push_back("--ignore-missing-torrc");
      args.push_back("-f");                  args.push_back(torrc);

      // argv points into args, which outlives the call: tor_main blocks.
      std::vector<char*> argv;
      argv.reserve(args.size());
      for (size_t i = 0; i < args.size(); ++i)
          argv.push_back(const_cast<char*>(args[i].c_str()));

      tor_main(static_cast<int>(argv.size()), &argv[0]);
  }
}

void StartTor(void* parg)
{
  if(fNativeTor)
  {
      // Make this thread recognisable as the onion thread
      RenameThread("onion");
      try
      {
        run_tor();
      }
      catch (std::exception& e) {
        PrintException(&e, "StartTor()");
      }
      printf("Onion thread exited.");
  }
}
#endif

bool StartStakeMiner()
{
    return !GetBoolArg("-staking", true) || NewThread(ThreadStakeMiner, pwalletMain);
}

void StartNode(void* parg)
{
    // Make this thread recognisable as the startup thread
    RenameThread("innova-start");
    const bool fRepairOnly = StartupRecoveryActive();

    int64_t nStart = GetTimeMillis();
    // Attempt to find any banned nodes via our banlist.dat
    CBanDB bandb;
    banmap_t banmap;
    if (bandb.Read(banmap)) {
        CNode::SetBanned(banmap); // thread save setter
        CNode::SetBannedSetDirty(false); // no need to write down, just read data
        CNode::SweepBanned(); // sweep out unused entries

        printf("Loaded %zu banned node ips/subnets from banlist.dat %" PRId64"ms\n",
                 banmap.size(), GetTimeMillis() - nStart);
    } else {
        printf("Invalid or missing banlist.dat...recreating\n");
        CNode::SetBannedSetDirty(true);
        DumpBanlist();
    }

    fAddressesInitialized = true;

    if (semOutbound == NULL) {
        // initialize semaphore
        int nMaxOutbound = min((int)GetArg("-maxoutbound", MAX_OUTBOUND_CONNECTIONS),
                               (int)GetArg("-maxconnections", 125));
        semOutbound = new CSemaphore(nMaxOutbound);
    }

    if (pnodeLocalHost == NULL)
        pnodeLocalHost = new CNode(INVALID_SOCKET, CAddress(CService("127.0.0.1", 0), nLocalServices));

    Discover();

    //
    // Start threads
    //

    if(!fNativeTor)
    {
        if (!GetBoolArg("-dnsseed", true))
            printf("DNS seeding disabled\n");
        else
            if (!NewThread(ThreadDNSAddressSeed, NULL))
                printf("Error: NewThread(ThreadDNSAddressSeed) failed\n");
    } else
    {
#ifdef USE_NATIVETOR
        // start the onion seeder
        if (!GetBoolArg("-onionseed", true))
            printf(".onion seeding disabled\n");
        else
            if (!NewThread(ThreadOnionSeed, NULL))
				printf("Error: could not start .onion seeding\n");
#endif
    };

    // Map ports with UPnP
    if (fUseUPnP)
        MapPort();

    // Send and receive from sockets, accept connections
    if (!NewThread(ThreadSocketHandler, NULL))
        printf("Error: NewThread(ThreadSocketHandler) failed\n");

    // Initiate outbound connections from -addnode
    if (!NewThread(ThreadOpenAddedConnections, NULL))
        printf("Error: NewThread(ThreadOpenAddedConnections) failed\n");

    // Initiate outbound connections
    if (!NewThread(ThreadOpenConnections, NULL))
        printf("Error: NewThread(ThreadOpenConnections) failed\n");

    // Process messages
    if (!NewThread(ThreadMessageHandler, NULL))
        printf("Error: NewThread(ThreadMessageHandler) failed\n");

    // Dump network addresses
    if (!NewThread(ThreadDumpAddress, NULL))
        printf("Error; NewThread(ThreadDumpAddress) failed\n");

    // Mine proof-of-stake blocks in the background
    if (!GetBoolArg("-staking", true) || fRepairOnly)
        printf("Staking disabled\n");
    else
        if (!StartStakeMiner())
            printf("Error: NewThread(ThreadStakeMiner) failed\n");

    // Dump network addresses and bans upon bootup
    // DumpData();
}

static const char* const apszThreadName[THREAD_MAX] = {
    "ThreadSocketHandler",
    "ThreadOpenConnections",
    "ThreadMessageHandler",
    "ThreadRPCListener",
    "ThreadMapPort",
    "ThreadDNSAddressSeed",
    "ThreadOpenAddedConnections",
    "ThreadDumpAddresses",
    "ThreadsRPCServer",
    "ThreadStakeMiner",
    "ThreadTorNet",
    "ThreadOnionSeed",
    "ThreadFinalityVoter",
    "ThreadMix",
};

std::string ThreadsStillRunning()
{
    std::string strNames;
    for (int n = 0; n < THREAD_MAX; n++)
    {
        const int nRunning = vnThreadsRunning[n];
        if (nRunning <= 0)
            continue;
        if (!strNames.empty())
            strNames += ", ";
        strNames += nRunning > 1 ? strprintf("%s x%d", apszThreadName[n], nRunning) : apszThreadName[n];
    }
    return strNames;
}

// 20 s for every thread, then 30 s more for handlers that may be inside a block or a request.
static const int64_t STOPNODE_THREAD_WAIT_MS = 20 * 1000;
static const int64_t STOPNODE_HANDLER_WAIT_MS = 30 * 1000;
static const int64_t STOPNODE_RECHECK_WAIT_MS = 5 * 1000;
static bool fNodesLeaked = false;

bool StopNodeThreads()
{
    static bool fWaited = false;
    if (fWaited)
    {
        // Recounted: a thread spawned after the first wait is counted here.
        const int64_t nRecheck = GetTimeMillis();
        while (!ThreadsStillRunning().empty() && GetTimeMillis() - nRecheck < STOPNODE_RECHECK_WAIT_MS)
            MilliSleep(20);
        const std::string strLeft = ThreadsStillRunning();
        if (!strLeft.empty())
            printf("StopNode() : still running: %s\n", strLeft.c_str());
        return strLeft.empty();
    }
    fWaited = true;

    printf("StopNode()\n");
    fShutdown = true;
    // An idle RPC client otherwise holds its handler in a blocking read for the full wait.
    InterruptRPCConnections();
    // Out of its wait now rather than at the 100 ms cap: the wait's mutex is a static, and a
    // handler still inside it when statics are destroyed at exit would touch a dead mutex.
    WakeMessageHandler();
    mempool.AddTransactionsUpdated(1);
    const int64_t nStart = GetTimeMillis();
    if (semOutbound)
        for (int i=0; i<MAX_OUTBOUND_CONNECTIONS; i++)
            semOutbound->post();

    if (fAddressesInitialized) {
        DumpData();
        fAddressesInitialized = false;
    }

    while (!ThreadsStillRunning().empty() && GetTimeMillis() - nStart < STOPNODE_THREAD_WAIT_MS)
        MilliSleep(20);
    // Bounded: an RPC handler checks fShutdown only between requests, so a client that
    // connects and sends nothing holds the thread, and an unbounded wait here kept the
    // datadir lock held. Stragglers are left to the process exit.
    const int64_t nHandlerStart = GetTimeMillis();
    while ((vnThreadsRunning[THREAD_MESSAGEHANDLER] > 0 || vnThreadsRunning[THREAD_RPCHANDLER] > 0) &&
           GetTimeMillis() - nHandlerStart < STOPNODE_HANDLER_WAIT_MS)
        MilliSleep(20);

    const std::string strLeft = ThreadsStillRunning();
    const bool fAllExited = strLeft.empty();
    if (fAllExited)
        printf("StopNode() : all threads exited in %" PRId64" ms\n", GetTimeMillis() - nStart);
    else
        printf("StopNode() : not exited after %" PRId64" ms: %s; exiting without them\n",
               GetTimeMillis() - nStart, strLeft.c_str());
    MilliSleep(50);
    return fAllExited;
}

bool StopNode()
{
    if (!StopNodeThreads())
    {
        // A straggler may still use a peer: peers and sockets are left to the process exit.
        fNodesLeaked = true;
        printf("StopNode() : threads still running; %u peers left allocated\n", (unsigned int)vNodes.size());
        return false;
    }

    // Retire peers here with all threads stopped; ~CNode during static destruction would
    // take locks owned by already-destroyed units.
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
            if (pnode->hSocket != INVALID_SOCKET)
                CloseSocket(pnode->hSocket);
        for (CNode* pnode : vNodes)
            delete pnode;
        vNodes.clear();
    }
    for (CNode* pnode : vNodesDisconnected)
        delete pnode;
    vNodesDisconnected.clear();
    for (ListenSocket& hListenSocket : vhListenSocket)
        if (hListenSocket.socket != INVALID_SOCKET)
            CloseSocket(hListenSocket.socket);
    vhListenSocket.clear();
    if (pnodeLocalHost)
    {
        delete pnodeLocalHost;
        pnodeLocalHost = NULL;
    }

    return true;
}

class CNetCleanup
{
public:
    CNetCleanup()
    {
    }
    ~CNetCleanup()
    {
        if (fNodesLeaked)
            return;
        // Close sockets
        for (CNode* pnode : vNodes)
            if (pnode->hSocket != INVALID_SOCKET)
                CloseSocket(pnode->hSocket);
        for (ListenSocket& hListenSocket : vhListenSocket)
            if (hListenSocket.socket != INVALID_SOCKET)
                if (!CloseSocket(hListenSocket.socket))
                    printf("CloseSocket(hListenSocket) failed with error %d\n", WSAGetLastError());

        // Clean up for helping leak detection
        for (CNode* pnode : vNodes)
            delete pnode;
        for (CNode* pnode : vNodesDisconnected)
            delete pnode;
        vNodes.clear();
        vNodesDisconnected.clear();
        vhListenSocket.clear();
        delete semOutbound;
        semOutbound = NULL;
        delete pnodeLocalHost;
        pnodeLocalHost = NULL;

#ifdef WIN32
        // Shutdown Windows Sockets
        WSACleanup();
#endif
    }
} instance_of_cnetcleanup;

void RelayTransaction(const CTransaction& tx, const uint256& hash)
{
    RelayTransaction(tx, hash, false);
}

void RelayTransaction(const CTransaction& tx, const uint256& hash, bool fForceRelay)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss.reserve(10000);
    ss << tx;
    RelayTransaction(tx, hash, ss, fForceRelay);
}

void RelayTransaction(const CTransaction& tx, const uint256& hash, const CDataStream& ss)
{
    RelayTransaction(tx, hash, ss, false);
}

void RelayTransaction(const CTransaction& tx, const uint256& hash, const CDataStream& ss, bool fForceRelay)
{
    CInv inv(MSG_TX, hash);
    {
        LOCK(cs_mapRelay);
        // Expire old relay messages
        while (!vRelayExpiration.empty() && vRelayExpiration.front().first < GetTime())
        {
            mapRelay.erase(vRelayExpiration.front().second);
            vRelayExpiration.pop_front();
        }

        static const size_t MAX_RELAY_SIZE = 100000;
        if (mapRelay.size() >= MAX_RELAY_SIZE)
        {
            if (!vRelayExpiration.empty())
            {
                mapRelay.erase(vRelayExpiration.front().second);
                vRelayExpiration.pop_front();
            }
        }

        // Save original serialized message so newer versions are preserved
        mapRelay.insert(std::make_pair(inv, ss));
        vRelayExpiration.push_back(std::make_pair(GetTime() + 15 * 60, inv));
    }

    const bool fPrivateOrigin = IsPrivateRelayOrigin(hash);
    if (fPrivateOrigin)
    {
        // Onion peers only, when there are any: the first hop never sees this node's address.
        bool fTor;
        {
            LOCK(cs_mapLocalHost);
            fTor = vfReachable[NET_TOR] && !vfLimited[NET_TOR];
        }
        std::vector<CNode*> vTor;
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
            if (pnode && !pnode->fDisconnect && pnode->hSocket != INVALID_SOCKET &&
                pnode->nVersion != 0 && pnode->fRelayTxes && pnode->addr.IsTor())
                vTor.push_back(pnode);
        if (!vTor.empty())
        {
            const size_t nPick = GetRand(vTor.size());
            vTor[nPick]->PushMessage("tx", tx);
            if (vTor.size() > 1)
                vTor[(nPick + 1) % vTor.size()]->PushMessage("tx", tx);
            if (fDebugNet || GetBoolArg("-debugtxrelay", false))
                printf("TXRELAY onion tx=%s peers=%u\n", hash.ToString().substr(0,10).c_str(),
                       (unsigned)std::min<size_t>(2, vTor.size()));
            return;
        }
        // Tor configured but no onion peer yet: hold rather than fall back to clearnet.
        if (fTor)
        {
            if (fDebugNet || GetBoolArg("-debugtxrelay", false))
                printf("TXRELAY onion-held tx=%s\n", hash.ToString().substr(0,10).c_str());
            return;
        }
    }
    if (fForceRelay)
    {
        if (dandelionState.IsEnabled())
            dandelionState.TransitionToFluff(hash);
        if (fDebugNet || GetBoolArg("-debugtxrelay", false))
            printf("TXRELAY forced-fluff tx=%s\n",
                   hash.ToString().substr(0,10).c_str());
        RelayInventory(inv, true);
        int nDirectPeers = 0;
        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
            {
                if (!pnode || pnode->fDisconnect || pnode->hSocket == INVALID_SOCKET ||
                    pnode->nVersion == 0 || !pnode->fRelayTxes)
                    continue;
                pnode->PushMessage("tx", tx);
                nDirectPeers++;
            }
        }
        if (fDebugNet || GetBoolArg("-debugtxrelay", false))
            printf("TXRELAY forced-direct tx=%s peers=%d\n",
                   hash.ToString().substr(0,10).c_str(), nDirectPeers);
        return;
    }

    bool fShielded = tx.IsShielded() || tx.IsPrivacyVNext();
    // This node's own note vote, and a private-origin tx with no onion peer, stem from the origin.
    const bool fOwnNoteVote = IsOwnNoteVoteOrigin(hash) || fPrivateOrigin;
    if (dandelionState.IsEnabled())
    {
        if (dandelionState.AddTransaction(hash, fShielded, false))
        {
            std::vector<int> vPeerIds;
            {
                LOCK(cs_vNodes);
                for (CNode* pnode : vNodes)
                    vPeerIds.push_back(pnode->GetId());
            }
            dandelionRouter.UpdateEpoch(GetTime(), vPeerIds);

            CDandelionTxState txState;
            if (!dandelionState.GetTxState(hash, txState))
            {
                txState.fShielded = fShielded;
            }
            if (fOwnNoteVote || !dandelionRouter.ShouldFluff(txState))
            {
                int nStemPeerId = dandelionRouter.GetStemPeer(hash);
                if (nStemPeerId >= 0)
                {
                    bool fRelayedStem = false;
                    LOCK(cs_vNodes);
                    for (CNode* pnode : vNodes)
                    {
                        if (pnode->GetId() == nStemPeerId && !pnode->fDisconnect &&
                            pnode->hSocket != INVALID_SOCKET && pnode->fRelayTxes)
                        {
                            pnode->PushInventory(inv);
                            fRelayedStem = true;
                            break;
                        }
                    }
                    if (fRelayedStem)
                    {
                        if (fDebugNet || GetBoolArg("-debugtxrelay", false))
                            printf("TXRELAY dandelion-stem tx=%s peer=%d shielded=%d\n",
                                   hash.ToString().substr(0,10).c_str(), nStemPeerId, fShielded);
                        return; // Stem relay done, do not broadcast to all
                    }
                    if (fDebugNet || GetBoolArg("-debugtxrelay", false))
                        printf("TXRELAY dandelion-fluff-fallback tx=%s reason=stem-peer-unavailable peer=%d\n",
                               hash.ToString().substr(0,10).c_str(), nStemPeerId);
                }
                else if (fDebugNet || GetBoolArg("-debugtxrelay", false))
                {
                    printf("TXRELAY dandelion-fluff-fallback tx=%s reason=no-stem-peer\n",
                           hash.ToString().substr(0,10).c_str());
                }
            }
            dandelionState.TransitionToFluff(hash);
            if (fDebugNet || GetBoolArg("-debugtxrelay", false))
                printf("TXRELAY dandelion-fluff tx=%s shielded=%d\n",
                       hash.ToString().substr(0,10).c_str(), fShielded);
        }
    }

    RelayInventory(inv);
}

void RelayTransactionLockReq(const CTransaction& tx, const uint256& hash, bool relayToAll)
{
    CInv inv(MSG_TXLOCK_REQUEST, tx.GetHash());

    //broadcast the new lock
    LOCK(cs_vNodes);
    BOOST_FOREACH(CNode* pnode, vNodes)
    {
        if(!relayToAll && !pnode->fRelayTxes)
            continue;

        pnode->PushMessage("txlreq", tx);
    }

}

// A legacy registration ends after the protocol version; an attested one appends the key
// image and pool payout address, so older peers still parse every announcement.
void RelayCollaTeralElectionEntry(const CTxIn vin, const CService addr, const std::vector<unsigned char> vchSig, const int64_t nNow, const CPubKey pubkey, const CPubKey pubkey2, const int count, const int current, const int64_t lastUpdated, const int protocolVersion, const uint256 attestationKeyImage, const std::string strPoolPayout)
{
    LOCK(cs_vNodes);
    BOOST_FOREACH(CNode* pnode, vNodes)
    {
        if(!pnode->fRelayTxes) continue;

        if (attestationKeyImage == 0)
            pnode->PushMessage("isee", vin, addr, vchSig, nNow, pubkey, pubkey2, count, current, lastUpdated, protocolVersion);
        else
            pnode->PushMessage("isee", vin, addr, vchSig, nNow, pubkey, pubkey2, count, current, lastUpdated, protocolVersion, attestationKeyImage, strPoolPayout);
    }
}

/*
void RelayCollaTeralElectionEntry(const CTxIn vin, const CService addr, const std::vector<unsigned char> vchSig, const int64 nNow, const CPubKey pubkey, const CPubKey pubkey2, const int count, const int current, const int64 lastUpdated)
{
    LOCK(cs_vNodes);
    BOOST_FOREACH(CNode* pnode, vNodes)
    {
        pnode->PushMessage("isee", vin, addr, vchSig, nNow, pubkey, pubkey2, count, current, lastUpdated);
    }
}
*/

void SendCollaTeralElectionEntry(const CTxIn vin, const CService addr, const std::vector<unsigned char> vchSig, const int64_t nNow, const CPubKey pubkey, const CPubKey pubkey2, const int count, const int current, const int64_t lastUpdated, const int protocolVersion, const uint256 attestationKeyImage, const std::string strPoolPayout)
{
    LOCK(cs_vNodes);
    BOOST_FOREACH(CNode* pnode, vNodes)
    {
        if (attestationKeyImage == 0)
            pnode->PushMessage("isee", vin, addr, vchSig, nNow, pubkey, pubkey2, count, current, lastUpdated, protocolVersion);
        else
            pnode->PushMessage("isee", vin, addr, vchSig, nNow, pubkey, pubkey2, count, current, lastUpdated, protocolVersion, attestationKeyImage, strPoolPayout);
    }
}

void RelayCollaTeralElectionEntryPing(const CTxIn vin, const std::vector<unsigned char> vchSig, const int64_t nNow, const bool stop)
{
    LOCK(cs_vNodes);
    BOOST_FOREACH(CNode* pnode, vNodes)
    {
        if(!pnode->fRelayTxes) continue;

        pnode->PushMessage("iseep", vin, vchSig, nNow, stop);
    }
}

void SendCollaTeralElectionEntryPing(const CTxIn vin, const std::vector<unsigned char> vchSig, const int64_t nNow, const bool stop)
{
    LOCK(cs_vNodes);
    BOOST_FOREACH(CNode* pnode, vNodes)
    {
        pnode->PushMessage("iseep", vin, vchSig, nNow, stop);
    }
}

//
// CBanListDB
//

CBanDB::CBanDB()
{
    pathBanlist = GetDataDir() / "banlist.dat";
}

bool CBanDB::Write(const banmap_t& banSet)
{
    // Generate random temporary filename
    unsigned short randv = 0;
    GetRandBytes((unsigned char*)&randv, sizeof(randv));
    std::string tmpfn = strprintf("banlist.dat.%04x", randv);

    // serialize banlist, checksum data up to that point, then append csum
    CDataStream ssBanlist(SER_DISK, CLIENT_VERSION);
    ssBanlist << FLATDATA(pchMessageStart);
    ssBanlist << banSet;
    uint256 hash = Hash(ssBanlist.begin(), ssBanlist.end());
    ssBanlist << hash;

    // open temp output file, and associate with CAutoFile
    boost::filesystem::path pathTmp = GetDataDir() / tmpfn;
    FILE *file = fopen(pathTmp.string().c_str(), "wb");
    CAutoFile fileout(file, SER_DISK, CLIENT_VERSION);
    if (fileout.IsNull())
        return error("%s: Failed to open file %s", __func__, pathTmp.string());

    // Write and commit header, data
    try {
        fileout << ssBanlist;
    }
    catch (const std::exception& e) {
        return error("%s: Serialize or I/O error - %s", __func__, e.what());
    }
    FileCommit(fileout.Get());
    fileout.fclose();

    // replace existing banlist.dat, if any, with new banlist.dat.XXXX
    if (!RenameOver(pathTmp, pathBanlist))
        return error("%s: Rename-into-place failed", __func__);

    return true;
}

bool CBanDB::Read(banmap_t& banSet)
{
    // open input file, and associate with CAutoFile
    FILE *file = fopen(pathBanlist.string().c_str(), "rb");
    CAutoFile filein(file, SER_DISK, CLIENT_VERSION);
    if (filein.IsNull())
        return error("%s: Failed to open file %s", __func__, pathBanlist.string());

    // use file size to size memory buffer
    uint64_t fileSize = boost::filesystem::file_size(pathBanlist);
    uint64_t dataSize = 0;
    // Don't try to resize to a negative number if file is small
    if (fileSize >= sizeof(uint256))
        dataSize = fileSize - sizeof(uint256);
    vector<unsigned char> vchData;
    vchData.resize(dataSize);
    uint256 hashIn;

    // read data and checksum from file
    try {
        filein.read((char *)&vchData[0], dataSize);
        filein >> hashIn;
    }
    catch (const std::exception& e) {
        return error("%s: Deserialize or I/O error - %s", __func__, e.what());
    }
    filein.fclose();

    CDataStream ssBanlist(vchData, SER_DISK, CLIENT_VERSION);

    // verify stored checksum matches input data
    uint256 hashTmp = Hash(ssBanlist.begin(), ssBanlist.end());
    if (hashIn != hashTmp)
        return error("%s: Checksum mismatch, data corrupted", __func__);

    unsigned char pchMsgTmp[4];
    try {
        // de-serialize file header (network specific magic number) and ..
        ssBanlist >> FLATDATA(pchMsgTmp);

        // ... verify the network matches ours
        if (memcmp(pchMsgTmp, pchMessageStart, sizeof(pchMsgTmp)))
            return error("%s: Invalid network magic number", __func__);

        // de-serialize address data into one CAddrMan object
        ssBanlist >> banSet;
    }
    catch (const std::exception& e) {
        return error("%s: Deserialize or I/O error - %s", __func__, e.what());
    }

    return true;
}

void DumpBanlist()
{
    CNode::SweepBanned(); // clean unused entries (if bantime has expired)

    if (!CNode::BannedSetIsDirty())
        return;

    int64_t nStart = GetTimeMillis();

    CBanDB bandb;
    banmap_t banmap;
    CNode::GetBanned(banmap);
    if (bandb.Write(banmap))
        CNode::SetBannedSetDirty(false);

    printf("Flushed %zu banned node ips/subnets to banlist.dat  %" PRId64"ms\n",
             banmap.size(), GetTimeMillis() - nStart);
}

bool FetchBlockForStaking(const uint256& hashBlock)
{
    {
        LOCK(cs_main);
        if (mapBlockIndex.count(hashBlock))
        {
            CBlockIndex* pindex = mapBlockIndex[hashBlock];
            if (pindex->nFile > 0)
                return true;
        }
    }

    LOCK(cs_vNodes);
    int nRequested = 0;
    const int MAX_PEERS_TO_REQUEST = 3;

    for (CNode* pnode : vNodes)
    {
        if (nRequested >= MAX_PEERS_TO_REQUEST)
            break;

        if (!pnode->fSuccessfullyConnected)
            continue;
        if (pnode->nVersion < MIN_PEER_PROTO_VERSION)
            continue;

        std::vector<CInv> vGetData;
        vGetData.push_back(CInv(MSG_BLOCK, hashBlock));
        pnode->PushMessage("getdata", vGetData);
        nRequested++;

        if (fDebug)
            printf("HybridSPV: Requested block %s from peer %s for staking (%d/%d)\n",
                   hashBlock.ToString().c_str(), pnode->addrName.c_str(),
                   nRequested, MAX_PEERS_TO_REQUEST);
    }

    return nRequested > 0;
}
