// Copyright (c) 2025 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "bootstrap.h"
#include "util.h"
#include "ui_interface.h"
#include "main.h"
#include "version.h"
#include "checkpoints.h"

#include <leveldb/db.h>
#include <set>

#include <curl/curl.h>
#include <boost/filesystem.hpp>
#include <boost/algorithm/string.hpp>
#include <algorithm>
#include <map>
#include <memory>
#include <atomic>
#include <mutex>
#include <thread>
#include <vector>

#ifndef WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "minizip/unzip.h"

#ifdef WIN32
#include "minizip/ioapi.h"
#endif

namespace Bootstrap {

static const std::string LATEST_MANIFEST_URL =
    "https://github.com/INNOVA-FOUNDATION/INNOVA/releases/latest/download/innovabootstrap.sha256";

// path.string() is the ANSI code page on Windows
static FILE* OpenFile(const boost::filesystem::path& path, const char* mode)
{
#ifdef WIN32
    std::wstring wmode(mode, mode + strlen(mode));
    return _wfopen(path.wstring().c_str(), wmode.c_str());
#else
    return fopen(path.string().c_str(), mode);
#endif
}

#ifdef WIN32
static voidpf ZCALLBACK WideOpenFunc(voidpf opaque, const void* filename, int mode)
{
    (void)opaque;
    if (!filename || (mode & ZLIB_FILEFUNC_MODE_READWRITEFILTER) != ZLIB_FILEFUNC_MODE_READ)
        return NULL;
    return _wfopen((const wchar_t*)filename, L"rb");
}
#endif

static unzFile OpenZip(const boost::filesystem::path& path)
{
#ifdef WIN32
    zlib_filefunc64_def ff;
    fill_fopen64_filefunc(&ff);
    ff.zopen64_file = WideOpenFunc;
    std::wstring w = path.wstring();
    return unzOpen2_64(w.c_str(), &ff);
#else
    return unzOpen64(path.string().c_str());
#endif
}

static int64_t FileTell(FILE* f)
{
#ifdef WIN32
    return _ftelli64(f);
#else
    return ftello(f);
#endif
}

static int FileSeek(FILE* f, int64_t nPos)
{
#ifdef WIN32
    return _fseeki64(f, nPos, SEEK_SET);
#else
    return fseeko(f, (off_t)nPos, SEEK_SET);
#endif
}

bool Stopping()
{
    return fShutdown || fRequestShutdown;
}

static int CurlProgressCallback(void* clientp, curl_off_t dltotal, curl_off_t dlnow,
                                 curl_off_t ultotal, curl_off_t ulnow)
{
    return Stopping() ? 1 : 0;
}

static bool PathExists(const char* p)
{
    boost::system::error_code ec;
    return p && *p && boost::filesystem::exists(p, ec);
}

void SetupCurlTls(void* handle)
{
    CURL* curl = static_cast<CURL*>(handle);
#ifdef WIN32
    curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_NATIVE_CA);
#else
    const char* caFile = NULL;
    const char* caPath = NULL;
#if LIBCURL_VERSION_NUM >= 0x075400
    curl_easy_getinfo(curl, CURLINFO_CAINFO, &caFile);
    curl_easy_getinfo(curl, CURLINFO_CAPATH, &caPath);
#endif
    if (!caFile && !caPath) {
        const char* env = getenv(X509_get_default_cert_file_env());
        caFile = env ? env : X509_get_default_cert_file();
        caPath = X509_get_default_cert_dir();
    }
    if (PathExists(caFile) || PathExists(caPath))
        return;
    static const char* const FALLBACK[] = {
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem"
    };
    for (const char* f : FALLBACK) {
        if (PathExists(f)) {
            curl_easy_setopt(curl, CURLOPT_CAINFO, f);
            return;
        }
    }
#endif
}

static const std::vector<std::string> ALLOWED_DOMAINS = {
    "github.com",
    "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
    "release-assets.githubusercontent.com"
};

static void SetHttpsOnly(CURL* curl, bool fAnyScheme)
{
    if (fAnyScheme)
        return;
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#else
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)CURLPROTO_HTTPS);
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, (long)CURLPROTO_HTTPS);
#endif
}

bool IsUrlAllowed(const std::string& url)
{
    if (url.compare(0, 8, "https://") != 0) {
        printf("Bootstrap: SECURITY - URL must use HTTPS: %s\n", url.c_str());
        return false;
    }
    std::string authority = url.substr(8, url.find('/', 8) == std::string::npos ? std::string::npos : url.find('/', 8) - 8);
    if (authority.find_first_of("@?#\\") != std::string::npos) {
        printf("Bootstrap: SECURITY - URL authority not allowed: %s\n", url.c_str());
        return false;
    }
    std::string domain = authority;
    size_t portPos = domain.find(':');
    if (portPos != std::string::npos) {
        std::string port = domain.substr(portPos + 1);
        domain = domain.substr(0, portPos);
        if (port.empty() || port.size() > 5 || !std::all_of(port.begin(), port.end(), [](char c) { return isdigit((unsigned char)c); })) {
            printf("Bootstrap: SECURITY - Bad port in URL: %s\n", url.c_str());
            return false;
        }
    }
    std::transform(domain.begin(), domain.end(), domain.begin(), ::tolower);
    if (domain.empty() || !std::all_of(domain.begin(), domain.end(), [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-'; })) {
        printf("Bootstrap: SECURITY - Bad host in URL: %s\n", url.c_str());
        return false;
    }

    for (const auto& allowed : ALLOWED_DOMAINS) {
        if (domain == allowed ||
            (domain.length() > allowed.length() &&
             domain.compare(domain.length() - allowed.length() - 1, allowed.length() + 1, "." + allowed) == 0)) {
            return true;
        }
    }

    printf("Bootstrap: SECURITY - Domain not in allowed list: %s\n", domain.c_str());
    return false;
}

bool IsOfficialReleaseUrl(const std::string& url)
{
    static const std::string PREFIX = "https://github.com/innova-foundation/innova/releases/";
    if (!IsUrlAllowed(url) || url.size() <= PREFIX.size())
        return false;
    if (boost::to_lower_copy(url.substr(0, PREFIX.size())) != PREFIX)
        return false;
    const std::string rest = url.substr(PREFIX.size());
    if (rest.find_first_of("?#%\\") != std::string::npos || rest.find("..") != std::string::npos ||
        rest.find("//") != std::string::npos)
        return false;
    return rest.compare(0, 9, "download/") == 0 || rest.compare(0, 16, "latest/download/") == 0;
}

std::string ParseManifestTip(const std::string& manifest)
{
    std::vector<std::string> vLines;
    boost::split(vLines, manifest, boost::is_any_of("\n"));
    for (std::string line : vLines) {
        boost::trim(line);
        if (line.compare(0, 6, "# tip ") != 0)
            continue;
        std::string hash = line.substr(6);
        boost::trim(hash);
        if (hash.size() != 64 || !IsHex(hash))
            return "";
        return boost::to_lower_copy(hash);
    }
    return "";
}

static bool ReadDiskIndex(leveldb::DB* db, const uint256& hash, CDiskBlockIndex& diskindex)
{
    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey << std::make_pair(std::string("blockindex"), hash);
    std::string strValue;
    if (!db->Get(leveldb::ReadOptions(), leveldb::Slice(&ssKey[0], ssKey.size()), &strValue).ok())
        return false;
    CDataStream ssValue(strValue.data(), strValue.data() + strValue.size(), SER_DISK, CLIENT_VERSION);
    ssValue >> diskindex;
    // The stored header must hash to its key
    CBlock header;
    header.nVersion = diskindex.nVersion;
    header.hashPrevBlock = diskindex.hashPrev;
    header.hashMerkleRoot = diskindex.hashMerkleRoot;
    header.nTime = diskindex.nTime;
    header.nBits = diskindex.nBits;
    header.nNonce = diskindex.nNonce;
    if (header.GetHash() != hash) {
        printf("Bootstrap: staged index entry %s does not hash to its key\n", hash.ToString().c_str());
        return false;
    }
    return true;
}

bool AllowUncheckpointedTip()
{
    return (fTestNet || fRegTest) && GetBoolArg("-bootstrapallowuncheckpointed", false);
}

bool CheckStagedChain(const boost::filesystem::path& txdbDir, const std::map<int, uint256>& checkpoints,
                      const std::string& strTipHash, bool fAnyTip)
{
    if (!strTipHash.empty() && (strTipHash.size() != 64 || !IsHex(strTipHash))) {
        printf("Bootstrap: the manifest tip is malformed\n");
        return false;
    }
    leveldb::Options options;
    options.create_if_missing = false;
    options.max_open_files = 64;
    leveldb::DB* db = nullptr;
    if (!leveldb::DB::Open(options, txdbDir.string(), &db).ok()) {
        printf("Bootstrap: could not open the staged chain\n");
        return false;
    }
    std::unique_ptr<leveldb::DB> hold(db);
    try {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey << std::string("hashBestChain");
        std::string strValue;
        if (!db->Get(leveldb::ReadOptions(), leveldb::Slice(&ssKey[0], ssKey.size()), &strValue).ok())
            return false;
        uint256 hashBest;
        CDataStream ssHash(strValue.data(), strValue.data() + strValue.size(), SER_DISK, CLIENT_VERSION);
        ssHash >> hashBest;
        if (!strTipHash.empty() && hashBest != uint256(strTipHash)) {
            printf("Bootstrap: staged tip %s is not the manifest tip %s\n", hashBest.ToString().c_str(), strTipHash.c_str());
            return false;
        }
        CDiskBlockIndex tip;
        if (!ReadDiskIndex(db, hashBest, tip))
            return false;
        std::map<int, uint256>::const_iterator at = checkpoints.find(tip.nHeight);
        if (!fAnyTip && (at == checkpoints.end() || at->second != hashBest)) {
            printf("Bootstrap: staged tip %s at %d is not a checkpoint\n", hashBest.ToString().c_str(), tip.nHeight);
            return false;
        }
        // The highest checkpoint at or below the tip must be on the tip's ancestry.
        std::map<int, uint256>::const_reverse_iterator top = checkpoints.rbegin();
        while (top != checkpoints.rend() && top->first > tip.nHeight)
            ++top;
        if (top == checkpoints.rend()) {
            printf("Bootstrap: staged tip %d is below every checkpoint\n", tip.nHeight);
            return false;
        }
        uint256 hash = hashBest;
        CDiskBlockIndex cur = tip;
        while (cur.nHeight > top->first) {
            hash = cur.hashPrev;
            const int nHeight = cur.nHeight;
            if (!ReadDiskIndex(db, hash, cur) || cur.nHeight != nHeight - 1) {
                printf("Bootstrap: staged chain is broken below height %d\n", nHeight);
                return false;
            }
        }
        if (hash != top->second) {
            printf("Bootstrap: staged chain fails the checkpoint at %d\n", top->first);
            return false;
        }
        // Lower checkpoints must be indexed at their heights.
        for (std::map<int, uint256>::const_iterator it = checkpoints.begin(); it != checkpoints.end() && it->first <= tip.nHeight; ++it) {
            CDiskBlockIndex di;
            if (!ReadDiskIndex(db, it->second, di) || di.nHeight != it->first) {
                printf("Bootstrap: staged chain lacks the checkpoint at %d\n", it->first);
                return false;
            }
        }
    } catch (const std::exception& e) {
        printf("Bootstrap: could not walk the staged chain: %s\n", e.what());
        return false;
    }
    return true;
}

bool ConfineToDataDir(const boost::filesystem::path& dataDir, const std::string& strDest, boost::filesystem::path& out)
{
    namespace fs = boost::filesystem;
    boost::system::error_code ec;
    if (strDest.empty())
        return false;
    fs::path p(strDest);
    if (!p.is_absolute())
        p = dataDir / p;
    if (fs::is_directory(p, ec))
        p /= "bootstrap.dat";
    const fs::path name = p.filename();
    if (name.empty() || name == "." || name == "..")
        return false;
    const fs::path base = fs::canonical(dataDir, ec);
    if (ec)
        return false;
    const fs::path parent = fs::canonical(p.parent_path(), ec);
    if (ec)
        return false;
    const std::string strBase = base.string(), strParent = parent.string();
    if (strParent != strBase &&
        (strParent.compare(0, strBase.size(), strBase) != 0 ||
         (strParent[strBase.size()] != '/' && strParent[strBase.size()] != '\\')))
        return false;
    out = parent / name;
    // Only a fresh name or an earlier dump may be written; never wallet or chain files.
    fs::file_status st = fs::symlink_status(out, ec);
    if (fs::exists(st) && (!fs::is_regular_file(st) || name.string().compare(0, 9, "bootstrap") != 0))
        return false;
    return true;
}

static std::atomic<bool> fNativeTorReady(false);

void SetNativeTorReady(bool fReady)
{
    fNativeTorReady = fReady;
}

static std::string WithPort(const std::string& addr, unsigned short nDefault)
{
    // host, host:port, [v6] or [v6]:port
    if (!addr.empty() && addr[0] == '[')
        return addr.find("]:") != std::string::npos ? addr : addr + strprintf(":%u", nDefault);
    if (std::count(addr.begin(), addr.end(), ':') == 1)
        return addr;
    if (addr.find(':') != std::string::npos)
        return "[" + addr + "]" + strprintf(":%u", nDefault);
    return addr + strprintf(":%u", nDefault);
}

bool ResolveProxy(const NetSettings& s, std::string& strProxy)
{
    strProxy.clear();
    if (!s.strProxy.empty()) {
        strProxy = std::string(s.nSocks == 4 ? "socks4a://" : "socks5h://") + WithPort(s.strProxy, 9089);
        return true;
    }
    bool fTorOnly = s.fNativeTor;
    if (!s.vOnlyNet.empty()) {
        fTorOnly = true;
        for (std::string n : s.vOnlyNet) {
            boost::to_lower(n);
            if (n == "ipv4" || n == "ipv6")
                fTorOnly = false;
        }
    }
    if (!fTorOnly)
        return true;
    if (!s.strTor.empty() && s.strTor != "0") {
        strProxy = "socks5h://" + WithPort(s.strTor, 9089);
        return true;
    }
    if (s.fNativeTor && s.fTorReady) {
        strProxy = "socks5h://127.0.0.1:9089";
        return true;
    }
    return false;
}

static bool NetProxy(std::string& strProxy)
{
    NetSettings s;
    s.strProxy = GetArg("-proxy", "");
    s.strTor = GetArg("-tor", "");
    s.nSocks = GetArg("-socks", 5);
    s.fNativeTor = GetBoolArg("-nativetor", false);
    s.fTorReady = fNativeTorReady;
    if (mapMultiArgs.count("-onlynet"))
        s.vOnlyNet = mapMultiArgs["-onlynet"];
    if (ResolveProxy(s, strProxy))
        return true;
    printf("Bootstrap: the node is limited to Tor and no proxy is usable, not contacting the release server\n");
    return false;
}

// Common options; NULL when the network settings forbid a direct connection
static CURL* NewHandle(const std::string& url, long nConnectSecs, bool fAnyScheme = false)
{
    std::string strProxy;
    if (!NetProxy(strProxy))
        return NULL;
    CURL* curl = curl_easy_init();
    if (!curl) {
        printf("Bootstrap: Failed to initialize CURL\n");
        return NULL;
    }
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    SetupCurlTls(curl);
    SetHttpsOnly(curl, fAnyScheme);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Innova-Core");
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, nConnectSecs);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    if (!strProxy.empty())
        curl_easy_setopt(curl, CURLOPT_PROXY, strProxy.c_str());
    // Lets shutdown abort a transfer
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, CurlProgressCallback);
    return curl;
}

static std::string ExtractJsonString(const std::string& json, const std::string& key)
{
    std::string searchKey = "\"" + key + "\"";
    size_t keyPos = json.find(searchKey);
    if (keyPos == std::string::npos) return "";

    size_t colonPos = json.find(':', keyPos);
    if (colonPos == std::string::npos) return "";

    size_t startQuote = json.find('"', colonPos);
    if (startQuote == std::string::npos) return "";

    size_t endQuote = startQuote + 1;
    while (endQuote < json.length()) {
        endQuote = json.find('"', endQuote);
        if (endQuote == std::string::npos) return "";

        size_t backslashes = 0;
        size_t pos = endQuote;
        while (pos > startQuote + 1 && json[pos - 1 - backslashes] == '\\') {
            backslashes++;
        }

        if (backslashes % 2 == 1) {
            endQuote++;
            continue;
        }
        break;
    }

    if (endQuote >= json.length()) return "";

    return json.substr(startQuote + 1, endQuote - startQuote - 1);
}

static const size_t MAX_API_RESPONSE_SIZE = 4194304;

static size_t WriteStringCallbackLimited(void* ptr, size_t size, size_t nmemb, void* userdata)
{
    std::string* data = static_cast<std::string*>(userdata);
    size_t totalSize = size * nmemb;

    if (data->size() + totalSize > MAX_API_RESPONSE_SIZE) {
        printf("Bootstrap: SECURITY - API response exceeded size limit\n");
        return 0;
    }

    data->append((char*)ptr, totalSize);
    return totalSize;
}

static FetchHook fetchHook;

void SetFetchHook(FetchHook hook)
{
    fetchHook = hook;
}

static bool FetchString(const std::string& url, std::string& response, bool fGitHubApi, long nTimeoutSecs = 30)
{
    response.clear();
    if (fetchHook)
        return fetchHook(url, response);
    CURL* curl = NewHandle(url, nTimeoutSecs);
    if (!curl)
        return false;
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteStringCallbackLimited);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, nTimeoutSecs);

    struct curl_slist* headers = NULL;
    if (fGitHubApi) {
        headers = curl_slist_append(headers, "Accept: application/vnd.github.v3+json");
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    }

    CURLcode res = curl_easy_perform(curl);

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        printf("Bootstrap: Request failed for %s: %s\n", url.c_str(), curl_easy_strerror(res));
        return false;
    }
    return true;
}

std::vector<std::string> FetchManifestUrls()
{
    std::vector<std::string> vUrls;
    std::string response;
    if (!FetchString(GITHUB_API_RELEASES, response, true)) {
        if (Stopping())
            return vUrls;
        // API is rate limited per IP; the latest-release redirect is not
        printf("Bootstrap: Release list unavailable, trying %s\n", LATEST_MANIFEST_URL.c_str());
        vUrls.push_back(LATEST_MANIFEST_URL);
        return vUrls;
    }

    // Releases come newest first
    const std::string suffix = "/" + BOOTSTRAP_MANIFEST;
    const std::string first = "/" + BOOTSTRAP_FILENAME + ".001";
    size_t pos = 0;
    while ((pos = response.find("\"browser_download_url\"", pos)) != std::string::npos) {
        std::string url = ExtractJsonString(response.substr(pos, 1024), "browser_download_url");
        pos++;
        // A release with parts but no manifest is checked against its API digests
        if (url.size() > first.size() && url.compare(url.size() - first.size(), first.size(), first) == 0)
            url = url.substr(0, url.size() - first.size()) + suffix;
        if (url.size() > suffix.size() && url.compare(url.size() - suffix.size(), suffix.size(), suffix) == 0 &&
            IsOfficialReleaseUrl(url) && std::find(vUrls.begin(), vUrls.end(), url) == vUrls.end()) {
            printf("Bootstrap: Found manifest %s\n", url.c_str());
            vUrls.push_back(url);
        }
    }
    if (vUrls.empty())
        printf("Bootstrap: No release carries %s\n", BOOTSTRAP_MANIFEST.c_str());
    return vUrls;
}

std::string FetchLatestManifestUrl()
{
    std::vector<std::string> vUrls = FetchManifestUrls();
    return vUrls.empty() ? "" : vUrls[0];
}

void RateMeter::Add(int64_t nBytes, int64_t nMillis)
{
    if (!d.empty() && nMillis - d.back().second < 200)
        return;
    d.push_back(std::make_pair(nBytes, nMillis));
    while (d.size() > 2 && nMillis - d[1].second >= 10000)
        d.pop_front();
}

double RateMeter::Rate() const
{
    if (d.size() < 2 || d.back().second - d.front().second < 1000)
        return 0;
    return (double)(d.back().first - d.front().first) * 1000.0 / (double)(d.back().second - d.front().second);
}

std::string FormatEta(int64_t nSecs)
{
    if (nSecs >= 3600)
        return strprintf("%dh%02dm", (int)(nSecs / 3600), (int)(nSecs % 3600 / 60));
    if (nSecs >= 60)
        return strprintf("%dm%02ds", (int)(nSecs / 60), (int)(nSecs % 60));
    return strprintf("%ds", (int)nSecs);
}

std::string RateMeter::Describe(int64_t nNow, int64_t nTotal) const
{
    int nPercent = nTotal > 0 ? (int)std::min<int64_t>(100, std::max<int64_t>(0, nNow * 100 / nTotal)) : 0;
    std::string s = strprintf("%d%% (%d / %d MB", nPercent, (int)(nNow / 1048576), (int)(nTotal / 1048576));
    double r = Rate();
    if (r > 0) {
        s += strprintf(", %.1f MB/s", r / 1048576.0);
        if (nTotal > nNow)
            s += ", " + FormatEta((int64_t)((nTotal - nNow) / r)) + " left";
    }
    return s + ")";
}

static int64_t RemoteSize(const std::string& url)
{
    CURL* curl = NewHandle(url, 30);
    if (!curl)
        return -1;
    curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_off_t nSize = -1;
    if (curl_easy_perform(curl) == CURLE_OK)
        curl_easy_getinfo(curl, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &nSize);
    curl_easy_cleanup(curl);
    return nSize;
}

static std::string FinalHex(EVP_MD_CTX* ctx)
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdLen = 0;
    EVP_DigestFinal_ex(ctx, md, &mdLen);
    return HexStr(md, md + mdLen);
}

typedef std::unique_ptr<EVP_MD_CTX, void (*)(EVP_MD_CTX*)> HashPtr;

static HashPtr NewSha256()
{
    HashPtr p(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    EVP_DigestInit_ex(p.get(), EVP_sha256(), NULL);
    return p;
}

static const int64_t MAX_PART_SIZE = 8LL << 30;
static const int64_t MAX_TOTAL_SIZE = 64LL << 30;

namespace {

struct Span {
    int nPart;
    int64_t nOff;   // in the joined file
    int64_t nLen;
    std::atomic<int64_t> nGot;
};

struct Fetch {
    std::vector<PartSpec> vParts;
    std::vector<int64_t> vOff;
    std::vector<std::unique_ptr<Span> > vSpans;
    boost::filesystem::path file;
    bool fAnyScheme = false;
    bool fWholeOnly = false;
    std::atomic<size_t> nNext{0};
    std::atomic<bool> fFail{false}, fNoRange{false}, fBadSize{false};
    // Fetched ranges of parts not yet verified, so a resume refetches less than a whole part
    FILE* fRanges = nullptr;
    std::mutex csRanges;
};

struct SpanWrite {
    Fetch* f;
    Span* s;
    FILE* fp;
    CURL* curl;
    bool fRanged, fChecked, fNoRange, fOver;
    int64_t nSkip;
};

size_t SpanWriteCallback(void* ptr, size_t size, size_t nmemb, void* userdata)
{
    SpanWrite* w = static_cast<SpanWrite*>(userdata);
    const size_t n = size * nmemb;
    if (!w->fChecked) {
        long nCode = 0;
        curl_easy_getinfo(w->curl, CURLINFO_RESPONSE_CODE, &nCode);
        // A server that ignores Range sends the whole part; file:// reports 0
        if (w->fRanged && nCode != 206 && nCode != 0) {
            w->fNoRange = true;
            return 0;
        }
        w->fChecked = true;
    }
    if (w->nSkip > 0) {
        const size_t nDrop = (size_t)std::min<int64_t>(w->nSkip, n);
        w->nSkip -= nDrop;
        if (nDrop == n)
            return n;
        ptr = static_cast<char*>(ptr) + nDrop;
        const size_t nRest = n - nDrop;
        return SpanWriteCallback(ptr, 1, nRest, userdata) == nRest ? n : 0;
    }
    const int64_t nGot = w->s->nGot.load();
    if (nGot + (int64_t)n > w->s->nLen) {
        w->fOver = true;
        return 0;
    }
    if (fwrite(ptr, 1, n, w->fp) != n)
        return 0;
    w->s->nGot.store(nGot + n);
    return n;
}

int SpanProgressCallback(void* clientp, curl_off_t, curl_off_t, curl_off_t, curl_off_t)
{
    Fetch* f = static_cast<Fetch*>(clientp);
    return (f->fFail || Stopping()) ? 1 : 0;
}

bool FetchSpan(CURL* curl, FILE* fp, Fetch& f, Span& s)
{
    const PartSpec& part = f.vParts[s.nPart];
    const int64_t nPartOff = f.vOff[s.nPart];
    bool fShort = false;
    for (int nTry = 0;; ++nTry) {
        const int64_t nGot = s.nGot;
        if (nGot == s.nLen)
            return true;
        if (FileSeek(fp, s.nOff + nGot) != 0)
            return false;
        const int64_t a = s.nOff - nPartOff + nGot, b = s.nOff - nPartOff + s.nLen - 1;
        // Without range support a retry refetches the whole part and skips what is written
        const bool fRanged = !(a == 0 && b == part.nSize - 1) && !f.fWholeOnly;
        const std::string strRange = strprintf("%lld-%lld", (long long)a, (long long)b);
        SpanWrite w = {&f, &s, fp, curl, fRanged, false, false, false, f.fWholeOnly ? nGot : 0};
        curl_easy_setopt(curl, CURLOPT_URL, part.url.c_str());
        // libcurl 7.81 can leak the path when the final file progress callback aborts.
        // Finish local test spans. Reset the option for network URLs on this reused handle.
        const bool localFixture = f.fAnyScheme && part.url.compare(0, 7, "file://") == 0;
        curl_easy_setopt(curl, CURLOPT_NOPROGRESS, localFixture ? 1L : 0L);
        curl_easy_setopt(curl, CURLOPT_RANGE, fRanged ? strRange.c_str() : NULL);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &w);
        CURLcode res = curl_easy_perform(curl);
        if (w.fNoRange) {
            f.fNoRange = true;
            return false;
        }
        if (w.fOver) {
            printf("Bootstrap: %s is larger than its advertised size\n", part.url.c_str());
            f.fBadSize = true;
            return false;
        }
        if (res == CURLE_OK && s.nGot == s.nLen)
            return true;
        fShort = res == CURLE_OK;
        if (Stopping() || f.fFail || res == CURLE_WRITE_ERROR || res == CURLE_ABORTED_BY_CALLBACK ||
            res == CURLE_FILE_COULDNT_READ_FILE || res == CURLE_UNSUPPORTED_PROTOCOL || res == CURLE_URL_MALFORMAT ||
            res == CURLE_COULDNT_RESOLVE_PROXY) {
            if (!Stopping() && !f.fFail)
                printf("Bootstrap: %s failed: %s\n", part.url.c_str(), curl_easy_strerror(res));
            return false;
        }
        if (res == CURLE_HTTP_RETURNED_ERROR) {
            long nCode = 0;
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &nCode);
            if (nCode < 500 && nCode != 429) {
                printf("Bootstrap: HTTP %ld for %s\n", nCode, part.url.c_str());
                return false;
            }
        }
        if (nTry >= 5) {
            if (fShort)
                f.fBadSize = true;
            printf("Bootstrap: giving up on %s at %lld\n", part.url.c_str(), (long long)(a));
            return false;
        }
        printf("Bootstrap: %s interrupted (%s) at %lld, retry %d\n", part.url.c_str(),
               fShort ? "short response" : curl_easy_strerror(res), (long long)(s.nOff - nPartOff + s.nGot), nTry + 1);
        for (int i = 0; i < 5 * (nTry + 1) && !Stopping() && !f.fFail; ++i)
            MilliSleep(1000);
    }
}

void SpanWorker(Fetch* f)
{
    try {
        FILE* fp = OpenFile(f->file, "r+b");
        CURL* curl = fp ? NewHandle(f->vParts[0].url, 30, f->fAnyScheme) : NULL;
        if (!fp || !curl) {
            if (fp)
                fclose(fp);
            f->fFail = true;
            return;
        }
        // Unbuffered: a byte counted in nGot is already in the file for the hasher
        setvbuf(fp, NULL, _IONBF, 0);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, SpanWriteCallback);
        curl_easy_setopt(curl, CURLOPT_BUFFERSIZE, 512L * 1024);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1024L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 60L);
        curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);
        curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, SpanProgressCallback);
        curl_easy_setopt(curl, CURLOPT_XFERINFODATA, f);
        for (size_t i; !f->fFail && !Stopping() && (i = f->nNext++) < f->vSpans.size();) {
            Span& s = *f->vSpans[i];
            const bool fHad = s.nGot == s.nLen;
            if (!FetchSpan(curl, fp, *f, s)) {
                f->fFail = true;
            } else if (!fHad && f->fRanges && fflush(fp) == 0) {
                std::lock_guard<std::mutex> lock(f->csRanges);
                fprintf(f->fRanges, "%s %lld %lld\n", f->vParts[s.nPart].hash.c_str(), (long long)s.nOff, (long long)s.nLen);
                fflush(f->fRanges);
            }
        }
        curl_easy_cleanup(curl);
        if (fclose(fp) != 0)
            f->fFail = true;
    } catch (const std::exception& e) {
        printf("Bootstrap: download worker: %s\n", e.what());
        f->fFail = true;
    }
}

bool HashRange(FILE* fr, int64_t nOff, int64_t nLen, std::vector<char>& vBuf, EVP_MD_CTX* a, EVP_MD_CTX* b)
{
    if (FileSeek(fr, nOff) != 0)
        return false;
    while (nLen > 0) {
        size_t n = (size_t)std::min<int64_t>(nLen, vBuf.size());
        if (fread(vBuf.data(), 1, n, fr) != n)
            return false;
        EVP_DigestUpdate(a, vBuf.data(), n);
        if (b)
            EVP_DigestUpdate(b, vBuf.data(), n);
        nLen -= n;
    }
    return true;
}

}

static std::vector<bool> ReadPartsState(const boost::filesystem::path& stateFile, const std::vector<PartSpec>& vParts,
                                        const std::vector<int64_t>& vOff);

// The zip is preallocated, so its size says nothing about what was fetched
static int64_t VerifiedBytes(const boost::filesystem::path& stateFile, const std::vector<PartSpec>& vParts)
{
    std::vector<int64_t> vOff;
    int64_t nOff = 0;
    for (const auto& p : vParts)
        nOff += p.nSize;
    boost::system::error_code ec;
    if ((int64_t)boost::filesystem::file_size(stateFile.parent_path() / TEMP_ZIP, ec) != nOff || ec)
        return 0;
    nOff = 0;
    for (const auto& p : vParts) {
        vOff.push_back(nOff);
        nOff += p.nSize;
    }
    std::vector<bool> vHave = ReadPartsState(stateFile, vParts, vOff);
    int64_t n = 0;
    for (size_t i = 0; i < vParts.size(); ++i)
        if (vHave[i])
            n += vParts[i].nSize;
    return n;
}

static boost::filesystem::path RangesFile(const boost::filesystem::path& stateFile)
{
    return stateFile.string() + ".ranges";
}

static std::set<std::string> ReadRangesState(const boost::filesystem::path& stateFile)
{
    std::set<std::string> set;
    FILE* f = OpenFile(RangesFile(stateFile), "rb");
    if (!f)
        return set;
    std::string body;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0 && body.size() < 4194304)
        body.append(buf, n);
    fclose(f);
    std::vector<std::string> vLines;
    boost::split(vLines, body, boost::is_any_of("\n"));
    set.insert(vLines.begin(), vLines.end());
    return set;
}

static std::vector<bool> ReadPartsState(const boost::filesystem::path& stateFile, const std::vector<PartSpec>& vParts,
                                        const std::vector<int64_t>& vOff)
{
    std::vector<bool> vHave(vParts.size(), false);
    FILE* f = OpenFile(stateFile, "rb");
    if (!f)
        return vHave;
    std::string body;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0 && body.size() < 1048576)
        body.append(buf, n);
    fclose(f);
    std::vector<std::string> vLines;
    boost::split(vLines, body, boost::is_any_of("\n"));
    for (size_t i = 0; i < vParts.size(); ++i) {
        const std::string want = strprintf("%s %lld %lld", vParts[i].hash.c_str(), (long long)vOff[i], (long long)vParts[i].nSize);
        vHave[i] = std::find(vLines.begin(), vLines.end(), want) != vLines.end();
    }
    return vHave;
}

DlResult DownloadParts(const std::vector<PartSpec>& vParts, const std::string& strZipHash,
                       const boost::filesystem::path& file, const boost::filesystem::path& stateFile,
                       int nConns, int64_t nChunk, ProgressCallback progressCallback, bool fAnyScheme,
                       bool fWholeOnly)
{
    namespace fs = boost::filesystem;
    boost::system::error_code ec;
    if (vParts.empty())
        return DL_FAIL;
    Fetch f;
    f.vParts = vParts;
    f.file = file;
    f.fAnyScheme = fAnyScheme;
    f.fWholeOnly = fWholeOnly && nChunk == 0;
    int64_t nTotal = 0;
    for (const auto& p : vParts) {
        if (p.nSize <= 0 || p.nSize > MAX_PART_SIZE) {
            printf("Bootstrap: part size %lld out of range\n", (long long)p.nSize);
            return DL_BADHASH;
        }
        f.vOff.push_back(nTotal);
        nTotal += p.nSize;
    }
    if (nTotal > MAX_TOTAL_SIZE)
        return DL_BADHASH;

    std::vector<bool> vHave;
    std::set<std::string> setRanges;
    if ((int64_t)fs::file_size(file, ec) == nTotal && !ec) {
        vHave = ReadPartsState(stateFile, vParts, f.vOff);
        setRanges = ReadRangesState(stateFile);
    } else {
        vHave.assign(vParts.size(), false);
    }

    if (std::find(vHave.begin(), vHave.end(), true) == vHave.end() && setRanges.empty()) {
        fs::remove(stateFile, ec);
        fs::remove(RangesFile(stateFile), ec);
        fs::remove(file, ec);
        FILE* fc = OpenFile(file, "wb");
        if (!fc)
            return DL_FAIL;
        fclose(fc);
        fs::resize_file(file, nTotal, ec);
        if (ec) {
            printf("Bootstrap: could not size %s: %s\n", file.string().c_str(), ec.message().c_str());
            return DL_FAIL;
        }
    }

    FILE* fr = OpenFile(file, "rb");
    if (!fr)
        return DL_FAIL;
    setvbuf(fr, NULL, _IONBF, 0);
    std::vector<char> vBuf(4 << 20);
    HashPtr ctxZip = NewSha256(), ctxPart = NewSha256();

    // Re-hash the parts kept from an earlier run; a leading run also feeds the joined hash
    int64_t nCursor = 0;
    size_t nPart = 0;
    bool fPrefix = true;
    int64_t nHaveBytes = 0;
    for (size_t i = 0; i < vParts.size() && !Stopping(); ++i) {
        if (!vHave[i]) {
            fPrefix = false;
            continue;
        }
        if (!fPrefix) {
            // Verified once below, in the same pass that feeds the joined hash
            nHaveBytes += vParts[i].nSize;
            continue;
        }
        HashPtr ctx = NewSha256();
        bool fOk = HashRange(fr, f.vOff[i], vParts[i].nSize, vBuf, ctx.get(), fPrefix ? ctxZip.get() : NULL) &&
                   FinalHex(ctx.get()) == vParts[i].hash;
        if (!fOk) {
            printf("Bootstrap: kept part %u no longer matches, fetching it again\n", (unsigned)i + 1);
            vHave[i] = false;
            if (fPrefix) {
                fclose(fr);
                fs::remove(stateFile, ec);
                fs::remove(RangesFile(stateFile), ec);
                fs::remove(file, ec);
                return DownloadParts(vParts, strZipHash, file, stateFile, nConns, nChunk, progressCallback, fAnyScheme, fWholeOnly);
            }
            continue;
        }
        nHaveBytes += vParts[i].nSize;
        if (fPrefix) {
            nCursor += vParts[i].nSize;
            nPart = i + 1;
        }
    }
    if (Stopping()) {
        fclose(fr);
        return DL_FAIL;
    }
    if (nHaveBytes > 0)
        printf("Bootstrap: resuming, %lld MB of verified parts kept\n", (long long)(nHaveBytes / 1048576));

    for (size_t i = 0; i < vParts.size(); ++i) {
        int64_t nStep = (nChunk > 0 && !vHave[i]) ? nChunk : vParts[i].nSize;
        for (int64_t o = 0; o < vParts[i].nSize; o += nStep) {
            std::unique_ptr<Span> s(new Span);
            s->nPart = i;
            s->nOff = f.vOff[i] + o;
            s->nLen = std::min(nStep, vParts[i].nSize - o);
            const bool fRange = !vHave[i] &&
                setRanges.count(strprintf("%s %lld %lld", vParts[i].hash.c_str(), (long long)s->nOff, (long long)s->nLen));
            s->nGot = (vHave[i] || fRange) ? s->nLen : 0;
            if (fRange)
                nHaveBytes += s->nLen;
            f.vSpans.push_back(std::move(s));
        }
    }

    FILE* fState = OpenFile(stateFile, "ab");
    if (!fState) {
        fclose(fr);
        return DL_FAIL;
    }
    f.fRanges = OpenFile(RangesFile(stateFile), "ab");
    std::vector<bool> vResumed(vHave);
    for (const auto& s : f.vSpans)
        if (s->nGot == s->nLen)
            vResumed[s->nPart] = true;
    bool fStaleResume = false;

    nConns = std::max(1, std::min(nConns, 16));
    nConns = std::min<int>(nConns, f.vSpans.size());
    printf("Bootstrap: fetching %u parts, %lld MB, over %d connection%s%s\n", (unsigned)vParts.size(),
           (long long)(nTotal / 1048576), nConns, nConns == 1 ? "" : "s",
           nChunk > 0 ? strprintf(" in %lld MB ranges", (long long)(nChunk / 1048576)).c_str() : "");
    const int64_t nStart = GetTimeMillis();
    int64_t nPartStart = nStart;
    std::vector<std::thread> vThreads;
    try {
        for (int t = 0; t < nConns; ++t)
            vThreads.emplace_back(SpanWorker, &f);
    } catch (const std::exception& e) {
        printf("Bootstrap: could not start download threads: %s\n", e.what());
        f.fFail = true;
    }

    // Hash in file order as the contiguous written prefix grows
    DlResult result = DL_OK;
    size_t iSpan = 0;
    while (iSpan < f.vSpans.size() && f.vSpans[iSpan]->nOff + f.vSpans[iSpan]->nLen <= nCursor)
        ++iSpan;
    int64_t nLastReport = 0;
    for (;;) {
        bool fMoved = false;
        while (nCursor < nTotal && result == DL_OK) {
            Span& s = *f.vSpans[iSpan];
            int64_t nAvail = s.nOff + s.nGot.load() - nCursor;
            if (nAvail <= 0)
                break;
            int64_t n = std::min<int64_t>(nAvail, vBuf.size());
            if (!HashRange(fr, nCursor, n, vBuf, ctxZip.get(), ctxPart.get())) {
                result = DL_FAIL;
                break;
            }
            nCursor += n;
            fMoved = true;
            if (nCursor == s.nOff + s.nLen)
                ++iSpan;
            if (nCursor == f.vOff[nPart] + vParts[nPart].nSize) {
                std::string strHash = FinalHex(ctxPart.get());
                ctxPart = NewSha256();
                if (strHash != vParts[nPart].hash) {
                    printf("Bootstrap: Checksum mismatch on part %u\n", (unsigned)nPart + 1);
                    // Data kept from an earlier run is fetched again before the source is blamed
                    fStaleResume = vResumed[nPart];
                    result = DL_BADHASH;
                    break;
                }
                const int64_t nNow = GetTimeMillis();
                printf("Bootstrap: part %u of %u verified (%lld MB, %.1fs)\n", (unsigned)nPart + 1, (unsigned)vParts.size(),
                       (long long)(vParts[nPart].nSize / 1048576), (nNow - nPartStart) / 1000.0);
                nPartStart = nNow;
                if (!vHave[nPart]) {
                    std::string line = strprintf("%s %lld %lld\n", vParts[nPart].hash.c_str(),
                                                 (long long)f.vOff[nPart], (long long)vParts[nPart].nSize);
                    fwrite(line.data(), 1, line.size(), fState);
                    fflush(fState);
                }
                ++nPart;
            }
        }
        if (result != DL_OK)
            f.fFail = true;
        const int64_t nNow = GetTimeMillis();
        if (progressCallback && (nNow - nLastReport >= 250 || nCursor == nTotal)) {
            int64_t nDone = 0;
            for (const auto& s : f.vSpans)
                nDone += s->nGot.load();
            progressCallback(nDone, nTotal);
            nLastReport = nNow;
        }
        if (nCursor == nTotal || result != DL_OK)
            break;
        if (f.fFail || Stopping()) {
            // Drain what the workers finished so their parts are recorded
            bool fRunning = false;
            for (auto& t : vThreads)
                fRunning |= t.joinable();
            for (auto& t : vThreads)
                if (t.joinable())
                    t.join();
            if (fRunning)
                continue;
            break;
        }
        if (!fMoved)
            MilliSleep(20);
    }
    f.fFail = f.fFail || result != DL_OK;
    for (auto& t : vThreads)
        if (t.joinable())
            t.join();
    FileCommit(fState);
    fclose(fState);
    if (f.fRanges)
        fclose(f.fRanges);
    fclose(fr);
    if (fStaleResume) {
        fs::remove(stateFile, ec);
        fs::remove(RangesFile(stateFile), ec);
        fs::remove(file, ec);
        return DownloadParts(vParts, strZipHash, file, stateFile, nConns, nChunk, progressCallback, fAnyScheme, fWholeOnly);
    }

    if (result == DL_OK && nCursor == nTotal) {
        if (!strZipHash.empty() && FinalHex(ctxZip.get()) != strZipHash) {
            printf("Bootstrap: Checksum mismatch on the joined zip\n");
            result = DL_BADHASH;
        } else {
            const int64_t nMillis = std::max<int64_t>(1, GetTimeMillis() - nStart);
            fs::remove(RangesFile(stateFile), ec);
            printf("Bootstrap: fetched %lld MB in %.1fs, %.1f MB/s\n", (long long)((nTotal - nHaveBytes) / 1048576),
                   nMillis / 1000.0, (nTotal - nHaveBytes) / 1048576.0 * 1000.0 / nMillis);
            return DL_OK;
        }
    } else if (result == DL_OK) {
        result = f.fNoRange ? DL_NORANGE : f.fBadSize ? DL_BADHASH : DL_FAIL;
    }
    if (result == DL_BADHASH) {
        fs::remove(stateFile, ec);
        fs::remove(RangesFile(stateFile), ec);
        fs::remove(file, ec);
    }
    return result;
}

static bool IsPathSafe(const boost::filesystem::path& basePath,
                       const boost::filesystem::path& targetPath)
{
    boost::filesystem::path canonicalBase = boost::filesystem::canonical(basePath);
    std::string baseStr = canonicalBase.string();

    boost::filesystem::path current = targetPath;
    boost::filesystem::path suffix;

    while (!current.empty() && !boost::filesystem::exists(current)) {
        suffix = current.filename() / suffix;
        current = current.parent_path();
    }

    if (current.empty()) {
        boost::filesystem::path absTarget = boost::filesystem::absolute(targetPath);
        std::string targetStr = absTarget.string();

        if (targetStr.find("..") != std::string::npos) {
            return false;
        }
        return targetStr.compare(0, baseStr.length(), baseStr) == 0;
    }

    boost::filesystem::path canonicalAncestor = boost::filesystem::canonical(current);
    boost::filesystem::path canonicalTarget = canonicalAncestor / suffix;
    std::string targetStr = canonicalTarget.string();

    if (targetStr.length() > baseStr.length()) {
        return targetStr.compare(0, baseStr.length(), baseStr) == 0 &&
               (targetStr[baseStr.length()] == '/' || targetStr[baseStr.length()] == '\\');
    }

    return targetStr == baseStr;
}

static std::string SanitizeZipFilename(const std::string& filename)
{
    std::string result;
    result.reserve(filename.length());

    size_t i = 0;
    while (i < filename.length() && (filename[i] == '/' || filename[i] == '\\')) {
        i++;
    }

    bool lastWasSlash = false;
    while (i < filename.length()) {
        char c = filename[i];

        if (c == '\\') c = '/';

        if (c == '.' && i + 1 < filename.length() && filename[i + 1] == '.') {
            i += 2;
            if (i < filename.length() && (filename[i] == '/' || filename[i] == '\\')) {
                i++;
            }
            continue;
        }

        if (c == '/') {
            if (!lastWasSlash && !result.empty()) {
                result += c;
                lastWasSlash = true;
            }
        } else {
            result += c;
            lastWasSlash = false;
        }

        i++;
    }

    return result;
}

struct ZipEntry {
    unz64_file_pos pos;
    boost::filesystem::path outPath;
    std::string name;
    uint64_t nSize;
};

static const uint64_t MAX_ENTRY_SIZE = 10737418240ULL;

static bool ExtractEntry(unzFile zf, const ZipEntry& e, std::vector<char>& vRead, std::vector<char>& vOut)
{
    if (unzGoToFilePos64(zf, &e.pos) != UNZ_OK || unzOpenCurrentFile(zf) != UNZ_OK) {
        printf("Bootstrap: Failed to open file in zip: %s\n", e.name.c_str());
        return false;
    }
    FILE* fout = OpenFile(e.outPath, "wb");
    if (!fout) {
        printf("Bootstrap: Failed to create output file: %s\n", e.outPath.string().c_str());
        unzCloseCurrentFile(zf);
        return false;
    }
    setvbuf(fout, vOut.data(), _IOFBF, vOut.size());

    int len;
    uint64_t nWritten = 0;
#ifdef __linux__
    uint64_t nKicked = 0, nWaited = 0;
#endif
    bool fOk = true;
    while ((len = unzReadCurrentFile(zf, vRead.data(), vRead.size())) > 0) {
        if (Stopping()) {
            fOk = false;
            break;
        }
        nWritten += len;
        // The declared size bounds the inflate, whatever the stream says
        if (nWritten > e.nSize) {
            printf("Bootstrap: Entry larger than declared: %s\n", e.name.c_str());
            fOk = false;
            break;
        }
        if (fwrite(vRead.data(), 1, len, fout) != (size_t)len) {
            printf("Bootstrap: Write error (disk full?): %s\n", e.name.c_str());
            fOk = false;
            break;
        }
#ifdef __linux__
        // Write back as we go so the closing fsync, and a stop, stay short
        if (nWritten - nKicked >= (64u << 20) && fflush(fout) == 0) {
            const int fd = fileno(fout);
            if (nKicked > nWaited)
                sync_file_range(fd, nWaited, nKicked - nWaited,
                                SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER);
            sync_file_range(fd, nKicked, nWritten - nKicked, SYNC_FILE_RANGE_WRITE);
            nWaited = nKicked;
            nKicked = nWritten;
        }
#endif
    }
    // On disk before the old chain is dropped
    if (fOk && !FileCommit(fout)) {
        printf("Bootstrap: Could not sync %s\n", e.name.c_str());
        fOk = false;
    }
    if (fclose(fout) != 0) {
        printf("Bootstrap: Write error (disk full?): %s\n", e.name.c_str());
        fOk = false;
    }
    // UNZ_CRCERROR is only reported here
    int nClose = unzCloseCurrentFile(zf);
    if (fOk && (len < 0 || nClose != UNZ_OK || nWritten != e.nSize)) {
        printf("Bootstrap: Corrupt or unreadable entry in zip: %s\n", e.name.c_str());
        fOk = false;
    }
    if (!fOk) {
        boost::system::error_code ec;
        boost::filesystem::remove(e.outPath, ec);
    }
    return fOk;
}

bool ExtractZip(const boost::filesystem::path& zipPath,
                const boost::filesystem::path& destDir)
{
    unzFile zf = OpenZip(zipPath);
    if (!zf) {
        printf("Bootstrap: Failed to open zip file: %s\n", zipPath.string().c_str());
        return false;
    }

    unz_global_info64 gi;
    if (unzGetGlobalInfo64(zf, &gi) != UNZ_OK) {
        printf("Bootstrap: Failed to read zip info\n");
        unzClose(zf);
        return false;
    }

    if (gi.number_entry > 10000) {
        printf("Bootstrap: Zip contains too many files (%llu), aborting\n", (unsigned long long)gi.number_entry);
        unzClose(zf);
        return false;
    }

    printf("Bootstrap: Extracting %llu files...\n", (unsigned long long)gi.number_entry);

    // Validate every name before writing anything
    std::vector<ZipEntry> vEntries;
    std::set<std::string> setNames;
    char filename[512];
    for (ZPOS64_T i = 0; i < gi.number_entry; i++) {
        if (i > 0 && unzGoToNextFile(zf) != UNZ_OK) {
            printf("Bootstrap: Failed to move to next file in zip\n");
            unzClose(zf);
            return false;
        }
        unz_file_info64 fi;
        if (unzGetCurrentFileInfo64(zf, &fi, filename, sizeof(filename),
                                   NULL, 0, NULL, 0) != UNZ_OK) {
            printf("Bootstrap: Failed to get file info\n");
            unzClose(zf);
            return false;
        }
        // minizip leaves a full buffer unterminated
        if (fi.size_filename >= sizeof(filename)) {
            printf("Bootstrap: Entry name too long in zip\n");
            unzClose(zf);
            return false;
        }

        std::string safeFilename = SanitizeZipFilename(filename);
        if (safeFilename.empty()) {
            printf("Bootstrap: Skipping invalid filename in zip\n");
            continue;
        }

        boost::filesystem::path outPath = destDir / safeFilename;
        std::string strKey = boost::to_lower_copy(safeFilename);
        if (!strKey.empty() && strKey[strKey.size() - 1] == '/')
            strKey.erase(strKey.size() - 1);
        if (!setNames.insert(strKey).second) {
            printf("Bootstrap: Duplicate entry in zip: %s\n", safeFilename.c_str());
            unzClose(zf);
            return false;
        }

        try {
            if (!IsPathSafe(destDir, outPath)) {
                printf("Bootstrap: SECURITY - Blocked path traversal attempt: %s\n", filename);
                unzClose(zf);
                return false;
            }
            if (safeFilename[safeFilename.length() - 1] == '/') {
                boost::filesystem::create_directories(outPath);
                continue;
            }
            boost::filesystem::create_directories(outPath.parent_path());
        } catch (const boost::filesystem::filesystem_error& e) {
            printf("Bootstrap: Path validation error: %s\n", e.what());
            unzClose(zf);
            return false;
        }

        if (fi.uncompressed_size > MAX_ENTRY_SIZE) {
            printf("Bootstrap: File too large in zip: %s (%llu bytes)\n",
                   safeFilename.c_str(), (unsigned long long)fi.uncompressed_size);
            unzClose(zf);
            return false;
        }

        ZipEntry e;
        if (unzGetFilePos64(zf, &e.pos) != UNZ_OK) {
            unzClose(zf);
            return false;
        }
        e.outPath = outPath;
        e.name = safeFilename;
        e.nSize = fi.uncompressed_size;
        vEntries.push_back(e);
    }
    unzClose(zf);

    uint64_t nUnpacked = 0;
    for (const auto& e : vEntries)
        nUnpacked += e.nSize;
    boost::system::error_code ecSpace;
    boost::filesystem::space_info si = boost::filesystem::space(destDir, ecSpace);
    if (!ecSpace && si.available < nUnpacked + 268435456ULL) {
        printf("Bootstrap: Not enough disk space to extract, need %llu MB free\n",
               (unsigned long long)(nUnpacked / 1048576));
        return false;
    }

    // Largest first so the big block files overlap
    std::stable_sort(vEntries.begin(), vEntries.end(),
                     [](const ZipEntry& a, const ZipEntry& b) { return a.nSize > b.nSize; });

    unsigned nThreads = std::max(1u, std::min(8u, std::thread::hardware_concurrency()));
    nThreads = std::min<unsigned>(nThreads, std::max<size_t>(1, vEntries.size()));
    std::atomic<size_t> nNext(0);
    std::atomic<bool> fFailed(false);
    auto worker = [&]() {
        unzFile wz = NULL;
        try {
            wz = OpenZip(zipPath);
            if (!wz) {
                fFailed = true;
                return;
            }
            std::vector<char> vRead(1 << 20), vOut(4 << 20);
            for (size_t i; !fFailed && !Stopping() && (i = nNext++) < vEntries.size();) {
                if (!ExtractEntry(wz, vEntries[i], vRead, vOut))
                    fFailed = true;
            }
        } catch (const std::exception& e) {
            printf("Bootstrap: extract worker: %s\n", e.what());
            fFailed = true;
        }
        if (wz)
            unzClose(wz);
    };
    std::vector<std::thread> vThreads;
    try {
        for (unsigned t = 1; t < nThreads; ++t)
            vThreads.emplace_back(worker);
    } catch (const std::exception& e) {
        printf("Bootstrap: could not start extract threads: %s\n", e.what());
    }
    worker();
    for (auto& t : vThreads)
        t.join();

    if (fFailed || Stopping())
        return false;
    printf("Bootstrap: Extraction complete\n");
    return true;
}

static bool IsBlkName(const std::string& name)
{
    // blkNNNN.dat
    return name.size() == 11 && name.compare(0, 3, "blk") == 0 && name.compare(7, 4, ".dat") == 0 &&
           std::all_of(name.begin() + 3, name.begin() + 7, [](char c) { return isdigit((unsigned char)c); });
}

static void SyncDir(const boost::filesystem::path& dir)
{
#ifndef WIN32
    int fd = open(dir.string().c_str(), O_RDONLY);
    if (fd >= 0) {
        fsync(fd);
        close(fd);
    }
#endif
}

static void SyncTree(const boost::filesystem::path& root)
{
    namespace fs = boost::filesystem;
    boost::system::error_code ec;
    for (fs::recursive_directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
        if (fs::is_directory(it->path(), ec))
            SyncDir(it->path());
    }
    SyncDir(root);
}

static bool WriteJournal(const boost::filesystem::path& dataDir, const std::string& body)
{
    boost::filesystem::path tmp = dataDir / (JOURNAL_FILENAME + ".tmp");
    FILE* f = OpenFile(tmp, "wb");
    if (!f)
        return false;
    bool fOk = fwrite(body.data(), 1, body.size(), f) == body.size();
    FileCommit(f);
    fOk = fclose(f) == 0 && fOk;
    if (fOk)
        fOk = RenameOver(tmp, dataDir / JOURNAL_FILENAME);
    SyncDir(dataDir);
    return fOk;
}

namespace {
struct JournalEntry {
    std::string name;
    bool fPlace;
    int nPrev;   // target existed before the apply: 1, 0, or -1 (unrecorded)
};
}

// False when a moved-aside item could not be put back
static bool UndoEntries(const boost::filesystem::path& stage, const boost::filesystem::path& dataDir,
                        const std::vector<JournalEntry>& vEntries)
{
    namespace fs = boost::filesystem;
    boost::system::error_code ec;
    bool fOk = true;
    for (auto it = vEntries.rbegin(); it != vEntries.rend(); ++it) {
        fs::path target = dataDir / it->name;
        fs::path old = target.string() + ".bootstrap-old";
        if (it->fPlace) {
            // Nothing stood here before, so whatever does is ours
            if (it->nPrev == 0)
                fs::remove_all(target, ec);
            else if (it->nPrev < 0 && !fs::exists(stage / it->name, ec))
                fs::remove_all(target, ec);
        }
        if (fs::exists(old, ec)) {
            fs::remove_all(target, ec);
            ec.clear();
            fs::rename(old, target, ec);
            if (ec) {
                printf("Bootstrap: Could not restore %s: %s\n", target.string().c_str(), ec.message().c_str());
                fOk = false;
            }
        }
    }
    SyncDir(dataDir);
    return fOk;
}

static void DropBackups(const boost::filesystem::path& dataDir, const std::vector<JournalEntry>& vEntries)
{
    boost::system::error_code ec;
    for (const auto& e : vEntries)
        boost::filesystem::remove_all(dataDir / (e.name + ".bootstrap-old"), ec);
    SyncDir(dataDir);
}

bool RecoverJournal(const boost::filesystem::path& dataDir)
{
    namespace fs = boost::filesystem;
    boost::system::error_code ec;
    fs::remove(dataDir / (JOURNAL_FILENAME + ".tmp"), ec);
    FILE* f = OpenFile(dataDir / JOURNAL_FILENAME, "rb");
    if (!f)
        return false;
    std::string body;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        body.append(buf, n);
    fclose(f);

    bool fCommit = false;
    std::vector<JournalEntry> vEntries;
    std::vector<std::string> vLines;
    boost::split(vLines, body, boost::is_any_of("\n"));
    for (const auto& line : vLines) {
        std::vector<std::string> v;
        boost::split(v, line, boost::is_any_of(" "));
        const std::string& op = v[0];
        if ((op == "aside" || op == "place") && v.size() >= 2 && v.size() <= 3) {
            const std::string& arg = v[1];
            if (arg.empty() || arg.find('/') != std::string::npos || arg.find('\\') != std::string::npos ||
                arg == "." || arg == ".." || arg == "wallet.dat")
                continue;
            JournalEntry e = {arg, op == "place", -1};
            if (v.size() == 3)
                e.nPrev = v[2] == "1" ? 1 : 0;
            vEntries.push_back(e);
        } else if (op == "commit") {
            fCommit = true;
        }
    }
    // The recorded stage path may not resolve after a move; the stage is always here
    const fs::path stage = dataDir / "bootstrap_extract";
    if (fCommit) {
        printf("Bootstrap: finishing an interrupted apply\n");
        DropBackups(dataDir, vEntries);
    } else {
        printf("Bootstrap: rolling back an interrupted apply\n");
        if (!UndoEntries(stage, dataDir, vEntries)) {
            printf("Bootstrap: rollback incomplete, keeping %s to retry on the next start\n", JOURNAL_FILENAME.c_str());
            return true;
        }
    }
    fs::remove(dataDir / JOURNAL_FILENAME, ec);
    SyncDir(dataDir);
    return true;
}

// Built from the old chain; stale against the new one
static bool IsDerivedName(const std::string& name)
{
    return name == "spvutxos.dat" || name == "cnannounce.dat" || name == "txleveldb_backup";
}

bool SwapInStaged(const boost::filesystem::path& stage, const boost::filesystem::path& dataDir,
                  const std::string& strFailOn, int nCrashAt)
{
    namespace fs = boost::filesystem;
    boost::system::error_code ec;
    std::vector<fs::path> vItems;
    std::set<std::string> setNames;
    for (fs::directory_iterator it(stage, ec), end; !ec && it != end; it.increment(ec)) {
        std::string name = it->path().filename().string();
        boost::system::error_code ecType;
        bool fChain = (IsBlkName(name) && fs::is_regular_file(it->path(), ecType)) ||
                      (name == "txleveldb" && fs::is_directory(it->path(), ecType));
        if (!fChain) {
            printf("Bootstrap: Skipping archive entry %s, not chain data\n", name.c_str());
            continue;
        }
        vItems.push_back(it->path());
        setNames.insert(it->path().filename().string());
    }
    if (ec) {
        printf("Bootstrap: Could not list %s: %s\n", stage.string().c_str(), ec.message().c_str());
        return false;
    }
    // txleveldb last: IsNeeded() keys on it, so a partial move is retried next start
    std::stable_partition(vItems.begin(), vItems.end(),
        [](const fs::path& p) { return p.filename() != "txleveldb"; });

    // Block files past the bootstrap's last one would not match its index
    std::vector<fs::path> vStale;
    for (fs::directory_iterator it(dataDir, ec), end; !ec && it != end; it.increment(ec)) {
        std::string name = it->path().filename().string();
        if ((IsBlkName(name) && !setNames.count(name)) || IsDerivedName(name))
            vStale.push_back(it->path());
    }
    if (ec) {
        printf("Bootstrap: Could not list %s: %s\n", dataDir.string().c_str(), ec.message().c_str());
        return false;
    }

    std::vector<JournalEntry> vEntries;
    std::string strJournal;
    for (const auto& p : vStale) {
        vEntries.push_back({p.filename().string(), false, 1});
        strJournal += "aside " + p.filename().string() + "\n";
    }
    for (const auto& p : vItems) {
        boost::system::error_code ecExists;
        int nPrev = fs::exists(dataDir / p.filename(), ecExists) ? 1 : 0;
        vEntries.push_back({p.filename().string(), true, nPrev});
        strJournal += strprintf("place %s %d\n", p.filename().string().c_str(), nPrev);
    }

    int nStep = 0;
    auto crash = [&]() { return nCrashAt >= 0 && nStep++ == nCrashAt; };

    if (crash())
        return false;
    if (!WriteJournal(dataDir, strJournal)) {
        printf("Bootstrap: Could not write %s\n", JOURNAL_FILENAME.c_str());
        return false;
    }
    std::vector<JournalEntry> vTouched;
    auto rollback = [&]() {
        if (UndoEntries(stage, dataDir, vTouched))
            fs::remove(dataDir / JOURNAL_FILENAME, ec);
        else
            printf("Bootstrap: rollback incomplete, keeping %s to retry on the next start\n", JOURNAL_FILENAME.c_str());
        SyncDir(dataDir);
    };
    auto aside = [&](const fs::path& target) {
        fs::path backup = target.string() + ".bootstrap-old";
        fs::remove_all(backup, ec);
        if (!fs::exists(target, ec))
            return true;
        fs::rename(target, backup, ec);
        if (ec) {
            printf("Bootstrap: Could not move %s aside: %s\n", target.string().c_str(), ec.message().c_str());
            return false;
        }
        return true;
    };

    size_t iEntry = 0;
    for (const auto& target : vStale) {
        if (crash())
            return false;
        vTouched.push_back(vEntries[iEntry++]);
        if (!aside(target)) {
            rollback();
            return false;
        }
    }
    for (const auto& item : vItems) {
        fs::path target = dataDir / item.filename();
        if (crash())
            return false;
        vTouched.push_back(vEntries[iEntry++]);
        if (!aside(target)) {
            rollback();
            return false;
        }
        if (crash())
            return false;
        if (item.filename().string() == strFailOn) {
            ec = boost::system::errc::make_error_code(boost::system::errc::io_error);
        } else {
            for (int nTry = 0; nTry < 10; ++nTry) {
                fs::rename(item, target, ec);
                if (!ec)
                    break;
                MilliSleep(500);
            }
        }
        if (ec) {
            printf("Bootstrap: Could not move %s into place: %s\n",
                   target.string().c_str(), ec.message().c_str());
            rollback();
            return false;
        }
    }
    SyncDir(dataDir);
    if (crash())
        return false;
    if (!WriteJournal(dataDir, strJournal + "commit\n")) {
        printf("Bootstrap: Could not commit %s\n", JOURNAL_FILENAME.c_str());
        rollback();
        return false;
    }
    if (crash())
        return false;
    DropBackups(dataDir, vEntries);
    if (crash())
        return false;
    fs::remove(dataDir / JOURNAL_FILENAME, ec);
    SyncDir(dataDir);
    if (!vStale.empty())
        printf("Bootstrap: Removed %u block files past the bootstrap\n", (unsigned)vStale.size());
    return true;
}

static bool ReadTxDb(const boost::filesystem::path& dir, int& nHeight, int64_t& nTipTime, int* pnVersion)
{
    nHeight = 0;
    nTipTime = 0;
    if (pnVersion)
        *pnVersion = 0;
    boost::system::error_code ec;
    if (!boost::filesystem::exists(dir / "CURRENT", ec))
        return false;
    leveldb::Options options;
    options.create_if_missing = false;
    options.max_open_files = 64;
    leveldb::DB* db = nullptr;
    leveldb::Status status = leveldb::DB::Open(options, dir.string(), &db);
    if (!status.ok()) {
        printf("Bootstrap: Could not read the chain at %s: %s\n", dir.string().c_str(), status.ToString().c_str());
        return false;
    }
    bool fOk = false;
    try {
        std::string strValue;
        if (pnVersion) {
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            ssKey << std::string("version");
            if (db->Get(leveldb::ReadOptions(), leveldb::Slice(&ssKey[0], ssKey.size()), &strValue).ok()) {
                CDataStream ssValue(strValue.data(), strValue.data() + strValue.size(), SER_DISK, CLIENT_VERSION);
                ssValue >> *pnVersion;
            }
        }
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey << std::string("hashBestChain");
        if (db->Get(leveldb::ReadOptions(), leveldb::Slice(&ssKey[0], ssKey.size()), &strValue).ok()) {
            uint256 hashBest;
            CDataStream ssHash(strValue.data(), strValue.data() + strValue.size(), SER_DISK, CLIENT_VERSION);
            ssHash >> hashBest;
            CDataStream ssIndexKey(SER_DISK, CLIENT_VERSION);
            ssIndexKey << std::make_pair(std::string("blockindex"), hashBest);
            if (db->Get(leveldb::ReadOptions(), leveldb::Slice(&ssIndexKey[0], ssIndexKey.size()), &strValue).ok()) {
                CDataStream ssIndex(strValue.data(), strValue.data() + strValue.size(), SER_DISK, CLIENT_VERSION);
                CDiskBlockIndex diskindex;
                ssIndex >> diskindex;
                nHeight = diskindex.nHeight;
                nTipTime = diskindex.nTime;
                fOk = true;
            }
        }
    } catch (const std::exception& e) {
        printf("Bootstrap: Could not decode the tip at %s: %s\n", dir.string().c_str(), e.what());
        fOk = false;
    }
    delete db;
    return fOk;
}

bool ReadLocalTip(const boost::filesystem::path& dataDir, int& nHeight, int64_t& nTipTime)
{
    return ReadTxDb(dataDir / "txleveldb", nHeight, nTipTime, NULL);
}

bool IsNeeded(const boost::filesystem::path& dataDir)
{
    boost::system::error_code ec;
    bool hasBlkFile = boost::filesystem::exists(dataDir / "blk0001.dat", ec);
    bool hasTxDb = boost::filesystem::exists(dataDir / "txleveldb", ec);
    return !hasBlkFile && !hasTxDb;
}

bool CheckStaged(const boost::filesystem::path& stage, const boost::filesystem::path& dataDir)
{
    int nStaged = 0, nVersion = 0;
    int64_t nTime = 0;
    if (!ReadTxDb(stage / "txleveldb", nStaged, nTime, &nVersion)) {
        printf("Bootstrap: the archive's chain database is unreadable\n");
        return false;
    }
    if (nVersion < DATABASE_VERSION) {
        printf("Bootstrap: the archive's database version %d is below %d\n", nVersion, DATABASE_VERSION);
        return false;
    }
    if (!IsNeeded(dataDir)) {
        int nLocal = 0;
        int64_t nLocalTime = 0;
        ReadLocalTip(dataDir, nLocal, nLocalTime);
        if (nStaged <= nLocal) {
            printf("Bootstrap: the archive's chain (height %d) is not above the local height %d\n", nStaged, nLocal);
            return false;
        }
    }
    printf("Bootstrap: archive chain height %d, database version %d\n", nStaged, nVersion);
    return true;
}

static void WriteRescanMarker(const boost::filesystem::path& dataDir)
{
    FILE* f = OpenFile(dataDir / RESCAN_FILENAME, "wb");
    if (f) {
        FileCommit(f);
        fclose(f);
    }
    SyncDir(dataDir);
}

// Extract to a staging dir so a failed run leaves the datadir untouched
static bool ExtractStaged(const boost::filesystem::path& zipPath,
                          const boost::filesystem::path& dataDir,
                          const std::string& strTipHash)
{
    boost::filesystem::path stage = dataDir / "bootstrap_extract";
    boost::system::error_code ec;
    boost::filesystem::remove_all(stage, ec);
    boost::filesystem::create_directories(stage, ec);
    if (ec) {
        printf("Bootstrap: Could not create %s: %s\n", stage.string().c_str(), ec.message().c_str());
        return false;
    }

    const int64_t nStart = GetTimeMillis();
    bool fOk = ExtractZip(zipPath, stage);
    if (fOk && !boost::filesystem::exists(stage / "txleveldb", ec)) {
        printf("Bootstrap: Archive has no txleveldb\n");
        fOk = false;
    }
    if (fOk) {
        SyncTree(stage);
        printf("Bootstrap: unpacked and synced in %.1fs\n", (GetTimeMillis() - nStart) / 1000.0);
        const bool fAnyTip = AllowUncheckpointedTip();
        fOk = CheckStaged(stage, dataDir) &&
              CheckStagedChain(stage / "txleveldb",
                               fTestNet ? Checkpoints::mapCheckpointsTestnet : Checkpoints::mapCheckpoints,
                               strTipHash, fAnyTip);
    }
    if (fOk && !Stopping()) {
        // Before the swap: a crash after it must still rescan the wallet
        if (!IsNeeded(dataDir))
            WriteRescanMarker(dataDir);
        fOk = SwapInStaged(stage, dataDir);
    } else {
        fOk = false;
    }
    boost::filesystem::remove_all(stage, ec);
    return fOk;
}

void CleanupTempFiles(const boost::filesystem::path& dataDir, bool fKeepDownload)
{
    boost::system::error_code ec;
    if (!fKeepDownload) {
        boost::filesystem::remove(dataDir / TEMP_ZIP, ec);
        boost::filesystem::remove(dataDir / PARTS_STATE, ec);
        boost::filesystem::remove(dataDir / (PARTS_STATE + ".ranges"), ec);
    }
    boost::filesystem::remove(dataDir / "bootstrap_part.tmp", ec);
    boost::filesystem::remove_all(dataDir / "bootstrap_extract", ec);
}

Offer Decide(bool fEmpty, int nLocalHeight, int64_t nTipTime, int nManifestHeight, int64_t nNow)
{
    if (fEmpty)
        return OFFER_EMPTY;
    if (nNow - nTipTime <= STALE_TIP_SECONDS || nManifestHeight < 0)
        return OFFER_NONE;
    if (nLocalHeight >= nManifestHeight - FAR_BEHIND_BLOCKS)
        return OFFER_NONE;
    return OFFER_BEHIND;
}

int ParseManifestHeight(const std::string& manifest)
{
    std::vector<std::string> vLines;
    boost::split(vLines, manifest, boost::is_any_of("\n"));
    for (std::string line : vLines) {
        boost::trim(line);
        if (line.compare(0, 9, "# height ") != 0)
            continue;
        std::string num = line.substr(9);
        boost::trim(num);
        if (num.empty() || num.size() > 9 || !std::all_of(num.begin(), num.end(), [](char c) { return isdigit((unsigned char)c); }))
            return -1;
        return atoi(num.c_str());
    }
    return -1;
}

static bool IsManifestUrl(const std::string& url)
{
    const std::string suffix = "/" + BOOTSTRAP_MANIFEST;
    return url.size() > suffix.size() && url.compare(url.size() - suffix.size(), suffix.size(), suffix) == 0;
}

int FetchManifestHeight(const std::string& url, long nTimeoutSecs)
{
    std::string manifestUrl = url.empty() ? LATEST_MANIFEST_URL : url;
    if (!IsManifestUrl(manifestUrl) || !IsOfficialReleaseUrl(manifestUrl))
        return -1;
    std::string manifest;
    if (!FetchString(manifestUrl, manifest, false, nTimeoutSecs))
        return -1;
    return ParseManifestHeight(manifest);
}

Offer Evaluate(const boost::filesystem::path& dataDir, int64_t nNow, int* pnLocalHeight, int* pnManifestHeight,
               const std::string& url, long nTimeoutSecs)
{
    int nLocal = 0, nManifest = -1;
    int64_t nTipTime = 0;
    bool fEmpty = IsNeeded(dataDir);
    if (!fEmpty)
        ReadLocalTip(dataDir, nLocal, nTipTime);
    // NewHandle refuses when the node is confined to Tor without a usable proxy
    if (!fEmpty && nNow - nTipTime > STALE_TIP_SECONDS)
        nManifest = FetchManifestHeight(url, nTimeoutSecs);
    if (pnLocalHeight)
        *pnLocalHeight = nLocal;
    if (pnManifestHeight)
        *pnManifestHeight = nManifest;
    Offer o = Decide(fEmpty, nLocal, nTipTime, nManifest, nNow);
    printf("Bootstrap: local height %d, tip age %llds, bootstrap height %d -> %s\n", nLocal,
           (long long)(nNow - nTipTime), nManifest, o == OFFER_EMPTY ? "empty" : o == OFFER_BEHIND ? "behind" : "current");
    return o;
}

bool WriteRequest(const boost::filesystem::path& dataDir, const std::string& url)
{
    FILE* f = OpenFile(dataDir / REQUEST_FILENAME, "wb");
    if (!f)
        return false;
    bool fOk = fwrite(url.data(), 1, url.size(), f) == url.size();
    return fclose(f) == 0 && fOk;
}

bool ReadRequest(const boost::filesystem::path& dataDir, std::string& url)
{
    url.clear();
    FILE* f = OpenFile(dataDir / REQUEST_FILENAME, "rb");
    if (!f)
        return false;
    char buf[2048];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    url.assign(buf, n);
    boost::trim(url);
    return true;
}

void ClearRequest(const boost::filesystem::path& dataDir)
{
    boost::system::error_code ec;
    boost::filesystem::remove(dataDir / REQUEST_FILENAME, ec);
}

static bool IsPartName(const std::string& name)
{
    // innovabootstrap.zip.NNN
    if (name.size() != BOOTSTRAP_FILENAME.size() + 4 || name.compare(0, BOOTSTRAP_FILENAME.size(), BOOTSTRAP_FILENAME) != 0)
        return false;
    return name[BOOTSTRAP_FILENAME.size()] == '.' && isdigit((unsigned char)name[name.size() - 3]) &&
           isdigit((unsigned char)name[name.size() - 2]) && isdigit((unsigned char)name[name.size() - 1]);
}

// The joined zip and the extracted copy (about 1.7x the zip) are on disk together
static bool HasSpaceFor(const boost::filesystem::path& dataDir, int64_t nZipSize, int64_t nHave)
{
    const uint64_t nNeed = (uint64_t)nZipSize * 3 + 1073741824ULL - (uint64_t)std::min(nHave, nZipSize);
    boost::system::error_code ec;
    boost::filesystem::space_info si = boost::filesystem::space(dataDir, ec);
    if (!ec && si.available < nNeed) {
        printf("Bootstrap: Not enough disk space, need about %llu MB free\n",
               (unsigned long long)(nNeed / 1048576));
        uiInterface.InitMessage(_("Not enough disk space for the bootstrap."));
        return false;
    }
    return true;
}

bool IsNewerThanLocal(const boost::filesystem::path& dataDir, int nManifestHeight)
{
    if (nManifestHeight < 0 || IsNeeded(dataDir))
        return true;
    int nLocal = 0;
    int64_t nTipTime = 0;
    ReadLocalTip(dataDir, nLocal, nTipTime);
    if (nManifestHeight > nLocal)
        return true;
    printf("Bootstrap: bootstrap height %d is not above the local height %d, keeping the local chain\n",
           nManifestHeight, nLocal);
    return false;
}

static const std::string RELEASES_PREFIX = "https://github.com/innova-foundation/innova/releases/";
static const std::string API_TAGS = "https://api.github.com/repos/innova-foundation/innova/releases/tags/";

static bool IsTagName(const std::string& t)
{
    return !t.empty() && t.size() <= 128 && t.find("..") == std::string::npos &&
           std::all_of(t.begin(), t.end(), [](char c) { return isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_'; });
}

bool ParseManifest(const std::string& manifest, ReleaseChecksums& out)
{
    out = ReleaseChecksums();
    out.strTip = ParseManifestTip(manifest);
    out.nHeight = ParseManifestHeight(manifest);
    std::vector<std::string> vLines;
    boost::split(vLines, manifest, boost::is_any_of("\n"));
    for (std::string line : vLines) {
        boost::trim(line);
        if (line.empty() || line[0] == '#')
            continue;
        size_t sp = line.find(' ');
        if (sp != 64 || !IsHex(line.substr(0, 64))) {
            printf("Bootstrap: Malformed manifest line: %s\n", line.c_str());
            return false;
        }
        std::string name = line.substr(sp);
        boost::trim_left_if(name, boost::is_any_of(" *"));
        std::string hash = boost::to_lower_copy(line.substr(0, 64));
        if (name == BOOTSTRAP_FILENAME && out.strZipHash.empty())
            out.strZipHash = hash;
        else if (IsPartName(name) && !out.mapParts.count(name))
            out.mapParts[name] = hash;
        else {
            printf("Bootstrap: Unexpected file in manifest: %s\n", name.c_str());
            return false;
        }
    }
    return true;
}

bool ParseReleaseDigests(const std::string& json, const std::string& strTag, ReleaseChecksums& out)
{
    out = ReleaseChecksums();
    out.fFromApi = true;
    static const std::string KEY = "\"browser_download_url\"";
    const std::string download = RELEASES_PREFIX + "download/";
    size_t prev = json.find("\"assets\"");
    if (prev == std::string::npos)
        return false;
    std::string tag = strTag;
    size_t pos;
    while ((pos = json.find(KEY, prev + 1)) != std::string::npos) {
        // An asset's fields end with its download URL
        const std::string seg = json.substr(prev, pos - prev);
        prev = pos;
        const std::string url = ExtractJsonString(json.substr(pos, 1024), "browser_download_url");
        if (!IsOfficialReleaseUrl(url) || boost::to_lower_copy(url.substr(0, download.size())) != download)
            continue;
        const std::string rest = url.substr(download.size());
        const size_t slash = rest.find('/');
        if (slash == std::string::npos || rest.find('/', slash + 1) != std::string::npos)
            continue;
        const std::string t = rest.substr(0, slash), name = rest.substr(slash + 1);
        if (name != BOOTSTRAP_FILENAME && !IsPartName(name))
            continue;
        if (!IsTagName(t) || (!tag.empty() && t != tag))
            return false;
        tag = t;
        const size_t d = seg.rfind("\"digest\"");
        const std::string dig = d == std::string::npos ? "" : ExtractJsonString(seg.substr(d), "digest");
        if (dig.size() != 71 || dig.compare(0, 7, "sha256:") != 0 || !IsHex(dig.substr(7))) {
            printf("Bootstrap: release asset %s has no sha256 digest\n", name.c_str());
            return false;
        }
        const std::string hash = boost::to_lower_copy(dig.substr(7));
        if (name == BOOTSTRAP_FILENAME)
            out.strZipHash = hash;
        else if (!out.mapParts.insert(std::make_pair(name, hash)).second)
            return false;
        out.strBase = url.substr(0, url.size() - name.size());
    }
    return !out.mapParts.empty();
}

std::string ReleaseApiUrl(const std::string& manifestUrl, std::string& strTag)
{
    strTag.clear();
    if (!IsManifestUrl(manifestUrl) || !IsOfficialReleaseUrl(manifestUrl))
        return "";
    const std::string rest = manifestUrl.substr(RELEASES_PREFIX.size());
    if (rest == "latest/download/" + BOOTSTRAP_MANIFEST)
        return GITHUB_API_LATEST;
    const size_t n = rest.size() - BOOTSTRAP_MANIFEST.size() - 1;
    if (rest.compare(0, 9, "download/") != 0 || n <= 9)
        return "";
    const std::string t = rest.substr(9, n - 9);
    if (!IsTagName(t))
        return "";
    strTag = t;
    return API_TAGS + t;
}

bool ResolveChecksums(const std::string& manifestUrl, ReleaseChecksums& out)
{
    out = ReleaseChecksums();
    if (!IsManifestUrl(manifestUrl) || !IsOfficialReleaseUrl(manifestUrl)) {
        printf("Bootstrap: %s is not an official release manifest\n", manifestUrl.c_str());
        return false;
    }
    std::string manifest;
    if (FetchString(manifestUrl, manifest, false)) {
        if (!ParseManifest(manifest, out))
            return false;
        out.strBase = manifestUrl.substr(0, manifestUrl.rfind('/') + 1);
        return true;
    }
    if (Stopping())
        return false;
    std::string strTag, json;
    const std::string api = ReleaseApiUrl(manifestUrl, strTag);
    if (api.empty() || !FetchString(api, json, true) || !ParseReleaseDigests(json, strTag, out)) {
        printf("Bootstrap: no %s and no release asset digests, refusing\n", BOOTSTRAP_MANIFEST.c_str());
        out = ReleaseChecksums();
        return false;
    }
    printf("Bootstrap: %s absent, checking against the release asset digests\n", BOOTSTRAP_MANIFEST.c_str());
    return true;
}

bool ApplyManifest(const std::string& manifestUrl,
                   const boost::filesystem::path& dataDir,
                   ProgressCallback progressCallback,
                   bool* pfTryOlder)
{
    // Only a fault in this release's files is worth retrying on an older one
    bool fDummy;
    bool& fTryOlder = pfTryOlder ? *pfTryOlder : fDummy;
    fTryOlder = true;
    if (!IsOfficialReleaseUrl(manifestUrl)) {
        printf("Bootstrap: %s is not an official release asset\n", manifestUrl.c_str());
        return false;
    }

    ReleaseChecksums sums;
    if (!ResolveChecksums(manifestUrl, sums)) {
        fTryOlder = !Stopping();
        return false;
    }
    const std::string strTipHash = sums.strTip;
    const std::string strZipHash = sums.strZipHash;
    const std::map<std::string, std::string>& mapParts = sums.mapParts;

    if (!IsNewerThanLocal(dataDir, sums.nHeight)) {
        fTryOlder = false;
        return false;
    }

    if (mapParts.empty() || (!sums.fFromApi && strZipHash.empty()) || mapParts.size() > 999) {
        printf("Bootstrap: Manifest must list the parts and the joined zip\n");
        return false;
    }
    int nExpected = 1;
    for (const auto& item : mapParts) {
        if (item.first != strprintf("%s.%03d", BOOTSTRAP_FILENAME.c_str(), nExpected++)) {
            printf("Bootstrap: Manifest parts are not numbered 001..%03d\n", (int)mapParts.size());
            return false;
        }
    }

    const std::string base = sums.strBase;
    const boost::filesystem::path tempZip = dataDir / TEMP_ZIP;
    CleanupTempFiles(dataDir, true);

    std::vector<PartSpec> vParts;
    int64_t nTotal = 0;
    for (const auto& item : mapParts) {
        if (Stopping())
            return false;
        PartSpec p;
        p.url = base + item.first;
        p.hash = item.second;
        p.nSize = RemoteSize(p.url);
        if (p.nSize <= 0) {
            printf("Bootstrap: Could not get the size of %s\n", p.url.c_str());
            fTryOlder = false;
            return false;
        }
        nTotal += p.nSize;
        vParts.push_back(p);
    }
    fTryOlder = false;
    if (Stopping() || !HasSpaceFor(dataDir, nTotal, VerifiedBytes(dataDir / PARTS_STATE, vParts)))
        return false;

    uiInterface.InitMessage(_("Downloading blockchain bootstrap..."));
    const int nConns = std::max(1, std::min(16, (int)GetArg("-bootstrapconnections", 4)));
    const int64_t nChunk = std::max<int64_t>(1, std::min<int64_t>(1024, GetArg("-bootstrapchunkmb", 64))) << 20;
    DlResult r = DownloadParts(vParts, strZipHash, tempZip, dataDir / PARTS_STATE,
                               nConns, nConns > 1 ? nChunk : 0, progressCallback);
    if (r == DL_NORANGE && !Stopping()) {
        printf("Bootstrap: the server ignores ranges, continuing over one connection\n");
        r = DownloadParts(vParts, strZipHash, tempZip, dataDir / PARTS_STATE, 1, 0, progressCallback, false, true);
    }
    if (r == DL_BADHASH) {
        fTryOlder = true;
        CleanupTempFiles(dataDir);
        return false;
    }
    if (r != DL_OK) {
        if (Stopping()) {
            printf("Bootstrap: download stopped, verified parts kept\n");
        } else {
            // Not resumed without a new request, so not left in a running datadir
            printf("Bootstrap: download failed\n");
            CleanupTempFiles(dataDir);
        }
        return false;
    }

    uiInterface.InitMessage(_("Extracting blockchain bootstrap..."));
    bool fOk = ExtractStaged(tempZip, dataDir, strTipHash);
    if (fOk || !Stopping())
        CleanupTempFiles(dataDir);
    else
        CleanupTempFiles(dataDir, true);
    if (fOk) {
        uiInterface.InitMessage(_("Bootstrap applied successfully."));
        printf("Bootstrap: Applied successfully to %s\n", dataDir.string().c_str());
    }
    return fOk;
}

static bool DownloadAndApplyImpl(const std::string& url,
                                 const boost::filesystem::path& dataDir,
                                 ProgressCallback progressCallback)
{
    boost::system::error_code ec;
    boost::filesystem::create_directories(dataDir, ec);

    if (!url.empty()) {
        // A plain zip has no checksum to verify against
        if (!IsManifestUrl(url)) {
            printf("Bootstrap: a custom URL must name a manifest ending in /%s\n", BOOTSTRAP_MANIFEST.c_str());
            return false;
        }
        return ApplyManifest(url, dataDir, progressCallback);
    }
    printf("Bootstrap: Looking for the newest release with a bootstrap...\n");
    std::vector<std::string> vUrls = FetchManifestUrls();
    for (const auto& u : vUrls) {
        bool fTryOlder = false;
        if (ApplyManifest(u, dataDir, progressCallback, &fTryOlder))
            return true;
        if (Stopping() || !fTryOlder)
            return false;
    }
    printf("Bootstrap: No release with a usable bootstrap\n");
    return false;
}

bool DownloadAndApply(const std::string& url,
                      const boost::filesystem::path& dataDir,
                      ProgressCallback progressCallback)
{
    try {
        return DownloadAndApplyImpl(url, dataDir, progressCallback);
    } catch (const std::exception& e) {
        printf("Bootstrap: failed: %s\n", e.what());
    }
    return false;
}


std::string ReadReindexState(const boost::filesystem::path& dataDir)
{
    FILE* f = OpenFile(dataDir / REINDEX_DIRNAME / REINDEX_STATE, "rb");
    if (!f)
        return "";
    char buf[32];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    std::string state(buf, n);
    boost::trim(state);
    return state;
}

static bool WriteReindexState(const boost::filesystem::path& dataDir, const std::string& state)
{
    const boost::filesystem::path dir = dataDir / REINDEX_DIRNAME;
    const boost::filesystem::path tmp = dir / (REINDEX_STATE + ".tmp");
    FILE* f = OpenFile(tmp, "wb");
    if (!f)
        return false;
    const std::string body = state + "\n";
    bool fOk = fwrite(body.data(), 1, body.size(), f) == body.size();
    fOk = FileCommit(f) && fOk;
    fOk = fclose(f) == 0 && fOk;
    boost::system::error_code ec;
    if (fOk)
        boost::filesystem::rename(tmp, dir / REINDEX_STATE, ec);
    SyncDir(dir);
    return fOk && !ec;
}

bool StageReindex(const boost::filesystem::path& dataDir, std::string& strError)
{
    namespace fs = boost::filesystem;
    boost::system::error_code ec;
    const fs::path dir = dataDir / REINDEX_DIRNAME;
    std::string state = ReadReindexState(dataDir);
    if (state == "import")
        return true;
    if (state.empty()) {
        fs::create_directories(dir, ec);
        if (ec || !WriteReindexState(dataDir, "stage")) {
            strError = "could not create " + dir.string();
            return false;
        }
        SyncDir(dataDir);
    } else if (state != "stage") {
        strError = "unknown reindex state '" + state + "'";
        return false;
    }
    // Restartable: a file already moved is skipped.
    std::vector<std::string> vNames;
    for (fs::directory_iterator it(dataDir, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        if (IsBlkName(name) && fs::is_regular_file(it->status()))
            vNames.push_back(name);
    }
    if (ec) {
        strError = "could not list " + dataDir.string() + ": " + ec.message();
        return false;
    }
    for (const std::string& name : vNames) {
        if (fs::exists(dir / name)) {
            strError = "both " + name + " and " + (dir / name).string() + " exist";
            return false;
        }
        fs::rename(dataDir / name, dir / name, ec);
        if (ec) {
            strError = "could not move " + name + ": " + ec.message();
            return false;
        }
    }
    SyncDir(dir);
    SyncDir(dataDir);
    for (const char* derived : {"txleveldb", "txleveldb_backup", "innovanamesindex.dat", "spvutxos.dat", "cnannounce.dat"}) {
        fs::remove_all(dataDir / derived, ec);
        if (ec)
            break;
    }
    if (ec) {
        strError = "could not remove the chain database: " + ec.message();
        return false;
    }
    SyncDir(dataDir);
    if (!WriteReindexState(dataDir, "import")) {
        strError = "could not record the reindex state";
        return false;
    }
    return true;
}

std::vector<boost::filesystem::path> ReindexFiles(const boost::filesystem::path& dataDir)
{
    std::vector<boost::filesystem::path> v;
    boost::system::error_code ec;
    for (boost::filesystem::directory_iterator it(dataDir / REINDEX_DIRNAME, ec), end; !ec && it != end; it.increment(ec))
        if (IsBlkName(it->path().filename().string()))
            v.push_back(it->path());
    std::sort(v.begin(), v.end());
    return v;
}

bool FinishReindex(const boost::filesystem::path& dataDir)
{
    boost::system::error_code ec;
    // Durable rescan request first, so a crash below still rescans the wallet.
    WriteRescanMarker(dataDir);
    boost::filesystem::remove_all(dataDir / REINDEX_DIRNAME, ec);
    SyncDir(dataDir);
    return !ec;
}

}
