// Copyright (c) 2019-2026 The Innova Developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "ipfsattach.h"

#include "util.h"
#include "privacy_vnext/rust/include/nyx_pq.h"

#include <openssl/crypto.h>
#include <openssl/sha.h>

#include <boost/algorithm/string.hpp>
#include <boost/filesystem.hpp>
#include <fstream>
#include <vector>

#ifdef USE_IPFS
#include <ipfs/client.h>
#include <ipfs/http/transport-curl.h>
#endif

static const uint8_t ATTACH_VER = 1;
static const size_t ATTACH_TAG = 16;

IpfsAttachRecord::IpfsAttachRecord() : size(0)
{
    memset(key, 0, 32);
    memset(sha256, 0, 32);
}

IpfsAttachRecord::~IpfsAttachRecord()
{
    OPENSSL_cleanse(key, 32);
}

const std::string& IpfsAttachTag()
{
    static const std::string tag("\0NYXFILE\x01", 9);
    return tag;
}

bool IpfsAttachIsRecord(const std::string& text)
{
    return text.compare(0, IpfsAttachTag().size(), IpfsAttachTag()) == 0;
}

static void PutLE(std::string& s, uint64_t v, int n)
{
    for (int i = 0; i < n; ++i)
        s.push_back((char)(v >> (8 * i)));
}

static uint64_t GetLE(const uint8_t* p, int n)
{
    uint64_t v = 0;
    for (int i = n - 1; i >= 0; --i)
        v = (v << 8) | p[i];
    return v;
}

static bool CidOk(const std::string& cid)
{
    if (cid.empty() || cid.size() > IPFS_ATTACH_CID_MAX)
        return false;
    for (size_t i = 0; i < cid.size(); ++i)
        if (!isalnum((unsigned char)cid[i]))
            return false;
    return true;
}

static bool MimeOk(const std::string& m)
{
    if (m.size() > IPFS_ATTACH_MIME_MAX)
        return false;
    for (size_t i = 0; i < m.size(); ++i)
        if (!isalnum((unsigned char)m[i]) && !strchr("/+-.;=_ ", m[i]))
            return false;
    return true;
}

std::string IpfsAttachCleanName(const std::string& name)
{
    std::string base = name;
    const size_t slash = base.find_last_of("/\\");
    if (slash != std::string::npos)
        base = base.substr(slash + 1);
    std::string out;
    for (size_t i = 0; i < base.size() && out.size() < IPFS_ATTACH_NAME_MAX; ++i)
    {
        const unsigned char c = base[i];
        out.push_back(c < 0x20 || c == 0x7f || c == ':' ? '_' : (char)c);
    }
    while (!out.empty() && out[0] == '.')
        out.erase(0, 1);
    return out.empty() ? "file" : out;
}

std::string IpfsAttachEncode(const IpfsAttachRecord& r)
{
    std::string s = IpfsAttachTag();
    s.push_back((char)r.cid.size());
    s += r.cid;
    s.append((const char*)r.key, 32);
    PutLE(s, r.size, 8);
    s.append((const char*)r.sha256, 32);
    s.push_back((char)r.mime.size());
    s += r.mime;
    s.push_back((char)r.name.size());
    s += r.name;
    return s;
}

bool IpfsAttachDecode(const std::string& text, IpfsAttachRecord& r)
{
    if (!IpfsAttachIsRecord(text))
        return false;
    const uint8_t* p = (const uint8_t*)text.data();
    size_t off = IpfsAttachTag().size(), n = text.size();
    if (off + 1 > n)
        return false;
    size_t l = p[off++];
    if (off + l + 32 + 8 + 32 + 1 > n)
        return false;
    r.cid.assign((const char*)p + off, l);
    off += l;
    memcpy(r.key, p + off, 32);
    off += 32;
    r.size = GetLE(p + off, 8);
    off += 8;
    if (r.size > IpfsMaxFileBytes())
        return false;
    memcpy(r.sha256, p + off, 32);
    off += 32;
    l = p[off++];
    if (off + l + 1 > n)
        return false;
    r.mime.assign((const char*)p + off, l);
    off += l;
    l = p[off++];
    if (off + l != n)
        return false;
    r.name.assign((const char*)p + off, l);
    return CidOk(r.cid) && MimeOk(r.mime) && !r.name.empty() && r.name == IpfsAttachCleanName(r.name);
}

static uint64_t Chunks(uint64_t size)
{
    return (size + IPFS_ATTACH_CHUNK - 1) / IPFS_ATTACH_CHUNK;
}

static size_t ManifestLen(const std::string& name, const std::string& mime)
{
    return 1 + 32 + 8 + 1 + mime.size() + 1 + name.size() + ATTACH_TAG;
}

uint64_t IpfsAttachCipherSize(uint64_t size, const std::string& name, const std::string& mime)
{
    const uint64_t fixed = IPFS_ATTACH_HDR + ManifestLen(name, mime);
    const uint64_t tags = ATTACH_TAG * (size / IPFS_ATTACH_CHUNK + 1);
    if (size > UINT64_MAX - fixed - tags)
        return UINT64_MAX;
    return fixed + size + ATTACH_TAG * Chunks(size);
}

static void Header(uint64_t size, uint32_t manLen, uint8_t h[IPFS_ATTACH_HDR])
{
    std::string s("INNF", 4);
    s.push_back((char)ATTACH_VER);
    s.append(3, '\0');
    PutLE(s, IPFS_ATTACH_CHUNK, 4);
    PutLE(s, Chunks(size), 8);
    PutLE(s, size, 8);
    PutLE(s, manLen, 4);
    memcpy(h, s.data(), IPFS_ATTACH_HDR);
}

static void Nonce(char kind, uint64_t i, uint8_t n[12])
{
    memset(n, 0, 12);
    n[0] = (uint8_t)kind;
    for (int b = 0; b < 8; ++b)
        n[4 + b] = (uint8_t)(i >> (8 * b));
}

static std::string Manifest(const IpfsAttachRecord& r)
{
    std::string m(1, (char)ATTACH_VER);
    m.append((const char*)r.sha256, 32);
    PutLE(m, r.size, 8);
    m.push_back((char)r.mime.size());
    m += r.mime;
    m.push_back((char)r.name.size());
    m += r.name;
    return m;
}

static bool HashFile(const std::string& path, uint64_t maxSize, uint64_t& size, uint8_t out[32], std::string& sError)
{
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f)
    {
        sError = "Cannot open " + path;
        return false;
    }
    SHA256_CTX c;
    SHA256_Init(&c);
    std::vector<char> buf(IPFS_ATTACH_CHUNK);
    size = 0;
    while (f)
    {
        f.read(&buf[0], buf.size());
        const std::streamsize got = f.gcount();
        if (got <= 0)
            break;
        size += got;
        if (size > maxSize)
        {
            sError = strprintf("File is larger than the %llu byte limit (-ipfsmaxfile).", (unsigned long long)maxSize);
            return false;
        }
        SHA256_Update(&c, &buf[0], got);
    }
    if (f.bad())
    {
        sError = "Read error on " + path;
        return false;
    }
    SHA256_Final(out, &c);
    return true;
}

bool IpfsAttachEncrypt(const std::string& inPath, const std::string& outPath, const std::string& name,
                       const std::string& mime, uint64_t maxSize, IpfsAttachRecord& r, std::string& sError)
{
    r.name = IpfsAttachCleanName(name);
    r.mime = mime.empty() ? "application/octet-stream" : mime;
    if (!MimeOk(r.mime))
    {
        sError = "Invalid mime type.";
        return false;
    }
    if (!HashFile(inPath, maxSize, r.size, r.sha256, sError))
        return false;
    GetRandBytes(r.key, 32);

    const std::string man = Manifest(r);
    uint8_t h[IPFS_ATTACH_HDR];
    Header(r.size, man.size() + ATTACH_TAG, h);
    std::vector<uint8_t> ct(std::max<size_t>(man.size(), IPFS_ATTACH_CHUNK) + ATTACH_TAG);
    uint8_t n[12];
    Nonce('M', 0xFFFFFFFFFFFFFFFFULL, n);
    if (nyx_aead_seal(r.key, n, h, IPFS_ATTACH_HDR, (const uint8_t*)man.data(), man.size(), &ct[0]) != 0)
    {
        sError = "Encryption failed.";
        return false;
    }
    std::ofstream out(outPath.c_str(), std::ios::binary | std::ios::trunc);
    std::ifstream in(inPath.c_str(), std::ios::binary);
    if (!out || !in)
    {
        sError = "Cannot open the temporary file.";
        return false;
    }
    out.write((const char*)h, IPFS_ATTACH_HDR);
    out.write((const char*)&ct[0], man.size() + ATTACH_TAG);

    SHA256_CTX c;
    SHA256_Init(&c);
    std::vector<uint8_t> buf(IPFS_ATTACH_CHUNK);
    uint64_t done = 0;
    for (uint64_t i = 0; i < Chunks(r.size); ++i)
    {
        const size_t want = (size_t)std::min<uint64_t>(IPFS_ATTACH_CHUNK, r.size - done);
        in.read((char*)&buf[0], want);
        if ((size_t)in.gcount() != want)
            break;
        SHA256_Update(&c, &buf[0], want);
        Nonce('C', i, n);
        if (nyx_aead_seal(r.key, n, h, IPFS_ATTACH_HDR, &buf[0], want, &ct[0]) != 0)
            break;
        out.write((const char*)&ct[0], want + ATTACH_TAG);
        done += want;
    }
    OPENSSL_cleanse(&buf[0], buf.size());
    uint8_t check[32];
    SHA256_Final(check, &c);
    char extra;
    const bool fTail = !in.read(&extra, 1);
    out.close();
    if (done != r.size || !fTail || memcmp(check, r.sha256, 32) != 0 || !out)
    {
        boost::system::error_code ec;
        boost::filesystem::remove(outPath, ec);
        sError = "The file changed while it was being encrypted.";
        return false;
    }
    return true;
}

bool IpfsAttachDecrypt(const std::string& inPath, const std::string& outPath, const IpfsAttachRecord& r,
                       std::string& sError)
{
    sError = "The attachment failed verification (altered, truncated or not the file the sender named).";
    boost::system::error_code ec;
    if (boost::filesystem::file_size(inPath, ec) != IpfsAttachCipherSize(r.size, r.name, r.mime) || ec)
        return false;
    std::ifstream in(inPath.c_str(), std::ios::binary);
    if (!in)
        return false;
    uint8_t h[IPFS_ATTACH_HDR], want[IPFS_ATTACH_HDR];
    const std::string man = Manifest(r);
    Header(r.size, man.size() + ATTACH_TAG, want);
    in.read((char*)h, IPFS_ATTACH_HDR);
    if (!in || memcmp(h, want, IPFS_ATTACH_HDR) != 0)
        return false;
    std::vector<uint8_t> ct(std::max<size_t>(man.size(), IPFS_ATTACH_CHUNK) + ATTACH_TAG), pt(ct.size());
    uint8_t n[12];
    in.read((char*)&ct[0], man.size() + ATTACH_TAG);
    Nonce('M', 0xFFFFFFFFFFFFFFFFULL, n);
    if (!in || nyx_aead_open(r.key, n, h, IPFS_ATTACH_HDR, &ct[0], man.size() + ATTACH_TAG, &pt[0]) != 0
        || memcmp(&pt[0], man.data(), man.size()) != 0)
        return false;

    const std::string part = outPath + ".part";
    std::ofstream out(part.c_str(), std::ios::binary | std::ios::trunc);
    if (!out)
    {
        sError = "Cannot write " + part;
        return false;
    }
    SHA256_CTX c;
    SHA256_Init(&c);
    uint64_t done = 0;
    bool fOk = true;
    for (uint64_t i = 0; i < Chunks(r.size) && fOk; ++i)
    {
        const size_t len = (size_t)std::min<uint64_t>(IPFS_ATTACH_CHUNK, r.size - done);
        in.read((char*)&ct[0], len + ATTACH_TAG);
        Nonce('C', i, n);
        fOk = in && nyx_aead_open(r.key, n, h, IPFS_ATTACH_HDR, &ct[0], len + ATTACH_TAG, &pt[0]) == 0;
        if (fOk)
        {
            SHA256_Update(&c, &pt[0], len);
            out.write((const char*)&pt[0], len);
            done += len;
        }
    }
    OPENSSL_cleanse(&pt[0], pt.size());
    uint8_t got[32];
    SHA256_Final(got, &c);
    out.close();
    if (!fOk || !out || done != r.size || memcmp(got, r.sha256, 32) != 0)
    {
        boost::filesystem::remove(part, ec);
        return false;
    }
    boost::filesystem::rename(part, outPath, ec);
    if (ec)
    {
        boost::filesystem::remove(part, ec);
        sError = "Cannot write " + outPath;
        return false;
    }
    sError.clear();
    return true;
}

std::string IpfsApiEndpoint()
{
    return GetArg("-ipfsapi", "127.0.0.1:5001");
}

std::string IpfsFallbackEndpoint()
{
    return GetArg("-ipfsfallback", "");
}

uint64_t IpfsMaxFileBytes()
{
    const int64_t mib = GetArg("-ipfsmaxfile", (int64_t)(IPFS_ATTACH_DEFAULT_MAX >> 20));
    if (mib <= 0)
        return IPFS_ATTACH_DEFAULT_MAX;
    return (uint64_t)std::min<int64_t>(mib, (int64_t)1 << 30) << 20;
}

std::string IpfsSetupHint()
{
    return "Run an IPFS node next to innovad: install kubo (https://docs.ipfs.tech/install/command-line/), "
           "run `ipfs init` once and `ipfs daemon`, then retry. Its API must listen on " + IpfsApiEndpoint() +
           " (-ipfsapi), or set -ipfsfallback to a pinning service's API. See docs/ipfs.md.";
}

static std::string WithPort(const std::string& s)
{
    if (s.empty() || s == "0")
        return "";
    const bool fV6 = !s.empty() && s[0] == '[';
    if ((fV6 && s.find("]:") != std::string::npos) || (!fV6 && s.find(':') != std::string::npos))
        return s;
    return s + ":9089";
}

std::string IpfsProxy()
{
    if (mapArgs.count("-ipfsproxy"))
        return WithPort(mapArgs["-ipfsproxy"]);
    if (mapArgs.count("-tor") && mapArgs["-tor"] != "0")
        return WithPort(mapArgs["-tor"]);
    if (mapArgs.count("-proxy") && !mapArgs["-proxy"].empty())
    {
        const std::string p = WithPort(mapArgs["-proxy"]);
        return !p.empty() && GetArg("-socks", 5) == 4 ? "socks4a://" + p : p;
    }
    if (GetBoolArg("-nativetor"))
        return "127.0.0.1:9089";
    // Same rule as the bootstrap: -onlynet without ipv4/ipv6 is Tor-only, so fail closed.
    if (mapMultiArgs.count("-onlynet") && !mapMultiArgs["-onlynet"].empty())
    {
        for (std::string n : mapMultiArgs["-onlynet"])
        {
            boost::to_lower(n);
            if (n == "ipv4" || n == "ipv6")
                return "";
        }
        return "refuse";
    }
    return "";
}

void IpfsApplyArgs()
{
#ifdef USE_IPFS
    ipfs::http::TransportOptions o;
    o.connect_timeout_s = std::max<int64_t>(1, GetArg("-ipfsconnecttimeout", 15));
    o.total_timeout_s = std::max<int64_t>(1, GetArg("-ipfstimeout", 600));
    o.proxy = IpfsProxy();
    ipfs::http::SetTransportOptions(o);
#endif
}

#ifdef USE_IPFS
static std::vector<std::string> Endpoints()
{
    std::vector<std::string> v;
    if (!IpfsApiEndpoint().empty())
        v.push_back(IpfsApiEndpoint());
    if (!IpfsFallbackEndpoint().empty() && IpfsFallbackEndpoint() != IpfsApiEndpoint())
        v.push_back(IpfsFallbackEndpoint());
    return v;
}

static bool Cancelled(ipfs::http::TransferControl* ctrl, std::string& sError)
{
    if (ctrl && ctrl->cancel)
    {
        sError = "Cancelled.";
        return true;
    }
    return false;
}
#endif

bool IpfsAttachUpload(const std::string& path, std::string& cid, ipfs::http::TransferControl* ctrl,
                      std::string& sError)
{
#ifdef USE_IPFS
    IpfsApplyArgs();
    ipfs::http::ScopedTransferControl scope(ctrl);
    std::string errs;
    const std::vector<std::string> eps = Endpoints();
    for (size_t i = 0; i < eps.size(); ++i)
    {
        try
        {
            ipfs::Client client(eps[i]);
            ipfs::Json res;
            client.FilesAdd({{"blob", ipfs::http::FileUpload::Type::kFileName, path}}, &res);
            if (res.empty() || res[0]["hash"].is_null())
                throw std::runtime_error("no CID in the reply");
            cid = res[0]["hash"].get<std::string>();
            if (!CidOk(cid))
                throw std::runtime_error("malformed CID in the reply");
            return true;
        }
        catch (const std::exception& e)
        {
            if (Cancelled(ctrl, sError))
                return false;
            errs += (errs.empty() ? "" : "; ") + eps[i] + ": " + e.what();
        }
    }
    sError = "No IPFS node accepted the upload (" + (errs.empty() ? std::string("no endpoint set") : errs) + "). "
             + IpfsSetupHint();
    return false;
#else
    sError = "This build has no IPFS support.";
    return false;
#endif
}

bool IpfsAttachDownload(const std::string& cid, uint64_t expectBytes, const std::string& outPath,
                        ipfs::http::TransferControl* ctrl, std::string& sError)
{
#ifdef USE_IPFS
    if (!CidOk(cid))
    {
        sError = "Malformed CID.";
        return false;
    }
    if (expectBytes > IpfsAttachCipherSize(IpfsMaxFileBytes(), std::string(IPFS_ATTACH_NAME_MAX, 'x'),
                                           std::string(IPFS_ATTACH_MIME_MAX, 'x')))
    {
        sError = "The attachment is larger than the -ipfsmaxfile limit.";
        return false;
    }
    IpfsApplyArgs();
    ipfs::http::TransferControl local;
    ipfs::http::TransferControl* c = ctrl ? ctrl : &local;
    c->max_response_bytes = expectBytes;
    ipfs::http::ScopedTransferControl scope(c);
    std::string errs;
    const std::vector<std::string> eps = Endpoints();
    for (size_t i = 0; i < eps.size(); ++i)
    {
        boost::system::error_code ec;
        try
        {
            std::fstream f(outPath.c_str(), std::ios::in | std::ios::out | std::ios::binary | std::ios::trunc);
            if (!f)
            {
                sError = "Cannot write " + outPath;
                return false;
            }
            ipfs::Client client(eps[i]);
            client.FilesGet(cid, &f);
            f.flush();
            if (!f || (uint64_t)f.tellp() != expectBytes)
                throw std::runtime_error("short or oversized object");
            return true;
        }
        catch (const std::exception& e)
        {
            boost::filesystem::remove(outPath, ec);
            if (Cancelled(c, sError))
                return false;
            errs += (errs.empty() ? "" : "; ") + eps[i] + ": " + e.what();
        }
    }
    sError = "Could not fetch " + cid + " (" + (errs.empty() ? std::string("no endpoint set") : errs) + "). "
             + IpfsSetupHint();
    return false;
#else
    sError = "This build has no IPFS support.";
    return false;
#endif
}
