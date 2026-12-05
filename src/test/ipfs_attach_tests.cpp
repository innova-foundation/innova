#include <boost/test/unit_test.hpp>

#include "ipfsattach.h"
#include "nyxsession.h"
#include "util.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <fstream>
#include <map>
#include <thread>

#ifdef USE_IPFS
#include <ipfs/http/transport-curl.h>
#endif

namespace {

enum FakeMode { FAKE_OK, FAKE_HANG, FAKE_BIG, FAKE_TAMPER, FAKE_SOCKS };

// Minimal IPFS HTTP API: /api/v0/add stores the first multipart part, /api/v0/cat serves it.
class FakeIpfs
{
public:
    explicit FakeIpfs(FakeMode m) : mode(m), fStop(false), nCid(0), firstByte(-1)
    {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        bind(fd, (sockaddr*)&a, sizeof(a));
        socklen_t l = sizeof(a);
        getsockname(fd, (sockaddr*)&a, &l);
        port = ntohs(a.sin_port);
        listen(fd, 8);
        th = std::thread([this]() { Loop(); });
    }
    ~FakeIpfs()
    {
        fStop = true;
        shutdown(fd, SHUT_RDWR);
        close(fd);
        th.join();
    }
    std::string Endpoint() const { return "127.0.0.1:" + std::to_string(port); }

    FakeMode mode;
    int port;
    std::atomic<bool> fStop;
    int nCid;
    std::atomic<int> firstByte;
    std::map<std::string, std::string> store;
    std::string lastUpload;

private:
    int fd;
    std::thread th;

    static bool ReadSome(int c, std::string& buf)
    {
        char b[65536];
        const ssize_t n = recv(c, b, sizeof(b), 0);
        if (n <= 0)
            return false;
        buf.append(b, n);
        return true;
    }

    static void Send(int c, const std::string& s)
    {
        // The client may close mid-reply; never take SIGPIPE.
#ifdef SO_NOSIGPIPE
        const int one = 1;
        setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
#ifdef MSG_NOSIGNAL
        const int flags = MSG_NOSIGNAL;
#else
        const int flags = 0;
#endif
        size_t off = 0;
        while (off < s.size())
        {
            const ssize_t n = send(c, s.data() + off, s.size() - off, flags);
            if (n <= 0)
                return;
            off += n;
        }
    }

    static std::string Reply(const std::string& body)
    {
        return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
               + std::to_string(body.size()) + "\r\n\r\n" + body;
    }

    void Serve(int c)
    {
        std::string buf;
        if (mode == FAKE_SOCKS)
        {
            if (ReadSome(c, buf))
                firstByte = (unsigned char)buf[0];
            return;
        }
        size_t he;
        while ((he = buf.find("\r\n\r\n")) == std::string::npos)
            if (!ReadSome(c, buf))
                return;
        const std::string head = buf.substr(0, he);
        std::string body = buf.substr(he + 4);
        std::string lower = head;
        for (char& ch : lower)
            ch = tolower((unsigned char)ch);
        size_t cl = lower.find("content-length:");
        if (cl != std::string::npos)
        {
            const size_t want = strtoull(head.c_str() + cl + 15, NULL, 10);
            while (body.size() < want)
                if (!ReadSome(c, body))
                    return;
        }
        else if (lower.find("transfer-encoding: chunked") != std::string::npos)
        {
            while (body.find("\r\n0\r\n\r\n") == std::string::npos && body.compare(0, 5, "0\r\n\r\n") != 0)
                if (!ReadSome(c, body))
                    return;
            std::string out;
            size_t off = 0;
            for (;;)
            {
                const size_t len = strtoull(body.c_str() + off, NULL, 16);
                off = body.find("\r\n", off) + 2;
                if (len == 0)
                    break;
                out += body.substr(off, len);
                off += len + 2;
            }
            body = out;
        }
        if (mode == FAKE_HANG)
        {
            while (!fStop)
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            return;
        }
        const size_t sp = head.find(' '), sp2 = head.find(' ', sp + 1);
        const std::string path = head.substr(sp + 1, sp2 - sp - 1);
        if (path.find("/api/v0/add") == 0)
        {
            lastUpload = body;
            const size_t bpos = lower.find("boundary=");
            std::string boundary = head.substr(bpos + 9);
            boundary = boundary.substr(0, boundary.find_first_of("\r\n;"));
            const size_t ps = body.find("\r\n\r\n") + 4;
            const size_t pe = body.find("\r\n--" + boundary, ps);
            const std::string cid = "bafkfake" + std::to_string(++nCid);
            store[cid] = body.substr(ps, pe - ps);
            Send(c, Reply("{\"Name\":\"blob\",\"Hash\":\"" + cid + "\",\"Size\":\"1\"}\n"));
            return;
        }
        if (path.find("/api/v0/cat") == 0)
        {
            const std::string cid = path.substr(path.find("arg=") + 4);
            if (mode == FAKE_BIG)
            {
                Send(c, Reply(std::string(4 * 1024 * 1024, 'x')));
                return;
            }
            std::string data = store[cid];
            if (mode == FAKE_TAMPER && data.size() > 100)
                data[data.size() - 20] ^= 1;
            Send(c, Reply(data));
            return;
        }
        Send(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }

    void Loop()
    {
        while (!fStop)
        {
            const int c = accept(fd, NULL, NULL);
            if (c < 0)
                return;
            Serve(c);
            close(c);
        }
    }
};

struct TmpDir
{
    boost::filesystem::path p;
    TmpDir()
    {
        p = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("ipfsattach-%%%%%%%%");
        boost::filesystem::create_directories(p);
    }
    ~TmpDir()
    {
        boost::system::error_code ec;
        boost::filesystem::remove_all(p, ec);
    }
    std::string operator()(const std::string& n) const { return (p / n).string(); }
};

struct ArgGuard
{
    std::map<std::string, std::string> saved;
    void Set(const std::string& k, const std::string& v)
    {
        if (!saved.count(k))
            saved[k] = mapArgs.count(k) ? mapArgs[k] : std::string("\x01");
        mapArgs[k] = v;
    }
    ~ArgGuard()
    {
        for (std::map<std::string, std::string>::iterator it = saved.begin(); it != saved.end(); ++it)
        {
            if (it->second == "\x01")
                mapArgs.erase(it->first);
            else
                mapArgs[it->first] = it->second;
        }
        IpfsApplyArgs();
    }
};

void WriteFile(const std::string& path, const std::string& data)
{
    std::ofstream f(path.c_str(), std::ios::binary);
    f.write(data.data(), data.size());
}

std::string ReadFile(const std::string& path)
{
    std::ifstream f(path.c_str(), std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

std::string Pattern(size_t n)
{
    std::string s(n, '\0');
    for (size_t i = 0; i < n; ++i)
        s[i] = (char)(i * 131 + (i >> 9));
    return s;
}

} // namespace

BOOST_AUTO_TEST_SUITE(ipfs_attach_tests)

BOOST_AUTO_TEST_CASE(record_round_trip_and_tag)
{
    IpfsAttachRecord r;
    r.cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
    for (int i = 0; i < 32; ++i)
    {
        r.key[i] = i;
        r.sha256[i] = 255 - i;
    }
    r.size = 12345678;
    r.mime = "image/png";
    r.name = "holiday photo.png";
    const std::string t = IpfsAttachEncode(r);
    BOOST_CHECK(IpfsAttachIsRecord(t));
    IpfsAttachRecord d;
    BOOST_REQUIRE(IpfsAttachDecode(t, d));
    BOOST_CHECK_EQUAL(d.cid, r.cid);
    BOOST_CHECK_EQUAL(d.size, r.size);
    BOOST_CHECK_EQUAL(d.mime, r.mime);
    BOOST_CHECK_EQUAL(d.name, r.name);
    BOOST_CHECK(memcmp(d.key, r.key, 32) == 0 && memcmp(d.sha256, r.sha256, 32) == 0);

    BOOST_CHECK(!IpfsAttachDecode(t + "x", d));
    BOOST_CHECK(!IpfsAttachDecode(t.substr(0, t.size() - 1), d));
    BOOST_CHECK(!IpfsAttachIsRecord("hello"));
    r.cid = "../etc";
    BOOST_CHECK(!IpfsAttachDecode(IpfsAttachEncode(r), d));
    r.cid = "bafk1";
    r.name = "../../evil";
    BOOST_CHECK(!IpfsAttachDecode(IpfsAttachEncode(r), d));
    r.name = "a.bin";
    BOOST_CHECK(IpfsAttachDecode(IpfsAttachEncode(r), d));
    r.size = IpfsMaxFileBytes() + 1;
    BOOST_CHECK(!IpfsAttachDecode(IpfsAttachEncode(r), d));
    r.size = ~0ULL;
    BOOST_CHECK(!IpfsAttachDecode(IpfsAttachEncode(r), d));
    BOOST_CHECK_EQUAL(IpfsAttachCipherSize(~0ULL, "a", "b"), ~0ULL);
    BOOST_CHECK_EQUAL(IpfsAttachCipherSize(~0ULL - 1000, "a", "b"), ~0ULL);

    BOOST_CHECK_EQUAL(IpfsAttachCleanName("/home/u/a/b.txt"), "b.txt");
    BOOST_CHECK_EQUAL(IpfsAttachCleanName("C:\\x\\.hidden"), "hidden");
    BOOST_CHECK_EQUAL(IpfsAttachCleanName(""), "file");
}

BOOST_AUTO_TEST_CASE(encrypt_chunk_manifest_round_trip)
{
    TmpDir d;
    const size_t sizes[] = {0, 1, IPFS_ATTACH_CHUNK - 1, IPFS_ATTACH_CHUNK, IPFS_ATTACH_CHUNK + 1, 3 * IPFS_ATTACH_CHUNK + 77};
    for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); ++k)
    {
        const std::string plain = Pattern(sizes[k]);
        WriteFile(d("in"), plain);
        IpfsAttachRecord r;
        std::string err;
        BOOST_REQUIRE_MESSAGE(IpfsAttachEncrypt(d("in"), d("ct"), "/secret/dir/quarterly-report.pdf", "application/pdf",
                                                IPFS_ATTACH_DEFAULT_MAX, r, err), err);
        BOOST_CHECK_EQUAL(r.size, sizes[k]);
        BOOST_CHECK_EQUAL(r.name, "quarterly-report.pdf");
        const std::string ct = ReadFile(d("ct"));
        BOOST_CHECK_EQUAL(ct.size(), IpfsAttachCipherSize(r.size, r.name, r.mime));
        BOOST_CHECK(ct.find("quarterly") == std::string::npos);
        BOOST_CHECK(ct.find("application/pdf") == std::string::npos);
        if (plain.size() >= 64)
            BOOST_CHECK(ct.find(plain.substr(0, 64)) == std::string::npos);
        boost::filesystem::remove(d("out"));
        BOOST_REQUIRE_MESSAGE(IpfsAttachDecrypt(d("ct"), d("out"), r, err), err);
        BOOST_CHECK(ReadFile(d("out")) == plain);
    }

    // Two encryptions of the same file use different keys.
    IpfsAttachRecord a, b;
    std::string err;
    BOOST_REQUIRE(IpfsAttachEncrypt(d("in"), d("c1"), "x", "", IPFS_ATTACH_DEFAULT_MAX, a, err));
    BOOST_REQUIRE(IpfsAttachEncrypt(d("in"), d("c2"), "x", "", IPFS_ATTACH_DEFAULT_MAX, b, err));
    BOOST_CHECK(memcmp(a.key, b.key, 32) != 0);
    BOOST_CHECK(ReadFile(d("c1")) != ReadFile(d("c2")));
    BOOST_CHECK_EQUAL(a.mime, "application/octet-stream");
}

BOOST_AUTO_TEST_CASE(tamper_detection)
{
    TmpDir d;
    const std::string plain = Pattern(2 * IPFS_ATTACH_CHUNK + 500);
    WriteFile(d("in"), plain);
    IpfsAttachRecord r;
    std::string err;
    BOOST_REQUIRE(IpfsAttachEncrypt(d("in"), d("ct"), "f.bin", "", IPFS_ATTACH_DEFAULT_MAX, r, err));
    const std::string ct = ReadFile(d("ct"));

    // Every region: header, manifest, first chunk, last chunk tag.
    const size_t offs[] = {0, 10, IPFS_ATTACH_HDR + 3, IPFS_ATTACH_HDR + 200, ct.size() / 2, ct.size() - 1};
    for (size_t k = 0; k < sizeof(offs) / sizeof(offs[0]); ++k)
    {
        std::string t = ct;
        t[offs[k]] ^= 0x40;
        WriteFile(d("bad"), t);
        BOOST_CHECK(!IpfsAttachDecrypt(d("bad"), d("out"), r, err));
        BOOST_CHECK(!boost::filesystem::exists(d("out")));
        BOOST_CHECK(!boost::filesystem::exists(d("out") + ".part"));
    }
    // Truncated and extended.
    WriteFile(d("bad"), ct.substr(0, ct.size() - 16));
    BOOST_CHECK(!IpfsAttachDecrypt(d("bad"), d("out"), r, err));
    WriteFile(d("bad"), ct + "x");
    BOOST_CHECK(!IpfsAttachDecrypt(d("bad"), d("out"), r, err));

    // Record that does not match the object.
    IpfsAttachRecord w = r;
    w.cid = r.cid;
    w.key[0] ^= 1;
    BOOST_CHECK(!IpfsAttachDecrypt(d("ct"), d("out"), w, err));
    IpfsAttachRecord n;
    n.size = r.size;
    memcpy(n.key, r.key, 32);
    memcpy(n.sha256, r.sha256, 32);
    n.mime = r.mime;
    n.name = "other.bin";
    BOOST_CHECK(!IpfsAttachDecrypt(d("ct"), d("out"), n, err));
    n.name = r.name;
    n.sha256[5] ^= 1;
    BOOST_CHECK(!IpfsAttachDecrypt(d("ct"), d("out"), n, err));
    BOOST_CHECK(!boost::filesystem::exists(d("out")));
    BOOST_CHECK(IpfsAttachDecrypt(d("ct"), d("out"), r, err));
}

BOOST_AUTO_TEST_CASE(size_cap)
{
    TmpDir d;
    WriteFile(d("in"), Pattern(5000));
    IpfsAttachRecord r;
    std::string err;
    BOOST_CHECK(!IpfsAttachEncrypt(d("in"), d("ct"), "f", "", 4999, r, err));
    BOOST_CHECK(err.find("limit") != std::string::npos);
    BOOST_CHECK(IpfsAttachEncrypt(d("in"), d("ct"), "f", "", 5000, r, err));

    ArgGuard g;
    g.Set("-ipfsmaxfile", "3");
    BOOST_CHECK_EQUAL(IpfsMaxFileBytes(), 3ULL << 20);
    g.Set("-ipfsmaxfile", "0");
    BOOST_CHECK_EQUAL(IpfsMaxFileBytes(), IPFS_ATTACH_DEFAULT_MAX);
}

#ifdef USE_IPFS

BOOST_AUTO_TEST_CASE(loopback_detection)
{
    using ipfs::http::UrlIsLoopback;
    BOOST_CHECK(UrlIsLoopback("127.0.0.1:5001/api/v0/add"));
    BOOST_CHECK(UrlIsLoopback("http://127.5.6.7:5001/api/v0"));
    BOOST_CHECK(UrlIsLoopback("http://localhost:5001/api/v0"));
    BOOST_CHECK(UrlIsLoopback("http://[::1]:5001/api/v0"));
    BOOST_CHECK(!UrlIsLoopback("ipfs.innova-foundation.com:5001/api/v0"));
    BOOST_CHECK(!UrlIsLoopback("http://127.0.0.1.evil.com:5001/"));
    BOOST_CHECK(!UrlIsLoopback("https://user@10.0.0.1/"));
    BOOST_CHECK(!UrlIsLoopback("http://[2001:db8::1]:5001/"));
    BOOST_CHECK(!UrlIsLoopback("pin.example.com:5001#@127.0.0.1/api/v0/add"));
    BOOST_CHECK(!UrlIsLoopback("http://pin.example.com?@localhost/api/v0"));
    BOOST_CHECK(UrlIsLoopback("http://127.0.0.1:5001?x=1"));
}

BOOST_AUTO_TEST_CASE(mock_ipfs_upload_hides_filename)
{
    TmpDir d;
    FakeIpfs ipfs(FAKE_OK);
    ArgGuard g;
    g.Set("-ipfsapi", ipfs.Endpoint());
    WriteFile(d("tax-return-2026.pdf"), Pattern(1000));
    std::string cid, err;
    BOOST_REQUIRE_MESSAGE(IpfsAttachUpload(d("tax-return-2026.pdf"), cid, NULL, err), err);
    BOOST_CHECK_EQUAL(cid, "bafkfake1");
    BOOST_CHECK(ipfs.lastUpload.find("tax-return") == std::string::npos);
    BOOST_CHECK(ipfs.lastUpload.find("filename=\"blob\"") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(unreachable_node_gives_setup_hint)
{
    TmpDir d;
    ArgGuard g;
    {
        FakeIpfs gone(FAKE_OK);
        g.Set("-ipfsapi", gone.Endpoint());
    }
    g.Set("-ipfsconnecttimeout", "2");
    IpfsApplyArgs();
    WriteFile(d("f"), "x");
    std::string cid, err;
    BOOST_CHECK(!IpfsAttachUpload(d("f"), cid, NULL, err));
    BOOST_CHECK(err.find("kubo") != std::string::npos);
    BOOST_CHECK(err.find("ipfs daemon") != std::string::npos);

    // Fallback endpoint is used when the primary is down.
    FakeIpfs fb(FAKE_OK);
    g.Set("-ipfsfallback", fb.Endpoint());
    BOOST_CHECK_MESSAGE(IpfsAttachUpload(d("f"), cid, NULL, err), err);
    BOOST_CHECK_EQUAL(cid, "bafkfake1");
}

BOOST_AUTO_TEST_CASE(total_timeout_bounds_a_stalled_node)
{
    TmpDir d;
    FakeIpfs ipfs(FAKE_HANG);
    ArgGuard g;
    g.Set("-ipfsapi", ipfs.Endpoint());
    g.Set("-ipfstimeout", "2");
    WriteFile(d("f"), "x");
    std::string cid, err;
    const auto t0 = std::chrono::steady_clock::now();
    BOOST_CHECK(!IpfsAttachUpload(d("f"), cid, NULL, err));
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK_LE(secs, 8);
    BOOST_CHECK(err.find("imeout") != std::string::npos || err.find("timed out") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(download_capped_to_expected_size)
{
    TmpDir d;
    FakeIpfs ipfs(FAKE_BIG);
    ArgGuard g;
    g.Set("-ipfsapi", ipfs.Endpoint());
    std::string err;
    BOOST_CHECK(!IpfsAttachDownload("bafkfake1", 1000, d("ct"), NULL, err));
    BOOST_CHECK(!boost::filesystem::exists(d("ct")));
    BOOST_CHECK(!IpfsAttachDownload("../../x", 1000, d("ct"), NULL, err));
}

BOOST_AUTO_TEST_CASE(cancel_aborts_transfer)
{
    TmpDir d;
    FakeIpfs ipfs(FAKE_HANG);
    ArgGuard g;
    g.Set("-ipfsapi", ipfs.Endpoint());
    WriteFile(d("f"), Pattern(10000));
    ipfs::http::TransferControl ctrl;
    std::thread t([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        ctrl.cancel = true;
    });
    std::string cid, err;
    const auto t0 = std::chrono::steady_clock::now();
    BOOST_CHECK(!IpfsAttachUpload(d("f"), cid, &ctrl, err));
    t.join();
    BOOST_CHECK_EQUAL(err, "Cancelled.");
    BOOST_CHECK_LE(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - t0).count(), 5);
}

BOOST_AUTO_TEST_CASE(non_loopback_goes_through_proxy)
{
    FakeIpfs socks(FAKE_SOCKS);
    ArgGuard g;
    g.Set("-ipfsapi", "192.0.2.1:5001");
    g.Set("-ipfsproxy", socks.Endpoint());
    g.Set("-ipfstimeout", "3");
    std::string err;
    TmpDir d;
    BOOST_CHECK(!IpfsAttachDownload("bafkfake1", 10, d("ct"), NULL, err));
    BOOST_CHECK_EQUAL(socks.firstByte.load(), 5);

    // Loopback stays direct even with a proxy set.
    FakeIpfs local(FAKE_OK);
    g.Set("-ipfsapi", local.Endpoint());
    WriteFile(d("f"), "abc");
    std::string cid;
    BOOST_CHECK_MESSAGE(IpfsAttachUpload(d("f"), cid, NULL, err), err);
}

BOOST_AUTO_TEST_CASE(proxy_follows_tor_settings)
{
    ArgGuard g;
    const char* ks[] = {"-ipfsproxy", "-tor", "-proxy", "-nativetor"};
    for (int i = 0; i < 4; ++i)
        g.Set(ks[i], "");
    for (int i = 0; i < 4; ++i)
        mapArgs.erase(ks[i]);
    BOOST_CHECK_EQUAL(IpfsProxy(), "");
    mapArgs["-nativetor"] = "1";
    BOOST_CHECK_EQUAL(IpfsProxy(), "127.0.0.1:9089");
    mapArgs["-proxy"] = "10.0.0.1";
    BOOST_CHECK_EQUAL(IpfsProxy(), "10.0.0.1:9089");
    mapArgs["-tor"] = "0";
    BOOST_CHECK_EQUAL(IpfsProxy(), "10.0.0.1:9089");
    mapArgs["-tor"] = "127.0.0.1:9050";
    BOOST_CHECK_EQUAL(IpfsProxy(), "127.0.0.1:9050");
    mapArgs["-ipfsproxy"] = "0";
    BOOST_CHECK_EQUAL(IpfsProxy(), "");
}

BOOST_AUTO_TEST_CASE(proxy_fails_closed_when_tor_only)
{
    ArgGuard g;
    const char* ks[] = {"-ipfsproxy", "-tor", "-proxy", "-nativetor", "-socks"};
    for (int i = 0; i < 5; ++i)
        g.Set(ks[i], "");
    for (int i = 0; i < 5; ++i)
        mapArgs.erase(ks[i]);
    const std::vector<std::string> vSaved = mapMultiArgs["-onlynet"];
    mapMultiArgs["-onlynet"] = std::vector<std::string>(1, "onion");
    BOOST_CHECK_EQUAL(IpfsProxy(), "refuse");
    mapMultiArgs["-onlynet"].push_back("IPv4");
    BOOST_CHECK_EQUAL(IpfsProxy(), "");
    mapMultiArgs["-onlynet"] = std::vector<std::string>(1, "tor");
    mapArgs["-proxy"] = "10.0.0.1:1080";
    mapArgs["-socks"] = "4";
    BOOST_CHECK_EQUAL(IpfsProxy(), "socks4a://10.0.0.1:1080");
    mapMultiArgs["-onlynet"] = vSaved;
}

BOOST_AUTO_TEST_CASE(download_refuses_record_above_max_file)
{
    FakeIpfs ipfs(FAKE_OK);
    ArgGuard g;
    g.Set("-ipfsapi", ipfs.Endpoint());
    g.Set("-ipfsmaxfile", "1");
    TmpDir d;
    std::string err;
    const uint64_t over = IpfsAttachCipherSize((1ULL << 20) + 1, std::string(IPFS_ATTACH_NAME_MAX, 'x'),
                                               std::string(IPFS_ATTACH_MIME_MAX, 'x'));
    BOOST_CHECK(!IpfsAttachDownload("bafkfake1", over, d("ct"), NULL, err));
    BOOST_CHECK(err.find("-ipfsmaxfile") != std::string::npos);
    BOOST_CHECK(!IpfsAttachDownload("bafkfake1", ~0ULL, d("ct"), NULL, err));
    BOOST_CHECK(err.find("-ipfsmaxfile") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(nyx_attachment_record_end_to_end)
{
    TmpDir d;
    FakeIpfs ipfs(FAKE_OK);
    ArgGuard g;
    g.Set("-ipfsapi", ipfs.Endpoint());
    const std::string plain = Pattern(5 * IPFS_ATTACH_CHUNK + 12345);
    WriteFile(d("photo.jpg"), plain);

    // Sender: encrypt, upload ciphertext, put the record in a session envelope.
    IpfsAttachRecord r;
    std::string err;
    BOOST_REQUIRE(IpfsAttachEncrypt(d("photo.jpg"), d("send.enc"), "photo.jpg", "image/jpeg", IpfsMaxFileBytes(), r, err));
    BOOST_REQUIRE_MESSAGE(IpfsAttachUpload(d("send.enc"), r.cid, NULL, err), err);
    BOOST_CHECK(ipfs.store[r.cid] == ReadFile(d("send.enc")));
    NyxEnvelope env;
    env.ctype = NYX_CTYPE_MSG;
    env.flags = NYX_ENV_FILE;
    env.text = IpfsAttachEncode(r);
    const NyxBytes wire = env.Serialize();

    // Recipient: parse, decode, fetch exactly the expected bytes, verify and decrypt.
    NyxEnvelope got;
    BOOST_REQUIRE(got.Parse(wire));
    BOOST_CHECK_EQUAL(got.flags, NYX_ENV_FILE);
    IpfsAttachRecord rr;
    BOOST_REQUIRE(IpfsAttachDecode(got.text, rr));
    BOOST_REQUIRE_MESSAGE(IpfsAttachDownload(rr.cid, IpfsAttachCipherSize(rr.size, rr.name, rr.mime), d("recv.enc"),
                                             NULL, err), err);
    BOOST_REQUIRE_MESSAGE(IpfsAttachDecrypt(d("recv.enc"), d("out.jpg"), rr, err), err);
    BOOST_CHECK(ReadFile(d("out.jpg")) == plain);
    BOOST_CHECK_EQUAL(rr.name, "photo.jpg");
    BOOST_CHECK_EQUAL(rr.mime, "image/jpeg");
}

BOOST_AUTO_TEST_CASE(nyx_attachment_from_tampering_node_is_rejected)
{
    TmpDir d;
    FakeIpfs ipfs(FAKE_TAMPER);
    ArgGuard g;
    g.Set("-ipfsapi", ipfs.Endpoint());
    WriteFile(d("doc.txt"), Pattern(3 * IPFS_ATTACH_CHUNK));
    IpfsAttachRecord r;
    std::string err;
    BOOST_REQUIRE(IpfsAttachEncrypt(d("doc.txt"), d("send.enc"), "doc.txt", "", IpfsMaxFileBytes(), r, err));
    BOOST_REQUIRE(IpfsAttachUpload(d("send.enc"), r.cid, NULL, err));
    BOOST_REQUIRE(IpfsAttachDownload(r.cid, IpfsAttachCipherSize(r.size, r.name, r.mime), d("recv.enc"), NULL, err));
    BOOST_CHECK(!IpfsAttachDecrypt(d("recv.enc"), d("out.txt"), r, err));
    BOOST_CHECK(!boost::filesystem::exists(d("out.txt")));
    BOOST_CHECK(err.find("verification") != std::string::npos);
}

#endif // USE_IPFS

BOOST_AUTO_TEST_SUITE_END()
