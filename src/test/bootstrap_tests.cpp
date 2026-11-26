#include <boost/test/unit_test.hpp>
#include <boost/filesystem.hpp>
#include <fstream>
#include <boost/algorithm/string.hpp>
#include <vector>
#include <zlib.h>

#include <leveldb/db.h>
#include <openssl/sha.h>

#include "../bootstrap.h"
#include "../hash.h"
#include "../main.h"
#include "../util.h"
#include "../version.h"

namespace fs = boost::filesystem;

namespace {

const int64_t NOW = 1800000000;
const int64_t DAY = 24 * 60 * 60;

void Put(const fs::path& p, const std::string& body)
{
    fs::create_directories(p.parent_path());
    std::ofstream(p.string().c_str(), std::ios::binary) << body;
}

std::string Get(const fs::path& p)
{
    std::ifstream f(p.string().c_str(), std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

struct Dirs
{
    fs::path root, data, stage;
    Dirs()
    {
        root = fs::temp_directory_path() / fs::unique_path("bootstrap-test-%%%%%%%%");
        data = root / "data";
        stage = root / "stage";
        Put(data / "wallet.dat", "wallet");
        Put(data / "innova.conf", "conf");
        Put(data / "peers.dat", "peers");
        Put(data / "smsgDB" / "000001.log", "msgs");
        Put(data / "blk0001.dat", "old1");
        Put(data / "blk0002.dat", "old2");
        Put(data / "blk0003.dat", "old3");
        Put(data / "txleveldb" / "000005.ldb", "oldidx");
        Put(stage / "blk0001.dat", "new1");
        Put(stage / "blk0002.dat", "new2");
        Put(stage / "txleveldb" / "000009.ldb", "newidx");
        Put(data / "cnannounce.dat", "cn");
        Put(data / "spvutxos.dat", "spv");
        Put(data / "txleveldb_backup" / "000001.ldb", "bak");
    }
    bool HasDerived()
    {
        return fs::exists(data / "cnannounce.dat") && fs::exists(data / "spvutxos.dat") &&
               fs::exists(data / "txleveldb_backup" / "000001.ldb");
    }
    bool NoDerived()
    {
        return !fs::exists(data / "cnannounce.dat") && !fs::exists(data / "spvutxos.dat") &&
               !fs::exists(data / "txleveldb_backup");
    }
    ~Dirs() { boost::system::error_code ec; fs::remove_all(root, ec); }
    void CheckKept()
    {
        BOOST_CHECK_EQUAL(Get(data / "wallet.dat"), "wallet");
        BOOST_CHECK_EQUAL(Get(data / "innova.conf"), "conf");
        BOOST_CHECK_EQUAL(Get(data / "peers.dat"), "peers");
        BOOST_CHECK_EQUAL(Get(data / "smsgDB" / "000001.log"), "msgs");
    }
    size_t Leftovers()
    {
        size_t n = 0;
        for (fs::directory_iterator it(data), end; it != end; ++it)
            n += it->path().string().find(".bootstrap-old") != std::string::npos;
        return n;
    }
};

void Le(std::string& s, uint64_t v, int n)
{
    for (int i = 0; i < n; ++i)
        s += (char)((v >> (8 * i)) & 0xff);
}

struct ZipItem { std::string name, body; uint32_t crcXor; uint32_t sizeAdd; };

// Stored entries; crcXor and sizeAdd corrupt the central directory
std::string MakeZip(const std::vector<ZipItem>& items)
{
    std::string out, cd;
    for (const auto& it : items) {
        uint32_t crc = crc32(0, (const Bytef*)it.body.data(), it.body.size()) ^ it.crcXor;
        uint32_t off = out.size();
        Le(out, 0x04034b50, 4); Le(out, 20, 2); Le(out, 0, 2); Le(out, 0, 2); Le(out, 0, 4);
        Le(out, crc, 4); Le(out, it.body.size(), 4); Le(out, it.body.size(), 4);
        Le(out, it.name.size(), 2); Le(out, 0, 2);
        out += it.name + it.body;
        Le(cd, 0x02014b50, 4); Le(cd, 20, 2); Le(cd, 20, 2); Le(cd, 0, 2); Le(cd, 0, 2); Le(cd, 0, 4);
        Le(cd, crc, 4); Le(cd, it.body.size(), 4); Le(cd, it.body.size() + it.sizeAdd, 4);
        Le(cd, it.name.size(), 2); Le(cd, 0, 2); Le(cd, 0, 2); Le(cd, 0, 2); Le(cd, 0, 2); Le(cd, 0, 4);
        Le(cd, off, 4);
        cd += it.name;
    }
    uint32_t cdOff = out.size();
    out += cd;
    Le(out, 0x06054b50, 4); Le(out, 0, 2); Le(out, 0, 2); Le(out, items.size(), 2); Le(out, items.size(), 2);
    Le(out, cd.size(), 4); Le(out, cdOff, 4); Le(out, 0, 2);
    return out;
}

std::string Sha(const std::string& s)
{
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char*)s.data(), s.size(), md);
    return HexStr(md, md + sizeof(md));
}

std::string Body(size_t n, int seed)
{
    std::string s(n, 0);
    uint32_t x = 2166136261u ^ seed;
    for (size_t i = 0; i < n; ++i) {
        x = x * 16777619u + 7;
        s[i] = (char)(x >> 24);
    }
    return s;
}

struct Parts
{
    fs::path root;
    std::vector<std::string> vBody;
    std::vector<Bootstrap::PartSpec> vSpec;
    std::string joined;
    Parts(const std::vector<size_t>& vSize)
    {
        root = fs::temp_directory_path() / fs::unique_path("bootstrap-dl-%%%%%%%%");
        for (size_t i = 0; i < vSize.size(); ++i) {
            vBody.push_back(Body(vSize[i], i));
            fs::path p = root / "src" / strprintf("innovabootstrap.zip.%03d", (int)i + 1);
            Put(p, vBody[i]);
            vSpec.push_back({"file://" + p.string(), Sha(vBody[i]), (int64_t)vSize[i]});
            joined += vBody[i];
        }
    }
    ~Parts() { boost::system::error_code ec; fs::remove_all(root, ec); }
    fs::path Zip() const { return root / "dl" / "bootstrap_temp.zip"; }
    fs::path State() const { return root / "dl" / "bootstrap_temp.parts"; }
    Bootstrap::DlResult Run(int nConns, int64_t nChunk, const std::string& zipHash = "")
    {
        fs::create_directories(Zip().parent_path());
        return Bootstrap::DownloadParts(vSpec, zipHash.empty() ? Sha(joined) : zipHash, Zip(), State(),
                                        nConns, nChunk, nullptr, true);
    }
};

void WriteTxDb(const fs::path& dir, int nHeight, int nVersion)
{
    fs::create_directories(dir);
    leveldb::Options options;
    options.create_if_missing = true;
    leveldb::DB* db = nullptr;
    BOOST_REQUIRE(leveldb::DB::Open(options, dir.string(), &db).ok());
    uint256 hash = 12345;
    CDataStream k1(SER_DISK, CLIENT_VERSION), v1(SER_DISK, CLIENT_VERSION);
    k1 << std::string("hashBestChain");
    v1 << hash;
    db->Put(leveldb::WriteOptions(), leveldb::Slice(&k1[0], k1.size()), leveldb::Slice(&v1[0], v1.size()));
    CDiskBlockIndex di;
    di.nHeight = nHeight;
    di.nTime = 1700000000;
    CDataStream k2(SER_DISK, CLIENT_VERSION), v2(SER_DISK, CLIENT_VERSION);
    k2 << std::make_pair(std::string("blockindex"), hash);
    v2 << di;
    db->Put(leveldb::WriteOptions(), leveldb::Slice(&k2[0], k2.size()), leveldb::Slice(&v2[0], v2.size()));
    if (nVersion > 0) {
        CDataStream k3(SER_DISK, CLIENT_VERSION), v3(SER_DISK, CLIENT_VERSION);
        k3 << std::string("version");
        v3 << nVersion;
        db->Put(leveldb::WriteOptions(), leveldb::Slice(&k3[0], k3.size()), leveldb::Slice(&v3[0], v3.size()));
    }
    delete db;
}

}

BOOST_AUTO_TEST_SUITE(bootstrap_tests)

BOOST_AUTO_TEST_CASE(decide_empty)
{
    BOOST_CHECK(Bootstrap::Decide(true, 0, 0, -1, NOW) == Bootstrap::OFFER_EMPTY);
    BOOST_CHECK(Bootstrap::Decide(true, 0, 0, 8000000, NOW) == Bootstrap::OFFER_EMPTY);
}

BOOST_AUTO_TEST_CASE(decide_far_behind)
{
    BOOST_CHECK(Bootstrap::Decide(false, 100000, NOW - 30 * DAY, 8000000, NOW) == Bootstrap::OFFER_BEHIND);
    BOOST_CHECK(Bootstrap::Decide(false, 7989999, NOW - 3 * DAY, 8000000, NOW) == Bootstrap::OFFER_BEHIND);
    // Unreadable tip reads as height 0, time 0
    BOOST_CHECK(Bootstrap::Decide(false, 0, 0, 8000000, NOW) == Bootstrap::OFFER_BEHIND);
}

BOOST_AUTO_TEST_CASE(decide_near_tip)
{
    // Recent tip: never offered, whatever the published height
    BOOST_CHECK(Bootstrap::Decide(false, 100, NOW - DAY, 8000000, NOW) == Bootstrap::OFFER_NONE);
    BOOST_CHECK(Bootstrap::Decide(false, 100, NOW - 2 * DAY, -1, NOW) == Bootstrap::OFFER_NONE);
    // Stale tip within 10000 blocks of the bootstrap, or past it
    BOOST_CHECK(Bootstrap::Decide(false, 7990000, NOW - 10 * DAY, 8000000, NOW) == Bootstrap::OFFER_NONE);
    BOOST_CHECK(Bootstrap::Decide(false, 8100000, NOW - 10 * DAY, 8000000, NOW) == Bootstrap::OFFER_NONE);
}

BOOST_AUTO_TEST_CASE(decide_unknown_height)
{
    BOOST_CHECK(Bootstrap::Decide(false, 7999999, NOW - 2 * DAY - 1, -1, NOW) == Bootstrap::OFFER_NONE);
    BOOST_CHECK(Bootstrap::Decide(false, 0, 0, -1, NOW) == Bootstrap::OFFER_NONE);
    BOOST_CHECK(Bootstrap::Decide(false, 100, NOW - 30 * DAY, -1, NOW) == Bootstrap::OFFER_NONE);
    BOOST_CHECK(Bootstrap::Decide(false, 7999999, NOW - DAY, -1, NOW) == Bootstrap::OFFER_NONE);
}

BOOST_AUTO_TEST_CASE(manifest_height)
{
    const std::string h(64, 'a');
    BOOST_CHECK_EQUAL(Bootstrap::ParseManifestHeight("# height 8212345\n" + h + "  innovabootstrap.zip\n"), 8212345);
    BOOST_CHECK_EQUAL(Bootstrap::ParseManifestHeight(h + "  innovabootstrap.zip\n# height 42\r\n"), 42);
    BOOST_CHECK_EQUAL(Bootstrap::ParseManifestHeight(h + "  innovabootstrap.zip\n"), -1);
    BOOST_CHECK_EQUAL(Bootstrap::ParseManifestHeight("# height x12\n"), -1);
    BOOST_CHECK_EQUAL(Bootstrap::ParseManifestHeight("# height 99999999999\n"), -1);
}

BOOST_AUTO_TEST_CASE(swap_replaces_chain_only)
{
    Dirs d;
    BOOST_REQUIRE(Bootstrap::SwapInStaged(d.stage, d.data));
    BOOST_CHECK_EQUAL(Get(d.data / "blk0001.dat"), "new1");
    BOOST_CHECK_EQUAL(Get(d.data / "blk0002.dat"), "new2");
    BOOST_CHECK(!fs::exists(d.data / "blk0003.dat"));
    BOOST_CHECK_EQUAL(Get(d.data / "txleveldb" / "000009.ldb"), "newidx");
    BOOST_CHECK(!fs::exists(d.data / "txleveldb" / "000005.ldb"));
    BOOST_CHECK_EQUAL(d.Leftovers(), 0u);
    BOOST_CHECK(d.NoDerived());
    d.CheckKept();
}

BOOST_AUTO_TEST_CASE(swap_takes_only_chain_entries)
{
    Dirs d;
    Put(d.stage / "wallet.dat", "evil");
    Put(d.stage / "innova.conf", "evil");
    Put(d.stage / "smsgDB" / "000001.log", "evil");
    Put(d.stage / "blk0009.dat" / "x", "dir");
    BOOST_REQUIRE(Bootstrap::SwapInStaged(d.stage, d.data));
    BOOST_CHECK_EQUAL(Get(d.data / "blk0001.dat"), "new1");
    BOOST_CHECK(!fs::exists(d.data / "blk0009.dat"));
    BOOST_CHECK_EQUAL(d.Leftovers(), 0u);
    d.CheckKept();
}

BOOST_AUTO_TEST_CASE(apply_refuses_bootstrap_not_above_local)
{
    Dirs d;
    BOOST_CHECK(Bootstrap::IsNewerThanLocal(d.data, -1));
    BOOST_CHECK(!Bootstrap::IsNewerThanLocal(d.data, 0));
    BOOST_CHECK(Bootstrap::IsNewerThanLocal(d.data, 1));
    fs::remove_all(d.data / "txleveldb");
    fs::remove(d.data / "blk0001.dat");
    BOOST_CHECK(Bootstrap::IsNewerThanLocal(d.data, 0));
}

BOOST_AUTO_TEST_CASE(swap_failure_restores_everything)
{
    Dirs d;
    BOOST_CHECK(!Bootstrap::SwapInStaged(d.stage, d.data, "txleveldb"));
    BOOST_CHECK_EQUAL(Get(d.data / "blk0001.dat"), "old1");
    BOOST_CHECK_EQUAL(Get(d.data / "blk0002.dat"), "old2");
    BOOST_CHECK_EQUAL(Get(d.data / "blk0003.dat"), "old3");
    BOOST_CHECK_EQUAL(Get(d.data / "txleveldb" / "000005.ldb"), "oldidx");
    BOOST_CHECK(!fs::exists(d.data / "txleveldb" / "000009.ldb"));
    BOOST_CHECK_EQUAL(d.Leftovers(), 0u);
    BOOST_CHECK(d.HasDerived());
    d.CheckKept();
}

BOOST_AUTO_TEST_CASE(swap_failure_on_first_item)
{
    Dirs d;
    BOOST_CHECK(!Bootstrap::SwapInStaged(d.stage, d.data, "blk0001.dat"));
    BOOST_CHECK_EQUAL(Get(d.data / "blk0001.dat"), "old1");
    BOOST_CHECK_EQUAL(Get(d.data / "blk0003.dat"), "old3");
    BOOST_CHECK_EQUAL(d.Leftovers(), 0u);
    d.CheckKept();
}

BOOST_AUTO_TEST_CASE(swap_crash_at_every_step_recovers)
{
    int nOld = 0, nNew = 0;
    for (int n = 0;; ++n) {
        Dirs d;
        bool fDone = Bootstrap::SwapInStaged(d.stage, d.data, "", n);
        if (fDone) {
            BOOST_CHECK(!Bootstrap::RecoverJournal(d.data));
            BOOST_CHECK_GE(n, 8);
            break;
        }
        BOOST_REQUIRE_LT(n, 50);
        Bootstrap::RecoverJournal(d.data);
        BOOST_CHECK(!fs::exists(d.data / Bootstrap::JOURNAL_FILENAME));
        BOOST_CHECK_EQUAL(d.Leftovers(), 0u);
        d.CheckKept();
        if (Get(d.data / "txleveldb" / "000009.ldb") == "newidx") {
            ++nNew;
            BOOST_CHECK_EQUAL(Get(d.data / "blk0001.dat"), "new1");
            BOOST_CHECK_EQUAL(Get(d.data / "blk0002.dat"), "new2");
            BOOST_CHECK(!fs::exists(d.data / "blk0003.dat"));
            BOOST_CHECK(!fs::exists(d.data / "txleveldb" / "000005.ldb"));
            BOOST_CHECK(d.NoDerived());
        } else {
            ++nOld;
            BOOST_CHECK_EQUAL(Get(d.data / "blk0001.dat"), "old1");
            BOOST_CHECK_EQUAL(Get(d.data / "blk0002.dat"), "old2");
            BOOST_CHECK_EQUAL(Get(d.data / "blk0003.dat"), "old3");
            BOOST_CHECK_EQUAL(Get(d.data / "txleveldb" / "000005.ldb"), "oldidx");
            BOOST_CHECK(!fs::exists(d.data / "txleveldb" / "000009.ldb"));
            BOOST_CHECK(d.HasDerived());
        }
    }
    BOOST_CHECK_GT(nOld, 0);
    BOOST_CHECK_GT(nNew, 0);
}

BOOST_AUTO_TEST_CASE(journal_recovery_ignores_wallet)
{
    Dirs d;
    Put(d.data / "wallet.dat.bootstrap-old", "x");
    Put(d.data / Bootstrap::JOURNAL_FILENAME, "stage " + d.stage.string() + "\nplace wallet.dat\nplace ../wallet.dat\n");
    BOOST_CHECK(Bootstrap::RecoverJournal(d.data));
    BOOST_CHECK_EQUAL(Get(d.data / "wallet.dat"), "wallet");
    BOOST_CHECK(!fs::exists(d.data / Bootstrap::JOURNAL_FILENAME));
}

BOOST_AUTO_TEST_CASE(request_roundtrip)
{
    Dirs d;
    std::string url;
    BOOST_CHECK(!Bootstrap::ReadRequest(d.data, url));
    BOOST_CHECK(Bootstrap::WriteRequest(d.data, ""));
    BOOST_CHECK(Bootstrap::ReadRequest(d.data, url));
    BOOST_CHECK(url.empty());
    BOOST_CHECK(Bootstrap::WriteRequest(d.data, "https://github.com/x/innovabootstrap.sha256"));
    BOOST_CHECK(Bootstrap::ReadRequest(d.data, url));
    BOOST_CHECK_EQUAL(url, "https://github.com/x/innovabootstrap.sha256");
    Bootstrap::ClearRequest(d.data);
    BOOST_CHECK(!Bootstrap::ReadRequest(d.data, url));
}

BOOST_AUTO_TEST_CASE(local_tip_missing)
{
    Dirs d;
    int nHeight = -1;
    int64_t nTime = -1;
    BOOST_CHECK(!Bootstrap::ReadLocalTip(d.data, nHeight, nTime));
    BOOST_CHECK_EQUAL(nHeight, 0);
    BOOST_CHECK_EQUAL(nTime, 0);
}

BOOST_AUTO_TEST_CASE(extract_many_entries)
{
    Dirs d;
    std::vector<ZipItem> items;
    items.push_back({"blk0001.dat", std::string(3 << 20, 'b'), 0, 0});
    for (int i = 0; i < 40; ++i)
        items.push_back({strprintf("txleveldb/%06d.ldb", i), strprintf("ldb%d", i), 0, 0});
    Put(d.root / "a.zip", MakeZip(items));
    fs::path out = d.root / "out";
    fs::create_directories(out);
    BOOST_CHECK(Bootstrap::ExtractZip(d.root / "a.zip", out));
    BOOST_CHECK(Get(out / "blk0001.dat") == items[0].body);
    for (int i = 0; i < 40; ++i)
        BOOST_CHECK_EQUAL(Get(out / strprintf("txleveldb/%06d.ldb", i)), strprintf("ldb%d", i));
}

BOOST_AUTO_TEST_CASE(extract_rejects_bad_crc)
{
    Dirs d;
    std::vector<ZipItem> items;
    items.push_back({"blk0001.dat", "good", 0, 0});
    items.push_back({"blk0002.dat", "flipped", 1, 0});
    Put(d.root / "a.zip", MakeZip(items));
    fs::path out = d.root / "out";
    fs::create_directories(out);
    BOOST_CHECK(!Bootstrap::ExtractZip(d.root / "a.zip", out));
    BOOST_CHECK(!fs::exists(out / "blk0002.dat"));
}

BOOST_AUTO_TEST_CASE(extract_rejects_size_mismatch)
{
    Dirs d;
    std::vector<ZipItem> items;
    items.push_back({"blk0001.dat", "short", 0, 3});
    Put(d.root / "a.zip", MakeZip(items));
    fs::path out = d.root / "out";
    fs::create_directories(out);
    BOOST_CHECK(!Bootstrap::ExtractZip(d.root / "a.zip", out));
}

BOOST_AUTO_TEST_CASE(extract_rejects_traversal)
{
    Dirs d;
    std::vector<ZipItem> items;
    items.push_back({"../escape.dat", "x", 0, 0});
    Put(d.root / "a.zip", MakeZip(items));
    fs::path out = d.root / "out";
    fs::create_directories(out);
    Bootstrap::ExtractZip(d.root / "a.zip", out);
    BOOST_CHECK(!fs::exists(d.root / "escape.dat"));
}

BOOST_AUTO_TEST_CASE(url_allowlist)
{
    BOOST_CHECK(Bootstrap::IsUrlAllowed("https://github.com/INNOVA-FOUNDATION/INNOVA/releases/latest/download/innovabootstrap.sha256"));
    BOOST_CHECK(Bootstrap::IsUrlAllowed("https://objects.githubusercontent.com/x"));
    BOOST_CHECK(Bootstrap::IsUrlAllowed("https://github.com:443/x"));
    BOOST_CHECK(Bootstrap::IsUrlAllowed("https://GitHub.com"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("http://github.com/x"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("https://example.com?a=.github.com/innovabootstrap.sha256"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("https://example.com#.github.com/innovabootstrap.sha256"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("https://github.com@example.com/x"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("https://example.com\\.github.com/x"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("https://evilgithub.com/x"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("https://github.com.evil.org/x"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("https://github.com:x/x"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("https://exa%6dple.github.com/x"));
    BOOST_CHECK(!Bootstrap::IsUrlAllowed("https:///x"));
}

BOOST_AUTO_TEST_CASE(proxy_policy)
{
    Bootstrap::NetSettings s;
    std::string p;
    BOOST_CHECK(Bootstrap::ResolveProxy(s, p));
    BOOST_CHECK(p.empty());
    s.strProxy = "127.0.0.1:9050";
    BOOST_CHECK(Bootstrap::ResolveProxy(s, p));
    BOOST_CHECK_EQUAL(p, "socks5h://127.0.0.1:9050");
    s.strProxy = "10.0.0.1";
    s.nSocks = 4;
    BOOST_CHECK(Bootstrap::ResolveProxy(s, p));
    BOOST_CHECK_EQUAL(p, "socks4a://10.0.0.1:9089");
    // Tor only, no usable proxy: no traffic
    Bootstrap::NetSettings t;
    t.vOnlyNet.push_back("tor");
    BOOST_CHECK(!Bootstrap::ResolveProxy(t, p));
    t.strTor = "127.0.0.1:9150";
    BOOST_CHECK(Bootstrap::ResolveProxy(t, p));
    BOOST_CHECK_EQUAL(p, "socks5h://127.0.0.1:9150");
    // -tor alone covers onions; clearnet stays direct
    Bootstrap::NetSettings u;
    u.strTor = "127.0.0.1:9150";
    BOOST_CHECK(Bootstrap::ResolveProxy(u, p));
    BOOST_CHECK(p.empty());
    u.vOnlyNet.push_back("IPv4");
    u.vOnlyNet.push_back("tor");
    BOOST_CHECK(Bootstrap::ResolveProxy(u, p));
    BOOST_CHECK(p.empty());
    Bootstrap::NetSettings n;
    n.fNativeTor = true;
    BOOST_CHECK(!Bootstrap::ResolveProxy(n, p));
    n.fTorReady = true;
    BOOST_CHECK(Bootstrap::ResolveProxy(n, p));
    BOOST_CHECK_EQUAL(p, "socks5h://127.0.0.1:9089");
}

BOOST_AUTO_TEST_CASE(rate_and_eta)
{
    Bootstrap::RateMeter m;
    BOOST_CHECK_EQUAL(m.Rate(), 0);
    BOOST_CHECK_EQUAL(m.Describe(0, 100 << 20), "0% (0 / 100 MB)");
    for (int i = 0; i <= 20; ++i)
        m.Add((int64_t)i * (1 << 20), 1000 + i * 500);
    BOOST_CHECK_CLOSE(m.Rate(), 2.0 * (1 << 20), 0.1);
    BOOST_CHECK_EQUAL(m.Describe(10 << 20, 100 << 20), "10% (10 / 100 MB, 2.0 MB/s, 45s left)");
    BOOST_CHECK_EQUAL(Bootstrap::FormatEta(59), "59s");
    BOOST_CHECK_EQUAL(Bootstrap::FormatEta(3599), "59m59s");
    BOOST_CHECK_EQUAL(Bootstrap::FormatEta(7322), "2h02m");
}

BOOST_AUTO_TEST_CASE(download_parts_parallel_matches_single)
{
    Parts p({700000, 650001, 123457});
    BOOST_CHECK(p.Run(1, 0) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
    fs::remove(p.Zip());
    fs::remove(p.State());
    BOOST_CHECK(p.Run(4, 65536) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
    fs::remove(p.Zip());
    fs::remove(p.State());
    BOOST_CHECK(p.Run(16, 4099) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
}

BOOST_AUTO_TEST_CASE(download_parts_bad_hash)
{
    Parts p({300000, 200000});
    BOOST_CHECK(p.Run(4, 65536, std::string(64, '0')) == Bootstrap::DL_BADHASH);
    BOOST_CHECK(!fs::exists(p.Zip()));
    BOOST_CHECK(!fs::exists(p.State()));
    p.vSpec[1].hash = std::string(64, 'f');
    BOOST_CHECK(p.Run(4, 65536) == Bootstrap::DL_BADHASH);
    // A part longer than its advertised size
    Parts q({300000, 200000});
    q.vSpec[0].nSize -= 10;
    BOOST_CHECK(q.Run(3, 65536) == Bootstrap::DL_BADHASH);
}

BOOST_AUTO_TEST_CASE(download_parts_resume_keeps_verified)
{
    Parts p({400000, 300000, 200000});
    BOOST_REQUIRE(p.Run(4, 65536) == Bootstrap::DL_OK);
    const std::string state = Get(p.State());
    BOOST_CHECK_EQUAL(std::count(state.begin(), state.end(), '\n'), 3);
    std::vector<std::string> v;
    boost::split(v, state, boost::is_any_of("\n"));
    // Parts 1 and 3 kept, part 2 lost: only part 2 is fetched again
    Put(p.State(), v[0] + "\n" + v[2] + "\n");
    fs::remove(p.root / "src" / "innovabootstrap.zip.001");
    fs::remove(p.root / "src" / "innovabootstrap.zip.003");
    BOOST_CHECK(p.Run(4, 65536) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
    BOOST_CHECK_EQUAL(Get(p.State()), v[0] + "\n" + v[2] + "\n" + v[1] + "\n");
}

BOOST_AUTO_TEST_CASE(download_parts_resume_rehashes)
{
    Parts p({400000, 300000});
    BOOST_REQUIRE(p.Run(2, 65536) == Bootstrap::DL_OK);
    // A kept part that no longer matches is fetched again
    std::string z = Get(p.Zip());
    z[10] ^= 1;
    Put(p.Zip(), z);
    BOOST_CHECK(p.Run(2, 65536) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
    // A state from another release is ignored
    Put(p.State(), std::string(64, 'a') + " 0 400000\n");
    fs::remove(p.Zip());
    BOOST_CHECK(p.Run(2, 65536) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
}

// Ranges fetched before an interruption are kept, so a resume does not refetch the whole part.
BOOST_AUTO_TEST_CASE(download_parts_resume_keeps_ranges)
{
    Parts p({200000, 100000});
    BOOST_REQUIRE(p.Run(2, 65536) == Bootstrap::DL_OK);
    BOOST_CHECK(!fs::exists(p.State().string() + ".ranges"));
    const std::string h = p.vSpec[0].hash;
    const std::string ranges = h + " 0 65536\n" + h + " 65536 65536\n" + h + " 131072 65536\n" + h + " 196608 3392\n";
    // Every range of part 1 on record and its source gone: the resume uses the local bytes.
    fs::remove(p.State());
    Put(p.State().string() + ".ranges", ranges);
    fs::rename(p.root / "src" / "innovabootstrap.zip.001", p.root / "held");
    BOOST_CHECK(p.Run(2, 65536) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
    // One range missing from the record: it must be fetched, so the run fails without the source.
    fs::remove(p.State());
    Put(p.State().string() + ".ranges", h + " 0 65536\n" + h + " 65536 65536\n" + h + " 196608 3392\n");
    BOOST_CHECK(p.Run(2, 65536) == Bootstrap::DL_FAIL);
    BOOST_CHECK(fs::exists(p.Zip()));
    // A recorded range whose local bytes went bad is fetched again, not blamed on the release.
    fs::rename(p.root / "held", p.root / "src" / "innovabootstrap.zip.001");
    fs::remove(p.State());
    std::string z = Get(p.Zip());
    z[70000] ^= 1;
    Put(p.Zip(), z);
    Put(p.State().string() + ".ranges", ranges);
    BOOST_CHECK(p.Run(2, 65536) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
}

BOOST_AUTO_TEST_CASE(download_parts_missing_source_keeps_progress)
{
    Parts p({300000, 300000});
    fs::rename(p.root / "src" / "innovabootstrap.zip.002", p.root / "held");
    BOOST_CHECK(p.Run(1, 65536) == Bootstrap::DL_FAIL);
    BOOST_CHECK(fs::exists(p.Zip()));
    BOOST_CHECK_EQUAL(Get(p.State()), p.vSpec[0].hash + " 0 300000\n");
    fs::rename(p.root / "held", p.root / "src" / "innovabootstrap.zip.002");
    fs::remove(p.root / "src" / "innovabootstrap.zip.001");
    BOOST_CHECK(p.Run(2, 65536) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
}

BOOST_AUTO_TEST_CASE(cleanup_keeps_download_on_request)
{
    Dirs d;
    Put(d.data / Bootstrap::TEMP_ZIP, "z");
    Put(d.data / Bootstrap::PARTS_STATE, "s");
    Put(d.data / "bootstrap_extract" / "blk0001.dat", "x");
    Bootstrap::CleanupTempFiles(d.data, true);
    BOOST_CHECK(fs::exists(d.data / Bootstrap::TEMP_ZIP));
    BOOST_CHECK(fs::exists(d.data / Bootstrap::PARTS_STATE));
    BOOST_CHECK(!fs::exists(d.data / "bootstrap_extract"));
    Bootstrap::CleanupTempFiles(d.data);
    BOOST_CHECK(!fs::exists(d.data / Bootstrap::TEMP_ZIP));
    BOOST_CHECK(!fs::exists(d.data / Bootstrap::PARTS_STATE));
}

BOOST_AUTO_TEST_CASE(journal_recovery_keeps_untouched_original)
{
    Dirs d;
    // Crash after the journal, before anything moved; the stage path is gone
    Put(d.data / Bootstrap::JOURNAL_FILENAME, "stage /nonexistent\nplace blk0001.dat 1\nplace txleveldb 1\n");
    fs::remove_all(d.stage);
    BOOST_CHECK(Bootstrap::RecoverJournal(d.data));
    BOOST_CHECK_EQUAL(Get(d.data / "blk0001.dat"), "old1");
    BOOST_CHECK_EQUAL(Get(d.data / "txleveldb" / "000005.ldb"), "oldidx");
    // A target that did not exist before is removed
    Put(d.data / "blk0007.dat", "new7");
    Put(d.data / Bootstrap::JOURNAL_FILENAME, "place blk0007.dat 0\n");
    BOOST_CHECK(Bootstrap::RecoverJournal(d.data));
    BOOST_CHECK(!fs::exists(d.data / "blk0007.dat"));
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(journal_kept_when_restore_fails)
{
    Dirs d;
    // The new item cannot be removed, so the original cannot come back
    Put(d.data / "blk0002.dat.bootstrap-old", "old2");
    fs::remove(d.data / "blk0002.dat");
    Put(d.data / "blk0002.dat" / "locked" / "f", "x");
    fs::permissions(d.data / "blk0002.dat" / "locked", fs::owner_read | fs::owner_exe);
    Put(d.data / Bootstrap::JOURNAL_FILENAME, "place blk0002.dat 1\n");
    BOOST_CHECK(Bootstrap::RecoverJournal(d.data));
    BOOST_CHECK(fs::exists(d.data / Bootstrap::JOURNAL_FILENAME));
    BOOST_CHECK_EQUAL(Get(d.data / "blk0002.dat.bootstrap-old"), "old2");
    fs::permissions(d.data / "blk0002.dat" / "locked", fs::owner_all);
    BOOST_CHECK(Bootstrap::RecoverJournal(d.data));
    BOOST_CHECK(!fs::exists(d.data / Bootstrap::JOURNAL_FILENAME));
    BOOST_CHECK_EQUAL(Get(d.data / "blk0002.dat"), "old2");
}
#endif

BOOST_AUTO_TEST_CASE(extract_rejects_long_name)
{
    Dirs d;
    std::vector<ZipItem> items;
    items.push_back({std::string(600, 'a'), "x", 0, 0});
    Put(d.root / "a.zip", MakeZip(items));
    fs::path out = d.root / "out";
    fs::create_directories(out);
    BOOST_CHECK(!Bootstrap::ExtractZip(d.root / "a.zip", out));
}

BOOST_AUTO_TEST_CASE(extract_rejects_duplicates)
{
    Dirs d;
    std::vector<ZipItem> items;
    items.push_back({"blk0001.dat", "a", 0, 0});
    items.push_back({"BLK0001.dat", "b", 0, 0});
    Put(d.root / "a.zip", MakeZip(items));
    fs::path out = d.root / "out";
    fs::create_directories(out);
    BOOST_CHECK(!Bootstrap::ExtractZip(d.root / "a.zip", out));
    BOOST_CHECK(!fs::exists(out / "blk0001.dat"));
}

BOOST_AUTO_TEST_CASE(staged_chain_checked)
{
    Dirs d;
    // Placeholder stage: unreadable
    BOOST_CHECK(!Bootstrap::CheckStaged(d.stage, d.data));
    fs::remove_all(d.stage / "txleveldb");
    WriteTxDb(d.stage / "txleveldb", 500, DATABASE_VERSION - 1);
    BOOST_CHECK(!Bootstrap::CheckStaged(d.stage, d.data));
    fs::remove_all(d.stage / "txleveldb");
    WriteTxDb(d.stage / "txleveldb", 500, 0);
    BOOST_CHECK(!Bootstrap::CheckStaged(d.stage, d.data));
    fs::remove_all(d.stage / "txleveldb");
    WriteTxDb(d.stage / "txleveldb", 500, DATABASE_VERSION);
    BOOST_CHECK(Bootstrap::CheckStaged(d.stage, d.data));
    int nHeight = 0;
    int64_t nTime = 0;
    fs::remove_all(d.data / "txleveldb");
    WriteTxDb(d.data / "txleveldb", 500, DATABASE_VERSION);
    BOOST_CHECK(Bootstrap::ReadLocalTip(d.data, nHeight, nTime));
    BOOST_CHECK_EQUAL(nHeight, 500);
    BOOST_CHECK(!Bootstrap::CheckStaged(d.stage, d.data));
    fs::remove_all(d.data / "txleveldb");
    WriteTxDb(d.data / "txleveldb", 499, DATABASE_VERSION);
    BOOST_CHECK(Bootstrap::CheckStaged(d.stage, d.data));
}

namespace {

uint256 PutIndex(leveldb::DB* db, int nHeight, const uint256& hashPrev, int nSalt)
{
    CDiskBlockIndex di;
    di.nHeight = nHeight;
    di.hashPrev = hashPrev;
    di.nTime = 1700000000 + nHeight;
    di.nNonce = nSalt;
    CBlock header;
    header.nVersion = di.nVersion;
    header.hashPrevBlock = hashPrev;
    header.hashMerkleRoot = di.hashMerkleRoot;
    header.nTime = di.nTime;
    header.nBits = di.nBits;
    header.nNonce = di.nNonce;
    const uint256 hash = header.GetHash();
    CDataStream k(SER_DISK, CLIENT_VERSION), v(SER_DISK, CLIENT_VERSION);
    k << std::make_pair(std::string("blockindex"), hash);
    v << di;
    db->Put(leveldb::WriteOptions(), leveldb::Slice(&k[0], k.size()), leveldb::Slice(&v[0], v.size()));
    return hash;
}

// Heights 0..nTip on one chain plus a sibling at height 2; returns the main-chain hashes
std::vector<uint256> WriteChain(const fs::path& dir, int nTip)
{
    fs::create_directories(dir);
    leveldb::Options options;
    options.create_if_missing = true;
    leveldb::DB* db = nullptr;
    BOOST_REQUIRE(leveldb::DB::Open(options, dir.string(), &db).ok());
    std::vector<uint256> v;
    uint256 prev = 0;
    for (int h = 0; h <= nTip; h++) {
        prev = PutIndex(db, h, prev, 1);
        v.push_back(prev);
    }
    PutIndex(db, 2, v[1], 2);
    CDataStream k(SER_DISK, CLIENT_VERSION), val(SER_DISK, CLIENT_VERSION);
    k << std::string("hashBestChain");
    val << v.back();
    db->Put(leveldb::WriteOptions(), leveldb::Slice(&k[0], k.size()), leveldb::Slice(&val[0], val.size()));
    delete db;
    return v;
}

}

BOOST_AUTO_TEST_CASE(manifest_tip_parsed)
{
    const std::string h(64, 'A');
    BOOST_CHECK_EQUAL(Bootstrap::ParseManifestTip("# tip " + h + "\n"), std::string(64, 'a'));
    BOOST_CHECK_EQUAL(Bootstrap::ParseManifestTip("# height 5\n"), "");
    BOOST_CHECK_EQUAL(Bootstrap::ParseManifestTip("# tip abc\n"), "");
}

BOOST_AUTO_TEST_CASE(manifest_url_must_be_official_release)
{
    BOOST_CHECK(Bootstrap::IsOfficialReleaseUrl("https://github.com/INNOVA-FOUNDATION/INNOVA/releases/latest/download/innovabootstrap.sha256"));
    BOOST_CHECK(Bootstrap::IsOfficialReleaseUrl("https://github.com/innova-foundation/innova/releases/download/v5.2.0.5/innovabootstrap.sha256"));
    BOOST_CHECK(!Bootstrap::IsOfficialReleaseUrl("https://github.com/someone/INNOVA/releases/download/v1/innovabootstrap.sha256"));
    BOOST_CHECK(!Bootstrap::IsOfficialReleaseUrl("https://github.com/INNOVA-FOUNDATION/INNOVA-fork/releases/download/v1/innovabootstrap.sha256"));
    BOOST_CHECK(!Bootstrap::IsOfficialReleaseUrl("https://objects.githubusercontent.com/x/innovabootstrap.sha256"));
    BOOST_CHECK(!Bootstrap::IsOfficialReleaseUrl("https://github.com/INNOVA-FOUNDATION/INNOVA/releases/download/../../../evil/x/innovabootstrap.sha256"));
    BOOST_CHECK(!Bootstrap::IsOfficialReleaseUrl("https://github.com/INNOVA-FOUNDATION/INNOVA/releases/download/v1/innovabootstrap.sha256?x=1"));
    BOOST_CHECK(!Bootstrap::IsOfficialReleaseUrl("http://github.com/INNOVA-FOUNDATION/INNOVA/releases/download/v1/innovabootstrap.sha256"));
    BOOST_CHECK(!Bootstrap::IsOfficialReleaseUrl("https://github.com/INNOVA-FOUNDATION/INNOVA/blob/master/x"));
}

BOOST_AUTO_TEST_CASE(staged_chain_gated_on_tip_and_checkpoints)
{
    Dirs d;
    const fs::path db = d.root / "chain";
    const std::vector<uint256> v = WriteChain(db, 6);
    const std::string tip = v[6].GetHex();
    std::map<int, uint256> cp;
    cp[0] = v[0];
    cp[4] = v[4];
    cp[6] = v[6];
    // Tip equal to a checkpoint, named by the manifest or not
    BOOST_CHECK(Bootstrap::CheckStagedChain(db, cp, tip));
    BOOST_CHECK(Bootstrap::CheckStagedChain(db, cp, ""));
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, cp, v[5].GetHex()));
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, cp, "zz"));
    // Later checkpoints come from network sync
    std::map<int, uint256> above = cp;
    above[9] = uint256(8);
    BOOST_CHECK(Bootstrap::CheckStagedChain(db, above, tip));
    // Tip not a checkpoint: refused unless the test override is set
    std::map<int, uint256> below = cp;
    below.erase(6);
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, below, tip));
    BOOST_CHECK(Bootstrap::CheckStagedChain(db, below, tip, true));
    std::map<int, uint256> other = cp;
    other[6] = v[5];
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, other, tip));
    std::map<int, uint256> wrong = cp;
    wrong[4] = v[3];
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, wrong, tip));
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, wrong, tip, true));
    std::map<int, uint256> lower = cp;
    lower[2] = uint256(7);
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, lower, tip));
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, lower, tip, true));
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, std::map<int, uint256>(), tip));
    BOOST_CHECK(!Bootstrap::CheckStagedChain(db, std::map<int, uint256>(), tip, true));
    BOOST_CHECK(!Bootstrap::CheckStagedChain(d.root / "nochain", cp, tip));
}

BOOST_AUTO_TEST_CASE(staged_index_entries_must_hash_to_their_keys)
{
    Dirs d;
    const fs::path dir = d.root / "forged";
    const std::vector<uint256> v = WriteChain(dir, 6);
    std::map<int, uint256> cp;
    cp[0] = v[0];
    cp[6] = v[6];
    BOOST_CHECK(Bootstrap::CheckStagedChain(dir, cp, ""));
    // A forged entry filed under the checkpoint hash
    leveldb::Options options;
    leveldb::DB* db = nullptr;
    BOOST_REQUIRE(leveldb::DB::Open(options, dir.string(), &db).ok());
    CDiskBlockIndex di;
    di.nHeight = 6;
    di.hashPrev = v[5];
    di.nTime = 1;
    CDataStream k(SER_DISK, CLIENT_VERSION), val(SER_DISK, CLIENT_VERSION);
    k << std::make_pair(std::string("blockindex"), v[6]);
    val << di;
    db->Put(leveldb::WriteOptions(), leveldb::Slice(&k[0], k.size()), leveldb::Slice(&val[0], val.size()));
    delete db;
    BOOST_CHECK(!Bootstrap::CheckStagedChain(dir, cp, ""));
    BOOST_CHECK(!Bootstrap::CheckStagedChain(dir, cp, "", true));
}

namespace {

const std::string REL = "https://github.com/INNOVA-FOUNDATION/INNOVA/releases/download/v5.2.0.5/";
const std::string API = "https://api.github.com/repos/innova-foundation/innova/releases/tags/v5.2.0.5";

struct Hook
{
    std::map<std::string, std::string> m;
    std::vector<std::string> vAsked;
    Hook()
    {
        Bootstrap::SetFetchHook([this](const std::string& url, std::string& body) {
            vAsked.push_back(url);
            std::map<std::string, std::string>::const_iterator it = m.find(url);
            if (it == m.end())
                return false;
            body = it->second;
            return true;
        });
    }
    ~Hook() { Bootstrap::SetFetchHook(Bootstrap::FetchHook()); }
};

std::string Asset(const std::string& name, const std::string& digest)
{
    return "{\"url\":\"https://api.github.com/x\",\"name\":\"" + name + "\",\"uploader\":{\"login\":\"a\",\"url\":\"u\"}," +
           "\"size\":1,\"digest\":\"" + digest + "\",\"browser_download_url\":\"" +
           "https://github.com/INNOVA-FOUNDATION/INNOVA/releases/download/v5.2.0.5/" + name + "\"}";
}

}

BOOST_AUTO_TEST_CASE(checksum_file_verifies_parts_and_whole)
{
    Parts p({300000, 200001});
    Hook h;
    const std::string manifest = "# height 6\n# tip " + std::string(64, 'c') + "\n" +
        Sha(p.vBody[0]) + "  innovabootstrap.zip.001\n" + Sha(p.vBody[1]) + "  innovabootstrap.zip.002\n" +
        Sha(p.joined) + "  innovabootstrap.zip\n";
    h.m[REL + "innovabootstrap.sha256"] = manifest;
    Bootstrap::ReleaseChecksums sums;
    BOOST_REQUIRE(Bootstrap::ResolveChecksums(REL + "innovabootstrap.sha256", sums));
    BOOST_CHECK(!sums.fFromApi);
    BOOST_CHECK_EQUAL(sums.strBase, REL);
    BOOST_CHECK_EQUAL(sums.nHeight, 6);
    BOOST_CHECK_EQUAL(sums.strTip, std::string(64, 'c'));
    BOOST_CHECK_EQUAL(h.vAsked.size(), 1u);
    BOOST_REQUIRE_EQUAL(sums.mapParts.size(), 2u);
    p.vSpec[0].hash = sums.mapParts["innovabootstrap.zip.001"];
    p.vSpec[1].hash = sums.mapParts["innovabootstrap.zip.002"];
    BOOST_CHECK(p.Run(2, 65536, sums.strZipHash) == Bootstrap::DL_OK);
    fs::remove(p.Zip());
    fs::remove(p.State());
    // A part or the joined file differing from the checksum file
    p.vSpec[1].hash = Sha("x");
    BOOST_CHECK(p.Run(2, 65536, sums.strZipHash) == Bootstrap::DL_BADHASH);
    p.vSpec[1].hash = sums.mapParts["innovabootstrap.zip.002"];
    BOOST_CHECK(p.Run(2, 65536, Sha("y")) == Bootstrap::DL_BADHASH);
    // Malformed or foreign lines refuse without a fallback
    h.m[REL + "innovabootstrap.sha256"] = manifest + "zz  innovabootstrap.zip.003\n";
    BOOST_CHECK(!Bootstrap::ResolveChecksums(REL + "innovabootstrap.sha256", sums));
    h.m[REL + "innovabootstrap.sha256"] = manifest + Sha("z") + "  evil.sh\n";
    BOOST_CHECK(!Bootstrap::ResolveChecksums(REL + "innovabootstrap.sha256", sums));
    // A repeated part or joined-file line
    h.m[REL + "innovabootstrap.sha256"] = manifest + Sha("z") + "  innovabootstrap.zip.002\n";
    BOOST_CHECK(!Bootstrap::ResolveChecksums(REL + "innovabootstrap.sha256", sums));
    h.m[REL + "innovabootstrap.sha256"] = manifest + Sha("z") + "  innovabootstrap.zip\n";
    BOOST_CHECK(!Bootstrap::ResolveChecksums(REL + "innovabootstrap.sha256", sums));
    BOOST_CHECK(std::find(h.vAsked.begin(), h.vAsked.end(), API) == h.vAsked.end());
}

BOOST_AUTO_TEST_CASE(missing_checksum_file_uses_release_digests)
{
    Parts p({300000, 200001});
    Hook h;
    h.m[API] = "{\"tag_name\":\"v5.2.0.5\",\"assets\":[" +
        Asset("innova-linux.tar.gz", "sha256:" + Sha("other")) + "," +
        Asset("innovabootstrap.zip.001", "sha256:" + Sha(p.vBody[0])) + "," +
        Asset("innovabootstrap.zip.002", "sha256:" + boost::to_upper_copy(Sha(p.vBody[1]))) + "],\"body\":\"notes\"}";
    Bootstrap::ReleaseChecksums sums;
    BOOST_REQUIRE(Bootstrap::ResolveChecksums(REL + "innovabootstrap.sha256", sums));
    BOOST_CHECK(sums.fFromApi);
    BOOST_CHECK_EQUAL(sums.strBase, REL);
    BOOST_CHECK_EQUAL(sums.nHeight, -1);
    BOOST_CHECK(sums.strTip.empty());
    BOOST_CHECK(sums.strZipHash.empty());
    BOOST_REQUIRE_EQUAL(sums.mapParts.size(), 2u);
    BOOST_CHECK_EQUAL(sums.mapParts["innovabootstrap.zip.002"], Sha(p.vBody[1]));
    BOOST_REQUIRE_EQUAL(h.vAsked.size(), 2u);
    BOOST_CHECK_EQUAL(h.vAsked[1], API);
    p.vSpec[0].hash = sums.mapParts["innovabootstrap.zip.001"];
    p.vSpec[1].hash = sums.mapParts["innovabootstrap.zip.002"];
    fs::create_directories(p.Zip().parent_path());
    BOOST_CHECK(Bootstrap::DownloadParts(p.vSpec, sums.strZipHash, p.Zip(), p.State(), 2, 65536, nullptr, true) == Bootstrap::DL_OK);
    BOOST_CHECK(Get(p.Zip()) == p.joined);
    fs::remove(p.Zip());
    fs::remove(p.State());
    p.vSpec[0].hash = Sha("x");
    BOOST_CHECK(Bootstrap::DownloadParts(p.vSpec, "", p.Zip(), p.State(), 2, 65536, nullptr, true) == Bootstrap::DL_BADHASH);

    // The latest-release manifest falls back to the latest-release API
    h.m["https://api.github.com/repos/innova-foundation/innova/releases/latest"] = h.m[API];
    BOOST_CHECK(Bootstrap::ResolveChecksums("https://github.com/INNOVA-FOUNDATION/INNOVA/releases/latest/download/innovabootstrap.sha256", sums));
    BOOST_CHECK_EQUAL(sums.strBase, REL);
}

BOOST_AUTO_TEST_CASE(release_digests_refused_when_unusable)
{
    Bootstrap::ReleaseChecksums sums;
    const std::string part = Asset("innovabootstrap.zip.001", "sha256:" + Sha("a"));
    BOOST_CHECK(Bootstrap::ParseReleaseDigests("{\"assets\":[" + part + "]}", "v5.2.0.5", sums));
    // No digest, a non-sha256 digest, another tag, another repository, no parts
    BOOST_CHECK(!Bootstrap::ParseReleaseDigests("{\"assets\":[" + Asset("innovabootstrap.zip.001", "") + "]}", "", sums));
    BOOST_CHECK(!Bootstrap::ParseReleaseDigests("{\"assets\":[" + Asset("innovabootstrap.zip.001", "sha1:" + std::string(40, 'a')) + "]}", "", sums));
    BOOST_CHECK(!Bootstrap::ParseReleaseDigests("{\"assets\":[" + Asset("innovabootstrap.zip.001", "blake3:" + Sha("a")) + "]}", "", sums));
    BOOST_CHECK(!Bootstrap::ParseReleaseDigests("{\"assets\":[" + part + "]}", "v9", sums));
    std::string foreign = part;
    boost::replace_all(foreign, "INNOVA-FOUNDATION/INNOVA", "someone/INNOVA");
    BOOST_CHECK(!Bootstrap::ParseReleaseDigests("{\"assets\":[" + foreign + "]}", "", sums));
    std::string sameLength = part;
    boost::replace_all(sameLength, "INNOVA-FOUNDATION/INNOVA", "INNOVA-FOUNDATIOX/INNOVA");
    BOOST_CHECK(!Bootstrap::ParseReleaseDigests("{\"assets\":[" + sameLength + "]}", "", sums));
    BOOST_CHECK(!Bootstrap::ParseReleaseDigests("{\"assets\":[" + Asset("innova.tar.gz", "sha256:" + Sha("a")) + "]}", "", sums));
    BOOST_CHECK(!Bootstrap::ParseReleaseDigests("{\"assets\":[" + part + "," + part + "]}", "", sums));
    BOOST_CHECK(!Bootstrap::ParseReleaseDigests("", "", sums));

    // Neither the checksum file nor the API answers
    Hook h;
    BOOST_CHECK(!Bootstrap::ResolveChecksums(REL + "innovabootstrap.sha256", sums));
    BOOST_CHECK_EQUAL(h.vAsked.size(), 2u);
    BOOST_CHECK(sums.mapParts.empty());
    // The API answers without usable digests
    h.m[API] = "{\"assets\":[" + Asset("innovabootstrap.zip.001", "") + "]}";
    BOOST_CHECK(!Bootstrap::ResolveChecksums(REL + "innovabootstrap.sha256", sums));
    // Never fetched from outside the official release URLs
    h.vAsked.clear();
    BOOST_CHECK(!Bootstrap::ResolveChecksums("https://github.com/someone/INNOVA/releases/download/v1/innovabootstrap.sha256", sums));
    BOOST_CHECK(!Bootstrap::ResolveChecksums("https://example.com/innovabootstrap.sha256", sums));
    BOOST_CHECK(!Bootstrap::ResolveChecksums(REL + "innovabootstrap.zip.001", sums));
    BOOST_CHECK(h.vAsked.empty());
}

BOOST_AUTO_TEST_CASE(release_api_url_follows_the_manifest)
{
    std::string tag;
    BOOST_CHECK_EQUAL(Bootstrap::ReleaseApiUrl(REL + "innovabootstrap.sha256", tag), API);
    BOOST_CHECK_EQUAL(tag, "v5.2.0.5");
    BOOST_CHECK_EQUAL(Bootstrap::ReleaseApiUrl("https://github.com/INNOVA-FOUNDATION/INNOVA/releases/latest/download/innovabootstrap.sha256", tag),
                      Bootstrap::GITHUB_API_LATEST);
    BOOST_CHECK(tag.empty());
    BOOST_CHECK(Bootstrap::IsUrlAllowed(API));
    BOOST_CHECK_EQUAL(Bootstrap::ReleaseApiUrl("https://github.com/someone/INNOVA/releases/download/v1/innovabootstrap.sha256", tag), "");
    BOOST_CHECK_EQUAL(Bootstrap::ReleaseApiUrl(REL + "x/innovabootstrap.sha256", tag), "");
    BOOST_CHECK_EQUAL(Bootstrap::ReleaseApiUrl(REL + "innovabootstrap.zip.001", tag), "");
}

BOOST_AUTO_TEST_CASE(dump_destination_confined_to_datadir)
{
    Dirs d;
    fs::path out;
    BOOST_CHECK(Bootstrap::ConfineToDataDir(d.data, "dump.dat", out));
    BOOST_CHECK(out == fs::canonical(d.data) / "dump.dat");
    BOOST_CHECK(Bootstrap::ConfineToDataDir(d.data, d.data.string(), out));
    BOOST_CHECK(out == fs::canonical(d.data) / "bootstrap.dat");
    BOOST_CHECK(Bootstrap::ConfineToDataDir(d.data, "smsgDB/x.dat", out));
    BOOST_CHECK(!Bootstrap::ConfineToDataDir(d.data, "../escape.dat", out));
    BOOST_CHECK(!Bootstrap::ConfineToDataDir(d.data, (d.root / "escape.dat").string(), out));
    BOOST_CHECK(!Bootstrap::ConfineToDataDir(d.data, "wallet.dat", out));
    BOOST_CHECK(!Bootstrap::ConfineToDataDir(d.data, "blk0001.dat", out));
    BOOST_CHECK(!Bootstrap::ConfineToDataDir(d.data, "nodir/x.dat", out));
    BOOST_CHECK(!Bootstrap::ConfineToDataDir(d.data, "", out));
#ifndef WIN32
    fs::create_symlink(d.root, d.data / "link");
    BOOST_CHECK(!Bootstrap::ConfineToDataDir(d.data, "link/escape.dat", out));
#endif
    Put(d.data / "bootstrap.dat", "old");
    BOOST_CHECK(Bootstrap::ConfineToDataDir(d.data, "bootstrap.dat", out));
}

BOOST_AUTO_TEST_CASE(reindex_stages_block_files_and_resumes)
{
    Dirs d;
    BOOST_CHECK_EQUAL(Bootstrap::ReadReindexState(d.data), "");
    // A crash after the first move: the state says stage, one file already aside.
    fs::create_directories(d.data / Bootstrap::REINDEX_DIRNAME);
    Put(d.data / Bootstrap::REINDEX_DIRNAME / Bootstrap::REINDEX_STATE, "stage\n");
    fs::rename(d.data / "blk0002.dat", d.data / Bootstrap::REINDEX_DIRNAME / "blk0002.dat");
    std::string strError;
    BOOST_REQUIRE(Bootstrap::StageReindex(d.data, strError));
    BOOST_CHECK_EQUAL(Bootstrap::ReadReindexState(d.data), "import");
    std::vector<fs::path> v = Bootstrap::ReindexFiles(d.data);
    BOOST_REQUIRE_EQUAL(v.size(), 3u);
    BOOST_CHECK_EQUAL(v[0].filename().string(), "blk0001.dat");
    BOOST_CHECK_EQUAL(v[2].filename().string(), "blk0003.dat");
    BOOST_CHECK_EQUAL(Get(v[1]), "old2");
    BOOST_CHECK(!fs::exists(d.data / "blk0001.dat"));
    BOOST_CHECK(!fs::exists(d.data / "txleveldb"));
    BOOST_CHECK(d.NoDerived());
    d.CheckKept();
    // Import in progress: new block files are never moved aside again.
    Put(d.data / "blk0001.dat", "rebuilt");
    BOOST_CHECK(Bootstrap::StageReindex(d.data, strError));
    BOOST_CHECK_EQUAL(Get(d.data / "blk0001.dat"), "rebuilt");
    BOOST_CHECK_EQUAL(Bootstrap::ReindexFiles(d.data).size(), 3u);
    BOOST_CHECK(Bootstrap::FinishReindex(d.data));
    BOOST_CHECK(!fs::exists(d.data / Bootstrap::REINDEX_DIRNAME));
    BOOST_CHECK(fs::exists(d.data / Bootstrap::RESCAN_FILENAME));
    BOOST_CHECK_EQUAL(Bootstrap::ReadReindexState(d.data), "");
    d.CheckKept();
}

BOOST_AUTO_TEST_CASE(uncheckpointed_tip_override_off_mainnet_only)
{
    const bool fTest = fTestNet, fReg = fRegTest;
    mapArgs["-bootstrapallowuncheckpointed"] = "1";
    fTestNet = false;
    fRegTest = false;
    BOOST_CHECK(!Bootstrap::AllowUncheckpointedTip());
    fTestNet = true;
    BOOST_CHECK(Bootstrap::AllowUncheckpointedTip());
    fTestNet = false;
    fRegTest = true;
    BOOST_CHECK(Bootstrap::AllowUncheckpointedTip());
    mapArgs.erase("-bootstrapallowuncheckpointed");
    BOOST_CHECK(!Bootstrap::AllowUncheckpointedTip());
    fTestNet = fTest;
    fRegTest = fReg;
}

BOOST_AUTO_TEST_SUITE_END()
