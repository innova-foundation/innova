// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>
#include <boost/filesystem.hpp>

#ifndef WIN32
#include <signal.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

#include "main.h"
#include "util.h"
#include "version.h"

namespace fs = boost::filesystem;

BOOST_AUTO_TEST_SUITE(block_file_io_tests)

namespace {

struct TempDir
{
    fs::path path;
    TempDir() : path(fs::temp_directory_path() / fs::unique_path("blockfile-%%%%%%%%")) { fs::create_directories(path); }
    ~TempDir() { boost::system::error_code ec; fs::remove_all(path, ec); }
};

CBlock BigBlock(size_t nScript)
{
    CBlock block;
    CTransaction tx;
    CScript script;
    script << std::vector<unsigned char>(nScript, 0x51);
    tx.vout.push_back(CTxOut(1, script));
    block.vtx.push_back(tx);
    return block;
}

void WriteBytes(const fs::path& p, size_t n)
{
    FILE* f = fopen(p.string().c_str(), "wb");
    BOOST_REQUIRE(f);
    std::vector<char> v(n, 'x');
    if (n)
        BOOST_REQUIRE_EQUAL(fwrite(&v[0], 1, n, f), n);
    fclose(f);
}

}

BOOST_AUTO_TEST_CASE(appended_block_lands_after_its_header)
{
    TempDir d;
    const fs::path p = d.path / "blk0001.dat";
    WriteBytes(p, 100);
    CBlock block = BigBlock(500);
    unsigned int nPos = 0;
    {
        CAutoFile f(fopen(p.string().c_str(), "ab"), SER_DISK, CLIENT_VERSION);
        BOOST_REQUIRE(!!f);
        BOOST_REQUIRE_EQUAL(fseek(f, 0, SEEK_END), 0);
        BOOST_CHECK(AppendBlockRecord(f, block, nPos));
    }
    BOOST_CHECK_EQUAL(nPos, 108u);
    BOOST_CHECK_EQUAL(fs::file_size(p), 108u + ::GetSerializeSize(block, SER_DISK, CLIENT_VERSION));
}

#ifndef WIN32
// A write that runs out of room must fail and leave no partial record behind.
BOOST_AUTO_TEST_CASE(failed_block_write_is_cut_back)
{
    TempDir d;
    const fs::path p = d.path / "blk0001.dat";
    WriteBytes(p, 100);
    CBlock block = BigBlock(20000);
    struct rlimit old;
    BOOST_REQUIRE_EQUAL(getrlimit(RLIMIT_FSIZE, &old), 0);
    void (*oldHandler)(int) = signal(SIGXFSZ, SIG_IGN);
    struct rlimit lim = old;
    lim.rlim_cur = 4096;
    BOOST_REQUIRE_EQUAL(setrlimit(RLIMIT_FSIZE, &lim), 0);
    bool fOk = true;
    {
        CAutoFile f(fopen(p.string().c_str(), "ab"), SER_DISK, CLIENT_VERSION);
        if (!!f && fseek(f, 0, SEEK_END) == 0)
        {
            unsigned int nPos = 0;
            fOk = AppendBlockRecord(f, block, nPos);
        }
    }
    setrlimit(RLIMIT_FSIZE, &old);
    signal(SIGXFSZ, oldHandler);
    BOOST_CHECK(!fOk);
    BOOST_CHECK_EQUAL(fs::file_size(p), 100u);
}

// Frame scanning past 4 GiB: a 32-bit position wrapped back to the start of the file.
BOOST_AUTO_TEST_CASE(frame_scan_crosses_four_gib)
{
    TempDir d;
    const fs::path p = d.path / "bootstrap.dat";
    const int64_t nMagicAt = (int64_t(1) << 32) + 16;
    {
        FILE* f = fopen(p.string().c_str(), "wb");
        BOOST_REQUIRE(f);
        BOOST_REQUIRE_EQUAL(fseeko(f, (off_t)nMagicAt, SEEK_SET), 0);
        BOOST_REQUIRE_EQUAL(fwrite(pchMessageStart, 1, 4, f), 4u);
        const char tail[16] = {0};
        BOOST_REQUIRE_EQUAL(fwrite(tail, 1, sizeof(tail), f), sizeof(tail));
        fclose(f);
    }
    FILE* f = fopen(p.string().c_str(), "rb");
    BOOST_REQUIRE(f);
    BOOST_CHECK_EQUAL(FindBlockFrameMagic(f, (int64_t(1) << 32) - 65536), nMagicAt + 4);
    BOOST_CHECK_EQUAL(FindBlockFrameMagic(f, nMagicAt + 4), -1);
    fclose(f);
    fs::remove(p);
}
#endif

BOOST_AUTO_TEST_CASE(missing_or_short_block_file_detected)
{
    TempDir d;
    WriteBytes(d.path / "blk0001.dat", 100);
    WriteBytes(d.path / "blk0002.dat", 100);
    std::map<unsigned int, uint64_t> m;
    std::string strError;
    m[1] = 100;
    m[2] = 50;
    BOOST_CHECK(CheckBlockFilesPresent(d.path, m, strError));
    m[2] = 101;
    BOOST_CHECK(!CheckBlockFilesPresent(d.path, m, strError));
    BOOST_CHECK(strError.find("blk0002.dat is truncated") != std::string::npos);
    m[2] = 1;
    m[3] = 1;
    BOOST_CHECK(!CheckBlockFilesPresent(d.path, m, strError));
    BOOST_CHECK(strError.find("blk0003.dat is missing") != std::string::npos);
}

// The import reports whether it reached the end, so an interrupted one is kept and resumed.
BOOST_AUTO_TEST_CASE(import_reports_completion)
{
    BOOST_REQUIRE(pindexGenesisBlock);
    CBlock genesis;
    BOOST_REQUIRE(genesis.ReadFromDisk(pindexGenesisBlock, true));
    TempDir d;
    const fs::path p = d.path / "bootstrap.dat";
    {
        CAutoFile f(fopen(p.string().c_str(), "wb"), SER_DISK, CLIENT_VERSION);
        BOOST_REQUIRE(!!f);
        f << FLATDATA(pchMessageStart) << f.GetSerializeSize(genesis) << genesis;
    }
    bool fComplete = false;
    BOOST_CHECK(LoadExternalBlockFile(fopen(p.string().c_str(), "rb"), false, &fComplete));
    BOOST_CHECK(fComplete);

    const bool fBefore = fRequestShutdown;
    fRequestShutdown = true;
    fComplete = true;
    BOOST_CHECK(!LoadExternalBlockFile(fopen(p.string().c_str(), "rb"), false, &fComplete));
    fRequestShutdown = fBefore;
    BOOST_CHECK(!fComplete);
}

BOOST_AUTO_TEST_SUITE_END()
