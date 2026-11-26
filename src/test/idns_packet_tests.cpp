// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// IDNS packet parser/encoder known answers, bounds, rate limit, onion checksum, value files.

#include <boost/test/unit_test.hpp>
#include <boost/filesystem.hpp>

#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include "idnsdescriptor.h"
#include "idnspacket.h"
#include "namecoin.h"

BOOST_AUTO_TEST_SUITE(idns_packet_tests)

namespace {

typedef std::vector<uint8_t> Bytes;

Bytes Query(const std::string& name, uint16_t qtype, uint16_t flags = 0x0100, uint16_t qclass = 1)
{
    Bytes q;
    const uint8_t hdr[12] = {0x12, 0x34, (uint8_t)(flags >> 8), (uint8_t)flags, 0, 1, 0, 0, 0, 0, 0, 0};
    q.assign(hdr, hdr + 12);
    size_t i = 0;
    while (i < name.size())
    {
        size_t j = name.find('.', i);
        if (j == std::string::npos)
            j = name.size();
        q.push_back((uint8_t)(j - i));
        q.insert(q.end(), name.begin() + i, name.begin() + j);
        i = j + 1;
    }
    q.push_back(0);
    q.push_back((uint8_t)(qtype >> 8));
    q.push_back((uint8_t)qtype);
    q.push_back((uint8_t)(qclass >> 8));
    q.push_back((uint8_t)qclass);
    return q;
}

struct Zone
{
    std::map<std::string, std::string> names;
    bool fBusy;
    std::vector<std::string> asked;
    Zone() : fBusy(false) {}
    IDnsLookupFn Fn()
    {
        return [this](const std::string& k, std::string& v) {
            asked.push_back(k);
            if (fBusy)
                return IDNS_LOOKUP_BUSY;
            std::map<std::string, std::string>::const_iterator it = names.find(k);
            if (it == names.end())
                return IDNS_LOOKUP_MISSING;
            v = it->second;
            return IDNS_LOOKUP_FOUND;
        };
    }
};

Bytes Ask(const Bytes& q, Zone& zone, const CIDnsZoneConfig& cfg = CIDnsZoneConfig(), size_t nCap = 512)
{
    Bytes out(nCap + 64, 0xee);
    const size_t n = IDnsBuildResponse(q.empty() ? NULL : &q[0], q.size(), &out[0], nCap, cfg, zone.Fn(), IDnsRandFn());
    BOOST_REQUIRE(n <= nCap && n <= IDNS_MAX_UDP);
    // Nothing is written past the reply.
    for (size_t i = n; i < out.size(); ++i)
        BOOST_REQUIRE_EQUAL(out[i], 0xee);
    out.resize(n);
    return out;
}

uint16_t U16(const Bytes& b, size_t off) { return (uint16_t)((b[off] << 8) | b[off + 1]); }
int Rcode(const Bytes& r) { return r[3] & 0xf; }
bool Tc(const Bytes& r) { return (r[2] & 0x02) != 0; }

Bytes Hex(const std::string& s)
{
    Bytes b;
    for (size_t i = 0; i + 1 < s.size(); i += 2)
    {
        if (s[i] == ' ')
        {
            --i;
            continue;
        }
        b.push_back((uint8_t)strtol(s.substr(i, 2).c_str(), NULL, 16));
    }
    return b;
}

// Walks every RR; true when all lie inside the reply and the counts match.
bool WellFormed(const Bytes& r, size_t nQEnd)
{
    size_t pos = nQEnd;
    const size_t nRR = U16(r, 6) + U16(r, 8);
    for (size_t i = 0; i < nRR; ++i)
    {
        if (pos + 12 > r.size())
            return false;
        const size_t rdlen = U16(r, pos + 10);
        pos += 12 + rdlen;
        if (pos > r.size())
            return false;
    }
    return pos == r.size();
}

} // namespace

BOOST_AUTO_TEST_CASE(a_record_known_answer)
{
    Zone zone;
    zone.names["example.coin"] = "A=1.2.3.4|TTL=60";
    const Bytes q = Query("example.coin", 1);
    const Bytes r = Ask(q, zone);
    Bytes expect = Hex("1234 8100 0001 0001 0000 0000");
    expect.insert(expect.end(), q.begin() + 12, q.end());
    const Bytes rr = Hex("c00c 0001 0001 0000003c 0004 01020304");
    expect.insert(expect.end(), rr.begin(), rr.end());
    BOOST_CHECK(r == expect);
    BOOST_CHECK_EQUAL(zone.asked.size(), 1U);
    BOOST_CHECK_EQUAL(zone.asked[0], "example.coin");
}

BOOST_AUTO_TEST_CASE(record_types_known_answers)
{
    Zone zone;
    zone.names["example.coin"] =
        "A=10.0.0.1|AAAA=2001:db8::1|NS=ns1.example.coin|CNAME=other.coin|PTR=p.coin|MX=mail.example.coin:10|TXT=hello world|TTL=7";
    const Bytes ttl = Hex("00000007");
    struct Case { uint16_t t; std::string rdata; };
    const Case cases[] = {
        {28, "0010 20010db8000000000000000000000001"},
        {2, "0012 036e7331076578616d706c6504636f696e00"},
        {5, "000c 056f7468657204636f696e00"},
        {12, "0008 017004636f696e00"},
        {15, "0015 000a 046d61696c076578616d706c6504636f696e00"},
        {16, "000c 0b68656c6c6f20776f726c64"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        const Bytes q = Query("example.coin", cases[i].t);
        const Bytes r = Ask(q, zone);
        BOOST_CHECK_EQUAL(Rcode(r), 0);
        BOOST_CHECK_EQUAL(U16(r, 6), 1);
        Bytes rr = Hex("c00c");
        rr.push_back((uint8_t)(cases[i].t >> 8));
        rr.push_back((uint8_t)cases[i].t);
        rr.push_back(0);
        rr.push_back(1);
        rr.insert(rr.end(), ttl.begin(), ttl.end());
        const Bytes rd = Hex(cases[i].rdata);
        rr.insert(rr.end(), rd.begin(), rd.end());
        BOOST_CHECK_MESSAGE(Bytes(r.begin() + q.size(), r.end()) == rr, "qtype " << cases[i].t);
    }
}

BOOST_AUTO_TEST_CASE(txt_is_split_into_character_strings_and_bad_names_skipped)
{
    Zone zone;
    zone.names["t.coin"] = "TXT=" + std::string(300, 'x');
    const Bytes q = Query("t.coin", 16);
    const Bytes r = Ask(q, zone);
    BOOST_REQUIRE_EQUAL(U16(r, 6), 1);
    const size_t rd = q.size() + 10;
    BOOST_CHECK_EQUAL(U16(r, rd), 302);
    BOOST_CHECK_EQUAL(r[rd + 2], 255);
    BOOST_CHECK_EQUAL(r[rd + 2 + 256], 45);

    // A label over 63 bytes or an empty label is not encoded.
    zone.names["n.coin"] = "NS=" + std::string(64, 'a') + ".coin,a..coin,ok.coin";
    const Bytes r2 = Ask(Query("n.coin", 2), zone);
    BOOST_CHECK_EQUAL(U16(r2, 6), 1);
    BOOST_CHECK(WellFormed(r2, Query("n.coin", 2).size()));
}

BOOST_AUTO_TEST_CASE(many_records_truncate_inside_512_bytes)
{
    Zone zone;
    std::string v = "A=";
    std::string v6 = "AAAA=";
    for (int i = 0; i < 64; ++i)
    {
        v += (i ? "," : "") + strprintf("10.0.%d.%d", i, i);
        v6 += (i ? "," : "") + strprintf("2001:db8::%x", i + 1);
    }
    zone.names["big.coin"] = v + "|" + v6;
    const uint16_t types[] = {1, 28, 255};
    for (size_t t = 0; t < 3; ++t)
    {
        const Bytes q = Query("big.coin", types[t]);
        const Bytes r = Ask(q, zone);
        BOOST_CHECK(r.size() <= 512);
        BOOST_CHECK(WellFormed(r, q.size()));
        if (types[t] != 255)
        {
            BOOST_CHECK(Tc(r));
            BOOST_CHECK(U16(r, 6) > 0 && U16(r, 6) < 64);
        }
        else
        {
            BOOST_CHECK(!Tc(r));
            BOOST_CHECK_EQUAL(U16(r, 6), 1);
            BOOST_CHECK_EQUAL(U16(r, q.size() + 2), 13); // HINFO
        }
    }
    // A smaller output cap is honoured too.
    const Bytes q = Query("big.coin", 1);
    const Bytes r = Ask(q, zone, CIDnsZoneConfig(), 100);
    BOOST_CHECK(Tc(r));
    BOOST_CHECK(WellFormed(r, q.size()));
}

BOOST_AUTO_TEST_CASE(malformed_questions_are_refused_in_bounds)
{
    Zone zone;
    zone.names["a.coin"] = "A=1.2.3.4";

    // Too short for a header, or a response: no reply.
    BOOST_CHECK(Ask(Bytes(11, 0), zone).empty());
    BOOST_CHECK(Ask(Query("a.coin", 1, 0x8100), zone).empty());

    // A label length past the end of the packet.
    Bytes q = Query("a.coin", 1);
    q.resize(13);
    q[12] = 60;
    Bytes r = Ask(q, zone);
    BOOST_CHECK_EQUAL(Rcode(r), 1);
    BOOST_CHECK_EQUAL(r.size(), 12U);

    // No terminator at all.
    q = Query("a.coin", 1);
    q.resize(q.size() - 5);
    BOOST_CHECK_EQUAL(Rcode(Ask(q, zone)), 1);

    // Missing qtype/qclass.
    q = Query("a.coin", 1);
    q.resize(q.size() - 2);
    BOOST_CHECK_EQUAL(Rcode(Ask(q, zone)), 1);

    // A compression pointer in the question.
    q = Query("a.coin", 1);
    q[12] = 0xc0;
    BOOST_CHECK_EQUAL(Rcode(Ask(q, zone)), 1);

    // Label types 0x40 and 0xc0 with enough printable bytes behind them to read as labels.
    for (int nType = 0x40; nType <= 0xc0; nType += 0x80)
    {
        q = Query("a.coin", 1);
        q.resize(12);
        q.push_back((uint8_t)nType);
        q.insert(q.end(), nType, 'x');
        q.push_back(0);
        q.push_back(0); q.push_back(1); q.push_back(0); q.push_back(1);
        r = Ask(q, zone);
        BOOST_CHECK_EQUAL(Rcode(r), 1);
        BOOST_CHECK_EQUAL(r.size(), 12U);
    }


    // Too many labels, and a name over 255 bytes.
    BOOST_CHECK_EQUAL(Rcode(Ask(Query("a.b.c.d.e.f.g.h.i.j.k", 1), zone)), 1);
    const std::string l63(63, 'x');
    BOOST_CHECK_EQUAL(Rcode(Ask(Query(l63 + "." + l63 + "." + l63 + "." + l63 + ".coin", 1), zone)), 1);

    // A dot inside a label.
    q = Query("a.coin", 1);
    q[13] = '.';
    BOOST_CHECK_EQUAL(Rcode(Ask(q, zone)), 1);

    // Counts that a query does not carry.
    q = Query("a.coin", 1);
    q[5] = 2;
    BOOST_CHECK_EQUAL(Rcode(Ask(q, zone)), 1);
    q = Query("a.coin", 1);
    q[5] = 0;
    BOOST_CHECK_EQUAL(Rcode(Ask(q, zone)), 1);
    q = Query("a.coin", 1);
    q[7] = 1;
    BOOST_CHECK_EQUAL(Rcode(Ask(q, zone)), 1);

    // Opcode and class.
    BOOST_CHECK_EQUAL(Rcode(Ask(Query("a.coin", 1, 0x1100), zone)), 4);
    BOOST_CHECK_EQUAL(Rcode(Ask(Query("a.coin", 1, 0x0100, 3), zone)), 4);

    // An oversized request (EDNS padding) is parsed up to its question.
    q = Query("a.coin", 1);
    q.resize(1000, 0);
    r = Ask(q, zone);
    BOOST_CHECK_EQUAL(Rcode(r), 0);
    BOOST_CHECK_EQUAL(U16(r, 6), 1);
    BOOST_CHECK(zone.asked.size() >= 1);
}

BOOST_AUTO_TEST_CASE(root_and_missing_names)
{
    Zone zone;
    const Bytes q = Query("", 1);
    BOOST_CHECK_EQUAL(q.size(), 17U);
    Bytes r = Ask(q, zone);
    BOOST_CHECK_EQUAL(Rcode(r), 3);
    BOOST_CHECK_EQUAL(U16(r, 4), 1);
    BOOST_CHECK(zone.asked.empty());

    r = Ask(Query("nothere.coin", 1), zone);
    BOOST_CHECK_EQUAL(Rcode(r), 3);
    zone.fBusy = true;
    r = Ask(Query("nothere.coin", 1), zone);
    BOOST_CHECK_EQUAL(Rcode(r), 2);
    BOOST_CHECK_EQUAL(U16(r, 6), 0);
}

BOOST_AUTO_TEST_CASE(names_are_lowercased_and_question_echoed)
{
    Zone zone;
    zone.names["example.coin"] = "A=1.2.3.4";
    const Bytes q = Query("ExAmple.COIN", 1);
    const Bytes r = Ask(q, zone);
    BOOST_CHECK_EQUAL(Rcode(r), 0);
    BOOST_CHECK(Bytes(r.begin() + 12, r.begin() + q.size()) == Bytes(q.begin() + 12, q.end()));
}

BOOST_AUTO_TEST_CASE(gateway_suffix_allowed_tlds_and_local_names)
{
    Zone zone;
    zone.names["example.coin"] = "A=1.2.3.4";
    CIDnsZoneConfig cfg;
    cfg.strGwSuffix = NormalizeIDnsGwSuffix("GW.example.com.");
    BOOST_CHECK_EQUAL(cfg.strGwSuffix, ".gw.example.com");
    Bytes r = Ask(Query("example.coin.gw.example.com", 1), zone, cfg);
    BOOST_CHECK_EQUAL(Rcode(r), 0);
    BOOST_CHECK_EQUAL(U16(r, 6), 1);
    BOOST_CHECK_EQUAL(Rcode(Ask(Query("gw.example.com", 1), zone, cfg)), 3);

    cfg = CIDnsZoneConfig();
    cfg.setAllowedTld = ParseIDnsAllowedTlds(".coin| .INN");
    BOOST_CHECK_EQUAL(cfg.setAllowedTld.size(), 2U);
    BOOST_CHECK(cfg.setAllowedTld.count("inn"));
    BOOST_CHECK_EQUAL(Rcode(Ask(Query("example.coin", 1), zone, cfg)), 0);
    zone.names["example.bit"] = "A=1.2.3.4";
    BOOST_CHECK_EQUAL(Rcode(Ask(Query("example.bit", 1), zone, cfg)), 3);
    BOOST_CHECK_EQUAL(Rcode(Ask(Query("coin", 1), zone, cfg)), 3);

    cfg.mapLocal = ParseIDnsLocalConfig("; comment\nrouter=A=192.168.1.1\r\n#x=y\nbad\n");
    BOOST_CHECK_EQUAL(cfg.mapLocal.size(), 1U);
    zone.asked.clear();
    r = Ask(Query("router", 1), zone, cfg);
    BOOST_CHECK_EQUAL(Rcode(r), 0);
    BOOST_CHECK_EQUAL(U16(r, 6), 1);
    BOOST_CHECK(zone.asked.empty());
}

BOOST_AUTO_TEST_CASE(subdomain_step_down_and_referral)
{
    Zone zone;
    zone.names["example.coin"] = "A=1.1.1.1|SD=www|NS=ns.example.coin";
    zone.names["www.example.coin"] = "A=2.2.2.2";
    Bytes q = Query("www.example.coin", 1);
    Bytes r = Ask(q, zone);
    BOOST_CHECK_EQUAL(U16(r, 6), 1);
    BOOST_CHECK(Bytes(r.end() - 4, r.end()) == Hex("02020202"));

    // Not delegated down: referral to the parent's NS, owner pointing at "example".
    q = Query("ftp.example.coin", 1);
    r = Ask(q, zone);
    BOOST_CHECK_EQUAL(Rcode(r), 0);
    BOOST_CHECK_EQUAL(U16(r, 6), 0);
    BOOST_CHECK_EQUAL(U16(r, 8), 1);
    BOOST_CHECK_EQUAL(U16(r, q.size()), 0xc000 | 16);
    BOOST_CHECK(WellFormed(r, q.size()));

    // No NS either: answered for the parent.
    zone.names["plain.coin"] = "A=3.3.3.3";
    r = Ask(Query("x.plain.coin", 1), zone);
    BOOST_CHECK_EQUAL(U16(r, 6), 1);
    BOOST_CHECK(Bytes(r.end() - 4, r.end()) == Hex("03030303"));
}

BOOST_AUTO_TEST_CASE(value_tokens)
{
    BOOST_CHECK(IDnsValueTokens("A=1,2|B=3", "A", true) == std::vector<std::string>({"1", "2"}));
    BOOST_CHECK(IDnsValueTokens("~;A=1,2;B=3", "B", true) == std::vector<std::string>({"3"}));
    BOOST_CHECK(IDnsValueTokens("A=~/1/2", "A", true) == std::vector<std::string>({"1", "2"}));
    BOOST_CHECK(IDnsValueTokens("AA=1", "A", true).empty());
    BOOST_CHECK(IDnsValueTokens("~", "A", true).empty());
    BOOST_CHECK(IDnsValueTokens("A=~", "A", true).empty());
    BOOST_CHECK(IDnsValueTokens("TTL=5,6", "TTL", false) == std::vector<std::string>({"5,6"}));
    std::string many = "A=";
    for (int i = 0; i < 100; ++i)
        many += "x,";
    BOOST_CHECK_EQUAL(IDnsValueTokens(many, "A", true).size(), IDNS_MAX_TOKENS);
}

BOOST_AUTO_TEST_CASE(rate_limiter_caps_one_source)
{
    CIDnsRateLimiter limiter(12345);
    const uint32_t a = 0x0100007f, b = 0x0200000a;
    const int64_t t = 1000000;
    int nAllowed = 0;
    for (int i = 0; i < 1000; ++i)
        if (limiter.Allow(a, t))
        {
            ++nAllowed;
            limiter.Charge(a, 512);
        }
    BOOST_CHECK(nAllowed > 0);
    BOOST_CHECK(nAllowed < 100);
    BOOST_CHECK(limiter.Allow(b, t));
    // The budget recovers after the decay window.
    BOOST_CHECK(limiter.Allow(a, t + 64 * 16));
}

BOOST_AUTO_TEST_CASE(onion_v3_checksum_is_verified)
{
    std::string strErr;
    const std::string good = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    BOOST_CHECK_MESSAGE(IsIDnsOnionV3Host(good, strErr), strErr);
    std::string bad = good;
    bad[10] = bad[10] == 'a' ? 'b' : 'a';
    BOOST_CHECK(!IsIDnsOnionV3Host(bad, strErr));
    BOOST_CHECK(strErr.find("checksum") != std::string::npos);
    std::string strValue;
    BOOST_CHECK(!BuildIDnsRendezvous(bad, 80, strValue, strErr));

    // Each checksum byte alone: char 52 holds bits 260-264 (its value bit 1 is byte 32 only),
    // char 53 bits 265-269 (byte 33 only).
    static const std::string b32 = "abcdefghijklmnopqrstuvwxyz234567";
    std::string bad0 = good, bad1 = good;
    bad0[52] = b32[b32.find(good[52]) ^ 2];
    bad1[53] = b32[b32.find(good[53]) ^ 1];
    BOOST_CHECK(!IsIDnsOnionV3Host(bad0, strErr));
    BOOST_CHECK(strErr.find("checksum") != std::string::npos);
    BOOST_CHECK(!IsIDnsOnionV3Host(bad1, strErr));
    BOOST_CHECK(strErr.find("checksum") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(name_value_files_are_confined_to_the_data_dir)
{
    namespace fs = boost::filesystem;
    const fs::path dir = fs::temp_directory_path() / fs::unique_path("idns-values-%%%%%%%%");
    fs::create_directories(dir / NAME_VALUE_DIR / "sub");
    std::ofstream(( dir / NAME_VALUE_DIR / "v.txt").string().c_str()) << "A=1.2.3.4";
    std::ofstream(( dir / NAME_VALUE_DIR / "sub" / "w.txt").string().c_str()) << "B";
    std::ofstream(( dir / "wallet.dat").string().c_str()) << "secret";
    std::ofstream(( dir / NAME_VALUE_DIR / "big").string().c_str()) << std::string(MAX_VALUE_LENGTH + 1, 'x');
    boost::system::error_code ec;
    fs::create_symlink(dir / "wallet.dat", dir / NAME_VALUE_DIR / "link", ec);

    std::vector<unsigned char> v;
    std::string strErr;
    BOOST_CHECK(ReadNameValueFile(dir, "v.txt", v, strErr));
    BOOST_CHECK(std::string(v.begin(), v.end()) == "A=1.2.3.4");
    BOOST_CHECK(ReadNameValueFile(dir, "sub/w.txt", v, strErr));
    BOOST_CHECK(!ReadNameValueFile(dir, "../wallet.dat", v, strErr));
    BOOST_CHECK(!ReadNameValueFile(dir, (dir / "wallet.dat").string(), v, strErr));
    BOOST_CHECK(!ReadNameValueFile(dir, "/etc/hosts", v, strErr));
    BOOST_CHECK(!ReadNameValueFile(dir, "", v, strErr));
    BOOST_CHECK(!ReadNameValueFile(dir, "sub", v, strErr));
    BOOST_CHECK(!ReadNameValueFile(dir, "big", v, strErr));
    if (!ec)
        BOOST_CHECK(!ReadNameValueFile(dir, "link", v, strErr));
    fs::remove_all(dir);
    BOOST_CHECK(!ReadNameValueFile(dir, "v.txt", v, strErr));
}

BOOST_AUTO_TEST_SUITE_END()
