#include <boost/test/unit_test.hpp>

#include "nyxembed.h"
#include "nyxext.h"
#include "nyxgroup.h"
#include "nyxidentity.h"
#include "base58.h"
#include "init.h"
#include "smessage.h"
#include "util.h"
#include "json/json_spirit_utils.h"

#include <algorithm>
#include <boost/filesystem.hpp>
#include <map>
#include <memory>
#include <stdio.h>
#include <string.h>

extern leveldb::DB* smsgDB;

BOOST_AUTO_TEST_SUITE(nyx_group_tests)

static std::string Addr(char c)
{
    return std::string("i") + std::string(33, c);
}

static const std::string O = Addr('o');
static const std::string A = Addr('a');
static const std::string B = Addr('b');
static const std::string X = Addr('x');
static const unsigned char RND[16] = {7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
static const std::string RNDHEX = "070102030405060708090a0b0c0d0e0f";

// Fake signatures: (digest, sig) -> signer.
static std::map<std::string, std::string> g_sigs;
static std::string DigestHex(const unsigned char d[32])
{
    static const char* x = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 32; i++)
    {
        s.push_back(x[d[i] >> 4]);
        s.push_back(x[d[i] & 15]);
    }
    return s;
}
static size_t g_recovers = 0;
static std::string FakeRecover(const unsigned char d[32], const std::string& sig)
{
    g_recovers++;
    std::map<std::string, std::string>::const_iterator it = g_sigs.find(DigestHex(d) + sig);
    return it == g_sigs.end() ? std::string() : it->second;
}
struct FakeSigs
{
    FakeSigs() { NyxGroupSetRecover(FakeRecover); }
    ~FakeSigs() { NyxGroupSetRecover(0); }
};
static void Sign(NyxGroupRec& g, const std::string& who)
{
    static int n = 0;
    char buf[16];
    snprintf(buf, sizeof(buf), "%08x", ++n);
    g.sig = std::string(122, '0') + buf;
    unsigned char d[32];
    NyxGroupDigest(g, d);
    g_sigs[DigestHex(d) + g.sig] = who;
}

static NyxGroupRec Roster(int epoch, const std::vector<std::string>& m, const std::string& name = "team",
                          const std::string& creator = O)
{
    NyxGroupRec g;
    g.creator = creator;
    g.createTime = 1000;
    g.rnd = RNDHEX;
    g.epoch = epoch;
    g.op = NYX_GOP_ROSTER;
    g.name = name;
    g.members = m;
    g.gid = NyxNewGroupId(creator, 1000, RND, name, m);
    return g;
}

static const NyxGroupRec G0 = Roster(0, {O, A});
static const std::string GID = G0.gid;

// Chained op on top of a state, signed by who.
static NyxGroupRec Next(const NyxGroupState& s, int op, const std::string& arg, const std::string& who)
{
    NyxGroupRec g;
    g.gid = s.gid;
    g.epoch = s.epoch + 1;
    g.op = op;
    g.prev = s.head;
    if (op == NYX_GOP_RENAME)
        g.name = arg;
    else
        g.addr = arg;
    Sign(g, who);
    return g;
}

static NyxGroupRec Op(int epoch, int op, const std::string& addr = std::string())
{
    NyxGroupRec g;
    g.gid = GID;
    g.epoch = epoch;
    g.op = op;
    g.addr = addr;
    if (op == NYX_GOP_RENAME)
        g.name = addr;
    if (op == NYX_GOP_MSG || op == NYX_GOP_SYNC)
        g.prev = std::string(32, 'a');
    if (NyxGroupOpSigned(op))
    {
        g.prev = std::string(32, 'a');
        Sign(g, O);
    }
    return g;
}

// Leave signed by who, pinned to the state's head.
static NyxGroupRec Leave(const NyxGroupState& s, const std::string& who)
{
    NyxGroupRec g;
    g.gid = s.gid;
    g.epoch = s.epoch;
    g.op = NYX_GOP_LEAVE;
    g.prev = s.head;
    Sign(g, who);
    return g;
}

static NyxGroupEvent Ev(const std::string& sender, int64_t ts, const std::string& mid, const NyxGroupRec& r)
{
    NyxGroupEvent e;
    e.sender = sender;
    e.ts = ts;
    e.mid = mid;
    e.rec = r;
    return e;
}

struct LegacyGroupPeers
{
    CWallet wallet;
    CWallet* savedWallet;
    leveldb::DB* savedDB;
    bool savedEnabled;
    std::vector<SecMsgAddress> savedAddresses;
    boost::filesystem::path dir;
    std::unique_ptr<leveldb::DB> dbs[3];
    std::string addresses[3];

    LegacyGroupPeers() : savedWallet(pwalletMain), savedDB(smsgDB), savedEnabled(fSecMsgEnabled),
                         savedAddresses(smsgAddresses)
    {
        pwalletMain = &wallet;
        fSecMsgEnabled = true;
        NyxGroupSetRecover(0);
    }

    ~LegacyGroupPeers()
    {
        smsgDB = savedDB;
        pwalletMain = savedWallet;
        fSecMsgEnabled = savedEnabled;
        smsgAddresses = savedAddresses;
        NyxGroupSetRecover(FakeRecover);
        for (auto& db : dbs)
            db.reset();
        if (!dir.empty())
            boost::filesystem::remove_all(dir);
    }

    void Init()
    {
        {
            LOCK(wallet.cs_wallet);
            for (auto& address : addresses)
            {
                CKey key;
                key.MakeNewKey(true);
                BOOST_REQUIRE(wallet.AddKeyPubKey(key, key.GetPubKey()));
                address = CBitcoinAddress(key.GetPubKey().GetID()).ToString();
            }
            wallet.mapAddressBook[CBitcoinAddress(addresses[0]).Get()] = "group";
        }
        dir = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("nyx-group-%%%%-%%%%");
        boost::filesystem::create_directories(dir);
        for (int i = 0; i < 3; ++i)
        {
            leveldb::Options options;
            options.create_if_missing = true;
            leveldb::DB* db = NULL;
            const auto status = leveldb::DB::Open(options, (dir / std::to_string(i)).string(), &db);
            dbs[i].reset(db);
            BOOST_REQUIRE_MESSAGE(status.ok(), status.ToString());
        }
        Select(0);
    }

    void Select(int i)
    {
        smsgDB = dbs[i].get();
        smsgAddresses.assign(1, SecMsgAddress(addresses[i], true, false));
    }

    void SignAs(NyxGroupRec& rec, const std::string& address)
    {
        CKeyID id;
        CKey key;
        BOOST_REQUIRE(CBitcoinAddress(address).GetKeyID(id));
        BOOST_REQUIRE(wallet.GetKey(id, key));
        unsigned char digest[32];
        NyxGroupDigest(rec, digest);
        uint256 hash;
        std::copy(digest, digest + 32, hash.begin());
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.SignCompact(hash, sig));
        rec.sig = HexStr(sig.begin(), sig.end());
    }

    void SendRecord(int from, int to, const NyxGroupRec& rec)
    {
        Select(from);
        std::string sender = addresses[from], recipient = addresses[to], error;
        std::string plain = NyxGroupPlain("team", "", rec, {}, SMSG_MAX_MSG_BYTES);
        BOOST_REQUIRE(!plain.empty());
        BOOST_REQUIRE_EQUAL(SecureMsgSend(sender, recipient, plain, error, 0, false), 0);
    }

    NyxGroupRec DecodeRecord(SecMsgStored stored)
    {
        unsigned char *header = NULL, *payload = NULL;
        uint32_t size = 0;
        MessageData msg;
        BOOST_REQUIRE(SecureMsgSplitStored(stored.vchMessage, header, payload, size));
        BOOST_REQUIRE_EQUAL(SecureMsgDecrypt(false, stored.sAddrTo, header, payload, size, msg), 0);
        std::string text, ext;
        NyxSplitPlain(SecureMsgPlaintext(msg), text, ext);
        const NyxRecords records = NyxParseRecords(ext);
        BOOST_REQUIRE(records.fGroup);
        return records.group;
    }

    std::vector<SecMsgStored> TakeQueue()
    {
        LOCK(cs_smsgDB);
        SecMsgDB db;
        BOOST_REQUIRE(db.Open("cw"));
        std::string prefix = "qm";
        unsigned char key[18];
        SecMsgStored stored;
        std::vector<SecMsgStored> out;
        std::vector<std::vector<unsigned char> > keys;
        std::unique_ptr<leveldb::Iterator> it(db.pdb->NewIterator(leveldb::ReadOptions()));
        while (db.NextSmesg(it.get(), prefix, key, stored))
        {
            out.push_back(stored);
            keys.push_back(std::vector<unsigned char>(key, key + sizeof(key)));
        }
        it.reset();
        for (auto& k : keys)
            BOOST_REQUIRE(db.EraseSmesg(k.data()));
        return out;
    }

    void Deliver(int i, std::vector<SecMsgStored> records, bool catchUp = true)
    {
        Select(i);
        for (auto& record : records)
        {
            if (record.sAddrTo != addresses[i])
                continue;
            unsigned char *header = NULL, *payload = NULL;
            uint32_t size = 0;
            BOOST_REQUIRE(SecureMsgSplitStored(record.vchMessage, header, payload, size));
            LOCK(cs_smsg);
            BOOST_REQUIRE_EQUAL(SecureMsgScanMessage(header, payload, size, false), 0);
        }
        if (catchUp)
            SecureMsgGroupCatchUp();
    }
};

struct V2GroupRows
{
    LegacyGroupPeers peers;
    bool savedV2;
    std::string local;
    unsigned char sk[32];
    uint64_t sequence;

    V2GroupRows() : savedV2(fNyxV2), sequence(0)
    {
        fNyxV2 = true;
        NyxIdForget();
    }

    ~V2GroupRows()
    {
        NyxIdForget();
        fNyxV2 = savedV2;
    }

    void Init()
    {
        peers.Init();
        json_spirit::Object out;
        std::string error;
        BOOST_REQUIRE(NyxIdKeyringInit(peers.addresses[1], NYX_MODE_CLASSICAL, out, error));
        CKeyID id;
        BOOST_REQUIRE(CBitcoinAddress(peers.addresses[1]).GetKeyID(id));
        local.assign((const char*)id.begin(), 20);
        LOCK(cs_smsgDB);
        std::string stored;
        BOOST_REQUIRE(smsgDB->Get(leveldb::ReadOptions(), "nyxsk", &stored).ok());
        BOOST_REQUIRE_EQUAL(stored.size(), 33u);
        BOOST_REQUIRE_EQUAL(stored[0], 0);
        memcpy(sk, stored.data() + 1, 32);
    }

    // Persist the same sealed row format used by group delivery.
    void Put(const std::string& sender, const NyxGroupRec& rec, bool outgoing = false,
             int64_t age = NYX_GROUP_HINT_MAX_AGE + 10)
    {
        CKeyID id;
        BOOST_REQUIRE(CBitcoinAddress(sender).GetKeyID(id));
        const auto gid = ParseHex(rec.gid);
        BOOST_REQUIRE_EQUAL(gid.size(), 32u);
        const int64_t received = GetTime() - age;
        unsigned char logical[16] = {0};
        ++sequence;
        memcpy(logical, &sequence, sizeof(sequence));
        std::string key = "nyg" + local + std::string((const char*)gid.data(), gid.size());
        for (int i = 7; i >= 0; --i)
            key.push_back((char)(received >> (8 * i)));
        key.append((const char*)logical, sizeof(logical));
        key.push_back((char)outgoing);
        key.append((const char*)id.begin(), 20);
        std::string value(1, (char)outgoing);
        value.append((const char*)id.begin(), 20);
        value.append(16, '\0');
        value.append((const char*)&received, sizeof(received));
        value.append((const char*)logical, sizeof(logical));
        value.push_back(NYX_MODE_CLASSICAL);
        value.append((const char*)gid.data(), gid.size());
        const std::string text = NyxGroupPlain("team", "", rec, {}, 4000);
        BOOST_REQUIRE(!text.empty());
        value.append(text);
        std::string sealed;
        BOOST_REQUIRE(NyxStoreSeal(sk, key, value, sealed));
        LOCK(cs_smsgDB);
        BOOST_REQUIRE(smsgDB->Put(leveldb::WriteOptions(), key, sealed).ok());
    }
};

BOOST_GLOBAL_FIXTURE(FakeSigs);

BOOST_AUTO_TEST_CASE(group_codec_roundtrip)
{
    std::vector<NyxGroupRec> recs;
    recs.push_back(Roster(0, {O, A, B}));
    recs.push_back(Op(3, NYX_GOP_ADD, X));
    recs.push_back(Op(4, NYX_GOP_REMOVE, A));
    recs.push_back(Op(5, NYX_GOP_LEAVE));
    recs.push_back(Op(6, NYX_GOP_RENAME, "new name"));
    recs.push_back(Op(7, NYX_GOP_OWNER, B));
    recs.push_back(Op(NYX_GROUP_OPS_MAX, NYX_GOP_MSG));
    recs.push_back(Op(3, NYX_GOP_SYNC));
    for (const NyxGroupRec& g : recs)
    {
        std::string s = NyxEncodeGroup(g);
        BOOST_REQUIRE(!s.empty());
        BOOST_CHECK(s.find('\0') == std::string::npos);
        NyxGroupRec d;
        BOOST_REQUIRE(NyxDecodeGroup(s, d));
        BOOST_CHECK_EQUAL(d.gid, g.gid);
        BOOST_CHECK_EQUAL(d.epoch, g.epoch);
        BOOST_CHECK_EQUAL(d.op, g.op);
        BOOST_CHECK_EQUAL(d.addr, g.op == NYX_GOP_RENAME ? std::string() : g.addr);
        BOOST_CHECK_EQUAL(d.name, g.name);
        BOOST_CHECK(d.members == g.members);
        BOOST_CHECK_EQUAL(d.creator, g.creator);
        BOOST_CHECK_EQUAL(d.createTime, g.createTime);
        BOOST_CHECK_EQUAL(d.rnd, g.rnd);
        BOOST_CHECK_EQUAL(d.prev, g.prev);
    }
}

BOOST_AUTO_TEST_CASE(group_codec_strict)
{
    std::string s = NyxEncodeGroup(Roster(0, {O, A}));
    NyxGroupRec d;
    BOOST_CHECK(!NyxDecodeGroup(s + "x", d));             // trailing bytes
    BOOST_CHECK(!NyxDecodeGroup(s.substr(0, s.size() - 1), d));
    std::string bad = s;
    bad[1] = '\x02';
    BOOST_CHECK(!NyxDecodeGroup(bad, d));                 // version
    bad = s;
    bad[3] = 'G';
    BOOST_CHECK(!NyxDecodeGroup(bad, d));                 // gid hex
    std::string op = NyxEncodeGroup(Op(1, NYX_GOP_LEAVE));
    op[2 + NYX_GID_HEX + 4 + 1] = '9';
    BOOST_CHECK(!NyxDecodeGroup(op, d));                  // unknown op
    BOOST_CHECK(NyxEncodeGroup(Roster(0, {O, O})).empty()); // duplicate member
    BOOST_CHECK(NyxEncodeGroup(Roster(0, {O, "anon"})).empty());
    BOOST_CHECK(NyxEncodeGroup(Roster(0, {O}, std::string(49, 'n'))).empty());
    BOOST_CHECK(NyxEncodeGroup(Op(70000, NYX_GOP_MSG)).empty());
}

BOOST_AUTO_TEST_CASE(group_max_ten_members)
{
    std::vector<std::string> m;
    for (int i = 0; i < 10; i++)
        m.push_back(Addr('a' + i));
    BOOST_CHECK(!NyxEncodeGroup(Roster(0, m)).empty());
    m.push_back(Addr('z'));
    BOOST_CHECK(NyxEncodeGroup(Roster(0, m)).empty());

    // Hand-built 11-member roster is refused on decode.
    m.pop_back();
    std::string s = NyxEncodeGroup(Roster(0, m));
    size_t countPos = 8 + NYX_GID_HEX + 2 + 4;   // header, name length, "team"
    BOOST_REQUIRE_EQUAL(s.substr(countPos, 2), "0a");
    s.replace(countPos, 2, "0b");
    s += "22" + Addr('z');
    NyxGroupRec d;
    BOOST_CHECK(!NyxDecodeGroup(s, d));

    // An 11th member via add is not honoured.
    m[0] = O;
    NyxGroupState st;
    BOOST_REQUIRE(NyxGroupApply(st, O, 1, Roster(0, m)));
    BOOST_CHECK(!NyxGroupApply(st, O, 2, Next(st, NYX_GOP_ADD, Addr('z'), O)));
    BOOST_CHECK_EQUAL(st.members.size(), 10u);
}

BOOST_AUTO_TEST_CASE(group_membership_rules)
{
    NyxGroupState s;
    BOOST_CHECK(!NyxGroupApply(s, O, 1, Op(1, NYX_GOP_ADD, X)));    // no state yet
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, Roster(0, {A, O})));
    BOOST_CHECK_EQUAL(s.owner, O);
    BOOST_CHECK_EQUAL(s.members[0], O);                             // owner first

    BOOST_CHECK(!NyxGroupApply(s, A, 2, Next(s, NYX_GOP_ADD, X, A)));   // non-owner op
    NyxGroupRec gap = Next(s, NYX_GOP_ADD, X, O);
    gap.epoch = 2;
    Sign(gap, O);
    BOOST_CHECK(!NyxGroupApply(s, O, 2, gap));                          // epoch gap
    NyxGroupRec badPrev = Next(s, NYX_GOP_ADD, X, O);
    badPrev.prev = std::string(32, 'b');
    Sign(badPrev, O);
    BOOST_CHECK(!NyxGroupApply(s, O, 2, badPrev));                      // does not extend the head
    NyxGroupRec unsigned_ = Next(s, NYX_GOP_ADD, X, O);
    unsigned_.sig = std::string(130, 'f');
    BOOST_CHECK(!NyxGroupApply(s, O, 2, unsigned_));                    // bad signature
    BOOST_REQUIRE(NyxGroupApply(s, O, 2, Next(s, NYX_GOP_ADD, X, O)));
    BOOST_CHECK(!NyxGroupApply(s, O, 3, Next(s, NYX_GOP_ADD, X, O)));   // already a member
    BOOST_CHECK(!NyxGroupApply(s, O, 3, Next(s, NYX_GOP_REMOVE, O, O)));// owner cannot be removed
    BOOST_CHECK(!NyxGroupApply(s, O, 3, Leave(s, O)));   // owner must hand over first
    NyxGroupRec stale = Leave(s, X);
    stale.prev = std::string(32, 'c');
    Sign(stale, X);
    BOOST_CHECK(!NyxGroupApply(s, X, 3, stale));         // not pinned to the head
    BOOST_CHECK(!NyxGroupApply(s, X, 3, Leave(s, Addr('q'))));  // not a member
    BOOST_REQUIRE(NyxGroupApply(s, X, 3, Leave(s, X)));  // any member leaves
    BOOST_CHECK(!s.IsMember(X));
    BOOST_REQUIRE(NyxGroupApply(s, O, 4, Next(s, NYX_GOP_RENAME, "renamed", O)));
    BOOST_CHECK_EQUAL(s.name, "renamed");
    BOOST_CHECK(!NyxGroupApply(s, O, 5, Next(s, NYX_GOP_OWNER, Addr('q'), O)));
    BOOST_REQUIRE(NyxGroupApply(s, O, 5, Next(s, NYX_GOP_OWNER, A, O)));
    BOOST_CHECK_EQUAL(s.owner, A);
    BOOST_CHECK(!NyxGroupApply(s, O, 6, Next(s, NYX_GOP_REMOVE, A, O)));   // old owner lost authority
    BOOST_REQUIRE(NyxGroupApply(s, A, 6, Next(s, NYX_GOP_REMOVE, O, A)));
    BOOST_CHECK_EQUAL(s.members.size(), 1u);
}

BOOST_AUTO_TEST_CASE(group_message_authentication)
{
    NyxGroupState s;
    BOOST_REQUIRE(NyxGroupApply(s, O, 100, Roster(0, {O, A, B})));
    BOOST_CHECK(NyxGroupMsgAllowed(s, A, 110, 0, s.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, X, 110, 0, s.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, "anon", 110, 0, s.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, A, 110, 1, s.head));        // epoch not seen yet: held back
    BOOST_REQUIRE(NyxGroupApply(s, O, 200, Next(s, NYX_GOP_REMOVE, B, O)));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, B, 150, 0, s.head));        // former member, any epoch
    BOOST_CHECK(!NyxGroupMsgAllowed(s, B, 250, 1, s.head));
    BOOST_REQUIRE(NyxGroupApply(s, O, 300, Next(s, NYX_GOP_ADD, X, O)));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, X, 310, 1, s.head));
    BOOST_CHECK(NyxGroupMsgAllowed(s, X, 310, 2, s.head));
}

BOOST_AUTO_TEST_CASE(group_out_of_order_converges)
{
    NyxGroupState s;
    NyxGroupRec g = Roster(0, {O, A});
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    NyxGroupRec o1 = Next(s, NYX_GOP_ADD, X, O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 2, o1));
    NyxGroupRec o2 = Next(s, NYX_GOP_RENAME, "late", O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 3, o2));
    NyxGroupRec forged = Next(s, NYX_GOP_RENAME, "forged", A);   // non-owner at the head
    std::vector<NyxGroupEvent> ev = {Ev(O, 3, "m3", o2), Ev(A, 4, "m9", forged), Ev(O, 2, "m2", o1),
                                     Ev(O, 2, "m2", o1), Ev(O, 1, "m1", g), Ev("anon", 0, "m0", Roster(0, {A}))};
    std::map<std::string, NyxGroupState> r1 = NyxBuildGroups(ev);
    std::reverse(ev.begin(), ev.end());
    std::map<std::string, NyxGroupState> r2 = NyxBuildGroups(ev);
    for (std::map<std::string, NyxGroupState>* r : {&r1, &r2})
    {
        const NyxGroupState& t = (*r)[g.gid];
        BOOST_CHECK(!t.fFrozen);
        BOOST_CHECK_EQUAL(t.name, "late");
        BOOST_CHECK_EQUAL(t.epoch, 2);
        BOOST_CHECK_EQUAL(t.members.size(), 3u);
        BOOST_CHECK_EQUAL(t.head, s.head);
    }
}

BOOST_AUTO_TEST_CASE(group_leave_then_owner_ops_rebuild)
{
    // Full group: B leaves, owner fills the seat, then re-adds nobody else; rebuild matches the signer.
    std::vector<std::string> m = {O, B};
    for (int i = 0; i < 8; i++)
        m.push_back(Addr('c' + i));
    NyxGroupState s;
    NyxGroupRec g = Roster(0, m);
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    NyxGroupRec leave = Leave(s, B);
    BOOST_REQUIRE(NyxGroupApply(s, B, 2, leave));
    NyxGroupRec fill = Next(s, NYX_GOP_ADD, X, O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 3, fill));
    NyxGroupRec rm = Next(s, NYX_GOP_REMOVE, X, O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 4, rm));
    NyxGroupRec back = Next(s, NYX_GOP_ADD, B, O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 5, back));
    NyxGroupRec ren = Next(s, NYX_GOP_RENAME, "after", O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 6, ren));
    std::vector<NyxGroupEvent> ev = {Ev(O, 1, "g", g), Ev(B, 2, "l", leave), Ev(O, 3, "f", fill),
                                     Ev(O, 4, "r", rm), Ev(O, 5, "b", back), Ev(O, 6, "n", ren)};
    for (int k = 0; k < 2; k++)
    {
        NyxGroupState t = NyxBuildGroups(ev)[g.gid];
        BOOST_CHECK(!t.fFrozen);
        BOOST_CHECK_EQUAL(t.epoch, 4);
        BOOST_CHECK_EQUAL(t.head, s.head);
        BOOST_CHECK(t.IsMember(B));
        BOOST_CHECK(!t.IsMember(X));
        BOOST_CHECK_EQUAL(t.members.size(), 10u);
        std::reverse(ev.begin(), ev.end());
    }
    // Owner removes a member who already left unseen: the chain still advances.
    NyxGroupRec l2 = Leave(s, Addr('c'));
    BOOST_REQUIRE(NyxGroupApply(s, Addr('c'), 7, l2));
    NyxGroupRec rm2 = Next(s, NYX_GOP_REMOVE, Addr('c'), O);
    ev.push_back(Ev(Addr('c'), 7, "l2", l2));
    ev.push_back(Ev(O, 8, "r2", rm2));
    NyxGroupState t = NyxBuildGroups(ev)[g.gid];
    BOOST_CHECK_EQUAL(t.epoch, 5);
    BOOST_CHECK(!t.fFrozen);
}

BOOST_AUTO_TEST_CASE(group_removed_member_backdated_msg_rejected)
{
    NyxGroupState s;
    BOOST_REQUIRE(NyxGroupApply(s, O, 100, Roster(0, {O, A, B})));
    BOOST_REQUIRE(NyxGroupApply(s, O, 200, Next(s, NYX_GOP_RENAME, "r", O)));
    BOOST_REQUIRE(NyxGroupApply(s, O, 300, Next(s, NYX_GOP_REMOVE, B, O)));
    // The sender picks the epoch, so a removed member stamping one before its removal is still refused.
    BOOST_CHECK(!NyxGroupMsgAllowed(s, B, 50, 1, s.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, B, 50, 0, s.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, B, 50, 2, s.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, A, 50, 1, s.head));
    BOOST_REQUIRE(NyxGroupApply(s, A, 400, Leave(s, A)));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, A, 50, 1, s.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, A, 50, 0, s.head));
}

BOOST_AUTO_TEST_CASE(group_leave_reaches_concurrent_new_member)
{
    // Full group. B leaves (fanned only to its view); the owner adds Y concurrently without seeing the leave,
    // then sees it and fills the seat with Z. Y must converge on the owner's roster.
    const std::string Y = Addr('y'), Z = Addr('z');
    std::vector<std::string> m = {O, B};
    for (int i = 0; i < 7; i++)
        m.push_back(Addr('c' + i));
    NyxGroupState s;
    NyxGroupRec g = Roster(0, m);
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    NyxGroupRec rn = Next(s, NYX_GOP_RENAME, "r", O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 2, rn));
    NyxGroupRec leave = Leave(s, B);
    NyxGroupRec addY = Next(s, NYX_GOP_ADD, Y, O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 3, leave));
    BOOST_REQUIRE(NyxGroupApply(s, O, 4, addY));
    BOOST_REQUIRE_EQUAL(s.members.size(), 9u);
    NyxGroupRec addZ = Next(s, NYX_GOP_ADD, Z, O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 5, addZ));
    BOOST_REQUIRE_EQUAL(s.members.size(), 10u);
    // Y's chain bundle was cut before the owner saw the leave; the add of Z travels with the known leaves.
    NyxGroupRec yChain;
    yChain.gid = s.gid;
    yChain.op = NYX_GOP_CHAIN;
    yChain.chain = {NyxEncodeGroup(g), NyxEncodeGroup(rn), NyxEncodeGroup(addY)};
    std::vector<std::string> recs = s.leaves;
    recs.push_back(NyxEncodeGroup(addZ));
    std::vector<NyxGroupRec> zb = NyxGroupChainBundles(s.gid, recs, 4000);
    BOOST_REQUIRE_EQUAL(zb.size(), 1u);
    NyxGroupRec zd;
    BOOST_REQUIRE(NyxDecodeGroup(NyxEncodeGroup(zb[0]), zd));
    std::vector<NyxGroupEvent> ev = {Ev(O, 4, "y", yChain), Ev(O, 5, "z", zd)};
    for (int k = 0; k < 2; k++)
    {
        NyxGroupState t = NyxBuildGroups(ev)[s.gid];
        BOOST_CHECK(!t.fFrozen);
        BOOST_CHECK_EQUAL(t.epoch, 3);
        BOOST_CHECK_EQUAL(t.head, s.head);
        BOOST_CHECK(!t.IsMember(B));
        BOOST_CHECK(t.IsMember(Z));
        std::reverse(ev.begin(), ev.end());
    }
    // Without the leave the add of Z cannot apply: the leave is what makes it converge.
    NyxGroupRec bare;
    BOOST_REQUIRE(NyxDecodeGroup(NyxEncodeGroup(addZ), bare));
    BOOST_CHECK_EQUAL(NyxBuildGroups({Ev(O, 4, "y", yChain), Ev(O, 5, "z", bare)})[s.gid].epoch, 2);
    // A new member's chain bundle carries the leaves.
    std::vector<std::string> full = s.chain;
    full.insert(full.end(), s.leaves.begin(), s.leaves.end());
    std::vector<NyxGroupRec> nb = NyxGroupChainBundles(s.gid, full, 4000);
    std::vector<NyxGroupEvent> ne;
    for (size_t i = 0; i < nb.size(); i++)
        ne.push_back(Ev(O, 6, "n" + std::to_string(i), nb[i]));
    NyxGroupState n = NyxBuildGroups(ne)[s.gid];
    BOOST_CHECK_EQUAL(n.head, s.head);
    BOOST_CHECK(!n.IsMember(B));
    // A leave is a signed record: an unsigned or forged one changes nothing.
    NyxGroupRec forged = Leave(s, Addr('c'));
    forged.sig = std::string(130, 'f');
    NyxGroupState f = s;
    BOOST_CHECK(!NyxGroupApply(f, Addr('c'), 7, forged));
}

BOOST_AUTO_TEST_CASE(group_id_full_hash)
{
    // The gid is the full 256-bit hash; a 64-bit prefix neither decodes nor binds.
    NyxGroupRec g = Roster(0, {O, A});
    BOOST_CHECK(NyxIsGroupId(g.gid));
    BOOST_CHECK_EQUAL(g.gid.size(), 64u);
    BOOST_CHECK(NyxGroupIdBinds(g));
    NyxGroupRec shortId = g;
    shortId.gid = g.gid.substr(0, 16);
    BOOST_CHECK(!NyxGroupIdBinds(shortId));
    BOOST_CHECK(NyxEncodeGroup(shortId).empty());
    std::string enc = NyxEncodeGroup(g);
    NyxGroupRec d;
    BOOST_CHECK(!NyxDecodeGroup(enc.substr(0, 2) + g.gid.substr(0, 16) + enc.substr(2 + NYX_GID_HEX), d));
    // A genesis differing only past the old 64-bit prefix gets a different gid.
    NyxGroupRec other = Roster(0, {O, B});
    BOOST_CHECK(other.gid != g.gid);
    other.gid = g.gid.substr(0, 16) + other.gid.substr(16);
    BOOST_CHECK(!NyxGroupIdBinds(other));
    std::map<std::string, NyxGroupState> r = NyxBuildGroups({Ev(O, 1, "a", g), Ev(O, 2, "b", other)});
    BOOST_CHECK_EQUAL(r.size(), 1u);
    BOOST_CHECK(!r[g.gid].fFrozen);
    BOOST_CHECK(r[g.gid].IsMember(A));
}

BOOST_AUTO_TEST_CASE(group_plain_and_records)
{
    NyxGroupRec g = Op(0, NYX_GOP_MSG);
    NyxReply r;
    r.mid = "fedcba9876543210";
    r.quote = "original";
    std::string full = NyxGroupPlain("team", "hello", g, {NyxEncodeReply(r)}, 4096);
    BOOST_REQUIRE(!full.empty());
    std::string text, ext;
    NyxSplitPlain(full, text, ext);
    BOOST_CHECK_EQUAL(text, "[group: team] hello");
    BOOST_CHECK_EQUAL(NyxStripGroupFallback(text), "hello");
    NyxRecords recs = NyxParseRecords(ext);
    BOOST_CHECK(recs.fGroup);
    BOOST_CHECK_EQUAL(recs.group.gid, GID);
    BOOST_CHECK(recs.fReply);
    BOOST_CHECK(recs.embedRec.empty());
    BOOST_CHECK(NyxGroupPlain("team", std::string(5000, 'x'), g, {}, 4096).empty());
    BOOST_CHECK_EQUAL(NyxStripGroupFallback("[group: x no close"), "[group: x no close");
}

BOOST_AUTO_TEST_CASE(group_forged_second_genesis_rejected)
{
    // Same creator, time and rnd, different members: the gid binds content, so only one genesis matches.
    NyxGroupRec real = Roster(0, {O, A, B});
    NyxGroupRec forged = Roster(0, {O, A, X});
    forged.gid = real.gid;
    BOOST_CHECK(NyxGroupIdBinds(real));
    BOOST_CHECK(!NyxGroupIdBinds(forged));
    NyxGroupRec renamed = real;
    renamed.name = "mine";
    BOOST_CHECK(!NyxGroupIdBinds(renamed));
    NyxGroupState s;
    BOOST_CHECK(!NyxGroupApply(s, O, 1, forged));
    std::vector<NyxGroupEvent> ev = {Ev(O, 1, "a0", forged), Ev(O, 2, "z9", real), Ev(A, 0, "00", renamed)};
    std::map<std::string, NyxGroupState> g = NyxBuildGroups(ev);
    BOOST_REQUIRE_EQUAL(g.size(), 1u);
    BOOST_CHECK(g[real.gid].IsMember(B));
    BOOST_CHECK(!g[real.gid].IsMember(X));
    BOOST_CHECK_EQUAL(g[real.gid].name, "team");
    // A later-epoch roster is no longer an op.
    NyxGroupRec late = real;
    late.epoch = 3;
    BOOST_CHECK(NyxEncodeGroup(late).empty());
    BOOST_CHECK(!NyxGroupApply(s, O, 1, late));
}

BOOST_AUTO_TEST_CASE(group_ex_owner_cannot_rewrite)
{
    NyxGroupState s;
    NyxGroupRec g = Roster(0, {O, A, B});
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    NyxGroupRec h = Next(s, NYX_GOP_OWNER, A, O);
    NyxGroupState before = s;
    BOOST_REQUIRE(NyxGroupApply(s, O, 2, h));
    // The creator signs an alternative at the handover's position and on the new head.
    NyxGroupRec alt = Next(before, NYX_GOP_REMOVE, A, O);
    NyxGroupRec onHead = Next(s, NYX_GOP_REMOVE, A, O);
    NyxGroupRec legit = Next(s, NYX_GOP_RENAME, "by A", A);
    BOOST_CHECK(!NyxGroupApply(s, O, 3, onHead));
    std::vector<NyxGroupEvent> ev = {Ev(O, 1, "1", g), Ev(O, 2, "2", h), Ev(O, 3, "3", onHead), Ev(A, 4, "4", legit)};
    std::map<std::string, NyxGroupState> r = NyxBuildGroups(ev);
    BOOST_CHECK_EQUAL(r[g.gid].owner, A);
    BOOST_CHECK_EQUAL(r[g.gid].name, "by A");
    BOOST_CHECK(r[g.gid].IsMember(A));
    BOOST_CHECK(!r[g.gid].fFrozen);
    // An alternative at the handover's position, signed later by the creator, loses to the side A built on.
    ev.push_back(Ev(O, 5, "5", alt));
    r = NyxBuildGroups(ev);
    BOOST_CHECK(!r[g.gid].fFrozen);
    BOOST_CHECK_EQUAL(r[g.gid].owner, A);
    BOOST_CHECK_EQUAL(r[g.gid].name, "by A");
}

BOOST_AUTO_TEST_CASE(group_former_owner_cannot_freeze_or_split)
{
    NyxGroupState s;
    NyxGroupRec g = Roster(0, {O, A, B});
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    NyxGroupState before = s;
    NyxGroupRec h = Next(s, NYX_GOP_OWNER, A, O);
    BOOST_REQUIRE(NyxGroupApply(s, O, 2, h));
    NyxGroupRec add = Next(s, NYX_GOP_ADD, X, A);
    BOOST_REQUIRE(NyxGroupApply(s, A, 3, add));
    // The old owner extends its own conflicting branch, so both sides have a successor.
    NyxGroupState fork = before;
    NyxGroupRec alt = Next(fork, NYX_GOP_RENAME, "mine", O);
    BOOST_REQUIRE(NyxGroupApply(fork, O, 4, alt));
    NyxGroupRec alt2 = Next(fork, NYX_GOP_REMOVE, B, O);
    std::vector<NyxGroupEvent> full = {Ev(O, 1, "1", g), Ev(O, 2, "2", h), Ev(A, 3, "3", add),
                                       Ev(O, 4, "4", alt), Ev(O, 5, "5", alt2)};
    std::vector<NyxGroupEvent> plain = {Ev(O, 1, "1", g), Ev(O, 2, "2", h), Ev(A, 3, "3", add)};
    NyxGroupState rf = NyxBuildGroups(full)[g.gid], rp = NyxBuildGroups(plain)[g.gid];
    BOOST_CHECK(!rf.fFrozen);
    BOOST_CHECK_EQUAL(rf.head, rp.head);
    BOOST_CHECK_EQUAL(rf.owner, A);
    BOOST_CHECK(rf.IsMember(X) && rf.IsMember(B));
    // The current owner equivocating at the head still freezes.
    full.push_back(Ev(A, 6, "6", Next(s, NYX_GOP_RENAME, "a1", A)));
    full.push_back(Ev(A, 7, "7", Next(s, NYX_GOP_RENAME, "a2", A)));
    BOOST_CHECK(NyxBuildGroups(full)[g.gid].fFrozen);
}

BOOST_AUTO_TEST_CASE(group_junk_leaves_bounded)
{
    NyxGroupState s;
    NyxGroupRec g = Roster(0, {O, A, B});
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    std::vector<NyxGroupEvent> ev = {Ev(O, 1, "1", g)};
    for (int i = 0; i < 20; i++)
    {
        NyxGroupRec op = Next(s, NYX_GOP_RENAME, "n" + std::to_string(i), O);
        BOOST_REQUIRE(NyxGroupApply(s, O, 2 + i, op));
        ev.push_back(Ev(O, 2 + i, "o" + std::to_string(i), op));
    }
    // Junk leaves off the chain cost no recovery; a flood at one position cannot crowd out a member's leave.
    for (int i = 0; i < 2000; i++)
    {
        NyxGroupRec j;
        j.gid = g.gid;
        j.epoch = i % 20;
        j.op = NYX_GOP_LEAVE;
        j.prev = std::string(32, 'a' + (i % 6));
        j.sig = std::string(122, '0') + "ffffffff";
        ev.push_back(Ev(X, 100, "j" + std::to_string(i), j));
    }
    NyxGroupState ref = s;
    for (int i = 0; i < 500; i++)
    {
        NyxGroupRec j = Leave(ref, X);
        char buf[16];
        snprintf(buf, sizeof(buf), "f%07x", i);
        j.sig = std::string(122, '1') + buf;
        ev.push_back(Ev(X, 100, "k" + std::to_string(i), j));
    }
    ev.push_back(Ev(B, 200, "lb", Leave(ref, B)));
    g_recovers = 0;
    NyxGroupState r = NyxBuildGroups(ev)[g.gid];
    BOOST_CHECK_EQUAL(r.epoch, 20);
    BOOST_CHECK(g_recovers < 600);
    BOOST_CHECK(r.IsMember(A));
    BOOST_CHECK(!r.IsMember(B));
}

BOOST_AUTO_TEST_CASE(group_owner_equivocation_freezes)
{
    NyxGroupState s;
    NyxGroupRec g = Roster(0, {O, A, B});
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    NyxGroupRec r1 = Next(s, NYX_GOP_RENAME, "one", O);
    NyxGroupRec r2 = Next(s, NYX_GOP_REMOVE, B, O);
    NyxGroupRec nonOwner = Next(s, NYX_GOP_RENAME, "two", A);
    std::vector<NyxGroupEvent> ev = {Ev(O, 1, "1", g), Ev(O, 2, "2", r1), Ev(A, 2, "3", nonOwner)};
    BOOST_CHECK(!NyxBuildGroups(ev)[g.gid].fFrozen);           // non-owner ops never fork
    BOOST_CHECK_EQUAL(NyxBuildGroups(ev)[g.gid].name, "one");
    ev.push_back(Ev(O, 3, "4", r2));
    std::map<std::string, NyxGroupState> r = NyxBuildGroups(ev);
    BOOST_CHECK(r[g.gid].fFrozen);
    BOOST_CHECK_EQUAL(r[g.gid].epoch, 0);
    NyxGroupState f = r[g.gid];
    BOOST_CHECK(!NyxGroupApply(f, O, 4, r1));
}

BOOST_AUTO_TEST_CASE(group_new_owner_adds_member_with_full_chain)
{
    NyxGroupState s;
    NyxGroupRec g = Roster(0, {O, A});
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    BOOST_REQUIRE(NyxGroupApply(s, O, 2, Next(s, NYX_GOP_RENAME, "first", O)));
    BOOST_REQUIRE(NyxGroupApply(s, O, 3, Next(s, NYX_GOP_OWNER, A, O)));
    BOOST_REQUIRE(NyxGroupApply(s, A, 4, Next(s, NYX_GOP_ADD, B, A)));
    BOOST_REQUIRE(NyxGroupApply(s, A, 5, Next(s, NYX_GOP_ADD, X, A)));
    BOOST_REQUIRE_EQUAL(s.chain.size(), 5u);
    // Tight budget forces several bundles; each fits.
    std::vector<NyxGroupRec> bundles = NyxGroupChainBundles(s.gid, s.chain, 400);
    BOOST_CHECK(bundles.size() > 1);
    std::vector<NyxGroupEvent> ev;
    for (size_t i = 0; i < bundles.size(); i++)
    {
        std::string enc = NyxEncodeGroup(bundles[i]);
        BOOST_REQUIRE(!enc.empty());
        BOOST_CHECK(enc.size() <= 400);
        NyxGroupRec d;
        BOOST_REQUIRE(NyxDecodeGroup(enc, d));
        ev.insert(ev.begin(), Ev(A, 10, "b" + std::to_string(i), d));   // reversed delivery
    }
    std::map<std::string, NyxGroupState> r = NyxBuildGroups(ev);
    const NyxGroupState& j = r[s.gid];
    BOOST_CHECK_EQUAL(j.owner, A);
    BOOST_CHECK_EQUAL(j.name, "first");
    BOOST_CHECK_EQUAL(j.epoch, 4);
    BOOST_CHECK(j.IsMember(X) && j.IsMember(B) && j.IsMember(O));
    BOOST_CHECK_EQUAL(j.head, s.head);
    // A tampered bundle entry breaks the chain at that op.
    NyxGroupRec bad = bundles[0];
    NyxGroupRec op1;
    BOOST_REQUIRE(NyxDecodeGroup(s.chain[1], op1));
    op1.name = "other";
    bad.chain = {s.chain[0], NyxEncodeGroup(op1)};
    BOOST_CHECK_EQUAL(NyxBuildGroups({Ev(A, 1, "x", bad)})[s.gid].epoch, 0);
}

BOOST_AUTO_TEST_CASE(group_id_and_typing)
{
    unsigned char r1[16] = {1}, r2[16] = {2};
    std::string a = NyxNewGroupId(O, 1000, r1, "t", {O, A});
    BOOST_CHECK(NyxIsGroupId(a));
    BOOST_CHECK(a != NyxNewGroupId(O, 1000, r2, "t", {O, A}));
    BOOST_CHECK(a != NyxNewGroupId(O, 1000, r1, "t", {O, B}));
    BOOST_CHECK(a != NyxNewGroupId(A, 1000, r1, "t", {O, A}));
    bool on = false;
    BOOST_CHECK(NyxDecodeTyping(NyxEncodeTyping(true), on) && on);
    BOOST_CHECK(NyxDecodeTyping(NyxEncodeTyping(false), on) && !on);
    BOOST_CHECK(!NyxDecodeTyping(std::string("T\x01\x03", 3), on));
    BOOST_CHECK(NyxParseRecords(NyxEncodeTyping(true)).fTyping);
}

BOOST_AUTO_TEST_CASE(v2_group_text_binds_gid)
{
    unsigned char gid[32];
    for (int i = 0; i < 32; i++)
        gid[i] = (unsigned char)strtol(GID.substr(2 * i, 2).c_str(), NULL, 16);
    NyxGroupRec m;
    m.gid = GID;
    m.op = NYX_GOP_MSG;
    m.prev = std::string(32, 'a');
    const std::string text = NyxGroupPlain("team", "hello", m, std::vector<std::string>(), 4000);
    NyxGroupRec got;
    std::string body;
    BOOST_REQUIRE(NyxGroupFromText(text, gid, got, body));
    BOOST_CHECK_EQUAL(body, "hello");
    BOOST_CHECK_EQUAL(got.gid, GID);
    gid[31] ^= 1;
    BOOST_CHECK(!NyxGroupFromText(text, gid, got, body));                 // envelope gid must match the record
    gid[31] ^= 1;
    BOOST_CHECK(!NyxGroupFromText("hello", gid, got, body));              // no record
    BOOST_CHECK(!NyxGroupFromText(NyxComposePlain("x", NyxEncodeTyping(true)), gid, got, body));
}

BOOST_AUTO_TEST_CASE(v2_group_removed_member_gets_no_later_copy)
{
    NyxGroupState s;
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, Roster(0, {O, A, B})));
    BOOST_CHECK(NyxGroupOthers(s.members, O) == std::vector<std::string>({A, B}));
    const NyxGroupState before = s;
    BOOST_REQUIRE(NyxGroupApply(s, O, 2, Next(s, NYX_GOP_REMOVE, B, O)));
    // The removal itself reaches B; every later send goes to the remaining members only.
    BOOST_CHECK(NyxGroupOthers(before.members, O) == std::vector<std::string>({A, B}));
    BOOST_CHECK(NyxGroupOthers(s.members, O) == std::vector<std::string>({A}));
    BOOST_CHECK(NyxGroupOthers(s.members, A) == std::vector<std::string>({O}));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, B, 3, 1, s.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, B, 3, 0, s.head));                        // an older epoch does not help
    BOOST_CHECK(NyxGroupMsgAllowed(s, A, 3, 1, s.head));
    BOOST_REQUIRE(NyxGroupApply(s, O, 4, Next(s, NYX_GOP_ADD, X, O)));
    BOOST_CHECK(NyxGroupOthers(s.members, O) == std::vector<std::string>({A, X}));
    BOOST_CHECK(NyxGroupMsgAllowed(s, X, 5, 2, s.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(s, X, 5, 1, s.head));                        // no voice before the add
    BOOST_CHECK(!NyxGroupMsgAllowed(s, A, 5, 3, s.head));                        // epoch ahead of the chain
}

BOOST_AUTO_TEST_CASE(bad_signature_copy_does_not_shadow_the_owner_op)
{
    NyxGroupState s;
    const NyxGroupRec g = Roster(0, {O, A, B});
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    const NyxGroupRec rm = Next(s, NYX_GOP_REMOVE, B, O);
    NyxGroupRec forged = rm;
    forged.sig = std::string(130, 'e');
    BOOST_REQUIRE_EQUAL(NyxGroupOpHash(forged), NyxGroupOpHash(rm));
    std::vector<NyxGroupEvent> ev;
    ev.push_back(Ev(O, 1, "g", g));
    ev.push_back(Ev(B, 2, "f", forged));        // arrives first
    ev.push_back(Ev(O, 3, "r", rm));
    ev.push_back(Ev(O, 4, "r2", rm));
    const NyxGroupState r = NyxBuildGroups(ev)[g.gid];
    BOOST_CHECK(!r.fFrozen);
    BOOST_CHECK_EQUAL(r.epoch, 1);
    BOOST_CHECK(!r.IsMember(B));
}

BOOST_AUTO_TEST_CASE(v2_genesis_counts_only_from_its_creator)
{
    const NyxGroupRec g = Roster(0, {O, A, X});
    NyxGroupEvent e = Ev(X, 1, "g", g);         // X forges a group naming O as creator
    BOOST_CHECK(!NyxGroupFromCreator(e));
    e.sender = O;
    BOOST_CHECK(NyxGroupFromCreator(e));
    NyxGroupState s;
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, g));
    const NyxGroupRec add = Next(s, NYX_GOP_ADD, B, O);
    const std::vector<NyxGroupRec> b = NyxGroupChainBundles(g.gid, {NyxEncodeGroup(g), NyxEncodeGroup(add)}, 4000);
    BOOST_REQUIRE_EQUAL(b.size(), 1U);
    NyxGroupEvent c = Ev(X, 2, "c", b[0]);
    BOOST_CHECK(NyxGroupFromCreator(c));        // the signed add stays
    BOOST_CHECK_EQUAL(c.rec.chain.size(), 1U);
    std::vector<NyxGroupEvent> ev(1, c);
    BOOST_CHECK(NyxBuildGroups(ev).empty());    // no genesis left to start from
    NyxGroupEvent c2 = Ev(O, 2, "c", b[0]);
    BOOST_CHECK(NyxGroupFromCreator(c2));
    BOOST_CHECK_EQUAL(c2.rec.chain.size(), 2U);
    std::vector<NyxGroupEvent> ev2(1, c2);
    BOOST_CHECK(NyxBuildGroups(ev2)[g.gid].IsMember(B));
    NyxGroupEvent only = Ev(X, 3, "o", NyxGroupChainBundles(g.gid, {NyxEncodeGroup(g)}, 4000)[0]);
    BOOST_CHECK(!NyxGroupFromCreator(only));
}



BOOST_AUTO_TEST_CASE(v2_group_missed_removal_epoch_catchup)
{
    NyxGroupState owner;
    const NyxGroupRec genesis = Roster(0, {O, A, B});
    BOOST_REQUIRE(NyxGroupApply(owner, O, 1, genesis));
    NyxGroupState stale = owner;
    const NyxGroupRec removal = Next(owner, NYX_GOP_REMOVE, B, O);
    BOOST_REQUIRE(NyxGroupApply(owner, O, 2, removal));
    BOOST_CHECK(!NyxGroupMsgAllowed(owner, A, 3, stale.epoch, stale.head));
    BOOST_CHECK(NyxGroupMsgAllowed(owner, A, 1, stale.epoch, stale.head, false));
    BOOST_CHECK(!NyxGroupMsgAllowed(owner, B, 1, stale.epoch, stale.head, false));
    BOOST_CHECK(!NyxGroupMsgAllowed(stale, O, 3, owner.epoch, owner.head));
    BOOST_CHECK(!NyxGroupMsgAllowed(owner, A, 3, owner.epoch, stale.head));
    NyxGroupRec msg = Op(owner.epoch, NYX_GOP_MSG);
    msg.gid = owner.gid;
    msg.prev = owner.head;
    NyxGroupRec decoded;
    const std::string wire = NyxEncodeGroup(msg);
    BOOST_REQUIRE(NyxDecodeGroup(wire, decoded));
    BOOST_CHECK_EQUAL(decoded.prev, owner.head);
    BOOST_CHECK(!NyxDecodeGroup(wire.substr(0, wire.size() - 32), decoded));
    msg.prev.clear();
    BOOST_CHECK(NyxEncodeGroup(msg).empty());
    msg.prev = owner.head;
    BOOST_CHECK(NyxGroupRosterPending(stale, O, msg));
    BOOST_CHECK(!NyxGroupRosterPending(stale, X, msg));
    BOOST_CHECK(!NyxGroupRosterPending(owner, O, msg));
    const NyxGroupRec rename = Next(owner, NYX_GOP_RENAME, "renamed", O);
    BOOST_CHECK(NyxGroupRosterPending(stale, O, rename));
    NyxGroupRec partial;
    partial.gid = owner.gid;
    partial.op = NYX_GOP_CHAIN;
    partial.chain.push_back(NyxEncodeGroup(rename));
    BOOST_CHECK(NyxGroupRosterPending(stale, O, partial));
    const auto request = NyxGroupCatchUpRecords(stale, owner.epoch, owner.head, 4000);
    BOOST_REQUIRE_EQUAL(request.size(), 1u);
    BOOST_REQUIRE(NyxDecodeGroup(NyxEncodeGroup(request[0]), decoded));
    BOOST_CHECK_EQUAL(decoded.op, NYX_GOP_SYNC);
    BOOST_CHECK_EQUAL(decoded.epoch, stale.epoch);
    BOOST_CHECK_EQUAL(decoded.prev, stale.head);
    const auto bundles = NyxGroupCatchUpRecords(owner, decoded.epoch, decoded.prev, 4000);
    BOOST_REQUIRE_EQUAL(bundles.size(), 1u);
    BOOST_REQUIRE(NyxDecodeGroup(NyxEncodeGroup(bundles[0]), decoded));
    for (const auto& raw : decoded.chain)
    {
        NyxGroupRec op;
        BOOST_REQUIRE(NyxDecodeGroup(raw, op));
        BOOST_REQUIRE(NyxGroupApply(stale, O, 4, op));
    }
    BOOST_CHECK_EQUAL(stale.head, owner.head);
    BOOST_CHECK(!NyxGroupRosterPending(stale, O, msg));
    BOOST_CHECK(NyxGroupCatchUpRecords(owner, stale.epoch, stale.head, 4000).empty());
    BOOST_CHECK(NyxGroupMsgAllowed(owner, A, 5, stale.epoch, stale.head));
    BOOST_CHECK(NyxGroupOthers(stale.members, A) == std::vector<std::string>({O}));
    BOOST_CHECK(!NyxGroupMsgAllowed(owner, B, 5, stale.epoch, stale.head));
}

BOOST_AUTO_TEST_CASE(group_epoch_limit_on_wire)
{
    const int ops[] = {NYX_GOP_MSG, NYX_GOP_SYNC, NYX_GOP_LEAVE, NYX_GOP_ADD,
                       NYX_GOP_REMOVE, NYX_GOP_RENAME, NYX_GOP_OWNER};
    for (int op : ops)
    {
        NyxGroupRec rec = Op(NYX_GROUP_OPS_MAX, op, A);
        const std::string wire = NyxEncodeGroup(rec);
        BOOST_REQUIRE(!wire.empty());
        NyxGroupRec decoded;
        BOOST_REQUIRE(NyxDecodeGroup(wire, decoded));
        for (const std::string& epoch : {std::string("0041"), std::string("ffff")})
        {
            std::string bad = wire;
            bad.replace(2 + NYX_GID_HEX, 4, epoch);
            BOOST_CHECK(!NyxDecodeGroup(bad, decoded));
            NyxGroupRec bundle;
            bundle.gid = rec.gid;
            bundle.op = NYX_GOP_CHAIN;
            bundle.chain.push_back(bad);
            BOOST_CHECK(NyxEncodeGroup(bundle).empty());
        }
        rec.epoch = NYX_GROUP_OPS_MAX + 1;
        BOOST_CHECK(NyxEncodeGroup(rec).empty());
        rec.epoch = 65535;
        BOOST_CHECK(NyxEncodeGroup(rec).empty());
    }
}

BOOST_AUTO_TEST_CASE(group_future_heads_block_until_verified_without_expiry)
{
    NyxGroupState s;
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, G0));
    const int64_t received = 1000;
    for (int op : {NYX_GOP_MSG, NYX_GOP_SYNC})
        for (int epoch : {1, NYX_GROUP_OPS_MAX, 65535})
        {
            NyxGroupRec rec = Op(epoch, op), hint;
            const bool valid = epoch <= NYX_GROUP_OPS_MAX;
            BOOST_CHECK_EQUAL(NyxGroupRosterPending(s, A, rec), valid);
            BOOST_CHECK_EQUAL(NyxGroupRosterPending(s, O, rec), valid);
            BOOST_CHECK_EQUAL(NyxGroupCatchUpHint(s, A, rec, received, received, hint),
                              epoch <= NYX_GROUP_OPS_MAX);
            BOOST_CHECK_EQUAL(NyxGroupCatchUpHint(s, A, rec, received,
                              received + NYX_GROUP_HINT_MAX_AGE + 1, hint), valid);
            BOOST_CHECK(!NyxGroupCatchUpHint(s, X, rec, received, received, hint));
            BOOST_CHECK_EQUAL(NyxGroupCatchUpHint(s, A, rec, received + 1, received, hint), valid);
            BOOST_CHECK(NyxGroupMsgAllowed(s, A, received, s.epoch, s.head));
        }
    NyxGroupRec rec = Op(1, NYX_GOP_MSG), hint;
    BOOST_CHECK(NyxGroupCatchUpHint(s, A, rec, received, received + NYX_GROUP_HINT_MAX_AGE, hint));
    rec.epoch = s.epoch;
    rec.prev = s.head;
    BOOST_CHECK(!NyxGroupCatchUpHint(s, A, rec, received, received, hint));
    BOOST_CHECK(NyxGroupCatchUpRecords(s, 65535, std::string(32, 'a'), 4000).empty());
    BOOST_CHECK(NyxGroupCatchUpRecords(s, -1, std::string(32, 'a'), 4000).empty());
}

BOOST_AUTO_TEST_CASE(group_pending_roster_checks_signatures)
{
    NyxGroupState s;
    BOOST_REQUIRE(NyxGroupApply(s, O, 1, G0));
    NyxGroupRec rec = Next(s, NYX_GOP_RENAME, "later", O);
    rec.epoch = 2;
    Sign(rec, O);
    BOOST_CHECK(NyxGroupRosterPending(s, A, rec));
    NyxGroupRec hint;
    BOOST_REQUIRE(NyxGroupCatchUpHint(s, A, rec, 1000, 2000, hint));
    BOOST_CHECK_EQUAL(hint.epoch, rec.epoch);
    BOOST_CHECK_EQUAL(hint.prev, NyxGroupOpHash(rec));
    BOOST_CHECK_EQUAL(hint.op, NYX_GOP_SYNC);
    BOOST_CHECK(!NyxGroupRosterPending(s, X, rec));
    NyxGroupRec forged = rec;
    forged.sig = std::string(130, 'f');
    BOOST_CHECK(!NyxGroupRosterPending(s, A, forged));
    BOOST_CHECK(!NyxGroupCatchUpHint(s, A, forged, 1000, 1000, hint));
    forged.epoch = s.epoch + 1;
    Sign(forged, A);
    BOOST_CHECK(!NyxGroupRosterPending(s, A, forged));
    BOOST_CHECK(!NyxGroupCatchUpHint(s, A, forged, 1000, 1000, hint));
    forged = rec;
    forged.epoch = 65535;
    Sign(forged, O);
    BOOST_CHECK(!NyxGroupRosterPending(s, A, forged));
    BOOST_CHECK(!NyxGroupCatchUpHint(s, A, forged, 1000, 1000, hint));
    NyxGroupRec bundle;
    bundle.gid = s.gid;
    bundle.op = NYX_GOP_CHAIN;
    bundle.chain = {NyxEncodeGroup(rec)};
    BOOST_CHECK(NyxGroupRosterPending(s, A, bundle));
    BOOST_CHECK(NyxGroupCatchUpHint(s, A, bundle, 1000, 2000, hint));
    forged = rec;
    forged.epoch = NYX_GROUP_OPS_MAX;
    forged.sig = std::string(130, 'f');
    bundle.chain.insert(bundle.chain.begin(), NyxEncodeGroup(forged));
    BOOST_CHECK(NyxGroupRosterPending(s, A, bundle));
    BOOST_REQUIRE(NyxGroupCatchUpHint(s, A, bundle, 1000, 1000, hint));
    BOOST_CHECK_EQUAL(hint.epoch, rec.epoch);
    BOOST_CHECK_EQUAL(hint.prev, NyxGroupOpHash(rec));
    rec.epoch = s.epoch + 1;
    Sign(rec, A);
    bundle.chain = {NyxEncodeGroup(rec)};
    BOOST_CHECK(!NyxGroupRosterPending(s, A, bundle));
    BOOST_CHECK(!NyxGroupCatchUpHint(s, A, bundle, 1000, 1000, hint));
    BOOST_REQUIRE(NyxGroupApply(s, O, 2, Next(s, NYX_GOP_OWNER, A, O)));
    rec = Next(s, NYX_GOP_RENAME, "old owner", O);
    BOOST_CHECK(!NyxGroupRosterPending(s, O, rec));
}

BOOST_AUTO_TEST_CASE(group_missing_predecessor_keeps_a_recovered_tampered_hint)
{
    LegacyGroupPeers peers;
    peers.Init();
    const std::string& owner = peers.addresses[0];
    const std::string& member = peers.addresses[1];
    const NyxGroupRec genesis = Roster(0, {owner, member}, "team", owner);
    NyxGroupState initial;
    BOOST_REQUIRE(NyxGroupApply(initial, owner, 1, genesis));
    NyxGroupState current = initial;
    NyxGroupRec handover = Next(current, NYX_GOP_OWNER, member, owner);
    peers.SignAs(handover, owner);
    BOOST_REQUIRE(NyxGroupApply(current, owner, 2, handover));
    NyxGroupRec rename = Next(current, NYX_GOP_RENAME, "later", member);
    peers.SignAs(rename, member);
    BOOST_REQUIRE(NyxGroupApply(current, member, 3, rename));

    NyxGroupRec tampered = rename;
    tampered.epoch = NYX_GROUP_OPS_MAX;
    tampered.prev = std::string(32, 'a');
    peers.SignAs(tampered, member);
    BOOST_REQUIRE_EQUAL(NyxGroupRecover(tampered), member);
    tampered.name = "tampered";
    const std::string recovered = NyxGroupRecover(tampered);
    BOOST_REQUIRE(!recovered.empty());
    BOOST_REQUIRE(recovered != owner && recovered != member);
    NyxGroupRec invalid = tampered;
    invalid.sig = std::string(130, 'f');
    BOOST_CHECK(NyxGroupRecover(invalid).empty());
    BOOST_CHECK(!NyxGroupRosterPending(initial, member, invalid));
    // The missing predecessor prevents authenticating the recovered signer.
    BOOST_CHECK(NyxGroupRosterPending(initial, member, tampered));
    NyxGroupRec hint;
    BOOST_REQUIRE(NyxGroupCatchUpHint(initial, member, tampered, 1, 10000, hint));
    BOOST_CHECK_EQUAL(hint.epoch, tampered.epoch);
    BOOST_CHECK_EQUAL(hint.prev, NyxGroupOpHash(tampered));
    for (bool reverse : {false, true})
    {
        std::vector<std::string> chain = {NyxEncodeGroup(tampered), NyxEncodeGroup(rename)};
        if (reverse)
            std::reverse(chain.begin(), chain.end());
        const auto bundles = NyxGroupChainBundles(genesis.gid, chain, 4000);
        BOOST_REQUIRE_EQUAL(bundles.size(), 1u);
        BOOST_CHECK(NyxGroupRosterPending(initial, member, bundles[0]));
        BOOST_REQUIRE(NyxGroupCatchUpHint(initial, member, bundles[0], 1, 10000, hint));
        BOOST_CHECK_EQUAL(hint.epoch, tampered.epoch);
        BOOST_CHECK_EQUAL(hint.prev, NyxGroupOpHash(tampered));
        const auto states = NyxBuildGroups({Ev(owner, 1, "g", genesis),
                                          Ev(owner, 2, "h", handover), Ev(member, 3, "b", bundles[0])});
        const auto it = states.find(genesis.gid);
        BOOST_REQUIRE(it != states.end());
        BOOST_CHECK_EQUAL(it->second.head, current.head);
        BOOST_CHECK(!it->second.fFrozen);
    }
}

BOOST_AUTO_TEST_CASE(group_head_claims_resolve_only_against_verified_history)
{
    NyxGroupState owner;
    const NyxGroupRec genesis = Roster(0, {O, A, B});
    BOOST_REQUIRE(NyxGroupApply(owner, O, 1, genesis));
    const NyxGroupState initial = owner;
    const NyxGroupRec removal = Next(owner, NYX_GOP_REMOVE, B, O);
    BOOST_REQUIRE(NyxGroupApply(owner, O, 2, removal));
    const NyxGroupState removed = owner;
    BOOST_REQUIRE(NyxGroupApply(owner, O, 3, Next(owner, NYX_GOP_OWNER, A, O)));
    const NyxGroupRec leave = Leave(owner, O);
    BOOST_REQUIRE(NyxGroupApply(owner, O, 4, leave));

    std::vector<NyxGroupRec> claims;
    for (int op : {NYX_GOP_MSG, NYX_GOP_SYNC})
    {
        NyxGroupRec rec;
        rec.gid = owner.gid;
        rec.op = op;
        rec.epoch = removed.epoch;
        rec.prev = removed.head;
        claims.push_back(rec);
    }
    claims.push_back(leave);
    const auto bundles = NyxGroupChainBundles(owner.gid, {NyxEncodeGroup(leave)}, 4000);
    BOOST_REQUIRE_EQUAL(bundles.size(), 1u);
    claims.push_back(bundles[0]);
    for (const auto& claim : claims)
    {
        std::vector<NyxGroupEvent> rows = {Ev(O, 1, "genesis", genesis), Ev(A, 5, "head", claim)};
        NyxGroupState stale = NyxBuildGroups(rows)[owner.gid];
        BOOST_REQUIRE_EQUAL(stale.head, initial.head);
        BOOST_REQUIRE(stale.IsMember(B));
        BOOST_CHECK(NyxGroupRosterPending(stale, A, claim));
        NyxGroupRec hint;
        BOOST_REQUIRE(NyxGroupCatchUpHint(stale, A, claim, 5, 10000, hint));
        BOOST_CHECK_EQUAL(hint.epoch, claim.op == NYX_GOP_CHAIN ? leave.epoch : claim.epoch);
        BOOST_CHECK_EQUAL(hint.prev, claim.op == NYX_GOP_CHAIN ? leave.prev : claim.prev);
        const auto request = NyxGroupCatchUpRecords(stale, hint.epoch, hint.prev, 4000);
        BOOST_REQUIRE_EQUAL(request.size(), 1u);
        const auto replies = NyxGroupCatchUpRecords(owner, request[0].epoch, request[0].prev, 4000);
        BOOST_REQUIRE(!replies.empty());
        for (const auto& reply : replies)
            rows.push_back(Ev(A, 10001, "chain", reply));
        stale = NyxBuildGroups(rows)[owner.gid];
        BOOST_CHECK_EQUAL(stale.head, owner.head);
        BOOST_CHECK(!NyxGroupRosterPending(stale, A, claim));
        BOOST_CHECK(NyxGroupOthers(stale.members, A).empty());
    }

    for (int op : {NYX_GOP_MSG, NYX_GOP_SYNC})
        for (const auto& state : {initial, removed, owner})
        {
            NyxGroupRec rec, hint;
            rec.gid = owner.gid;
            rec.op = op;
            rec.epoch = state.epoch;
            rec.prev = state.head;
            BOOST_CHECK(!NyxGroupRosterPending(owner, A, rec));
            BOOST_CHECK(!NyxGroupCatchUpHint(owner, A, rec, 1, 10000, hint));
            BOOST_CHECK_EQUAL(NyxGroupCatchUpHint(owner, A, rec, 10000, 10000, hint),
                              state.epoch < owner.epoch);
            rec.prev = std::string(32, 'f');
            BOOST_CHECK(NyxGroupRosterPending(owner, A, rec));
            BOOST_CHECK(NyxGroupCatchUpHint(owner, A, rec, 1, 10000, hint));
            BOOST_CHECK(!NyxGroupRosterPending(owner, B, rec));
            rec.prev.clear();
            BOOST_CHECK(!NyxGroupRosterPending(owner, A, rec));
            rec.prev = state.head;
            rec.gid = GID;
            BOOST_CHECK(!NyxGroupRosterPending(owner, A, rec));
        }
}

BOOST_AUTO_TEST_CASE(group_bundle_hint_uses_the_highest_missing_head)
{
    NyxGroupState initial;
    BOOST_REQUIRE(NyxGroupApply(initial, O, 1, G0));
    NyxGroupState current = initial;
    const NyxGroupRec handover = Next(current, NYX_GOP_OWNER, A, O);
    BOOST_REQUIRE(NyxGroupApply(current, O, 2, handover));
    const NyxGroupRec rename = Next(current, NYX_GOP_RENAME, "later", A);
    const auto bundles = NyxGroupChainBundles(current.gid,
                         {NyxEncodeGroup(rename), NyxEncodeGroup(handover)}, 4000);
    BOOST_REQUIRE_EQUAL(bundles.size(), 1u);
    NyxGroupRec hint;
    BOOST_CHECK(NyxGroupRosterPending(initial, A, bundles[0]));
    BOOST_REQUIRE(NyxGroupCatchUpHint(initial, A, bundles[0], 1, 10000, hint));
    BOOST_CHECK_EQUAL(hint.epoch, rename.epoch);
    BOOST_CHECK_EQUAL(hint.prev, NyxGroupOpHash(rename));
    NyxGroupRec invalid = bundles[0];
    invalid.chain.push_back("bad");
    BOOST_CHECK(!NyxGroupRosterPending(initial, A, invalid));
    BOOST_CHECK(!NyxGroupCatchUpHint(initial, A, invalid, 1, 10000, hint));
    initial.fFrozen = true;
    BOOST_CHECK(!NyxGroupRosterPending(initial, A, bundles[0]));
    BOOST_CHECK(!NyxGroupCatchUpHint(initial, A, bundles[0], 1, 10000, hint));
    initial.fFrozen = false;
    initial.fValid = false;
    BOOST_CHECK(!NyxGroupRosterPending(initial, A, bundles[0]));
}

BOOST_AUTO_TEST_CASE(group_send_gate_waits_for_authenticated_missing_removal)
{
    NyxGroupState owner;
    const NyxGroupRec genesis = Roster(0, {O, A, B});
    BOOST_REQUIRE(NyxGroupApply(owner, O, 1, genesis));
    const NyxGroupRec rename = Next(owner, NYX_GOP_RENAME, "renamed", O);
    BOOST_REQUIRE(NyxGroupApply(owner, O, 2, rename));
    const NyxGroupRec removal = Next(owner, NYX_GOP_REMOVE, B, O);
    BOOST_REQUIRE(NyxGroupApply(owner, O, 3, removal));
    NyxGroupRec partial;
    partial.gid = owner.gid;
    partial.op = NYX_GOP_CHAIN;
    partial.chain = {NyxEncodeGroup(removal)};
    std::vector<NyxGroupEvent> rows = {Ev(O, 1, "g", genesis), Ev(A, 3, "r", partial)};
    NyxGroupState stale = NyxBuildGroups(rows)[owner.gid];
    BOOST_REQUIRE_EQUAL(stale.epoch, 0);
    BOOST_REQUIRE(stale.IsMember(B));
    // A signed removal pauses fan-out until its predecessors arrive.
    BOOST_CHECK(NyxGroupRosterPending(stale, rows.back().sender, rows.back().rec));
    NyxGroupRec hint;
    BOOST_REQUIRE(NyxGroupCatchUpHint(stale, A, partial, 3, 1000, hint));
    const auto request = NyxGroupCatchUpRecords(stale, hint.epoch, hint.prev, 4000);
    BOOST_REQUIRE_EQUAL(request.size(), 1u);
    const auto reply = NyxGroupCatchUpRecords(owner, request[0].epoch, request[0].prev, 4000);
    BOOST_REQUIRE(!reply.empty());
    for (const auto& bundle : reply)
        rows.push_back(Ev(O, 1001, "sync", bundle));
    stale = NyxBuildGroups(rows)[owner.gid];
    BOOST_REQUIRE_EQUAL(stale.head, owner.head);
    for (const auto& row : rows)
        BOOST_CHECK(!NyxGroupRosterPending(stale, row.sender, row.rec));
    BOOST_CHECK(NyxGroupOthers(stale.members, A) == std::vector<std::string>({O}));
    BOOST_CHECK(!NyxGroupMsgAllowed(stale, B, 1002, stale.epoch, stale.head));
}

BOOST_AUTO_TEST_CASE(group_missed_handover_blocks_until_caught_up)
{
    const std::string C = Addr('c');
    for (const std::string& successor : {A, X})
    {
        NyxGroupState owner;
        const NyxGroupRec genesis = Roster(0, {O, A, B, C});
        BOOST_REQUIRE(NyxGroupApply(owner, O, 1, genesis));
        if (successor == X)
            BOOST_REQUIRE(NyxGroupApply(owner, O, 2, Next(owner, NYX_GOP_ADD, X, O)));
        BOOST_REQUIRE(NyxGroupApply(owner, O, 3, Next(owner, NYX_GOP_OWNER, successor, O)));
        const NyxGroupRec removal = Next(owner, NYX_GOP_REMOVE, B, successor);
        BOOST_REQUIRE(NyxGroupApply(owner, successor, 4, removal));
        NyxGroupRec bundle;
        bundle.gid = owner.gid;
        bundle.op = NYX_GOP_CHAIN;
        bundle.chain = {NyxEncodeGroup(removal)};
        for (const NyxGroupRec& delivered : {removal, bundle})
        {
            std::vector<NyxGroupEvent> rows = {Ev(O, 1, "g", genesis), Ev(A, 4, "r", delivered)};
            NyxGroupState stale = NyxBuildGroups(rows)[owner.gid];
            BOOST_REQUIRE_EQUAL(stale.epoch, 0);
            BOOST_CHECK_EQUAL(stale.owner, O);
            BOOST_REQUIRE(stale.IsMember(B));
            BOOST_CHECK(NyxGroupRosterPending(stale, A, delivered));
            NyxGroupRec hint;
            BOOST_REQUIRE(NyxGroupCatchUpHint(stale, A, delivered, 1000, 1000, hint));
            BOOST_CHECK_EQUAL(hint.epoch, removal.epoch);
            BOOST_CHECK_EQUAL(hint.prev, NyxGroupOpHash(removal));
            NyxGroupRec expired;
            BOOST_CHECK(NyxGroupCatchUpHint(stale, A, delivered, 1000,
                                           1001 + NYX_GROUP_HINT_MAX_AGE, expired));
            BOOST_CHECK(!NyxGroupRosterPending(stale, X, delivered));
            const auto request = NyxGroupCatchUpRecords(stale, hint.epoch, hint.prev, 4000);
            BOOST_REQUIRE_EQUAL(request.size(), 1u);
            const auto replies = NyxGroupCatchUpRecords(owner, request[0].epoch, request[0].prev, 4000);
            BOOST_REQUIRE(!replies.empty());
            for (const auto& reply : replies)
                rows.push_back(Ev(A, 1001, "sync", reply));
            stale = NyxBuildGroups(rows)[owner.gid];
            BOOST_REQUIRE_EQUAL(stale.head, owner.head);
            BOOST_CHECK(!stale.IsMember(B));
            BOOST_CHECK(!NyxGroupRosterPending(stale, A, delivered));
            BOOST_CHECK(NyxGroupOthers(stale.members, C) == NyxGroupOthers(owner.members, C));
        }
    }
}

BOOST_AUTO_TEST_CASE(v2_group_send_and_changes_wait_for_every_missing_head_path)
{
    V2GroupRows rows;
    rows.Init();
    const std::string& owner = rows.peers.addresses[0];
    const std::string& member = rows.peers.addresses[1];
    const std::string& removed = rows.peers.addresses[2];
    for (int path = 0; path < 7; ++path)
    {
        const NyxGroupRec genesis = Roster(0, {owner, member, removed}, "team" + std::to_string(path), owner);
        NyxGroupState current;
        BOOST_REQUIRE(NyxGroupApply(current, owner, 1, genesis));
        NyxGroupRec handover;
        handover.gid = genesis.gid;
        handover.op = NYX_GOP_OWNER;
        handover.epoch = 1;
        handover.prev = current.head;
        handover.addr = member;
        rows.peers.SignAs(handover, owner);
        BOOST_REQUIRE(NyxGroupApply(current, owner, 2, handover));
        NyxGroupRec removal;
        removal.gid = genesis.gid;
        removal.op = NYX_GOP_REMOVE;
        removal.epoch = 2;
        removal.prev = current.head;
        removal.addr = removed;
        rows.peers.SignAs(removal, member);
        BOOST_REQUIRE(NyxGroupApply(current, member, 3, removal));
        NyxGroupRec leave;
        leave.gid = genesis.gid;
        leave.op = NYX_GOP_LEAVE;
        leave.epoch = current.epoch;
        leave.prev = current.head;
        rows.peers.SignAs(leave, owner);

        NyxGroupRec claim;
        claim.gid = genesis.gid;
        claim.epoch = current.epoch;
        claim.prev = current.head;
        claim.op = path == 1 ? NYX_GOP_SYNC : NYX_GOP_MSG;
        if (path == 2 || path == 3)
            claim = removal;
        if (path == 4 || path == 5)
            claim = leave;
        if (path == 3 || path == 5)
        {
            const auto bundles = NyxGroupChainBundles(genesis.gid, {NyxEncodeGroup(claim)}, 4000);
            BOOST_REQUIRE_EQUAL(bundles.size(), 1u);
            claim = bundles[0];
        }
        rows.Put(owner, genesis);
        const bool outgoing = path == 6;
        rows.Put(outgoing ? member : owner, claim, outgoing);
        NyxIdForget(); // Reload the persisted claim as after a restart.
        json_spirit::Object out;
        std::string error;
        BOOST_CHECK(!NyxGroupSend2(member, genesis.gid, "private", out, error));
        BOOST_CHECK(error.find("catch-up") != std::string::npos);
        BOOST_CHECK(out.empty());
        for (const std::string& op : {std::string("leave"), std::string("add"), std::string("remove")})
        {
            error.clear();
            BOOST_CHECK(!NyxGroupChange2(op, member, genesis.gid, removed, out, error));
            BOOST_CHECK(error.find("catch-up") != std::string::npos);
        }

        rows.Put(owner, handover);
        rows.Put(member, removal);
        rows.Put(owner, leave);
        error.clear();
        BOOST_REQUIRE(NyxGroupSend2(member, genesis.gid, "private", out, error));
        BOOST_CHECK_EQUAL(json_spirit::find_value(out, "copies").get_int(), 0);
        const auto& members = json_spirit::find_value(out, "members").get_array();
        BOOST_REQUIRE_EQUAL(members.size(), 1u);
        BOOST_CHECK_EQUAL(json_spirit::find_value(members[0].get_obj(), "member").get_str(), member);
    }
}

BOOST_AUTO_TEST_CASE(v2_group_newer_head_supersedes_a_queued_older_hint)
{
    V2GroupRows rows;
    rows.Init();
    const std::string& owner = rows.peers.addresses[0];
    const std::string& member = rows.peers.addresses[1];
    json_spirit::Object out;
    std::string error;
    BOOST_REQUIRE(NyxIdKeyringInit(owner, NYX_MODE_CLASSICAL, out, error));
    const NyxGroupRec genesis = Roster(0, {owner, member}, "team", owner);
    NyxGroupRec rename;
    rename.gid = genesis.gid;
    rename.op = NYX_GOP_RENAME;
    rename.epoch = 1;
    rename.prev = NyxGroupOpHash(genesis);
    rename.name = "later";
    rows.peers.SignAs(rename, owner);
    rows.Put(owner, genesis);
    rows.Put(owner, rename);
    NyxGroupRec old;
    old.gid = genesis.gid;
    old.op = NYX_GOP_SYNC;
    old.prev = NyxGroupOpHash(genesis);
    rows.Put(owner, old, false, 0);
    NyxGroupRec future = old;
    future.op = NYX_GOP_MSG;
    future.epoch = 2;
    future.prev = std::string(32, 'f');
    rows.Put(owner, future, false, 0);
    out.clear();
    BOOST_CHECK(!NyxGroupSend2(member, genesis.gid, "private", out, error));
    BOOST_CHECK(error.find("catch-up") != std::string::npos);

    const auto gid = ParseHex(genesis.gid);
    const std::string prefix = "nyg" + rows.local + std::string((const char*)gid.data(), gid.size());
    size_t requests = 0;
    LOCK(cs_smsgDB);
    std::unique_ptr<leveldb::Iterator> it(smsgDB->NewIterator(leveldb::ReadOptions()));
    for (it->Seek(prefix); it->Valid() && it->key().starts_with(prefix); it->Next())
    {
        std::string plain;
        BOOST_REQUIRE(NyxStoreOpen(rows.sk, it->key().ToString(), it->value().ToString(), plain));
        if (plain.empty() || plain[0] == 0)
            continue;
        BOOST_REQUIRE(plain.size() >= 94);
        NyxGroupRec rec;
        std::string body;
        BOOST_REQUIRE(NyxGroupFromText(plain.substr(94), gid.data(), rec, body));
        BOOST_CHECK_EQUAL(rec.op, NYX_GOP_SYNC);
        BOOST_CHECK_EQUAL(rec.epoch, rename.epoch);
        BOOST_CHECK_EQUAL(rec.prev, NyxGroupOpHash(rename));
        BOOST_CHECK(body.empty());
        ++requests;
    }
    BOOST_CHECK_EQUAL(requests, 1u);
}

BOOST_AUTO_TEST_CASE(legacy_group_invite_after_handover_preserves_history_and_catchup)
{
    LegacyGroupPeers peers;
    peers.Init();
    const std::string& creator = peers.addresses[0];
    const std::string& owner = peers.addresses[1];
    const std::string& member = peers.addresses[2];
    std::string gid, error;
    BOOST_REQUIRE_EQUAL(SecureMsgGroupCreate(creator, "team", {owner}, gid, error), 0);
    peers.Deliver(1, peers.TakeQueue());
    peers.Select(0);
    BOOST_REQUIRE_EQUAL(SecureMsgGroupSetOwner(gid, owner, error), 0);
    peers.Deliver(1, peers.TakeQueue());
    BOOST_REQUIRE_EQUAL(SecureMsgGroupAdd(gid, member, error), 0);
    const auto invitation = peers.TakeQueue();
    BOOST_REQUIRE(!invitation.empty());
    for (const auto& record : invitation)
        if (record.sAddrTo == member)
            BOOST_CHECK_EQUAL(peers.DecodeRecord(record).op, NYX_GOP_CHAIN);
    peers.Deliver(2, invitation);

    NyxGroupView view;
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_CHECK_EQUAL(view.creator, creator);
    BOOST_CHECK_EQUAL(view.owner, owner);
    BOOST_CHECK_EQUAL(view.epoch, 2);
    BOOST_CHECK(view.fMember);
    BOOST_REQUIRE(SecureMsgGroupAccept(gid));
    peers.Select(1);
    BOOST_REQUIRE_EQUAL(SecureMsgGroupSend(gid, "saved history", {}, error), 0);
    peers.Deliver(2, peers.TakeQueue());
    std::vector<NyxThreadMsg> thread;
    std::vector<bool> mine;
    SecureMsgCollectGroupThread(gid, thread, mine);
    BOOST_REQUIRE_EQUAL(thread.size(), 1u);
    BOOST_CHECK_EQUAL(thread[0].text, "saved history");
    BOOST_CHECK_EQUAL(thread[0].sender, owner);

    peers.Select(1);
    BOOST_REQUIRE_EQUAL(SecureMsgGroupRename(gid, "missing", error), 0);
    peers.TakeQueue();
    BOOST_REQUIRE_EQUAL(SecureMsgGroupRename(gid, "later", error), 0);
    peers.Deliver(2, peers.TakeQueue());
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_CHECK_EQUAL(view.epoch, 2);
    const auto request = peers.TakeQueue();
    BOOST_REQUIRE_EQUAL(request.size(), 1u);
    BOOST_CHECK_EQUAL(request[0].sAddrTo, owner);
    peers.Deliver(1, request);
    const auto replies = peers.TakeQueue();
    BOOST_REQUIRE(!replies.empty());
    peers.Deliver(2, replies);
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_CHECK_EQUAL(view.epoch, 4);
    BOOST_CHECK_EQUAL(view.name, "later");
    SecureMsgCollectGroupThread(gid, thread, mine);
    BOOST_REQUIRE_EQUAL(thread.size(), 1u);
    BOOST_CHECK_EQUAL(thread[0].text, "saved history");
}

BOOST_AUTO_TEST_CASE(legacy_group_catchup_uses_receive_and_send_queue)
{
    LegacyGroupPeers peers;
    peers.Init();
    const std::string& owner = peers.addresses[0];
    const std::string& member = peers.addresses[1];
    const std::string& removed = peers.addresses[2];
    std::string gid, error;
    BOOST_REQUIRE_EQUAL(SecureMsgGroupCreate(owner, "team", {member, removed}, gid, error), 0);
    peers.Deliver(1, peers.TakeQueue());
    NyxGroupView view;
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_CHECK_EQUAL(view.epoch, 0);

    peers.Select(0);
    BOOST_REQUIRE_EQUAL(SecureMsgGroupRename(gid, "renamed", error), 0);
    BOOST_REQUIRE_EQUAL(peers.TakeQueue().size(), 2u); // Drop epoch 1.
    BOOST_REQUIRE_EQUAL(SecureMsgGroupRemove(gid, removed, error), 0);
    peers.Deliver(1, peers.TakeQueue());
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_REQUIRE_EQUAL(view.epoch, 0);
    BOOST_CHECK(std::find(view.members.begin(), view.members.end(), removed) != view.members.end());
    const auto initial = peers.TakeQueue();
    BOOST_REQUIRE_EQUAL(initial.size(), 1u);
    BOOST_CHECK_EQUAL(initial[0].sAddrTo, owner);

    // Lose the first request; a send retry must request the chain again.
    BOOST_CHECK(SecureMsgGroupSend(gid, "wait", {}, error) != 0);
    BOOST_CHECK(error.find("catch-up") != std::string::npos);
    const auto retry = peers.TakeQueue();
    BOOST_REQUIRE_EQUAL(retry.size(), 1u);
    BOOST_CHECK_EQUAL(retry[0].sAddrTo, owner);
    BOOST_CHECK(SecureMsgGroupLeave(gid, error) != 0);
    BOOST_CHECK(error.find("catch-up") != std::string::npos);
    BOOST_REQUIRE_EQUAL(peers.TakeQueue().size(), 1u);

    peers.Deliver(0, retry);
    const auto replies = peers.TakeQueue();
    BOOST_REQUIRE(!replies.empty());
    for (const auto& reply : replies)
        BOOST_CHECK_EQUAL(reply.sAddrTo, member);
    peers.Deliver(1, replies);
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_CHECK_EQUAL(view.epoch, 2);
    BOOST_CHECK_EQUAL(view.name, "renamed");
    BOOST_CHECK(std::find(view.members.begin(), view.members.end(), removed) == view.members.end());
    BOOST_CHECK(peers.TakeQueue().empty());
    BOOST_REQUIRE_EQUAL(SecureMsgGroupSend(gid, "caught up", {}, error), 0);
    const auto sent = peers.TakeQueue();
    BOOST_REQUIRE_EQUAL(sent.size(), 1u);
    BOOST_CHECK_EQUAL(sent[0].sAddrTo, owner);
    peers.Deliver(0, sent);
    std::vector<NyxThreadMsg> thread;
    std::vector<bool> mine;
    SecureMsgCollectGroupThread(gid, thread, mine);
    BOOST_CHECK(std::any_of(thread.begin(), thread.end(), [](const NyxThreadMsg& msg) {
        return msg.text == "caught up";
    }));
}

BOOST_AUTO_TEST_CASE(legacy_group_future_message_and_sync_block_private_fanout)
{
    for (int op : {NYX_GOP_MSG, NYX_GOP_SYNC})
    {
        LegacyGroupPeers peers;
        peers.Init();
        const std::string& owner = peers.addresses[0];
        const std::string& member = peers.addresses[1];
        const std::string& removed = peers.addresses[2];
        std::string gid, error;
        BOOST_REQUIRE_EQUAL(SecureMsgGroupCreate(owner, "team", {member, removed}, gid, error), 0);
        peers.Deliver(1, peers.TakeQueue());
        peers.Select(0);
        BOOST_REQUIRE_EQUAL(SecureMsgGroupRemove(gid, removed, error), 0);
        const auto removalCopies = peers.TakeQueue();
        BOOST_REQUIRE(!removalCopies.empty());
        const NyxGroupRec removal = peers.DecodeRecord(removalCopies[0]);
        BOOST_REQUIRE_EQUAL(removal.op, NYX_GOP_REMOVE);

        NyxGroupRec claim;
        claim.gid = gid;
        claim.op = op;
        claim.epoch = removal.epoch;
        claim.prev = NyxGroupOpHash(removal);
        peers.SendRecord(0, 1, claim);
        peers.Deliver(1, peers.TakeQueue(), false);
        BOOST_CHECK(peers.TakeQueue().empty());
        NyxGroupView view;
        BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
        BOOST_REQUIRE_EQUAL(view.epoch, 0);
        BOOST_REQUIRE(std::find(view.members.begin(), view.members.end(), removed) != view.members.end());

        // No worker has run; the send gate must request history before fan-out.
        BOOST_CHECK(SecureMsgGroupSend(gid, "private", {}, error) != 0);
        BOOST_CHECK(error.find("catch-up") != std::string::npos);
        const auto request = peers.TakeQueue();
        BOOST_REQUIRE_EQUAL(request.size(), 1u);
        BOOST_CHECK_EQUAL(request[0].sAddrTo, owner);
        BOOST_CHECK_EQUAL(peers.DecodeRecord(request[0]).op, NYX_GOP_SYNC);
        BOOST_CHECK(SecureMsgGroupLeave(gid, error) != 0);
        const auto retry = peers.TakeQueue();
        BOOST_REQUIRE_EQUAL(retry.size(), 1u);
        BOOST_CHECK_EQUAL(retry[0].sAddrTo, owner);

        peers.Deliver(0, request);
        const auto replies = peers.TakeQueue();
        BOOST_REQUIRE(!replies.empty());
        peers.Deliver(1, replies);
        BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
        BOOST_CHECK_EQUAL(view.epoch, 1);
        BOOST_CHECK(std::find(view.members.begin(), view.members.end(), removed) == view.members.end());
        peers.TakeQueue();
        BOOST_REQUIRE_EQUAL(SecureMsgGroupSend(gid, "private", {}, error), 0);
        const auto sent = peers.TakeQueue();
        BOOST_REQUIRE_EQUAL(sent.size(), 1u);
        BOOST_CHECK_EQUAL(sent[0].sAddrTo, owner);
        BOOST_CHECK_EQUAL(peers.DecodeRecord(sent[0]).op, NYX_GOP_MSG);
    }
}

BOOST_AUTO_TEST_CASE(legacy_group_catchup_defers_until_receive_lock_is_released)
{
    LegacyGroupPeers peers;
    peers.Init();
    const std::string& owner = peers.addresses[0];
    const std::string& member = peers.addresses[1];
    std::string gid, error;
    BOOST_REQUIRE_EQUAL(SecureMsgGroupCreate(owner, "team", {member}, gid, error), 0);
    auto records = peers.TakeQueue();
    BOOST_REQUIRE_EQUAL(SecureMsgGroupRename(gid, "missing", error), 0);
    peers.TakeQueue();
    BOOST_REQUIRE_EQUAL(SecureMsgGroupRename(gid, "later", error), 0);
    const auto later = peers.TakeQueue();
    records.insert(records.end(), later.begin(), later.end());

    // Receive both records under cs_smsg; only the worker may send a reply.
    peers.Deliver(1, records, false);
    BOOST_CHECK(peers.TakeQueue().empty());
    SecureMsgGroupCatchUp();
    const auto request = peers.TakeQueue();
    BOOST_REQUIRE_EQUAL(request.size(), 1u);
    BOOST_CHECK_EQUAL(request[0].sAddrTo, owner);
    SecureMsgGroupCatchUp();
    BOOST_CHECK(peers.TakeQueue().empty());
    peers.Deliver(1, records);
    BOOST_CHECK(peers.TakeQueue().empty());

    peers.Deliver(0, request);
    peers.Deliver(1, peers.TakeQueue());
    NyxGroupView view;
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_CHECK_EQUAL(view.epoch, 2);
    BOOST_CHECK_EQUAL(view.name, "later");
}

BOOST_AUTO_TEST_CASE(legacy_group_forged_genesis_cannot_trigger_catchup)
{
    LegacyGroupPeers peers;
    peers.Init();
    {
        LOCK(peers.wallet.cs_wallet);
        peers.wallet.mapAddressBook.clear();
        peers.wallet.mapAddressBook[CBitcoinAddress(peers.addresses[2]).Get()] = "outbox";
    }
    const std::string& attacker = peers.addresses[0];
    const std::string& victim = peers.addresses[1];
    for (bool bundled : {false, true})
    {
        const NyxGroupRec genesis = Roster(0, {victim, attacker}, bundled ? "bundle" : "bare", victim);
        BOOST_REQUIRE(NyxGroupIdBinds(genesis));
        NyxGroupRec delivered = genesis;
        if (bundled)
        {
            delivered = NyxGroupRec();
            delivered.gid = genesis.gid;
            delivered.op = NYX_GOP_CHAIN;
            delivered.chain = {NyxEncodeGroup(genesis)};
        }
        peers.SendRecord(0, 1, delivered);
        peers.Deliver(1, peers.TakeQueue());
        NyxGroupView view;
        BOOST_REQUIRE(SecureMsgGetGroup(genesis.gid, view));
        BOOST_CHECK_EQUAL(view.epoch, 0);
        BOOST_CHECK(peers.TakeQueue().empty());

        NyxGroupRec sync;
        sync.gid = genesis.gid;
        sync.op = NYX_GOP_SYNC;
        sync.epoch = 1;
        sync.prev = std::string(32, 'a');
        peers.SendRecord(0, 1, sync);
        peers.Deliver(1, peers.TakeQueue());
        BOOST_REQUIRE(SecureMsgGetGroup(genesis.gid, view));
        BOOST_CHECK_EQUAL(view.epoch, 0);
        BOOST_CHECK(peers.TakeQueue().empty());
        std::string error;
        BOOST_CHECK(SecureMsgGroupSend(genesis.gid, "wait", {}, error) != 0);
        BOOST_CHECK(error.find("catch-up") != std::string::npos);
        BOOST_CHECK(peers.TakeQueue().empty());
    }
}

BOOST_AUTO_TEST_CASE(legacy_group_unauthorized_next_ops_do_not_block_owner)
{
    LegacyGroupPeers peers;
    peers.Init();
    const std::string& owner = peers.addresses[0];
    const std::string& member = peers.addresses[1];
    std::string gid, error;
    BOOST_REQUIRE_EQUAL(SecureMsgGroupCreate(owner, "team", {member}, gid, error), 0);
    const auto created = peers.TakeQueue();
    BOOST_REQUIRE(!created.empty());
    const NyxGroupRec genesis = peers.DecodeRecord(created[0]);
    peers.Deliver(1, created);

    NyxGroupRec forged;
    forged.gid = gid;
    forged.op = NYX_GOP_RENAME;
    forged.epoch = 1;
    forged.prev = NyxGroupOpHash(genesis);
    forged.name = "forged";
    peers.SignAs(forged, member);
    BOOST_REQUIRE_EQUAL(NyxGroupRecover(forged), member);
    NyxGroupRec tampered = forged;
    peers.SignAs(tampered, owner);
    BOOST_REQUIRE_EQUAL(NyxGroupRecover(tampered), owner);
    tampered.name = "tampered";
    BOOST_REQUIRE(!NyxGroupRecover(tampered).empty());
    BOOST_REQUIRE(NyxGroupRecover(tampered) != owner);

    for (const auto& rec : {forged, tampered})
        for (bool bundled : {false, true})
        {
            NyxGroupRec delivered = rec;
            if (bundled)
            {
                delivered = NyxGroupRec();
                delivered.gid = gid;
                delivered.op = NYX_GOP_CHAIN;
                delivered.chain = {NyxEncodeGroup(rec)};
            }
            peers.SendRecord(1, 0, delivered);
            peers.Deliver(0, peers.TakeQueue());
            peers.TakeQueue(); // Drop the hint's reply.
            NyxGroupView view;
            BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
            BOOST_CHECK_EQUAL(view.epoch, 0);
            BOOST_CHECK(!view.fFrozen);
            BOOST_REQUIRE_EQUAL(SecureMsgGroupSend(gid, "still sending", {}, error), 0);
            BOOST_CHECK_EQUAL(peers.TakeQueue().size(), 1u);
        }
    BOOST_REQUIRE_EQUAL(SecureMsgGroupRemove(gid, member, error), 0);
    NyxGroupView view;
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_CHECK_EQUAL(view.epoch, 1);
    BOOST_CHECK(std::find(view.members.begin(), view.members.end(), member) == view.members.end());
}

BOOST_AUTO_TEST_CASE(legacy_group_catchup_waits_for_invite_acceptance)
{
    LegacyGroupPeers peers;
    peers.Init();
    {
        LOCK(peers.wallet.cs_wallet);
        peers.wallet.mapAddressBook.clear();
        peers.wallet.mapAddressBook[CBitcoinAddress(peers.addresses[2]).Get()] = "outbox";
    }
    const std::string& owner = peers.addresses[0];
    const std::string& member = peers.addresses[1];
    std::string gid, error;
    BOOST_REQUIRE_EQUAL(SecureMsgGroupCreate(owner, "team", {member}, gid, error), 0);
    peers.Deliver(1, peers.TakeQueue());
    NyxGroupView view;
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_REQUIRE(view.fRequest);
    BOOST_CHECK(peers.TakeQueue().empty());

    peers.Select(0);
    BOOST_REQUIRE_EQUAL(SecureMsgGroupRename(gid, "missing", error), 0);
    peers.TakeQueue(); // Drop epoch 1.
    BOOST_REQUIRE_EQUAL(SecureMsgGroupRename(gid, "later", error), 0);
    peers.Deliver(1, peers.TakeQueue());
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_CHECK_EQUAL(view.epoch, 0);
    BOOST_CHECK(view.fRequest);
    BOOST_CHECK(peers.TakeQueue().empty());
    BOOST_CHECK(SecureMsgGroupSend(gid, "wait", {}, error) != 0);
    BOOST_CHECK(peers.TakeQueue().empty());
    BOOST_CHECK(SecureMsgGroupLeave(gid, error) != 0);
    BOOST_CHECK(peers.TakeQueue().empty());

    BOOST_REQUIRE(SecureMsgGroupAccept(gid));
    BOOST_CHECK(SecureMsgGroupSend(gid, "catch up", {}, error) != 0);
    BOOST_CHECK(error.find("catch-up") != std::string::npos);
    const auto request = peers.TakeQueue();
    BOOST_REQUIRE_EQUAL(request.size(), 1u);
    BOOST_CHECK_EQUAL(request[0].sAddrTo, owner);
    peers.Deliver(0, request);
    const auto replies = peers.TakeQueue();
    BOOST_REQUIRE(!replies.empty());
    peers.Deliver(1, replies);
    BOOST_REQUIRE(SecureMsgGetGroup(gid, view));
    BOOST_CHECK_EQUAL(view.epoch, 2);
    BOOST_CHECK(!view.fRequest);
    BOOST_REQUIRE_EQUAL(SecureMsgGroupSend(gid, "accepted", {}, error), 0);
    BOOST_CHECK_EQUAL(peers.TakeQueue().size(), 1u);
}

BOOST_AUTO_TEST_SUITE_END()
