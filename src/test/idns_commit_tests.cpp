#include <boost/test/unit_test.hpp>

#include "bignum.h"
#include "hooks.h"
#include "idnsdescriptor.h"
#include "idnsrecord.h"
#include "main.h"
#include "namecoin.h"

#include <limits>

extern bool fRegTest;
extern bool fTestNet;
extern CHooks* hooks;

BOOST_AUTO_TEST_SUITE(idns_commit_tests)

namespace
{

struct CRegtestF
{
    bool fReg, fTest;
    int nHeight;
    CBlockIndex* pindexSaved;
    explicit CRegtestF(int nF)
        : fReg(fRegTest), fTest(fTestNet), nHeight(nRegtestIDNSCommitHeight), pindexSaved(pindexBest)
    {
        fRegTest = true;
        fTestNet = false;
        nRegtestIDNSCommitHeight = nF;
    }
    ~CRegtestF()
    {
        fRegTest = fReg;
        fTestNet = fTest;
        nRegtestIDNSCommitHeight = nHeight;
        pindexBest = pindexSaved;
    }
};

CHooks* Hooks()
{
    if (!hooks)
        hooks = InitHook();
    return hooks;
}

std::vector<unsigned char> V(const std::string& s) { return std::vector<unsigned char>(s.begin(), s.end()); }

CScript Owner(unsigned char c)
{
    return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG;
}

CScript CommitScript(const uint256& h, const CScript& owner)
{
    CScript s;
    s << OP_NAME_COMMIT << OP_DROP << std::vector<unsigned char>(h.begin(), h.end()) << OP_DROP;
    s += owner;
    return s;
}

CScript NewScript(const std::string& name, const std::string& value, const CScript& owner)
{
    CScript s;
    s << OP_NAME_NEW << OP_DROP << V(name) << CBigNum(30).getvch() << OP_2DROP << V(value) << OP_DROP;
    s += owner;
    return s;
}

CTransaction Reveal(const std::string& name, const std::vector<unsigned char>& salt, const CScript& owner)
{
    CTransaction tx;
    tx.nVersion = NAMECOIN_TX_VERSION;
    tx.vin.push_back(CTxIn(COutPoint(uint256(1), 0)));
    tx.vout.push_back(CTxOut(MIN_TXOUT_AMOUNT, NewScript(name, "A=198.51.100.7", owner)));
    tx.vout.push_back(CTxOut(0, NameRevealSaltScript(salt)));
    return tx;
}

// A chain of fake block indexes; block i sits at file 1, position 1000 + i.
struct CFakeChain
{
    std::vector<CBlockIndex*> v;
    explicit CFakeChain(int n)
    {
        for (int i = 0; i < n; i++)
        {
            CBlockIndex* p = new CBlockIndex();
            p->nHeight = i;
            p->nFile = 1;
            p->nBlockPos = 1000 + i;
            p->nMint = 10 * COIN;
            p->pprev = i ? v.back() : NULL;
            v.push_back(p);
        }
    }
    ~CFakeChain()
    {
        for (size_t i = 0; i < v.size(); i++)
            delete v[i];
    }
    CDiskTxPos PosAt(int h) const { return CDiskTxPos(1, 1000 + h, 81); }
};

bool CheckInputs(const CTransaction& tx, const CTxOut& prev, const CDiskTxPos& pos, int nHeight,
                 std::string& strReason)
{
    std::vector<CTxOut> vOut(1, prev);
    std::vector<CDiskTxPos> vPos(1, pos);
    return Hooks()->CheckNameTxInputs(tx, vOut, vPos, nHeight, strReason);
}

} // namespace

BOOST_AUTO_TEST_CASE(commitment_binds_name_salt_and_owner)
{
    const std::vector<unsigned char> salt(32, 7), salt2(32, 8);
    const uint256 h = NameCommitment(V("dns:alpha"), salt, Owner(1));
    BOOST_CHECK(h == NameCommitment(V("dns:alpha"), salt, Owner(1)));
    BOOST_CHECK(h != NameCommitment(V("dns:alphb"), salt, Owner(1)));
    BOOST_CHECK(h != NameCommitment(V("dns:alpha"), salt2, Owner(1)));
    BOOST_CHECK(h != NameCommitment(V("dns:alpha"), salt, Owner(2)));
}

BOOST_AUTO_TEST_CASE(commit_script_decodes_only_as_a_commit)
{
    const uint256 h = NameCommitment(V("dns:alpha"), std::vector<unsigned char>(32, 1), Owner(3));
    CTransaction tx;
    tx.nVersion = NAMECOIN_TX_VERSION;
    tx.vout.push_back(CTxOut(MIN_TXOUT_AMOUNT, CommitScript(h, Owner(3))));

    NameTxInfo nti;
    BOOST_CHECK(DecodeNameScript(tx.vout[0].scriptPubKey, nti));
    BOOST_CHECK_EQUAL(nti.op, OP_NAME_COMMIT);
    // A name op is never read from a commit output, so pre-fork indexing is unchanged.
    BOOST_CHECK(!DecodeNameTx(tx, nti));
    uint256 hOut;
    int nOut = -1;
    BOOST_CHECK(DecodeNameCommitTx(tx, hOut, nOut));
    BOOST_CHECK(hOut == h);
    BOOST_CHECK_EQUAL(nOut, 0);
    BOOST_CHECK_EQUAL(IndexOfNameOutput(tx), 0);

    CScript owner;
    BOOST_CHECK(GetNameOwnerScript(tx.vout[0].scriptPubKey, owner));
    BOOST_CHECK(owner == Owner(3));

    tx.vout.push_back(tx.vout[0]);
    BOOST_CHECK(!DecodeNameCommitTx(tx, hOut, nOut));

    // A short commitment is not a commit.
    CScript bad;
    bad << OP_NAME_COMMIT << OP_DROP << std::vector<unsigned char>(31, 1) << OP_DROP;
    BOOST_CHECK(!DecodeNameScript(bad, nti));
}

BOOST_AUTO_TEST_CASE(reveal_salt_is_one_32_byte_push)
{
    CTransaction tx = Reveal("dns:alpha", std::vector<unsigned char>(32, 9), Owner(1));
    std::vector<unsigned char> salt;
    BOOST_CHECK(GetNameRevealSalt(tx, salt));
    BOOST_CHECK(salt == std::vector<unsigned char>(32, 9));
    tx.vout.push_back(tx.vout[1]);
    BOOST_CHECK(!GetNameRevealSalt(tx, salt));
    tx.vout.pop_back();
    tx.vout[1].scriptPubKey = NameRevealSaltScript(std::vector<unsigned char>(31, 9));
    BOOST_CHECK(!GetNameRevealSalt(tx, salt));
}

BOOST_AUTO_TEST_CASE(short_names_pay_a_premium)
{
    BOOST_CHECK_EQUAL(NamePremiumLength(V("dns:ab")), 2u);
    BOOST_CHECK_EQUAL(NamePremiumLength(V("abc")), 3u);
    BOOST_CHECK_EQUAL(NamePremiumLength(V("averyveryverylongns:ab")), 22u);
    BOOST_CHECK_EQUAL(GetNamePremium(V("dns:a")), 500 * COIN);
    BOOST_CHECK_EQUAL(GetNamePremium(V("dns:abc")), 100 * COIN);
    BOOST_CHECK_EQUAL(GetNamePremium(V("dns:abcd")), 20 * COIN);
    BOOST_CHECK_EQUAL(GetNamePremium(V("dns:abcde")), 5 * COIN);
    BOOST_CHECK_EQUAL(GetNamePremium(V("dns:abcdef")), 0);

    CFakeChain chain(5);
    NameTxInfo nti;
    nti.op = OP_NAME_NEW;
    nti.nRentalDays = 30;
    nti.vchName = V("dns:abc");
    const int64_t nBase = GetNameOpFee(chain.v.back(), 30, OP_NAME_NEW, nti.vchName, nti.vchValue);
    BOOST_CHECK(NameFeeCovers(chain.v.back(), nti, nBase));
    BOOST_CHECK(!NameFeeCovers(chain.v.back(), nti, nBase, 100 * COIN));
    BOOST_CHECK(!NameFeeCovers(chain.v.back(), nti, nBase + 100 * COIN - 1, 100 * COIN));
    BOOST_CHECK(NameFeeCovers(chain.v.back(), nti, nBase + 100 * COIN, 100 * COIN));
}

BOOST_AUTO_TEST_CASE(reveal_rules_from_the_fork)
{
    CRegtestF f(50);
    CFakeChain chain(200);
    pindexBest = chain.v.back();
    const int nTip = 199;
    const std::vector<unsigned char> salt(32, 4);
    const std::string name = "dns:example";
    const uint256 h = NameCommitment(V(name), salt, Owner(1));
    const CTxOut commitOut(MIN_TXOUT_AMOUNT, CommitScript(h, Owner(1)));
    const CTransaction tx = Reveal(name, salt, Owner(1));
    std::string strReason;

    BOOST_CHECK(!IsIDNSCommitActive(49));
    BOOST_CHECK(IsIDNSCommitActive(50));

    // Matured commit: accepted.
    BOOST_CHECK_MESSAGE(CheckInputs(tx, commitOut, chain.PosAt(nTip - 5), nTip + 1, strReason), strReason);

    // Front-run: the same name_new without a commit input.
    const CTxOut plain(COIN, Owner(9));
    BOOST_CHECK(!CheckInputs(tx, plain, chain.PosAt(nTip - 5), nTip + 1, strReason));
    BOOST_CHECK(strReason.find("does not spend a name commit") != std::string::npos);

    // Front-run: a fresh commit made after seeing the reveal has not matured.
    BOOST_CHECK(!CheckInputs(tx, commitOut, chain.PosAt(nTip), nTip + 1, strReason));
    BOOST_CHECK(strReason.find("depth") != std::string::npos);

    // Wrong owner: the reveal pays the name to a script the commit did not bind.
    const CTransaction txOther = Reveal(name, salt, Owner(2));
    BOOST_CHECK(!CheckInputs(txOther, commitOut, chain.PosAt(nTip - 5), nTip + 1, strReason));
    BOOST_CHECK(strReason.find("does not open") != std::string::npos);

    // Wrong salt or wrong name.
    BOOST_CHECK(!CheckInputs(Reveal(name, std::vector<unsigned char>(32, 5), Owner(1)), commitOut,
                             chain.PosAt(nTip - 5), nTip + 1, strReason));
    BOOST_CHECK(!CheckInputs(Reveal("dns:examplf", salt, Owner(1)), commitOut,
                             chain.PosAt(nTip - 5), nTip + 1, strReason));

    // Expired commit.
    BOOST_CHECK(!CheckInputs(tx, commitOut, chain.PosAt(nTip - GetNameCommitWindow() - 5), nTip + 1, strReason));

    // Depth and window edges.
    const int nMin = GetNameCommitMinDepth(), nWin = GetNameCommitWindow();
    BOOST_CHECK_MESSAGE(CheckInputs(tx, commitOut, chain.PosAt(nTip + 1 - nMin), nTip + 1, strReason), strReason);
    BOOST_CHECK(!CheckInputs(tx, commitOut, chain.PosAt(nTip + 2 - nMin), nTip + 1, strReason));
    BOOST_CHECK_MESSAGE(CheckInputs(tx, commitOut, chain.PosAt(nTip + 1 - nWin), nTip + 1, strReason), strReason);
    BOOST_CHECK(!CheckInputs(tx, commitOut, chain.PosAt(nTip - nWin), nTip + 1, strReason));

    // Unconfirmed commit.
    BOOST_CHECK(!CheckInputs(tx, commitOut, CDiskTxPos(), nTip + 1, strReason));

    // A commit can only be spent by a name_new.
    CTransaction upd = tx;
    upd.vout[0].scriptPubKey = CScript() << OP_NAME_UPDATE << OP_DROP << V(name) << CBigNum(1).getvch()
                                         << OP_2DROP << V("x") << OP_DROP << OP_TRUE;
    BOOST_CHECK(!CheckInputs(upd, commitOut, chain.PosAt(nTip - 5), nTip + 1, strReason));
}

BOOST_AUTO_TEST_CASE(before_the_fork_nothing_changes)
{
    CRegtestF f(10000);
    CFakeChain chain(200);
    pindexBest = chain.v.back();
    std::string strReason;
    const CTransaction tx = Reveal("dns:example", std::vector<unsigned char>(32, 4), Owner(1));
    // A plain name_new needs no commit before F.
    BOOST_CHECK(CheckInputs(tx, CTxOut(COIN, Owner(9)), chain.PosAt(10), 200, strReason));
    // A commit tx is not relayed before F.
    CTransaction commit;
    commit.nVersion = NAMECOIN_TX_VERSION;
    commit.vout.push_back(CTxOut(MIN_TXOUT_AMOUNT, CommitScript(uint256(5), Owner(1))));
    BOOST_CHECK(!Hooks()->CheckNameTxShape(commit, 200, strReason));
    BOOST_CHECK(Hooks()->CheckNameTxShape(commit, 10000, strReason));
    fRegTest = false;
    BOOST_CHECK_EQUAL(GetForkHeightIDNSCommit(), MAINNET_IDNS_COMMIT_HEIGHT);
    fTestNet = true;
    BOOST_CHECK(!IsIDNSCommitActive(MAINNET_FORK_5205_HEIGHT));
}

BOOST_AUTO_TEST_CASE(name_commit_mainnet_at_5205_fork)
{
    CRegtestF f(PRIVACY_VNEXT_HEIGHT_UNSET);
    fRegTest = false;
    fTestNet = false;
    BOOST_CHECK_EQUAL(MAINNET_IDNS_COMMIT_HEIGHT, 9438240);
    BOOST_CHECK_EQUAL(GetForkHeightIDNSCommit(), MAINNET_FORK_5205_HEIGHT);
    BOOST_CHECK(!IsIDNSCommitActive(0));
    BOOST_CHECK(!IsIDNSCommitActive(MAINNET_FORK_5205_HEIGHT - 1));
    BOOST_CHECK(IsIDNSCommitActive(MAINNET_FORK_5205_HEIGHT));
    std::string strReason;
    CTransaction commit;
    commit.nVersion = NAMECOIN_TX_VERSION;
    commit.vout.push_back(CTxOut(MIN_TXOUT_AMOUNT, CommitScript(uint256(5), Owner(1))));
    BOOST_CHECK(!Hooks()->CheckNameTxShape(commit, MAINNET_FORK_5205_HEIGHT - 1, strReason));
    BOOST_CHECK(Hooks()->CheckNameTxShape(commit, MAINNET_FORK_5205_HEIGHT, strReason));
    fTestNet = true;
    BOOST_CHECK(!IsIDNSCommitActive(MAINNET_FORK_5205_HEIGHT + 100000));
}

BOOST_AUTO_TEST_CASE(name_sealed_record_round_trips)
{
    std::string strValue, strPlain, strErr;
    BOOST_REQUIRE(SealIDnsNameRecord(V("dns:hidden"), "A=198.51.100.4", strValue, strErr));
    BOOST_CHECK(strValue.compare(0, 9, "idnsenc1:") == 0);
    BOOST_CHECK(strValue.find("198.51") == std::string::npos);
    BOOST_CHECK(IsIDnsSealedFamily(strValue));
    BOOST_CHECK(OpenIDnsNameRecord(V("dns:hidden"), strValue, strPlain, strErr));
    BOOST_CHECK_EQUAL(strPlain, "A=198.51.100.4");
    BOOST_CHECK(!OpenIDnsNameRecord(V("dns:hiddem"), strValue, strPlain, strErr));
    std::string strTamper = strValue;
    strTamper[strTamper.size() - 3] = strTamper[strTamper.size() - 3] == 'A' ? 'B' : 'A';
    BOOST_CHECK(!OpenIDnsNameRecord(V("dns:hidden"), strTamper, strPlain, strErr));
}

BOOST_AUTO_TEST_CASE(recipient_sealed_record_round_trips)
{
    CIDnsRecipientSecret s1, s2, s3;
    const std::vector<unsigned char> k1(32, 0x11), k2(32, 0x22), k3(32, 0x33);
    BOOST_REQUIRE(DeriveIDnsRecipientSecret(&k1[0], 32, s1));
    BOOST_REQUIRE(DeriveIDnsRecipientSecret(&k2[0], 32, s2));
    BOOST_REQUIRE(DeriveIDnsRecipientSecret(&k3[0], 32, s3));
    CIDnsRecipientKey p1, p2, p3;
    BOOST_REQUIRE(GetIDnsRecipientKey(s1, p1));
    BOOST_REQUIRE(GetIDnsRecipientKey(s2, p2));
    BOOST_REQUIRE(GetIDnsRecipientKey(s3, p3));

    std::string strErr;
    CIDnsRecipientKey parsed;
    BOOST_REQUIRE(parsed.FromString(p1.ToString(), strErr));
    BOOST_CHECK(parsed.ToString() == p1.ToString());

    std::vector<CIDnsRecipientKey> v;
    v.push_back(parsed);
    v.push_back(p2);
    std::string strValue, strPlain;
    BOOST_REQUIRE(SealIDnsRecipientRecord(V("dns:club"), "idnsrv2:ipfs=QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG", v, strValue, strErr));
    BOOST_CHECK(strValue.size() < MAX_VALUE_LENGTH);
    size_t n = 0;
    BOOST_CHECK(CheckIDnsRecipientRecord(strValue, n, strErr));
    BOOST_CHECK_EQUAL(n, 2u);

    BOOST_CHECK(OpenIDnsRecipientRecord(V("dns:club"), strValue, s1, strPlain, strErr));
    BOOST_CHECK(strPlain.find("ipfs=") != std::string::npos);
    BOOST_CHECK(OpenIDnsRecipientRecord(V("dns:club"), strValue, s2, strPlain, strErr));
    BOOST_CHECK(!OpenIDnsRecipientRecord(V("dns:club"), strValue, s3, strPlain, strErr));
    BOOST_CHECK(strErr.empty());
    // Copied under another name, it does not open.
    BOOST_CHECK(!OpenIDnsRecipientRecord(V("dns:clu8"), strValue, s1, strPlain, strErr));

    std::vector<CIDnsRecipientKey> tooMany(IDNS_SEALED_MAX_RECIPIENTS + 1, p1);
    BOOST_CHECK(!SealIDnsRecipientRecord(V("dns:club"), "x", tooMany, strValue, strErr));
}

BOOST_AUTO_TEST_CASE(service_descriptor_v2)
{
    const std::string strHost = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    const std::string strCid = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
    std::string strValue, strErr;
    BOOST_REQUIRE_MESSAGE(BuildIDnsService(strHost, 443, strCid, std::string(64, 'a'), strValue, strErr), strErr);
    BOOST_CHECK_EQUAL(strValue, "idnsrv2:onion=" + strHost + ":443;ipfs=" + strCid + ";pk=" + std::string(64, 'a'));
    CIDnsRendezvous r;
    BOOST_CHECK(ClassifyIDnsValue(strValue, r, strErr) == IDNS_VALUE_RENDEZVOUS);
    BOOST_CHECK_EQUAL(r.strHost, strHost);
    BOOST_CHECK_EQUAL(r.nPort, 443);
    BOOST_CHECK_EQUAL(r.strIpfsCid, strCid);

    BOOST_REQUIRE(BuildIDnsService("", 0, strCid, "", strValue, strErr));
    BOOST_CHECK_EQUAL(strValue, "idnsrv2:ipfs=" + strCid);
    BOOST_CHECK(ClassifyIDnsValue(strValue, r, strErr) == IDNS_VALUE_RENDEZVOUS);
    BOOST_CHECK(r.strHost.empty());

    BOOST_CHECK(ClassifyIDnsValue("idnsrv2:ipfs=" + strCid + ";onion=" + strHost + ":80", r, strErr) == IDNS_VALUE_UNSUPPORTED);
    BOOST_CHECK(ClassifyIDnsValue("idnsrv2:pk=" + std::string(64, 'a'), r, strErr) == IDNS_VALUE_UNSUPPORTED);
    BOOST_CHECK(ClassifyIDnsValue("idnsrv2:ipfs=notacid", r, strErr) == IDNS_VALUE_UNSUPPORTED);
    BOOST_CHECK(!BuildIDnsService("", 0, "", "", strValue, strErr));
    BOOST_CHECK(IsIDnsIpfsCid("bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"));
    BOOST_CHECK(!IsIDnsIpfsCid("Qm0000"));
}

BOOST_AUTO_TEST_SUITE_END()
