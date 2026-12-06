#include <boost/test/unit_test.hpp>

#include <cstring>

#include "main.h"
#include "cn_payee.h"
#include "privacy_vnext_ffi.h"
#include "wallet.h"
#include "coincontrol.h"
#include "walletdb.h"
#include "db.h"
#include <boost/filesystem.hpp>
#include "txdb.h"

// how many times to run all the tests to have a chance to catch errors that only show up with particular random shuffles
#define RUN_TESTS 100

// some tests fail 1% of the time due to bad luck.
// we repeat those tests this many times and only complain if all iterations of the test fail
#define RANDOM_REPEATS 5

using namespace std;

typedef set<pair<const CWalletTx*,unsigned int> > CoinSet;

BOOST_AUTO_TEST_SUITE(wallet_tests)

BOOST_AUTO_TEST_CASE(privacy_vnext_seed_record_is_encrypted_and_checked)
{
    CKeyingMaterial masterKey(32, 0x31);
    CSecret seed(32, 0);
    for (size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<unsigned char>(i + 1);

    CPrivacyVNextSeedRecord record;
    record.nGeneration = PRIVACY_VNEXT_WALLET_SEED_GENERATION;
    record.hashSeedCommitment = Hash(seed.begin(), seed.end());
    record.nNextAddressIndex = 0;
    BOOST_REQUIRE(EncryptSecret(masterKey, seed, uint256(1),
                                record.vchCryptedSeed));
    BOOST_REQUIRE_EQUAL(record.vchCryptedSeed.size(),
                        PRIVACY_VNEXT_WALLET_SEED_CIPHERTEXT_SIZE);
    BOOST_CHECK(!std::equal(seed.begin(), seed.end(),
                           record.vchCryptedSeed.begin()));

    const std::string walletFile("iv5-seed-wallet-test.dat");
    {
        CWalletDB walletdb(walletFile);
        BOOST_REQUIRE(walletdb.WritePrivacyVNextSeed(record));
    }

    CWallet localWallet(walletFile);
    std::string error;
    BOOST_REQUIRE_MESSAGE(localWallet.LoadPrivacyVNextSeedRecord(
                              record, error), error);
    BOOST_CHECK(localWallet.HasPrivacyVNextSeed());
    BOOST_CHECK(!localWallet.IsPrivacyVNextSeedUnlocked());
    BOOST_REQUIRE_MESSAGE(localWallet.UnlockPrivacyVNextSeed(
                              masterKey, error), error);
    BOOST_CHECK(localWallet.IsPrivacyVNextSeedUnlocked());
    CKeyingMaterial recovered;
    BOOST_REQUIRE(localWallet.GetPrivacyVNextSeed(recovered));
    BOOST_CHECK_EQUAL_COLLECTIONS(seed.begin(), seed.end(),
                                  recovered.begin(), recovered.end());

    std::string address;
    uint32_t addressIndex = 99;
    BOOST_REQUIRE_MESSAGE(localWallet.GenerateNewPrivacyVNextAddress(
                              0, address, addressIndex, error), error);
    BOOST_CHECK_EQUAL(addressIndex, 0U);
    PrivacyVNextAddressComponents decodedAddress;
    BOOST_REQUIRE_MESSAGE(DecodePrivacyVNextAddress(
                              address, 2, decodedAddress, error), error);
    BOOST_CHECK_EQUAL(decodedAddress.nNetwork, 2U);
    BOOST_CHECK_EQUAL(decodedAddress.nAddressType, 0U);

    // Issuance stops where scanning stops, for the address type as much as for the index:
    // a scan derives one type, so an address of any other is receivable and never seen.
    for (uint8_t nType = 1; nType <= 3; ++nType)
    {
        std::string unscanned;
        uint32_t unscannedIndex = 0;
        error.clear();
        BOOST_CHECK(!localWallet.GenerateNewPrivacyVNextAddress(
            nType, unscanned, unscannedIndex, error));
        BOOST_CHECK(!error.empty());
        BOOST_CHECK(unscanned.empty());
    }

    CPrivacyVNextSeedRecord advanced;
    {
        CWalletDB walletdb(walletFile);
        BOOST_REQUIRE(walletdb.ReadPrivacyVNextSeed(advanced));
    }
    BOOST_CHECK_EQUAL(advanced.nNextAddressIndex, 1U);
    BOOST_CHECK_EQUAL(localWallet.privacyVNextSeedRecord.nNextAddressIndex, 1U);

    CPrivacyVNextSeedRecord corrupt = record;
    corrupt.hashSeedCommitment.begin()[0] ^= 1;
    CWallet corruptWallet;
    BOOST_REQUIRE_MESSAGE(corruptWallet.LoadPrivacyVNextSeedRecord(
                              corrupt, error), error);
    BOOST_CHECK(!corruptWallet.UnlockPrivacyVNextSeed(masterKey, error));
    BOOST_CHECK(!error.empty());
    BOOST_CHECK(!corruptWallet.IsPrivacyVNextSeedUnlocked());

    CPrivacyVNextSeedRecord wrongGeneration = record;
    wrongGeneration.nGeneration++;
    CWallet rejectedWallet;
    BOOST_CHECK(!rejectedWallet.LoadPrivacyVNextSeedRecord(
        wrongGeneration, error));
    BOOST_CHECK(!error.empty());
}

// Address issuance must stop where scanning stops (one key per issued index plus change);
// an address issued past that bound is unrecoverable.
BOOST_AUTO_TEST_CASE(privacy_vnext_address_issuance_stops_at_the_scan_bound)
{
    // All wallet files share one mock database and the seed record cannot be
    // overwritten, so adopt an existing seed or write one (order-independent).
    const std::string walletFile("iv5-seed-wallet-test.dat");
    CKeyingMaterial masterKey(32, 0x31);
    CPrivacyVNextSeedRecord record;
    {
        CWalletDB walletdb(walletFile);
        if (!walletdb.ReadPrivacyVNextSeed(record))
        {
            CSecret seed(32, 0);
            for (size_t i = 0; i < seed.size(); ++i)
                seed[i] = static_cast<unsigned char>(i + 1);
            record.nGeneration = PRIVACY_VNEXT_WALLET_SEED_GENERATION;
            record.hashSeedCommitment = Hash(seed.begin(), seed.end());
            record.nNextAddressIndex = 0;
            BOOST_REQUIRE(EncryptSecret(masterKey, seed, uint256(1),
                                        record.vchCryptedSeed));
            BOOST_REQUIRE(walletdb.WritePrivacyVNextSeed(record));
        }
    // Advance the persisted counter through the same durable step issuance uses,
    // without deriving a thousand keys.
        BOOST_REQUIRE(record.nNextAddressIndex < PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES);
        while (record.nNextAddressIndex + 1 < PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES)
        {
            BOOST_REQUIRE(walletdb.AdvancePrivacyVNextSeedIndex(
                record, record.nNextAddressIndex + 1));
            record.nNextAddressIndex += 1;
        }
    }
    BOOST_REQUIRE_EQUAL(record.nNextAddressIndex,
                        PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES - 1);

    CWallet localWallet(walletFile);
    std::string error;
    BOOST_REQUIRE_MESSAGE(localWallet.LoadPrivacyVNextSeedRecord(record, error),
                          error);
    BOOST_REQUIRE_MESSAGE(localWallet.UnlockPrivacyVNextSeed(masterKey, error),
                          error);

    // The last index a scan reaches is still issuable. This is also the control for
    // the refusal below: it shows the wallet can issue here at all.
    std::string address;
    uint32_t addressIndex = 0xffffffffU;
    BOOST_REQUIRE_MESSAGE(localWallet.GenerateNewPrivacyVNextAddress(
                              0, address, addressIndex, error), error);
    BOOST_CHECK_EQUAL(addressIndex, PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES - 1);
    BOOST_CHECK(!address.empty());
    // What makes the address safe to hand out is that a scan covers its index.
    BOOST_CHECK_LT(addressIndex, localWallet.GetPrivacyVNextScanIndexCount());
    BOOST_CHECK_EQUAL(localWallet.privacyVNextSeedRecord.nNextAddressIndex,
                      PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES);

    // The next index is outside every scan, so issuance must refuse it.
    std::string beyond;
    uint32_t beyondIndex = 0xffffffffU;
    error.clear();
    BOOST_CHECK(!localWallet.GenerateNewPrivacyVNextAddress(
        0, beyond, beyondIndex, error));
    BOOST_CHECK(!error.empty());
    BOOST_CHECK(beyond.empty());

    // A refusal that still advanced the counter would leave the persisted record
    // ahead of what a scan covers, which is the same failure one step later.
    BOOST_CHECK_EQUAL(localWallet.privacyVNextSeedRecord.nNextAddressIndex,
                      PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES);
    CPrivacyVNextSeedRecord persisted;
    {
        CWalletDB walletdb(walletFile);
        BOOST_REQUIRE(walletdb.ReadPrivacyVNextSeed(persisted));
    }
    BOOST_CHECK_EQUAL(persisted.nNextAddressIndex, PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES);
}

class CSelectionTestWallet : public CWallet
{
public:
    using CWallet::SelectCoinsMinConf;

    bool SelectCoinsMinConf(int64_t nTargetValue,
                            int nConfMine,
                            int nConfTheirs,
                            std::vector<COutput> vCoins,
                            CoinSet& setCoinsRet,
                            int64_t& nValueRet) const
    {
        // Synthetic test transactions have no meaningful wall-clock time.
        return CWallet::SelectCoinsMinConf(nTargetValue,
                                           std::numeric_limits<unsigned int>::max(),
                                           nConfMine,
                                           nConfTheirs,
                                           vCoins,
                                           setCoinsRet,
                                           nValueRet);
    }
};

static CSelectionTestWallet wallet;
static vector<COutput> vCoins;

static void add_coin(int64_t nValue, int nAge = 6*24, bool fIsFromMe = false, int nInput=0)
{
    static int i;
    CTransaction* tx = new CTransaction;
    tx->nLockTime = i++;        // so all transactions get different hashes
    tx->vout.resize(nInput+1);
    tx->vout[nInput].nValue = nValue;
    CWalletTx* wtx = new CWalletTx(&wallet, *tx);
    delete tx;
    if (fIsFromMe)
    {
        // IsFromMe() returns (GetDebit() > 0), and GetDebit() is 0 if vin.empty(),
        // so stop vin being empty, and cache a non-zero Debit to fake out IsFromMe()
        wtx->vin.resize(1);
        wtx->fDebitCached = true;
        wtx->nDebitCached = 1;
    }
    COutput output(wtx, nInput, nAge, true);
    vCoins.push_back(output);
}

static void empty_wallet(void)
{
    BOOST_FOREACH(COutput output, vCoins)
        delete output.tx;
    vCoins.clear();
}

static bool equal_sets(CoinSet a, CoinSet b)
{
    pair<CoinSet::iterator, CoinSet::iterator> ret = mismatch(a.begin(), a.end(), b.begin());
    return ret.first == a.end() && ret.second == b.end();
}

BOOST_AUTO_TEST_CASE(coin_selection_tests)
{
    CoinSet setCoinsRet, setCoinsRet2;
    int64_t nValueRet;

    // test multiple times to allow for differences in the shuffle order
    for (int i = 0; i < RUN_TESTS; i++)
    {
        empty_wallet();

        // with an empty wallet we can't even pay one cent
        BOOST_CHECK(!wallet.SelectCoinsMinConf( 1 * CENT, 1, 6, vCoins, setCoinsRet, nValueRet));

        add_coin(1*CENT, 4);        // add a new 1 cent coin

        // with a new 1 cent coin, we still can't find a mature 1 cent
        BOOST_CHECK(!wallet.SelectCoinsMinConf( 1 * CENT, 1, 6, vCoins, setCoinsRet, nValueRet));

        // but we can find a new 1 cent
        BOOST_CHECK( wallet.SelectCoinsMinConf( 1 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * CENT);

        add_coin(2*CENT);           // add a mature 2 cent coin

        // we can't make 3 cents of mature coins
        BOOST_CHECK(!wallet.SelectCoinsMinConf( 3 * CENT, 1, 6, vCoins, setCoinsRet, nValueRet));

        // we can make 3 cents of new  coins
        BOOST_CHECK( wallet.SelectCoinsMinConf( 3 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 3 * CENT);

        add_coin(5*CENT);           // add a mature 5 cent coin,
        add_coin(10*CENT, 3, true); // a new 10 cent coin sent from one of our own addresses
        add_coin(20*CENT);          // and a mature 20 cent coin

        // now we have new: 1+10=11 (of which 10 was self-sent), and mature: 2+5+20=27.  total = 38

        // we can't make 38 cents only if we disallow new coins:
        BOOST_CHECK(!wallet.SelectCoinsMinConf(38 * CENT, 1, 6, vCoins, setCoinsRet, nValueRet));
        // we can't even make 37 cents if we don't allow new coins even if they're from us
        BOOST_CHECK(!wallet.SelectCoinsMinConf(38 * CENT, 6, 6, vCoins, setCoinsRet, nValueRet));
        // but we can make 37 cents if we accept new coins from ourself
        BOOST_CHECK( wallet.SelectCoinsMinConf(37 * CENT, 1, 6, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 37 * CENT);
        // and we can make 38 cents if we accept all new coins
        BOOST_CHECK( wallet.SelectCoinsMinConf(38 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 38 * CENT);

        // try making 34 cents from 1,2,5,10,20 - we can't do it exactly
        BOOST_CHECK( wallet.SelectCoinsMinConf(34 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_GT(nValueRet, 34 * CENT);         // but should get more than 34 cents
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3);     // the best should be 20+10+5.  it's incredibly unlikely the 1 or 2 got included (but possible)

        // when we try making 7 cents, the smaller coins (1,2,5) are enough.  We should see just 2+5
        BOOST_CHECK( wallet.SelectCoinsMinConf( 7 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 7 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2);

        // when we try making 8 cents, the smaller coins (1,2,5) are exactly enough.
        BOOST_CHECK( wallet.SelectCoinsMinConf( 8 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK(nValueRet == 8 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3);

        // when we try making 9 cents, no subset of smaller coins is enough, and we get the next bigger coin (10)
        BOOST_CHECK( wallet.SelectCoinsMinConf( 9 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 10 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1);

        // now clear out the wallet and start again to test choosing between subsets of smaller coins and the next biggest coin
        empty_wallet();

        add_coin( 6*CENT);
        add_coin( 7*CENT);
        add_coin( 8*CENT);
        add_coin(20*CENT);
        add_coin(30*CENT); // now we have 6+7+8+20+30 = 71 cents total

        // check that we have 71 and not 72
        BOOST_CHECK( wallet.SelectCoinsMinConf(71 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK(!wallet.SelectCoinsMinConf(72 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));

        // now try making 16 cents.  the best smaller coins can do is 6+7+8 = 21; not as good at the next biggest coin, 20
        BOOST_CHECK( wallet.SelectCoinsMinConf(16 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 20 * CENT); // we should get 20 in one coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1);

        add_coin( 5*CENT); // now we have 5+6+7+8+20+30 = 75 cents total

        // now if we try making 16 cents again, the smaller coins can make 5+6+7 = 18 cents, better than the next biggest coin, 20
        BOOST_CHECK( wallet.SelectCoinsMinConf(16 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 18 * CENT); // we should get 18 in 3 coins
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3);

        add_coin( 18*CENT); // now we have 5+6+7+8+18+20+30

        // and now if we try making 16 cents again, the smaller coins can make 5+6+7 = 18 cents, the same as the next biggest coin, 18
        BOOST_CHECK( wallet.SelectCoinsMinConf(16 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 18 * CENT);  // we should get 18 in 1 coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1); // because in the event of a tie, the biggest coin wins

        // now try making 11 cents.  we should get 5+6
        BOOST_CHECK( wallet.SelectCoinsMinConf(11 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 11 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2);

        // check that the smallest bigger coin is used
        add_coin( 1*COIN);
        add_coin( 2*COIN);
        add_coin( 3*COIN);
        add_coin( 4*COIN); // now we have 5+6+7+8+18+20+30+100+200+300+400 = 1094 cents
        BOOST_CHECK( wallet.SelectCoinsMinConf(95 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * COIN);  // we should get 1 BTC in 1 coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1);

        BOOST_CHECK( wallet.SelectCoinsMinConf(195 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 2 * COIN);  // we should get 2 BTC in 1 coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1);

        // empty the wallet and start again, now with fractions of a cent, to test sub-cent change avoidance
        empty_wallet();
        add_coin(0.1*CENT);
        add_coin(0.2*CENT);
        add_coin(0.3*CENT);
        add_coin(0.4*CENT);
        add_coin(0.5*CENT);

        // try making 1 cent from 0.1 + 0.2 + 0.3 + 0.4 + 0.5 = 1.5 cents
        // we'll get sub-cent change whatever happens, so can expect 1.0 exactly
        BOOST_CHECK( wallet.SelectCoinsMinConf(1 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * CENT);

        // but if we add a bigger coin, making it possible to avoid sub-cent change, things change:
        add_coin(1111*CENT);

        // try making 1 cent from 0.1 + 0.2 + 0.3 + 0.4 + 0.5 + 1111 = 1112.5 cents
        BOOST_CHECK( wallet.SelectCoinsMinConf(1 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * CENT); // we should get the exact amount

        // if we add more sub-cent coins:
        add_coin(0.6*CENT);
        add_coin(0.7*CENT);

        // and try again to make 1.0 cents, we can still make 1.0 cents
        BOOST_CHECK( wallet.SelectCoinsMinConf(1 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * CENT); // we should get the exact amount

        // run the 'mtgox' test (see http://blockexplorer.com/tx/29a3efd3ef04f9153d47a990bd7b048a4b2d213daaa5fb8ed670fb85f13bdbcf)
        // they tried to consolidate 10 50k coins into one 500k coin, and ended up with 50k in change
        empty_wallet();
        for (int i = 0; i < 20; i++)
            add_coin(50000 * COIN);

        BOOST_CHECK( wallet.SelectCoinsMinConf(500000 * COIN, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 500000 * COIN); // we should get the exact amount
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 10); // in ten coins

        // if there's not enough in the smaller coins to make at least 1 cent change (0.5+0.6+0.7 < 1.0+1.0),
        // we need to try finding an exact subset anyway

        // sometimes it will fail, and so we use the next biggest coin:
        empty_wallet();
        add_coin(0.5 * CENT);
        add_coin(0.6 * CENT);
        add_coin(0.7 * CENT);
        add_coin(1111 * CENT);
        BOOST_CHECK( wallet.SelectCoinsMinConf(1 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1111 * CENT); // we get the bigger coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1);

        // but sometimes it's possible, and we use an exact subset (0.4 + 0.6 = 1.0)
        empty_wallet();
        add_coin(0.4 * CENT);
        add_coin(0.6 * CENT);
        add_coin(0.8 * CENT);
        add_coin(1111 * CENT);
        BOOST_CHECK( wallet.SelectCoinsMinConf(1 * CENT, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * CENT);   // we should get the exact amount
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2); // in two coins 0.4+0.6

        // test avoiding sub-cent change
        empty_wallet();
        add_coin(0.0005 * COIN);
        add_coin(0.01 * COIN);
        add_coin(1 * COIN);

        // trying to make 1.0001 from these three coins
        BOOST_CHECK( wallet.SelectCoinsMinConf(1.0001 * COIN, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1.0105 * COIN);   // we should get all coins
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3);

        // but if we try to make 0.999, we should take the bigger of the two small coins to avoid sub-cent change
        BOOST_CHECK( wallet.SelectCoinsMinConf(0.999 * COIN, 1, 1, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1.01 * COIN);   // we should get 1 + 0.01
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2);

        // test randomness
        {
            empty_wallet();
            for (int i2 = 0; i2 < 100; i2++)
                add_coin(COIN);

            // picking 50 from 100 coins doesn't depend on the shuffle,
            // but does depend on randomness in the stochastic approximation code
            BOOST_CHECK(wallet.SelectCoinsMinConf(50 * COIN, 1, 6, vCoins, setCoinsRet , nValueRet));
            BOOST_CHECK(wallet.SelectCoinsMinConf(50 * COIN, 1, 6, vCoins, setCoinsRet2, nValueRet));
            BOOST_CHECK(!equal_sets(setCoinsRet, setCoinsRet2));

            int fails = 0;
            for (int i = 0; i < RANDOM_REPEATS; i++)
            {
                // selecting 1 from 100 identical coins depends on the shuffle; this test will fail 1% of the time
                // run the test RANDOM_REPEATS times and only complain if all of them fail
                BOOST_CHECK(wallet.SelectCoinsMinConf(COIN, 1, 6, vCoins, setCoinsRet , nValueRet));
                BOOST_CHECK(wallet.SelectCoinsMinConf(COIN, 1, 6, vCoins, setCoinsRet2, nValueRet));
                if (equal_sets(setCoinsRet, setCoinsRet2))
                    fails++;
            }
            BOOST_CHECK_NE(fails, RANDOM_REPEATS);

            // add 75 cents in small change.  not enough to make 90 cents,
            // then try making 90 cents.  there are multiple competing "smallest bigger" coins,
            // one of which should be picked at random
            add_coin( 5*CENT); add_coin(10*CENT); add_coin(15*CENT); add_coin(20*CENT); add_coin(25*CENT);

            fails = 0;
            for (int i = 0; i < RANDOM_REPEATS; i++)
            {
                // selecting 1 from 100 identical coins depends on the shuffle; this test will fail 1% of the time
                // run the test RANDOM_REPEATS times and only complain if all of them fail
                BOOST_CHECK(wallet.SelectCoinsMinConf(90*CENT, 1, 6, vCoins, setCoinsRet , nValueRet));
                BOOST_CHECK(wallet.SelectCoinsMinConf(90*CENT, 1, 6, vCoins, setCoinsRet2, nValueRet));
                if (equal_sets(setCoinsRet, setCoinsRet2))
                    fails++;
            }
            BOOST_CHECK_NE(fails, RANDOM_REPEATS);
        }
    }

    setCoinsRet.clear();
    setCoinsRet2.clear();
    empty_wallet();
}

static CPrivacyVNextWalletNote MakeVNextNote(uint64_t nAmount, int nHeight,
                                             bool fLeafKnown, unsigned char tag)
{
    CPrivacyVNextWalletNote note;
    note.txhash = uint256(tag);
    note.nOutputIndex = tag;
    note.nHeight = nHeight;
    note.fSpent = false;
    note.fLeafIndexKnown = fLeafKnown;
    note.nAmount = nAmount;
    note.nLeafIndex = tag;
    note.vchOwner.assign(32, tag);
    note.vchNullifierBase.assign(32, tag);
    note.vchCommitment.assign(32, tag);
    note.vchSpendSecret.assign(32, tag);
    note.vchY.assign(32, tag);
    note.vchMask.assign(32, tag);
    note.vchKeyImage.assign(32, tag);
    return note;
}

namespace
{
// nBestHeight drives the balance views, and the harness leaves it at genesis.
struct BestHeightOverride
{
    int nSaved;
    explicit BestHeightOverride(int nHeight) : nSaved(nBestHeight)
    {
        nBestHeight = nHeight;
    }
    ~BestHeightOverride() { nBestHeight = nSaved; }
};

} // namespace

// A hold keeps a note out of every spend until it is released, and it is a wallet
// record, not process state: a restart must not free collateral still maturing.
BOOST_AUTO_TEST_CASE(privacy_vnext_hold_excludes_a_note_across_reload)
{
    const std::string walletFile("iv5-hold-test.dat");
    const int nSpendHeight = 1000;
    const int nDeep = nSpendHeight - MIN_SHIELDED_SPEND_DEPTH;
    const CPrivacyVNextWalletNote large = MakeVNextNote(2500000000000ULL, nDeep, true, 21);
    const CPrivacyVNextWalletNote small = MakeVNextNote(500, nDeep, true, 22);
    {
        CWalletDB walletdb(walletFile);
        BOOST_REQUIRE(walletdb.WritePrivacyVNextNote(large.txhash, large.nOutputIndex, large));
        BOOST_REQUIRE(walletdb.WritePrivacyVNextNote(small.txhash, small.nOutputIndex, small));
    }
    std::vector<CPrivacyVNextWalletNote> vSelected;
    int64_t nValue = 0;
    std::string error;
    {
        CWallet wallet(walletFile);
        BOOST_REQUIRE_EQUAL(CWalletDB(walletFile).LoadWallet(&wallet), DB_LOAD_OK);
        BOOST_REQUIRE_MESSAGE(wallet.SetPrivacyVNextHold(large.txhash, large.nOutputIndex,
                                                         true, error), error);
        BOOST_CHECK(wallet.IsPrivacyVNextNoteHeld(large));
        BOOST_REQUIRE(wallet.SelectPrivacyVNextNotes(100, nSpendHeight, vSelected, nValue));
        BOOST_CHECK_EQUAL(vSelected[0].nAmount, small.nAmount);
        BOOST_CHECK(!wallet.SelectPrivacyVNextNotes(1000, nSpendHeight, vSelected, nValue));

        BestHeightOverride height(nSpendHeight);
        const uint64_t nAnchor = std::numeric_limits<uint64_t>::max();
        BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextBalance(nAnchor), (int64_t)small.nAmount);
        BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextUnconfirmedBalance(nAnchor), 0);
        BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextHeldBalance(), (int64_t)large.nAmount);
    }
    {
        CWallet reloaded(walletFile);
        BOOST_REQUIRE_EQUAL(CWalletDB(walletFile).LoadWallet(&reloaded), DB_LOAD_OK);
        BOOST_CHECK(reloaded.IsPrivacyVNextNoteHeld(large));
        BOOST_REQUIRE(reloaded.SelectPrivacyVNextNotes(100, nSpendHeight, vSelected, nValue));
        BOOST_CHECK_EQUAL(vSelected[0].nAmount, small.nAmount);
        BOOST_REQUIRE_MESSAGE(reloaded.SetPrivacyVNextHold(large.txhash, large.nOutputIndex,
                                                           false, error), error);
        BOOST_REQUIRE(reloaded.SelectPrivacyVNextNotes(100, nSpendHeight, vSelected, nValue));
        BOOST_CHECK_EQUAL(vSelected[0].nAmount, large.nAmount);
    }
    {
        CWallet released(walletFile);
        BOOST_REQUIRE_EQUAL(CWalletDB(walletFile).LoadWallet(&released), DB_LOAD_OK);
        BOOST_CHECK(!released.IsPrivacyVNextNoteHeld(large));
    }
    // The test databases are shared across cases, so leave nothing behind.
    CWalletDB cleanup(walletFile);
    cleanup.ErasePrivacyVNextNote(large.txhash, large.nOutputIndex);
    cleanup.ErasePrivacyVNextNote(small.txhash, small.nOutputIndex);
    cleanup.ErasePrivacyVNextHold(large.txhash, large.nOutputIndex);
}

// Two builds in progress cannot select one note: the claim is taken in the same pass
// that selects, and a build that ends -- committed or abandoned -- returns it.
BOOST_AUTO_TEST_CASE(privacy_vnext_spend_claim_keeps_a_note_from_a_second_build)
{
    CWallet wallet;
    const int nSpendHeight = 1000;
    const int nDeep = nSpendHeight - MIN_SHIELDED_SPEND_DEPTH;
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(50, nDeep, true, 31));
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(30, nDeep, true, 32));

    std::vector<CPrivacyVNextWalletNote> vFirst;
    std::vector<CPrivacyVNextWalletNote> vSecond;
    int64_t nValue = 0;
    const uint64_t nAnchor = std::numeric_limits<uint64_t>::max();
    {
        CPrivacyVNextSpendClaim first(&wallet);
        BOOST_REQUIRE(wallet.SelectPrivacyVNextNotes(40, nSpendHeight, vFirst, nValue,
                                                     nAnchor, &first));
        BOOST_REQUIRE_EQUAL(vFirst.size(), 1U);
        BOOST_CHECK_EQUAL(vFirst[0].nAmount, 50U);
        BOOST_CHECK_EQUAL(first.Size(), 1U);

        CPrivacyVNextSpendClaim second(&wallet);
        BOOST_CHECK(!wallet.SelectPrivacyVNextNotes(40, nSpendHeight, vSecond, nValue,
                                                    nAnchor, &second));
        BOOST_REQUIRE(wallet.SelectPrivacyVNextNotes(20, nSpendHeight, vSecond, nValue,
                                                     nAnchor, &second));
        BOOST_REQUIRE_EQUAL(vSecond.size(), 1U);
        BOOST_CHECK_EQUAL(vSecond[0].nAmount, 30U);

        // A claim on key images another build holds is refused whole.
        uint256 keyImage;
        std::memcpy(keyImage.begin(), &vFirst[0].vchKeyImage[0], 32);
        CPrivacyVNextSpendClaim third(&wallet);
        BOOST_CHECK(!third.Claim(std::vector<uint256>(1, keyImage)));
        BOOST_CHECK_EQUAL(third.Size(), 0U);
    }
    BOOST_CHECK(wallet.setPrivacyVNextInFlight.empty());
    BOOST_REQUIRE(wallet.SelectPrivacyVNextNotes(40, nSpendHeight, vFirst, nValue));
    BOOST_CHECK_EQUAL(vFirst[0].nAmount, 50U);
}

// Spendable is what the spend path would accept now: a note past its depth whose epoch
// the anchor does not reach yet is unconfirmed, not spendable.
BOOST_AUTO_TEST_CASE(privacy_vnext_balance_follows_the_spend_anchor)
{
    CWallet wallet;
    const int nSpendHeight = 1000;
    const int nDeep = nSpendHeight - MIN_SHIELDED_SPEND_DEPTH;
    // Leaf indexes are the tags: 41 sits under an anchor of 42 leaves, 43 does not.
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(60, nDeep, true, 41));
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(25, nDeep, true, 43));
    BestHeightOverride height(nSpendHeight);
    BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextBalance(42), 60);
    BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextUnconfirmedBalance(42), 25);
    BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextBalance(44), 85);
    BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextUnconfirmedBalance(44), 0);
    // No anchor at all: nothing is spendable yet, and nothing is lost from the totals.
    BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextBalance(0), 0);
    BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextUnconfirmedBalance(0), 85);
    // Placed notes are not unplaced, however far the anchor is behind them.
    BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextUnplacedBalance(), 0);
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(9, nDeep, false, 45));
    BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextUnplacedBalance(), 9);
    BOOST_CHECK_EQUAL(wallet.GetPrivacyVNextUnconfirmedBalance(44), 9);
}

// A note is only spendable once it is deep enough and its epoch has given it a
// tree position. Selection must respect both, and never exceed the input bound.
BOOST_AUTO_TEST_CASE(privacy_vnext_selection_honours_depth_position_and_bound)
{
    CWallet wallet;
    const int nSpendHeight = 1000;
    const int nDeep = nSpendHeight - MIN_SHIELDED_SPEND_DEPTH;

    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(50, nDeep, true, 1));
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(30, nDeep, true, 2));
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(90, nSpendHeight, true, 3));
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(80, nDeep, false, 4));
    CPrivacyVNextWalletNote spent = MakeVNextNote(70, nDeep, true, 5);
    spent.fSpent = true;
    wallet.vPrivacyVNextNotes.push_back(spent);

    std::vector<CPrivacyVNextWalletNote> vSelected;
    int64_t nValue = 0;

    // Largest spendable first: 50 alone covers 40.
    BOOST_REQUIRE(wallet.SelectPrivacyVNextNotes(40, nSpendHeight, vSelected, nValue));
    BOOST_CHECK_EQUAL(vSelected.size(), 1U);
    BOOST_CHECK_EQUAL(vSelected[0].nAmount, 50U);
    BOOST_CHECK_EQUAL(nValue, 50);

    // 80 is spendable but has no tree position, 90 is too shallow, 70 is spent,
    // so only 50 + 30 are available and 100 cannot be reached.
    BOOST_CHECK(wallet.SelectPrivacyVNextNotes(80, nSpendHeight, vSelected, nValue));
    BOOST_CHECK_EQUAL(vSelected.size(), 2U);
    BOOST_CHECK_EQUAL(nValue, 80);
    BOOST_CHECK(!wallet.SelectPrivacyVNextNotes(100, nSpendHeight, vSelected, nValue));
    BOOST_CHECK(vSelected.empty());
    BOOST_CHECK_EQUAL(nValue, 0);

    BOOST_CHECK(!wallet.SelectPrivacyVNextNotes(0, nSpendHeight, vSelected, nValue));
    BOOST_CHECK(!wallet.SelectPrivacyVNextNotes(-1, nSpendHeight, vSelected, nValue));

    // A spend cannot carry more inputs than one proof admits.
    CWallet many;
    for (unsigned char i = 0; i < 20; ++i)
        many.vPrivacyVNextNotes.push_back(MakeVNextNote(1, nDeep, true, i + 1));
    BOOST_CHECK(!many.SelectPrivacyVNextNotes(20, nSpendHeight, vSelected, nValue));
    BOOST_REQUIRE(many.SelectPrivacyVNextNotes(16, nSpendHeight, vSelected, nValue));
    BOOST_CHECK_EQUAL(vSelected.size(), PRIVACY_VNEXT_MAX_SPEND_INPUTS);
    BOOST_CHECK_EQUAL(nValue, 16);
}

namespace
{

CPrivacyVNextCollateralRegistration MakeCollateralRecord(
    const CPrivacyVNextWalletNote& note)
{
    CPrivacyVNextCollateralRegistration record;
    std::memcpy(record.keyImage.begin(), &note.vchKeyImage[0], 32);
    record.fundingTxHash = note.txhash;
    record.nFundingOutputIndex = note.nOutputIndex;
    record.hashContext = uint256(0x5c);
    record.vchCollateralPubKey.assign(33, 0x02);
    record.announceKeyId = uint160(0x11);
    record.strAddr = "127.0.0.1:14539";
    record.strPoolPayout = "iv5payoutaddress";
    record.nTimeCreated = 1;
    return record;
}

} // namespace

// Largest-first selection would pick a 25,000 collateral note first, and spending it
// deregisters the collateralnode permanently. The exclusion must survive a wallet
// reload; only release lifts it.
BOOST_AUTO_TEST_CASE(privacy_vnext_collateral_lock_excludes_a_note_across_reload)
{
    const std::string walletFile("iv5-collateral-lock-test.dat");
    const int nSpendHeight = 1000;
    const int nDeep = nSpendHeight - MIN_SHIELDED_SPEND_DEPTH;
    const CPrivacyVNextWalletNote collateral = MakeVNextNote(2500000000000ULL,
                                                             nDeep, true, 7);
    const CPrivacyVNextWalletNote ordinary = MakeVNextNote(500, nDeep, true, 8);
    const CPrivacyVNextCollateralRegistration record =
        MakeCollateralRecord(collateral);

    {
        CWalletDB walletdb(walletFile);
        BOOST_REQUIRE(walletdb.WritePrivacyVNextNote(collateral.txhash,
                                                     collateral.nOutputIndex,
                                                     collateral));
        BOOST_REQUIRE(walletdb.WritePrivacyVNextNote(ordinary.txhash,
                                                     ordinary.nOutputIndex,
                                                     ordinary));
    }

    std::vector<CPrivacyVNextWalletNote> vSelected;
    int64_t nValue = 0;

    // Unlocked, the collateral note is what an ordinary spend reaches for first.
    {
        CWallet before(walletFile);
        BOOST_REQUIRE_EQUAL(CWalletDB(walletFile).LoadWallet(&before), DB_LOAD_OK);
        BOOST_REQUIRE_EQUAL(before.vPrivacyVNextNotes.size(), 2U);
        BOOST_REQUIRE(before.SelectPrivacyVNextNotes(100, nSpendHeight, vSelected,
                                                     nValue));
        BOOST_CHECK_EQUAL(vSelected.size(), 1U);
        BOOST_CHECK_EQUAL(vSelected[0].nAmount, collateral.nAmount);
    }

    {
        CWallet locked(walletFile);
        BOOST_REQUIRE_EQUAL(CWalletDB(walletFile).LoadWallet(&locked), DB_LOAD_OK);
        std::string error;
        BOOST_REQUIRE_MESSAGE(
            locked.AddPrivacyVNextCollateralRegistration(record, error), error);
        BOOST_CHECK(locked.IsPrivacyVNextCollateralLocked(record.keyImage));

        // A small spend now takes the ordinary note, and the collateral note is
        // unreachable at any target.
        BOOST_REQUIRE(locked.SelectPrivacyVNextNotes(100, nSpendHeight, vSelected,
                                                     nValue));
        BOOST_CHECK_EQUAL(vSelected.size(), 1U);
        BOOST_CHECK_EQUAL(vSelected[0].nAmount, ordinary.nAmount);
        BOOST_CHECK(!locked.SelectPrivacyVNextNotes(1000, nSpendHeight, vSelected,
                                                    nValue));

        BestHeightOverride height(nSpendHeight);
        const uint64_t nAnchor = std::numeric_limits<uint64_t>::max();
        BOOST_CHECK_EQUAL(locked.GetPrivacyVNextBalance(nAnchor),
                          (int64_t)ordinary.nAmount);
        BOOST_CHECK_EQUAL(locked.GetPrivacyVNextCollateralBalance(),
                          (int64_t)collateral.nAmount);
        BOOST_CHECK_EQUAL(locked.GetPrivacyVNextUnconfirmedBalance(nAnchor), 0);
    }

    // A fresh wallet over the same file: the lock is a record, not process state.
    {
        CWallet reloaded(walletFile);
        BOOST_REQUIRE_EQUAL(CWalletDB(walletFile).LoadWallet(&reloaded), DB_LOAD_OK);
        BOOST_CHECK(reloaded.IsPrivacyVNextCollateralLocked(record.keyImage));
        CPrivacyVNextCollateralRegistration loaded;
        BOOST_REQUIRE(reloaded.GetPrivacyVNextCollateralRegistration(
            record.keyImage, loaded));
        BOOST_CHECK_EQUAL(loaded.strAddr, record.strAddr);
        BOOST_CHECK_EQUAL(loaded.strPoolPayout, record.strPoolPayout);
        BOOST_CHECK(loaded.hashContext == record.hashContext);
        BOOST_CHECK(loaded.fundingTxHash == collateral.txhash);

        BOOST_REQUIRE(reloaded.SelectPrivacyVNextNotes(100, nSpendHeight, vSelected,
                                                       nValue));
        BOOST_CHECK_EQUAL(vSelected.size(), 1U);
        BOOST_CHECK_EQUAL(vSelected[0].nAmount, ordinary.nAmount);

        // Release is the deliberate deregistration path and the only way back.
        std::string error;
        BOOST_REQUIRE_MESSAGE(
            reloaded.ReleasePrivacyVNextCollateralRegistration(record.keyImage,
                                                               error), error);
        BOOST_CHECK(!reloaded.IsPrivacyVNextCollateralLocked(record.keyImage));
        BOOST_REQUIRE(reloaded.SelectPrivacyVNextNotes(100, nSpendHeight, vSelected,
                                                       nValue));
        BOOST_CHECK_EQUAL(vSelected[0].nAmount, collateral.nAmount);
    }

    // The release is persisted too, or the next restart would re-lock a note the
    // operator deliberately freed.
    {
        CWallet released(walletFile);
        BOOST_REQUIRE_EQUAL(CWalletDB(walletFile).LoadWallet(&released), DB_LOAD_OK);
        BOOST_CHECK(!released.IsPrivacyVNextCollateralLocked(record.keyImage));
    }
}

// Ranking for a private registration: provenance dominates age (an old shield-funded
// note ranks below a fresh mask-7 self-transfer); within a class the oldest note wins.
BOOST_AUTO_TEST_CASE(restored_notes_derive_collateral_locks_from_chain)
{
    LOCK(cs_main);
    CTxDB db;
    CWallet restored;
    const int height = 1000;
    CPrivacyVNextWalletNote note = MakeVNextNote(25000ULL * COIN,
        height - MIN_SHIELDED_SPEND_DEPTH, true, 0x76);
    note.nLeafIndex = 0;
    restored.vPrivacyVNextNotes.push_back(note);
    uint256 key;
    std::copy(note.vchKeyImage.begin(), note.vchKeyImage.end(), key.begin());
    const uint256 context = CNShieldedRegistrationContext(CKeyID(uint160(9)));
    BOOST_REQUIRE(db.ErasePrivacyVNextNullifier(key));
    BOOST_REQUIRE(db.WritePrivacyVNextCollateral(key,
        CPrivacyVNextCollateralAttestation(uint256(991), context, 100)));
    std::string error;
    BOOST_REQUIRE(restored.RefreshPrivacyVNextCollateralLocks(error));
    BOOST_CHECK(restored.mapPrivacyVNextCollateral.empty());
    BOOST_CHECK(restored.IsPrivacyVNextNoteCollateralLocked(note));
    BOOST_CHECK(restored.IsPrivacyVNextCollateralLocked(key));
    std::vector<CPrivacyVNextWalletNote> selected;
    int64_t value;
    BOOST_CHECK(!restored.SelectPrivacyVNextNotes(1, height, selected, value));
    CPrivacyVNextWalletNote selectedNote;
    BOOST_CHECK(!restored.SelectPrivacyVNextMixNote(db, note.nAmount, height, 1, selectedNote, error));
    BOOST_CHECK_EQUAL(restored.CountPrivacyVNextMixNotes(db, note.nAmount, height), 0U);
    CPrivacyVNextNullifierSpent spent;
    spent.txnHash = uint256(992);
    spent.nHeight = height;
    spent.nIndex = 0;
    BOOST_REQUIRE(db.WritePrivacyVNextNullifier(key, spent));
    BOOST_CHECK(!restored.IsPrivacyVNextCollateralLocked(key));
    BOOST_REQUIRE(db.ErasePrivacyVNextNullifier(key));
    BOOST_CHECK(restored.IsPrivacyVNextCollateralLocked(key));
    BOOST_REQUIRE(db.ErasePrivacyVNextCollateral(key));
    BOOST_CHECK(!restored.IsPrivacyVNextCollateralLocked(key));
}

BOOST_AUTO_TEST_CASE(typed_collateral_records_migrate_legacy_wallets)
{
    struct RawWalletDB : CWalletDB
    {
        explicit RawWalletDB(const std::string& file) : CWalletDB(file) {}
        using CDB::Write;
        using CDB::Exists;
        using CDB::Read;
    } db("iv5-typed-collateral.dat");
    const CPrivacyVNextWalletNote note = MakeVNextNote(25000ULL * COIN, 10, true, 0x77);
    CPrivacyVNextCollateralRegistration old = MakeCollateralRecord(note);
    const auto oldKey = std::make_pair(std::string("iv5coll"), old.keyImage);
    BOOST_REQUIRE(db.Write(oldKey, static_cast<const CPrivacyVNextLegacyCollateralRegistration&>(old)));
    CWallet loaded("iv5-typed-collateral.dat");
    BOOST_REQUIRE_EQUAL(db.LoadWallet(&loaded), DB_LOAD_OK);
    CPrivacyVNextCollateralRegistration migrated;
    BOOST_REQUIRE(loaded.GetPrivacyVNextCollateralRegistration(old.keyImage, migrated));
    BOOST_CHECK_EQUAL(migrated.nVersion, 1);
    BOOST_CHECK_EQUAL(migrated.nKind, IV5_COLLATERAL_LEGACY);
    BOOST_CHECK(migrated.hashContext == old.hashContext);
    BOOST_CHECK(!db.Exists(oldKey));
    BOOST_REQUIRE(db.Read(std::make_pair(std::string("iv5coll2"), old.keyImage), migrated));
    CPrivacyVNextCollateralRegistration shielded;
    shielded.nKind = IV5_COLLATERAL_SHIELDED_CN;
    shielded.keyImage = uint256(1999);
    shielded.fundingTxHash = uint256(2000);
    shielded.payoutKeyId = uint160(1);
    shielded.hashContext = CNShieldedRegistrationContext(CKeyID(shielded.payoutKeyId));
    BOOST_REQUIRE(shielded.IsValid());
    BOOST_REQUIRE(db.WritePrivacyVNextCollateral(shielded));
    CWallet reopened("iv5-typed-collateral.dat");
    BOOST_REQUIRE_EQUAL(db.LoadWallet(&reopened), DB_LOAD_OK);
    BOOST_REQUIRE(reopened.GetPrivacyVNextCollateralRegistration(shielded.keyImage, migrated));
    BOOST_CHECK_EQUAL(migrated.nKind, IV5_COLLATERAL_SHIELDED_CN);
    migrated.nVersion = 2;
    BOOST_CHECK(!migrated.IsValid());
    migrated = shielded;
    migrated.payoutKeyId = uint160(2);
    BOOST_CHECK(!migrated.IsValid());
    BOOST_REQUIRE(db.ErasePrivacyVNextCollateral(old.keyImage));
    BOOST_REQUIRE(db.ErasePrivacyVNextCollateral(shielded.keyImage));
}

BOOST_AUTO_TEST_CASE(cn_payout_keys_cannot_be_reused_and_delay_survives_restore)
{
    CWallet wallet;
    CKey key;
    key.MakeNewKey(true);
    const CKeyID id = key.GetPubKey().GetID();
    BOOST_CHECK(wallet.IsFreshCNPayeeKey(id));
    CWalletTx tx;
    tx.vout.push_back(CTxOut(COIN, GetScriptForDestination(id)));
    wallet.mapWallet[uint256(77)] = tx;
    BOOST_CHECK(!wallet.IsFreshCNPayeeKey(id));
    wallet.mapWallet.clear();
    wallet.setCNPayeeKeys.insert(id);
    BOOST_CHECK(!wallet.IsFreshCNPayeeKey(id));
    wallet.vchPrivacyVNextSeed.assign(32, 0x17);
    CWallet restored;
    restored.vchPrivacyVNextSeed = wallet.vchPrivacyVNextSeed;
    CPrivacyVNextWalletNote note;
    note.txhash = uint256(31);
    note.nHeight = 100;
    const int earliest = wallet.PrivacyVNextCNAttestationHeight(note);
    BOOST_CHECK_EQUAL(restored.PrivacyVNextCNAttestationHeight(note), earliest);
    BOOST_CHECK(earliest >= note.nHeight + MIN_SHIELDED_SPEND_DEPTH + 100);
    BOOST_CHECK(earliest <= note.nHeight + MIN_SHIELDED_SPEND_DEPTH + 1000);
}

BOOST_AUTO_TEST_CASE(privacy_vnext_collateral_candidates_rank_by_provenance_then_age)
{
    std::vector<CPrivacyVNextCollateralCandidate> v(5);
    v[0].nProvenance = IV5_NOTE_SHIELD_FUNDED;
    v[0].note.nHeight = 10;
    v[1].nProvenance = IV5_NOTE_SELF_TRANSFER;
    v[1].note.nHeight = 900;
    v[2].nProvenance = IV5_NOTE_SELF_TRANSFER;
    v[2].note.nHeight = 400;
    v[3].nProvenance = IV5_NOTE_DISCLOSED_TRANSFER;
    v[3].note.nHeight = 20;
    v[4].nProvenance = IV5_NOTE_RECEIVED_TRANSFER;
    v[4].note.nHeight = 800;

    std::sort(v.begin(), v.end(), PrivacyVNextCollateralCandidateBetter);

    BOOST_CHECK_EQUAL(v[0].nProvenance, (int)IV5_NOTE_SELF_TRANSFER);
    BOOST_CHECK_EQUAL(v[0].note.nHeight, 400);
    BOOST_CHECK_EQUAL(v[1].nProvenance, (int)IV5_NOTE_SELF_TRANSFER);
    BOOST_CHECK_EQUAL(v[1].note.nHeight, 900);
    BOOST_CHECK_EQUAL(v[2].nProvenance, (int)IV5_NOTE_RECEIVED_TRANSFER);
    BOOST_CHECK_EQUAL(v[3].nProvenance, (int)IV5_NOTE_DISCLOSED_TRANSFER);
    // Last whatever its age, and never the default pick.
    BOOST_CHECK_EQUAL(v[4].nProvenance, (int)IV5_NOTE_SHIELD_FUNDED);
    BOOST_CHECK_EQUAL(v[4].note.nHeight, 10);
}

// A round has no change, so only a note worth exactly the round amount is a candidate;
// larger, smaller, held, or unplaced notes are not.
BOOST_AUTO_TEST_CASE(a_mix_takes_a_note_worth_exactly_what_the_round_asks)
{
    const std::string walletFile("iv5-mix-select-test.dat");
    CWallet wallet(walletFile);
    CTxDB txdb("r+");
    const int nDeep = 100;
    BestHeightOverride height(nDeep + 200);
    const uint64_t nRequired = 1000;

    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(nRequired - 1, nDeep, true, 61));
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(nRequired + 1, nDeep, true, 62));
    CPrivacyVNextWalletNote chosen;
    std::string strError;
    BOOST_CHECK_MESSAGE(!wallet.SelectPrivacyVNextMixNote(txdb, nRequired, nDeep + 100, 4096,
                                                          chosen, strError),
                        "a note that is not the round's amount was offered to it");
    BOOST_CHECK(strError.find("exactly") != std::string::npos);

    // The exact one, and the older of two exact ones: a wallet that denominated once works
    // through its notes rather than returning to the newest each time.
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(nRequired, nDeep + 5, true, 63));
    wallet.vPrivacyVNextNotes.push_back(MakeVNextNote(nRequired, nDeep, true, 64));
    BOOST_REQUIRE_MESSAGE(wallet.SelectPrivacyVNextMixNote(txdb, nRequired, nDeep + 100, 4096,
                                                           chosen, strError), strError);
    BOOST_CHECK_EQUAL(chosen.nOutputIndex, 64u);

    // A held note is value the operator set aside, and a round is not allowed to take it.
    BOOST_REQUIRE(wallet.SetPrivacyVNextHold(uint256(64), 64, true, strError));
    BOOST_REQUIRE(wallet.SelectPrivacyVNextMixNote(txdb, nRequired, nDeep + 100, 4096, chosen,
                                                   strError));
    BOOST_CHECK_MESSAGE(chosen.nOutputIndex == 63u, "a held note was offered to a round");

    // Unless the hold is the one preparing it for mixing: that note is held against every
    // other spend, and a round is what it was prepared for.
    BOOST_REQUIRE(wallet.MarkPrivacyVNextMixPrepared(uint256(64), 64, strError));
    BOOST_REQUIRE(wallet.SelectPrivacyVNextMixNote(txdb, nRequired, nDeep + 100, 4096, chosen,
                                                   strError));
    BOOST_CHECK_MESSAGE(chosen.nOutputIndex == 64u, "a note prepared for mixing was refused");
    // One attempt at a time: a note another attempt is using is not offered again, and when
    // that attempt ends early a prepared note goes back to held rather than to spendable.
    wallet.setPrivacyVNextMixInUse.insert(std::make_pair(uint256(64), (uint32_t)64));
    BOOST_REQUIRE(wallet.SelectPrivacyVNextMixNote(txdb, nRequired, nDeep + 100, 4096, chosen,
                                                   strError));
    BOOST_CHECK_EQUAL(chosen.nOutputIndex, 63u);
    wallet.EndPrivacyVNextMixAttempt(uint256(64), 64);
    BOOST_CHECK(wallet.setPrivacyVNextMixInUse.empty());
    BOOST_CHECK(wallet.IsPrivacyVNextNoteHeld(wallet.vPrivacyVNextNotes[3]));
    // A note whose final share left stays committed across restarts and regardless of
    // age; only a manual release offers it again.
    BOOST_REQUIRE(wallet.MarkPrivacyVNextMixCommitted(uint256(64), 64, GetTime() - 86400,
                                                      strError));
    BOOST_REQUIRE(wallet.SelectPrivacyVNextMixNote(txdb, nRequired, nDeep + 100, 4096, chosen,
                                                   strError));
    BOOST_CHECK_MESSAGE(chosen.nOutputIndex == 63u, "a committed note was offered to a round");
    bool fWasCommitted = false;
    BOOST_REQUIRE(wallet.ReleasePrivacyVNextMixNote(uint256(64), 64, fWasCommitted, strError));
    BOOST_CHECK(fWasCommitted);
    // Released by hand it is out of mixing altogether: no longer prepared, so while it stays
    // held no round takes it, whatever the hold is later for.
    BOOST_CHECK(!wallet.setPrivacyVNextMixPrepared.count(std::make_pair(uint256(64), (uint32_t)64)));
    BOOST_REQUIRE(wallet.SelectPrivacyVNextMixNote(txdb, nRequired, nDeep + 100, 4096, chosen,
                                                   strError));
    BOOST_CHECK_EQUAL(chosen.nOutputIndex, 63u);
    BOOST_REQUIRE(wallet.ReleasePrivacyVNextMixNote(uint256(64), 64, fWasCommitted, strError));
    BOOST_CHECK(!fWasCommitted);
    BOOST_REQUIRE(wallet.MarkPrivacyVNextMixPrepared(uint256(64), 64, strError));
    BOOST_REQUIRE(wallet.SelectPrivacyVNextMixNote(txdb, nRequired, nDeep + 100, 4096, chosen,
                                                   strError));
    BOOST_CHECK_EQUAL(chosen.nOutputIndex, 64u);
    wallet.setPrivacyVNextMixPrepared.clear();
    wallet.mapPrivacyVNextMixCommitted.clear();

    // And a note the anchor cannot prove against is not a candidate either: its leaf is
    // past the tree every seat in the round anchors to.
    BOOST_CHECK(!wallet.SelectPrivacyVNextMixNote(txdb, nRequired, nDeep + 100, 63, chosen,
                                                  strError));

    // Ready notes at a tier, which a driver tops up on its own schedule so preparing and
    // joining are not adjacent events.
    BOOST_CHECK_EQUAL(wallet.CountPrivacyVNextMixNotes(txdb, nRequired, nDeep + 100), 1u);
    BOOST_REQUIRE(wallet.SetPrivacyVNextHold(uint256(64), 64, false, strError));
    BOOST_CHECK_MESSAGE(wallet.CountPrivacyVNextMixNotes(txdb, nRequired, nDeep + 100) == 2u,
                        "a released note did not come back into the stock");
    BOOST_CHECK_EQUAL(wallet.CountPrivacyVNextMixNotes(txdb, nRequired + 7, nDeep + 100), 0u);
    {
        CWalletDB walletdb(walletFile);
        walletdb.ErasePrivacyVNextHold(uint256(64), 64);
        walletdb.ErasePrivacyVNextMixPrepared(uint256(64), 64);
        walletdb.ErasePrivacyVNextMixCommitted(uint256(64), 64);
    }
}

// abandontransaction: a stuck, never-confirmed spend releases the coin it spent,
// drops out of the balance, and the abandoned flag survives a wallet reload.
BOOST_AUTO_TEST_CASE(abandontransaction_lifecycle)
{
    const std::string walletFile("wallet-abandon-test.dat");
    CWallet wallet(walletFile);
    bool fFirstRun;
    BOOST_REQUIRE(wallet.LoadWallet(fFirstRun) == DB_LOAD_OK);

    CKey key;
    key.MakeNewKey(true);
    BOOST_REQUIRE(wallet.AddKeyPubKey(key, key.GetPubKey()));
    CScript scriptMine;
    scriptMine.SetDestination(key.GetPubKey().GetID());

    uint256 hashFund, hashStuck;
    {
        LOCK2(cs_main, wallet.cs_wallet);

        CWalletTx wtxFund(&wallet);
        wtxFund.vin.push_back(CTxIn(uint256(777), 0)); // not coinbase, not tracked, just non-empty
        wtxFund.vout.push_back(CTxOut(100000, scriptMine));
        BOOST_REQUIRE(wallet.AddToWallet(wtxFund));
        hashFund = wtxFund.GetHash();

        // simulate the coin already having been spent by the tx under test
        wallet.mapWallet[hashFund].MarkSpent(0);
        wallet.mapWallet[hashFund].WriteToDisk();

        CWalletTx wtxStuck(&wallet);
        wtxStuck.vin.push_back(CTxIn(hashFund, 0));
        wtxStuck.vout.push_back(CTxOut(90000, scriptMine));
        BOOST_REQUIRE(wallet.AddToWallet(wtxStuck));
        hashStuck = wtxStuck.GetHash();

        // not in a block, not in the mempool: eligible for abandon
        BOOST_CHECK_EQUAL(wallet.mapWallet[hashStuck].GetDepthInMainChain(), -1);
    }

    // refused: not a wallet transaction
    {
        LOCK2(cs_main, wallet.cs_wallet);
        BOOST_CHECK(!wallet.AbandonTransaction(uint256(12345)));
    }

    // refused while reachable in the mempool
    {
        LOCK(mempool.cs);
        mempool.addUnchecked(hashStuck, wallet.mapWallet[hashStuck]);
    }
    {
        LOCK2(cs_main, wallet.cs_wallet);
        BOOST_CHECK(!wallet.AbandonTransaction(hashStuck));
    }
    {
        LOCK(mempool.cs);
        mempool.remove(wallet.mapWallet[hashStuck]);
    }

    // accepted once clear of the mempool
    {
        LOCK2(cs_main, wallet.cs_wallet);
        BOOST_REQUIRE(wallet.AbandonTransaction(hashStuck));
        BOOST_CHECK(wallet.mapWallet[hashStuck].isAbandoned());
        BOOST_CHECK_EQUAL(wallet.mapWallet[hashStuck].GetAvailableCredit(), 0);
        // the coin it spent is available again
        BOOST_CHECK(!wallet.IsSpent(hashFund, 0));
    }

    // the abandoned flag survives a reload
    {
        CWallet reloaded(walletFile);
        bool fFirstRunReload;
        DBErrors reloadErr = reloaded.LoadWallet(fFirstRunReload);
        BOOST_REQUIRE_MESSAGE(reloadErr == DB_LOAD_OK,
                              "LoadWallet returned " << (int)reloadErr);
        LOCK(reloaded.cs_wallet);
        BOOST_REQUIRE(reloaded.mapWallet.count(hashStuck));
        BOOST_CHECK(reloaded.mapWallet[hashStuck].isAbandoned());
    }
}

// GetBalances is the GUI's single walk; every field must equal its individual getter.
BOOST_AUTO_TEST_CASE(getbalances_matches_individual_getters)
{
    const std::string walletFile("wallet-getbalances-test.dat");
    CWallet wallet(walletFile);
    bool fFirstRun;
    BOOST_REQUIRE(wallet.LoadWallet(fFirstRun) == DB_LOAD_OK);

    CKey key;
    key.MakeNewKey(true);
    BOOST_REQUIRE(wallet.AddKeyPubKey(key, key.GetPubKey()));
    CScript scriptMine;
    scriptMine.SetDestination(key.GetPubKey().GetID());
    CKey watchKey;
    watchKey.MakeNewKey(true);
    CScript scriptWatch;
    scriptWatch.SetDestination(watchKey.GetPubKey().GetID());
    BOOST_REQUIRE(wallet.AddWatchOnly(scriptWatch));

    std::vector<uint256> vMempool;
    {
        LOCK2(cs_main, wallet.cs_wallet);

        CWalletTx wtxFund(&wallet);
        wtxFund.vin.push_back(CTxIn(uint256(901), 0));
        wtxFund.vout.push_back(CTxOut(100000, scriptMine));
        wtxFund.vout.push_back(CTxOut(200000, scriptMine));
        wtxFund.vout.push_back(CTxOut(300000, scriptWatch));
        BOOST_REQUIRE(wallet.AddToWallet(wtxFund));
        const uint256 hashFund = wtxFund.GetHash();
        COutPoint locked(hashFund, 1);
        wallet.LockCoin(locked);

        CWalletTx wtxSpend(&wallet);
        wtxSpend.vin.push_back(CTxIn(hashFund, 0));
        wtxSpend.vout.push_back(CTxOut(90000, scriptMine));
        wtxSpend.vout.push_back(CTxOut(5000, scriptWatch));
        BOOST_REQUIRE(wallet.AddToWallet(wtxSpend));
        vMempool.push_back(wtxSpend.GetHash());

        CWalletTx wtxRecv(&wallet);
        wtxRecv.vin.push_back(CTxIn(uint256(902), 1));
        wtxRecv.vout.push_back(CTxOut(70000, scriptMine));
        wtxRecv.vout.push_back(CTxOut(80000, scriptWatch));
        BOOST_REQUIRE(wallet.AddToWallet(wtxRecv));
        vMempool.push_back(wtxRecv.GetHash());

        CWalletTx wtxLockTime(&wallet);
        wtxLockTime.vin.push_back(CTxIn(uint256(903), 0, CScript(), 0));
        wtxLockTime.nLockTime = 2000000000;
        wtxLockTime.vout.push_back(CTxOut(40000, scriptMine));
        BOOST_REQUIRE(wallet.AddToWallet(wtxLockTime));

        CWalletTx wtxCoinbase(&wallet);
        wtxCoinbase.vin.push_back(CTxIn());
        wtxCoinbase.vin[0].scriptSig = CScript() << std::vector<unsigned char>(4, 0);
        wtxCoinbase.vout.push_back(CTxOut(50000, scriptMine));
        BOOST_REQUIRE(wallet.AddToWallet(wtxCoinbase));
    }
    {
        LOCK(mempool.cs);
        for (const uint256& h : vMempool)
            mempool.addUnchecked(h, wallet.mapWallet[h]);
    }

    for (int pass = 0; pass < 2; ++pass)
    {
        const CWallet::Balances b = wallet.GetBalances();
        BOOST_CHECK_EQUAL(b.nBalance, wallet.GetBalance());
        BOOST_CHECK_EQUAL(b.nAnon, wallet.GetAnonBalance());
        BOOST_CHECK_EQUAL(b.nUnconfirmed, wallet.GetUnconfirmedBalance());
        BOOST_CHECK_EQUAL(b.nImmature, wallet.GetImmatureBalance());
        BOOST_CHECK_EQUAL(b.nStake, wallet.GetStake());
        BOOST_CHECK_EQUAL(b.nNewMint, wallet.GetNewMint());
        BOOST_CHECK_EQUAL(b.nUnlocked, wallet.GetUnlockedBalance());
        BOOST_CHECK_EQUAL(b.nLocked, wallet.GetLockedBalance());
        BOOST_CHECK_EQUAL(b.nStakeAmount, wallet.GetStakeAmount());
        BOOST_CHECK_EQUAL(b.nWatch, wallet.GetWatchOnlyBalance());
        BOOST_CHECK_EQUAL(b.nWatchUnconfirmed, wallet.GetUnconfirmedWatchOnlyBalance());
        BOOST_CHECK_EQUAL(b.nWatchImmature, wallet.GetImmatureWatchOnlyBalance());
        BOOST_CHECK(b.nUnconfirmed > 0);
        BOOST_CHECK(b.nWatchUnconfirmed > 0);

        const CWallet::Balances noWatch = wallet.GetBalances(false);
        BOOST_CHECK_EQUAL(noWatch.nWatchUnconfirmed, 0);
        BOOST_CHECK_EQUAL(noWatch.nUnconfirmed, b.nUnconfirmed);
    }

    {
        LOCK(mempool.cs);
        for (const uint256& h : vMempool)
            mempool.remove(wallet.mapWallet[h]);
    }
}

BOOST_AUTO_TEST_CASE(split_block_count_is_bounded)
{
    BOOST_CHECK(!IsValidSplitBlockCount(0));
    BOOST_CHECK(!IsValidSplitBlockCount(-3));
    BOOST_CHECK(!IsValidSplitBlockCount(MAX_SPLIT_BLOCK_OUTPUTS + 1));
    BOOST_CHECK(IsValidSplitBlockCount(1));
    BOOST_CHECK(IsValidSplitBlockCount(MAX_SPLIT_BLOCK_OUTPUTS));

    CWallet wallet;
    CKey key;
    key.MakeNewKey(true);
    CScript script;
    script.SetDestination(key.GetPubKey().GetID());
    int counts[] = {0, -1, MAX_SPLIT_BLOCK_OUTPUTS + 1};
    for (int n : counts)
    {
        CCoinControl cc;
        cc.fSplitBlock = true;
        cc.nSplitBlock = n;
        std::vector<std::pair<CScript, int64_t> > vecSend;
        vecSend.push_back(std::make_pair(script, (int64_t)COIN));
        CWalletTx wtx;
        CReserveKey reservekey(&wallet);
        int64_t nFee = 0;
        int32_t nChangePos = -1;
        std::string strReason;
        BOOST_CHECK(!wallet.CreateTransaction(vecSend, wtx, reservekey, nFee, nChangePos, &cc, NULL, &strReason));
        BOOST_CHECK_EQUAL(strReason, "Invalid UTXO split count");

    }
}

BOOST_AUTO_TEST_CASE(backup_refuses_live_wallet_file)
{
    boost::filesystem::path dir = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("bk-%%%%-%%%%");
    boost::filesystem::create_directories(dir / "sub");
    boost::filesystem::path src = dir / "wallet.dat";
    { FILE* f = fopen(src.string().c_str(), "wb"); fputs("x", f); fclose(f); }
    boost::filesystem::create_symlink(src, dir / "link.dat");

    BOOST_CHECK(BackupDestIsSource(src.string(), src.string()));
    BOOST_CHECK(BackupDestIsSource(src.string(), dir.string()));
    BOOST_CHECK(BackupDestIsSource(src.string(), (dir / "sub" / ".." / "wallet.dat").string()));
    BOOST_CHECK(BackupDestIsSource(src.string(), (dir / "link.dat").string()));
    BOOST_CHECK(!BackupDestIsSource(src.string(), (dir / "sub").string()));
    BOOST_CHECK(!BackupDestIsSource(src.string(), (dir / "copy.dat").string()));
    boost::filesystem::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(send_amount_total_stays_in_money_range)
{
    CScript script;
    script << OP_TRUE;
    std::vector<std::pair<CScript, int64_t> > v;
    int64_t nTotal = -1;
    v.push_back(std::make_pair(script, 5 * COIN));
    v.push_back(std::make_pair(script, 7 * COIN));
    BOOST_CHECK(SumSendAmounts(v, nTotal));
    BOOST_CHECK_EQUAL(nTotal, 12 * COIN);

    v.assign(2, std::make_pair(script, (int64_t)MAX_MONEY));
    BOOST_CHECK(!SumSendAmounts(v, nTotal));

    v.assign(6000, std::make_pair(script, (int64_t)MAX_MONEY));
    BOOST_CHECK(!SumSendAmounts(v, nTotal));

    v.assign(1, std::make_pair(script, (int64_t)MAX_MONEY + 1));
    BOOST_CHECK(!SumSendAmounts(v, nTotal));

    v.clear();
    v.push_back(std::make_pair(script, 10 * COIN));
    v.push_back(std::make_pair(script, -1 * COIN));
    BOOST_CHECK(!SumSendAmounts(v, nTotal));
}


BOOST_AUTO_TEST_CASE(change_never_pays_an_input_script)
{
    CKey kIn, kOther;
    kIn.MakeNewKey(true);
    kOther.MakeNewKey(true);
    CScript scriptIn = GetScriptForDestination(kIn.GetPubKey().GetID());
    CScript scriptOther = GetScriptForDestination(kOther.GetPubKey().GetID());

    CTransaction tx;
    tx.vout.push_back(CTxOut(COIN, scriptOther));
    tx.vout.push_back(CTxOut(COIN, scriptIn));
    CWalletTx wtx(&wallet, tx);

    std::set<std::pair<const CWalletTx*, unsigned int> > setCoins;
    BOOST_CHECK(!ScriptMatchesAnyInput(NULL, scriptIn, setCoins));
    setCoins.insert(std::make_pair(&wtx, 0u));
    BOOST_CHECK(!ScriptMatchesAnyInput(NULL, scriptIn, setCoins));
    BOOST_CHECK(ScriptMatchesAnyInput(NULL, scriptOther, setCoins));
    setCoins.insert(std::make_pair(&wtx, 1u));
    BOOST_CHECK(ScriptMatchesAnyInput(NULL, scriptIn, setCoins));
}

static CScript PayToPubKey(const CPubKey& pub)
{
    CScript s;
    s << std::vector<unsigned char>(pub.begin(), pub.end()) << OP_CHECKSIG;
    return s;
}

// Change paying any form of an input's key matches that input.
BOOST_AUTO_TEST_CASE(change_matches_every_form_of_an_input_key)
{
    CKey key, keyOther;
    key.MakeNewKey(true);
    keyOther.MakeNewKey(true);
    CPubKey pubC = key.GetPubKey();
    CPubKey pubU = pubC;
    BOOST_CHECK(pubU.Decompress());
    BOOST_CHECK(!pubU.IsCompressed());

    CBasicKeyStore keystore;
    BOOST_CHECK(keystore.AddKeyPubKey(key, pubC));

    std::vector<CScript> forms;
    forms.push_back(PayToPubKey(pubC));
    forms.push_back(PayToPubKey(pubU));
    forms.push_back(GetScriptForDestination(pubC.GetID()));
    forms.push_back(GetScriptForDestination(pubU.GetID()));
    CScript scriptOther = GetScriptForDestination(keyOther.GetPubKey().GetID());

    for (size_t i = 0; i < forms.size(); i++)
    {
        CTransaction tx;
        tx.vout.push_back(CTxOut(COIN, forms[i]));
        CWalletTx wtx(&wallet, tx);
        std::set<std::pair<const CWalletTx*, unsigned int> > setCoins;
        setCoins.insert(std::make_pair(&wtx, 0u));
        for (size_t j = 0; j < forms.size(); j++)
            BOOST_CHECK_MESSAGE(ScriptMatchesAnyInput(&keystore, forms[j], setCoins), "input form " << i << " change form " << j);
        BOOST_CHECK(!ScriptMatchesAnyInput(&keystore, scriptOther, setCoins));
    }
}

// Pins the transparent block-signature rule: vout[1] must carry the raw key.
BOOST_AUTO_TEST_CASE(coinstake_block_signature_needs_pay_to_pubkey)
{
    CKey key;
    key.MakeNewKey(true);
    CBlock block;
    CTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vout.resize(1);
    coinbase.vout[0].SetEmpty();
    CTransaction coinstake;
    coinstake.vin.push_back(CTxIn(uint256(1), 0));
    coinstake.vout.resize(1);
    coinstake.vout[0].SetEmpty();
    coinstake.vout.push_back(CTxOut(COIN, CScript() << key.GetPubKey() << OP_CHECKSIG));
    block.vtx.push_back(coinbase);
    block.vtx.push_back(coinstake);
    BOOST_REQUIRE(block.IsProofOfStake());
    BOOST_REQUIRE(key.Sign(block.GetHash(), block.vchBlockSig));
    BOOST_CHECK(block.CheckBlockSignature());

    block.vtx[1].vout[1].scriptPubKey = GetScriptForDestination(key.GetPubKey().GetID());
    block.vchBlockSig.clear();
    BOOST_REQUIRE(key.Sign(block.GetHash(), block.vchBlockSig));
    BOOST_CHECK(!block.CheckBlockSignature());
}

// Coinbase keys rotate within a fixed ring drawn from the keypool: every key mined to is in a
// pre-mining backup, the ring survives a reload, and a restart draws nothing.
BOOST_AUTO_TEST_CASE(coinbase_keys_stay_within_a_backed_up_ring)
{
    const std::string walletFile("wallet-coinbase-ring-test.dat");
    std::set<CKeyID> setBackup;
    std::vector<CKeyID> vRing;
    CKeyID keyAfter;
    {
        CWallet wallet(walletFile);
        bool fFirstRun;
        DBErrors err = wallet.LoadWallet(fFirstRun);
        BOOST_REQUIRE_MESSAGE(err == DB_LOAD_OK, "LoadWallet returned " << (int)err);
        {
            // The mock database is shared with the test wallet: pool at indices it never uses.
            LOCK(wallet.cs_wallet);
            wallet.setKeyPool.clear();
            wallet.setKeyPool.insert(1000000);
            wallet.TopUpKeyPool();
            wallet.setKeyPool.erase(1000000);
        }
        wallet.GetAllReserveKeys(setBackup);
        BOOST_REQUIRE(setBackup.size() >= CWallet::COINBASE_RING_SIZE);

        std::string strErr;
        CKeyID first, again;
        BOOST_REQUIRE(wallet.GetCoinbaseKey(first, strErr));
        BOOST_CHECK(strErr.empty());
        BOOST_REQUIRE(wallet.GetCoinbaseKey(again, strErr));
        BOOST_CHECK(first == again);
        BOOST_REQUIRE_EQUAL(wallet.vCoinbaseRing.size(), CWallet::COINBASE_RING_SIZE);
        vRing = wallet.vCoinbaseRing;
        BOOST_FOREACH(const CKeyID& id, vRing)
        {
            BOOST_CHECK(setBackup.count(id));
            BOOST_CHECK(wallet.HaveKey(id));
            BOOST_CHECK(!wallet.mapAddressBook.count(id));
        }

        std::set<CKeyID> setPaid;
        const unsigned int nBlocks = 2 * CWallet::COINBASE_RING_SIZE + 5;
        for (unsigned int i = 0; i < nBlocks; i++)
        {
            CKeyID id;
            BOOST_REQUIRE(wallet.GetCoinbaseKey(id, strErr));
            BOOST_CHECK(std::find(vRing.begin(), vRing.end(), id) != vRing.end());
            setPaid.insert(id);
            CWalletTx wtx(&wallet);
            wtx.vin.resize(1);
            wtx.vin[0].prevout.SetNull();
            wtx.vin[0].scriptSig = CScript() << (int64_t)(i + 1) << std::vector<unsigned char>(4, 0);
            wtx.vout.push_back(CTxOut(COIN, GetScriptForDestination(id)));
            BOOST_REQUIRE(wtx.IsCoinBase());
            LOCK2(cs_main, wallet.cs_wallet);
            BOOST_REQUIRE(wallet.AddToWallet(wtx));
            CKeyID next;
            BOOST_REQUIRE(wallet.GetCoinbaseKey(next, strErr));
            BOOST_CHECK(next != id);
        }
        BOOST_CHECK_EQUAL(setPaid.size(), (size_t)CWallet::COINBASE_RING_SIZE);
        BOOST_CHECK(wallet.vCoinbaseRing == vRing);
        BOOST_REQUIRE(wallet.GetCoinbaseKey(keyAfter, strErr));
    }
    {
        CWallet reloaded(walletFile);
        bool fFirstRun;
        DBErrors err = reloaded.LoadWallet(fFirstRun);
        BOOST_REQUIRE_MESSAGE(err == DB_LOAD_OK, "LoadWallet returned " << (int)err);
        BOOST_CHECK(reloaded.vCoinbaseRing == vRing);
        std::set<CKeyID> setPoolBefore;
        reloaded.GetAllReserveKeys(setPoolBefore);
        std::string strErr;
        CKeyID id;
        BOOST_REQUIRE(reloaded.GetCoinbaseKey(id, strErr));
        BOOST_CHECK(id == keyAfter);
        std::set<CKeyID> setPoolAfter;
        reloaded.GetAllReserveKeys(setPoolAfter);
        BOOST_CHECK(setPoolBefore == setPoolAfter);
    }
}

BOOST_AUTO_TEST_SUITE_END()
