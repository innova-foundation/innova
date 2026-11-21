#include "walletmodel.h"
#include "guiconstants.h"
#include "optionsmodel.h"
#include "addresstablemodel.h"
#include "mintingtablemodel.h"
#include "transactiontablemodel.h"
#include "nametablemodel.h"

#include "ui_interface.h"
#include "wallet.h"
#include "walletdb.h" // for BackupWallet
#include "base58.h"
#include "smessage.h"
#include "shielded.h"
#include "silentpayments.h"
#include "innovarpc.h"
#include "json/json_spirit_value.h"
#include "walletworker.h"
#include "iv5rpcbridge.h"
#include <sstream>

#include <QSet>
#include <QTimer>
#include <QDebug>

#if BOOST_VERSION >= 107300
#include <boost/bind/bind.hpp>
using boost::placeholders::_1;
using boost::placeholders::_2;
using boost::placeholders::_3;
using boost::placeholders::_4;
using boost::placeholders::_5;
#else
#include <boost/bind.hpp>
#endif

WalletModel::WalletModel(CWallet *wallet, OptionsModel *optionsModel, QObject *parent) :
    QObject(parent), wallet(wallet), optionsModel(optionsModel), addressTableModel(0),
    transactionTableModel(0),
    cachedBalance(0), cachedSpendableBalance(0), cachedLockedBalance(0), cachedStake(0), cachedUnconfirmedBalance(0), cachedImmatureBalance(0), cachedWatchOnlyBalance(0), cachedWatchUnconfBalance(0), cachedWatchImmatureBalance(0), cachedPrivateBalance(0), cachedPrivatePendingBalance(0), cachedPrivateCollateralBalance(0), cachedPrivateHeldBalance(0), cachedPrivateWatchOnlyBalance(0),
    cachedNumTransactions(0),
    cachedEncryptionStatus(Unencrypted),
    cachedNumBlocks(0),
    fForceBalanceCheck(true),
    nLastBalanceCheckMs(0),
    fBalancePending(false),
    fBalanceAgain(false)
{

    fHaveWatchOnly = wallet->HaveWatchOnly();

    // Start background wallet worker thread
    walletThread = new WalletThread(wallet, this);

    addressTableModel = new AddressTableModel(wallet, this);
    mintingTableModel = new MintingTableModel(wallet, this);
    nameTableModel = new NameTableModel(wallet, this);
    transactionTableModel = new TransactionTableModel(wallet, this);

    // This timer will be fired repeatedly to update the balance
    pollTimer = new QTimer(this);
    connect(pollTimer, SIGNAL(timeout()), this, SLOT(pollBalanceChanged()));
    pollTimer->start(MODEL_UPDATE_DELAY);

    subscribeToCoreSignals();
}

WalletModel::~WalletModel()
{
    unsubscribeFromCoreSignals();
}

qint64 WalletModel::getBalance() const
{
    return wallet->GetBalance();
}
qint64 WalletModel::getUnlockedBalance() const
{
    return wallet->GetUnlockedBalance();
}
qint64 WalletModel::getLockedBalance() const
{
    return wallet->GetLockedBalance();
}

qint64 WalletModel::getUnconfirmedBalance() const
{
    return wallet->GetUnconfirmedBalance();
}

qint64 WalletModel::getStake() const
{
    return wallet->GetStake();
}

qint64 WalletModel::getStakeAmount() const
{
    return wallet->GetStakeAmount();
}

qint64 WalletModel::getImmatureBalance() const
{
    return wallet->GetImmatureBalance();
}

bool WalletModel::haveWatchOnly() const
{
    return fHaveWatchOnly;
}

qint64 WalletModel::getWatchBalance() const
{
    return wallet->GetWatchOnlyBalance();
}

qint64 WalletModel::getWatchUnconfirmedBalance() const
{
    return wallet->GetUnconfirmedWatchOnlyBalance();
}

qint64 WalletModel::getWatchImmatureBalance() const
{
    return wallet->GetImmatureWatchOnlyBalance();
}

int WalletModel::getNumTransactions() const
{
    int numTransactions = 0;
    {
        TRY_LOCK(wallet->cs_wallet, lockWallet);
        if (!lockWallet)
            return cachedNumTransactions; // Return cached value if lock contended
        numTransactions = wallet->mapWallet.size();
    }
    return numTransactions;
}

void WalletModel::updateStatus()
{
    EncryptionStatus newEncryptionStatus = getEncryptionStatus();

    if(cachedEncryptionStatus != newEncryptionStatus)
        emit encryptionStatusChanged(newEncryptionStatus);
}

void WalletModel::pollBalanceChanged()
{
    // Get required locks upfront. This avoids the GUI from getting stuck on
    // periodical polls if the core is holding the locks for a longer time -
    // for example, during a wallet rescan.
    TRY_LOCK(cs_main, lockMain);
    if(!lockMain)
        return;
    TRY_LOCK(wallet->cs_wallet, lockWallet);
    if(!lockWallet)
        return;

    if(fForceBalanceCheck && nBestHeight != cachedNumBlocks)
    {
        // A busy wallet changes every block at 1 s spacing; a full recompute walks every
        // transaction, so do it at most every 5 s and keep the request pending meanwhile.
        if (GetTimeMillis() - nLastBalanceCheckMs < 5000)
            return;
        nLastBalanceCheckMs = GetTimeMillis();
        int prevCachedBlocks = cachedNumBlocks;
        // Balance and number of transactions might have changed
        cachedNumBlocks = nBestHeight;

        checkBalanceChanged();

        // Only refresh name table every 10 blocks to reduce DB scan pressure
        if (nameTableModel && (nBestHeight - prevCachedBlocks >= 10 || prevCachedBlocks == 0))
            nameTableModel->update();
    }

    fForceBalanceCheck = false;
}

namespace
{
struct BalanceSnapshot
{
    CWallet::Balances bal;
    qint64 nPrivate = 0;
    qint64 nPrivatePending = 0;
    qint64 nPrivateCollateral = 0;
    qint64 nPrivateHeld = 0;
    qint64 nPrivateWatchOnly = 0;
};
}

void WalletModel::checkBalanceChanged()
{
    // The walk covers every wallet transaction and note; run it off the GUI thread.
    if (fBalancePending)
    {
        fBalanceAgain = true;
        return;
    }
    fBalancePending = true;
    CWallet *w = wallet;
    const bool fWatch = haveWatchOnly();
    Iv5Rpc::RunAsync(this, [w, fWatch]() {
        BalanceSnapshot b;
        if (fShutdown)
            return b;
        // cs_main first: the note getters take cs_shielded and then cs_main.
        LOCK(cs_main);
        b.bal = w->GetBalances(fWatch);
        b.nPrivate = w->GetPrivacyVNextBalance();
        b.nPrivatePending = w->GetPrivacyVNextUnconfirmedBalance();
        b.nPrivateCollateral = w->GetPrivacyVNextCollateralBalance();
        b.nPrivateHeld = w->GetPrivacyVNextHeldBalance();
        b.nPrivateWatchOnly = w->GetPrivacyVNextWatchOnlyBalance();
        return b;
    }, [this](const BalanceSnapshot& b) {
        fBalancePending = false;
        applyBalances(b.bal, b.nPrivate, b.nPrivatePending, b.nPrivateCollateral,
                      b.nPrivateHeld, b.nPrivateWatchOnly);
        if (fBalanceAgain)
        {
            fBalanceAgain = false;
            checkBalanceChanged();
        }
    });
}

void WalletModel::applyBalances(const CWallet::Balances& bal, qint64 newPrivateBalance,
                                qint64 newPrivatePendingBalance, qint64 newPrivateCollateralBalance,
                                qint64 newPrivateHeldBalance, qint64 newPrivateWatchOnlyBalance)
{
    qint64 newBalance = bal.nUnlocked;
    cachedSpendableBalance = bal.nBalance;
    qint64 newLockedBalance = bal.nLocked;
    qint64 newStake = bal.nStakeAmount;
    qint64 newUnconfirmedBalance = bal.nUnconfirmed;
    qint64 newImmatureBalance = bal.nImmature;
    qint64 newWatchOnlyBalance = bal.nWatch;
    qint64 newWatchUnconfBalance = bal.nWatchUnconfirmed;
    qint64 newWatchImmatureBalance = bal.nWatchImmature;

    if(cachedBalance != newBalance || cachedLockedBalance != newLockedBalance || cachedStake != newStake || cachedUnconfirmedBalance != newUnconfirmedBalance || cachedImmatureBalance != newImmatureBalance || cachedPrivateBalance != newPrivateBalance
       || cachedPrivatePendingBalance != newPrivatePendingBalance
       || cachedPrivateCollateralBalance != newPrivateCollateralBalance
       || cachedPrivateHeldBalance != newPrivateHeldBalance
       || cachedPrivateWatchOnlyBalance != newPrivateWatchOnlyBalance
       || cachedWatchOnlyBalance != newWatchOnlyBalance
       || cachedWatchUnconfBalance != newWatchUnconfBalance
       || cachedWatchImmatureBalance != newWatchImmatureBalance)
    {
        cachedBalance = newBalance;
        cachedLockedBalance = newLockedBalance;
        cachedWatchOnlyBalance = newWatchOnlyBalance;
        cachedWatchUnconfBalance = newWatchUnconfBalance;
        cachedWatchImmatureBalance = newWatchImmatureBalance;
        cachedStake = newStake;
        cachedUnconfirmedBalance = newUnconfirmedBalance;
        cachedImmatureBalance = newImmatureBalance;
        cachedPrivateBalance = newPrivateBalance;
        cachedPrivatePendingBalance = newPrivatePendingBalance;
        cachedPrivateCollateralBalance = newPrivateCollateralBalance;
        cachedPrivateHeldBalance = newPrivateHeldBalance;
        cachedPrivateWatchOnlyBalance = newPrivateWatchOnlyBalance;

        emit balanceChanged(newBalance, newLockedBalance, newStake, newUnconfirmedBalance, newImmatureBalance, newWatchOnlyBalance, newWatchUnconfBalance, newWatchImmatureBalance, newPrivateBalance);
    }
}

qint64 WalletModel::getShieldedBalance() const
{
    return wallet->GetShieldedBalance();
}

qint64 WalletModel::getPrivateBalance() const
{
    // GetPrivacyVNextBalance takes cs_shielded then cs_main; a block connect
    // holds them the other way. Take cs_main first, cached value on contention.
    TRY_LOCK(cs_main, lockMain);
    if (!lockMain)
        return cachedPrivateBalance;
    return wallet->GetPrivacyVNextBalance();
}

qint64 WalletModel::getPrivatePendingBalance() const
{
    // Same lock order as getPrivateBalance. Value owned but not spendable yet:
    // too shallow, or still waiting for the epoch that gives it a tree position.
    TRY_LOCK(cs_main, lockMain);
    if (!lockMain)
        return cachedPrivatePendingBalance;
    return wallet->GetPrivacyVNextUnconfirmedBalance();
}

qint64 WalletModel::getPrivateCollateralBalance() const
{
    // Owned, locked against a collateral registration; in neither figure above.
    TRY_LOCK(cs_main, lockMain);
    if (!lockMain)
        return cachedPrivateCollateralBalance;
    return wallet->GetPrivacyVNextCollateralBalance();
}

qint64 WalletModel::getPrivateHeldBalance() const
{
    // Held by z_holdiv5note; owned, in none of the figures above.
    TRY_LOCK(cs_main, lockMain);
    if (!lockMain)
        return cachedPrivateHeldBalance;
    return wallet->GetPrivacyVNextHeldBalance();
}

qint64 WalletModel::getPrivateWatchOnlyBalance() const
{
    // Received through imported IV5 viewing keys; not owned.
    TRY_LOCK(cs_main, lockMain);
    if (!lockMain)
        return cachedPrivateWatchOnlyBalance;
    return wallet->GetPrivacyVNextWatchOnlyBalance();
}

// Helper: serialize shielded address to base58 string (same as rpcshielded.cpp)
static std::string ShieldedAddrToString(const CShieldedPaymentAddress& addr)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << addr;
    std::vector<unsigned char> vch(ss.begin(), ss.end());
    return EncodeBase58Check(vch);
}

QString WalletModel::getNewShieldedAddress()
{
    if (!wallet)
        return QString();

    CShieldedPaymentAddress addr = wallet->GenerateNewShieldedAddress();
    return QString::fromStdString(ShieldedAddrToString(addr));
}

QStringList WalletModel::getShieldedAddresses() const
{
    QStringList list;
    if (!wallet)
        return list;

    LOCK(wallet->cs_wallet);
    for (const auto& pair : wallet->mapShieldedSpendingKeys)
        list.append(QString::fromStdString(ShieldedAddrToString(pair.first)));

    return list;
}

QString WalletModel::getNewSilentPaymentAddress()
{
    if (!wallet)
        return QString();

    CSilentPaymentAddress addr;
    if (!wallet->GenerateNewSilentPaymentKey(addr))
        return QString();

    return QString::fromStdString(addr.ToString());
}

QStringList WalletModel::getSilentPaymentAddresses() const
{
    QStringList list;
    if (!wallet)
        return list;

    LOCK(wallet->cs_shielded);
    for (const CSilentPaymentKey& key : wallet->vSilentPaymentKeys)
    {
        CSilentPaymentAddress addr;
        if (key.GetAddress(addr))
            list.append(QString::fromStdString(addr.ToString()));
    }
    return list;
}

// RPC method whitelist for GUI
static const char* allowedRPCMethods[] = {
    "z_shield", "z_unshield", "z_send", "z_getnewaddress",
    "z_listaddresses", "z_getbalance", "getnewaddress",
    "getnewstakingaddress", "getinfo", NULL
};

static bool isRPCMethodAllowed(const std::string& method)
{
    for (int i = 0; allowedRPCMethods[i] != NULL; i++)
        if (method == allowedRPCMethods[i])
            return true;
    return false;
}

QString WalletModel::executeRPC(const QString& method, const std::vector<std::string>& params, QString& errorOut)
{
    errorOut.clear();

    std::string strMethod = method.toStdString();

    if (!isRPCMethodAllowed(strMethod))
    {
        errorOut = QString("RPC method '%1' not allowed from GUI").arg(method);
        return QString();
    }

    try {
        json_spirit::Value result = tableRPC.execute(strMethod, RPCConvertValues(strMethod, params));

        if (result.type() == json_spirit::null_type)
            return QString();
        if (result.type() == json_spirit::str_type)
            return QString::fromStdString(result.get_str());
        return QString::fromStdString(json_spirit::write_string(result, true));
    }
    catch (json_spirit::Object& objError)
    {
        try {
            errorOut = QString::fromStdString(json_spirit::find_value(objError, "message").get_str());
        } catch (...) {
            errorOut = "Unknown RPC error";
        }
        return QString();
    }
    catch (std::exception& e)
    {
        errorOut = QString::fromStdString(e.what());
        return QString();
    }
}

WalletModel::StatusCode WalletModel::shieldCoins(const QString& fromAddr, const QString& amount, QString& resultOut)
{
    std::vector<std::string> params;
    params.push_back(fromAddr.isEmpty() ? "*" : fromAddr.toStdString());
    params.push_back(amount.toStdString());

    QString error;
    resultOut = executeRPC("z_shield", params, error);
    if (!error.isEmpty())
    {
        resultOut = error;
        return TransactionCreationFailed;
    }
    return OK;
}

WalletModel::StatusCode WalletModel::unshieldCoins(const QString& fromZAddr, const QString& toAddr, const QString& amount, QString& resultOut)
{
    std::vector<std::string> params;
    params.push_back(fromZAddr.toStdString());
    params.push_back(toAddr.toStdString());
    params.push_back(amount.toStdString());

    QString error;
    resultOut = executeRPC("z_unshield", params, error);
    if (!error.isEmpty())
    {
        resultOut = error;
        return TransactionCreationFailed;
    }
    return OK;
}

WalletModel::StatusCode WalletModel::sendShielded(const QString& fromAddr, const QString& toAddr, const QString& amount, int privacyMode, QString& resultOut)
{
    std::vector<std::string> params;
    params.push_back(fromAddr.toStdString());
    params.push_back(toAddr.toStdString());
    params.push_back(amount.toStdString());
    params.push_back(std::to_string(privacyMode));

    QString error;
    resultOut = executeRPC("z_send", params, error);
    if (!error.isEmpty())
    {
        resultOut = error;
        return TransactionCreationFailed;
    }
    return OK;
}

WalletWorker* WalletModel::getWorker() const
{
    return walletThread ? walletThread->worker() : 0;
}

void WalletModel::updateTransaction(const QString &hash, int status)
{
    if(transactionTableModel)
        transactionTableModel->updateTransaction(hash, status);

    // Balance and number of transactions might have changed
    // checkBalanceChanged();

    fForceBalanceCheck = true;
    int newNumTransactions = getNumTransactions();
    if(cachedNumTransactions != newNumTransactions)
    {
        cachedNumTransactions = newNumTransactions;
        emit numTransactionsChanged(newNumTransactions);
    }
}

void WalletModel::updateAddressBook(const QString &address, const QString &label, bool isMine, int status)
{
    if(addressTableModel)
        addressTableModel->updateEntry(address, label, isMine, status);
}

void WalletModel::updateWatchOnlyFlag(bool fHaveWatchonly)
{
    fHaveWatchOnly = fHaveWatchonly;
    emit notifyWatchonlyChanged(fHaveWatchonly);
}

bool WalletModel::validateAddress(const QString &address)
{
    std::string sAddr = address.toStdString();

    if (sAddr.length() > 75)
    {
        if (IsStealthAddress(sAddr))
            return true;
    };

    CBitcoinAddress addressParsed(sAddr);
    return addressParsed.IsValid();
}

WalletModel::SendCoinsReturn WalletModel::sendCoins(const QList<SendCoinsRecipient> &recipients, const CCoinControl *coinControl)
{
    qint64 total = 0;
    QSet<QString> setAddress;
    QString hex;

    if(recipients.empty())
    {
        return OK;
    }

    // Pre-check input data for validity
    foreach(const SendCoinsRecipient &rcp, recipients)
    {
        if(!validateAddress(rcp.address))
        {
            return InvalidAddress;
        }
        setAddress.insert(rcp.address);

        if(rcp.amount <= 0)
        {
            return InvalidAmount;
        }
        total += rcp.amount;
    }

    if(recipients.size() > setAddress.size())
    {
        return DuplicateAddress;
    }

    int64_t nBalance = 0;
    std::vector<COutput> vCoins;
    wallet->AvailableCoins(vCoins, true, coinControl);

    BOOST_FOREACH(const COutput& out, vCoins)
        nBalance += out.tx->vout[out.i].nValue;

    if(total > nBalance)
    {
        return AmountExceedsBalance;
    }

    if((total + nTransactionFee) > nBalance)
    {
        return SendCoinsReturn(AmountWithFeeExceedsBalance, nTransactionFee);
    }

    std::map<int, std::string> mapStealthNarr;

    {
        LOCK2(cs_main, wallet->cs_wallet);

        CWalletTx wtx;

        // Sendmany
        std::vector<std::pair<CScript, int64_t> > vecSend;
        foreach(const SendCoinsRecipient &rcp, recipients)
        {
            std::string sAddr = rcp.address.toStdString();

            if (rcp.typeInd == AddressTableModel::AT_Stealth)
            {
                CStealthAddress sxAddr;
                if (sxAddr.SetEncoded(sAddr))
                {
                    ec_secret ephem_secret;
                    ec_secret secretShared;
                    ec_point pkSendTo;
                    ec_point ephem_pubkey;


                    if (GenerateRandomSecret(ephem_secret) != 0)
                    {
                        printf("GenerateRandomSecret failed.\n");
                        return Aborted;
                    };

                    if (StealthSecret(ephem_secret, sxAddr.scan_pubkey, sxAddr.spend_pubkey, secretShared, pkSendTo) != 0)
                    {
                        printf("Could not generate receiving public key.\n");
                        return Aborted;
                    };

                    CPubKey cpkTo(pkSendTo);
                    if (!cpkTo.IsValid())
                    {
                        printf("Invalid public key generated.\n");
                        return Aborted;
                    };

                    CKeyID ckidTo = cpkTo.GetID();

                    CBitcoinAddress addrTo(ckidTo);

                    if (SecretToPublicKey(ephem_secret, ephem_pubkey) != 0)
                    {
                        printf("Could not generate ephem public key.\n");
                        return Aborted;
                    };

                    if (fDebug)
                    {
                        printf("Stealth send to generated pubkey %" PRIszu": %s\n", pkSendTo.size(), HexStr(pkSendTo).c_str());
                        printf("hash %s\n", addrTo.ToString().c_str());
                        printf("ephem_pubkey %" PRIszu": %s\n", ephem_pubkey.size(), HexStr(ephem_pubkey).c_str());
                    };

                    CScript scriptPubKey;
                    scriptPubKey.SetDestination(addrTo.Get());

                    vecSend.push_back(make_pair(scriptPubKey, rcp.amount));

                    CScript scriptP = CScript() << OP_RETURN << ephem_pubkey;

                    if (rcp.narration.length() > 0)
                    {
                        std::string sNarr = rcp.narration.toStdString();

                        if (sNarr.length() > 24)
                        {
                            printf("Narration is too long.\n");
                            return NarrationTooLong;
                        };

                        std::vector<unsigned char> vchNarr;

                        SecMsgCrypter crypter;
                        crypter.SetKey(&secretShared.e[0], &ephem_pubkey[0]);

                        if (!crypter.Encrypt((uint8_t*)&sNarr[0], sNarr.length(), vchNarr))
                        {
                            printf("Narration encryption failed.\n");
                            return Aborted;
                        };

                        if (vchNarr.size() > 48)
                        {
                            printf("Encrypted narration is too long.\n");
                            return Aborted;
                        };

                        if (vchNarr.size() > 0)
                            scriptP = scriptP << OP_RETURN << vchNarr;

                        int pos = vecSend.size()-1;
                        mapStealthNarr[pos] = sNarr;
                    };

                    vecSend.push_back(make_pair(scriptP, 0));

                    continue;
                }; // else drop through to normal
            }

            CScript scriptPubKey;
            scriptPubKey.SetDestination(CBitcoinAddress(sAddr).Get());
            vecSend.push_back(make_pair(scriptPubKey, rcp.amount));




            if (rcp.narration.length() > 0)
            {
                std::string sNarr = rcp.narration.toStdString();

                if (sNarr.length() > 24)
                {
                    printf("Narration is too long.\n");
                    return NarrationTooLong;
                };

                std::vector<uint8_t> vNarr(sNarr.c_str(), sNarr.c_str() + sNarr.length());
                std::vector<uint8_t> vNDesc;

                vNDesc.resize(2);
                vNDesc[0] = 'n';
                vNDesc[1] = 'p';

                CScript scriptN = CScript() << OP_RETURN << vNDesc << OP_RETURN << vNarr;

                vecSend.push_back(make_pair(scriptN, 0));
            }
        }


        CReserveKey keyChange(wallet);
        int64_t nFeeRequired = 0;
        int nChangePos = -1;
        std::string strFailReason;

        bool fCreated = wallet->CreateTransaction(vecSend, wtx, keyChange, nFeeRequired, nChangePos, coinControl, NULL, &strFailReason);

        std::map<int, std::string>::iterator it;
        for (it = mapStealthNarr.begin(); it != mapStealthNarr.end(); ++it)
        {
            int pos = it->first;
            if (nChangePos > -1 && it->first >= nChangePos)
                pos++;

            char key[64];
            if (snprintf(key, sizeof(key), "n_%u", pos) < 1)
            {
                printf("CreateStealthTransaction(): Error creating narration key.");
                continue;
            };
            wtx.mapValue[key] = it->second;
        };


        if(!fCreated)
        {
            if((total + nFeeRequired) > nBalance) // FIXME: could cause collisions in the future
            {
                return SendCoinsReturn(AmountWithFeeExceedsBalance, nFeeRequired);
            }
            return SendCoinsReturn(TransactionCreationFailed, 0, QString(), QString::fromStdString(strFailReason));
        }
        if(!uiInterface.ThreadSafeAskFee(nFeeRequired, tr("Sending...").toStdString()))
        {
            return Aborted;
        }

        if(!wallet->CommitTransaction(wtx, keyChange))
        {
            return TransactionCommitFailed;
        }

        hex = QString::fromStdString(wtx.GetHash().GetHex());
    }

    // Add addresses / update labels that we've sent to to the address book
    foreach(const SendCoinsRecipient &rcp, recipients)
    {
        std::string strAddress = rcp.address.toStdString();
        CTxDestination dest = CBitcoinAddress(strAddress).Get();
        std::string strLabel = rcp.label.toStdString();
        {
            LOCK(wallet->cs_wallet);

            if (rcp.typeInd == AddressTableModel::AT_Stealth)
            {
                wallet->UpdateStealthAddress(strAddress, strLabel, true);
            } else
            {
                std::map<CTxDestination, std::string>::iterator mi = wallet->mapAddressBook.find(dest);

                // Check if we have a new address or an updated label
                if (mi == wallet->mapAddressBook.end() || mi->second != strLabel)
                {
                    wallet->SetAddressBookName(dest, strLabel);
                };
            };
        }
    }

    return SendCoinsReturn(OK, 0, hex);
}

NameTxReturn WalletModel::nameNew(const QString &name, const vector<unsigned char> &vchValue, int nRentalDays, QString address)
{
    string strName = name.toStdString();
    vector<unsigned char> vchName(strName.begin(), strName.end());
    return name_new(vchName, vchValue, nRentalDays, address.toStdString());
}

NameTxReturn WalletModel::nameUpdate(const QString &name, const vector<unsigned char> &vchValue, int nRentalDays, QString newAddress)
{
    string strName = name.toStdString();
    vector<unsigned char> vchName(strName.begin(), strName.end());
    return name_update(vchName, vchValue, nRentalDays, newAddress.toStdString());
}

NameTxReturn WalletModel::nameDelete(const QString &name)
{
    string strName = name.toStdString();
    vector<unsigned char> vchName(strName.begin(), strName.end());
    return name_delete(vchName);
}


OptionsModel *WalletModel::getOptionsModel()
{
    return optionsModel;
}

AddressTableModel *WalletModel::getAddressTableModel()
{
    return addressTableModel;
}

NameTableModel *WalletModel::getNameTableModel()
{
    return nameTableModel;
}

MintingTableModel *WalletModel::getMintingTableModel()
{
    return mintingTableModel;
}

TransactionTableModel *WalletModel::getTransactionTableModel()
{
    return transactionTableModel;
}

WalletModel::EncryptionStatus WalletModel::getEncryptionStatus() const
{
    if(!wallet->IsCrypted())
    {
        return Unencrypted;
    }
    else if(wallet->IsLocked())
    {
        return Locked;
    }
    else
    {
        return Unlocked;
    }
}

bool WalletModel::setWalletEncrypted(bool encrypted, const SecureString &passphrase)
{
    if(encrypted)
    {
        // Encrypt
        return wallet->EncryptWallet(passphrase);
    }
    else
    {
        // Decrypt -- TODO; not supported yet
        return false;
    }
}

bool WalletModel::setWalletLocked(bool locked, const SecureString &passPhrase)
{
    if(locked)
    {
        // Lock
        return wallet->Lock();
    }
    else
    {
        // Unlock
        return wallet->Unlock(passPhrase);
    }
}

bool WalletModel::changePassphrase(const SecureString &oldPass, const SecureString &newPass)
{
    bool retval;
    {
        LOCK(wallet->cs_wallet);
        wallet->Lock(); // Make sure wallet is locked before attempting pass change
        retval = wallet->ChangeWalletPassphrase(oldPass, newPass);
    }
    return retval;
}

bool WalletModel::backupWallet(const QString &filename)
{
    return BackupWallet(*wallet, filename.toLocal8Bit().data());
}

// Handlers for core signals
static void NotifyKeyStoreStatusChanged(WalletModel *walletmodel, CCryptoKeyStore *wallet)
{
    OutputDebugStringF("NotifyKeyStoreStatusChanged\n");
    QMetaObject::invokeMethod(walletmodel, "updateStatus", Qt::QueuedConnection);
}

static void NotifyAddressBookChanged(WalletModel *walletmodel, CWallet *wallet, const CTxDestination &address, const std::string &label, bool isMine, ChangeType status)
{
    if (address.type() == typeid(CStealthAddress))
    {
        CStealthAddress sxAddr = boost::get<CStealthAddress>(address);
        std::string enc = sxAddr.Encoded();
        OutputDebugStringF("NotifyAddressBookChanged %s %s isMine=%i status=%i\n", enc.c_str(), label.c_str(), isMine, status);
        QMetaObject::invokeMethod(walletmodel, "updateAddressBook", Qt::QueuedConnection,
                                  Q_ARG(QString, QString::fromStdString(enc)),
                                  Q_ARG(QString, QString::fromStdString(label)),
                                  Q_ARG(bool, isMine),
                                  Q_ARG(int, status));
    } else
    {
        OutputDebugStringF("NotifyAddressBookChanged %s %s isMine=%i status=%i\n", CBitcoinAddress(address).ToString().c_str(), label.c_str(), isMine, status);
        QMetaObject::invokeMethod(walletmodel, "updateAddressBook", Qt::QueuedConnection,
                                  Q_ARG(QString, QString::fromStdString(CBitcoinAddress(address).ToString())),
                                  Q_ARG(QString, QString::fromStdString(label)),
                                  Q_ARG(bool, isMine),
                                  Q_ARG(int, status));
    }
}

static void NotifyTransactionChanged(WalletModel *walletmodel, CWallet *wallet, const uint256 &hash, ChangeType status)
{
    OutputDebugStringF("NotifyTransactionChanged %s status=%i\n", hash.GetHex().c_str(), status);
    QMetaObject::invokeMethod(walletmodel, "updateTransaction", Qt::QueuedConnection,
                              Q_ARG(QString, QString::fromStdString(hash.GetHex())),
                              Q_ARG(int, status));
}

static void NotifyWatchonlyChanged(WalletModel *walletmodel, bool fHaveWatchonly)
{
    QMetaObject::invokeMethod(walletmodel, "updateWatchOnlyFlag", Qt::QueuedConnection,
                              Q_ARG(bool, fHaveWatchonly));
}

void WalletModel::subscribeToCoreSignals()
{
    // Connect signals to wallet
    wallet->NotifyStatusChanged.connect(boost::bind(&NotifyKeyStoreStatusChanged, this, _1));
    wallet->NotifyAddressBookChanged.connect(boost::bind(NotifyAddressBookChanged, this, _1, _2, _3, _4, _5));
    wallet->NotifyTransactionChanged.connect(boost::bind(NotifyTransactionChanged, this, _1, _2, _3));
    wallet->NotifyWatchonlyChanged.connect(boost::bind(NotifyWatchonlyChanged, this, _1));
}

void WalletModel::unsubscribeFromCoreSignals()
{
    // Disconnect signals from wallet
    wallet->NotifyStatusChanged.disconnect(boost::bind(&NotifyKeyStoreStatusChanged, this, _1));
    wallet->NotifyAddressBookChanged.disconnect(boost::bind(NotifyAddressBookChanged, this, _1, _2, _3, _4, _5));
    wallet->NotifyTransactionChanged.disconnect(boost::bind(NotifyTransactionChanged, this, _1, _2, _3));
    wallet->NotifyWatchonlyChanged.disconnect(boost::bind(NotifyWatchonlyChanged, this, _1));
}

// WalletModel::UnlockContext implementation
WalletModel::UnlockContext WalletModel::requestUnlock()
{
    bool was_locked = getEncryptionStatus() == Locked;

    if ((!was_locked) && fWalletUnlockStakingOnly)
    {
       setWalletLocked(true);
       was_locked = getEncryptionStatus() == Locked;

    }
    if(was_locked)
    {
        // Request UI to unlock wallet
        emit requireUnlock();
    }
    // If wallet is still locked, unlock was failed or cancelled, mark context as invalid
    bool valid = getEncryptionStatus() != Locked;

    return UnlockContext(this, valid, was_locked && !fWalletUnlockStakingOnly);
}

WalletModel::UnlockContext::UnlockContext(WalletModel *wallet, bool valid, bool relock):
        wallet(wallet),
        valid(valid),
        relock(relock)
{
}

WalletModel::UnlockContext::~UnlockContext()
{
    if(valid && relock)
    {
        wallet->setWalletLocked(true);
    }
}

void WalletModel::UnlockContext::CopyFrom(const UnlockContext& rhs)
{
    // Transfer context; old object no longer relocks wallet
    *this = rhs;
    rhs.relock = false;
}

bool WalletModel::getPubKey(const CKeyID &address, CPubKey& vchPubKeyOut) const
{
    return wallet->GetPubKey(address, vchPubKeyOut);
}

// returns a list of COutputs from COutPoints
void WalletModel::getOutputs(const std::vector<COutPoint>& vOutpoints, std::vector<COutput>& vOutputs)
{
    LOCK2(cs_main, wallet->cs_wallet);
    BOOST_FOREACH(const COutPoint& outpoint, vOutpoints)
    {
        if (!wallet->mapWallet.count(outpoint.hash)) continue;
        int nDepth = wallet->mapWallet[outpoint.hash].GetDepthInMainChain();
        if (nDepth < 0) continue;
        //COutput out(&wallet->mapWallet[outpoint.hash], outpoint.n, nDepth);
		COutput out(&wallet->mapWallet[outpoint.hash], outpoint.n, nDepth, true);
        vOutputs.push_back(out);
    }
}
/*
// AvailableCoins + LockedCoins grouped by wallet address (put change in one group with wallet address)
void WalletModel::listCoins(std::map<QString, std::vector<COutput> >& mapCoins) const
{
    std::vector<COutput> vCoins;
    wallet->AvailableCoins(vCoins);

    BOOST_FOREACH(const COutput& out, vCoins)
    {
        COutput cout = out;
        while (wallet->IsChange(cout.tx->vout[cout.i]) && cout.tx->vin.size() > 0 && wallet->IsMine(cout.tx->vin[0], ISMINE_SPENDABLE))
        {
            if (!wallet->mapWallet.count(cout.tx->vin[0].prevout.hash)) break;
            //cout = COutput(&wallet->mapWallet[cout.tx->vin[0].prevout.hash], cout.tx->vin[0].prevout.n, 0);
			cout = COutput(&wallet->mapWallet[cout.tx->vin[0].prevout.hash], cout.tx->vin[0].prevout.n, 0, true);
        }

        CTxDestination address;
        if(!ExtractDestination(cout.tx->vout[cout.i].scriptPubKey, address)) continue;
        mapCoins[CBitcoinAddress(address).ToString().c_str()].push_back(out);
    }
}
*/

// AvailableCoins + LockedCoins grouped by wallet address (put change in one group with wallet address)
void WalletModel::listCoins(std::map<QString, std::vector<COutput> >& mapCoins) const
{
    std::vector<COutput> vCoins;
    wallet->AvailableCoins(vCoins);
    LOCK2(cs_main, wallet->cs_wallet);

    if (GetBoolArg("-controllockedcoins"), false)
    {
        std::vector<COutPoint> vLockedCoins;
        wallet->ListLockedCoins(vLockedCoins);

        // add locked coins
        BOOST_FOREACH (const COutPoint& outpoint, vLockedCoins) {
            if (!wallet->mapWallet.count(outpoint.hash)) continue;
            int nDepth = wallet->mapWallet[outpoint.hash].GetDepthInMainChain();
            if (nDepth < 0) continue;
            COutput out(&wallet->mapWallet[outpoint.hash], outpoint.n, nDepth, true);
            if (outpoint.n < out.tx->vout.size() && wallet->IsMine(out.tx->vout[outpoint.n]))
                vCoins.push_back(out);
        }
    }

    BOOST_FOREACH (const COutput& out, vCoins) {
        COutput cout = out;

        while (wallet->IsChange(cout.tx->vout[cout.i]) && cout.tx->vin.size() > 0 && wallet->IsMine(cout.tx->vin[0])) {
            if (!wallet->mapWallet.count(cout.tx->vin[0].prevout.hash)) break;
            cout = COutput(&wallet->mapWallet[cout.tx->vin[0].prevout.hash], cout.tx->vin[0].prevout.n, 0, true);
        }

        CTxDestination address;
        if (!out.fSpendable || !ExtractDestination(cout.tx->vout[cout.i].scriptPubKey, address))
            continue;
        mapCoins[QString::fromStdString(CBitcoinAddress(address).ToString())].push_back(out);
    }
}


bool WalletModel::isLockedCoin(uint256 hash, unsigned int n) const
{
    return false;
}

void WalletModel::lockCoin(COutPoint& output)
{
    return;
}

void WalletModel::unlockCoin(COutPoint& output)
{
    return;
}

void WalletModel::listLockedCoins(std::vector<COutPoint>& vOutpts)
{
    return;
}

bool WalletModel::isMine(CBitcoinAddress address)
{
    return IsMine(*wallet, address.Get());
}

CWallet* WalletModel::getWallet()
{
    return wallet;
}
