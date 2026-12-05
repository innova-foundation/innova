#ifndef WALLETMODEL_H
#define WALLETMODEL_H

#include <QObject>
#include <vector>
#include <map>
#include <functional>
#include <memory>

#include "allocators.h" /* for SecureString */
#include "wallet.h"
#include "namecoin.h"

class OptionsModel;
class AddressTableModel;
class TransactionTableModel;
class MintingTableModel;
class NameTableModel;
class CWallet;
class WalletThread;
class WalletWorker;
class CKeyID;
class CPubKey;
class COutput;
class COutPoint;
class uint256;
class CCoinControl;

QT_BEGIN_NAMESPACE
class QTimer;
QT_END_NAMESPACE

class SendCoinsRecipient
{
public:
    QString address;
    QString label;
    QString narration;
    int typeInd;
    qint64 amount;
};

/** Interface to Bitcoin wallet from Qt view code. */
class WalletModel : public QObject
{
    Q_OBJECT

public:
    explicit WalletModel(CWallet *wallet, OptionsModel *optionsModel, QObject *parent = 0);
    ~WalletModel();

    enum StatusCode // Returned by sendCoins
    {
        OK,
        InvalidAmount,
        InvalidAddress,
        AmountExceedsBalance,
        AmountWithFeeExceedsBalance,
        DuplicateAddress,
        TransactionCreationFailed, // Error returned when wallet is still locked
        TransactionCommitFailed,
        NarrationTooLong,
        Aborted
    };

    enum EncryptionStatus
    {
        Unencrypted,  // !wallet->IsCrypted()
        Locked,       // wallet->IsCrypted() && wallet->IsLocked()
        Unlocked      // wallet->IsCrypted() && !wallet->IsLocked()
    };

    OptionsModel *getOptionsModel();
    AddressTableModel *getAddressTableModel();
    TransactionTableModel *getTransactionTableModel();
	MintingTableModel *getMintingTableModel();
  NameTableModel *getNameTableModel();

    qint64 getBalance() const;
    qint64 getLockedBalance() const;
    qint64 getUnlockedBalance() const;
    qint64 getStake() const;
    qint64 getStakeAmount() const;
    qint64 getUnconfirmedBalance() const;
    qint64 getImmatureBalance() const;
    int getNumTransactions() const;
    EncryptionStatus getEncryptionStatus() const;

    bool haveWatchOnly() const;


    // Privacy/Shielded operations
    /** Legacy (pre-2008) shielded pool balance. Retained for wallets holding legacy notes. */
    void checkBalanceChanged();
    // Last values from checkBalanceChanged; no wallet walk.
    qint64 getCachedBalance() const { return cachedBalance; }
    qint64 getCachedSpendableBalance() const { return cachedSpendableBalance; }
    qint64 getCachedLockedBalance() const { return cachedLockedBalance; }
    qint64 getCachedStake() const { return cachedStake; }
    qint64 getCachedUnconfirmedBalance() const { return cachedUnconfirmedBalance; }
    qint64 getCachedImmatureBalance() const { return cachedImmatureBalance; }
    qint64 getCachedWatchBalance() const { return cachedWatchOnlyBalance; }
    qint64 getCachedWatchUnconfirmedBalance() const { return cachedWatchUnconfBalance; }
    qint64 getCachedWatchImmatureBalance() const { return cachedWatchImmatureBalance; }
    qint64 getCachedPrivateBalance() const { return cachedPrivateBalance; }
    qint64 getCachedPrivatePendingBalance() const { return cachedPrivatePendingBalance; }
    qint64 getCachedPrivateCollateralBalance() const { return cachedPrivateCollateralBalance; }
    qint64 getCachedPrivateHeldBalance() const { return cachedPrivateHeldBalance; }
    qint64 getCachedPrivateWatchOnlyBalance() const { return cachedPrivateWatchOnlyBalance; }

    /** Spendable balance held in the v2008 privacy pool. */
    qint64 getPrivateBalance() const;
    qint64 getPrivatePendingBalance() const;
    qint64 getPrivateCollateralBalance() const;
    qint64 getPrivateHeldBalance() const;
    qint64 getPrivateWatchOnlyBalance() const;
    QString getNewShieldedAddress();
    /** Execute a whitelisted RPC command and return the result string. Returns empty on error. */
    QString executeRPC(const QString& method, const std::vector<std::string>& params, QString& errorOut);

    /** Get the background wallet worker for async operations. */
    WalletWorker* getWorker() const;

    /** Silent Payment address management */
    QString getNewSilentPaymentAddress();

    /** Shield coins — calls z_shield internally. Auto-creates z-address if toAddr is empty. */
    StatusCode shieldCoins(const QString& fromAddr, const QString& amount, QString& resultOut);

    /** Unshield coins — calls z_unshield internally. */
    StatusCode unshieldCoins(const QString& fromZAddr, const QString& toAddr, const QString& amount, QString& resultOut);

    /** Send shielded — calls z_send internally. */
    StatusCode sendShielded(const QString& fromAddr, const QString& toAddr, const QString& amount, int privacyMode, QString& resultOut);

    // Check address for validity
    static bool validateAddress(const QString &address);

    // Return status record for SendCoins, contains error id + information
    struct SendCoinsReturn
    {
        SendCoinsReturn(StatusCode status=Aborted,
                         qint64 fee=0,
                         QString hex=QString(),
                         QString reason=QString()):
            status(status), fee(fee), hex(hex), reason(reason) {}
        StatusCode status;
        qint64 fee; // is used in case status is "AmountWithFeeExceedsBalance"
        QString hex; // is filled with the transaction hash if status is "OK"
        QString reason; // wallet failure reason for "TransactionCreationFailed", may be empty
    };

    struct PendingSend
    {
        explicit PendingSend(CWallet* w) : keyChange(w), nFee(0) {}
        CWalletTx wtx;
        CReserveKey keyChange;
        int64_t nFee;
    };

    // Build and sign off the GUI thread, ask the fee, then commit off the GUI thread.
    // done() runs in the GUI thread.
    void sendCoinsAsync(const QList<SendCoinsRecipient> &recipients, const CCoinControl *coinControl,
                        std::function<void(SendCoinsReturn)> done);
    static SendCoinsReturn prepareSend(CWallet* wallet, const QList<SendCoinsRecipient> &recipients, const CCoinControl *coinControl, PendingSend& pending);
    static SendCoinsReturn commitSend(CWallet* wallet, const QList<SendCoinsRecipient> &recipients, PendingSend& pending);

    // Register new name or update it
    // Requires unlocked wallet; can throw exception instead of returning error
    NameTxReturn nameNew(const QString &name, const std::vector<unsigned char> &vchValue, int days, QString address = "");
    NameTxReturn nameUpdate(const QString &name, const std::vector<unsigned char> &vchValue, int days, QString newAddress = "");
    NameTxReturn nameDelete(const QString &name);

    // Wallet encryption
    bool setWalletEncrypted(bool encrypted, const SecureString &passphrase);
    // Passphrase only needed when unlocking
    bool setWalletLocked(bool locked, const SecureString &passPhrase=SecureString());
    bool changePassphrase(const SecureString &oldPass, const SecureString &newPass);
    // Wallet backup
    bool backupWallet(const QString &filename);

    // RAI object for unlocking wallet, returned by requestUnlock()
    class UnlockContext
    {
    public:
        UnlockContext(WalletModel *wallet, bool valid, bool relock);
        ~UnlockContext();

        bool isValid() const { return valid; }

        // Copy operator and constructor transfer the context
        UnlockContext(const UnlockContext& obj) { CopyFrom(obj); }
        UnlockContext& operator=(const UnlockContext& rhs) { CopyFrom(rhs); return *this; }
    private:
        WalletModel *wallet;
        bool valid;
        mutable bool relock; // mutable, as it can be set to false by copying

        void CopyFrom(const UnlockContext& rhs);
    };

    UnlockContext requestUnlock();

    bool getPubKey(const CKeyID &address, CPubKey& vchPubKeyOut) const;
    bool isMine(CBitcoinAddress address);
    struct CoinRow
    {
        QString group;
        QString address;
        qint64 nValue = 0;
        qint64 nTime = 0;
        int nDepth = 0;
        bool fImmature = false;
        bool fUncompressed = false;
        uint256 hash;
        unsigned int n = 0;
    };
    // Takes cs_main and cs_wallet; call off the GUI thread.
    std::vector<CoinRow> snapshotCoins() const;
    void setCoinCache(const std::vector<CoinRow>& rows);
    bool cachedCoin(const COutPoint& outpoint, CoinRow& rowOut) const;
    bool isLockedCoin(uint256 hash, unsigned int n) const;
    void lockCoin(COutPoint& output);
    void unlockCoin(COutPoint& output);
    void listLockedCoins(std::vector<COutPoint>& vOutpts);
	  CWallet* getWallet();

private:
    CWallet *wallet;

    // Wallet has an options model for wallet-specific options
    // (transaction fee, for example)
    OptionsModel *optionsModel;

    AddressTableModel *addressTableModel;
    TransactionTableModel *transactionTableModel;
    MintingTableModel *mintingTableModel;
    NameTableModel *nameTableModel;

    //Watch Only
    bool fHaveWatchOnly;

    // Cache some values to be able to detect changes
    std::map<COutPoint, CoinRow> cachedCoins;
    qint64 cachedBalance;
    qint64 cachedSpendableBalance;
    qint64 cachedLockedBalance;
    qint64 cachedStake;
    qint64 cachedUnconfirmedBalance;
    qint64 cachedImmatureBalance;

    qint64 cachedWatchOnlyBalance;
    qint64 cachedWatchUnconfBalance;
    qint64 cachedWatchImmatureBalance;
    qint64 cachedPrivateBalance;
    qint64 cachedPrivatePendingBalance;
    qint64 cachedPrivateCollateralBalance;
    qint64 cachedPrivateHeldBalance;
    qint64 cachedPrivateWatchOnlyBalance;
    WalletThread *walletThread;

    qint64 cachedNumTransactions;
    int cachedTxLocks;
    EncryptionStatus cachedEncryptionStatus;
    int cachedNumBlocks;
    bool fForceBalanceCheck;
    int64_t nLastBalanceCheckMs;
    bool fBalancePending;
    bool fBalanceAgain;

    QTimer *pollTimer;

    void subscribeToCoreSignals();
    void unsubscribeFromCoreSignals();
    void applyBalances(const CWallet::Balances& bal, qint64 newPrivateBalance,
                       qint64 newPrivatePendingBalance, qint64 newPrivateCollateralBalance,
                       qint64 newPrivateHeldBalance, qint64 newPrivateWatchOnlyBalance);


public slots:
    /* Wallet status might have changed */
    void updateStatus();
    /* New transaction, or transaction changed status */
    void updateTransaction(const QString &hash, int status);
    /* New, updated or removed address book entry */
    void updateAddressBook(const QString &address, const QString &label, bool isMine, int status);
    /* Current, immature or unconfirmed balance might have changed - emit 'balanceChanged' if so */
    void pollBalanceChanged();
    /* Watchonly added */
    void updateWatchOnlyFlag(bool fHaveWatchonly);

signals:
    // Signal that balance in wallet changed
    void balanceChanged(qint64 balance, qint64 lockedbalance, qint64 stake, qint64 unconfirmedBalance, qint64 immatureBalance, qint64 watchOnlyBalance, qint64 watchUnconfBalance, qint64 watchImmatureBalance, qint64 privateBalance);

    // Number of transactions in wallet changed
    void numTransactionsChanged(int count);

    // Encryption status of wallet changed
    void encryptionStatusChanged(int status);

    // Watch-only address added
    void notifyWatchonlyChanged(bool fHaveWatchonly);

    // Signal emitted when wallet needs to be unlocked
    // It is valid behaviour for listeners to keep the wallet locked after this signal;
    // this means that the unlocking failed or was cancelled.
    void requireUnlock();

    // Asynchronous error notification
    void error(const QString &title, const QString &message, bool modal);
};


#endif // WALLETMODEL_H
