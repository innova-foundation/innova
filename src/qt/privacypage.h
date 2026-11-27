#ifndef PRIVACYPAGE_H
#define PRIVACYPAGE_H

#include <QList>
#include <QPointer>
#include <QStringList>
#include <QWidget>

#include <memory>

#include "iv5rpcbridge.h"
#include "walletmodel.h"

class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QProgressBar;
class QRadioButton;
class QPushButton;
class QTabWidget;
class DisclosureMaskWidget;
class FinalityStatusWidget;
class Iv5HoldsWidget;
class NullSendMixWidget;
class PrivateCollateralWidget;

/** The v2008 privacy surface: what a transaction discloses, migration into the
 *  pool, NullSend mixing, private collateralnode registration, and finality status.
 */
class PrivacyPage : public QWidget
{
    Q_OBJECT

public:
    explicit PrivacyPage(QWidget *parent = 0);
    void setModel(WalletModel *model);

private slots:
    void onSendClicked();
    void onSendManyClicked();
    void onMigrateClicked();
    void onMigrateAllClicked();
    void onMigrateModeChanged();
    void onNewAddressClicked();
    void onCopyAddressClicked();
    void onRefreshClicked();
    void onManageSeedClicked();

private:
    struct SendManyRun
    {
        std::shared_ptr<WalletModel::UnlockContext> unlock;
        QStringList vAddresses;
        QStringList vAmounts;
        int nMask = -1;
        int nSent = 0;
        QStringList vTxids;
        QString error;
    };
    struct MigrateRun
    {
        std::shared_ptr<WalletModel::UnlockContext> unlock;
        int nCalls = 0;
        double dShielded = 0.0;
        int nSent = 0;
        int nFreeSent = 0;
        bool fComplete = false;
        bool fDone = false;
        Iv5Rpc::MigrateReport last;
        QString error;
    };

    void beginOp();
    void endOp();
    void sendManyStep(std::shared_ptr<SendManyRun> run);
    void migrateStep(std::shared_ptr<MigrateRun> run);
    void setupUI();
    void refreshBalances();
    QWidget* buildSendTab();
    QWidget* buildMigrateTab();
    QWidget* buildAddressTab();

    WalletModel *model;
    bool fOpInFlight;
    QList<QPointer<QWidget> > opDisabled;

    QLabel *availabilityLabel;
    QLabel *labelPoolBalance;
    QLabel *labelPoolUnconfirmed;
    QLabel *labelNoteCount;
    QLabel *labelTransparentBalance;
    QLabel *labelSeedState;
    QLabel *labelScanGap;

    QLineEdit *sendToEdit;
    QLineEdit *sendAmountEdit;
    QPlainTextEdit *sendManyEdit;
    QPushButton *sendManyButton;
    DisclosureMaskWidget *maskWidget;
    QPushButton *sendButton;

    QLabel *migrateNoticeLabel;
    QLabel *migrateFreeLabel;
    QRadioButton *migrateSimpleRadio;
    QRadioButton *migrateAdvancedRadio;
    QWidget *migrateAdvancedBox;
    QPushButton *migrateAllButton;
    QLabel *migrateAllSummary;
    QProgressBar *migrateAllProgress;
    QLineEdit *migrateFromEdit;
    QLineEdit *migrateMaxInputsEdit;
    QPushButton *migrateButton;

    QListWidget *addressList;
    QPushButton *newAddressButton;
    QPushButton *copyAddressButton;

    PrivateCollateralWidget *collateralWidget;
    FinalityStatusWidget *finalityWidget;
    NullSendMixWidget *mixWidget;
    Iv5HoldsWidget *holdsWidget;

    QLabel *statusLabel;
};

#endif // PRIVACYPAGE_H
