#ifndef STAKINGPAGE_H
#define STAKINGPAGE_H

#include "iv5rpcbridge.h"

#include <QWidget>

class QLabel;
class QComboBox;
class QPushButton;
class QLineEdit;
class QStackedWidget;
class QVBoxLayout;
class QTableWidget;
class QTabWidget;
class WalletModel;
class CWalletTx;
struct VoteNoteBuild;
class OptionsModel;

/** Staking page widget - provides staking mode control, cold staking delegation, and status */
class StakingPage : public QWidget
{
    Q_OBJECT

public:
    explicit StakingPage(QWidget *parent = 0);
    ~StakingPage();
    void setModel(WalletModel *model);

public slots:
    void updateStakingStatus();
    void updateBalances();

private slots:
    void onStakingModeChanged(int index);
    void onShieldCoinsClicked();
    void onDelegateClicked();
    void onRevokeDelegation();
    void onRefreshDelegations();
    void onNullColdDelegateClicked();
    void onPrepareVoteNoteClicked();

private:
    bool fVoteCountValid = false;
    int nVoteCountHeight = -1;
    size_t nVoteCountNotes = 0;
    int64_t nVoteCountFloor = 0;
    int nVoteCountDesignated = 0;
    int nVoteCountEligible = 0;
    int nVoteCountDelay = 0;
    void updateFinalityVoteStatus();
    void applyBalances(int mode, qint64 nShielded, qint64 nCold);
    void showDelegations(bool fInfo, const Iv5Rpc::ColdStakingInfo& info, const QString& infoError,
                         bool fRows, const QList<Iv5Rpc::ColdUtxo>& rows, const QString& error);
    void showVoteNote(const VoteNoteBuild& r);
    bool fBalancesPending = false;
    bool fBalancesAgain = false;
    bool fColdPending = false;
    bool fColdAgain = false;
    bool fVoteNotePending = false;
    void setupTransparentPanel();
    void setupNullStakePanel();
    void setupColdStakingPanel();
    void setupNullStakeColdPanel();
    void applyPrivacyPolicy();
    void updateModeDescription(int mode);

    WalletModel *model;

    QLabel *labelStakingMode;
    QLabel *labelStakingStatus;
    QLabel *labelFinalityVote;
    QPushButton *btnPrepareVoteNote;
    QLabel *labelStakingBalance;
    QLabel *labelPrivateModeStatus;

    QTabWidget *stakingTabs;

    QWidget *transparentPanel;
    QLabel *labelTransparentUTXOs;
    QLabel *labelTransparentWeight;

    QWidget *nullstakePanel;
    QLabel *labelShieldedBalance;
    QLabel *labelShieldedStatus;
    QLineEdit *editShieldAmount;
    QPushButton *btnShieldCoins;

    QWidget *coldStakingPanel;
    QLabel *labelColdStakingInfo;
    QLabel *labelColdBalance;
    QLabel *labelColdInstructions;
    QLineEdit *editStakerAddress;
    QLineEdit *editDelegateAmount;
    QPushButton *btnDelegate;
    QPushButton *btnRefreshDelegations;
    QPushButton *btnRevokeDelegation;
    QLabel *labelColdStatus;
    QTableWidget *tableDelegations;

    QWidget *nullstakeColdPanel;
    QLineEdit *editNullColdStakerAddr;
    QLineEdit *editNullColdAmount;
    QPushButton *btnNullColdDelegate;

    QTimer *updateTimer;
    bool legacyPrivateModesEnabled;
};

#endif // STAKINGPAGE_H
