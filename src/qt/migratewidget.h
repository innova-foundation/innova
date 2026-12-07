#ifndef MIGRATEWIDGET_H
#define MIGRATEWIDGET_H

#include <QDialog>
#include <QPointer>
#include <QStringList>
#include <QWidget>

#include <memory>

#include "iv5rpcbridge.h"
#include "walletmodel.h"

class QLabel;
class QLineEdit;
class QListWidget;
class QProgressBar;
class QPushButton;
class QRadioButton;

/** Moves transparent coins into the pool: every transparent address (z_migratetopool),
 *  or chosen addresses one transaction each (z_shieldall). Hosted by Send coins and by
 *  MigrateDialog, so every way in runs the same code. */
class MigrateWidget : public QWidget
{
    Q_OBJECT

public:
    enum Mode
    {
        All,
        Choose
    };

    explicit MigrateWidget(QWidget *parent = 0);
    void setModel(WalletModel *model);
    void setMode(Mode mode);
    bool isRunning() const { return fRunning; }

public slots:
    void refreshState();

signals:
    void migrated();

private slots:
    void onModeChanged();
    void onMigrateAllClicked();
    void onMigrateChosenClicked();
    void onReloadAddresses();

private:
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
    struct ChosenRun
    {
        std::shared_ptr<WalletModel::UnlockContext> unlock;
        QStringList vAddresses;
        QString maxInputs;
        int nNext = 0;
        double dShielded = 0.0;
        QStringList vTxids;
        QString error;
    };

    bool begin();
    void end();
    bool ensureSeed(const QString& title);
    void migrateStep(std::shared_ptr<MigrateRun> run);
    void chosenStep(std::shared_ptr<ChosenRun> run);

    WalletModel *model;
    bool fRunning;
    bool fKeepStatus = false;
    QList<QPointer<QWidget> > opDisabled;

    QLabel *noticeLabel;
    QLabel *freeLabel;
    QRadioButton *simpleRadio;
    QRadioButton *chooseRadio;
    QWidget *simpleBox;
    QWidget *chooseBox;
    QLabel *allSummary;
    QProgressBar *allProgress;
    QPushButton *allButton;
    QListWidget *addressList;
    QLineEdit *maxInputsEdit;
    QPushButton *chosenButton;
    QLabel *statusLabel;
};

/** One migration window for the Overview banner, the status-bar badge and the menu. */
class MigrateDialog : public QDialog
{
    Q_OBJECT

public:
    static MigrateDialog* open(QWidget *parent, WalletModel *model, MigrateWidget::Mode mode);
    MigrateWidget* widget() const { return migrateWidget; }

protected:
    void reject();

private:
    explicit MigrateDialog(QWidget *parent);

    MigrateWidget *migrateWidget;
    static QPointer<MigrateDialog> instance;
};

#endif // MIGRATEWIDGET_H
