#ifndef NYXV2DIALOG_H
#define NYXV2DIALOG_H

#include <QDialog>
#include <QHash>
#include <QPixmap>
#include <QStringList>
#include <QVector>

#include <functional>
#include <string>

#include "json/json_spirit_value.h"

class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;
class QTableWidget;
class QTextBrowser;
class QTimer;
class QToolButton;
class QCheckBox;
class QWidget;
class EmojiPicker;
namespace ipfs { namespace http { struct TransferControl; } }

/** One nyx RPC result. */
struct NyxCallResult
{
    bool fOk;
    json_spirit::Value v;
    QString err;
};

/** Nyx v2 identity, devices, contact verification and session threads. */
class NyxV2Dialog : public QDialog
{
    Q_OBJECT

public:
    explicit NyxV2Dialog(QWidget *parent = 0);

    /** Runs "nyx <params...>" in process; false with a message on refusal. */
    static bool Call(const QStringList& params, json_spirit::Value& out, QString& err);

    /** Round avatar (rounded square for groups), drawn at the device pixel ratio. */
    static QPixmap Avatar(const QString& key, const QString& label, int px, qreal dpr, bool fGroup = false);

    /** Moves w fully onto the screen that holds it. */
    static void KeepOnScreen(QWidget* w);

protected:
    bool eventFilter(QObject* o, QEvent* e) override;
    void showEvent(QShowEvent* e) override;

private slots:
    void refreshIdentity();
    void onInit();
    void onReset();
    void onConfirm();
    void onPair();
    void onApprove();
    void onInstall();
    void onRevoke();
    void onVerifyContact();
    void onAcceptReset();
    void clearContact();
    void refreshThreads();
    void onThreadSelected();
    void onSend();
    void onAttach();
    void onGroupCreate();
    void onGroupMember(const QString& op);
    void onNewChat();

private:
    QString self() const;
    QString mode() const;
    /** Runs the calls in order on a worker thread; done runs on the GUI thread if the dialog still exists. */
    void callAsync(const QList<QStringList>& calls, const std::function<void(const QVector<NyxCallResult>&)>& done);
    /** One call; on success done(v), on refusal the error goes to the status line. */
    void act(const QStringList& params, const std::function<void(const json_spirit::Value&)>& done);
    void showResult(const json_spirit::Value& v);
    void showError(const QString& err);
    void setBusy(int delta);
    void renderThread(const json_spirit::Value& msgs, bool fGroup, const QString& id);
    void updateHeader();
    void adjustComposer();
    void onDownload(const QString& logicalId, const QString& name);
    /** Runs job on a worker thread behind a progress dialog whose Cancel sets the transfer's cancel flag. */
    bool transfer(const QString& label,
                  const std::function<bool(ipfs::http::TransferControl*, json_spirit::Object&, std::string&)>& job,
                  json_spirit::Object& out, QString& err);
    bool atBottom() const;

    QLineEdit *addrEdit;
    QComboBox *modeBox;
    QTabWidget *tabs;
    QLabel *busyLabel;
    int nBusy;

    // Identity
    QLabel *idStatus;
    QWidget *alarmBanner;
    QLabel *alarmText;
    QLabel *ownSafety;
    QTableWidget *deviceTable;
    QPlainTextEdit *pairText;

    // Contact
    QLineEdit *contactEdit;
    QLabel *contactStatus;
    QLabel *contactSafety;
    QWidget *frozenBanner;
    QWidget *resetBanner;
    QLabel *resetText;
    QCheckBox *downgradeBox;
    QString shownContact;
    QString shownResetHash;

    // Threads
    QListWidget *threadList;
    QLabel *headerAvatar;
    QLabel *headerTitle;
    QLabel *headerSub;
    QWidget *groupBar;
    QTextBrowser *threadView;
    QPushButton *jumpButton;
    QPlainTextEdit *composer;
    QToolButton *attachButton;
    QToolButton *emojiButton;
    QToolButton *sendButton;
    EmojiPicker *emojiPicker;
    QLabel *emptyState;
    QTimer *pollTimer;
    bool fThreadsBusy;
    bool fViewBusy;
    QString shownThreadKey;
    QString shownThreadSig;
    QHash<QString, int> mapIncoming;

    QLabel *resultView;
};

#endif // NYXV2DIALOG_H
