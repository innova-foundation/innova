#ifndef PRIVATESENDWIDGET_H
#define PRIVATESENDWIDGET_H

#include <QList>
#include <QPointer>
#include <QStringList>
#include <QWidget>

#include <memory>

#include "walletmodel.h"

class DisclosureMaskWidget;
class QLabel;
class QLineEdit;
class QPushButton;
class QVBoxLayout;

/** Private payments (z_iv5transfer): one or more IV5 recipients, each its own
 *  transaction, all under the disclosure mask chosen above them. */
class PrivateSendWidget : public QWidget
{
    Q_OBJECT

public:
    explicit PrivateSendWidget(QWidget *parent = 0);
    void setModel(WalletModel *model);
    void setRecipient(const QString& address, const QString& amount);

signals:
    void sent();

public slots:
    void clear();

private slots:
    void addRow();
    void onPasteList();
    void onSendClicked();

private:
    struct Row
    {
        QWidget *box;
        QLineEdit *address;
        QLineEdit *amount;
    };
    struct SendRun
    {
        std::shared_ptr<WalletModel::UnlockContext> unlock;
        QStringList vAddresses;
        QStringList vAmounts;
        int nMask = -1;
        int nSent = 0;
        QStringList vTxids;
        QString error;
    };

    void removeRow(QWidget *box);
    void sendStep(std::shared_ptr<SendRun> run);

    WalletModel *model;
    QList<Row> rows;
    QList<QPointer<QWidget> > opDisabled;

    QVBoxLayout *rowsLayout;
    DisclosureMaskWidget *maskWidget;
    QPushButton *sendButton;
    QLabel *statusLabel;
};

#endif // PRIVATESENDWIDGET_H
