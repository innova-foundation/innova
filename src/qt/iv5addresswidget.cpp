#include "iv5addresswidget.h"

#include "iv5rpcbridge.h"
#include "walletmodel.h"

#include <memory>

#include <QApplication>
#include <QClipboard>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QVBoxLayout>

Iv5AddressWidget::Iv5AddressWidget(QWidget *parent) :
    QWidget(parent),
    model(0)
{
    QVBoxLayout *outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    QGroupBox *group = new QGroupBox(tr("Private (IV5) addresses"));
    QVBoxLayout *layout = new QVBoxLayout(group);

    QLabel *desc = new QLabel(tr(
        "Give these out to be paid privately. IV5 addresses are derived from the "
        "wallet's encrypted seed and are recovered from it, not from this list, which "
        "holds only the ones created since the wallet was started."));
    desc->setWordWrap(true);
    desc->setStyleSheet("color: #888;");
    layout->addWidget(desc);

    addressList = new QListWidget();
    addressList->setStyleSheet("QListWidget { font-family: monospace; font-size: 11px; }");
    addressList->setMaximumHeight(110);
    layout->addWidget(addressList);

    QHBoxLayout *buttons = new QHBoxLayout();
    newAddressButton = new QPushButton(QIcon(":/icons/add"), tr("New &IV5 address"));
    QPushButton *copyButton = new QPushButton(QIcon(":/icons/editcopy"), tr("Copy selected"));
    statusLabel = new QLabel();
    statusLabel->setStyleSheet("color: #888;");
    buttons->addWidget(newAddressButton);
    buttons->addWidget(copyButton);
    buttons->addWidget(statusLabel, 1);
    layout->addLayout(buttons);
    outer->addWidget(group);

    connect(newAddressButton, SIGNAL(clicked()), this, SLOT(onNewAddressClicked()));
    connect(copyButton, SIGNAL(clicked()), this, SLOT(onCopyAddressClicked()));
}

void Iv5AddressWidget::setModel(WalletModel *modelIn)
{
    model = modelIn;
}

void Iv5AddressWidget::onNewAddressClicked()
{
    if (model == 0)
        return;
    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid())
        return;

    std::shared_ptr<WalletModel::UnlockContext> unlock =
        std::make_shared<WalletModel::UnlockContext>(ctx);
    newAddressButton->setEnabled(false);
    statusLabel->setText(tr("Creating address..."));
    Iv5Rpc::CallAsync(this, "z_getnewiv5address", QStringList(),
                      [this, unlock](const Iv5Rpc::CallReply& r) {
        newAddressButton->setEnabled(true);
        QString address;
        if (!r.fOk || !Iv5Rpc::ReadField(r.result, "address", address) || address.isEmpty())
        {
            statusLabel->setText(QString());
            QMessageBox::warning(this, tr("New IV5 address"),
                                 r.fOk ? tr("The node returned no address:\n\n%1").arg(r.result) : r.error);
            return;
        }
        addressList->addItem(address);
        addressList->setCurrentRow(addressList->count() - 1);
        QApplication::clipboard()->setText(address);
        statusLabel->setText(tr("Created and copied to the clipboard"));
    });
}

void Iv5AddressWidget::onCopyAddressClicked()
{
    QListWidgetItem *item = addressList->currentItem();
    if (item == 0)
        return;
    QApplication::clipboard()->setText(item->text());
    statusLabel->setText(tr("Copied to the clipboard"));
}
