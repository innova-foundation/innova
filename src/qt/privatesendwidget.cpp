#include "privatesendwidget.h"

#include "disclosuremaskwidget.h"
#include "guiutil.h"
#include "iv5rpcbridge.h"

#include <QGroupBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QToolButton>
#include <QVBoxLayout>

PrivateSendWidget::PrivateSendWidget(QWidget *parent) :
    QWidget(parent),
    model(0)
{
    QVBoxLayout *layout = new QVBoxLayout(this);

    QLabel *desc = new QLabel(tr(
        "Payments leave the pool as notes, with no transparent inputs or outputs. Each "
        "recipient is paid by its own ordinary transaction, so a batch never looks "
        "different from a single payment. A payment needs its own spendable note: "
        "change from one cannot fund the next until its epoch closes."));
    desc->setWordWrap(true);
    desc->setStyleSheet("color: #888;");
    layout->addWidget(desc);

    QGroupBox *maskGroup = new QGroupBox(tr("What this payment publishes"));
    QVBoxLayout *maskLayout = new QVBoxLayout(maskGroup);
    maskWidget = new DisclosureMaskWidget();
    maskLayout->addWidget(maskWidget);
    layout->addWidget(maskGroup);

    QGroupBox *rowsGroup = new QGroupBox(tr("Recipients"));
    rowsLayout = new QVBoxLayout(rowsGroup);
    layout->addWidget(rowsGroup);

    QHBoxLayout *buttons = new QHBoxLayout();
    QPushButton *addButton = new QPushButton(QIcon(":/icons/add"), tr("&Add recipient"));
    QPushButton *pasteButton = new QPushButton(tr("Paste list..."));
    pasteButton->setToolTip(tr("Fill the recipients from lines of '<address> <amount>'"));
    QPushButton *clearButton = new QPushButton(QIcon(":/icons/remove"), tr("Clear &All"));
    sendButton = new QPushButton(QIcon(":/icons/send"), tr("S&end privately"));
    sendButton->setStyleSheet("QPushButton { background-color: #2196F3; color: white; "
                              "padding: 8px 16px; font-weight: bold; }");
    buttons->addWidget(addButton);
    buttons->addWidget(pasteButton);
    buttons->addWidget(clearButton);
    buttons->addStretch();
    buttons->addWidget(sendButton);
    layout->addLayout(buttons);

    statusLabel = new QLabel();
    statusLabel->setStyleSheet("color: #888;");
    layout->addWidget(statusLabel);
    layout->addStretch();

    connect(addButton, SIGNAL(clicked()), this, SLOT(addRow()));
    connect(pasteButton, SIGNAL(clicked()), this, SLOT(onPasteList()));
    connect(clearButton, SIGNAL(clicked()), this, SLOT(clear()));
    connect(sendButton, SIGNAL(clicked()), this, SLOT(onSendClicked()));
    addRow();
}

void PrivateSendWidget::setModel(WalletModel *modelIn)
{
    model = modelIn;
}

void PrivateSendWidget::addRow()
{
    Row row;
    row.box = new QWidget();
    QHBoxLayout *h = new QHBoxLayout(row.box);
    h->setContentsMargins(0, 0, 0, 0);
    row.address = new QLineEdit();
    row.address->setPlaceholderText(tr("Recipient IV5 address"));
    row.amount = new QLineEdit();
    row.amount->setPlaceholderText(tr("Amount in INN"));
    row.amount->setMaximumWidth(180);
    QToolButton *remove = new QToolButton();
    remove->setIcon(QIcon(":/icons/remove"));
    remove->setToolTip(tr("Remove this recipient"));
    h->addWidget(row.address, 1);
    h->addWidget(row.amount);
    h->addWidget(remove);
    rowsLayout->addWidget(row.box);
    rows << row;
    QWidget *box = row.box;
    connect(remove, &QToolButton::clicked, this, [this, box]() { removeRow(box); });
}

void PrivateSendWidget::removeRow(QWidget *box)
{
    for (int i = 0; i < rows.size(); ++i)
        if (rows[i].box == box)
        {
            rows.removeAt(i);
            box->deleteLater();
            break;
        }
    if (rows.isEmpty())
        addRow();
}

void PrivateSendWidget::clear()
{
    for (const Row& row : rows)
        row.box->deleteLater();
    rows.clear();
    addRow();
}

void PrivateSendWidget::setRecipient(const QString& address, const QString& amount)
{
    Row* target = 0;
    for (Row& row : rows)
        if (row.address->text().trimmed().isEmpty())
        {
            target = &row;
            break;
        }
    if (!target)
    {
        addRow();
        target = &rows.last();
    }
    target->address->setText(address);
    target->amount->setText(amount);
}

void PrivateSendWidget::onPasteList()
{
    bool fOk = false;
    const QString text = QInputDialog::getMultiLineText(this, tr("Paste list"),
        tr("One payment per line, as <address> <amount>:"), QString(), &fOk);
    if (!fOk)
        return;
    const QStringList lines = text.split(QChar('\n'), Qt::SkipEmptyParts);
    QStringList vAddresses, vAmounts;
    for (int i = 0; i < lines.size(); ++i)
    {
        const QString line = lines.at(i).trimmed();
        if (line.isEmpty())
            continue;
        const QStringList parts = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        bool fAmount = false;
        if (parts.size() != 2 || parts.at(1).toDouble(&fAmount) <= 0.0 || !fAmount)
        {
            QMessageBox::warning(this, tr("Paste list"),
                tr("Line %1 is not '<address> <amount>':\n%2").arg(i + 1).arg(line));
            return;
        }
        vAddresses << parts.at(0);
        vAmounts << parts.at(1);
    }
    for (int i = 0; i < vAddresses.size(); ++i)
        setRecipient(vAddresses.at(i), vAmounts.at(i));
}

void PrivateSendWidget::onSendClicked()
{
    if (model == 0)
        return;

    // Parse everything first so a typo in the last row cannot leave earlier payments sent.
    QStringList vAddresses, vAmounts;
    for (int i = 0; i < rows.size(); ++i)
    {
        const QString to = rows[i].address->text().trimmed();
        const QString amount = rows[i].amount->text().trimmed();
        if (to.isEmpty() && amount.isEmpty())
            continue;
        if (to.isEmpty())
        {
            QMessageBox::warning(this, tr("Send privately"), tr("Recipient %1 has no address.").arg(i + 1));
            return;
        }
        if (WalletModel::validateAddress(to))
        {
            QMessageBox::warning(this, tr("Send privately"),
                tr("Recipient %1 is a transparent address. Transparent sends are legacy; "
                   "use an IV5 address, or the Legacy transparent tab.").arg(i + 1));
            return;
        }
        bool fOk = false;
        const double value = amount.toDouble(&fOk);
        if (!fOk || value <= 0)
        {
            QMessageBox::warning(this, tr("Send privately"),
                                 tr("Recipient %1 needs a positive amount.").arg(i + 1));
            return;
        }
        vAddresses << to;
        vAmounts << amount;
    }
    if (vAddresses.isEmpty())
    {
        QMessageBox::information(this, tr("Send privately"), tr("Enter a recipient address and an amount."));
        return;
    }

    if (vAddresses.size() > 1)
    {
        Iv5Rpc::PoolSnapshot pool;
        QString poolError;
        if (Iv5Rpc::FetchPool(pool, poolError) && pool.nNoteCount >= 0 &&
            pool.nNoteCount < vAddresses.size())
        {
            if (QMessageBox::question(this, tr("Send privately"),
                    tr("You asked for %1 payments but hold %2 note(s). A payment needs its "
                       "own spendable note, and change from one cannot fund the next until "
                       "its epoch closes, so the run is likely to stop early.\n\n"
                       "Send anyway?").arg(vAddresses.size()).arg(pool.nNoteCount),
                    QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
                return;
        }
    }

    QStringList lines;
    for (int i = 0; i < vAddresses.size(); ++i)
        lines << tr("%1 INN to %2").arg(vAmounts.at(i)).arg(vAddresses.at(i));
    const QString many = vAddresses.size() > 1
        ? tr("\n\nThey go out one at a time rather than together, because a burst of "
             "payments from one wallet is linkable by timing even though each "
             "transaction on its own is not.")
        : QString();
    if (GUIUtil::plainMessage(this, QMessageBox::Question, tr("Confirm payment"),
            tr("Send %1?\n\n%2%3\n\n%4").arg(vAddresses.size() > 1 ? tr("%1 separate payments").arg(vAddresses.size()) : tr("this payment"))
                .arg(lines.join("\n")).arg(many).arg(maskWidget->confirmationText()),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid())
        return;
    if (!Iv5Rpc::BeginWalletOp())
    {
        QMessageBox::information(this, tr("Send privately"),
            tr("A migration or a private payment is already running. Wait for it to finish."));
        return;
    }

    std::shared_ptr<SendRun> run = std::make_shared<SendRun>();
    run->unlock = std::make_shared<WalletModel::UnlockContext>(ctx);
    run->vAddresses = vAddresses;
    run->vAmounts = vAmounts;
    run->nMask = maskWidget->mask();
    opDisabled = Iv5Rpc::DisableControls(this);
    sendStep(run);
}

void PrivateSendWidget::sendStep(std::shared_ptr<SendRun> run)
{
    const int i = run->nSent;
    if (i >= run->vAddresses.size() || !run->error.isEmpty())
    {
        Iv5Rpc::RestoreControls(opDisabled);
        opDisabled.clear();
        Iv5Rpc::EndWalletOp();
        if (run->error.isEmpty())
        {
            statusLabel->setText(tr("Sent %1 payment(s)").arg(run->nSent));
            clear();
            QMessageBox box(QMessageBox::Information, tr("Send privately"),
                            tr("Sent %1 payment(s).\n\nTransaction ID(s):\n%2")
                                .arg(run->nSent).arg(run->vTxids.join("\n")),
                            QMessageBox::Ok, this);
            box.setTextInteractionFlags(Qt::TextSelectableByMouse);
            box.exec();
        }
        else
        {
            statusLabel->setText(tr("Stopped after %1").arg(run->nSent));
            QMessageBox::warning(this, tr("Send privately"),
                tr("Sent %1 of %2, then stopped.\n\n%3\n\n%4")
                    .arg(run->nSent).arg(run->vAddresses.size()).arg(run->error)
                    .arg(run->vTxids.join("\n")));
        }
        Q_EMIT sent();
        return;
    }

    statusLabel->setText(tr("Building payment %1 of %2...").arg(i + 1).arg(run->vAddresses.size()));
    QStringList params;
    params << run->vAddresses.at(i) << run->vAmounts.at(i) << QString::number(run->nMask);
    // The receiver-disclosure warning was shown and confirmed; say so to the RPC.
    if (Iv5Rpc::MaskDisclosesReceiver(run->nMask))
        params << "false" << "true";
    Iv5Rpc::CallAsync(this, "z_iv5transfer", params, [this, run, i](const Iv5Rpc::CallReply& r) {
        if (!r.fOk)
        {
            run->error = tr("payment %1 to %2 was refused: %3")
                             .arg(i + 1).arg(run->vAddresses.at(i)).arg(r.error);
        }
        else
        {
            QString txid;
            if (!Iv5Rpc::ReadField(r.result, "txid", txid))
                txid = tr("(the node did not return a txid)");
            run->vTxids << txid;
            ++run->nSent;
        }
        sendStep(run);
    });
}
