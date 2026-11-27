#include "privatecollateralwidget.h"
#include "iv5rpcbridge.h"
#include "walletmodel.h"

#include <memory>

#include <QDateTime>
#include <QFormLayout>
#include <QApplication>
#include <QGroupBox>
#include <QTimer>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QVBoxLayout>

PrivateCollateralWidget::PrivateCollateralWidget(QWidget *parent) :
    QWidget(parent),
    model(0)
{
    QVBoxLayout *layout = new QVBoxLayout(this);

    QLabel *notice = new QLabel(tr(
        "A private registration attests one 25,000 INN note as collateral. It "
        "publishes that note's key image, and the chain keeps that record forever: "
        "the key image is a persistent pseudonym for this node by design, and it can "
        "never be registered again once released. Because the attestation is already "
        "identifying in that one way, consensus forces it to disclosure mask 7 so it "
        "leaks nothing else; the mask is not a choice here."));
    notice->setWordWrap(true);
    notice->setStyleSheet("color: #d98c00; font-weight: bold;");
    layout->addWidget(notice);

    // --- guided setup ---
    QGroupBox *guidedGroup = new QGroupBox(tr("Guided setup"));
    QVBoxLayout *guidedLayout = new QVBoxLayout(guidedGroup);
    guidedStatusLabel = new QLabel(tr("Checking..."));
    guidedStatusLabel->setWordWrap(true);
    guidedLayout->addWidget(guidedStatusLabel);
    carveNoteButton = new QPushButton(tr("Carve a 25,000 INN note"));
    carveNoteButton->setToolTip(tr(
        "Sends 25,000 INN from the pool to one of your own IV5 addresses. That "
        "self-transfer is what produces a note of exactly the attestable size, and "
        "it discloses nothing."));
    guidedLayout->addWidget(carveNoteButton);
    layout->addWidget(guidedGroup);
    connect(carveNoteButton, SIGNAL(clicked()), this, SLOT(onCarveNote()));

    nLastAttestableNotes = -1;
    fProgressPending = false;
    fRunPending = false;
    progressTimer = new QTimer(this);
    connect(progressTimer, SIGNAL(timeout()), this, SLOT(onRefreshProgress()));
    progressTimer->start(15000);

    // --- collateral notes ---
    QGroupBox *notesGroup = new QGroupBox(tr("Attestable notes"));
    QHBoxLayout *notesLayout = new QHBoxLayout(notesGroup);
    listNotesButton = new QPushButton(tr("List candidate notes"));
    notesLayout->addWidget(listNotesButton);
    QLabel *notesHint = new QLabel(tr(
        "Exactly 25,000 INN, unspent, and not already registered. A shield-funded "
        "note is never chosen by default: its link to a transparent address is "
        "certain rather than probabilistic."));
    notesHint->setWordWrap(true);
    notesHint->setStyleSheet("color: #888;");
    notesLayout->addWidget(notesHint, 1);
    layout->addWidget(notesGroup);

    // --- node registration ---
    QGroupBox *nodeGroup = new QGroupBox(tr("Register this node"));
    QFormLayout *nodeForm = new QFormLayout(nodeGroup);
    nodeEndpointEdit = new QLineEdit();
    nodeEndpointEdit->setPlaceholderText(tr("host:port this node is reachable on"));
    nodePayoutEdit = new QLineEdit();
    nodePayoutEdit->setPlaceholderText(tr("IV5 address to be paid"));
    nodeNoteEdit = new QLineEdit();
    nodeNoteEdit->setPlaceholderText(tr("optional txhash:index to pin a specific note"));
    nodeForm->addRow(tr("Endpoint:"), nodeEndpointEdit);
    nodeForm->addRow(tr("Pool payout:"), nodePayoutEdit);
    nodeForm->addRow(tr("Note:"), nodeNoteEdit);
    QHBoxLayout *nodeButtons = new QHBoxLayout();
    nodePreviewButton = new QPushButton(tr("Preview"));
    nodeRegisterButton = new QPushButton(tr("Register"));
    nodeButtons->addWidget(nodePreviewButton);
    nodeButtons->addWidget(nodeRegisterButton);
    nodeButtons->addStretch();
    nodeForm->addRow(QString(), nodeButtons);
    layout->addWidget(nodeGroup);

    // --- status and lifecycle ---
    QGroupBox *statusGroup = new QGroupBox(tr("Status and lifecycle"));
    QVBoxLayout *statusLayout = new QVBoxLayout(statusGroup);
    QHBoxLayout *statusButtons = new QHBoxLayout();
    statusButton = new QPushButton(tr("Node status"));
    announceButton = new QPushButton(tr("Announce"));
    statusButtons->addWidget(statusButton);
    statusButtons->addWidget(announceButton);
    statusButtons->addStretch();
    statusLayout->addLayout(statusButtons);

    QHBoxLayout *releaseLayout = new QHBoxLayout();
    releaseKeyImageEdit = new QLineEdit();
    releaseKeyImageEdit->setPlaceholderText(tr("key image to release"));
    releaseButton = new QPushButton(tr("Release"));
    releaseLayout->addWidget(releaseKeyImageEdit, 1);
    releaseLayout->addWidget(releaseButton);
    statusLayout->addLayout(releaseLayout);
    layout->addWidget(statusGroup);

    outputView = new QPlainTextEdit();
    outputView->setReadOnly(true);
    outputView->setStyleSheet("font-family: monospace; font-size: 11px;");
    layout->addWidget(outputView, 1);

    connect(listNotesButton, SIGNAL(clicked()), this, SLOT(onListNotes()));
    connect(nodePreviewButton, SIGNAL(clicked()), this, SLOT(onNodePreview()));
    connect(nodeRegisterButton, SIGNAL(clicked()), this, SLOT(onNodeRegister()));
    connect(announceButton, SIGNAL(clicked()), this, SLOT(onAnnounce()));
    connect(statusButton, SIGNAL(clicked()), this, SLOT(onStatusPrivate()));
    connect(releaseButton, SIGNAL(clicked()), this, SLOT(onRelease()));
}

void PrivateCollateralWidget::setModel(WalletModel *modelIn)
{
    model = modelIn;
}

void PrivateCollateralWidget::report(const QString& heading, const QString& body)
{
    const QString stamp = QDateTime::currentDateTime().toString("hh:mm:ss");
    outputView->appendPlainText(QString("[%1] %2").arg(stamp).arg(heading));
    if (!body.isEmpty())
        outputView->appendPlainText(body);
    outputView->appendPlainText(QString());
}

void PrivateCollateralWidget::run(const QStringList& args, bool fNeedsUnlock)
{
    if (args.isEmpty())
        return;

    std::shared_ptr<WalletModel::UnlockContext> unlock;
    if (fNeedsUnlock)
    {
        if (model == 0)
        {
            report(tr("collateralnode %1").arg(args.at(0)),
                   tr("no wallet is loaded"));
            return;
        }
        WalletModel::UnlockContext ctx(model->requestUnlock());
        if (!ctx.isValid())
        {
            report(tr("collateralnode %1").arg(args.at(0)),
                   tr("the wallet stayed locked; nothing was sent"));
            return;
        }
        unlock = std::make_shared<WalletModel::UnlockContext>(ctx);
    }

    // Registration and announcement build proofs; one at a time, off the GUI thread.
    if (fRunPending)
        return;
    fRunPending = true;
    QList<QPushButton*> buttons;
    buttons << nodePreviewButton << nodeRegisterButton << announceButton << releaseButton
            << carveNoteButton;
    QList<QPointer<QWidget> > disabled;
    for (QPushButton* b : buttons)
        if (b && b->isEnabled())
        {
            b->setEnabled(false);
            disabled << QPointer<QWidget>(b);
        }
    Iv5Rpc::RunAsyncOn(Iv5Rpc::ProvePool(), this, [args]() {
        Iv5Rpc::CallReply r;
        r.fOk = Iv5Rpc::Call("collateralnode", args, r.result, r.error);
        return r;
    }, [this, args, unlock, disabled](const Iv5Rpc::CallReply& r) {
        fRunPending = false;
        Iv5Rpc::RestoreControls(disabled);
        if (!r.fOk)
            report(tr("collateralnode %1 failed").arg(args.at(0)), r.error);
        else
            report(tr("collateralnode %1").arg(args.at(0)), r.result);
    });
}

void PrivateCollateralWidget::onCarveNote()
{
    if (model == 0)
    {
        report(tr("Carve a note"), tr("no wallet is loaded"));
        return;
    }
    const QMessageBox::StandardButton reply = QMessageBox::question(
        this, tr("Carve a 25,000 INN note"),
        tr("This sends 25,000 INN from the pool to one of your own IV5 addresses.\n\n"
           "The result is a note of exactly the attestable size. The transfer itself "
           "discloses nothing, and a note made this way is the best provenance a "
           "registration can have -- better than shielding 25,000 transparent coins, "
           "which links the node to those coins permanently.\n\nContinue?"),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid())
    {
        report(tr("Carve a note"), tr("the wallet stayed locked; nothing was sent"));
        return;
    }

    if (fRunPending)
        return;
    fRunPending = true;
    std::shared_ptr<WalletModel::UnlockContext> unlock =
        std::make_shared<WalletModel::UnlockContext>(ctx);
    carveNoteButton->setEnabled(false);
    guidedStatusLabel->setText(tr("Getting a destination address and sending 25,000 INN to it..."));

    Iv5Rpc::RunAsyncOn(Iv5Rpc::ProvePool(), this, []() {
        Iv5Rpc::CallReply r;
        QString address;
        if (!Iv5Rpc::Call("z_getnewiv5address", QStringList(), r.result, r.error))
            return r;
        if (!Iv5Rpc::ReadField(r.result, "address", address) || address.isEmpty())
        {
            r.error = QObject::tr("no address came back");
            return r;
        }
        r.fOk = Iv5Rpc::Call("z_iv5transfer", QStringList() << address << "25000",
                             r.result, r.error);
        return r;
    }, [this, unlock](const Iv5Rpc::CallReply& r) {
        fRunPending = false;
        carveNoteButton->setEnabled(true);
        if (!r.fOk)
        {
            guidedStatusLabel->setText(tr("The carve was refused."));
            report(tr("Carve a note failed"), r.error);
            return;
        }
        QString txid;
        Iv5Rpc::ReadField(r.result, "txid", txid);
        guidedStatusLabel->setText(
            tr("Carve sent (%1). Waiting for it to confirm and become attestable.")
                .arg(txid.left(16)));
        onRefreshProgress();
        report(tr("Carve a note"), r.result);
    });
}

namespace
{
struct ProgressReply
{
    bool fStatus = false;
    QString status;
    bool fNotes = false;
    QString notes;
    QString error;
};
}

void PrivateCollateralWidget::onRefreshProgress()
{
    // Reads the two things that decide where the operator is: whether a note of the
    // attestable size exists yet, and whether an attestation has aged enough to be
    // accepted. Both come off the chain rather than from anything held locally.
    if (fProgressPending)
        return;
    fProgressPending = true;
    Iv5Rpc::RunAsync(this, []() {
        ProgressReply r;
        r.fStatus = Iv5Rpc::Call("collateralnode", QStringList() << "statusprivate", r.status, r.error);
        r.fNotes = Iv5Rpc::Call("collateralnode", QStringList() << "collateral-notes", r.notes, r.error);
        return r;
    }, [this](const ProgressReply& r) {
        fProgressPending = false;
        showProgress(r.fStatus, r.status, r.fNotes, r.notes, r.error);
    });
}

void PrivateCollateralWidget::showProgress(bool fStatus, const QString& status, bool fNotes,
                                           const QString& notes, const QString& error)
{
    if (fStatus)
    {
        QString confirms, registered;
        const bool fHaveConfirms = Iv5Rpc::ReadField(status, "confirmations", confirms);
        Iv5Rpc::ReadField(status, "registered", registered);
        if (registered == "true" || fHaveConfirms)
        {
            const int nConf = confirms.toInt();
            if (nConf >= 15)
                guidedStatusLabel->setText(
                    tr("Registered and aged past %1 confirmations. Announce it to the "
                       "network if you have not already.").arg(15));
            else
                guidedStatusLabel->setText(
                    tr("Registered. %1 of %2 confirmations before peers will accept the "
                       "announcement.").arg(nConf).arg(15));
            return;
        }
    }

    if (!fNotes)
    {
        guidedStatusLabel->setText(tr("Could not read the node: %1").arg(error));
        return;
    }

    // The reply lists candidates; an empty list is the "carve one first" state.
    const int nNotes = notes.count("\"txhash\"");
    nLastAttestableNotes = nNotes;
    if (nNotes > 0)
        guidedStatusLabel->setText(
            tr("%1 attestable note(s) of 25,000 INN. Register the node below; it "
               "becomes announceable %2 confirmations after the attestation.")
                .arg(nNotes).arg(15));
    else
        guidedStatusLabel->setText(
            tr("No note of exactly 25,000 INN yet. Carve one below -- it needs 25,000 "
               "INN already in the pool, so migrate transparent coins first if the "
               "pool is short."));
}

void PrivateCollateralWidget::onListNotes()
{
    run(QStringList() << "collateral-notes", false);
}

bool PrivateCollateralWidget::nodeArgs(bool fConfirm, QStringList& argsOut)
{
    const QString endpoint = nodeEndpointEdit->text().trimmed();
    const QString payout = nodePayoutEdit->text().trimmed();
    if (endpoint.isEmpty() || payout.isEmpty())
    {
        QMessageBox::warning(this, tr("Register this node"),
                             tr("An endpoint and a pool payout address are both required."));
        return false;
    }
    argsOut << "registerprivate" << endpoint << payout;
    const QString note = nodeNoteEdit->text().trimmed();
    if (!note.isEmpty())
        argsOut << note;
    if (fConfirm)
        argsOut << "confirm";
    return true;
}

void PrivateCollateralWidget::onNodePreview()
{
    QStringList args;
    if (nodeArgs(false, args))
        run(args, true);
}

void PrivateCollateralWidget::onNodeRegister()
{
    QStringList args;
    if (!nodeArgs(true, args))
        return;

    const QMessageBox::StandardButton reply = QMessageBox::question(
        this, tr("Register this node"),
        tr("This publishes the note's key image permanently. That key image can "
           "never back another registration, on this node or any other, and it "
           "identifies this node for as long as the chain exists.\n\n"
           "Preview first if you have not. Register now?"),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes)
        return;

    run(args, true);
}

void PrivateCollateralWidget::onAnnounce()
{
    run(QStringList() << "announceprivate", true);
}

void PrivateCollateralWidget::onStatusPrivate()
{
    run(QStringList() << "statusprivate", false);
}

void PrivateCollateralWidget::onRelease()
{
    const QString keyImage = releaseKeyImageEdit->text().trimmed();
    if (keyImage.isEmpty())
    {
        QMessageBox::warning(this, tr("Release"),
                             tr("Enter the key image to release."));
        return;
    }

    const QMessageBox::StandardButton reply = QMessageBox::question(
        this, tr("Release"),
        tr("Releasing hands the note back to ordinary spending, and the next spend "
           "that takes it deregisters this node. The chain keeps the watch record "
           "forever, so this key image can never be registered again.\n\n"
           "Release %1?").arg(keyImage),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes)
        return;

    run(QStringList() << "releaseprivate" << keyImage, false);
}
