#include "migratewidget.h"

#include "base58.h"
#include "bitcoinunits.h"
#include "init.h"
#include "iv5seeddialog.h"
#include "main.h"
#include "optionsmodel.h"
#include "wallet.h"

#include <algorithm>
#include <map>

#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMap>
#include <QMessageBox>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QScrollArea>
#include <QRegularExpression>
#include <QTimer>
#include <QVBoxLayout>

namespace {

typedef QList<QPair<QString, qint64> > AddressValues;

// Confirmed, mature transparent value per address, largest first.
AddressValues ListTransparentAddresses()
{
    AddressValues out;
    if (!pwalletMain)
        return out;
    std::map<std::string, int64_t> mapValue;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        std::vector<COutput> vCoins;
        pwalletMain->AvailableCoins(vCoins, true);
        for (const COutput& coin : vCoins)
        {
            if (!coin.fSpendable)
                continue;
            CTxDestination dest;
            if (!ExtractDestination(coin.tx->vout[coin.i].scriptPubKey, dest))
                continue;
            mapValue[CBitcoinAddress(dest).ToString()] += coin.tx->vout[coin.i].nValue;
        }
    }
    for (std::map<std::string, int64_t>::const_iterator it = mapValue.begin(); it != mapValue.end(); ++it)
        out << qMakePair(QString::fromStdString(it->first), (qint64)it->second);
    std::sort(out.begin(), out.end(), [](const QPair<QString, qint64>& a, const QPair<QString, qint64>& b) {
        return a.second > b.second;
    });
    return out;
}

// Value the survey left behind and why, grouped by reason so one cause reads once.
QString DescribeMigrateLeftovers(const Iv5Rpc::MigrateReport& report)
{
    QStringList lines;
    QMap<QString, QStringList> mapByReason;
    QMap<QString, double> mapValue;
    for (int i = 0; i < report.vSkipped.size(); ++i)
    {
        const Iv5Rpc::MigrateSkip& skip = report.vSkipped[i];
        QString reason = skip.strReason;
        if (reason.contains("does not cover the"))
            reason = QObject::tr("value does not cover the shield fee");
        mapByReason[reason] << skip.strAddress;
        mapValue[reason] += skip.dValue;
    }
    for (QMap<QString, QStringList>::const_iterator it = mapByReason.constBegin();
         it != mapByReason.constEnd(); ++it)
    {
        QStringList addrs = it.value();
        const int nMore = addrs.size() - 3;
        if (nMore > 0)
            addrs = addrs.mid(0, 3) << QObject::tr("and %1 more").arg(nMore);
        lines << QObject::tr("%1 address(es), %2 INN: %3 (%4)")
                     .arg(it.value().size()).arg(mapValue[it.key()], 0, 'f', 8)
                     .arg(it.key()).arg(addrs.join(", "));
    }
    if (report.dImmatureValue > 0)
        lines << QObject::tr("%1 INN is still maturing and will be movable later.")
                     .arg(report.dImmatureValue, 0, 'f', 8);
    if (report.dUnconfirmedValue > 0)
        lines << QObject::tr("%1 INN is not confirmed yet and will be movable later.")
                     .arg(report.dUnconfirmedValue, 0, 'f', 8);
    if (report.dLockedValue > 0)
        lines << QObject::tr("%1 INN is in locked coins; unlock them to move it.")
                     .arg(report.dLockedValue, 0, 'f', 8);
    if (report.dWatchOnlyValue > 0)
        lines << QObject::tr("%1 INN is watch-only or delegated to this wallet's staker "
                             "key; this wallet cannot sign for it.")
                     .arg(report.dWatchOnlyValue, 0, 'f', 8);
    if (report.dUnaddressedValue > 0)
        lines << QObject::tr("%1 INN sits in outputs no address owns and cannot be swept.")
                     .arg(report.dUnaddressedValue, 0, 'f', 8);
    return lines.join("\n");
}

const char* kGreenButton = "QPushButton { background-color: #4CAF50; color: white; "
                           "padding: 8px 16px; font-weight: bold; }";

} // namespace

MigrateWidget::MigrateWidget(QWidget *parent) :
    QWidget(parent),
    model(0),
    fRunning(false)
{
    QVBoxLayout *layout = new QVBoxLayout(this);

    QLabel *desc = new QLabel(tr(
        "Migration is one-way and it is required. Transparent coins have to move into "
        "the pool to stay spendable; this wallet offers no way to move value back out, "
        "and there is no plan to add one.\n\n"
        "Each address is swept by its own transaction, so migrating never publicly "
        "groups addresses the chain has not already grouped, and the whole value of an "
        "address moves with no transparent change left behind."));
    desc->setWordWrap(true);
    desc->setStyleSheet("color: #888;");
    layout->addWidget(desc);

    QGroupBox *modeGroup = new QGroupBox(tr("Mode"));
    QVBoxLayout *modeLayout = new QVBoxLayout(modeGroup);
    simpleRadio = new QRadioButton(tr("Migrate everything"));
    simpleRadio->setToolTip(tr(
        "Sweeps every transparent address into the pool, one transaction each, until "
        "nothing transparent is left."));
    chooseRadio = new QRadioButton(tr("Choose addresses"));
    chooseRadio->setToolTip(tr(
        "Sweep only the addresses you tick, one transaction each, and cap how many "
        "outputs each transaction spends."));
    simpleRadio->setChecked(true);
    modeLayout->addWidget(simpleRadio);
    modeLayout->addWidget(chooseRadio);
    layout->addWidget(modeGroup);
    connect(simpleRadio, SIGNAL(toggled(bool)), this, SLOT(onModeChanged()));

    noticeLabel = new QLabel();
    noticeLabel->setWordWrap(true);
    noticeLabel->setStyleSheet("color: #d98c00; font-weight: bold;");
    layout->addWidget(noticeLabel);

    freeLabel = new QLabel();
    freeLabel->setWordWrap(true);
    freeLabel->setStyleSheet("color: #4CAF50; font-weight: bold;");
    freeLabel->setVisible(false);
    layout->addWidget(freeLabel);

    QGroupBox *simpleGroup = new QGroupBox(tr("Migrate everything"));
    simpleBox = simpleGroup;
    QVBoxLayout *simpleLayout = new QVBoxLayout(simpleGroup);
    allSummary = new QLabel(tr("Reads the transparent balance when you start."));
    allSummary->setWordWrap(true);
    allSummary->setStyleSheet("color: #888;");
    simpleLayout->addWidget(allSummary);
    allProgress = new QProgressBar();
    allProgress->setTextVisible(true);
    allProgress->setVisible(false);
    simpleLayout->addWidget(allProgress);
    allButton = new QPushButton(tr("Migrate all transparent coins"));
    allButton->setStyleSheet(kGreenButton);
    simpleLayout->addWidget(allButton);
    layout->addWidget(simpleGroup);
    connect(allButton, SIGNAL(clicked()), this, SLOT(onMigrateAllClicked()));

    // A whole address per transaction is the unit: picking single coins would leave
    // transparent change and link it to the shield.
    QGroupBox *chooseGroup = new QGroupBox(tr("Choose addresses"));
    chooseBox = chooseGroup;
    QVBoxLayout *chooseLayout = new QVBoxLayout(chooseGroup);
    QLabel *chooseHelp = new QLabel(tr(
        "Confirmed transparent value by address. Each ticked address is swept by its own "
        "transaction; with a max inputs value the rest stays at the address."));
    chooseHelp->setWordWrap(true);
    chooseHelp->setStyleSheet("color: #888;");
    chooseLayout->addWidget(chooseHelp);
    addressList = new QListWidget();
    addressList->setStyleSheet("QListWidget { font-family: monospace; }");
    addressList->setMinimumHeight(120);
    chooseLayout->addWidget(addressList);
    QFormLayout *chooseForm = new QFormLayout();
    maxInputsEdit = new QLineEdit();
    maxInputsEdit->setPlaceholderText(tr("Maximum inputs per transaction (blank for the default)"));
    chooseForm->addRow(tr("Max inputs:"), maxInputsEdit);
    chooseLayout->addLayout(chooseForm);
    QHBoxLayout *chooseButtons = new QHBoxLayout();
    QPushButton *reloadButton = new QPushButton(tr("Reload"));
    chosenButton = new QPushButton(tr("Migrate selected"));
    chosenButton->setStyleSheet(kGreenButton);
    chooseButtons->addWidget(reloadButton);
    chooseButtons->addStretch();
    chooseButtons->addWidget(chosenButton);
    chooseLayout->addLayout(chooseButtons);
    layout->addWidget(chooseGroup);
    connect(reloadButton, SIGNAL(clicked()), this, SLOT(onReloadAddresses()));
    connect(chosenButton, SIGNAL(clicked()), this, SLOT(onMigrateChosenClicked()));

    statusLabel = new QLabel();
    statusLabel->setStyleSheet("color: #888;");
    layout->addWidget(statusLabel);
    layout->addStretch();

    onModeChanged();
}

void MigrateWidget::setModel(WalletModel *modelIn)
{
    model = modelIn;
    refreshState();
}

void MigrateWidget::setMode(Mode mode)
{
    if (fRunning)
        return;
    (mode == Choose ? chooseRadio : simpleRadio)->setChecked(true);
    onModeChanged();
}

void MigrateWidget::onModeChanged()
{
    const bool fSimple = simpleRadio->isChecked();
    simpleBox->setVisible(fSimple);
    chooseBox->setVisible(!fSimple);
    if (!fSimple)
        onReloadAddresses();
}

void MigrateWidget::onReloadAddresses()
{
    const int unit = model && model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : 0;
    Iv5Rpc::RunAsync(this, []() { return ListTransparentAddresses(); },
        [this, unit](const AddressValues& rows) {
            QStringList vChecked;
            for (int i = 0; i < addressList->count(); ++i)
                if (addressList->item(i)->checkState() == Qt::Checked)
                    vChecked << addressList->item(i)->data(Qt::UserRole).toString();
            addressList->clear();
            for (const QPair<QString, qint64>& row : rows)
            {
                QListWidgetItem *item = new QListWidgetItem(
                    QString("%1   %2").arg(row.first).arg(BitcoinUnits::formatWithUnit(unit, row.second)));
                item->setData(Qt::UserRole, row.first);
                item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
                item->setCheckState(vChecked.contains(row.first) ? Qt::Checked : Qt::Unchecked);
                addressList->addItem(item);
            }
            if (rows.isEmpty() && !fRunning && !fKeepStatus)
                statusLabel->setText(tr("No confirmed transparent coins to migrate."));
        });
}

void MigrateWidget::refreshState()
{
    Iv5Rpc::PoolSnapshot pool;
    QString error;
    if (!Iv5Rpc::FetchPool(pool, error))
    {
        noticeLabel->setText(tr("The node could not report the pool: %1").arg(error));
        freeLabel->setVisible(false);
        return;
    }

    if (!pool.fBoundaryBActive)
        noticeLabel->setText(tr("Boundary B has not activated at this height. Migrating "
                                "into the pool will be refused until it does."));
    else if (!pool.fTransactionsAccepted)
        noticeLabel->setText(tr("Boundary B is active, but this node does not accept IV5 "
                                "transactions yet. Migrating will be refused."));
    else if (pool.fUnshieldRetired)
        noticeLabel->setText(tr(
            "There is no way back out. Moving value out of the pool to a transparent "
            "address was retired in consensus at height %1, which this chain has passed.")
            .arg(pool.nUnshieldRetirementHeight));
    else if (pool.UnshieldRetirementScheduled())
        noticeLabel->setText(tr(
            "Moving value out of the pool to a transparent address is retired in consensus "
            "at height %1. This wallet offers no way out even before then, so treat "
            "migration as one-way.").arg(pool.nUnshieldRetirementHeight));
    else
        noticeLabel->setText(tr(
            "No retirement height is set on this network, so consensus would still accept "
            "value leaving the pool. This wallet offers no way out regardless, so treat "
            "migration as one-way."));

    const int nNextHeight = nBestHeight + 1;
    const int nWindowEnd = GetMigrationEndHeight();
    const int nWalletStop = nWindowEnd - MIGRATION_WALLET_END_MARGIN;
    if (!IsMigrationConfigured())
    {
        freeLabel->setVisible(false);
    }
    else if (nNextHeight < FORK_HEIGHT_MIGRATION)
    {
        freeLabel->setText(tr("Free migration starts at block %1 (about %2 blocks from now).")
                               .arg(FORK_HEIGHT_MIGRATION).arg(FORK_HEIGHT_MIGRATION - nNextHeight));
        freeLabel->setVisible(true);
    }
    else if (IsMigrationActiveAtHeight(nNextHeight) && nNextHeight < nWalletStop)
    {
        freeLabel->setText(tr(
            "Free migration until block %1 (about %2 blocks left). This wallet stops "
            "building free migrations %3 blocks before the end, at block %4. Coins "
            "confirmed before the window opened migrate at no fee; free migrations "
            "confirm at most %5 per block and are sent at most %6 per minute.")
            .arg(nWindowEnd).arg(nWalletStop - nNextHeight)
            .arg(MIGRATION_WALLET_END_MARGIN).arg(nWalletStop)
            .arg(pool.nMigrationMaxPerBlock).arg(MIGRATION_RELAY_PER_MINUTE));
        freeLabel->setVisible(true);
    }
    else if (IsMigrationActiveAtHeight(nNextHeight))
    {
        freeLabel->setText(tr(
            "Free migration ends at block %1. This wallet stopped building free "
            "migrations at block %2, %3 blocks before the end; migrations now pay the fee.")
            .arg(nWindowEnd).arg(nWalletStop).arg(MIGRATION_WALLET_END_MARGIN));
        freeLabel->setVisible(true);
    }
    else
    {
        freeLabel->setVisible(false);
    }
}

bool MigrateWidget::begin()
{
    fKeepStatus = false;
    if (!Iv5Rpc::BeginWalletOp())
    {
        QMessageBox::information(this, tr("Migrate to private"),
            tr("A migration or a private payment is already running. Wait for it to finish."));
        return false;
    }
    fRunning = true;
    opDisabled = Iv5Rpc::DisableControls(this);
    return true;
}

void MigrateWidget::end()
{
    fRunning = false;
    Iv5Rpc::RestoreControls(opDisabled);
    opDisabled.clear();
    Iv5Rpc::EndWalletOp();
    refreshState();
    if (chooseRadio->isChecked())
        onReloadAddresses();
    Q_EMIT migrated();
}

// Every shield needs the IV5 seed; without it each address would fail the same way.
bool MigrateWidget::ensureSeed(const QString& title)
{
    Iv5Rpc::PoolSnapshot pool;
    QString poolError;
    if (!Iv5Rpc::FetchPool(pool, poolError) || pool.fSeedUnlocked)
        return true;
    if (!pool.fSeedPresent)
    {
        if (QMessageBox::question(this, title,
                tr("This wallet has no IV5 seed, so it has nowhere in the pool to receive "
                   "the value. Create one now?"),
                QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes) == QMessageBox::Yes)
        {
            Iv5SeedDialog dlg(this);
            dlg.setModel(model);
            dlg.exec();
        }
    }
    else
    {
        QMessageBox::warning(this, title,
            tr("The IV5 seed is locked. Unlock the wallet fully (not for staking only) and "
               "try again."));
    }
    return Iv5Rpc::FetchPool(pool, poolError) && pool.fSeedUnlocked;
}

void MigrateWidget::onMigrateAllClicked()
{
    if (model == 0 || fRunning)
        return;

    const int unit = model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : 0;
    const qint64 nStart = model->getCachedBalance();
    const qint64 nPending = model->getCachedImmatureBalance() + model->getCachedUnconfirmedBalance();
    if (nStart <= 0)
    {
        QMessageBox::information(this, tr("Migrate everything"),
            nPending > 0
                ? tr("Nothing is movable yet: %1 is still maturing or unconfirmed and will "
                     "be movable later.").arg(BitcoinUnits::formatWithUnit(unit, nPending))
                : tr("There is no transparent balance left to migrate."));
        return;
    }

    const QMessageBox::StandardButton reply = QMessageBox::question(
        this, tr("Migrate everything"),
        tr("This moves %1 into the pool, sweeping each transparent address with its own "
           "transaction so the chain is never told which addresses share an owner.\n\n"
           "Migration is one-way and required: this wallet offers no way to move value "
           "back out.\n\n"
           "It runs the sweeps back to back. That publishes this wallet's whole "
           "transparent address set inside a short window, so someone watching the "
           "network can still infer that the addresses belong together. Migrating a few "
           "addresses at a time, spread out, gives that away less.\n\nContinue?")
            .arg(BitcoinUnits::formatWithUnit(unit, nStart)),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid())
        return;
    if (!ensureSeed(tr("Migrate everything")))
        return;
    if (!begin())
        return;

    // z_migratetopool bounds its work per call, so keep calling while it reports more.
    std::shared_ptr<MigrateRun> run = std::make_shared<MigrateRun>();
    run->unlock = std::make_shared<WalletModel::UnlockContext>(ctx);
    allProgress->setRange(0, 0);
    allProgress->setFormat(tr("Starting..."));
    allProgress->setVisible(true);
    migrateStep(run);
}

void MigrateWidget::migrateStep(std::shared_ptr<MigrateRun> run)
{
    const int nMaxCalls = 100;
    if (!run->fDone && run->nCalls < nMaxCalls)
    {
        ++run->nCalls;
        statusLabel->setText(tr("Migrating, %1 sent so far...").arg(run->nSent));
        Iv5Rpc::CallAsync(this, "z_migratetopool", QStringList(),
            [this, run](const Iv5Rpc::CallReply& r) {
                if (!r.fOk)
                {
                    run->error = r.error;
                    run->fDone = true;
                    migrateStep(run);
                    return;
                }
                Iv5Rpc::MigrateReport report;
                if (!Iv5Rpc::ParseMigrateReport(r.result, report))
                {
                    run->error = tr("z_migratetopool returned an unreadable reply");
                    run->fDone = true;
                    migrateStep(run);
                    return;
                }
                run->dShielded += report.dShielded;
                run->nSent += report.nSent;
                run->fComplete = report.fComplete;
                run->last = report;
                run->nFreeSent += report.nFreeSent;
                allSummary->setText(tr("Sent %1 transaction(s) (%2 free), %3 moved.")
                                        .arg(run->nSent).arg(run->nFreeSent)
                                        .arg(run->dShielded, 0, 'f', 8));

                // One transaction per remaining address is a lower bound.
                QString remaining;
                const int nRemaining = Iv5Rpc::ReadField(r.result, "addresses_remaining", remaining)
                                           ? qMax(0, remaining.toInt()) : 0;
                const int nTotal = qMax(1, run->nSent + nRemaining);
                allProgress->setRange(0, nTotal);
                allProgress->setValue(qMin(run->nSent, nTotal));
                allProgress->setFormat(tr("%1 of %2 transactions").arg(run->nSent).arg(nTotal));

                if (!report.fMore)
                {
                    run->fDone = true;
                    migrateStep(run);
                    return;
                }
                // Free sends are paced to the relay limit.
                if (report.nSent == 0 && report.nFreeRetryAfter > 0)
                {
                    statusLabel->setText(tr("Waiting %1 s for the free migration relay limit...")
                                             .arg(report.nFreeRetryAfter));
                    QTimer::singleShot(report.nFreeRetryAfter * 1000, this,
                                       [this, run]() { migrateStep(run); });
                    return;
                }
                migrateStep(run);
            });
        return;
    }

    allProgress->setVisible(false);
    end();

    const QString moved = tr("Moved %1 into the pool across %2 transaction(s), %3 of them free.")
                              .arg(run->dShielded, 0, 'f', 8).arg(run->nSent).arg(run->nFreeSent);
    allSummary->setText(moved);

    if (!run->error.isEmpty())
    {
        statusLabel->setText(run->nSent > 0 ? tr("Migration stopped") : tr("Migration refused"));
        QMessageBox::warning(this, tr("Migrate everything"),
                             tr("%1\n\nThen it stopped: %2").arg(moved).arg(run->error));
        return;
    }

    const QString leftovers = DescribeMigrateLeftovers(run->last);
    statusLabel->setText(run->fComplete ? tr("Migrated") : tr("Migration incomplete"));
    if (run->fComplete && leftovers.isEmpty())
        QMessageBox::information(this, tr("Migrate everything"),
            tr("%1\n\nNothing transparent is left.").arg(moved));
    else
        QMessageBox::information(this, tr("Migrate everything"),
            tr("%1\n\nNot moved:\n%2")
                .arg(moved)
                .arg(leftovers.isEmpty()
                         ? tr("the reason was not reported; run 'z_migratetopool' in the "
                              "debug console for details.")
                         : leftovers));
}

void MigrateWidget::onMigrateChosenClicked()
{
    if (model == 0 || fRunning)
        return;

    QStringList vAddresses;
    for (int i = 0; i < addressList->count(); ++i)
        if (addressList->item(i)->checkState() == Qt::Checked)
            vAddresses << addressList->item(i)->data(Qt::UserRole).toString();
    if (vAddresses.isEmpty())
    {
        QMessageBox::information(this, tr("Migrate to private"), tr("Tick at least one address."));
        return;
    }
    const QString maxInputs = maxInputsEdit->text().trimmed();
    if (!maxInputs.isEmpty() && maxInputs.toInt() <= 0)
    {
        QMessageBox::warning(this, tr("Migrate to private"), tr("Max inputs must be a positive number."));
        return;
    }

    const QMessageBox::StandardButton reply = QMessageBox::question(
        this, tr("Migrate to private"),
        tr("This sweeps %1 transparent address(es) into the pool, one transaction each. "
           "Treat it as one-way: this wallet offers no way to move value back out.\n\nContinue?")
            .arg(vAddresses.size()),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid())
        return;
    if (!ensureSeed(tr("Migrate to private")))
        return;
    if (!begin())
        return;

    std::shared_ptr<ChosenRun> run = std::make_shared<ChosenRun>();
    run->unlock = std::make_shared<WalletModel::UnlockContext>(ctx);
    run->vAddresses = vAddresses;
    run->maxInputs = maxInputs;
    chosenStep(run);
}

void MigrateWidget::chosenStep(std::shared_ptr<ChosenRun> run)
{
    const int i = run->nNext;
    if (i >= run->vAddresses.size() || !run->error.isEmpty())
    {
        fKeepStatus = true;
        end();
        const QString moved = tr("Moved %1 INN into the pool in %2 transaction(s) from %3 address(es).")
                                  .arg(run->dShielded, 0, 'f', 8).arg(run->vTxids.size())
                                  .arg(run->vAddresses.size());
        statusLabel->setText(run->error.isEmpty() ? tr("Migrated") : tr("Migration stopped"));
        QMessageBox box(run->error.isEmpty() ? QMessageBox::Information : QMessageBox::Warning,
                        tr("Migrate to private"),
                        run->error.isEmpty()
                            ? tr("%1\n\n%2").arg(moved).arg(run->vTxids.join("\n"))
                            : tr("%1\n\nThen it stopped: %2\n\n%3").arg(moved).arg(run->error)
                                  .arg(run->vTxids.join("\n")),
                        QMessageBox::Ok, this);
        box.setTextInteractionFlags(Qt::TextSelectableByMouse);
        box.exec();
        return;
    }

    statusLabel->setText(tr("Migrating address %1 of %2...").arg(i + 1).arg(run->vAddresses.size()));
    QStringList params;
    params << run->vAddresses.at(i);
    if (!run->maxInputs.isEmpty())
        params << run->maxInputs;
    Iv5Rpc::CallAsync(this, "z_shieldall", params, [this, run, i](const Iv5Rpc::CallReply& r) {
        // Free sends are paced to the relay limit: wait and retry the same address.
        static const QRegularExpression reRetry("relay limit.*retry in (\\d+) second");
        const QRegularExpressionMatch mRetry = r.fOk ? QRegularExpressionMatch() : reRetry.match(r.error);
        if (mRetry.hasMatch())
        {
            const int nWait = qMax(1, mRetry.captured(1).toInt());
            statusLabel->setText(tr("Waiting %1 s for the free migration relay limit...").arg(nWait));
            QTimer::singleShot(nWait * 1000, this, [this, run]() { chosenStep(run); });
            return;
        }
        if (!r.fOk)
        {
            run->error = tr("%1 was refused: %2").arg(run->vAddresses.at(i)).arg(r.error);
        }
        else
        {
            QString txid, shielded;
            Iv5Rpc::ReadField(r.result, "txid", txid);
            Iv5Rpc::ReadField(r.result, "shielded", shielded);
            run->dShielded += shielded.toDouble();
            run->vTxids << txid;
        }
        ++run->nNext;
        chosenStep(run);
    });
}

QPointer<MigrateDialog> MigrateDialog::instance;

MigrateDialog::MigrateDialog(QWidget *parent) :
    QDialog(parent)
{
    setWindowTitle(tr("Migrate to private"));
    setAttribute(Qt::WA_DeleteOnClose);
    resize(640, 620);
    QVBoxLayout *layout = new QVBoxLayout(this);
    QScrollArea *scroll = new QScrollArea();
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    migrateWidget = new MigrateWidget();
    scroll->setWidget(migrateWidget);
    layout->addWidget(scroll);
    QPushButton *closeButton = new QPushButton(tr("Close"));
    QHBoxLayout *buttons = new QHBoxLayout();
    buttons->addStretch();
    buttons->addWidget(closeButton);
    layout->addLayout(buttons);
    connect(closeButton, SIGNAL(clicked()), this, SLOT(reject()));
}

MigrateDialog* MigrateDialog::open(QWidget *parent, WalletModel *model, MigrateWidget::Mode mode)
{
    if (!instance)
    {
        instance = new MigrateDialog(parent);
        instance->migrateWidget->setModel(model);
    }
    instance->migrateWidget->setMode(mode);
    instance->show();
    instance->raise();
    instance->activateWindow();
    return instance;
}

// Closing mid-run would delete the widget its replies are delivered to.
void MigrateDialog::reject()
{
    if (migrateWidget->isRunning())
    {
        QMessageBox::information(this, windowTitle(),
            tr("The migration is still running. Close this window when it has finished."));
        return;
    }
    QDialog::reject();
}
