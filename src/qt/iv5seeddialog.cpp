#include "iv5seeddialog.h"
#include "guiutil.h"

#include "bitcoinunits.h"
#include "iv5rpcbridge.h"
#include "optionsmodel.h"
#include "walletmodel.h"

#include <memory>

#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QClipboard>
#include <QDialogButtonBox>
#include <QFont>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSpinBox>
#include <QVBoxLayout>

namespace {
struct SecretReply
{
    bool fOk = false;
    QString secret;
    QString extra;
    QString error;
    ~SecretReply() { Iv5Rpc::WipeString(secret); }
};
}

Iv5SeedDialog::Iv5SeedDialog(QWidget* parent)
    : QDialog(parent), m_busy(false), m_model(0), m_state(0), m_phraseCoverage(0), m_status(0),
      m_create(0), m_adopt(0), m_export(0), m_copy(0), m_exported(0), m_importHex(0),
      m_importCount(0), m_importRescan(0), m_import(0), m_vkAddress(0), m_vkExport(0),
      m_vkCopy(0), m_vkExported(0), m_vkImport(0), m_vkRescan(0), m_vkStartHeight(0),
      m_vkImportButton(0), m_vkSummary(0)
{
    setWindowTitle(tr("IV5 seed"));
    setMinimumWidth(560);
    QVBoxLayout* outer = new QVBoxLayout(this);
    QScrollArea* scroll = new QScrollArea();
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    QWidget* content = new QWidget();
    QVBoxLayout* layout = new QVBoxLayout(content);
    layout->setContentsMargins(0, 0, 0, 0);

    QGroupBox* statusGroup = new QGroupBox(tr("Status"));
    QFormLayout* statusForm = new QFormLayout(statusGroup);
    m_state = new QLabel(tr("unknown"));
    m_state->setWordWrap(true);
    m_phraseCoverage = new QLabel(tr("unknown"));
    m_phraseCoverage->setWordWrap(true);
    statusForm->addRow(tr("Seed:"), m_state);
    statusForm->addRow(tr("Recovery phrase covers:"), m_phraseCoverage);
    layout->addWidget(statusGroup);

    QGroupBox* manageGroup = new QGroupBox(tr("Create / extend"));
    QVBoxLayout* manageLayout = new QVBoxLayout(manageGroup);
    QLabel* manageHelp = new QLabel(tr(
        "Create makes the wallet's IV5 seed; back it up afterwards (Settings > Show Recovery "
        "Phrase).\n"
        "Cover transparent addresses makes new transparent addresses derive from the same "
        "seed, so the recovery phrase restores them too. Existing transparent addresses are "
        "not covered and still need a wallet.dat backup, and older builds will refuse to "
        "open the wallet afterwards."));
    manageHelp->setWordWrap(true);
    manageLayout->addWidget(manageHelp);
    QHBoxLayout* manageRow = new QHBoxLayout();
    m_create = new QPushButton(tr("Create seed"));
    m_adopt = new QPushButton(tr("Cover transparent addresses"));
    manageRow->addWidget(m_create);
    manageRow->addWidget(m_adopt);
    manageRow->addStretch();
    manageLayout->addLayout(manageRow);
    layout->addWidget(manageGroup);

    QGroupBox* exportGroup = new QGroupBox(tr("Export seed (hex)"));
    QVBoxLayout* exportLayout = new QVBoxLayout(exportGroup);
    QLabel* exportHelp = new QLabel(tr(
        "The hex seed is the same secret as the 24-word recovery phrase. Anyone who has "
        "it can spend every note this wallet holds or will hold."));
    exportHelp->setWordWrap(true);
    exportLayout->addWidget(exportHelp);
    m_exported = new QPlainTextEdit();
    m_exported->setUndoRedoEnabled(false);
    m_exported->setReadOnly(true);
    QFont mono("Monospace");
    mono.setStyleHint(QFont::TypeWriter);
    m_exported->setFont(mono);
    m_exported->setMaximumHeight(60);
    m_exported->setPlaceholderText(tr("Hidden until exported."));
    exportLayout->addWidget(m_exported);
    QHBoxLayout* exportRow = new QHBoxLayout();
    m_export = new QPushButton(tr("Export"));
    m_copy = new QPushButton(tr("Copy"));
    m_copy->setEnabled(false);
    exportRow->addWidget(m_export);
    exportRow->addWidget(m_copy);
    exportRow->addStretch();
    exportLayout->addLayout(exportRow);
    layout->addWidget(exportGroup);

    QGroupBox* importGroup = new QGroupBox(tr("Import seed (hex)"));
    QFormLayout* importForm = new QFormLayout(importGroup);
    QLabel* importHelp = new QLabel(tr(
        "Only into a wallet with no seed. Notes are found by the rescan, not by the import."));
    importHelp->setWordWrap(true);
    importForm->addRow(importHelp);
    m_importHex = new QLineEdit();
    m_importHex->setFont(mono);
    m_importHex->setEchoMode(QLineEdit::Password);
    m_importHex->setPlaceholderText(tr("64 hex characters"));
    importForm->addRow(tr("Seed:"), m_importHex);
    m_importCount = new QSpinBox();
    m_importCount->setRange(0, 1000000);
    m_importCount->setToolTip(tr("Addresses the original wallet had issued, if known "
                                 "(address_index_count from the export)."));
    importForm->addRow(tr("Address index count:"), m_importCount);
    m_importRescan = new QCheckBox(tr("Rescan the chain after import"));
    m_importRescan->setChecked(true);
    importForm->addRow(QString(), m_importRescan);
    m_import = new QPushButton(tr("Import"));
    importForm->addRow(QString(), m_import);
    layout->addWidget(importGroup);

    QGroupBox* viewGroup = new QGroupBox(tr("Viewing key (watch-only)"));
    QVBoxLayout* viewLayout = new QVBoxLayout(viewGroup);
    QLabel* viewHelp = new QLabel(tr(
        "A viewing key shows every incoming payment and its amount to the addresses it "
        "covers, now and in the future. It cannot spend. It does not show spends, change "
        "or shields, so what it reports is value received, not a balance. Notes prepared "
        "for NullSend rounds are paid to covered addresses and are visible."));
    viewHelp->setWordWrap(true);
    viewLayout->addWidget(viewHelp);
    QHBoxLayout* vkExportRow = new QHBoxLayout();
    m_vkAddress = new QLineEdit();
    m_vkAddress->setPlaceholderText(tr("Every issued address, or one IV5 address"));
    m_vkExport = new QPushButton(tr("Export viewing key"));
    m_vkCopy = new QPushButton(tr("Copy"));
    m_vkCopy->setEnabled(false);
    vkExportRow->addWidget(m_vkAddress, 1);
    vkExportRow->addWidget(m_vkExport);
    vkExportRow->addWidget(m_vkCopy);
    viewLayout->addLayout(vkExportRow);
    m_vkExported = new QPlainTextEdit();
    m_vkExported->setUndoRedoEnabled(false);
    m_vkExported->setReadOnly(true);
    m_vkExported->setFont(mono);
    m_vkExported->setMaximumHeight(60);
    m_vkExported->setPlaceholderText(tr("Hidden until exported."));
    viewLayout->addWidget(m_vkExported);
    QFormLayout* vkImportForm = new QFormLayout();
    m_vkImport = new QLineEdit();
    m_vkImport->setFont(mono);
    m_vkImport->setPlaceholderText(tr("iv5view1..."));
    vkImportForm->addRow(tr("Import key:"), m_vkImport);
    m_vkStartHeight = new QSpinBox();
    m_vkStartHeight->setRange(0, 100000000);
    m_vkStartHeight->setToolTip(tr("Rescan from this height."));
    vkImportForm->addRow(tr("Rescan from height:"), m_vkStartHeight);
    m_vkRescan = new QCheckBox(tr("Rescan the chain after import"));
    m_vkRescan->setChecked(true);
    vkImportForm->addRow(QString(), m_vkRescan);
    m_vkImportButton = new QPushButton(tr("Import viewing key"));
    vkImportForm->addRow(QString(), m_vkImportButton);
    viewLayout->addLayout(vkImportForm);
    m_vkSummary = new QLabel();
    m_vkSummary->setWordWrap(true);
    viewLayout->addWidget(m_vkSummary);
    layout->addWidget(viewGroup);
    layout->addStretch();
    scroll->setWidget(content);
    outer->addWidget(scroll, 1);

    m_status = new QLabel();
    m_status->setWordWrap(true);
    m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
    outer->addWidget(m_status);

    QDialogButtonBox* buttons = new QDialogButtonBox(this);
    QPushButton* refresh = buttons->addButton(tr("Refresh"), QDialogButtonBox::ActionRole);
    buttons->addButton(QDialogButtonBox::Close);
    outer->addWidget(buttons);
    resize(640, 760);

    connect(buttons, SIGNAL(rejected()), this, SLOT(reject()));
    connect(refresh, SIGNAL(clicked()), this, SLOT(refreshStatus()));
    connect(m_create, SIGNAL(clicked()), this, SLOT(createSeed()));
    connect(m_adopt, SIGNAL(clicked()), this, SLOT(adoptPhrase()));
    connect(m_export, SIGNAL(clicked()), this, SLOT(exportSeed()));
    connect(m_copy, SIGNAL(clicked()), this, SLOT(copySeed()));
    connect(m_import, SIGNAL(clicked()), this, SLOT(importSeed()));
    connect(m_vkExport, SIGNAL(clicked()), this, SLOT(exportViewingKey()));
    connect(m_vkCopy, SIGNAL(clicked()), this, SLOT(copyViewingKey()));
    connect(m_vkImportButton, SIGNAL(clicked()), this, SLOT(importViewingKey()));
}

Iv5SeedDialog::~Iv5SeedDialog()
{
    wipe();
}

void Iv5SeedDialog::setBusy(bool fBusy)
{
    m_busy = fBusy;
    if (fBusy)
    {
        m_disabled = Iv5Rpc::DisableControls(this);
        setCursor(Qt::BusyCursor);
    }
    else
    {
        Iv5Rpc::RestoreControls(m_disabled);
        m_disabled.clear();
        unsetCursor();
    }
}

void Iv5SeedDialog::reject()
{
    if (m_busy)
        return;
    QDialog::reject();
}

void Iv5SeedDialog::closeEvent(QCloseEvent* event)
{
    if (m_busy)
    {
        event->ignore();
        return;
    }
    QDialog::closeEvent(event);
}

void Iv5SeedDialog::setModel(WalletModel* model)
{
    m_model = model;
    refreshStatus();
}

void Iv5SeedDialog::wipe()
{
    if (m_exported != 0)
    {
        const int n = m_exported->toPlainText().size();
        if (n > 0)
            m_exported->setPlainText(QString(n, QChar('x')));
        m_exported->clear();
    }
    if (m_vkExported != 0)
    {
        const int n = m_vkExported->toPlainText().size();
        if (n > 0)
            m_vkExported->setPlainText(QString(n, QChar('x')));
        m_vkExported->clear();
    }
    if (m_importHex != 0)
    {
        const int n = m_importHex->text().size();
        if (n > 0)
            m_importHex->setText(QString(n, QChar('x')));
        m_importHex->clear();
    }
}

void Iv5SeedDialog::refreshStatus()
{
    Iv5Rpc::PoolSnapshot pool;
    QString strError;
    if (!Iv5Rpc::FetchPool(pool, strError))
    {
        m_state->setText(tr("unknown: %1").arg(strError));
        m_phraseCoverage->setText(tr("unknown"));
        m_create->setEnabled(false);
        m_adopt->setEnabled(false);
        m_export->setEnabled(false);
        m_import->setEnabled(false);
        m_vkExport->setEnabled(false);
        return;
    }

    if (!pool.fSeedPresent)
        m_state->setText(tr("none. Create one, or restore from a phrase or an exported hex "
                            "seed."));
    else if (pool.strKeyState == "locked")
        m_state->setText(tr("present, locked"));
    else
        m_state->setText(tr("present, unlocked"));

    if (!pool.fSeedPresent)
        m_phraseCoverage->setText(tr("nothing yet"));
    else if (pool.fTransparentHd)
        m_phraseCoverage->setText(
            tr("shielded notes, and transparent addresses created since they were covered; "
               "%1 older transparent key(s) still need a wallet.dat backup")
                .arg(pool.nTransparentKeysNotCovered));
    else
        m_phraseCoverage->setText(
            tr("shielded notes only; %1 transparent key(s) need a wallet.dat backup")
                .arg(pool.nTransparentKeysNotCovered));

    m_vkExport->setEnabled(pool.fSeedPresent);
    refreshViewingKeys();

    m_create->setEnabled(!pool.fSeedPresent);
    m_adopt->setEnabled(pool.fSeedPresent && !pool.fTransparentHd);
    m_export->setEnabled(pool.fSeedPresent);
    m_import->setEnabled(!pool.fSeedPresent);
    m_importHex->setEnabled(!pool.fSeedPresent);
    m_importCount->setEnabled(!pool.fSeedPresent);
    m_importRescan->setEnabled(!pool.fSeedPresent);
}

bool Iv5SeedDialog::requireEncrypted(const QString& strAction)
{
    if (m_model == 0)
    {
        m_status->setText(tr("%1: no wallet is loaded.").arg(strAction));
        return false;
    }
    if (m_model->getEncryptionStatus() == WalletModel::Unencrypted)
    {
        m_status->setText(tr("%1: encrypt this wallet first; the IV5 seed only exists in an "
                             "encrypted wallet.").arg(strAction));
        return false;
    }
    return true;
}

void Iv5SeedDialog::createSeed()
{
    if (!requireEncrypted(tr("Create seed")))
        return;
    if (QMessageBox::question(this, tr("Create IV5 seed"),
            tr("Create this wallet's IV5 seed?\n\nBack it up afterwards: the recovery "
               "phrase is the only way to restore the notes it will hold."),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(m_model->requestUnlock());
    if (!ctx.isValid())
    {
        m_status->setText(tr("The wallet stayed locked; no seed was created."));
        return;
    }
    std::shared_ptr<WalletModel::UnlockContext> unlock =
        std::make_shared<WalletModel::UnlockContext>(ctx);
    setBusy(true);
    m_status->setText(tr("Creating seed..."));
    Iv5Rpc::CallLongAsync(this, "z_createiv5seed", QStringList(),
        [this, unlock](const Iv5Rpc::CallReply& r) {
            setBusy(false);
            if (!r.fOk)
                m_status->setText(tr("z_createiv5seed refused: %1").arg(r.error));
            else
                m_status->setText(tr("Seed created. Write down the recovery phrase now "
                                     "(Settings > Show Recovery Phrase)."));
            refreshStatus();
        });
}

void Iv5SeedDialog::adoptPhrase()
{
    if (!requireEncrypted(tr("Cover transparent addresses")))
        return;
    if (QMessageBox::question(this, tr("Cover transparent addresses"),
            tr("New transparent addresses will derive from this wallet's seed, so the "
               "recovery phrase restores them.\n\n"
               "Existing transparent addresses are NOT covered and still need a wallet.dat "
               "backup.\n\n"
               "The wallet records a minimum version: older builds will refuse to open it.\n\n"
               "Continue?"),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(m_model->requestUnlock());
    if (!ctx.isValid())
    {
        m_status->setText(tr("The wallet stayed locked; nothing changed."));
        return;
    }
    std::shared_ptr<WalletModel::UnlockContext> unlock =
        std::make_shared<WalletModel::UnlockContext>(ctx);
    setBusy(true);
    Iv5Rpc::CallLongAsync(this, "z_adoptphrase", QStringList(),
        [this, unlock](const Iv5Rpc::CallReply& r) {
            setBusy(false);
            if (!r.fOk)
            {
                m_status->setText(tr("z_adoptphrase refused: %1").arg(r.error));
            }
            else
            {
                QString strNotCovered;
                Iv5Rpc::ReadField(r.result, "transparent_keys_not_covered", strNotCovered);
                m_status->setText(tr("New transparent addresses now derive from the seed. %1 existing "
                                     "transparent key(s) are not covered by the phrase.")
                                      .arg(strNotCovered.isEmpty() ? tr("unknown") : strNotCovered));
            }
            refreshStatus();
        });
}

void Iv5SeedDialog::exportSeed()
{
    if (!requireEncrypted(tr("Export")))
        return;
    if (QMessageBox::warning(this, tr("Export IV5 seed"),
            tr("The seed will be shown on screen. Anyone who sees it can spend every note "
               "this wallet holds.\n\nShow it?"),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(m_model->requestUnlock());
    if (!ctx.isValid())
    {
        m_status->setText(tr("The wallet stayed locked; the seed was not read."));
        return;
    }
    std::shared_ptr<WalletModel::UnlockContext> unlock =
        std::make_shared<WalletModel::UnlockContext>(ctx);
    setBusy(true);
    // The reply carries the seed; read the fields and wipe it on the worker.
    Iv5Rpc::RunLongAsync(this, []() {
        std::shared_ptr<SecretReply> out = std::make_shared<SecretReply>();
        QString strReply;
        out->fOk = Iv5Rpc::Call("z_exportiv5seed", QStringList(), strReply, out->error);
        if (out->fOk)
        {
            Iv5Rpc::ReadField(strReply, "seed", out->secret);
            Iv5Rpc::ReadField(strReply, "address_index_count", out->extra);
        }
        Iv5Rpc::WipeString(strReply);
        return out;
    }, [this, unlock](std::shared_ptr<SecretReply> r) {
        setBusy(false);
        if (!r->fOk)
        {
            m_status->setText(tr("z_exportiv5seed refused: %1").arg(r->error));
            return;
        }
        if (r->secret.isEmpty())
        {
            m_status->setText(tr("The node returned no seed."));
            return;
        }
        m_exported->setPlainText(r->secret);
        Iv5Rpc::WipeString(r->secret);
        m_copy->setEnabled(true);
        m_status->setText(tr("Address index count: %1. Keep it with the seed; an import uses it "
                             "as the starting point of the scan.").arg(r->extra));
    });
}

void Iv5SeedDialog::copySeed()
{
    if (m_exported->toPlainText().isEmpty())
        return;
    GUIUtil::setClipboardSecret(m_exported->toPlainText());
    m_status->setText(tr("Copied. The clipboard clears itself in a minute; other "
                         "applications can read it until then."));
}

void Iv5SeedDialog::importSeed()
{
    if (!requireEncrypted(tr("Import")))
        return;
    const QString strHex = m_importHex->text().trimmed();
    if (!QRegularExpression("^[0-9a-fA-F]{64}$").match(strHex).hasMatch())
    {
        m_status->setText(tr("An IV5 seed is 64 hex characters."));
        return;
    }
    const bool fRescan = m_importRescan->isChecked();
    if (QMessageBox::question(this, tr("Import IV5 seed"),
            fRescan ? tr("Import this seed and rescan the chain? The rescan can take a while "
                         "but the window stays usable.")
                    : tr("Import this seed without a rescan? No notes appear until "
                         "z_rescaniv5 runs."),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(m_model->requestUnlock());
    if (!ctx.isValid())
    {
        m_status->setText(tr("The wallet stayed locked; nothing was imported."));
        return;
    }
    std::shared_ptr<WalletModel::UnlockContext> unlock =
        std::make_shared<WalletModel::UnlockContext>(ctx);
    setBusy(true);
    m_status->setText(fRescan ? tr("Importing and rescanning; this can take a while.")
                              : tr("Importing..."));
    Iv5Rpc::CallLongAsync(this, "z_importiv5seed",
        QStringList() << strHex << QString::number(m_importCount->value())
                      << (fRescan ? "true" : "false"),
        [this, unlock, fRescan](const Iv5Rpc::CallReply& r) {
            setBusy(false);
            if (!r.fOk)
            {
                m_status->setText(tr("z_importiv5seed refused: %1").arg(r.error));
                return;
            }
            wipe();
            QString strNotes;
            Iv5Rpc::ReadField(r.result, "notes", strNotes);
            m_status->setText(fRescan
                ? tr("Imported and rescanned; the wallet now records %1 note(s).").arg(strNotes)
                : tr("Imported. Run a rescan (z_rescaniv5) before trusting the balance."));
            refreshStatus();
        });
}

void Iv5SeedDialog::refreshViewingKeys()
{
    Iv5Rpc::CallAsync(this, "z_listiv5viewingkeys", QStringList(),
        [this](const Iv5Rpc::CallReply& r) {
            int nKeys = 0;
            if (r.fOk)
                nKeys = QJsonDocument::fromJson(r.result.toUtf8()).array().size();
            qint64 nWatch = 0;
            int unit = BitcoinUnits::BTC;
            if (m_model != 0)
            {
                nWatch = m_model->getCachedPrivateWatchOnlyBalance();
                if (m_model->getOptionsModel() != 0)
                    unit = m_model->getOptionsModel()->getDisplayUnit();
            }
            m_vkSummary->setText(tr("Imported viewing keys: %1. Received through them (watch-only, "
                                    "not spendable, spends not visible): %2")
                                     .arg(nKeys)
                                     .arg(BitcoinUnits::formatWithUnit(unit, nWatch)));
        });
}

void Iv5SeedDialog::exportViewingKey()
{
    if (!requireEncrypted(tr("Export viewing key")))
        return;
    if (QMessageBox::warning(this, tr("Export IV5 viewing key"),
            tr("Anyone holding this viewing key can see every payment to the covered "
               "addresses and its amount, now and in the future. There is no way to revoke "
               "it except moving to new addresses.\n\n"
               "It cannot spend, and it does not show spends or change. It does show "
               "notes prepared for NullSend rounds.\n\n"
               "Show it?"),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(m_model->requestUnlock());
    if (!ctx.isValid())
    {
        m_status->setText(tr("The wallet stayed locked; no viewing key was exported."));
        return;
    }
    const QString strAddress = m_vkAddress->text().trimmed();
    QStringList params;
    params << (strAddress.isEmpty() ? QString("all") : strAddress);
    std::shared_ptr<WalletModel::UnlockContext> unlock =
        std::make_shared<WalletModel::UnlockContext>(ctx);
    setBusy(true);
    Iv5Rpc::RunLongAsync(this, [params]() {
        std::shared_ptr<SecretReply> out = std::make_shared<SecretReply>();
        QString strReply;
        out->fOk = Iv5Rpc::Call("z_exportiv5viewingkey", params, strReply, out->error);
        if (out->fOk)
        {
            Iv5Rpc::ReadField(strReply, "viewingkey", out->secret);
            out->extra = QString::number(QJsonDocument::fromJson(strReply.toUtf8())
                                             .object().value("addresses").toArray().size());
        }
        Iv5Rpc::WipeString(strReply);
        return out;
    }, [this, unlock](std::shared_ptr<SecretReply> r) {
        setBusy(false);
        if (!r->fOk)
        {
            m_status->setText(tr("z_exportiv5viewingkey refused: %1").arg(r->error));
            return;
        }
        if (r->secret.isEmpty())
        {
            m_status->setText(tr("The node returned no viewing key."));
            return;
        }
        m_vkExported->setPlainText(r->secret);
        Iv5Rpc::WipeString(r->secret);
        m_vkCopy->setEnabled(true);
        m_status->setText(tr("Viewing key for %1 address(es). Addresses issued later are not "
                             "covered.").arg(r->extra));
    });
}

void Iv5SeedDialog::copyViewingKey()
{
    if (m_vkExported->toPlainText().isEmpty())
        return;
    GUIUtil::setClipboardSecret(m_vkExported->toPlainText());
    m_status->setText(tr("Copied. The clipboard clears itself in a minute; other "
                         "applications can read it until then."));
}

void Iv5SeedDialog::importViewingKey()
{
    const QString strKey = m_vkImport->text().trimmed();
    if (strKey.isEmpty())
    {
        m_status->setText(tr("Paste an IV5 viewing key first."));
        return;
    }
    const bool fRescan = m_vkRescan->isChecked();
    setBusy(true);
    m_status->setText(fRescan ? tr("Importing the viewing key and rescanning; this can take "
                                   "a while.")
                              : tr("Importing the viewing key..."));
    Iv5Rpc::CallLongAsync(this, "z_importiv5viewingkey",
        QStringList() << strKey << (fRescan ? "true" : "false")
                      << QString::number(m_vkStartHeight->value()),
        [this, fRescan](const Iv5Rpc::CallReply& r) {
            setBusy(false);
            if (!r.fOk)
            {
                m_status->setText(tr("z_importiv5viewingkey refused: %1").arg(r.error));
                return;
            }
            m_vkImport->clear();
            QString strNotes, strReceived;
            Iv5Rpc::ReadField(r.result, "watch_notes", strNotes);
            Iv5Rpc::ReadField(r.result, "received", strReceived);
            m_status->setText(fRescan
                ? tr("Viewing key imported and rescanned: %1 watch-only note(s), %2 INN "
                     "received. Watch-only notes are never spendable.").arg(strNotes, strReceived)
                : tr("Viewing key imported. Nothing is shown until a rescan covers the blocks."));
            refreshViewingKeys();
        });
}
