#include "managenamespage.h"
#include "ui_managenamespage.h"

#include "walletmodel.h"
#include "nametablemodel.h"
#include "csvmodelwriter.h"
#include "guiutil.h"
#include "base58.h"
#include "main.h"
#include "wallet.h"
#include "namecoin.h"
#include "guiconstants.h"
#include "ui_interface.h"
#include "iv5rpcbridge.h"

#include <memory>

#include <boost/filesystem.hpp>

#include <QSortFilterProxyModel>
#include <QMessageBox>
#include <QMenu>
#include <QScrollBar>
#include <QFileDialog>
#include <QTimer>
#include <QPointer>
#include <QClipboard>
#include <QPushButton>
#include <QInputDialog>
#include <QRegularExpression>
#include <QLabel>
#include <QSet>

//
// NameFilterProxyModel
//

NameFilterProxyModel::NameFilterProxyModel(QObject *parent /* = 0*/)
    : QSortFilterProxyModel(parent)
{
}

void NameFilterProxyModel::setNameSearch(const QString &search)
{
    nameSearch = search;
    invalidateFilter();
}

void NameFilterProxyModel::setValueSearch(const QString &search)
{
    valueSearch = search;
    invalidateFilter();
}

void NameFilterProxyModel::setAddressSearch(const QString &search)
{
    addressSearch = search;
    invalidateFilter();
}

bool NameFilterProxyModel::filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const
{
    QModelIndex index = sourceModel()->index(sourceRow, 0, sourceParent);

    QString name = index.sibling(index.row(), NameTableModel::Name).data(Qt::EditRole).toString();
    QString value = index.sibling(index.row(), NameTableModel::Value).data(Qt::EditRole).toString();
    QString address = index.sibling(index.row(), NameTableModel::Address).data(Qt::EditRole).toString();

    Qt::CaseSensitivity case_sens = filterCaseSensitivity();
    return name.contains(nameSearch, case_sens)
        && value.contains(valueSearch, case_sens)
        && address.startsWith(addressSearch, Qt::CaseSensitive);   // Address is always case-sensitive
}

bool NameFilterProxyModel::lessThan(const QModelIndex &left, const QModelIndex &right) const
{
    NameTableEntry *rec1 = static_cast<NameTableEntry*>(left.internalPointer());
    NameTableEntry *rec2 = static_cast<NameTableEntry*>(right.internalPointer());

    switch (left.column())
    {
    case NameTableModel::Name:
        return QString::localeAwareCompare(rec1->name, rec2->name) < 0;
    case NameTableModel::Value:
        return QString::localeAwareCompare(rec1->value, rec2->value) < 0;
    case NameTableModel::Address:
        return QString::localeAwareCompare(rec1->address, rec2->address) < 0;
    case NameTableModel::ExpiresIn:
        return rec1->nExpiresAt < rec2->nExpiresAt;
    }

    // should never reach here
    return QString::localeAwareCompare(rec1->name, rec2->name) < 0;
}

//
// ManageNamesPage
//

const static int COLUMN_WIDTH_NAME = 300,
                 COLUMN_WIDTH_ADDRESS = 256,
                 COLUMN_WIDTH_EXPIRES_IN = 100;

ManageNamesPage::ManageNamesPage(QWidget *parent) :
    QDialog(parent),
    ui(new Ui::ManageNamesPage),
    model(0),
    walletModel(0),
    proxyModel(0)
{
    ui->setupUi(this);

    ui->tableWidget->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    ui->tableWidget->setSortingEnabled(true);

    timer = new QTimer(this);
    QTimer::singleShot(1000, this, SLOT(updateNames()));
    QTimer::singleShot(5000, this, SLOT(updateNames()));
    QTimer::singleShot(10000, this, SLOT(updateNames()));
    QTimer::singleShot(30000, this, SLOT(updateNames())); // try to load the name list ASAP for the user
	QTimer::singleShot(60000, this, SLOT(updateNames()));

    // Context menu actions
    QAction *copyNameAction = new QAction(tr("Copy &Name"), this);
    QAction *copyValueAction = new QAction(tr("Copy &Value"), this);
    QAction *copyAddressAction = new QAction(tr("Copy &Address"), this);
    QAction *copyAllAction = new QAction(tr("Copy all to edit boxes"), this);
    QAction *saveValueAsBinaryAction = new QAction(tr("Save value as binary file"), this);

    // Build context menu
    contextMenu = new QMenu();
    contextMenu->addAction(copyNameAction);
    contextMenu->addAction(copyValueAction);
    contextMenu->addAction(copyAddressAction);
    contextMenu->addAction(copyAllAction);
    contextMenu->addAction(saveValueAsBinaryAction);

    // Connect signals for context menu actions
    connect(copyNameAction, SIGNAL(triggered()), this, SLOT(onCopyNameAction()));
    connect(copyValueAction, SIGNAL(triggered()), this, SLOT(onCopyValueAction()));
    connect(copyAddressAction, SIGNAL(triggered()), this, SLOT(onCopyAddressAction()));
    connect(copyAllAction, SIGNAL(triggered()), this, SLOT(onCopyAllAction()));
    connect(saveValueAsBinaryAction, SIGNAL(triggered()), this, SLOT(onSaveValueAsBinaryAction()));
    connect(ui->refreshButton, SIGNAL(pressed()), this, SLOT( updateNames()));

    connect(ui->tableView, SIGNAL(customContextMenuRequested(QPoint)), this, SLOT(contextualMenu(QPoint)));
    ui->tableView->setEditTriggers(QAbstractItemView::NoEditTriggers);

    // IDNS rendezvous: a name whose value is a rendezvous descriptor resolves to an onion
    // service; the page builds and reads back such values.
    if (ui->importValueButton && ui->importValueButton->parentWidget())
    {
        QLayout* valueRow = ui->importValueButton->parentWidget()->layout();
        if (valueRow)
        {
            QPushButton* rvBuild = new QPushButton(tr("Tor rendezvous..."), this);
            rvBuild->setToolTip(tr("Build a rendezvous descriptor value from a v3 "
                                   "onion hostname and port"));
            valueRow->addWidget(rvBuild);
            connect(rvBuild, SIGNAL(clicked()), this, SLOT(onBuildRendezvousValue()));

            QPushButton* svBuild = new QPushButton(tr("Onion + IPFS..."), this);
            svBuild->setToolTip(tr("Build an idnsrv2 value: onion service, IPFS CID and service key"));
            valueRow->addWidget(svBuild);
            connect(svBuild, SIGNAL(clicked()), this, SLOT(onBuildServiceValue()));

            QPushButton* seal = new QPushButton(tr("Seal value..."), this);
            seal->setToolTip(tr("Encrypt the value under the name, or to chosen Nyx recipients"));
            valueRow->addWidget(seal);
            connect(seal, SIGNAL(clicked()), this, SLOT(onSealValue()));

            QPushButton* rvShow = new QPushButton(tr("Resolve selected"), this);
            rvShow->setToolTip(tr("Read the selected name, opening a sealed value when this "
                                  "wallet can"));
            valueRow->addWidget(rvShow);
            connect(rvShow, SIGNAL(clicked()), this, SLOT(onClassifySelectedName()));
        }
    }

    // connect(ui->tableWidget, SIGNAL(customContextMenuRequested(QPoint)), this, SLOT(contextualMenu(QPoint)));
    // ui->tableWidget->setEditTriggers(QAbstractItemView::NoEditTriggers);

    // Commit/reveal registration from the 5.2.0.5 fork.
    ui->txTypeSelector->addItem("name_commit");
    ui->txTypeSelector->addItem("name_reveal");

    nameNoticeLabel = new QLabel(this);
    nameNoticeLabel->setStyleSheet("QLabel { color: #CC0000; }");
    nameNoticeLabel->setWordWrap(true);
    nameNoticeLabel->setVisible(false);
    commitStatusLabel = new QLabel(this);
    commitStatusLabel->setWordWrap(true);
    commitStatusLabel->setVisible(false);
    const int nRow = ui->gridLayout_3->rowCount();
    ui->gridLayout_3->addWidget(nameNoticeLabel, nRow, 0);
    ui->gridLayout_3->addWidget(commitStatusLabel, nRow + 1, 0);
    connect(ui->registerName, SIGNAL(textChanged(QString)), this, SLOT(onRegisterNameEdited(QString)));

    // Reset gui sizes and visibility (for name new)
    ui->registerAddress->setEnabled(true);

    ui->tableWidget->setEnabled(true);

    // Catch focus changes to make the appropriate button the default one (Submit or Configure)
    ui->registerName->installEventFilter(this);
    ui->registerValue->installEventFilter(this);
    ui->txTypeSelector->installEventFilter(this);
    ui->submitNameButton->installEventFilter(this);
    ui->tableView->installEventFilter(this);
    ui->nameFilter->installEventFilter(this);
    ui->valueFilter->installEventFilter(this);
    ui->addressFilter->installEventFilter(this);

    ui->registerName->setMaxLength(MAX_NAME_LENGTH);

    ui->nameFilter->setMaxLength(MAX_NAME_LENGTH);
    ui->valueFilter->setMaxLength(GUI_MAX_VALUE_LENGTH);
    GUIUtil::setupAddressWidget(ui->addressFilter, this);

#if QT_VERSION >= 0x040700
    /* Do not move this to the XML file, Qt before 4.7 will choke on it */
    ui->nameFilter->setPlaceholderText(tr("Name filter"));
    ui->valueFilter->setPlaceholderText(tr("Value filter"));
    ui->addressFilter->setPlaceholderText(tr("Address filter"));
#endif

    ui->nameFilter->setFixedWidth(COLUMN_WIDTH_NAME);
    ui->addressFilter->setFixedWidth(COLUMN_WIDTH_ADDRESS);
    ui->horizontalSpacer_ExpiresIn->changeSize(
        COLUMN_WIDTH_EXPIRES_IN + ui->tableView->verticalScrollBar()->sizeHint().width()

#ifdef Q_OS_MAC
        // Not sure if this is needed, but other Mac code adds 2 pixels to scroll bar width;
        // see transactionview.cpp, search for verticalScrollBar()->sizeHint()
        + 2
#endif

        ,
        ui->horizontalSpacer_ExpiresIn->sizeHint().height(),
        QSizePolicy::Fixed);

}

ManageNamesPage::~ManageNamesPage()
{
    delete ui;
}

class SortedWidgetItem : public QTableWidgetItem
{
public:
    bool operator <( const QTableWidgetItem& other ) const
    {
        return (data(Qt::UserRole).toString() < other.data(Qt::UserRole).toString());
    }
};


void ManageNamesPage::updateNames()
{
    updateCommitState();
    ui->countLabel->setText("Waiting for sync...");
    if (IsInitialBlockDownload()) return;

    ui->tableWidget->setSortingEnabled(false);
    ui->tableWidget->setUpdatesEnabled(false);
    ui->tableWidget->clearContents();
    ui->tableWidget->setRowCount(0);

    QString nname;
    QString nvalue;
    int nexpire = 0;

    vector<unsigned char> vchNameUniq;
    int nMax = 500;
    NameTxInfo nti;
    vector<pair<vector<unsigned char>, pair<CNameIndex,int> > > nameScan;

    // A fresh datadir has no name index until the first name tx connects.
    bool fScanned = false;
    if (boost::filesystem::exists(GetDataDir() / "innovanamesindex.dat"))
    {
        try {
            CNameDB dbName("r");
            fScanned = dbName.ScanNames(vchNameUniq, nMax, nameScan);
        } catch (const std::exception&) {}
    }
    if (!fScanned)
    {
        ui->tableWidget->setUpdatesEnabled(true);
        ui->tableWidget->setSortingEnabled(true);
        ui->countLabel->setText(tr("No names"));
        return;
    }

    pair<vector<unsigned char>, pair<CNameIndex,int> > pairScan;

    ui->countLabel->setText("Loaded Name DB...");
    BOOST_FOREACH(pairScan, nameScan)
    {

        bool bFound = false;
        int nodeRow = 0;
        for(int i=0; i < ui->tableWidget->rowCount(); i++)
        {
            if(ui->tableWidget->item(i, 0)->text() == QString::fromStdString(stringFromVch(pairScan.first)))
            {
                bFound = true;
                nodeRow = i;
                break;
            }
        }

        if(nodeRow == 0 && !bFound)
        {
            ui->tableWidget->insertRow(ui->tableWidget->rowCount());
            nodeRow = ui->tableWidget->rowCount()-1;
        }

        CNameIndex txName = pairScan.second.first;
        int nExpiresAt    = pairScan.second.second;
        // bool someMine = false;
        // string addy = "innova";

        vector<unsigned char> vchValue = txName.vchValue;
        string value = stringFromVch(vchValue);

        nname = QString::fromStdString(stringFromVch(pairScan.first));
        nvalue =  QString::fromStdString(stringFromVch(vchValue));
        nexpire = nExpiresAt;

        QTableWidgetItem *nameItem = new QTableWidgetItem();
        nameItem->setData(Qt::DisplayRole, nname);
        SortedWidgetItem *expireItem = new SortedWidgetItem();
        expireItem->setData(Qt::DisplayRole, QString("%2").arg(nexpire));
        QTableWidgetItem *valueItem = new QTableWidgetItem();
        valueItem->setData(Qt::DisplayRole, nvalue);

        ui->tableWidget->setItem(nodeRow, 0, nameItem);
        ui->tableWidget->setItem(nodeRow, 1, expireItem);
        ui->tableWidget->setItem(nodeRow, 2, valueItem);
        // ui->countLabel->setText(QString("%1 names registered in total").arg(nameScan.size()));
    }
    ui->countLabel->setText(QString("%1 names registered in total").arg(nameScan.size()));
    ui->tableWidget->setSortingEnabled(true);
    ui->tableWidget->setUpdatesEnabled(true);
}

void ManageNamesPage::setModel(WalletModel *walletModel)
{
    this->walletModel = walletModel;
    model = walletModel->getNameTableModel();

    proxyModel = new NameFilterProxyModel(this);
    proxyModel->setSourceModel(model);
    proxyModel->setDynamicSortFilter(true);
    proxyModel->setSortCaseSensitivity(Qt::CaseInsensitive);
    proxyModel->setFilterCaseSensitivity(Qt::CaseInsensitive);

    ui->tableView->setModel(proxyModel);
    ui->tableView->sortByColumn(0, Qt::AscendingOrder);

    ui->tableView->horizontalHeader()->setHighlightSections(false);

    // Set column widths
    ui->tableView->horizontalHeader()->resizeSection(
            NameTableModel::Name, COLUMN_WIDTH_NAME);
    ui->tableView->horizontalHeader()->setSectionResizeMode(
            NameTableModel::Value, QHeaderView::Stretch);
    ui->tableView->horizontalHeader()->resizeSection(
            NameTableModel::Address, COLUMN_WIDTH_ADDRESS);
    ui->tableView->horizontalHeader()->resizeSection(
            NameTableModel::ExpiresIn, COLUMN_WIDTH_EXPIRES_IN);

    connect(ui->tableView->selectionModel(), SIGNAL(selectionChanged(QItemSelection,QItemSelection)),
            this, SLOT(selectionChanged()));

    connect(ui->nameFilter, SIGNAL(textChanged(QString)), this, SLOT(changedNameFilter(QString)));
    connect(ui->valueFilter, SIGNAL(textChanged(QString)), this, SLOT(changedValueFilter(QString)));
    connect(ui->addressFilter, SIGNAL(textChanged(QString)), this, SLOT(changedAddressFilter(QString)));

    selectionChanged();
}

void ManageNamesPage::changedNameFilter(const QString &filter)
{
    if (!proxyModel)
        return;
    proxyModel->setNameSearch(filter);
}

void ManageNamesPage::changedValueFilter(const QString &filter)
{
    if (!proxyModel)
        return;
    proxyModel->setValueSearch(filter);
}

void ManageNamesPage::changedAddressFilter(const QString &filter)
{
    if (!proxyModel)
        return;
    proxyModel->setAddressSearch(filter);
}

// Latin-lookalike letters from other scripts, for whole-script confusables.
static bool IsLatinLookalike(uint c)
{
    static const uint vLookalike[] = {
        // Cyrillic
        0x0430, 0x0432, 0x0435, 0x043A, 0x043C, 0x043D, 0x043E, 0x0440, 0x0441, 0x0442,
        0x0443, 0x0445, 0x0455, 0x0456, 0x0458, 0x04BB, 0x04CF, 0x0501, 0x051B, 0x051D,
        0x0410, 0x0412, 0x0415, 0x041A, 0x041C, 0x041D, 0x041E, 0x0420, 0x0421, 0x0422,
        0x0425, 0x0405, 0x0406, 0x0408,
        // Greek
        0x03B1, 0x03B9, 0x03BA, 0x03BD, 0x03BF, 0x03C1, 0x03C4, 0x03C5, 0x03C7, 0x0391,
        0x0392, 0x0395, 0x0396, 0x0397, 0x0399, 0x039A, 0x039C, 0x039D, 0x039F, 0x03A1,
        0x03A4, 0x03A5, 0x03A7,
    };
    for (uint v : vLookalike)
        if (v == c)
            return true;
    return false;
}

QString ManageNamesPage::NameSyntaxProblem(const QString &name)
{
    if (name.isEmpty())
        return tr("Enter a name.");
    if ((unsigned int)name.toUtf8().size() > MAX_NAME_LENGTH)
        return tr("The name is longer than %1 bytes.").arg(MAX_NAME_LENGTH);
    if (name != name.normalized(QString::NormalizationForm_C))
        return tr("The name is not in Unicode normal form C.");

    QSet<int> setScripts;
    bool fAllLookalike = true;
    int nLetters = 0;
    for (uint c : name.toUcs4())
    {
        switch (QChar::category(c))
        {
        case QChar::Separator_Space:
        case QChar::Separator_Line:
        case QChar::Separator_Paragraph:
            return tr("The name contains whitespace.");
        case QChar::Other_Control:
        case QChar::Other_Format:
        case QChar::Other_Surrogate:
        case QChar::Other_PrivateUse:
        case QChar::Other_NotAssigned:
            return tr("The name contains control, invisible or unassigned characters.");
        default:
            break;
        }
        const QChar::Script script = QChar::script(c);
        if (script == QChar::Script_Common || script == QChar::Script_Inherited)
            continue;
        setScripts.insert(script);
        if (QChar::isLetter(c))
        {
            ++nLetters;
            if (!IsLatinLookalike(c))
                fAllLookalike = false;
        }
    }
    if (setScripts.size() > 1)
        return tr("The name mixes letters from more than one script.");
    if (nLetters > 0 && fAllLookalike && !setScripts.contains(QChar::Script_Latin))
        return tr("Every letter of the name looks like a Latin letter; it would be confused "
                  "with a Latin name.");
    return QString();
}

void ManageNamesPage::onRegisterNameEdited(const QString &name)
{
    const QString strProblem = name.isEmpty() ? QString() : NameSyntaxProblem(name);
    nameNoticeLabel->setText(strProblem);
    nameNoticeLabel->setVisible(!strProblem.isEmpty());
    ui->registerName->setValid(strProblem.isEmpty());
}

void ManageNamesPage::updateCommitState()
{
    const QString txType = ui->txTypeSelector->currentText();
    if (txType != "name_commit" && txType != "name_reveal")
    {
        commitStatusLabel->setVisible(false);
        ui->submitNameButton->setEnabled(true);
        return;
    }
    const int nFork = GetForkHeightIDNSCommit();
    const int nNext = nBestHeight + 1;
    QString text;
    bool fActive = false;
    if (nFork == PRIVACY_VNEXT_HEIGHT_UNSET)
        text = tr("Commit/reveal registration is not scheduled on this network.");
    else if (!IsIDNSCommitActive(nNext))
        text = tr("Commit/reveal registration activates at block %1 (current %2).")
                   .arg(nFork).arg(nBestHeight);
    else
    {
        fActive = true;
        text = tr("Commit/reveal registration is active since block %1. A reveal needs its "
                  "commit %2 to %3 blocks deep.")
                   .arg(nFork).arg(GetNameCommitMinDepth()).arg(GetNameCommitWindow());
    }
    commitStatusLabel->setText(text);
    commitStatusLabel->setVisible(true);
    ui->submitNameButton->setEnabled(fActive);
}

void ManageNamesPage::on_submitNameButton_clicked()
{
    if (!walletModel)
        return;

    QString name = ui->registerName->text();
    vector<unsigned char> vchValue;  // byte-by-byte value, as is
    QString displayValue;            // for displaying value as unicode string

    if (ui->registerValue->isEnabled())
    {
        displayValue = ui->registerValue->toPlainText();
        string strValue = displayValue.toStdString();
        vchValue.assign(strValue.begin(), strValue.end());
    }
    else
    {
        vchValue = importedAsBinaryFile;
        displayValue = QString::fromStdString(stringFromVch(vchValue));
    }

    int days = ui->registerDays->text().toInt();
    QString txType = ui->txTypeSelector->currentText();
    QString newAddress = ui->registerAddress->text();
    QString address = ui->registerAddress->text();
    if (txType == "name_update")
        newAddress = ui->registerAddress->text();
    if (txType == "name_new")
        address = ui->registerAddress->text();

    if (name == "")
    {
        QMessageBox::critical(this, tr("Name is empty"), tr("Enter name please"));
        return;
    }

    if (txType == "name_new" || txType == "name_commit" || txType == "name_reveal")
    {
        const QString strProblem = NameSyntaxProblem(name);
        if (!strProblem.isEmpty())
        {
            QMessageBox::critical(this, tr("Invalid name"), strProblem);
            return;
        }
    }

    if (txType == "name_commit" || txType == "name_reveal")
    {
        updateCommitState();
        if (!IsIDNSCommitActive(nBestHeight + 1))
            return;
        if (txType == "name_reveal" && (vchValue.empty() || days < 1 || days > MAX_RENTAL_DAYS))
        {
            QMessageBox::critical(this, tr("Name reveal"),
                tr("Enter a value and a term of 1 to %1 days.").arg(MAX_RENTAL_DAYS));
            return;
        }
        const std::string strName = name.toStdString();
        const int64_t nPremium = GetNamePremium(std::vector<unsigned char>(strName.begin(), strName.end()));
        const QString question = txType == "name_commit"
            ? tr("Commit to %1 without revealing it? The name is owned by a key derived from your "
                 "IV5 shielded seed and funded from a fresh isolated output. Reveal it with "
                 "name_reveal after %2 blocks.").arg(name).arg(GetNameCommitMinDepth())
            : tr("Reveal and register %1 for %2 days?%3").arg(name).arg(days)
                  .arg(nPremium ? tr(" Short name premium: %1 INN.").arg(nPremium / (double)COIN, 0, 'f', 0) : QString());
        if (QMessageBox::Yes != QMessageBox::question(this, tr("Confirm"), question,
                                                      QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel))
            return;
        WalletModel::UnlockContext ctx(walletModel->requestUnlock());
        if (!ctx.isValid())
            return;
        QStringList params;
        params << name;
        if (txType == "name_reveal")
            params << QString::fromStdString(stringFromVch(vchValue)) << QString::number(days);
        std::shared_ptr<WalletModel::UnlockContext> unlock =
            std::make_shared<WalletModel::UnlockContext>(ctx);
        QPointer<QWidget> button = qobject_cast<QWidget*>(sender());
        if (button)
            button->setEnabled(false);
        Iv5Rpc::RunAsyncOn(Iv5Rpc::ProvePool(), this, [txType, params]() {
            Iv5Rpc::CallReply r;
            r.fOk = Iv5Rpc::Call(txType, params, r.result, r.error);
            return r;
        }, [this, txType, unlock, button](const Iv5Rpc::CallReply& r) {
            if (button)
                button->setEnabled(true);
            if (!r.fOk)
                QMessageBox::warning(this, tr("Name operation failed"), r.error);
            else
                QMessageBox::information(this, txType, r.result);
        });
        return;
    }

    if (vchValue.empty() && (txType == "name_new" || txType == "name_update"))
    {
        QMessageBox::critical(this, tr("Value is empty"), tr("Enter value please"));
        return;
    }

    if (days > MAX_RENTAL_DAYS || (txType == "name_new" && days < 1) || days < 0)
    {
        QMessageBox::critical(this, tr("Rental term out of range"),
            tr("Rental days must be between %1 and %2.")
                .arg(txType == "name_new" ? 1 : 0).arg(MAX_RENTAL_DAYS));
        return;
    }

    if (name != name.simplified() || name.contains(" "))
    {
        if (QMessageBox::Yes != QMessageBox::warning(this, tr("Name registration warning"),
              tr("The name you entered contains whitespace characters. Are you sure you want to use this name?"),
              QMessageBox::Yes | QMessageBox::Cancel,
              QMessageBox::Cancel))
        {
            return;
        }
    }

    int64_t txFee = MIN_TX_FEE;
    {
        string strName = name.toStdString();
        vector<unsigned char> vchName(strName.begin(), strName.end());

        if (txType == "name_new")
            txFee = GetNameOpFee(pindexBest, days, OP_NAME_NEW, vchName, vchValue);
        else if (txType == "name_update")
            txFee = GetNameOpFee(pindexBest, days, OP_NAME_UPDATE, vchName, vchValue);
    }

    if (QMessageBox::Yes != QMessageBox::question(this, tr("Confirm name registration"),
          tr("This will issue a %1. TX Fee is AT LEAST %2 INN.").arg(txType).arg(txFee / (float)COIN, 0, 'f', 2),
          QMessageBox::Yes | QMessageBox::Cancel,
          QMessageBox::Cancel))
    {
        return;
    }

    WalletModel::UnlockContext ctx(walletModel->requestUnlock());
    if (!ctx.isValid())
        return;

    QString err_msg;

    try
    {
        NameTxReturn res;
        int nHeight = 0;
        ChangeType status = CT_UPDATED;
        if (txType == "name_new")
        {
            nHeight = NameTableEntry::NAME_NEW;
            status = CT_NEW;
            res = walletModel->nameNew(name, vchValue, days, address);
        }
        else if (txType == "name_update")
        {
            nHeight = NameTableEntry::NAME_UPDATE;
            status = CT_UPDATED;
            res = walletModel->nameUpdate(name, vchValue, days, newAddress);
        }
        else if (txType == "name_delete")
        {
            nHeight = NameTableEntry::NAME_DELETE;
            status = CT_UPDATED; //we still want to display this name until it is deleted
            res = walletModel->nameDelete(name);
        }

        importedAsBinaryFile.clear();
        importedAsTextFile.clear();

        if (res.ok)
        {
            ui->registerName->setText("");
            ui->registerValue->setEnabled(true);
            ui->registerValue->setPlainText("");
            ui->submitNameButton->setDefault(true);

            // The wallet notification may already have added the row; updateEntry accepts that.
            int newRowIndex = -1;
            model->updateEntry(name, displayValue, QString::fromStdString(res.address), nHeight, status, &newRowIndex);
            if (newRowIndex >= 0)
                ui->tableView->selectRow(newRowIndex);
            ui->tableView->setFocus();
            return;
        }

        err_msg = QString::fromStdString(res.err_msg);
    }
    catch (std::exception& e)
    {
        err_msg = e.what();
    }

    if (err_msg == "ABORTED")
        return;

    QMessageBox::warning(this, tr("Name registration failed"), err_msg);
}

bool ManageNamesPage::eventFilter(QObject *object, QEvent *event)
{
    if (event->type() == QEvent::FocusIn)
    {
        if (object == ui->registerName || object == ui->submitNameButton)
        {
            ui->submitNameButton->setDefault(true);
        }
        else if (object == ui->tableView)
        {
            ui->submitNameButton->setDefault(false);
        }
    }
    return QDialog::eventFilter(object, event);
}

void ManageNamesPage::selectionChanged()
{
    // Set button states based on selected tab and selection
//    QTableView *table = ui->tableView;
//    if(!table->selectionModel())
//        return;
}

void ManageNamesPage::contextualMenu(const QPoint &point)
{
    QModelIndex index = ui->tableView->indexAt(point);
    if (index.isValid())
        contextMenu->exec(QCursor::pos());
}

void ManageNamesPage::onCopyNameAction()
{
    GUIUtil::copyEntryData(ui->tableView, NameTableModel::Name);
}

void ManageNamesPage::onCopyValueAction()
{
    GUIUtil::copyEntryData(ui->tableView, NameTableModel::Value);
}

void ManageNamesPage::onCopyAddressAction()
{
    GUIUtil::copyEntryData(ui->tableView, NameTableModel::Address);
}

void ManageNamesPage::on_copyNameButton_clicked()
{
    QItemSelectionModel* selectionModel = ui->tableWidget->selectionModel();
    QModelIndexList selected = selectionModel->selectedRows();
    if(selected.count() == 0)
        return;

    QModelIndex index = selected.at(0);
    int r = index.row();
    std::string sNameSel = ui->tableWidget->item(r, 0)->text().toStdString(); //Name Col is 0

    QApplication::clipboard()->setText(QString::fromStdString(sNameSel));
}

void ManageNamesPage::on_copyValueButton_clicked()
{
    QItemSelectionModel* selectionModel = ui->tableWidget->selectionModel();
    QModelIndexList selected = selectionModel->selectedRows();
    if(selected.count() == 0)
        return;

    QModelIndex index = selected.at(0);
    int r = index.row();
    std::string sValueSel = ui->tableWidget->item(r, 2)->text().toStdString(); //Value Col is 2

    QApplication::clipboard()->setText(QString::fromStdString(sValueSel));
}

void ManageNamesPage::onCopyAllAction()
{
    if(!ui->tableView || !ui->tableView->selectionModel())
        return;

    QModelIndexList selection;

    selection = ui->tableView->selectionModel()->selectedRows(NameTableModel::Name);
    if (!selection.isEmpty())
        ui->registerName->setText(selection.at(0).data(Qt::EditRole).toString());

    selection = ui->tableView->selectionModel()->selectedRows(NameTableModel::Value);
    if (!selection.isEmpty())
        ui->registerValue->setPlainText(selection.at(0).data(Qt::EditRole).toString());

    selection = ui->tableView->selectionModel()->selectedRows(NameTableModel::Address);
    if (!selection.isEmpty())
        ui->registerAddress->setText(selection.at(0).data(Qt::EditRole).toString());
}

void ManageNamesPage::onSaveValueAsBinaryAction()
{
    if(!ui->tableView || !ui->tableView->selectionModel())
        return;

// get name and value
    QModelIndexList selection;
    selection = ui->tableView->selectionModel()->selectedRows(NameTableModel::Name);
    if (selection.isEmpty())
        return;

    vector<unsigned char> vchName;
    {
        QString tmpName1 = selection.at(0).data(Qt::EditRole).toString();
        string tmpName2 = tmpName1.toStdString();
        vchName.assign(tmpName2.begin(), tmpName2.end());
    }

    vector<unsigned char> vchValue;
    GetNameValue(vchName, vchValue, true);


// select file and save value
    QString fileName = QFileDialog::getSaveFileName(this, tr("Export File"), QDir::homePath(), tr("Files (*)"));
    QFile file(fileName);

    if (!file.open(QIODevice::WriteOnly))
        return;

    QDataStream in(&file);
    BOOST_FOREACH(const unsigned char& uch, vchValue)
        in << uch;
    file.close();
}

void ManageNamesPage::exportClicked()
{
    // CSV is currently the only supported format
    QString filename = GUIUtil::getSaveFileName(
            this,
            tr("Export Registered Names Data"), QString(),
            tr("Comma separated file (*.csv)"));

    if (filename.isNull())
        return;

    CSVModelWriter writer(filename);
    writer.setModel(proxyModel);
    // name, column, role
    writer.addColumn("Name", NameTableModel::Name, Qt::EditRole);
    writer.addColumn("Value", NameTableModel::Value, Qt::EditRole);
    writer.addColumn("Address", NameTableModel::Address, Qt::EditRole);
    writer.addColumn("Expires In", NameTableModel::ExpiresIn, Qt::EditRole);

    if(!writer.write())
    {
        QMessageBox::critical(this, tr("Error exporting"), tr("Could not write to file %1.").arg(filename),
                              QMessageBox::Abort, QMessageBox::Abort);
    }
}

void ManageNamesPage::on_txTypeSelector_currentTextChanged(const QString &txType)
{
    updateCommitState();
    if (txType == "name_new")
    {
        ui->registerDays->setEnabled(true);
        ui->registerAddress->setEnabled(true);
        ui->registerValue->setEnabled(true);
    }
    else if (txType == "name_update")
    {
        ui->registerDays->setEnabled(true);
        ui->registerAddress->setEnabled(true);
        ui->registerValue->setEnabled(true);
    }
    else if (txType == "name_delete")
    {
        ui->registerDays->setDisabled(true);
        ui->registerAddress->setDisabled(true);
        ui->registerValue->setDisabled(true);
    }
    else if (txType == "name_commit")
    {
        ui->registerDays->setDisabled(true);
        ui->registerAddress->setDisabled(true);
        ui->registerValue->setDisabled(true);
    }
    else if (txType == "name_reveal")
    {
        ui->registerDays->setEnabled(true);
        ui->registerAddress->setDisabled(true);
        ui->registerValue->setEnabled(true);
    }
    return;
}

void ManageNamesPage::on_importValueButton_clicked()
{
    if (ui->registerValue->isEnabled() == false)
    {
        ui->registerValue->setEnabled(true);
        ui->registerValue->setPlainText(importedAsTextFile);
        return;
    }


    QString fileName = QFileDialog::getOpenFileName(this, tr("Import File"), QDir::homePath(), tr("Files (*)"));

    QFile file(fileName);
    if (!file.open(QIODevice::ReadOnly)) return;
    QByteArray blob = file.readAll();
    file.close();

    if (blob.size() > MAX_VALUE_LENGTH)
    {
        QMessageBox::critical(this, tr("Value too large!"), tr("Value is larger than maximum size: %1 bytes > %2 bytes").arg(importedAsBinaryFile.size()).arg(MAX_VALUE_LENGTH));
        return;
    }

    // save textual and binary representation
    importedAsBinaryFile.clear();
    importedAsBinaryFile.reserve(blob.size());
    for (int i = 0; i < blob.size(); ++i)
        importedAsBinaryFile.push_back(blob.at(i));
    importedAsTextFile = QString::fromStdString(stringFromVch(importedAsBinaryFile));

    ui->registerValue->setDisabled(true);
    ui->registerValue->setPlainText(tr(
        "Currently file %1 is imported as binary (byte by byte) into name value. "
        "If you wish to import file as unicode string then click on Import buttton again. "
        "If you import file as unicode string its data may weight more than original file did."
        ).arg(fileName));
}

void ManageNamesPage::on_registerValue_textChanged()
{
    float byteSize;
    if (ui->registerValue->isEnabled())
    {
        string strValue = ui->registerValue->toPlainText().toStdString();
        vector<unsigned char> vchValue(strValue.begin(), strValue.end());
        byteSize = vchValue.size();
    }
    else
        byteSize = importedAsBinaryFile.size();

    ui->labelValue->setText(tr("Value (%1%)").arg(int(100 * byteSize / MAX_VALUE_LENGTH)));
}

// Build the canonical rendezvous value for a v3 onion service and drop it into
// the value box, so registering one does not mean hand-typing the descriptor.
void ManageNamesPage::onBuildRendezvousValue()
{
    bool ok = false;
    const QString host = QInputDialog::getText(
        this, tr("Tor rendezvous"),
        tr("v3 onion hostname (56 characters, ending .onion):"),
        QLineEdit::Normal, QString(), &ok).trimmed();
    if (!ok || host.isEmpty())
        return;
    const int port = QInputDialog::getInt(this, tr("Tor rendezvous"), tr("Service port:"),
                                          8333, 1, 65535, 1, &ok);
    if (!ok)
        return;

    QStringList params;
    params << host << QString::number(port);
    Iv5Rpc::CallAsync(this, "name_rendezvous_encode", params, [this](const Iv5Rpc::CallReply& r) {
        if (!r.fOk)
        {
            QMessageBox::critical(this, tr("Rendezvous"), r.error);
            return;
        }
        QString value;
        if (!Iv5Rpc::ReadField(r.result, "value", value) || value.isEmpty())
        {
            QMessageBox::critical(this, tr("Rendezvous"),
                                  tr("The node returned no descriptor value."));
            return;
        }
        ui->registerValue->setEnabled(true);
        ui->registerValue->setPlainText(value);
    });
}

void ManageNamesPage::onBuildServiceValue()
{
    bool ok = false;
    const QString host = QInputDialog::getText(this, tr("Onion + IPFS"),
        tr("v3 onion hostname (blank for none):"), QLineEdit::Normal, QString(), &ok).trimmed();
    if (!ok)
        return;
    int port = 0;
    if (!host.isEmpty())
    {
        port = QInputDialog::getInt(this, tr("Onion + IPFS"), tr("Service port:"), 443, 1, 65535, 1, &ok);
        if (!ok)
            return;
    }
    const QString cid = QInputDialog::getText(this, tr("Onion + IPFS"),
        tr("IPFS CID (blank for none):"), QLineEdit::Normal, QString(), &ok).trimmed();
    if (!ok)
        return;
    const QString pk = QInputDialog::getText(this, tr("Onion + IPFS"),
        tr("Service public key, 64 hex (optional):"), QLineEdit::Normal, QString(), &ok).trimmed();
    if (!ok)
        return;
    QStringList params;
    params << host << QString::number(port) << cid;
    if (!pk.isEmpty())
        params << pk;
    Iv5Rpc::CallAsync(this, "name_service_encode", params, [this](const Iv5Rpc::CallReply& r) {
        QString value;
        if (!r.fOk || !Iv5Rpc::ReadField(r.result, "value", value))
        {
            QMessageBox::critical(this, tr("Onion + IPFS"), r.fOk ? tr("No value returned.") : r.error);
            return;
        }
        ui->registerValue->setEnabled(true);
        ui->registerValue->setPlainText(value);
    });
}

// Replaces the value box with its sealed form, under the name or to Nyx recipients.
void ManageNamesPage::onSealValue()
{
    const QString name = ui->registerName->text();
    const QString plain = ui->registerValue->toPlainText();
    if (name.isEmpty() || plain.isEmpty() || !ui->registerValue->isEnabled())
    {
        QMessageBox::information(this, tr("Seal value"), tr("Enter the name and a text value first."));
        return;
    }
    bool ok = false;
    const QString recipients = QInputDialog::getMultiLineText(this, tr("Seal value"),
        tr("Leave blank to seal under the name: anyone who knows the name can read it.\n"
           "Or paste up to 8 recipient keys (idnsrk1:..., one per line); a recipient gets "
           "theirs with name_recipientkey <their Nyx address>."), QString(), &ok).trimmed();
    if (!ok)
        return;
    QStringList params;
    params << name << plain;
    if (!recipients.isEmpty())
    {
        QStringList keys = recipients.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        QStringList quoted;
        for (const QString& k : keys)
            quoted << "\"" + k + "\"";
        params << "[" + quoted.join(",") + "]";
    }
    Iv5Rpc::CallAsync(this, "name_seal", params, [this](const Iv5Rpc::CallReply& r) {
        QString value;
        if (!r.fOk || !Iv5Rpc::ReadField(r.result, "value", value))
        {
            QMessageBox::critical(this, tr("Seal value"), r.fOk ? tr("No value returned.") : r.error);
            return;
        }
        ui->registerValue->setPlainText(value);
    });
}

// Read a registered name back. The reply never carries an address: a rendezvous
// is dialled by hostname, so the node has no address to report and says so.
void ManageNamesPage::onClassifySelectedName()
{
    if (!ui->tableView->selectionModel())
        return;
    QModelIndexList rows = ui->tableView->selectionModel()->selectedRows(NameTableModel::Name);
    if (rows.isEmpty())
    {
        QMessageBox::information(this, tr("Rendezvous"),
                                 tr("Select a name in the table first."));
        return;
    }
    const QString name = rows.at(0).data(Qt::EditRole).toString();

    QStringList params;
    params << name;
    Iv5Rpc::CallAsync(this, "name_resolve", params, [this, name](const Iv5Rpc::CallReply& r) {
        if (!r.fOk)
        {
            GUIUtil::plainMessage(this, QMessageBox::Critical, tr("Rendezvous"), r.error);
            return;
        }
        QString kind, host, port, value, sealed, ipfs, opened;
        Iv5Rpc::ReadField(r.result, "kind", kind);
        Iv5Rpc::ReadField(r.result, "value", value);
        Iv5Rpc::ReadField(r.result, "sealed", sealed);
        Iv5Rpc::ReadField(r.result, "ipfs", ipfs);
        const QString sealNote = sealed.isEmpty() ? QString()
            : tr("Sealed (%1), opened by this wallet.\n\n").arg(sealed);
        if (kind.startsWith("sealed"))
        {
            GUIUtil::plainMessage(this, QMessageBox::Information, tr("Resolve"),
                tr("%1 holds a sealed value this wallet cannot open.").arg(name));
            return;
        }
        if (kind != "rendezvous")
        {
            GUIUtil::plainMessage(this, QMessageBox::Information, tr("Resolve"),
                sealNote + tr("%1 holds a conventional record:\n\n%2").arg(name, value));
            return;
        }
        if (!ipfs.isEmpty())
        {
            Iv5Rpc::ReadField(r.result, "host", host);
            Iv5Rpc::ReadField(r.result, "port", port);
            GUIUtil::plainMessage(this, QMessageBox::Information, tr("Resolve"),
                sealNote + tr("%1: IPFS %2%3").arg(name, ipfs,
                    host.isEmpty() ? QString() : tr("\nOnion: %1:%2").arg(host, port)));
            return;
        }
        Iv5Rpc::ReadField(r.result, "host", host);
        Iv5Rpc::ReadField(r.result, "port", port);
        GUIUtil::plainMessage(this, QMessageBox::Information, tr("Rendezvous"),
            tr("%1 resolves to a Tor rendezvous service.\n\nHost: %2\nPort: %3\n\n"
               "No address is reported: the service is reached by hostname, so this "
               "node never learns one.").arg(name, host, port));
    });
}
