/*
 * Qt4 bitcoin GUI.
 *
 * W.J. van der Laan 2011-2012
 * The Bitcoin Developers 2011-2012
 */
#include "bitcoingui.h"
#include <QPointer>
#include "iv5rpcbridge.h"
#include "finality.h"
#include "smessage.h"
#include "transactiontablemodel.h"
#include "addressbookpage.h"
#include "sendcoinsdialog.h"
#include "signverifymessagedialog.h"
#include "optionsdialog.h"
#include "aboutdialog.h"
#include "clientmodel.h"
#include "walletmodel.h"
#include "messagemodel.h"
#include "editaddressdialog.h"
#include "optionsmodel.h"
#include "transactiondescdialog.h"
#include "addresstablemodel.h"
#include "transactionview.h"
#include "overviewpage.h"
#include "statisticspage.h"
#include "idagpage.h"
#include "blockbrowser.h"
#include "marketbrowser.h"
#include "collateralnodemanager.h"
#include "collateral.h"
#include "mintingview.h"
#include "multisigdialog.h"
#include "bitcoinunits.h"
#include "guiconstants.h"
#include "askpassphrasedialog.h"
#include "recoveryphrasedialog.h"
#include "iv5seeddialog.h"
#include "notificator.h"
#include "guiutil.h"
#include "rpcconsole.h"
#include "wallet.h"
#include "innovarpc.h"
#include "json/json_spirit_value.h"
#include "json/json_spirit_writer_template.h"
#include "termsofuse.h"
#include "proofofimage.h"
#include "hyperfile.h"
#include "stakingpage.h"
#include "migratewidget.h"
#include "iv5holdswidget.h"
#include "chatwidget.h"
#include "nyxv2dialog.h"
#include "managenamespage.h"
#include "init.h"
#include "bootstrap.h"

#ifdef Q_OS_MAC
#include "macdockiconhandler.h"
#endif

#include <QStandardPaths>
#include <QActionGroup>
#include <QApplication>
#include <QMainWindow>
#include <QResizeEvent>
#include <QMenuBar>
#include <QMenu>
#include <QIcon>
#include <QTabWidget>
#include <QVBoxLayout>
#include <QToolBar>
#include <QPainter>
#include <QStatusBar>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QLocale>
#include <QMessageBox>
#include <QMimeData>
#include <QProgressBar>
#include <QStackedWidget>
#include <QDateTime>
#include <QMovie>
#include <QFileDialog>
#include <QSettings>
#include "modernstyle.h"
#include <QDesktopServices>
#include <QTimer>
#include <QDragEnterEvent>
#include <QUrl>
#include <QStyle>
#include <QStyleFactory>
#include <QTextStream>
#include <QDir>
#include <QFile>
#include <QElapsedTimer>
#include <QRegularExpression>
#include <QScreen>
#include <QTextDocument>
#include <QGraphicsScene>

#include <iostream>
#include <fstream>

namespace fs = boost::filesystem;

extern CWallet* pwalletMain;
extern int64_t nLastCoinStakeSearchInterval;
double GetPoSKernelPS();

#define VERTICAL_TOOBAR_STYLESHEET "QToolBar {\
border: 1px solid #1c1c28;\
height:100%;\
padding-top:20px;\
text-align: left;\
}\
QToolButton {\
min-width:180px;\
background-color: #1c1c28;\
border: 1px solid #1c1c28;\
border-radius: 3px;\
margin: 3px;\
padding-left: 5px;\
/*padding-right:50px;*/\
padding-top:5px;\
width:100%;\
text-align: left;\
padding-bottom:5px;\
}\
QToolButton:pressed {\
background-color: #66a0c3;\
border: 1px solid #01619b;\
}\
QToolButton:hover {\
background-color: #01619b;\
border: 1px solid #1c1c28;\
}"
#define HORIZONTAL_TOOLBAR_STYLESHEET "QToolBar {\
    border: 1px solid #1c1c28;\
    background: 1px solid #1c1c28;\
    font-weight: bold;\
}"

ActiveLabel::ActiveLabel(const QString & text, QWidget * parent):
    QLabel(parent){}

void ActiveLabel::mouseReleaseEvent(QMouseEvent * event)
{
    emit clicked();
}


BitcoinGUI::BitcoinGUI(QWidget *parent):
    QMainWindow(parent),
    clientModel(0),
    walletModel(0),
    mainIconAction(0),
    mainToolbar(0),
    secondaryToolbar(0),
    encryptWalletAction(0),
    showPhraseAction(0),
    restorePhraseAction(0),
    bootstrapAction(0),
    iv5SeedAction(0),
    changePassphraseAction(0),
    unlockWalletAction(0),
    lockWalletAction(0),
    aboutQtAction(0),
    blockingDialog(0),
    trayIcon(0),
    notificator(0),
    nNotifyHeld(0),
    nNotifyHeldAmount(0),
    rpcConsole(0),
    nWeight(0),
    prevBlocks(0),
    spinnerFrame(0),
    nLastBlocks(0),
    dBlocksPerSec(0)
{
    // Dynamic window sizing: adapt to actual screen dimensions
    QScreen *screen = QApplication::primaryScreen();
    QRect screenGeom = screen ? screen->availableGeometry() : QRect(0, 0, 1280, 800);
    int screenW = screenGeom.width();
    int screenH = screenGeom.height();

    // Use 75% of screen width (max 1200) and 90% of screen height (max 1080)
    // -- the taller default lets the full left nav sidebar (16 items) fit without overflow.
    int startW = qMin((int)(screenW * 0.75), 1200);
    int startH = qMin((int)(screenH * 0.90), 1080);

    // Minimum usable size — prevents balance/form compression on small screens
    setMinimumSize(850, 600);
    resize(startW, startH);

    // Center on screen
    move(screenGeom.x() + (screenW - startW) / 2, screenGeom.y() + (screenH - startH) / 2);

    setWindowTitle(tr("Innova") + " - " + tr("Wallet"));

#ifndef Q_OS_MAC
    qApp->setWindowIcon(QIcon(":icons/innova"));
    setWindowIcon(QIcon(":icons/innova"));
#else
    setUnifiedTitleAndToolBarOnMac(false);
    QApplication::setAttribute(Qt::AA_DontShowIconsInMenus);
#endif

    // Apply the persisted interface theme (dark by default; toggle via the Settings menu)
    applyTheme();

    // Accept D&D of URIs
    setAcceptDrops(true);

    createActions();
    createMenuBar();
    createToolBars();
    createTrayIcon();

    fCNLock = GetBoolArg("-cnconflock");
    fNativeTor = GetBoolArg("-nativetor");
    fHyperfileLocal = GetBoolArg("-hyperfilelocal");

    // Create tabs
    overviewPage = new OverviewPage();
	statisticsPage = new StatisticsPage(this);
    idagPage = new IDAGPage(this);
	blockBrowser = new BlockBrowser(this);
    marketBrowser = new MarketBrowser(this);
	multisigPage = new MultisigDialog(this);
    proofOfImagePage = new ProofOfImage(this);
    hyperfilePage = new Hyperfile(this);
    stakingPage = new StakingPage(this);
    chatWidget = new ChatWidget(this);
    manageNamesPage = new ManageNamesPage(this);

    transactionsPage = new QWidget(this);
    QVBoxLayout *vbox = new QVBoxLayout();
    transactionView = new TransactionView(this);
    holdsWidget = new Iv5HoldsWidget();
    QTabWidget *historyTabs = new QTabWidget();
    historyTabs->addTab(transactionView, tr("History"));
    historyTabs->addTab(holdsWidget, tr("Held notes"));
    connect(historyTabs, &QTabWidget::currentChanged, this, [this, historyTabs](int nIndex) {
        if (historyTabs->widget(nIndex) == holdsWidget)
            holdsWidget->refresh();
    });
    vbox->addWidget(historyTabs);
    transactionsPage->setLayout(vbox);

	mintingPage = new QWidget(this);
    QVBoxLayout *vboxMinting = new QVBoxLayout();
    mintingView = new MintingView(this);
    vboxMinting->addWidget(mintingView);
    mintingPage->setLayout(vboxMinting);

    addressBookPage = new AddressBookPage(AddressBookPage::ForEditing, AddressBookPage::SendingTab);

    receiveCoinsPage = new AddressBookPage(AddressBookPage::ForEditing, AddressBookPage::ReceivingTab);

    sendCoinsPage = new SendCoinsDialog(this);

    collateralnodeManagerPage = new CollateralnodeManager(this);

    signVerifyMessageDialog = new SignVerifyMessageDialog(this);

    centralWidget = new QStackedWidget(this);
    centralWidget->addWidget(overviewPage);
    centralWidget->addWidget(transactionsPage);
	centralWidget->addWidget(mintingPage);
  centralWidget->addWidget(manageNamesPage);
    centralWidget->addWidget(addressBookPage);
    centralWidget->addWidget(receiveCoinsPage);
    centralWidget->addWidget(sendCoinsPage);
    centralWidget->addWidget(chatWidget);
    centralWidget->addWidget(statisticsPage);
    centralWidget->addWidget(idagPage);
	centralWidget->addWidget(blockBrowser);
    centralWidget->addWidget(collateralnodeManagerPage);
	centralWidget->addWidget(marketBrowser);
    centralWidget->addWidget(proofOfImagePage);
    centralWidget->addWidget(hyperfilePage);
    centralWidget->addWidget(stakingPage);
    setCentralWidget(centralWidget);

    // Create status bar
    statusBar();

    // Status bar notification icons
    QFrame *frameBlocks = new QFrame();
    frameBlocks->setContentsMargins(0,0,0,0);
    frameBlocks->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Preferred);
    QHBoxLayout *frameBlocksLayout = new QHBoxLayout(frameBlocks);
    frameBlocksLayout->setContentsMargins(3,0,3,0);
    frameBlocksLayout->setSpacing(3);
    labelEncryptionIcon = new ActiveLabel();

    labelStakingIcon = new QLabel();
    labelConnectionsIcon = new QLabel();
    labelBlocksIcon = new QLabel();
    labelConnectTypeIcon = new QLabel();
    labelTransparentBadge = new ActiveLabel();
    labelTransparentBadge->setStyleSheet("QLabel { color: #d98c00; font-weight: bold; padding: 0 4px; }");
    labelTransparentBadge->setCursor(Qt::PointingHandCursor);
    labelTransparentBadge->setToolTip(tr("Transparent coins not yet migrated to private. Click to migrate."));
    labelTransparentBadge->setVisible(false);
    labelCNLockIcon = new QLabel();
    frameBlocksLayout->addStretch();
    frameBlocksLayout->addWidget(labelTransparentBadge);
    frameBlocksLayout->addWidget(labelEncryptionIcon);
    frameBlocksLayout->addStretch();
    frameBlocksLayout->addWidget(labelConnectTypeIcon);
    frameBlocksLayout->addStretch();
    if (fCNLock)
    {
        frameBlocksLayout->addWidget(labelCNLockIcon);
        frameBlocksLayout->addStretch();
    }
    frameBlocksLayout->addWidget(labelStakingIcon);
    frameBlocksLayout->addStretch();
    frameBlocksLayout->addWidget(labelConnectionsIcon);
    frameBlocksLayout->addStretch();
    frameBlocksLayout->addWidget(labelBlocksIcon);
    frameBlocksLayout->addStretch();

    if (GetBoolArg("-staking", true))
    {
        QTimer *timerStakingIcon = new QTimer(labelStakingIcon);
        connect(timerStakingIcon, SIGNAL(timeout()), this, SLOT(updateStakingIcon()));
        timerStakingIcon->start(30 * 1000); // Update every 30 seconds to reduce UI thread lock contention
        updateStakingIcon();
    }

    connect(labelEncryptionIcon, SIGNAL(clicked()), unlockWalletAction, SLOT(trigger()));
    connect(labelTransparentBadge, SIGNAL(clicked()), this, SLOT(openMigrateAll()));
    connect(overviewPage, SIGNAL(migrateRequested(int)), this, SLOT(openMigrate(int)));
    connect(overviewPage, SIGNAL(seedRequested()), this, SLOT(showIv5Seed()));
    connect(sendCoinsPage, SIGNAL(migrated()), this, SLOT(onMigrated()));

    // Progress bar and label for blocks download
    progressBarLabel = new QLabel();
    progressBarLabel->setTextFormat(Qt::PlainText);
    progressBarLabel->setVisible(false);
    progressBar = new QProgressBar();
    progressBar->setAlignment(Qt::AlignCenter);
    progressBar->setVisible(false);

    // Override style sheet for progress bar for styles that have a segmented progress bar,
    // as they make the text unreadable (workaround for issue #1071)
    // See https://qt-project.org/doc/qt-4.8/gallery.html
    QString curStyle = qApp->style()->metaObject()->className();
    if(curStyle == "QWindowsStyle" || curStyle == "QWindowsXPStyle")
    {
        progressBar->setStyleSheet("QProgressBar { background-color: #66a0c3; border: 1px solid light-blue; border-radius: 7px; padding: 1px; text-align: center; } QProgressBar::chunk { background: QLinearGradient(x1: 0, y1: 0, x2: 1, y2: 0, stop: 0 #FF8000, stop: 1 orange); border-radius: 7px; margin: 0px; }");
    }

    labelForkBanner = new QLabel();
    labelForkBanner->setStyleSheet("QLabel { color: #ffffff; background-color: #b35c00; padding: 2px 6px; border-radius: 3px; }");
    labelForkBanner->setVisible(false);
    statusBar()->addWidget(labelForkBanner);
    statusBar()->addWidget(progressBarLabel);
    statusBar()->addWidget(progressBar);
    statusBar()->addPermanentWidget(frameBlocks);

    connect(overviewPage, SIGNAL(transactionClicked(QModelIndex)), this, SLOT(gotoHistoryPage()));
    connect(overviewPage, SIGNAL(transactionClicked(QModelIndex)), transactionView, SLOT(focusTransaction(QModelIndex)));

    connect(transactionView, SIGNAL(doubleClicked(QModelIndex)), transactionView, SLOT(showDetails()));

    rpcConsole = new RPCConsole(this);
    connect(openRPCConsoleAction, SIGNAL(triggered()), rpcConsole, SLOT(show()));

    connect(addressBookPage, SIGNAL(verifyMessage(QString)), this, SLOT(gotoVerifyMessageTab(QString)));
    connect(receiveCoinsPage, SIGNAL(signMessage(QString)), this, SLOT(gotoSignMessageTab(QString)));

    // A shutdown reaches the GUI only as a quit queued on the application
    // object, and a nested modal dialog loop does not deliver it, so the window
    // polls the flag instead of waiting to be told.
    QTimer *timerShutdown = new QTimer(this);
    connect(timerShutdown, SIGNAL(timeout()), this, SLOT(pollShutdown()));
    timerShutdown->start(200);

    gotoOverviewPage();
}

void BitcoinGUI::pollShutdown()
{
    if (!ShutdownRequested())
        return;
    // Leave the modal loop first. Its own exec() is what has to return; quitting
    // the application does not end it, which is why a stop issued during the
    // terms dialog left the process running.
    if (blockingDialog)
    {
        printf("Shutdown requested: closing the terms-of-use dialog\n");
        blockingDialog->reject();
    }
    qApp->quit();
}

BitcoinGUI::~BitcoinGUI()
{
    if(trayIcon) // Hide tray icon, as deleting will let it linger until quit (on Ubuntu)
        trayIcon->hide();
#ifdef Q_OS_MAC
    delete appMenuBar;
#endif
}

static bool fLightStatus = false;

void BitcoinGUI::applyTheme()
{
    QSettings settings;
    applyTheme(settings.value("fDarkTheme", true).toBool());
}

void BitcoinGUI::applyTheme(bool fDark)
{
    // Fusion base style so the modern QSS renders consistently across platforms.
    QApplication::setStyle(QStyleFactory::create("Fusion"));
    // Match the palette to the QSS so widgets styled with palette() follow the theme.
    QPalette pal;
    pal.setColor(QPalette::Window, QColor(fDark ? "#14171c" : "#f6f7f9"));
    pal.setColor(QPalette::WindowText, QColor(fDark ? "#e6e8ec" : "#1c2128"));
    pal.setColor(QPalette::Base, QColor(fDark ? "#1a1e25" : "#ffffff"));
    pal.setColor(QPalette::AlternateBase, QColor(fDark ? "#20252e" : "#eef0f3"));
    pal.setColor(QPalette::Text, QColor(fDark ? "#e6e8ec" : "#1c2128"));
    pal.setColor(QPalette::Button, QColor(fDark ? "#1a1e25" : "#ffffff"));
    pal.setColor(QPalette::ButtonText, QColor(fDark ? "#e6e8ec" : "#1c2128"));
    pal.setColor(QPalette::ToolTipBase, QColor(fDark ? "#1a1e25" : "#ffffff"));
    pal.setColor(QPalette::ToolTipText, QColor(fDark ? "#e6e8ec" : "#1c2128"));
    pal.setColor(QPalette::Highlight, QColor("#1283C4"));
    pal.setColor(QPalette::HighlightedText, QColor("#ffffff"));
    pal.setColor(QPalette::Link, QColor(fDark ? "#1a93d8" : "#1283C4"));
    pal.setColor(QPalette::Mid, QColor(fDark ? "#2c313b" : "#dfe3e8"));
    pal.setColor(QPalette::Dark, QColor(fDark ? "#8b929e" : "#8a919c"));
    qApp->setPalette(pal);
    qApp->setStyleSheet(QString::fromUtf8(fDark ? MODERN_DARK_QSS : MODERN_LIGHT_QSS));
    fLightStatus = !fDark;
    tintSidebarIcons(fDark);
    if (clientModel)
    {
        setNumConnections(clientModel->getNumConnections());
        setNumBlocks(clientModel->getNumBlocks(), clientModel->getNumBlocksOfPeers());
    }
}

static bool iconIsLight(const QIcon& icon)
{
    QImage img = icon.pixmap(32, 32).toImage().convertToFormat(QImage::Format_ARGB32);
    qint64 sum = 0, n = 0;
    for (int y = 0; y < img.height(); ++y)
        for (int x = 0; x < img.width(); ++x) {
            QRgb c = img.pixel(x, y);
            if (qAlpha(c) < 128) continue;
            sum += qGray(c);
            ++n;
        }
    return n > 0 && sum / n > 190;
}

// Light status icons are darkened on the light theme.
static QPixmap StatusPixmap(const QIcon& icon)
{
    QPixmap pm = icon.pixmap(STATUSBAR_ICONSIZE, STATUSBAR_ICONSIZE);
    if (!fLightStatus || !iconIsLight(icon))
        return pm;
    QPainter p(&pm);
    p.setCompositionMode(QPainter::CompositionMode_SourceIn);
    p.fillRect(pm.rect(), QColor("#4a5260"));
    p.end();
    return pm;
}

// Toolbar icons drawn light for the dark theme are darkened on light.
void BitcoinGUI::tintSidebarIcons(bool fDark)
{
    if (!mainToolbar || !secondaryToolbar)
        return;
    QList<QAction*> acts = mainToolbar->actions() + secondaryToolbar->actions();
    foreach (QAction *a, acts) {
        if (a == mainIconAction)
            continue;
        QVariant orig = a->property("baseIcon");
        if (!orig.isValid()) {
            if (a->icon().isNull() || !iconIsLight(a->icon()))
                continue;
            a->setProperty("baseIcon", QVariant::fromValue(a->icon()));
            orig = a->property("baseIcon");
        }
        QIcon base = orig.value<QIcon>();
        if (fDark) {
            a->setIcon(base);
            continue;
        }
        QPixmap pm = base.pixmap(64, 64);
        QPainter p(&pm);
        p.setCompositionMode(QPainter::CompositionMode_SourceIn);
        p.fillRect(pm.rect(), QColor("#4a5260"));
        p.end();
        a->setIcon(QIcon(pm));
    }
}

void BitcoinGUI::toggleTheme()
{
    QSettings settings;
    bool nowDark = !settings.value("fDarkTheme", true).toBool();
    settings.setValue("fDarkTheme", nowDark);
    applyTheme();
    if (toggleThemeAction)
        toggleThemeAction->setText(nowDark ? tr("Switch to &Light Theme") : tr("Switch to &Dark Theme"));
}

void BitcoinGUI::createActions()
{
    QActionGroup *tabGroup = new QActionGroup(this);

    overviewAction = new QAction(QIcon(":/icons/overview"), tr("&Overview"), this);
    overviewAction->setToolTip(tr("Show general overview of wallet"));
    overviewAction->setCheckable(true);
    overviewAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_1));
	overviewAction->setStatusTip(tr("Wallet Overview"));
    tabGroup->addAction(overviewAction);

	statisticsAction = new QAction(QIcon(":/icons/statistics"), tr("&Statistics"), this);
    statisticsAction->setToolTip(tr("View statistics"));
    statisticsAction->setCheckable(true);
	statisticsAction->setStatusTip(tr("Innova Statistics"));
    tabGroup->addAction(statisticsAction);

    idagAction = new QAction(QIcon(":/icons/idag"), tr("&IDAG"), this);
    idagAction->setToolTip(tr("View IDAG consensus status"));
    idagAction->setCheckable(true);
    idagAction->setStatusTip(tr("IDAG Consensus Status"));
    tabGroup->addAction(idagAction);

	blockAction = new QAction(QIcon(":/icons/block"), tr("&Block Explorer"), this);
    blockAction->setToolTip(tr("Explore the Innova Blockchain"));
    blockAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_6));
	blockAction->setStatusTip(tr("Block Explorer"));
    blockAction->setCheckable(true);
    tabGroup->addAction(blockAction);

	marketAction = new QAction(QIcon(":/icons/mark"), tr("&Market"), this);
    marketAction->setToolTip(tr("Market Data"));
    marketAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_7));
	marketAction->setStatusTip(tr("Innova Market Data"));
    marketAction->setCheckable(true);
    tabGroup->addAction(marketAction);

    manageNamesAction = new QAction(QIcon(":/icons/names"), tr("&NVS"), this);
    manageNamesAction->setToolTip(tr("Manage Innova NVS"));
    manageNamesAction->setCheckable(true);
    manageNamesAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_0));
    tabGroup->addAction(manageNamesAction);


    sendCoinsAction = new QAction(QIcon(":/icons/send"), tr("&Send coins"), this);
    sendCoinsAction->setToolTip(tr("Send coins to a Innova address"));
    sendCoinsAction->setCheckable(true);
	sendCoinsAction->setStatusTip(tr("Send Innova"));
    sendCoinsAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_2));
    tabGroup->addAction(sendCoinsAction);

    receiveCoinsAction = new QAction(QIcon(":/icons/receiving_addresses"), tr("&Receive coins"), this);
    receiveCoinsAction->setToolTip(tr("Show the list of addresses for receiving payments"));
    receiveCoinsAction->setCheckable(true);
	receiveCoinsAction->setStatusTip(tr("Receive Innova"));
    receiveCoinsAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_3));
    tabGroup->addAction(receiveCoinsAction);

    historyAction = new QAction(QIcon(":/icons/history"), tr("&Transactions"), this);
    historyAction->setToolTip(tr("Browse transaction history"));
    historyAction->setCheckable(true);
	historyAction->setStatusTip(tr("Transactions"));
    historyAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_4));
    tabGroup->addAction(historyAction);

    addressBookAction = new QAction(QIcon(":/icons/address-book"), tr("&Address Book"), this);
    addressBookAction->setToolTip(tr("Edit the list of stored addresses and labels"));
    addressBookAction->setCheckable(true);
	addressBookAction->setStatusTip(tr("Address Book"));
    addressBookAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_5));
    tabGroup->addAction(addressBookAction);

    messageAction = new QAction(QIcon(":/icons/msg"), tr("&Messages"), this);
    messageAction->setToolTip(tr("View and Send Encrypted messages"));
    messageAction->setCheckable(true);
	messageAction->setStatusTip(tr("Encrypted Messaging"));
    messageAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_8));
    tabGroup->addAction(messageAction);

	mintingAction = new QAction(QIcon(":/icons/stakinginputs"), tr("Staking &Inputs"), this);
    mintingAction->setToolTip(tr("View staking inputs and estimated earnings"));
    mintingAction->setCheckable(true);
	mintingAction->setStatusTip(tr("Staking Inputs & Estimations"));
    mintingAction->setShortcut(QKeySequence(Qt::ALT + Qt::Key_9));
    tabGroup->addAction(mintingAction);

    collateralnodeManagerAction = new QAction(QIcon(":/icons/mn"), tr("&Collateral Nodes"), this);
    collateralnodeManagerAction->setToolTip(tr("Show Innova Collateral Nodes status and configure your nodes."));
    collateralnodeManagerAction->setCheckable(true);
	collateralnodeManagerAction->setStatusTip(tr("Collateral Nodes"));
    tabGroup->addAction(collateralnodeManagerAction);

    proofOfImageAction = new QAction(QIcon(":/icons/data"), tr("&Proof of Data"), this);
    proofOfImageAction ->setToolTip(tr("Timestamp Files on the Innova blockchain."));
    proofOfImageAction ->setCheckable(true);
	proofOfImageAction->setStatusTip(tr("PoD: Timestamp files"));
    tabGroup->addAction(proofOfImageAction);

    hyperfileAction = new QAction(QIcon(":/icons/hyperfile"), tr("&Hyperfile"), this);
    hyperfileAction->setToolTip(tr("Decentralize your files, upload to IPFS!"));
    hyperfileAction->setCheckable(true);
    hyperfileAction->setStatusTip(tr("Decentralized File Uploads"));
    tabGroup->addAction(hyperfileAction);

    stakingAction = new QAction(QIcon(":/icons/stake"), tr("S&taking"), this);
    stakingAction->setToolTip(tr("Manage staking mode, cold staking, and privacy staking"));
    stakingAction->setCheckable(true);
    stakingAction->setStatusTip(tr("Staking Control Panel"));
    tabGroup->addAction(stakingAction);


	multisigAction = new QAction(QIcon(":/icons/multi"), tr("Multisig"), this);
    tabGroup->addAction(multisigAction);
	multisigAction->setStatusTip(tr("Multisig Interface"));

    connect(overviewAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(overviewAction, SIGNAL(triggered()), this, SLOT(gotoOverviewPage()));
	connect(blockAction, SIGNAL(triggered()), this, SLOT(gotoBlockBrowser()));
	connect(statisticsAction, SIGNAL(triggered()), this, SLOT(gotoStatisticsPage()));
    connect(idagAction, SIGNAL(triggered()), this, SLOT(gotoIDAGPage()));
	connect(marketAction, SIGNAL(triggered()), this, SLOT(gotoMarketBrowser()));
    connect(sendCoinsAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(sendCoinsAction, SIGNAL(triggered()), this, SLOT(gotoSendCoinsPage()));
    connect(receiveCoinsAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(receiveCoinsAction, SIGNAL(triggered()), this, SLOT(gotoReceiveCoinsPage()));
    connect(manageNamesAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(manageNamesAction, SIGNAL(triggered()), this, SLOT(gotoManageNamesPage()));
	connect(mintingAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(mintingAction, SIGNAL(triggered()), this, SLOT(gotoMintingPage()));
    connect(collateralnodeManagerAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(collateralnodeManagerAction, SIGNAL(triggered()), this, SLOT(gotoCollateralnodeManagerPage()));
    connect(historyAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(historyAction, SIGNAL(triggered()), this, SLOT(gotoHistoryPage()));
    connect(addressBookAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(addressBookAction, SIGNAL(triggered()), this, SLOT(gotoAddressBookPage()));
    connect(messageAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(messageAction, SIGNAL(triggered()), this, SLOT(gotoMessagePage()));
	connect(multisigAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(multisigAction, SIGNAL(triggered()), this, SLOT(gotoMultisigPage()));
    connect(proofOfImageAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(proofOfImageAction, SIGNAL(triggered()), this, SLOT(gotoProofOfImagePage()));
    connect(hyperfileAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(hyperfileAction, SIGNAL(triggered()), this, SLOT(gotoHyperfilePage()));
    connect(stakingAction, SIGNAL(triggered()), this, SLOT(showNormalIfMinimized()));
    connect(stakingAction, SIGNAL(triggered()), this, SLOT(gotoStakingPage()));

    quitAction = new QAction(QIcon(":/icons/quit"), tr("E&xit"), this);
    quitAction->setToolTip(tr("Quit application"));
    quitAction->setShortcut(QKeySequence(Qt::CTRL + Qt::Key_Q));
    quitAction->setMenuRole(QAction::QuitRole);
    aboutAction = new QAction(QIcon(":/icons/bitcoin"), tr("&About Innova"), this);
    aboutAction->setToolTip(tr("Show information about Innova"));
    aboutAction->setMenuRole(QAction::AboutRole);
    aboutQtAction = new QAction(QIcon(":/trolltech/qmessagebox/images/qtlogo-64.png"), tr("About &Qt"), this);
    aboutQtAction->setToolTip(tr("Show information about Qt"));
    aboutQtAction->setMenuRole(QAction::AboutQtRole);
    optionsAction = new QAction(QIcon(":/icons/options"), tr("&Options..."), this);
    optionsAction->setToolTip(tr("Modify configuration options for Innova"));
    optionsAction->setMenuRole(QAction::PreferencesRole);
    {
        QSettings themeSettings;
        bool fDarkInit = themeSettings.value("fDarkTheme", true).toBool();
        toggleThemeAction = new QAction(fDarkInit ? tr("Switch to &Light Theme") : tr("Switch to &Dark Theme"), this);
        toggleThemeAction->setToolTip(tr("Toggle between the dark and light interface theme"));
    }
    toggleHideAction = new QAction(QIcon(":/icons/bitcoin"), tr("&Show / Hide"), this);
    encryptWalletAction = new QAction(QIcon(":/icons/lock_closed"), tr("&Encrypt Wallet..."), this);
    encryptWalletAction->setToolTip(tr("Encrypt or decrypt wallet"));
	encryptWalletAction->setStatusTip(tr("Encrypt wallet"));
    encryptWalletAction->setCheckable(true);
    backupWalletAction = new QAction(QIcon(":/icons/filesave"), tr("&Backup Wallet..."), this);
    backupWalletAction->setToolTip(tr("Backup wallet to another location"));
    showPhraseAction = new QAction(QIcon(":/icons/key"), tr("Show &Recovery Phrase..."), this);
    showPhraseAction->setToolTip(tr("Show the 24 words that restore this wallet's shielded notes"));
    showPhraseAction->setStatusTip(tr("Show recovery phrase"));
    restorePhraseAction = new QAction(QIcon(":/icons/key"), tr("Restore from &Phrase..."), this);
    restorePhraseAction->setToolTip(tr("Rebuild a wallet's shielded identity from its 24 words"));
    restorePhraseAction->setStatusTip(tr("Restore from recovery phrase"));
    migrateAction = new QAction(QIcon(":/icons/lock_closed"), tr("&Migrate to private..."), this);
    migrateAction->setStatusTip(tr("Move transparent coins into the private pool"));
    migrateAction->setEnabled(false);
    iv5SeedAction = new QAction(QIcon(":/icons/key"), tr("IV5 &Seed..."), this);
    iv5SeedAction->setToolTip(tr("Create, export or import the IV5 seed; extend the recovery phrase to transparent addresses"));
    iv5SeedAction->setStatusTip(tr("Manage the IV5 seed"));
    changePassphraseAction = new QAction(QIcon(":/icons/key"), tr("&Change Passphrase..."), this);
    changePassphraseAction->setToolTip(tr("Change the passphrase used for wallet encryption"));
	changePassphraseAction->setStatusTip(tr("Change your passphrase"));
    unlockWalletAction = new QAction(QIcon(":/icons/lock_open"), tr("&Unlock Wallet..."), this);
    unlockWalletAction->setToolTip(tr("Unlock wallet"));
	unlockWalletAction->setStatusTip(tr("Unlock wallet"));
    lockWalletAction = new QAction(QIcon(":/icons/lock_closed"), tr("&Lock Wallet"), this);
    lockWalletAction->setToolTip(tr("Lock wallet"));
	lockWalletAction->setStatusTip(tr("Lock wallet"));
    signMessageAction = new QAction(QIcon(":/icons/edit"), tr("Sign &message..."), this);
    verifyMessageAction = new QAction(QIcon(":/icons/transaction_0"), tr("&Verify message..."), this);

    exportAction = new QAction(QIcon(":/icons/export"), tr("&Export..."), this);
    exportAction->setToolTip(tr("Export the data in the current tab to a file"));
	exportAction->setStatusTip(tr("Export the data to a file"));
    openRPCConsoleAction = new QAction(QIcon(":/icons/debugwindow"), tr("&Debug window"), this);
    openRPCConsoleAction->setToolTip(tr("Open debugging and diagnostic console"));
	openRPCConsoleAction->setStatusTip(tr("Show Debug Console"));

	openInfoAction = new QAction(QApplication::style()->standardIcon(QStyle::SP_MessageBoxInformation), tr("&Information"), this);
    openInfoAction->setStatusTip(tr("Show diagnostic information"));
    openGraphAction = new QAction(QIcon(":/icons/connect_4"), tr("&Network Monitor"), this);
    openGraphAction->setStatusTip(tr("Show Network Monitor"));
    openPeerAction = new QAction(QIcon(":/icons/connect_4"), tr("&Peers"), this);
    openPeerAction->setStatusTip(tr("Show Innova network peers"));
    openConfEditorAction = new QAction(QIcon(":/icons/edit"), tr("Open Wallet &Configuration File"), this);
    openConfEditorAction->setStatusTip(tr("Open configuration file"));
    openMNConfEditorAction = new QAction(QIcon(":/icons/edit"), tr("Open &Collateralnode Configuration File"), this);
    openMNConfEditorAction->setStatusTip(tr("Open Collateralnode configuration file"));
    consolidateCoinsAction = new QAction(tr("&Consolidate Coins..."), this);
    consolidateCoinsAction->setStatusTip(tr("Merge the wallet's smallest unspent outputs into one address"));

    connect(quitAction, SIGNAL(triggered()), qApp, SLOT(quit()));
    connect(aboutAction, SIGNAL(triggered()), this, SLOT(aboutClicked()));
    connect(aboutQtAction, SIGNAL(triggered()), qApp, SLOT(aboutQt()));
    connect(optionsAction, SIGNAL(triggered()), this, SLOT(optionsClicked()));
    connect(toggleThemeAction, SIGNAL(triggered()), this, SLOT(toggleTheme()));
    connect(toggleHideAction, SIGNAL(triggered()), this, SLOT(toggleHidden()));
    connect(encryptWalletAction, SIGNAL(triggered(bool)), this, SLOT(encryptWallet(bool)));
    connect(backupWalletAction, SIGNAL(triggered()), this, SLOT(backupWallet()));
    connect(consolidateCoinsAction, SIGNAL(triggered()), this, SLOT(consolidateCoins()));
    connect(showPhraseAction, SIGNAL(triggered()), this, SLOT(showRecoveryPhrase()));
    connect(restorePhraseAction, SIGNAL(triggered()), this, SLOT(restoreRecoveryPhrase()));
    bootstrapAction = new QAction(QIcon(":/icons/synced"), tr("Replace Chain with &Bootstrap..."), this);
    bootstrapAction->setStatusTip(tr("Replace the local chain data with the published bootstrap on restart"));
    connect(bootstrapAction, SIGNAL(triggered()), this, SLOT(scheduleBootstrap()));
    connect(iv5SeedAction, SIGNAL(triggered()), this, SLOT(showIv5Seed()));
    connect(migrateAction, &QAction::triggered, this, [this]() { openMigrate(MigrateWidget::All); });
    connect(changePassphraseAction, SIGNAL(triggered()), this, SLOT(changePassphrase()));
    connect(unlockWalletAction, SIGNAL(triggered()), this, SLOT(unlockWallet()));
    connect(lockWalletAction, SIGNAL(triggered()), this, SLOT(lockWallet()));
    connect(signMessageAction, SIGNAL(triggered()), this, SLOT(gotoSignMessageTab()));
    connect(verifyMessageAction, SIGNAL(triggered()), this, SLOT(gotoVerifyMessageTab()));

	// Jump directly to tabs in RPC-console
    connect(openInfoAction, SIGNAL(triggered()), this, SLOT(showInfo()));
    connect(openRPCConsoleAction, SIGNAL(triggered()), this, SLOT(showConsole()));
    connect(openGraphAction, SIGNAL(triggered()), this, SLOT(showGraph()));
    connect(openPeerAction, SIGNAL(triggered()), this, SLOT(showPeer()));

    // Open configs from menu
    connect(openConfEditorAction, SIGNAL(triggered()), this, SLOT(showConfEditor()));
    connect(openMNConfEditorAction, SIGNAL(triggered()), this, SLOT(showMNConfEditor()));

}

void BitcoinGUI::createMenuBar()
{
#ifdef Q_OS_MAC
    // Create a decoupled menu bar on Mac which stays even if the window is closed
    appMenuBar = new QMenuBar();
#else
    // Get the main window's menu bar on other platforms
    appMenuBar = menuBar();
#endif

    // Configure the menus
    QMenu *file = appMenuBar->addMenu(tr("&File"));
    file->addAction(exportAction);
	file->addAction(multisigAction);
    file->addAction(signMessageAction);
    file->addAction(verifyMessageAction);
    file->addSeparator();
    file->addAction(quitAction);

    QMenu *settings = appMenuBar->addMenu(tr("&Settings"));
    settings->addAction(encryptWalletAction);
    settings->addAction(backupWalletAction);
    settings->addAction(showPhraseAction);
    settings->addAction(restorePhraseAction);
    settings->addAction(bootstrapAction);
    settings->addAction(iv5SeedAction);
    settings->addAction(migrateAction);
    settings->addAction(changePassphraseAction);
    settings->addSeparator();
    settings->addAction(toggleThemeAction);
    settings->addAction(unlockWalletAction);
    settings->addAction(lockWalletAction);
    settings->addSeparator();
    settings->addAction(optionsAction);

  	QMenu *tools = appMenuBar->addMenu(tr("&Tools"));
  	tools->addAction(openInfoAction);
  	tools->addAction(openRPCConsoleAction);
  	tools->addAction(openGraphAction);
    tools->addAction(openPeerAction);
  	tools->addSeparator();
  	tools->addAction(openConfEditorAction);
    tools->addAction(openMNConfEditorAction);
    tools->addSeparator();
    tools->addAction(consolidateCoinsAction);
    QMenu *help = appMenuBar->addMenu(tr("&Help"));
    help->addAction(openRPCConsoleAction);
    help->addSeparator();
    help->addAction(aboutAction);
    help->addAction(aboutQtAction);
}

void BitcoinGUI::createToolBars()
{

    mainIcon = new QLabel (this);
    mainIcon->setPixmap(QPixmap(":images/vertical").scaledToHeight(56, Qt::SmoothTransformation));
    mainIcon->show();

    mainToolbar = addToolBar(tr("Tabs toolbar"));
    // Modern left sidebar navigation: vertical, text beside icon, locked in place
    // (docked left) so all nav items stack without horizontal overflow.
    mainToolbar->setObjectName("navSidebar");
    mainToolbar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    mainToolbar->setMovable(false);
    mainToolbar->setFloatable(false);
    removeToolBar(mainToolbar);
    addToolBar(Qt::LeftToolBarArea, mainToolbar);
    mainToolbar->show();
    mainIconAction = mainToolbar->addWidget(mainIcon);

    mainToolbar->addAction(overviewAction);
  mainToolbar->addAction(sendCoinsAction);
  mainToolbar->addAction(receiveCoinsAction);
  mainToolbar->addAction(historyAction);
  mainToolbar->addAction(addressBookAction);
  mainToolbar->addAction(messageAction);
  mainToolbar->addAction(stakingAction);        // Staking page
  mainToolbar->addAction(mintingAction);         // Staking Inputs
  mainToolbar->addAction(collateralnodeManagerAction);
  mainToolbar->addAction(statisticsAction);
  mainToolbar->addAction(idagAction);
  mainToolbar->addAction(blockAction);
  mainToolbar->addAction(manageNamesAction);
  mainToolbar->addAction(hyperfileAction);
  mainToolbar->addAction(proofOfImageAction);

    secondaryToolbar = addToolBar(tr("Actions toolbar"));
    secondaryToolbar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    secondaryToolbar->addAction(exportAction);
    secondaryToolbar->addSeparator();
    secondaryToolbar->addAction(openRPCConsoleAction);
    secondaryToolbar->addAction(openGraphAction);
    secondaryToolbar->addSeparator();
    secondaryToolbar->addAction(lockWalletAction);
    secondaryToolbar->addAction(unlockWalletAction);
    secondaryToolbar->addAction(encryptWalletAction);
    secondaryToolbar->addAction(changePassphraseAction);
    secondaryToolbar->addSeparator();
    removeToolBar(secondaryToolbar);
    addToolBar(Qt::BottomToolBarArea, secondaryToolbar);
    secondaryToolbar->show();
    tintSidebarIcons(QSettings().value("fDarkTheme", true).toBool());

    connect(mainToolbar,      SIGNAL(orientationChanged(Qt::Orientation)), this, SLOT(mainToolbarOrientation(Qt::Orientation)));
    connect(secondaryToolbar, SIGNAL(orientationChanged(Qt::Orientation)), this, SLOT(secondaryToolbarOrientation(Qt::Orientation)));
    mainToolbarOrientation(mainToolbar->orientation());
    secondaryToolbarOrientation(secondaryToolbar->orientation());
}

void BitcoinGUI::checkTOU()
{
    bool agreed_to_tou = false;
    boost::filesystem::path pathDebug = GetDataDir() / ".agreed_to_tou";
    if (FILE *file = fopen(pathDebug.string().c_str(), "r")) {
        file=file;
        fclose(file);
        agreed_to_tou = true;
    }

    // A stop that arrives before the dialog opens must not open it.
    // Automated runs only; never skipped by default.
    if (GetBoolArg("-guiskipterms", false) || mapArgs.count("-guirender"))
        return;
    if(!agreed_to_tou && !ShutdownRequested()){
        printf("First run: showing the terms-of-use dialog\n");
        TermsOfUse dlg(this);
        blockingDialog = &dlg;
        dlg.exec();
        blockingDialog = 0;
    }
}

void BitcoinGUI::setClientModel(ClientModel *clientModel)
{
    this->clientModel = clientModel;
    if(clientModel)
    {
        // Replace some strings and icons, when using the testnet
        if(clientModel->isTestNet())
        {
            setWindowTitle(windowTitle() + QString(" ") + tr("[testnet]"));
#ifndef Q_OS_MAC
            qApp->setWindowIcon(QIcon(":icons/bitcoin_testnet"));
            setWindowIcon(QIcon(":icons/bitcoin_testnet"));
#else
            MacDockIconHandler::instance()->setIcon(QIcon(":icons/bitcoin_testnet"));
#endif
            if(trayIcon)
            {
                trayIcon->setToolTip(tr("Innova client") + QString(" ") + tr("[testnet]"));
                trayIcon->setIcon(QIcon(":/icons/toolbar_testnet"));
                toggleHideAction->setIcon(QIcon(":/icons/toolbar_testnet"));
            }

            aboutAction->setIcon(QIcon(":/icons/toolbar_testnet"));
        }

        // Keep up to date with client
        setNumConnections(clientModel->getNumConnections());
        connect(clientModel, SIGNAL(numConnectionsChanged(int)), this, SLOT(setNumConnections(int)));


        nClientUpdateTime = GetTime();
        setNumBlocks(clientModel->getNumBlocks(), clientModel->getNumBlocksOfPeers());
        connect(clientModel, SIGNAL(numBlocksChanged(int,int)), this, SLOT(setNumBlocks(int,int)));

        connect(clientModel, SIGNAL(error(QString,QString,bool)), this, SLOT(error(QString,QString,bool)));

        rpcConsole->setClientModel(clientModel);
        idagPage->setModel(clientModel);
        addressBookPage->setOptionsModel(clientModel->getOptionsModel());
        receiveCoinsPage->setOptionsModel(clientModel->getOptionsModel());
    }

}

void BitcoinGUI::setWalletModel(WalletModel *walletModel)
{
    this->walletModel = walletModel;
    if(walletModel)
    {
        // Report errors from wallet thread
        connect(walletModel, SIGNAL(error(QString,QString,bool)), this, SLOT(error(QString,QString,bool)));

        // Put transaction list in tabs
        transactionView->setModel(walletModel);
        mintingView->setModel(walletModel);

        overviewPage->setModel(walletModel);
        addressBookPage->setModel(walletModel->getAddressTableModel());
        receiveCoinsPage->setModel(walletModel->getAddressTableModel());
        receiveCoinsPage->setWalletModel(walletModel);
        sendCoinsPage->setModel(walletModel);
        signVerifyMessageDialog->setModel(walletModel);
		statisticsPage->setModel(clientModel);
		blockBrowser->setModel(clientModel);
		marketBrowser->setModel(clientModel);
        collateralnodeManagerPage->setWalletModel(walletModel);
		multisigPage->setModel(walletModel);
    manageNamesPage->setModel(walletModel);
        stakingPage->setModel(walletModel);
        connect(walletModel, SIGNAL(balanceChanged(qint64, qint64, qint64, qint64, qint64, qint64, qint64, qint64, qint64)), this, SLOT(updateTransparentBadge()));
        connect(walletModel->getOptionsModel(), SIGNAL(displayUnitChanged(int)), this, SLOT(updateTransparentBadge()));
        updateTransparentBadge();

        setEncryptionStatus(walletModel->getEncryptionStatus());
        connect(walletModel, SIGNAL(encryptionStatusChanged(int)), this, SLOT(setEncryptionStatus(int)));

        // Balloon pop-up for new transaction
        connect(walletModel->getTransactionTableModel(), SIGNAL(rowsInserted(QModelIndex,int,int)),
                this, SLOT(incomingTransaction(QModelIndex,int,int)));

        // Ask for passphrase if needed
        connect(walletModel, SIGNAL(requireUnlock()), this, SLOT(unlockWallet()));
    }
}

void BitcoinGUI::setMessageModel(MessageModel *messageModel)
{
    this->messageModel = messageModel;
    if(messageModel)
    {
        // Report errors from message thread
        connect(messageModel, SIGNAL(error(QString,QString,bool)), this, SLOT(error(QString,QString,bool)));

        // Put transaction list in tabs
        chatWidget->setModel(messageModel, walletModel);

        // Balloon pop-up for new message
        connect(messageModel, SIGNAL(rowsInserted(QModelIndex,int,int)),
                this, SLOT(incomingMessage(QModelIndex,int,int)));

        updateMessagingActionState();
    }
}

void BitcoinGUI::createTrayIcon()
{
    QMenu *trayIconMenu;
#ifndef Q_OS_MAC
    trayIcon = new QSystemTrayIcon(this);
    trayIconMenu = new QMenu(this);
    trayIcon->setContextMenu(trayIconMenu);
    trayIcon->setToolTip(tr("Innova client"));
    trayIcon->setIcon(QIcon(":/icons/toolbar"));
    // Checked at compile time: the string form resolved against moc's slot table, which
    // did not carry this platform-conditional slot, so the tray click was never delivered.
    connect(trayIcon, &QSystemTrayIcon::activated, this, &BitcoinGUI::trayIconActivated);
    trayIcon->show();
#else
    // Note: On Mac, the dock icon is used to provide the tray's functionality.
    MacDockIconHandler *dockIconHandler = MacDockIconHandler::instance();
    dockIconHandler->setMainWindow((QMainWindow *)this);
    trayIconMenu = dockIconHandler->dockMenu();
#endif

    trayIconMenu->addAction(toggleHideAction);
    trayIconMenu->addSeparator();
    trayIconMenu->addAction(sendCoinsAction);
    trayIconMenu->addAction(receiveCoinsAction);
	trayIconMenu->addSeparator();
	trayIconMenu->addAction(multisigAction);
    trayIconMenu->addSeparator();
    trayIconMenu->addAction(signMessageAction);
    trayIconMenu->addAction(verifyMessageAction);
    trayIconMenu->addSeparator();
    trayIconMenu->addAction(optionsAction);
    trayIconMenu->addAction(openRPCConsoleAction);
#ifndef Q_OS_MAC // This is built-in on Mac
    trayIconMenu->addSeparator();
    trayIconMenu->addAction(quitAction);
#endif

    notificator = new Notificator(qApp->applicationName(), trayIcon, this);
}

#ifndef Q_OS_MAC
void BitcoinGUI::trayIconActivated(QSystemTrayIcon::ActivationReason reason)
{
    if(reason == QSystemTrayIcon::Trigger)
    {
        toggleHideAction->trigger();
    }
}
#endif

void BitcoinGUI::optionsClicked()
{
    if(!clientModel || !clientModel->getOptionsModel())
        return;
    OptionsDialog dlg;
    dlg.setModel(clientModel->getOptionsModel());
    dlg.exec();
}

void BitcoinGUI::aboutClicked()
{
    AboutDialog dlg;
    dlg.setModel(clientModel);
    dlg.exec();
}

void BitcoinGUI::setNumConnections(int count)
{
    QString icon;
    switch(count)
    {
    case 0: icon = ":/icons/connect_0"; break;
    case 1: case 2: case 3: icon = ":/icons/connect_1"; break;
    case 4: case 5: case 6: icon = ":/icons/connect_2"; break;
    case 7: case 8: case 9: icon = ":/icons/connect_3"; break;
    default: icon = ":/icons/connect_4"; break;
    }
    labelConnectionsIcon->setPixmap(StatusPixmap(QIcon(icon)));
    labelConnectionsIcon->setToolTip(tr("%n active connection(s) to Innova network", "", count));

    if(fNativeTor)
    {
        labelConnectTypeIcon->setPixmap(StatusPixmap(QIcon(":/icons/tor")));

        string automatic_onion;
        fs::path const hostname_path = GetOnionHostnameFile();
        if (!fs::exists(hostname_path)) {
            printf("No external address found.");
        }
        ifstream file(hostname_path.string().c_str());
        file >> automatic_onion;

        QString onionauto;
        onionauto = tr("Connected via the Tor Network - ") + QString::fromStdString(automatic_onion);
        labelConnectTypeIcon->setToolTip(onionauto);
    } else {
        labelConnectTypeIcon->setPixmap(StatusPixmap(QIcon(":/icons/toroff")));
        labelConnectTypeIcon->setToolTip(tr("Not Connected via the Tor Network, Start Innova with the flag nativetor=1"));
    }
    if (fCNLock == true) {
        labelCNLockIcon->setPixmap(StatusPixmap(QIcon(":/icons/cn")));
    }
}

void BitcoinGUI::updateForkBanner()
{
    int nFork = 0;
    if (IsMergesetConfigured() && nBestHeight < FORK_HEIGHT_MERGESET)
        nFork = FORK_HEIGHT_MERGESET;
    if (IsMigrationConfigured() && nBestHeight < FORK_HEIGHT_MIGRATION && (nFork == 0 || FORK_HEIGHT_MIGRATION < nFork))
        nFork = FORK_HEIGHT_MIGRATION;
    if (nFork == 0)
    {
        labelForkBanner->setVisible(false);
        return;
    }

    QString text = tr("Hard fork at block %1 - %2 blocks left. Make sure you run v5.2.0.2 or later.")
        .arg(nFork).arg(nFork - nBestHeight);

    int nOutdated = 0;
    {
        TRY_LOCK(cs_vNodes, lockNodes);
        if (lockNodes)
        {
            BOOST_FOREACH(CNode* pnode, vNodes)
                if (pnode->nVersion != 0 && pnode->nVersion < PROTOCOL_VERSION)
                    nOutdated++;
        }
    }
    if (nOutdated > 0)
        text += " " + tr("%n connected peer(s) run an older protocol version.", "", nOutdated);

    labelForkBanner->setText(text);
    labelForkBanner->setVisible(true);
}

void BitcoinGUI::setNumBlocks(int count, int nTotalBlocks)
{
    updateForkBanner();

    // don't bother showing anything if we have no connection to the network
    if (!clientModel || clientModel->getNumConnections() == 0)
    {
        progressBarLabel->setText(tr("Connecting to the Innova network..."));
        progressBarLabel->setVisible(true);
        progressBar->setVisible(false);
        return;
    }

    QString strStatusBarWarnings = clientModel->getStatusBarWarnings();
    QString tooltip;
    QString nRemainingTime;

    if (nLastBlocks == 0)
    {
        nLastBlocks = pindexBest->nHeight;
    }

        if (count > nLastBlocks && GetTime() - nClientUpdateTime > BPS_PERIOD) {
            dBlocksPerSec = double(count - nLastBlocks) / (GetTime() - nClientUpdateTime);
            nLastBlocks = count;
            nClientUpdateTime = GetTime();
        }
        // The chain keeps growing while we sync, so only the excess rate closes the gap.
        const double dGain = dBlocksPerSec - 1.0 / std::max(1, (int)GetTargetSpacingForHeight(count + 1));
        if (dGain > 0.05) {
            const qint64 nSecs = (qint64)((nTotalBlocks - count) / dGain);
            nRemainingTime = nSecs >= 86400
                ? tr("%1d %2h").arg(nSecs / 86400).arg((nSecs % 86400) / 3600)
                : QDateTime::fromSecsSinceEpoch(nSecs).toUTC().toString("hh'h'mm'm'");
        }

          QDateTime lastBlockDate = clientModel->getLastBlockDate();
          int secs = lastBlockDate.secsTo(QDateTime::currentDateTime());
          QString text;
          if(secs <= 0)
          {
              // Fully up to date. Leave text empty.
          }
          else if(secs < 60)
          {
              text = tr("%n second(s) ago","",secs);
          }
          else if(secs < 60*60)
          {
              text = tr("%n minute(s) ago","",secs/60);
          }
          else if(secs < 24*60*60)
          {
              text = tr("%n hour(s) ago","",secs/(60*60));
          }
          else
          {
              text = tr("%n day(s) ago","",secs/(60*60*24));
          }

          // An hour-old tip is behind, whatever stuck peers report.
          if (secs > 60*60)
              nTotalBlocks = std::max(nTotalBlocks, count + (int)(secs / std::max(1, (int)GetTargetSpacingForHeight(count + 1))));
          if (IsInitialBlockDownload() || count < nTotalBlocks-30) // if we're in initial download or more than 30 blocks behind
          {
              int nRemainingBlocks = nTotalBlocks - count;
              float nPercentageDone = count / (nTotalBlocks * 0.01f);
              if (strStatusBarWarnings.isEmpty())
        {
            progressBarLabel->setText(tr("Synchronizing with the network..."));
            progressBarLabel->setVisible(true);
            if (!nRemainingTime.isEmpty())
                progressBar->setFormat(tr("~%1 block(s) remaining (est: %2 at %3 blocks/sec)").arg(nRemainingBlocks).arg(nRemainingTime).arg(QString::number(dBlocksPerSec, 'f', dBlocksPerSec < 10 ? 1 : 0)));
            else
                progressBar->setFormat(tr("~%1 block(s) remaining").arg(nRemainingBlocks));
            progressBar->setMaximum(nTotalBlocks);
            progressBar->setValue(count);
            progressBar->setVisible(true);
        }

        tooltip = tr("Catching up...") + QString("<br>") + tooltip;

        if (GetTimeMicros() > nLastUpdateTime + 27000) { // 27ms per spinner frame = 1 sec per 'spin'
            labelBlocksIcon->setPixmap(StatusPixmap(QIcon(QString(":/movies/res/movies/spinner-%1.png").arg(spinnerFrame, 3, 10, QChar('0')))));
            spinnerFrame = (spinnerFrame + 1) % 36;
            nLastUpdateTime = GetTimeMicros();
        }

        overviewPage->showOutOfSyncWarning(true);

        tooltip = tr("Downloaded %1 of %2 blocks of transaction history (%3% done).").arg(count).arg(nTotalBlocks).arg(nPercentageDone, 0, 'f', 2);
    }
    else
    {
        if (strStatusBarWarnings.isEmpty())
        {
            progressBarLabel->setVisible(false);
        }

            tooltip = tr("Up to date") + QString(".<br>") + tooltip;
            labelBlocksIcon->setPixmap(StatusPixmap(QIcon(":/icons/synced")));
            overviewPage->showOutOfSyncWarning(false);
            progressBar->setVisible(false);
            tooltip = tr("Downloaded %1 blocks of transaction history.").arg(count);
        }

        if (!strStatusBarWarnings.isEmpty())
        {
            progressBarLabel->setText(strStatusBarWarnings);
            progressBarLabel->setVisible(true);
            progressBar->setVisible(false);
        }

        ClientModel::DAGStatus dagStatus = clientModel->getDAGStatus();
        tooltip += QString("<br>");
        if (dagStatus.lockBusy)
        {
            tooltip += tr("IDAG: updating...");
        }
        else if (dagStatus.valid)
        {
            if (!dagStatus.active)
            {
                tooltip += tr("IDAG: not active (fork height %1)").arg(dagStatus.dagForkHeight);
            }
            else
            {
                tooltip += tr("IDAG: %1 active").arg(dagStatus.orderingAlgorithm);
                tooltip += QString("<br>") + tr("DAG tips: %1").arg(dagStatus.tipCount);
                tooltip += QString("<br>") + tr("Inferred k: %1").arg(
                    dagStatus.dagKnightActive
                        ? (dagStatus.inferredKError ? tr("unavailable") : QString::number(dagStatus.inferredK))
                        : tr("N/A"));
                tooltip += QString("<br>") + tr("Adaptive block limit: %1 bytes").arg(dagStatus.adaptiveBlockLimit);
            }
        }

        if(!text.isEmpty())
        {
            tooltip += QString("<br>");
            tooltip += tr("Last received block was generated %1.").arg(text);
        }

        // Don't word-wrap this (fixed-width) tooltip
        tooltip = QString("<nobr>") + tooltip + QString("</nobr>");

        labelBlocksIcon->setToolTip(tooltip);
        progressBarLabel->setToolTip(tooltip);
        progressBar->setToolTip(tooltip);
}

void BitcoinGUI::error(const QString &title, const QString &message, bool modal)
{
    if(modal)
    {
        QMessageBox box(QMessageBox::Critical, title, message, QMessageBox::Ok, this);
        box.setTextFormat(Qt::PlainText);
        box.exec();
    } else {
        notificator->notify(Notificator::Critical, title, message);
    }
}

void BitcoinGUI::resizeEvent(QResizeEvent *e)
{
    QMainWindow::resizeEvent(e);
    fitSidebar();
}

// Shrink sidebar icons, then drop the logo, so every action fits the window height.
void BitcoinGUI::fitSidebar()
{
    if (!mainToolbar || !mainIconAction || mainToolbar->orientation() != Qt::Vertical)
        return;
    const int avail = mainToolbar->height();
    const int sizes[] = {24, 20, 16};
    for (int pass = 0; pass < 2; ++pass) {
        mainIconAction->setVisible(pass == 0);
        for (int px : sizes) {
            mainToolbar->setIconSize(QSize(px, px));
            if (mainToolbar->sizeHint().height() <= avail)
                return;
        }
    }
}

void BitcoinGUI::changeEvent(QEvent *e)
{
    QMainWindow::changeEvent(e);
#ifndef Q_OS_MAC // Ignored on Mac
    if(e->type() == QEvent::WindowStateChange)
    {
        if(clientModel && clientModel->getOptionsModel()->getMinimizeToTray())
        {
            QWindowStateChangeEvent *wsevt = static_cast<QWindowStateChangeEvent*>(e);
            if(!(wsevt->oldState() & Qt::WindowMinimized) && isMinimized())
            {
                QTimer::singleShot(0, this, SLOT(hide()));
                e->ignore();
            }
        }
    }
#endif
}

void BitcoinGUI::closeEvent(QCloseEvent *event)
{
    if(clientModel)
    {
#ifndef Q_OS_MAC // Ignored on Mac
        if(!clientModel->getOptionsModel()->getMinimizeToTray() &&
           !clientModel->getOptionsModel()->getMinimizeOnClose())
        {
            qApp->quit();
        }
#endif
    }
    QMainWindow::closeEvent(event);
}

void BitcoinGUI::askFee(qint64 nFeeRequired, bool *payFee)
{
    QString strMessage =
        tr("This transaction is over the size limit.  You can still send it for a fee of %1, "
          "which goes to the nodes that process your transaction and helps to support the network.  "
          "Do you want to pay the fee?").arg(
                BitcoinUnits::formatWithUnit(BitcoinUnits::BTC, nFeeRequired));
    QMessageBox::StandardButton retval = QMessageBox::question(
          this, tr("Confirm transaction fee"), strMessage,
          QMessageBox::Yes|QMessageBox::Cancel, QMessageBox::Yes);
    *payFee = (retval == QMessageBox::Yes);
}

void BitcoinGUI::incomingTransaction(const QModelIndex & parent, int start, int end)
{
    if(!walletModel || !clientModel)
        return;
    TransactionTableModel *ttm = walletModel->getTransactionTableModel();
    qint64 amount = ttm->index(start, TransactionTableModel::Amount, parent)
                    .data(Qt::EditRole).toULongLong();
    if(!clientModel->inInitialBlockDownload())
    {
        // At one block a second a busy wallet would pop a notification each block: after
        // three in 15 s, hold the rest and show one summary.
        const qint64 nNow = QDateTime::currentMSecsSinceEpoch();
        while (!notifyTimes.isEmpty() && nNow - notifyTimes.first() > 15000)
            notifyTimes.removeFirst();
        if (notifyTimes.size() >= 3)
        {
            if (nNotifyHeld++ == 0)
                QTimer::singleShot(15000, this, SLOT(flushHeldNotifications()));
            nNotifyHeldAmount += amount;
            return;
        }
        notifyTimes.append(nNow);

        QString date = ttm->index(start, TransactionTableModel::Date, parent)
                        .data().toString();
        QString type = ttm->index(start, TransactionTableModel::Type, parent)
                        .data().toString();
        QString address = ttm->index(start, TransactionTableModel::ToAddress, parent)
                        .data().toString();
        QIcon icon = qvariant_cast<QIcon>(ttm->index(start,
                            TransactionTableModel::ToAddress, parent)
                        .data(Qt::DecorationRole));

        notificator->notify(Notificator::Information,
                            (amount)<0 ? tr("Sent transaction") :
                                         tr("Incoming transaction"),
                              tr("Date: %1\n"
                                 "Amount: %2\n"
                                 "Type: %3\n"
                                 "Address: %4\n")
                              .arg(date)
                              .arg(BitcoinUnits::formatWithUnit(walletModel->getOptionsModel()->getDisplayUnit(), amount, true))
                              .arg(type)
                              .arg(address), icon);
    }
}

void BitcoinGUI::flushHeldNotifications()
{
    if (nNotifyHeld == 0 || !walletModel)
        return;
    notificator->notify(Notificator::Information, tr("Transactions"),
                        tr("%n more transaction(s), total %1", "", nNotifyHeld)
                        .arg(BitcoinUnits::formatWithUnit(walletModel->getOptionsModel()->getDisplayUnit(), nNotifyHeldAmount, true)));
    nNotifyHeld = 0;
    nNotifyHeldAmount = 0;
}

void BitcoinGUI::incomingMessage(const QModelIndex & parent, int start, int end)
{
    if(!messageModel)
        return;

    MessageModel *mm = messageModel;

    if (mm->index(start, MessageModel::TypeInt, parent).data().toInt() == MessageTableEntry::Received)
    {
        QString from_address  = mm->index(start, MessageModel::FromAddress,      parent).data().toString();
        QString message       = mm->index(start, MessageModel::Message,          parent).data().toString();
        // Plain text only; the notifier never interprets the sender's markup.
        QString messageText = message.simplified();
        if (ChatWidget::isFileMessage(messageText))
            messageText = tr("[File attachment]");
        else if (messageText.length() > 120)
            messageText = messageText.left(120) + QString::fromUtf8("\xE2\x80\xA6");
        notificator->notify(Notificator::Information,
                            tr("Nyx Messenger"),
                            tr("From %1:\n%2").arg(from_address, messageText));
    };
}

void BitcoinGUI::showDebugWindow()
{
    rpcConsole->showNormal();
    rpcConsole->show();
    rpcConsole->raise();
    rpcConsole->activateWindow();
}

void BitcoinGUI::showInfo()
{
    rpcConsole->setTabFocus(RPCConsole::TAB_INFO);
    showDebugWindow();
}

void BitcoinGUI::showConsole()
{
    rpcConsole->setTabFocus(RPCConsole::TAB_CONSOLE);
    showDebugWindow();
}

void BitcoinGUI::showGraph()
{
    rpcConsole->setTabFocus(RPCConsole::TAB_GRAPH);
    showDebugWindow();
}

void BitcoinGUI::showPeer()
{
    rpcConsole->setTabFocus(RPCConsole::TAB_PEER);
    showDebugWindow();
}

void BitcoinGUI::showConfEditor()
{
    boost::filesystem::path pathConfig = GetConfigFile();

    /* Open innova.conf with the associated application */
    if (boost::filesystem::exists(pathConfig)) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(QString::fromStdString(pathConfig.string())));
	} else {
		QMessageBox::warning(this, tr("No innova.conf"),
        tr("Your innova.conf does not exist! Please create one in your Innova data directory."),
        QMessageBox::Ok, QMessageBox::Ok);
	}
	//GUIUtil::openConfigfile();

}

void BitcoinGUI::showMNConfEditor()
{
    boost::filesystem::path pathMNConfig = GetCollateralnodeConfigFile();

    /* Open collateralnode.conf with the associated application */
    if (boost::filesystem::exists(pathMNConfig)) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(QString::fromStdString(pathMNConfig.string())));
	} else {
		QMessageBox::warning(this, tr("No collateralnode.conf"),
        tr("Your collateralnode.conf does not exist! Please create one in your Innova data directory."),
        QMessageBox::Ok, QMessageBox::Ok);
	}
    //GUIUtil::openMNConfigfile();
}

void BitcoinGUI::gotoOverviewPage()
{
    overviewAction->setChecked(true);
    centralWidget->setCurrentWidget(overviewPage);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::gotoMarketBrowser()
{
    marketAction->setChecked(true);
    centralWidget->setCurrentWidget(marketBrowser);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);

}

void BitcoinGUI::gotoManageNamesPage()
{
    manageNamesAction->setChecked(true);
    centralWidget->setCurrentWidget(manageNamesPage);

    exportAction->setEnabled(true);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
    connect(exportAction, SIGNAL(triggered()), manageNamesPage, SLOT(exportClicked()));
}

void BitcoinGUI::gotoProofOfImagePage()
{
    proofOfImageAction->setChecked(true);
    centralWidget->setCurrentWidget(proofOfImagePage);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::gotoHyperfilePage()
{
    hyperfileAction->setChecked(true);
    centralWidget->setCurrentWidget(hyperfilePage);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::gotoStakingPage()
{
    stakingAction->setChecked(true);
    centralWidget->setCurrentWidget(stakingPage);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::gotoCollateralnodeManagerPage()
{
    collateralnodeManagerAction->setChecked(true);
    centralWidget->setCurrentWidget(collateralnodeManagerPage);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::gotoMultisigPage()
{
    multisigPage->show();
    multisigPage->setFocus();
}

void BitcoinGUI::gotoMintingPage()
{
    mintingAction->setChecked(true);
    centralWidget->setCurrentWidget(mintingPage);

    exportAction->setEnabled(true);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
    connect(exportAction, SIGNAL(triggered()), mintingView, SLOT(exportClicked()));
}

void BitcoinGUI::gotoBlockBrowser()
{
    blockAction->setChecked(true);
    centralWidget->setCurrentWidget(blockBrowser);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::gotoStatisticsPage()
{
    statisticsAction->setChecked(true);
    centralWidget->setCurrentWidget(statisticsPage);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::gotoIDAGPage()
{
    idagAction->setChecked(true);
    centralWidget->setCurrentWidget(idagPage);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::gotoHistoryPage()
{
    historyAction->setChecked(true);
    centralWidget->setCurrentWidget(transactionsPage);

    exportAction->setEnabled(true);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
    connect(exportAction, SIGNAL(triggered()), transactionView, SLOT(exportClicked()));
}

void BitcoinGUI::gotoAddressBookPage()
{
    addressBookAction->setChecked(true);
    centralWidget->setCurrentWidget(addressBookPage);

    exportAction->setEnabled(true);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
    connect(exportAction, SIGNAL(triggered()), addressBookPage, SLOT(exportClicked()));
}

void BitcoinGUI::gotoReceiveCoinsPage()
{
    receiveCoinsAction->setChecked(true);
    centralWidget->setCurrentWidget(receiveCoinsPage);

    exportAction->setEnabled(true);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
    connect(exportAction, SIGNAL(triggered()), receiveCoinsPage, SLOT(exportClicked()));
}

void BitcoinGUI::gotoSendCoinsPage()
{
    sendCoinsAction->setChecked(true);
    centralWidget->setCurrentWidget(sendCoinsPage);

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::gotoMessagePage()
{
    messageAction->setChecked(true);
    centralWidget->setCurrentWidget(chatWidget);

    // Read the live state on every entry rather than snapshotting it once at
    // construction: smsgenable/smsgdisable can flip it while the GUI is up.
    chatWidget->refreshMessagingEnabled();
    updateMessagingActionState();

    exportAction->setEnabled(false);
    disconnect(exportAction, SIGNAL(triggered()), 0, 0);
}

void BitcoinGUI::updateMessagingActionState()
{
    if (!messageAction)
        return;

    if (fSecMsgEnabled)
    {
        messageAction->setToolTip(tr("View and Send Encrypted messages"));
        messageAction->setStatusTip(tr("Encrypted Messaging"));
    } else
    {
        messageAction->setToolTip(tr("Encrypted messaging is disabled - set smsg=1 in innova.conf to enable it"));
        messageAction->setStatusTip(tr("Encrypted Messaging (disabled)"));
    }
}
void BitcoinGUI::gotoSignMessageTab(QString addr)
{
    // call show() in showTab_SM()
    signVerifyMessageDialog->showTab_SM(true);

    if(!addr.isEmpty())
        signVerifyMessageDialog->setAddress_SM(addr);
}

void BitcoinGUI::gotoVerifyMessageTab(QString addr)
{
    // call show() in showTab_VM()
    signVerifyMessageDialog->showTab_VM(true);

    if(!addr.isEmpty())
        signVerifyMessageDialog->setAddress_VM(addr);
}

void BitcoinGUI::dragEnterEvent(QDragEnterEvent *event)
{
    // Accept only URIs
    if(event->mimeData()->hasUrls())
        event->acceptProposedAction();
}

void BitcoinGUI::dropEvent(QDropEvent *event)
{
    if(event->mimeData()->hasUrls())
    {
        int nValidUrisFound = 0;
        QList<QUrl> uris = event->mimeData()->urls();
        foreach(const QUrl &uri, uris)
        {
            if (sendCoinsPage->handleURI(uri.toString()))
                nValidUrisFound++;
        }

        // if valid URIs were found
        if (nValidUrisFound)
            gotoSendCoinsPage();
        else
            notificator->notify(Notificator::Warning, tr("URI handling"), tr("URI can not be parsed! This can be caused by an invalid Innova address or malformed URI parameters."));
    }

    event->acceptProposedAction();
}

void BitcoinGUI::handleURI(QString strURI)
{
    // Another program handed this over; the user decides whether it becomes a recipient.
    showNormalIfMinimized();
    if (QMessageBox::question(this, tr("Payment request"),
            tr("Another program asked to add this payment to the send page:\n\n%1\n\nAdd it?").arg(strURI.left(512)),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return;
    // URI has to be valid
    if (sendCoinsPage->handleURI(strURI))
    {
        showNormalIfMinimized();
        gotoSendCoinsPage();
    }
    else
        notificator->notify(Notificator::Warning, tr("URI handling"), tr("URI can not be parsed! This can be caused by an invalid Innova address or malformed URI parameters."));
}


void BitcoinGUI::mainToolbarOrientation(Qt::Orientation orientation)
{


    if(orientation == Qt::Horizontal)
    {
        mainIcon->setPixmap(QPixmap(":images/horizontal"));
        mainIcon->setAlignment(Qt::AlignLeft);
        mainIcon->show();
        mainToolbar->setToolButtonStyle(Qt::ToolButtonTextUnderIcon);
        mainToolbar->setStyleSheet("");
        messageAction->setIconText(tr("Messages"));
    }
    else
    {
        mainIcon->setPixmap(QPixmap(":images/vertical").scaledToHeight(56, Qt::SmoothTransformation));
        mainIcon->setAlignment(Qt::AlignCenter);
        mainIcon->show();
        mainToolbar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        mainToolbar->setStyleSheet("");
        messageAction->setIconText(tr("Nyx Messenger"));
    }
}

void BitcoinGUI::secondaryToolbarOrientation(Qt::Orientation orientation)
{
    secondaryToolbar->setStyleSheet("");
}

void BitcoinGUI::setEncryptionStatus(int status)
{
    switch(status)
    {
    case WalletModel::Unencrypted:
        labelEncryptionIcon->hide();
        encryptWalletAction->setChecked(false);
        changePassphraseAction->setEnabled(false);
        unlockWalletAction->setVisible(false);
        lockWalletAction->setVisible(false);
        encryptWalletAction->setEnabled(true);
        break;
    case WalletModel::Unlocked:
        disconnect(labelEncryptionIcon, SIGNAL(clicked()), unlockWalletAction, SLOT(trigger()));
        disconnect(labelEncryptionIcon, SIGNAL(clicked()),   lockWalletAction, SLOT(trigger()));
        connect   (labelEncryptionIcon, SIGNAL(clicked()),   lockWalletAction, SLOT(trigger()));

		if (fWalletUnlockStakingOnly)
        {
			labelEncryptionIcon->show();
            labelEncryptionIcon->setPixmap(StatusPixmap(QIcon(":/icons/lock_staking")));
			labelEncryptionIcon->setToolTip(tr("Wallet is <b>encrypted</b> and currently <b>unlocked for staking only</b>"));
        } else
        {
			labelEncryptionIcon->show();
			labelEncryptionIcon->setPixmap(StatusPixmap(QIcon(":/icons/lock_open")));
			labelEncryptionIcon->setToolTip(tr("Wallet is <b>encrypted</b> and currently <b>unlocked</b>"));
        };

        encryptWalletAction->setChecked(true);
        changePassphraseAction->setEnabled(true);
        unlockWalletAction->setVisible(false);
        lockWalletAction->setVisible(true);
        encryptWalletAction->setEnabled(false); 
        break;
    case WalletModel::Locked:
        disconnect(labelEncryptionIcon, SIGNAL(clicked()), unlockWalletAction, SLOT(trigger()));
        disconnect(labelEncryptionIcon, SIGNAL(clicked()),   lockWalletAction, SLOT(trigger()));
        connect   (labelEncryptionIcon, SIGNAL(clicked()), unlockWalletAction, SLOT(trigger()));
        labelEncryptionIcon->show();
        labelEncryptionIcon->setPixmap(StatusPixmap(QIcon(":/icons/lock_closed")));
        labelEncryptionIcon->setToolTip(tr("Wallet is <b>encrypted</b> and currently <b>locked</b>"));
        encryptWalletAction->setChecked(true);
        changePassphraseAction->setEnabled(true);
        unlockWalletAction->setVisible(true);
        lockWalletAction->setVisible(false);
        encryptWalletAction->setEnabled(false); 
        break;
    }
}

void BitcoinGUI::encryptWallet(bool status)
{
    if(!walletModel)
        return;
    AskPassphraseDialog dlg(status ? AskPassphraseDialog::Encrypt:
                                     AskPassphraseDialog::Decrypt, this);
    dlg.setModel(walletModel);
    dlg.exec();

    setEncryptionStatus(walletModel->getEncryptionStatus());
}

void BitcoinGUI::showRecoveryPhrase()
{
    RecoveryPhraseDialog dlg(RecoveryPhraseDialog::ShowPhrase, this);
    dlg.setModel(walletModel);
    dlg.exec();
}

void BitcoinGUI::restoreRecoveryPhrase()
{
    RecoveryPhraseDialog dlg(RecoveryPhraseDialog::RestoreFromPhrase, this);
    dlg.setModel(walletModel);
    dlg.exec();
}

bool fRestartRequested = false;

void BitcoinGUI::scheduleBootstrap()
{
    if (GetBoolArg("-testnet", false) || GetBoolArg("-regtest", false)) {
        QMessageBox::information(this, tr("Bootstrap"), tr("The bootstrap is published for mainnet only."));
        return;
    }
    QMessageBox::StandardButton r = QMessageBox::question(this, tr("Replace chain with bootstrap"),
        tr("Innova will restart, download the bootstrap from the latest release (several GB) and "
           "replace the local chain data with it.\n\n"
           "Your wallet, settings and messages are kept, and the wallet is rescanned. "
           "If the bootstrap fails, the current chain data is kept.\n\nContinue?"),
        QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
    if (r != QMessageBox::Yes)
        return;
    if (!Bootstrap::WriteRequest(GetDataDir(), "")) {
        QMessageBox::critical(this, tr("Bootstrap"), tr("Could not write %1 in the data directory.")
                              .arg(QString::fromStdString(Bootstrap::REQUEST_FILENAME)));
        return;
    }
    fRestartRequested = true;
    qApp->quit();
}

void BitcoinGUI::showIv5Seed()
{
    Iv5SeedDialog dlg(this);
    dlg.setModel(walletModel);
    dlg.exec();
    overviewPage->refreshSeedState();
}

void BitcoinGUI::openMigrate(int nMode)
{
    if (!walletModel)
        return;
    MigrateDialog *dlg = MigrateDialog::open(this, walletModel,
        nMode == MigrateWidget::Choose ? MigrateWidget::Choose : MigrateWidget::All);
    connect(dlg->widget(), SIGNAL(migrated()), this, SLOT(onMigrated()), Qt::UniqueConnection);
}

void BitcoinGUI::openMigrateAll()
{
    openMigrate(MigrateWidget::All);
}

void BitcoinGUI::onMigrated()
{
    if (walletModel)
        walletModel->checkBalanceChanged();
    overviewPage->refreshSeedState();
    if (holdsWidget->isVisible())
        holdsWidget->refresh();
}

// Movable now plus transparent value not yet movable (locked, immature, unconfirmed).
void BitcoinGUI::updateTransparentBadge()
{
    if (!walletModel || !walletModel->getOptionsModel())
        return;
    const qint64 nMovable = qMax<qint64>(0, walletModel->getCachedBalance());
    const qint64 nTotal = nMovable + qMax<qint64>(0, walletModel->getCachedLockedBalance())
                        + qMax<qint64>(0, walletModel->getCachedUnconfirmedBalance())
                        + qMax<qint64>(0, walletModel->getCachedImmatureBalance());
    const int unit = walletModel->getOptionsModel()->getDisplayUnit();
    labelTransparentBadge->setText(tr("Transparent: %1").arg(BitcoinUnits::formatWithUnit(unit, nTotal)));
    labelTransparentBadge->setVisible(nTotal > 0);
    migrateAction->setEnabled(nMovable > 0);
}

void BitcoinGUI::backupWallet()
{
    QString saveDir = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
    QString filename = QFileDialog::getSaveFileName(this, tr("Backup Wallet"), saveDir, tr("Wallet Data (*.dat)"));

    if(filename.isEmpty() || !walletModel)
        return;
    // The copy waits for the wallet file to be free; do that off the GUI thread.
    WalletModel *m = walletModel;
    QPointer<BitcoinGUI> self(this);
    Iv5Rpc::RunLongAsync(this, [m, filename]() { return m->backupWallet(filename); },
                     [self, filename](bool fOk) {
        if (!self)
            return;
        if(!fOk) {
            QMessageBox::warning(self, tr("Backup Failed"), tr("There was an error trying to save your wallet data to %1.").arg(filename));
        } else {
            QMessageBox::information(self, tr("Backup Successful!"), tr("Successfully saved your wallet data to %1.").arg(filename));
        }
    });
}

namespace
{
struct ConsolidateResult
{
    bool fOk = false;
    QString txid, amount, fee, error;
};
}

void BitcoinGUI::consolidateCoins()
{
    if(!walletModel || !walletModel->getWallet())
        return;

    // AvailableCoins and the send wait on cs_main + cs_wallet; run them off the GUI thread.
    CWallet *wallet = walletModel->getWallet();
    Iv5Rpc::RunAsync(this, [wallet]() {
        static const int MAX_CONSOLIDATE_INPUTS = 200;
        if (fShutdown)
            return 0;
        LOCK2(cs_main, wallet->cs_wallet);
        std::vector<COutput> vCoins;
        wallet->AvailableCoins(vCoins, true);
        return std::min((int)vCoins.size(), MAX_CONSOLIDATE_INPUTS);
    }, [this](int nCount) { consolidateConfirm(nCount); });
}

void BitcoinGUI::consolidateConfirm(int nCount)
{
    if(nCount < 2)
    {
        QMessageBox::information(this, tr("Consolidate Coins"),
            tr("Not enough confirmed, spendable outputs to consolidate."));
        return;
    }

    if(QMessageBox::question(this, tr("Consolidate Coins"),
            tr("This merges up to %1 of the wallet's smallest unspent outputs into "
               "one transaction, sent to one of the wallet's own addresses. Continue?").arg(nCount),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return;

    Iv5Rpc::RunLongAsync(this, []() {
        ConsolidateResult r;
        if (fShutdown)
            return r;
        json_spirit::Array params;
        try
        {
            json_spirit::Value result = consolidate(params, false);
            const json_spirit::Object& obj = result.get_obj();
            for (json_spirit::Object::const_iterator it = obj.begin(); it != obj.end(); ++it)
            {
                if (it->name_ == "txid")
                    r.txid = QString::fromStdString(it->value_.get_str());
                else if (it->name_ == "amount")
                    r.amount = QString::fromStdString(json_spirit::write_string(it->value_, false));
                else if (it->name_ == "fee")
                    r.fee = QString::fromStdString(json_spirit::write_string(it->value_, false));
            }
            r.fOk = true;
        }
        catch (json_spirit::Object& objError)
        {
            r.error = QObject::tr("the wallet refused the request without a reason");
            for (json_spirit::Object::const_iterator it = objError.begin(); it != objError.end(); ++it)
                if (it->name_ == "message" && it->value_.type() == json_spirit::str_type)
                    r.error = QString::fromStdString(it->value_.get_str());
        }
        catch (std::exception& e)
        {
            r.error = QString::fromStdString(e.what());
        }
        return r;
    }, [this](const ConsolidateResult& r) {
        if (r.fOk)
            QMessageBox::information(this, tr("Consolidate Coins"),
                tr("Consolidation transaction sent: %1\namount: %2, fee: %3").arg(r.txid, r.amount, r.fee));
        else if (!r.error.isEmpty())
            QMessageBox::warning(this, tr("Consolidate Coins"), r.error);
    });
}

void BitcoinGUI::changePassphrase()
{
    AskPassphraseDialog dlg(AskPassphraseDialog::ChangePass, this);
    dlg.setModel(walletModel);
    dlg.exec();
}

void BitcoinGUI::unlockWallet()
{
    if(!walletModel)
        return;
    if(walletModel->getEncryptionStatus() == WalletModel::Locked)
    {
        AskPassphraseDialog::Mode mode = sender() == unlockWalletAction ?
        AskPassphraseDialog::UnlockStaking : AskPassphraseDialog::Unlock;
        AskPassphraseDialog dlg(mode, this);
        dlg.setModel(walletModel);
        dlg.exec();
    }
}

void BitcoinGUI::lockWallet()
{
    if(!walletModel)
        return;

    walletModel->setWalletLocked(true);
}

void BitcoinGUI::showNormalIfMinimized(bool fToggleHidden)
{
    // activateWindow() (sometimes) helps with keyboard focus on Windows
    if (isHidden())
    {
        show();
        activateWindow();
    }
    else if (isMinimized())
    {
        showNormal();
        activateWindow();
    }
    else if (GUIUtil::isObscured(this))
    {
        raise();
        activateWindow();
    }
    else if(fToggleHidden)
        hide();
}

void BitcoinGUI::toggleHidden()
{
    showNormalIfMinimized(true);
}

void BitcoinGUI::updateWeight()
{
    if (!pwalletMain)
        return;

    nWeight = nLastStakeWeight.load();
}

void BitcoinGUI::updateStakingIcon()
{
    updateWeight();

    if (!pwalletMain)
        return;

    // From the private-finality fork the vote rides a designated note, not transparent weight.
    bool fNoteLane = false;
    int nDesignated = 0, nEligible = 0, nDelay = 0;
    {
        TRY_LOCK(cs_main, lockMain);
        if (!lockMain)
            return;
        TRY_LOCK(pwalletMain->cs_wallet, lockWallet);
        if (!lockWallet)
            return;
        const int nHeight = nBestHeight;
        if (IsPrivateFinalityConfigured() && GetFirstPrivateFinalityEpoch() >= 0 &&
            IsPrivateFinalityActiveForEpoch(GetEpochForHeight(nHeight + 1)))
        {
            fNoteLane = true;
            nDesignated = pwalletMain->CountOwnedDesignatedVoteNotes(
                GetFinalityMinVoteWeight(nHeight + 1), nHeight, nEligible, nDelay);
        }
    }

    bool fHasPeers;
    {
        TRY_LOCK(cs_vNodes, lockNodes);
        if (!lockNodes)
            return; // Skip this update if lock is contended
        fHasPeers = !vNodes.empty();
    }
    const bool fRunning = GetBoolArg("-staking", true) && !pwalletMain->IsLocked() && fHasPeers && !IsInitialBlockDownload();
    if (fNoteLane && fRunning)
    {
        const int nEpoch = GetEpochForHeight(nBestHeight);
        const int nVoted = GetFinalityVoteSchedule().VotedEpoch();
        QString strVote = nVoted == nEpoch ? tr("Voted this epoch (%1).").arg(nEpoch)
                        : nVoted >= 0 ? tr("Last vote: epoch %1 (now %2).").arg(nVoted).arg(nEpoch)
                                      : tr("Waiting for the next epoch boundary to vote.");
        if (nEligible > 0)
        {
            labelStakingIcon->setPixmap(StatusPixmap(QIcon(":/icons/staking_on")));
            labelStakingIcon->setToolTip(tr("Voting on finality with a designated note (%1 eligible).<br>%2").arg(nEligible).arg(strVote));
        }
        else
        {
            labelStakingIcon->setPixmap(StatusPixmap(QIcon(":/icons/staking_off")));
            if (nDesignated > 0 && nDelay > 0)
                labelStakingIcon->setToolTip(tr("Not voting yet: voting note delay, %1 blocks remaining.").arg(nDelay));
            else
                labelStakingIcon->setToolTip(tr("Not voting: transparent finality voting is retired.<br>Prepare a voting note on the Staking page to vote."));
        }
        return;
    }
    if (!fNoteLane && nWeight && GetBoolArg("-staking", true) && pwalletMain && !pwalletMain->IsLocked() && fHasPeers && !IsInitialBlockDownload())
    {
        uint64_t nNetworkWeight = GetPoSKernelPS();
        uint64_t nEstimateTime = (10 * nTargetSpacing) * nNetworkWeight / nWeight;

        QString text;
        if (nEstimateTime < 60)
        {
            text = tr("%n second(s)", "", nEstimateTime);
        }
        else if (nEstimateTime < 60*60)
        {
            text = tr("%n minute(s)", "", nEstimateTime/60);
        }
        else if (nEstimateTime < 24*60*60)
        {
            text = tr("%n hour(s)", "", nEstimateTime/(60*60));
        }
        else if (nEstimateTime < 365*24*60*60)
        {
            text = tr("%n day(s)", "", nEstimateTime/(60*60*24));
        }
        else
        {
            text = tr("more than a year");
        }

        labelStakingIcon->setPixmap(StatusPixmap(QIcon(":/icons/staking_on")));
        if (nBestHeight >= FORK_HEIGHT_DAG)
        {
            const int nEpoch = GetEpochForHeight(nBestHeight);
            const int nVoted = GetFinalityVoteSchedule().VotedEpoch();
            QString strVote = nVoted == nEpoch ? tr("Voted this epoch (%1).").arg(nEpoch)
                            : nVoted >= 0 ? tr("Last vote: epoch %1 (now %2).").arg(nVoted).arg(nEpoch)
                                          : tr("Waiting for the next epoch boundary to vote.");
            labelStakingIcon->setToolTip(tr("Voting on finality.<br>%1<br>Your weight is %2<br>Network weight is %3<br>Expected time to earn reward is %4").arg(strVote).arg(nWeight / COIN).arg(nNetworkWeight / COIN).arg(text));
        }
        else
            labelStakingIcon->setToolTip(tr("Staking.<br>Your weight is %1<br>Network weight is %2<br>Expected time to earn reward is %3").arg(nWeight).arg(nNetworkWeight).arg(text));
    }
    else
    {
        labelStakingIcon->setPixmap(StatusPixmap(QIcon(":/icons/staking_off")));
        if (!GetBoolArg("-staking", true))
            labelStakingIcon->setToolTip(tr("Not staking because staking is disabled"));
        else if (pwalletMain && pwalletMain->IsLocked())
            labelStakingIcon->setToolTip(tr("Wallet is locked. Unlock it for staking (Settings > Unlock Wallet) to vote and earn rewards."));
        else if (!fHasPeers)
            labelStakingIcon->setToolTip(tr("Not staking because wallet is offline"));
        else if (IsInitialBlockDownload())
            labelStakingIcon->setToolTip(tr("Not staking because wallet is syncing"));
        else if (!nWeight)
            labelStakingIcon->setToolTip(tr("Not staking because you don't have mature coins"));
        else
            labelStakingIcon->setToolTip(tr("Not staking"));
    }
}

namespace {
void RenderSettle(int ms)
{
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
}

QString RenderSlug(QString s)
{
    s = s.toLower();
    s.replace(QRegularExpression("[^a-z0-9]+"), "-");
    return s.remove(QRegularExpression("^-+|-+$"));
}
}

void BitcoinGUI::renderAll(const QString& dir)
{
    QDir().mkpath(dir);
    QFile manifest(QDir(dir).filePath("manifest.txt"));
    if (!manifest.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text))
        return;
    QTextStream out(&manifest);
    int nShot = 0;
    QString theme;
    auto save = [&](QWidget* w, const QString& name) {
        RenderSettle(250);
        QString file = QString("%1-%2-%3.png").arg(nShot++, 3, 10, QChar('0')).arg(theme).arg(RenderSlug(name));
        bool fOk = w->grab().save(QDir(dir).filePath(file));
        out << file << "\t" << theme << "\t" << name << (fOk ? "" : "\tFAILED") << "\n";
        out.flush();
    };
    auto tabs = [&](QWidget* root, QWidget* shot, const QString& base) {
        for (QTabWidget* tw : root->findChildren<QTabWidget*>())
        {
            int nCur = tw->currentIndex();
            for (int i = 0; i < tw->count(); ++i)
            {
                tw->setCurrentIndex(i);
                save(shot, base + " / " + tw->tabText(i).remove('&'));
            }
            tw->setCurrentIndex(nCur);
        }
    };
    auto dialog = [&](QDialog* d, const QString& name) {
        d->setAttribute(Qt::WA_DontShowOnScreen, true);
        d->show();
        save(d, name);
        tabs(d, d, name);
        d->hide();
    };

    resize(1280, 800);
    for (bool fDark : {false, true})
    {
        theme = fDark ? "dark" : "light";
        applyTheme(fDark);
        for (int i = 0; i < centralWidget->count(); ++i)
        {
            QWidget* page = centralWidget->widget(i);
            centralWidget->setCurrentIndex(i);
            QString name = page == transactionsPage ? "History" : page == mintingPage ? "Minting"
                         : page == addressBookPage ? "Address book" : page == receiveCoinsPage ? "Receive"
                         : page->objectName().isEmpty() ? page->metaObject()->className() : page->objectName();
            if (page == chatWidget)
            {
                chatWidget->applyMessagingState(false);
                save(this, "Nyx messenger off");
                chatWidget->applyMessagingState(true);
                save(this, "Nyx messenger on");
                chatWidget->refreshMessagingEnabled();
                continue;
            }
            save(this, name);
            tabs(page, this, name);
        }
        centralWidget->setCurrentWidget(overviewPage);

        { OptionsDialog d(this); if (clientModel) d.setModel(clientModel->getOptionsModel()); dialog(&d, "Settings"); }
        { AboutDialog d(this); d.setModel(clientModel); dialog(&d, "About"); }
        { NyxV2Dialog d(this); dialog(&d, "Nyx v2 sessions"); }
        // No wallet model: the secret dialogs never load a phrase or key here.
        { AskPassphraseDialog d(AskPassphraseDialog::Encrypt, this); dialog(&d, "Encrypt wallet"); }
        { AskPassphraseDialog d(AskPassphraseDialog::Unlock, this); dialog(&d, "Unlock wallet"); }
        { AskPassphraseDialog d(AskPassphraseDialog::ChangePass, this); dialog(&d, "Change passphrase"); }
        { RecoveryPhraseDialog d(RecoveryPhraseDialog::ShowPhrase, this); dialog(&d, "Recovery phrase"); }
        { RecoveryPhraseDialog d(RecoveryPhraseDialog::RestoreFromPhrase, this); dialog(&d, "Restore from phrase"); }
        { Iv5SeedDialog d(this); dialog(&d, "Private wallet seed"); }
        if (rpcConsole)
        {
            rpcConsole->setAttribute(Qt::WA_DontShowOnScreen, true);
            rpcConsole->show();
            save(rpcConsole, "Console");
            tabs(rpcConsole, rpcConsole, "Console");
            rpcConsole->hide();
        }
        if (signVerifyMessageDialog)
            dialog(signVerifyMessageDialog, "Sign verify message");
    }
    applyTheme();
    out << "# " << nShot << " images\n";
}
