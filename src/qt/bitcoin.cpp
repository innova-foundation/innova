/*
 * W.J. van der Laan 2011-2012
 */
#include "bitcoingui.h"
#include "rpcconsole.h"
#include "clientmodel.h"
#include "guiwatchdog.h"
#include "iv5rpcbridge.h"
#include "walletmodel.h"
#include "optionsmodel.h"
#include "messagemodel.h"
#include "guiutil.h"
#include "guiconstants.h"
#include "intro.h"
#include "initexecutor.h"
#include "ringsig.h"
#include "init.h"
#include "bootstrap.h"
#include "ui_interface.h"
#include "qtipcserver.h"

#include <QApplication>
#include <QMessageBox>
#include <QPushButton>
#if QT_VERSION < 0x050000
#include <QTextCodec>
#endif
#include <QLocale>
#include <QTranslator>
#include <QSplashScreen>
#include <QtConcurrent/QtConcurrent>
#include <QFuture>
#include <QLibraryInfo>
#include <QEventLoop>
#include <QThread>
#include <QProcess>
#include <QSettings>

#include <boost/interprocess/sync/file_lock.hpp>

#if defined(BITCOIN_NEED_QT_PLUGINS) && !defined(_BITCOIN_QT_PLUGINS_INCLUDED)
#define _BITCOIN_QT_PLUGINS_INCLUDED
#define __INSURE__
#include <QtPlugin>
Q_IMPORT_PLUGIN(qcncodecs)
Q_IMPORT_PLUGIN(qjpcodecs)
Q_IMPORT_PLUGIN(qtwcodecs)
Q_IMPORT_PLUGIN(qkrcodecs)
Q_IMPORT_PLUGIN(qtaccessiblewidgets)
#endif

// Need a global reference for the notifications to find the GUI
static BitcoinGUI *guiref;
static QSplashScreen *splashref;

static void ThreadSafeMessageBox(const std::string& message, const std::string& caption, int style)
{
    // Message from network thread
    if(guiref)
    {
        bool modal = (style & CClientUIInterface::MODAL);
        // in case of modal message, use blocking connection to wait for user to click OK
        QMetaObject::invokeMethod(guiref, "error",
                                   modal ? GUIUtil::blockingGUIThreadConnection() : Qt::QueuedConnection,
                                   Q_ARG(QString, QString::fromStdString(caption)),
                                   Q_ARG(QString, QString::fromStdString(message)),
                                   Q_ARG(bool, modal));
    }
    else
    {
        printf("%s: %s\n", caption.c_str(), message.c_str());
        fprintf(stderr, "%s: %s\n", caption.c_str(), message.c_str());
    }
}

static bool ThreadSafeAskFee(int64_t nFeeRequired, const std::string& strCaption)
{
    if(!guiref)
        return false;
    if(nFeeRequired < MIN_TX_FEE || nFeeRequired <= nTransactionFee || fDaemon)
        return true;
    bool payFee = false;

    QMetaObject::invokeMethod(guiref, "askFee", GUIUtil::blockingGUIThreadConnection(),
                               Q_ARG(qint64, nFeeRequired),
                               Q_ARG(bool*, &payFee));

    return payFee;
}

static void ThreadSafeHandleURI(const std::string& strURI)
{
    if(!guiref)
        return;

    QMetaObject::invokeMethod(guiref, "handleURI", GUIUtil::blockingGUIThreadConnection(),
                               Q_ARG(QString, QString::fromStdString(strURI)));
}

static void InitMessage(const std::string &message)
{
    if(splashref)
    {
        QMetaObject::invokeMethod(splashref, "showMessage", Qt::QueuedConnection,
                                  Q_ARG(QString, QString::fromStdString(message)),
                                  Q_ARG(int, Qt::AlignBottom|Qt::AlignHCenter),
                                  Q_ARG(QColor, QColor(255,255,255)));
    }
}

static void QueueShutdown()
{
    QMetaObject::invokeMethod(QCoreApplication::instance(), "quit", Qt::QueuedConnection);
}

/*
   Translate string to current locale using Qt.
 */
static std::string Translate(const char* psz)
{
    return QCoreApplication::translate("bitcoin-core", psz).toStdString();
}

/* Handle runaway exceptions. Shows a message box with the problem and quits the program.
 */
static void handleRunawayException(std::exception *e)
{
    PrintExceptionContinue(e, "Runaway exception");
    QMessageBox::critical(0, "Runaway exception", BitcoinGUI::tr("A fatal error occurred. Innova can no longer continue safely and will quit.") + QString("\n\n") + QString::fromStdString(strMiscWarning));
    exit(1);
}

#ifndef BITCOIN_QT_TEST
// Another instance holds the datadir: its chain is not this process's to judge
static bool DataDirUnlocked()
{
    boost::filesystem::path pathLock = GetDataDir() / ".lock";
    FILE* f = fopen(pathLock.string().c_str(), "a");
    if (f)
        fclose(f);
    try {
        boost::interprocess::file_lock lock(pathLock.string().c_str());
        if (!lock.try_lock())
            return false;
        lock.unlock();
        return true;
    } catch (const boost::interprocess::interprocess_exception&) {
        return false;
    }
}

int main(int argc, char *argv[])
{
    // Do this early as we don't want to bother initializing if we are just calling IPC
    ipcScanRelay(argc, argv);

#if QT_VERSION < 0x050000
    // Internal string conversion is all UTF-8
    QTextCodec::setCodecForTr(QTextCodec::codecForName("UTF-8"));
    QTextCodec::setCodecForCStrings(QTextCodec::codecForTr());
#endif

    Q_INIT_RESOURCE(bitcoin);

    // High-DPI support (retina / 4K displays). Must be set before the QApplication is
    // constructed. Qt6 scales automatically, so these attributes are Qt5-only.
#if QT_VERSION >= 0x050600 && QT_VERSION < 0x060000
    QApplication::setAttribute(Qt::AA_EnableHighDpiScaling);
    QApplication::setAttribute(Qt::AA_UseHighDpiPixmaps);
#endif

    QApplication app(argc, argv);

    // Application identification (must be set before OptionsModel is initialized,
    // as it is used to locate QSettings)
    app.setOrganizationName("Innova");
    //XXX app.setOrganizationDomain("");
    if(GetBoolArg("-testnet")) // Separate UI settings for testnet
        app.setApplicationName("Innova-Qt-testnet");
    else
        app.setApplicationName("Innova-Qt");

    // Get desired locale (e.g. "de_DE") from command line or use system locale
    QString lang_territory = QString::fromStdString(GetArg("-lang", QLocale::system().name().toStdString()));
    QString lang = lang_territory;
    // Convert to "de" only by truncating "_DE"
    lang.truncate(lang_territory.lastIndexOf('_'));

    QTranslator qtTranslatorBase, qtTranslator, translatorBase, translator;
    // Load language files for configured locale:
    // - First load the translator for the base language, without territory
    // - Then load the more specific locale translator

    // Qt6 renamed QLibraryInfo::location() to path(); the enum name is unchanged.
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
    const QString qtTransPath = QLibraryInfo::path(QLibraryInfo::TranslationsPath);
#else
    const QString qtTransPath = QLibraryInfo::location(QLibraryInfo::TranslationsPath);
#endif

    // Load e.g. qt_de.qm
    if (qtTranslatorBase.load("qt_" + lang, qtTransPath))
        app.installTranslator(&qtTranslatorBase);

    // Load e.g. qt_de_DE.qm
    if (qtTranslator.load("qt_" + lang_territory, qtTransPath))
        app.installTranslator(&qtTranslator);

    // Load e.g. bitcoin_de.qm (shortcut "de" needs to be defined in bitcoin.qrc)
    if (translatorBase.load(lang, ":/translations/"))
        app.installTranslator(&translatorBase);

    // Load e.g. bitcoin_de_DE.qm (shortcut "de_DE" needs to be defined in bitcoin.qrc)
    if (translator.load(lang_territory, ":/translations/"))
        app.installTranslator(&translator);

    // Command-line options take precedence:
    ParseParameters(argc, argv);
    ConfigureMallocArenas();

    // User language is set up: pick a data directory
    Intro::pickDataDirectory();

    // Install global event filter that makes sure that long tooltips can be word-wrapped
    app.installEventFilter(new GUIUtil::ToolTipToRichTextFilter(TOOLTIP_WRAP_THRESHOLD, &app));
    app.installEventFilter(new GUIUtil::DialogGeometryKeeper(&app));

    // ... then bitcoin.conf:
    if (!boost::filesystem::is_directory(GetDataDir(false)))
    {
        QMessageBox::critical(0, "Innova",
                              QObject::tr("Error: Specified data directory \"%1\" does not exist.").arg(QString::fromStdString(mapArgs["-datadir"])));
        return 1;
    }
    ReadConfigFile(mapArgs, mapMultiArgs);

    // ... then GUI settings:
    OptionsModel optionsModel;

    // Subscribe to global signals from core
    uiInterface.ThreadSafeMessageBox.connect(ThreadSafeMessageBox);
    uiInterface.ThreadSafeAskFee.connect(ThreadSafeAskFee);
    uiInterface.ThreadSafeHandleURI.connect(ThreadSafeHandleURI);
    uiInterface.InitMessage.connect(InitMessage);
    uiInterface.QueueShutdown.connect(QueueShutdown);
    uiInterface.Translate.connect(Translate);

    // Show help message immediately after parsing command-line options (for "-lang") and setting locale,
    // but before showing splash screen.
    if (mapArgs.count("-?") || mapArgs.count("--help"))
    {
        GUIUtil::HelpMessageBox help;
        help.showOrPrint();
        return 1;
    }

    // show a persistent splash screen unless it is disabled from flags
    QSplashScreen splash(QPixmap(":/images/splash"), Qt::WindowFlags());
    if (GetBoolArg("-splash", true) && !GetBoolArg("-min"))
    {
        splash.setEnabled(false);
        splash.show();
        splashref = &splash;
    }

    app.processEvents();

    if (!GetBoolArg("-testnet", false) && !GetBoolArg("-regtest", false) &&
        !mapArgs.count("-getbootstrap") && !GetBoolArg("-nobootstrap", false) &&
        !boost::filesystem::exists(GetDataDir() / Bootstrap::REQUEST_FILENAME) &&
        !GetBoolArg("-waitforlock", false) && DataDirUnlocked())
    {
        // The check opens the block index and fetches the release list; keep the splash live.
        int nLocal = 0, nPublished = -1;
        QFuture<Bootstrap::Offer> evaluating = QtConcurrent::run([&nLocal, &nPublished]() {
            return Bootstrap::Evaluate(GetDataDir(), GetTime(), &nLocal, &nPublished, "", 5);
        });
        while (!evaluating.isFinished())
        {
            app.processEvents(QEventLoop::AllEvents, 50);
            QThread::msleep(10);
        }
        Bootstrap::Offer offer = evaluating.result();
        if (splashref && offer != Bootstrap::OFFER_NONE)
            splashref->hide();
        QSettings settings;
        if (offer == Bootstrap::OFFER_BEHIND && nPublished <= settings.value("nBootstrapDeclinedHeight", -1).toInt())
            offer = Bootstrap::OFFER_NONE;
        if (offer == Bootstrap::OFFER_EMPTY)
        {
            QMessageBox box(QMessageBox::Question, "Innova",
                            QObject::tr("No blockchain data was found.\n\n"
                                        "Download the bootstrap from the latest Innova release (several GB, much faster), "
                                        "or sync every block from the network?"));
            QPushButton* bootstrap = box.addButton(QObject::tr("Download bootstrap"), QMessageBox::AcceptRole);
            box.addButton(QObject::tr("Sync from network"), QMessageBox::RejectRole);
            box.setDefaultButton(bootstrap);
            box.exec();
            if (box.clickedButton() == bootstrap)
                SoftSetBoolArg("-getbootstrap", true);
        }
        else if (offer == Bootstrap::OFFER_BEHIND)
        {
            QString strBehind = QObject::tr("Your node is %1 blocks behind.").arg(nPublished - nLocal);
            QMessageBox box(QMessageBox::Question, "Innova",
                            strBehind + "\n\n" +
                            QObject::tr("Replace the partial chain with the bootstrap from the latest Innova release "
                                        "(several GB, much faster)? Your wallet and settings are kept."));
            QPushButton* bootstrap = box.addButton(QObject::tr("Use bootstrap"), QMessageBox::AcceptRole);
            box.addButton(QObject::tr("Keep syncing"), QMessageBox::RejectRole);
            box.setDefaultButton(bootstrap);
            box.exec();
            if (box.clickedButton() == bootstrap)
                Bootstrap::WriteRequest(GetDataDir(), "");
            else
                settings.setValue("nBootstrapDeclinedHeight", nPublished);
        }
        if (splashref && offer != Bootstrap::OFFER_NONE)
            splashref->show();
    }

    app.processEvents();

    app.setQuitOnLastWindowClosed(false);

    try
    {
        // Regenerate startup link, to fix links to old versions
        if (GUIUtil::GetStartOnSystemStartup())
            GUIUtil::SetStartOnSystemStartup(true);

        BitcoinGUI window;
        guiref = &window;
        bool fStartMin = GetBoolArg("-min");
        window.setEnabled(false);
        // Prevent the window from appearing during initialization.
        // On macOS the constructor's calls to setUnifiedTitleAndToolBarOnMac,
        // createMenuBar, statusBar, and createTrayIcon can trigger implicit
        // visibility. Hide it and block any show events until init completes.
        window.setAttribute(Qt::WA_DontShowOnScreen, true);
        window.hide();
        app.processEvents();

        InitExecutor executor;
        QThread initThread;
        executor.moveToThread(&initThread);
        QObject::connect(&initThread, SIGNAL(started()), &executor, SLOT(initialize()));
        QEventLoop initLoop;
        QObject::connect(&executor, SIGNAL(initializeResult(bool)), &initLoop, SLOT(quit()));
        initThread.start();
        initLoop.exec();
        initThread.quit();
        initThread.wait();

        if(executor.success())
        {
            {
                // Put this in a block, so that the Model objects are cleaned up before
                // calling Shutdown().

                if (splashref)
                {
                    // Init has completed, so dismiss the splash now; later InitMessages
                    // overwrite "Done loading", so it cannot be polled for.
                    splashref->finish(&window);
                }

                ClientModel clientModel(&optionsModel);
                WalletModel walletModel(pwalletMain, &optionsModel);
                MessageModel messageModel(pwalletMain, &walletModel);

                window.setClientModel(&clientModel);
                window.setWalletModel(&walletModel);
                window.setMessageModel(&messageModel);

                window.setAttribute(Qt::WA_DontShowOnScreen, false);
                window.setEnabled(true);
                if (fStartMin)
                    window.showMinimized();
                else
                    window.show();
                window.raise();
                window.activateWindow();
                GuiWatchdog::install(&window);
                app.processEvents();

                window.checkTOU();

                if (mapArgs.count("-guirender"))
                {
                    window.renderAll(QString::fromStdString(mapArgs["-guirender"]));
                    StartShutdown();
                }

                // Place this here as guiref has to be defined if we don't want to lose URIs
                ipcInit(argc, argv);

                // A quit queued while the terms dialog held its own event loop
                // is dropped when exec() starts, so entering the main loop here
                // would ignore the stop and run on. Fall through to Shutdown.
                if (!ShutdownRequested())
                    app.exec();

                window.hide();
                Iv5Rpc::WaitIdle();
                window.setClientModel(0);
                window.setWalletModel(0);
                window.setMessageModel(0);
                guiref = 0;
            }

            // Show a persistent splash screen while shutting down
            QSplashScreen splash(QPixmap(":/images/splash"), Qt::WindowFlags());
            splash.setEnabled(false);
            splash.show();
            splashref = &splash;
            uiInterface.InitMessage(_("Innova is shutting down, please do not turn off your computer..."));

            for (RPCConsole* console : window.findChildren<RPCConsole*>())
                console->stopExecutorAndWait();

            // Shutdown the core and its threads, but don't exit Bitcoin-Qt here
            Shutdown(NULL);
            if (fRestartRequested) {
                QStringList args = QCoreApplication::arguments().mid(1);
                if (!args.contains("-waitforlock"))
                    args << "-waitforlock";
                QProcess::startDetached(QCoreApplication::applicationFilePath(), args);
            }
            // Databases are closed; static teardown can abort on locks a stray thread holds.
            fflush(stdout);
            fflush(stderr);
            _exit(ShutdownExitCode());
        }
        else
        {
            return 1;
        }
    } catch (std::exception& e) {
        handleRunawayException(&e);
    } catch (...) {
        handleRunawayException(NULL);
    }
    return 0;
}
#endif // BITCOIN_QT_TEST
