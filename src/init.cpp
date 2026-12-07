// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2017-2021 The Denarius developers
// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "parallelverify.h"
#include "init.h"
#include "ipfsattach.h"
#include "clientversion.h"
#include "nullsend_driver.h"
#include "blockprofile.h"
#include "main.h"
#include "txdb.h"
#include "walletdb.h"
#include "innovarpc.h"
#include "net.h"
#include "init.h"
#include "util.h"
#include "ui_interface.h"
#include "checkpoints.h"
#include "activecollateralnode.h"
#include "collateralnodeconfig.h"
#include "smessage.h"
#include "ringsig.h"
#include "nullsend.h"
#include "idns.h"
#include "bootstrap.h"
#include "zkproof.h"
#include "dandelion.h"
#include "finality.h"
#include "dag.h"
#include "dagknight_shadow.h"
#include "dagheaders.h"
#include "activationdump.h"
#include "privacy_vnext_ffi.h"

#ifdef USE_NATIVETOR
#include "tor/anonymize.h" //Tor native optional integration (Flag -nativetor=1)
#include "idnsdescriptor.h" // NATIVETOR_HOSTNAME_TIMEOUT_SECS
#endif

#include <boost/lexical_cast.hpp>
#include <boost/filesystem.hpp>
#include <boost/filesystem/fstream.hpp>
#include <boost/interprocess/sync/file_lock.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <string>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <atomic>
#include <algorithm>
#include <vector>
#include <cstring>
#include <limits>
#include <cstdlib>

#ifndef WIN32
#include <signal.h>
#include <sys/ioctl.h>
#include <unistd.h>
#else
#include <windows.h>
#include <io.h>
#include <process.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#endif


using namespace std;
namespace fs = boost::filesystem;

CWallet* pwalletMain = NULL;
// Exit status for the final _exit in Shutdown(); an init refusal must report non-zero.
static int nShutdownExitCode = 0;
IDns* idns = NULL;
CClientUIInterface uiInterface;
bool fConfChange;
bool fEnforceCanonical;
bool fMinimizeCoinAge;
unsigned int nNodeLifespan;
unsigned int nDerivationMethodIndex;
unsigned int nMinerSleep;

unsigned short const onion_port = 9089; //Tor Onion Routing Default Port

unsigned int nBlockMaxSize;
unsigned int nBlockPrioritySize;
unsigned int nBlockMinSize;
int64_t nMinTxFee = MIN_TX_FEE;

bool fUseFastIndex;

//////////////////////////////////////////////////////////////////////////////
//
// Shutdown
//

void ExitTimeout(void* parg)
{
#ifdef WIN32
    //MilliSleep(5000);
    sleep(5);
    ExitProcess(0);
#endif
}

void StartShutdown()
{
    // Set before signalling either way: under QT_GUI a nested modal loop never delivers the
    // queued quit, so the UI and bitcoin.cpp poll this flag.
    fRequestShutdown = true;
#ifdef QT_GUI
    // ensure we leave the Qt main loop for a clean GUI exit (Shutdown() is called in bitcoin.cpp afterwards)
    uiInterface.QueueShutdown();
#else
    // Without UI, Shutdown() can simply be started in a new thread
    NewThread(Shutdown, NULL);
#endif
}

int ShutdownExitCode()
{
    return nShutdownExitCode;
}

bool ShutdownRequested()
{
    return fRequestShutdown || fShutdown;
}

static void LogShutdownStep(const char* pszStep, int64_t& nStepStart)
{
    const int64_t nNow = GetTimeMillis();
    printf("Shutdown : %s %" PRId64" ms\n", pszStep, nNow - nStepStart);
    nStepStart = nNow;
}

void Shutdown(void* parg)
{
    static CCriticalSection cs_Shutdown;
    static bool fTaken;
    printf("Shutdown is in progress...\n\n");

    // Make this thread recognisable as the shutdown thread
    RenameThread("innova-shutoff");

    bool fFirstThread = false;
    {
        TRY_LOCK(cs_Shutdown, lockShutdown);
        if (lockShutdown)
        {
            fFirstThread = !fTaken;
            fTaken = true;
        }
    }
    static bool fExit;
    if (fFirstThread)
    {
        fShutdown = true;

        int64_t nStepStart = GetTimeMillis();
        const int64_t nShutdownStart = nStepStart;

        // Before any teardown: a waiter left on the static vote condition variable aborts the
        // process at exit. Not in Finalise(), so a pass holding cs_main can finish.
        StopMixService();
        StopFinalityVoter();
        StopDAGKnightShadow();
        LogShutdownStep("services", nStepStart);

        // Order from here: network threads, validation, block files, index, wallet.
        // Not under cs_main, so a handler inside a block can finish and exit.
        StopNodeThreads();
        LogShutdownStep("network threads", nStepStart);

        // Joined before cs_main: a flusher inside IsInitialBlockDownload() would deadlock.
        StopWalletDBFlushThread();
        LogShutdownStep("wallet flush thread", nStepStart);

        StopParallelVerify();

        {
            // Held to the end of Finalise(): no block connects past this point.
            LOCK(cs_main);
            LogShutdownStep("validation", nStepStart);

            CZKContext::Shutdown();

            if (fHybridSPV && pwalletMain)
            {
                printf("Saving SPV UTXO cache...\n");
                pwalletMain->SaveSPVUtxoCache();
            }

            // Save DAG clean height for incremental rebuild on restart
            if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_DAG)
            {
                CTxDB txdbClean;
                txdbClean.WriteDAGCleanHeight(pindexBest->nHeight);
                printf("IDAG: Saved DAG clean height %d\n", pindexBest->nHeight);
            }
            LogShutdownStep("chain state", nStepStart);

            // Block data is made durable before the index that points at it.
            const bool fBlockFilesSynced = SyncBlockFiles();
            if (!fBlockFilesSynced)
                printf("Shutdown : block files could not be synced; the index is left unsynced\n");
            LogShutdownStep("block files", nStepStart);

            const bool fIndexSynced = fBlockFilesSynced && FlushIBDBatch();
            if (!fIndexSynced)
                printf("Shutdown : the block index could not be synced\n");
            if (fIndexSynced && pindexBest && !IsInitialBlockDownload())
                WriteSyncedMarker(pindexBest->GetBlockTime());
            LogShutdownStep("block index", nStepStart);

            // Make a deferred name-index cursor durable so a clean stop during
            // initial download does not force a rebuild on the next start.
            extern bool HasPendingNameIndexCursor();
            extern bool FlushNameIndexCursorBatch(std::string&);
            bool fNameIndexSynced = true;
            if (HasPendingNameIndexCursor())
            {
                std::string strNameFlushError;
                fNameIndexSynced = FlushNameIndexCursorBatch(strNameFlushError);
                if (!fNameIndexSynced)
                    printf("Shutdown : could not flush the deferred name-index "
                           "cursor (%s); the index rebuilds on restart\n",
                           strNameFlushError.c_str());
            }
            LogShutdownStep("name index", nStepStart);

            if(idns) {
                delete idns;
                idns = NULL;
            }
            const bool fFinalised = Finalise();
            LogShutdownStep("wallet and databases", nStepStart);
            if (fDataDirLockHeld && fSuccessfullyLoaded && fIndexSynced &&
                fNameIndexSynced && fFinalised &&
                !StartupRecoveryActive() && nShutdownExitCode == 0 &&
                !WriteCleanShutdownMarker())
                printf("Shutdown : could not write clean-shutdown marker\n");
        }
        printf("Shutdown : complete in %" PRId64" ms\n", GetTimeMillis() - nShutdownStart);
        // Drop the pid file last, once the databases are flushed and the datadir lock is
        // about to go. Left behind, it names a process that has exited, so anything that
        // reads it to decide whether a node is still running gets a stale answer.
        try
        {
            // Only the process that took the datadir lock owns this file.
            if (fDataDirLockHeld)
                fs::remove(GetPidFile());
        }
        catch (const std::exception& e)
        {
            printf("Shutdown : could not remove the pid file: %s\n", e.what());
        }
        /*
        SecureMsgShutdown();

        mempool.AddTransactionsUpdated(1);
//        CTxDB().Close();
        bitdb.Flush(false);
        StopNode();
        bitdb.Flush(true);
        UnregisterWallet(pwalletMain);
        delete pwalletMain;
        */
        NewThread(ExitTimeout, NULL);
        MilliSleep(50);
        printf("Innova exited\n\n");
        fExit = true;
#ifndef QT_GUI
        // ensure non-UI client gets exited here, but let Bitcoin-Qt reach 'return 0;' in bitcoin.cpp
        // _exit, not exit: databases are closed, and static destruction can abort on locks a
        // still-blocked thread holds.
        fflush(stdout);
        fflush(stderr);
        _exit(nShutdownExitCode);
#endif
    } else
    {
        while (!fExit)
            MilliSleep(500);
        MilliSleep(100);
        ExitThread(0);
    };
}

void HandleSIGTERM(int)
{
    fRequestShutdown = true;
}

void HandleSIGHUP(int)
{
    fReopenDebugLog = true;
}





//////////////////////////////////////////////////////////////////////////////
//
// Start
//
#if !defined(QT_GUI)
namespace
{
class CStartupBanner
{
public:
    CStartupBanner() : fEnabled(false), fAscii(false), fColour(false), fVT(true), fLineOpen(false), fOwnerSet(false), nLastLen(0), nPid(0) {}

    void Init()
    {
        if (fDaemon || !Allowed())
            return;
        Setup();
    }

    // Parent of a forked daemon: show the banner once, then hand over to the background process.
    void Detached(int pid)
    {
        if (!Allowed())
            return;
        Setup();
        if (!fEnabled)
            return;
        nPid = pid;
        LOCK(cs);
        PrintBannerOnce();
        WriteLine((fAscii ? "  #=#=# " : "  ■━■━■ ") + std::string(fAscii ? "running in the background - stop with innova-cli stop" : "running in the background · stop with innova-cli stop"));
        EndLine();
    }

private:
    static bool Allowed()
    {
        return GetBoolArg("-banner", true) && !GetBoolArg("-printtoconsole", false);
    }

    void Setup()
    {
#ifdef WIN32
        if (!_isatty(_fileno(stderr)))
            return;
        HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
        DWORD mode = 0;
        if (h == INVALID_HANDLE_VALUE || !GetConsoleMode(h, &mode) ||
            !SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
        {
            fVT = false;
            fAscii = true;
        }
#else
        if (!isatty(STDERR_FILENO))
            return;
#endif
        const char* term = getenv("TERM");
        fColour = fVT && getenv("NO_COLOR") == NULL && !(term && strcmp(term, "dumb") == 0);
        fEnabled = true;
    }

public:
    void Status(const std::string& msg)
    {
        LOCK(cs);
        if (!fEnabled || !OwnerThread())
            return;
        PrintBannerOnce();
        WriteLine((fAscii ? "  #=#=. " : "  ■━■━□ ") + msg);
    }

    void Ready()
    {
        LOCK(cs);
        if (!fEnabled || !OwnerThread())
            return;
        PrintBannerOnce();
        int nPeers = 0;
        {
            LOCK(cs_vNodes);
            nPeers = (int)vNodes.size();
        }
        const std::string dot = fAscii ? " - " : " · ";
        std::string s = (fAscii ? "  #=#=# " : "  ■━■━■ ") + std::string("ready") + dot +
            strprintf("height %d", nBestHeight) + dot + strprintf("%d peers", nPeers);
        if (IsMergesetConfigured() && nBestHeight < FORK_HEIGHT_MERGESET)
            s += dot + strprintf("fork in %d blocks", FORK_HEIGHT_MERGESET - nBestHeight);
        WriteLine(s);
        EndLine();
        fEnabled = false;
    }

    void End()
    {
        LOCK(cs);
        EndLine();
    }

private:
    static int DisplayWidth(const std::string& s)
    {
        int n = 0;
        for (unsigned char c : s)
            if ((c & 0xC0) != 0x80)
                ++n;
        return n;
    }

    static std::string Truncate(const std::string& s, int cols)
    {
        int n = 0;
        for (size_t i = 0; i < s.size(); ++i)
        {
            if (((unsigned char)s[i] & 0xC0) != 0x80 && ++n > cols)
                return s.substr(0, i);
        }
        return s;
    }

    static std::string ToAscii(const std::string& s)
    {
        static const char* const map[][2] = {
            {"■", "#"}, {"─", "-"}, {"┐", "+"}, {"┘", "+"}, {"├", "+"},
            {"━", "="}, {"□", "."}, {"·", "-"}};
        std::string out = s;
        for (const auto& m : map)
        {
            size_t pos = 0;
            const size_t len = strlen(m[0]);
            while ((pos = out.find(m[0], pos)) != std::string::npos)
            {
                out.replace(pos, len, m[1]);
                pos += 1;
            }
        }
        return out;
    }

    bool OwnerThread()
    {
        if (!fOwnerSet)
        {
            owner = std::this_thread::get_id();
            fOwnerSet = true;
        }
        return owner == std::this_thread::get_id();
    }

    int Columns() const
    {
#ifdef WIN32
        CONSOLE_SCREEN_BUFFER_INFO info;
        if (GetConsoleScreenBufferInfo(GetStdHandle(STD_ERROR_HANDLE), &info))
            return info.srWindow.Right - info.srWindow.Left + 1;
#else
        struct winsize ws;
        if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
            return ws.ws_col;
#endif
        return 80;
    }

    std::string C(const char* code, const std::string& s) const
    {
        return fColour ? std::string("\033[") + code + "m" + s + "\033[0m" : s;
    }

    void PrintBannerOnce()
    {
        if (fBannerDone)
            return;
        fBannerDone = true;

        std::string net = GetBoolArg("-regtest", false) ? "regtest" : (GetBoolArg("-testnet", false) ? "testnet" : "mainnet");
        std::string ver = strprintf("v%d.%d.%d.%d", CLIENT_VERSION_MAJOR, CLIENT_VERSION_MINOR, CLIENT_VERSION_REVISION, CLIENT_VERSION_BUILD);
        std::string datadir = GetDataDir().string();
        const int cols = Columns();

        if (fAscii || cols < 40)
        {
            std::string line = "INNOVA IDAG " + ver + " · " + net + " · " + datadir;
            fprintf(stderr, "%s\n", (fAscii ? ToAscii(line) : line).c_str());
            return;
        }

        // fTestNet/fRegTest are not set yet in the daemon parent
        const int64_t p2pDefault = GetBoolArg("-regtest", false) ? 18444 : (GetBoolArg("-testnet", false) ? 15539 : 14530);
        const int p2p = (int)GetArg("-port", p2pDefault);
        const int rpc = (int)GetArg("-rpcport", (int64_t)(GetBoolArg("-testnet", false) ? 15531 : 14531));
        const char* build =
#ifdef __OPTIMIZE__
            "release";
#else
            "debug";
#endif
        const char* teal = "38;5;37";
        std::vector<std::string> mark = {
            "  ■─┐",
            "     ├─■─┐",
            "  ■─┘    ├─■──■",
            "  ■──────┘",
            "",
            "  I N N O V A · IDAG"};
        std::vector<std::string> data = {
            C("1", "Innova " + ver) + " · " + net + " · " + build,
            C("2", "datadir") + "  " + datadir,
            C("2", "config ") + "  " + GetConfigFile().string(),
            C("2", "log    ") + "  " + (GetDataDir() / "debug.log").string(),
            C("2", "ports  ") + "  " + strprintf("p2p %d · rpc %d · pid %d", p2p, rpc, (nPid ? nPid : (int)getpid())),
            C("2", "help   ") + "  innova-cli help · lists all commands"};

        if (cols < 64)
        {
            for (const std::string& m : mark)
                fprintf(stderr, "%s\n", C(teal, m).c_str());
            for (const std::string& d : data)
                fprintf(stderr, "%s\n", d.c_str());
        }
        else
        {
            for (size_t i = 0; i < mark.size(); ++i)
            {
                std::string pad(22 - DisplayWidth(mark[i]), ' ');
                fprintf(stderr, "%s%s%s\n", C(teal, mark[i]).c_str(), pad.c_str(), data[i].c_str());
            }
        }
        fflush(stderr);
    }

    void WriteLine(const std::string& raw)
    {
        std::string s = Truncate(fAscii ? ToAscii(raw) : raw, Columns() - 1);
        if (fVT)
        {
            fprintf(stderr, "\r\033[2K%s", s.c_str());
        }
        else
        {
            const int w = DisplayWidth(s);
            fprintf(stderr, "\r%s%s", s.c_str(), std::string(nLastLen > w ? nLastLen - w : 0, ' ').c_str());
            nLastLen = w;
        }
        fLineOpen = true;
        fflush(stderr);
    }

    void EndLine()
    {
        if (!fLineOpen)
            return;
        fprintf(stderr, "\n");
        fflush(stderr);
        fLineOpen = false;
        nLastLen = 0;
    }

    CCriticalSection cs;
    int nPid;
    bool fEnabled;
    bool fAscii;
    bool fColour;
    bool fVT;
    bool fLineOpen;
    bool fOwnerSet;
    bool fBannerDone = false;
    int nLastLen;
    std::thread::id owner;
};

CStartupBanner startupBanner;
}

bool AppInit(int argc, char* argv[])
{
    bool fRet = false;
    try
    {
        //
        // Parameters
        //
        // If Qt is used, parameters/bitcoin.conf are parsed in qt/bitcoin.cpp's main()
        ParseParameters(argc, argv);
        ConfigureMallocArenas();
        if (!fs::is_directory(GetDataDir(false)))
        {
            fprintf(stderr, "Error: Specified directory does not exist\n");
            Shutdown(NULL);
        };
        ReadConfigFile(mapArgs, mapMultiArgs);

        // -printactivations must never fork (the daemon parent rewrites innovad.pid). The default
        // config carries daemon=1, so the value is replaced outright rather than soft-set.
        if (GetBoolArg("-printactivations", false))
            SetArg("-daemon", "0");

        if (mapArgs.count("-?") || mapArgs.count("--help"))
        {
            // First part of help message is specific to bitcoind / RPC client
            std::string strUsage = _("Innova version") + " " + FormatFullVersion() + "\n\n" +
                _("Usage:") + "\n" +
                  "  innovad [options]                     " + "\n" +
                  "  innovad [options] <command> [params]  " + _("Send command to -server or innovad") + "\n" +
                  "  innovad [options] help                " + _("List commands") + "\n" +
                  "  innovad [options] help <command>      " + _("Get help for a command") + "\n";

            strUsage += "\n" + HelpMessage();

            fprintf(stdout, "%s", strUsage.c_str());
            return false;
        };

        // Command-line RPC
        for (int i = 1; i < argc; i++)
            if (!IsSwitchChar(argv[i][0]) && !boost::algorithm::istarts_with(argv[i], "innova:"))
                fCommandLine = true;

        if (fCommandLine)
        {
            int ret = CommandLineRPC(argc, argv);
            exit(ret);
        };

#if !defined(WIN32) && !defined(QT_GUI)
    fDaemon = GetBoolArg("-daemon", false);
    if (fDaemon && mapArgs.count("-replayblocks"))
    {
        fprintf(stderr,
                "Error: -replayblocks must run in the foreground so its exit status is authoritative; use -daemon=0\n");
        return false;
    }
    // The parent writes the pid file right after the fork, long before the child reaches
    // the datadir lock, so a second start would overwrite a running node's pid with one
    // the lock is about to refuse. Refuse here, while nothing has been written yet.
    if (fDaemon)
    {
        const pid_t pidRunning = ReadLivePidFile(GetPidFile());
        if (pidRunning > 0)
        {
            fprintf(stderr, "Error: Innova is already running as pid %d in %s\n",
                    (int)pidRunning, GetDataDir().string().c_str());
            return false;
        }

        pid_t pid = fork();
        if (pid < 0)
        {
            fprintf(stderr, "Error: fork() returned %d errno %d\n", pid, errno);
            return false;
        }
        if (pid > 0)
        {
            CreatePidFile(GetPidFile(), pid);
            startupBanner.Detached(pid);
            return true;
        }

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS |
                         OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
        RAND_poll();
#endif

        pid_t sid = setsid();
        if (sid < 0)
            fprintf(stderr, "Error: setsid() returned %d errno %d\n", sid, errno);
    }
#endif

        startupBanner.Init();
        uiInterface.InitMessage.connect([](const std::string& msg) { startupBanner.Status(msg); });
        uiInterface.ThreadSafeMessageBox.connect(
            [](const std::string&, const std::string&, int) { startupBanner.End(); }, boost::signals2::at_front);
        fRet = AppInit2();
        startupBanner.End();
    } catch (std::exception& e)
    {
        startupBanner.End();
        PrintException(&e, "AppInit()");
    } catch (...)
    {
        startupBanner.End();
        PrintException(NULL, "AppInit()");
    };
    if (!fRet)
    {
        // A stop requested during startup is a clean exit
        nShutdownExitCode = fRequestShutdown ? 0 : 1;
        Shutdown(NULL);
    }

    return fRet;
}

#ifndef INNOVA_CLI
extern void noui_connect();
int main(int argc, char* argv[])
{
    bool fRet = false;

    // Connect bitcoind signal handlers
    noui_connect();

    fRet = AppInit(argc, argv);

    if (fRet && fDaemon)
        return 0;

    return 1;
}
#endif
#endif

bool static InitError(const std::string &str)
{
    uiInterface.ThreadSafeMessageBox(str, _("Innova"), CClientUIInterface::OK | CClientUIInterface::MODAL);
    return false;
}

bool static InitWarning(const std::string &str)
{
    uiInterface.ThreadSafeMessageBox(str, _("Innova"), CClientUIInterface::OK | CClientUIInterface::ICON_EXCLAMATION | CClientUIInterface::MODAL);
    return true;
}


bool static Bind(const CService &addr, bool fError = true)
{
    if (IsLimited(addr))
        return false;

    std::string strError;
    if (!BindListenPort(addr, strError))
    {
        if (fError)
            return InitError(strError);
        return false;
    };
    return true;
}

// Core-specific options shared between UI and daemon
std::string HelpMessage()
{
    string strUsage = _("Options:") + "\n" +
        "  -?                     " + _("This help message") + "\n" +
        "  -conf=<file>           " + _("Specify configuration file (default: innova.conf)") + "\n" +
        "  -pid=<file>            " + _("Specify pid file (default: innovad.pid)") + "\n" +
        "  -datadir=<dir>         " + _("Specify data directory") + "\n" +
        "  -wallet=<dir>          " + _("Specify wallet file (within data directory)") + "\n" +
        "  -getbootstrap          " + _("Download and apply the release bootstrap at startup") + "\n" +
        "  -nobootstrap           " + _("Never download a bootstrap, and drop a pending one") + "\n" +
        "  -bootstrapurl=<url>    " + _("Bootstrap manifest URL among the official release assets") + "\n" +
        "  -bootstrapallowuncheckpointed " + _("Accept a bootstrap whose tip is not a checkpoint (testnet and regtest only)") + "\n" +
        "  -bootstrapconnections=<n> " + _("Parallel bootstrap download connections, 1 to 16 (default: 4)") + "\n" +
        "  -bootstrapchunkmb=<n>  " + _("Bootstrap download range size in MB, 1 to 1024 (default: 64)") + "\n" +
        "  -dbcache=<n>           " + _("Set database cache size in megabytes (default: 300 while syncing, 64 once synced)") + "\n" +
        "  -mallocarenas=<n>      " + _("Cap glibc malloc arenas unless MALLOC_ARENA_MAX is set (default: 2)") + "\n" +
        "  -dblogsize=<n>         " + _("Set database disk log size in megabytes (default: 100)") + "\n" +
        "  -nameindexbatch=<n>    " + _("Blocks the name index may defer its cursor over before committing, capped at 30 seconds; 0 commits every block (default: 1000)") + "\n" +
        "  -timeout=<n>           " + _("Specify connection timeout in milliseconds (default: 5000)") + "\n" +
        "  -proxy=<ip:port>       " + _("Connect through socks proxy") + "\n" +
        "  -socks=<n>             " + _("Select the version of socks proxy to use (4-5, default: 5)") + "\n" +
        "  -tor=<ip:port>         " + _("Use proxy to reach tor hidden services (default: same as -proxy)") + "\n"
        "  -dns                   " + _("Allow DNS lookups for -addnode, -seednode and -connect") + "\n" +
        "  -port=<port>           " + _("Listen for connections on <port> (default: 14530 or testnet: 15539)") + "\n" +
        "  -maxconnections=<n>    " + _("Maintain at most <n> connections to peers (default: 125)") + "\n" +
        "  -maxuploadtarget=<n>   " + _("Set a max upload target for your INN node, 100 = 100MB (default: 0 unlimited)") + "\n" +
        "  -addnode=<ip>          " + _("Add a node to connect to and attempt to keep the connection open") + "\n" +
        "  -connect=<ip>          " + _("Connect only to the specified node(s)") + "\n" +
        "  -seednode=<ip>         " + _("Connect to a node to retrieve peer addresses, and disconnect") + "\n" +
        "  -externalip=<ip>       " + _("Specify your own public address") + "\n" +
        "  -onlynet=<net>         " + _("Only connect to nodes in network <net> (IPv4, IPv6 or Tor)") + "\n" +
        "  -discover              " + _("Discover own IP address (default: 1 when listening and no -externalip)") + "\n" +
        "  -listen                " + _("Accept connections from outside (default: 1 if no -proxy or -connect)") + "\n" +
        "  -bind=<addr>           " + _("Bind to given address. Use [host]:port notation for IPv6") + "\n" +
        "  -dnsseed               " + _("Find peers using DNS lookup (default: 1)") + "\n" +
        "  -onionseed             " + _("Find peers using .onion seeds (default: 0 unless -connect)") + "\n" +
        "  -idns                  " + _("Run the IDNS resolver on UDP (default: 1)") + "\n" +
        "  -idnsbindip=<ip>       " + _("IDNS resolver bind address (default: 127.0.0.1)") + "\n" +
        "  -idnsport=<port>       " + _("IDNS resolver port (default: 6565)") + "\n" +
        "  -idnsverbose=<n>       " + _("IDNS resolver log level (default: 0)") + "\n" +
        "  -idnssocks=<ip:port>   " + _("SOCKS5 endpoint used to reach an IDNS rendezvous descriptor's onion service; 0 disables rendezvous dialing (default: the bundled tor on 127.0.0.1:9089 with -nativetor=1, otherwise 127.0.0.1:9050)") + "\n" +
        "  -nativetor=<n>         " + _("Enable or disable Native Tor Onion Node (default: 0)") + "\n" +
        "  -torbridge=<line>      " + _("Reach the tor network through this bridge, e.g. \"obfs4 <ip:port> <fingerprint> cert=... iat-mode=0\"; may be given more than once (default: connect directly)") + "\n" +
        "  -staking               " + _("Stake your coins to support network and gain reward (default: 1)") + "\n" +
        "  -stakingmode=<mode>    " + _("Staking mode: transparent or cold; legacy nullstake/coldprivate are regtest-only pending privacy vNext (default: transparent)") + "\n" +
        "  -finalityvotemode=<m>  " + _("Finality voting lane, one per node per epoch. auto: transparent vote before the private-finality fork, then a note vote with a designated note only; note: note vote with any eligible note; transparent: transparent vote before the fork and no vote after it; nullstake modes act as note after the fork (default: auto)") + "\n" +
        "  -finalityprovision=<n> " + _("Consent to provisioning a designated finality vote note from one transparent address; shielding is one-way (default: 0)") + "\n" +
        "  -finalityvoteanynote=<n> " + _("Treat every eligible note as designated for finality voting under auto (default: 0)") + "\n" +
        "  -regtestvotenotedelay=<n> " + _("Regtest only: first-vote delay, in epochs, of self-shielded notes") + "\n" +
        "  -finalitytallymode=<m> " + _("Hidden finality tally mode: off, committee, auto (default: off)") + "\n" +
        "  -finalitytallypubkey=<key> " + _("Advertise a finality tally committee public key") + "\n" +
        "  -finalitytallyprivkey=<key> " + _("Enable local finality tally share handling with a private key") + "\n" +
        "  -finalitytallythreshold=<m-of-n> " + _("Finality tally committee threshold descriptor") + "\n" +

        "\n" + _("SPV (Light Client) options:") + "\n" +
        "  -spv                   " + _("Run in SPV mode (light client, headers only)") + "\n" +
        "  -spvstartheight=<n>    " + _("Start SPV mode from block height <n> (default: 0)") + "\n" +
        "  -hybridspv             " + _("Run in hybrid SPV mode (optimized for constrained devices like Pi)") + "\n" +
        "  -maxheaders=<n>       " + _("Maximum block headers to keep in memory in SPV mode (default: 50000)") + "\n" +
        "  -spvutxocachesize=<n> " + _("Maximum SPV UTXO cache entries (default: 10000, Pi: 1000)") + "\n" +
        "  -dagheaderssync        " + _("Fetch headers with their coinbase and DAG parents ahead of block bodies from peers that serve them (default: 0)") + "\n" +
        "  -dagheadersserve       " + _("Serve headers with their coinbase and DAG parents to peers (default: 1)") + "\n" +
        "  -dagheaderswindow=<n>  " + _("Maximum headers held ahead of block bodies by -dagheaderssync (default: 100000)") + "\n" +
        "  -cnsyncslots=<n>      " + _("Collateral node slots reserved for sync during IBD (default: 4)") + "\n" +
        "  -mixdir=<onion:port>   " + _("A NullSend v2008 announcement directory; may be given more than once. Seats fetch rounds from these and coordinators upload to them") + "\n" +
        "  -mixproxy=<ip:port>    " + _("SOCKS5 proxy every NullSend v2008 exchange goes through; it must accept per-exchange credentials (default: the bundled tor's with -nativetor, else 127.0.0.1:9050)") + "\n" +
        "  -mixcoordinatorport=<n> " + _("Run a NullSend v2008 coordinator listening on this local port, for an onion service of its own (default: 0, off)") + "\n" +
        "  -mixdirectoryport=<n>  " + _("Run a NullSend v2008 announcement directory listening on this local port, for an onion service of its own (default: 0, off)") + "\n" +
        "  -mixonion=<name>       " + _("The v3 onion name seats dial for this node's coordinator, under an external tor (default: read from the bundled tor's service)") + "\n" +
        "                         " + _("mixsetsetting changes these at runtime and keeps them in mixsettings.conf in the data directory, which takes precedence over innova.conf") + "\n" +
        "  -rpcratelimit=<n>     " + _("RPC requests per second per IP (0=disabled, default: 100)") + "\n" +
        "  -minstakeinterval=<n>  " + _("Minimum time in seconds between successful stakes (default: 30)") + "\n" +
        "  -minersleep=<n>        " + _("Milliseconds between stake attempts. Lowering this param will not result in more stakes. (default: 1000)") + "\n" +
        "  -synctime              " + _("Sync time with other nodes. Disable if time on your system is precise e.g. syncing with NTP (default: 1)") + "\n" +
        "  -banscore=<n>          " + _("Threshold for disconnecting misbehaving peers (default: 100)") + "\n" +
        "  -bantime=<n>           " + _("Number of seconds to keep misbehaving peers from reconnecting (default: 86400)") + "\n" +
        "  -softbantime=<n>       " + _("Number of seconds to keep soft banned peers from reconnecting (default: 3600)") + "\n" +
        "  -maxreceivebuffer=<n>  " + _("Maximum per-connection receive soft buffer, <n>*1000 bytes (default: 50000)") + "\n" +
        "  -maxsendbuffer=<n>     " + _("Maximum per-connection send buffer, <n>*1000 bytes (default: 64000)") + "\n" +
#ifdef USE_UPNP
#if USE_UPNP
        "  -upnp                  " + _("Use UPnP to map the listening port (default: 1 when listening)") + "\n" +
#else
        "  -upnp                  " + _("Use UPnP to map the listening port (default: 0)") + "\n" +
#endif
#endif
        "  -detachdb              " + _("Detach block and address databases. Increases shutdown time (default: 0)") + "\n" +
        "  -paytxfee=<amt>        " + _("Fee per KB to add to transactions you send") + "\n" +
        "  -mininput=<amt>        " + _("When creating transactions, ignore inputs with value less than this (default: 0.01)") + "\n" +
        "  -enablefilerpc         " + _("Allow the RPC commands that read a file path on this machine (proofofdata, hyperfileupload, hyperfilepod, and podverify's file-target form) and publish what they find. Off by default: an RPC caller could otherwise publish any file this node's user can read (default: 0)") + "\n" +
        "  -hyperfilelocal        " + _("Enable Hyperfile IPFS commands (default: 1)") + "\n" +
        "  -ipfsapi=<host:port>   " + _("IPFS HTTP API for Nyx file attachments, normally a local kubo node (default: 127.0.0.1:5001)") + "\n" +
        "  -ipfsfallback=<url>    " + _("IPFS API used when -ipfsapi is unreachable, e.g. a pinning service (default: none)") + "\n" +
        "  -ipfsproxy=<ip:port>   " + _("SOCKS5 proxy for non-loopback IPFS endpoints (default: -tor, else -proxy, else the bundled tor with -nativetor; 0 = none)") + "\n" +
        "  -ipfstimeout=<n>       " + _("Total seconds allowed for one IPFS request (default: 600)") + "\n" +
        "  -ipfsconnecttimeout=<n> " + _("Seconds allowed to connect to an IPFS endpoint (default: 15)") + "\n" +
        "  -ipfsmaxfile=<n>       " + _("Largest file attachment in MiB (default: 100)") + "\n" +
        "  -hyperfileip=<host:port> " + _("IPFS API endpoint Hyperfile uploads through. Its operator sees the file contents and this node's IP. There is no fallback endpoint (default: ipfs.innova-foundation.com:5001)") + "\n" +
#ifdef QT_GUI
        "  -server                " + _("Accept command line and JSON-RPC commands") + "\n" +
#endif
#if !defined(WIN32) && !defined(QT_GUI)
        "  -daemon                " + _("Run in the background as a daemon and accept commands") + "\n" +
#endif
#if !defined(QT_GUI)
        "  -banner                " + _("Show the startup banner and status line on an interactive terminal (default: 1)") + "\n" +
#endif
        "  -testnet               " + _("Use the test network") + "\n" +
        "  -regtest               " + _("Enter regression test mode (instant blocks, no stake age)") + "\n" +
        "  -allowwipednames       " + _("Allow name registrations and updates whose term the IDNS reset would wipe (default: 0)") + "\n" +
        "  -debug                 " + _("Output extra debugging information. Implies all other -debug* options") + "\n" +
        "  -debugnet              " + _("Output extra network debugging information") + "\n" +
        "  -debugchain            " + _("Output extra blockchain debugging information") + "\n" +
        "  -logtimestamps         " + _("Prepend debug output with timestamp") + "\n" +
        "  -shrinkdebugfile       " + _("Shrink debug.log file on client startup (default: 1 when no -debug)") + "\n" +
        "  -printtoconsole        " + _("Send trace/debug info to console instead of debug.log file") + "\n" +
#ifdef WIN32
        "  -printtodebugger       " + _("Send trace/debug info to debugger") + "\n" +
#endif
        "  -rpcuser=<user>        " + _("Username for JSON-RPC connections") + "\n" +
        "  -rpcpassword=<pw>      " + _("Password for JSON-RPC connections") + "\n" +
        "  -rpcport=<port>        " + _("Listen for JSON-RPC connections on <port> (default: 14531 or testnet: 15531)") + "\n" +
        "  -rpcthreads=<n>        " + _("Maximum concurrent JSON-RPC connections (default: 32)") + "\n" +
        "  -par=<n>               " + _("Block verification threads (0 = one per core, <0 = leave that many cores free, default: 0)") + "\n" +
        "  -rpcallowip=<ip>       " + _("Allow JSON-RPC connections from specified IP address") + "\n" +
        "  -rpcconnect=<ip>       " + _("Send commands to node running on <ip> (default: 127.0.0.1)") + "\n" +
        "  -disablerpchelp        " + _("Disable full RPC command listing in help (security)") + "\n" +
        "  -blocknotify=<cmd>     " + _("Execute command when the best block changes (%s in cmd is replaced by block hash)") + "\n" +
        "  -walletnotify=<cmd>    " + _("Execute command when a wallet transaction changes (%s in cmd is replaced by TxID)") + "\n" +
        "  -confchange            " + _("Require a confirmations for change (default: 0)") + "\n" +
        "  -enforcecanonical      " + _("Enforce transaction scripts to use canonical PUSH operators (default: 1)") + "\n" +
        "  -upgradewallet         " + _("Upgrade wallet to latest format") + "\n" +
        "  -keypool=<n>           " + _("Set key pool size to <n> (default: 100)") + "\n" +
        "  -transparentgaplimit=<n> " + _("Derived transparent keys kept past the highest one used, for phrase restores (default: 1000)") + "\n" +
        "  -rescan                " + _("Rescan the block chain for missing wallet transactions") + "\n" +
        "  -reindex               " + _("Rebuild the chain database from the local blk*.dat files; an interrupted reindex resumes at the next start") + "\n" +
        "  -repairstalltimeout=<n> " + _("Fail startup block data repair after <n> seconds without a block (default: 1800)") + "\n" +
        "  -zapwallettxes         " + _("Clear list of wallet transactions (diagnostic tool; implies -rescan)") + "\n" +
        "  -salvagewallet         " + _("Attempt to recover private keys from a corrupt wallet.dat") + "\n" +
        "  -statedigestinterval=<n> " + _("Append a chain state digest every n blocks (default: 0, off)") + "\n" +
        "  -statedigestfile=<path> " + _("State digest output (default: <datadir>/statedigest.jsonl)") + "\n" +
        "  -checkblocks=<n>       " + _("How many blocks to check at startup (default: 288, 0 = all)") + "\n" +
        "  -poolaudit             " + _("Recompute the shielded pool balances from the chain in the background after startup (default: 1)") + "\n" +
        "  -checklevel=<n>        " + _("How thorough the block verification is (0-1, default: 1)") + "\n" +
        "  -maxreorgdepth=<n>     " + _("Local maximum post-DAG reorganization depth outside sync (default: 1440, 0 disables)") + "\n" +
        "  -rebuildforwardlinks   " + _("Force a main-chain forward-link rebuild at startup (now automatic; retained for forcing)") + "\n" +
        "  -loadblock=<file>      " + _("Imports blocks from external blk000?.dat file") + "\n" +
        "  -replayblocks=<dir>    " + _("Replay every blkNNNN.dat in <dir> through full validation (requires -replayexpectedheight/-replayexpectedhash), then exit") + "\n" +
        "  -replayexpectedheight=<n> " + _("Required trusted terminal height for -replayblocks") + "\n" +
        "  -replayexpectedhash=<hex> " + _("Required trusted terminal block hash for -replayblocks") + "\n" +
        "  -fullreplayverify      " + _("Force full ECDSA verification of all historic blocks (no checkpoint signature skip)") + "\n" +
        "  -acceptepochstate      " + _("Grandfather epoch-state records under an older schema marker: pre-marker records as deterministic, and schema V3/V4 records as V5 when every record already names an epoch boundary; otherwise resync") + "\n" +
        "  -regtestboundaryb=<n>  " + _("Regtest only: Boundary-B rehearsal activation height") + "\n" +
        "  -poolaudittestoffset=<n> " + _("Regtest only: add n satoshis to the recorded IV5 pool balance the audit reads") + "\n" +
        "  -regtestidnsreset=<n>  " + _("Regtest only: IDNS name-reset rehearsal height (default: 0, no reset)") + "\n" +
        "  -regtestmstimestamp=<n> " + _("Regtest only: millisecond block-timestamp activation height (default: 9)") + "\n" +
        "  -regtestcnpayments=<n>  " + _("Regtest only: collateralnode payment and enforcement activation height (default: 0, payments disabled)") + "\n" +
        "  -regtestcoldstaking=<n> " + _("Regtest only: cold-staking (P2CS) activation height (default: 0, gate stays at block 1)") + "\n" +
        "  -regtestsupplycapheight=<n> " + _("Regtest only: total-supply-cap activation height") + "\n" +
        "  -regtestsupplycap=<n>  " + _("Regtest only: total-supply cap in satoshi (default MAX_MONEY)") + "\n" +
        "  -regtestiv5feenote=<n>  " + _("Regtest only: IV5 fee-note / unshield-retirement activation height") + "\n" +
        "  -regtestiv5notevote=<n>  " + _("Regtest only: IV5 note-weighted finality voting activation height") + "\n" +
        "  -regtestmergeset=<n>     " + _("Regtest only: mergeset acceptance activation height (an epoch's first height)") + "\n" +
        "  -regtestcnpayee=<n>     " + _("Regtest only: deterministic CN payee activation height (default: 711)") + "\n" +
        "  -regtestidnscommit=<n>  " + _("Regtest only: IDNS commit/reveal and short-name premium activation height") + "\n" +
        "  -regtestprivatefinality=<n> " + _("Regtest only: private finality activation height; epochs opening at or above it count note votes only (default: unset)") + "\n" +
        "  -regtestdagwork=<n>     " + _("Regtest only: work-weighted fork choice activation height (default: unset)") + "\n" +
        "  -regtestdagprunedepth=<n> " + _("Regtest only: DAG prune depth (default: 100000)") + "\n" +
        "  -regtestdagknightshadowheight=<n> " + _("Regtest only: first height the DAGKnight shadow runs at (default: DAG height)") + "\n" +
        "  -regtestdagknightconsensus=<n> " + _("Regtest only: DAGKnight parent selection and fork choice in consensus from this height (default: unset)") + "\n" +
        "  -dagknightshadow        " + _("Run DAGKnight parent selection in shadow mode on a background thread; no consensus effect (default: 1)") + "\n" +
        "  -dagknightshadowrule=<r> " + _("Shadow rule: innova (N4 + N10), innova_n4b or innova_r5 (default: innova)") + "\n" +
        "  -dagknightshadowtimeout=<ms> " + _("Abort a shadow run after this long (default: 2000)") + "\n" +
        "  -dagknightshadowmaxmb=<n> " + _("Abort a shadow run above this much memory (default: 64)") + "\n" +
        "  -regtestkillatdagrecord=<n> " + _("Regtest only: exit inside the Nth DAG link/record batch (crash injection)") + "\n" +
        "  -regtestcnpayeedropundo=<n> " + _("Regtest only: drop the newest <n> CN payee undo records at startup (state too with -regtestcnpayeedropstate)") + "\n" +
        "  -regtestmigration=<n>    " + _("Regtest only: fee-exempt migration activation height") + "\n" +
        "  -mergesetpayee=<address> " + _("Address a merged copy of this node's blocks is paid to (default: the block's payout)") + "\n" +
        "  -regtestiv5rehearsal   " + _("Regtest only: treat vNext as consensus ready for state-transition rehearsal (no IV5 verifier)") + "\n" +
        "  -regtestiv5holdleafindex " + _("Regtest only: hold IV5 wallet leaf-index assignment, leaving received notes unspendable") + "\n" +
        "  -regtestholdoutboxack  " + _("Regtest only: leave the shielded-wallet recovery outbox pending, so a restart has to replay a transition already applied") + "\n" +

        "\n" + _("Block creation options:") + "\n" +
        "  -blockminsize=<n>      "   + _("Set minimum block size in bytes (default: 0)") + "\n" +
        "  -blockmaxsize=<n>      "   + _("Set maximum block size in bytes (default: 250000)") + "\n" +
        "  -blockprioritysize=<n> "   + _("Set maximum size of high-priority/low-fee transactions in bytes (default: 27000)") + "\n" +
        "  -minerrandomselect     "   + _("Order mined transactions by fee-weighted random sampling (default: 1)") + "\n" +
        "  -maxorphantx=<n>       "   + strprintf(_("Keep at most <n> unconnectable transactions in memory (default: %u)"), DEFAULT_MAX_ORPHAN_TRANSACTIONS) + "\n" +
        "  -maxorphanblocks=<n>   "   + strprintf(_("Keep at most <n> unconnectable blocks in memory (default: %u)"), DEFAULT_MAX_ORPHAN_BLOCKS) + "\n" +
        "  -maxorphanmem=<n>      "   + strprintf(_("Keep the unconnectable block pool below <n> megabytes (default: %u, minimum: %u)"), DEFAULT_MAX_ORPHAN_BLOCKS_MEM, MIN_MAX_ORPHAN_BLOCKS_MEM) + "\n" +
        "  -maxmempool=<n>        "   + strprintf(_("Keep the transaction memory pool below <n> megabytes (default: %u)"), DEFAULT_MAX_MEMPOOL_SIZE) + "\n" +
        "  -mempoolreplacement    "   + strprintf(_("Let a higher fee rate transaction replace the mempool transactions it conflicts with (default: %u)"), DEFAULT_MEMPOOL_REPLACEMENT) + "\n" +

        "\n" + _("SSL options: (see the Bitcoin Wiki for SSL setup instructions)") + "\n" +
        "  -rpcssl                                  " + _("Use OpenSSL (https) for JSON-RPC connections") + "\n" +
        "  -rpcsslcertificatechainfile=<file.cert>  " + _("Server certificate file (default: server.cert)") + "\n" +
        "  -rpcsslprivatekeyfile=<file.pem>         " + _("Server private key (default: server.pem)") + "\n" +
        "  -rpcsslciphers=<ciphers>                 " + _("Acceptable ciphers (default: TLSv1+HIGH:!SSLv2:!aNULL:!eNULL:!AH:!3DES:@STRENGTH)") + "\n" +

        "\n" + _("Collateralnode options:") + "\n" +
        "  -collateralnode=<n>            " + _("Enable the client to act as a collateralnode (0-1, default: 0)") + "\n" +
        "  -mnconf=<file>             " + _("Specify collateralnode configuration file (default: collateralnode.conf)") + "\n" +
        "  -cnconflock=<n>            " + _("Lock collateralnodes from collateralnode configuration file (default: 1)") +
        "  -collateralnodeprivkey=<n>     " + _("Set the collateralnode private key") + "\n" +
        "  -collateralnodeaddr=<n>        " + _("Set external address:port to get to this collateralnode (example: address:port)") + "\n" +
        "  -collateralnodeminprotocol=<n> " + _("Ignore collateralnodes less than version (example: 70007; default : 0)") + "\n" +
        "  -cnrelaylearned            " + _("Relay a collateralnode entry learned from a list reply, not only a fresh announcement (default: 0)") + "\n" +

        "\n" + _("Secure messaging options:") + "\n" +
        "  -smsg                                    " + _("Enable secure messaging (default: 1). Set smsg=0 in innova.conf to turn it off.") + "\n" +
        "  -nosmsg                                  " + _("Force secure messaging off, overriding -smsg.") + "\n" +
        "  -debugsmsg                               " + _("Log extra debug messages.") + "\n" +
        "  -nyxv2                                   " + _("Accept and relay Nyx v2 objects to v2 peers (default: 0)") + "\n" +
        "  -nyxauthminvalue=<n>                     " + _("Sender auth minimum unspent note value, atomic units (default: 100000000; reserved)") + "\n" +
        "  -nyxauthperepoch=<n>                     " + _("Sender auth uses per note per epoch (default: 100; reserved)") + "\n" +
        "  -nyxauthtopics=<scope>                   " + _("Sender auth scope: public-bundles or open-posting (default: public-bundles; reserved)") + "\n" +
        "  -nyxmaxparts=<n>                         " + _("Most parts a sent v2 message may use, 1..64 (default: 64)") + "\n" +
        "  -smsgscanchain                           " + _("Scan the block chain for public key addresses on startup.") + "\n";

    return strUsage;
}

/** Sanity checks
 *  Ensure that Bitcoin is running in a usable environment with all
 *  necessary library support.
 */
bool InitSanityCheck(void)
{
    if(!ECC_InitSanityCheck())
    {
        InitError("OpenSSL appears to lack support for elliptic curve cryptography. For more "
                  "information, visit https://en.bitcoin.it/wiki/OpenSSL_and_EC_Libraries");
        return false;
    };

    // Refuse to start when the linked IV5 decoder's ABI version, contract, accepted digests or
    // provenance manifest disagree with this binary.
    PrivacyVNextAbiInfo vnextAbi;
    if (!LoadPrivacyVNextAbiInfo(vnextAbi))
    {
        InitError("Linked IV5 privacy decoder failed its startup contract check: " +
                  vnextAbi.strError);
        return false;
    };

    // TODO: remaining sanity checks, see #4081

    return true;
}

namespace
{
struct CShieldedWalletRecoveryWork
{
    CBlockIndex* pindex;
    bool fConnect;
    std::set<uint256> setDAGSkippedTxs;

    CShieldedWalletRecoveryWork(CBlockIndex* pindexIn, bool fConnectIn)
        : pindex(pindexIn), fConnect(fConnectIn) {}
};

bool SameShieldedWalletRecoveryRecordForInit(
    const CShieldedWalletRecoveryRecord& a,
    const CShieldedWalletRecoveryRecord& b)
{
    return a.nSchema == b.nSchema &&
           a.hashOldTip == b.hashOldTip &&
           a.hashFork == b.hashFork &&
           a.hashNewTip == b.hashNewTip &&
           a.nDisconnect == b.nDisconnect &&
           a.nConnect == b.nConnect &&
           a.hashEffectPlan == b.hashEffectPlan;
}

bool RecoverPendingShieldedWalletTransitionImpl(
    CWallet* pwallet,
    bool& fPendingAcknowledgementOut,
    CShieldedWalletRecoveryRecord& pendingAcknowledgementOut,
    std::string& strErrorOut)
{
    strErrorOut.clear();
    fPendingAcknowledgementOut = false;
    pendingAcknowledgementOut = CShieldedWalletRecoveryRecord();
    if (!pwallet)
    {
        strErrorOut = "shielded wallet recovery requires a loaded wallet";
        return false;
    }

    CTxDB txdb("r+");
    CShieldedWalletRecoveryRecord record;
    const TxDBReadStatus status =
        txdb.ReadShieldedWalletRecoveryStatus(record);
    if (status == TXDB_READ_NOT_FOUND)
        return true;
    if (status != TXDB_READ_FOUND)
    {
        strErrorOut = "shielded wallet recovery outbox is corrupt or unreadable";
        return false;
    }

    uint256 hashPersistedBest;
    if (!txdb.ReadHashBestChain(hashPersistedBest) ||
        hashPersistedBest != record.hashNewTip || !pindexBest ||
        !pindexBest->phashBlock ||
        pindexBest->GetBlockHash() != record.hashNewTip)
    {
        strErrorOut = "shielded wallet recovery target does not match the durable canonical tip";
        return false;
    }

    std::vector<CShieldedWalletRecoveryWork> vDisconnect;
    std::vector<CShieldedWalletRecoveryWork> vConnectReverse;
    try
    {
        LOCK(cs_main);
        if ((size_t)record.nDisconnect > mapBlockIndex.size() ||
            (size_t)record.nConnect > mapBlockIndex.size())
        {
            strErrorOut = "shielded wallet recovery path count exceeds the loaded block index";
            return false;
        }

        CBlockIndex* pindexOld = NULL;
        CBlockIndex* pindexFork = NULL;
        CBlockIndex* pindexNew = NULL;
        if (record.hashOldTip != 0)
        {
            std::map<uint256, CBlockIndex*>::const_iterator it =
                mapBlockIndex.find(record.hashOldTip);
            if (it == mapBlockIndex.end())
            {
                strErrorOut = "shielded wallet recovery old tip is absent from the block index";
                return false;
            }
            pindexOld = it->second;
        }
        if (record.hashFork != 0)
        {
            std::map<uint256, CBlockIndex*>::const_iterator it =
                mapBlockIndex.find(record.hashFork);
            if (it == mapBlockIndex.end())
            {
                strErrorOut = "shielded wallet recovery fork is absent from the block index";
                return false;
            }
            pindexFork = it->second;
        }
        {
            std::map<uint256, CBlockIndex*>::const_iterator it =
                mapBlockIndex.find(record.hashNewTip);
            if (it == mapBlockIndex.end())
            {
                strErrorOut = "shielded wallet recovery new tip is absent from the block index";
                return false;
            }
            pindexNew = it->second;
        }
        if (pindexNew != pindexBest || !pindexNew->IsInMainChain() ||
            (pindexFork && !pindexFork->IsInMainChain()))
        {
            strErrorOut = "shielded wallet recovery topology is not anchored in the canonical chain";
            return false;
        }

        vDisconnect.reserve(record.nDisconnect);
        CBlockIndex* pindexWalk = pindexOld;
        for (uint32_t i = 0; i < record.nDisconnect; ++i)
        {
            if (!pindexWalk || pindexWalk == pindexFork ||
                !pindexWalk->phashBlock)
            {
                strErrorOut = "shielded wallet recovery disconnect path is truncated";
                return false;
            }
            vDisconnect.push_back(
                CShieldedWalletRecoveryWork(pindexWalk, false));
            pindexWalk = pindexWalk->pprev;
        }
        if (pindexWalk != pindexFork)
        {
            strErrorOut = "shielded wallet recovery disconnect count does not reach its recorded fork";
            return false;
        }

        vConnectReverse.reserve(record.nConnect);
        pindexWalk = pindexNew;
        for (uint32_t i = 0; i < record.nConnect; ++i)
        {
            if (!pindexWalk || pindexWalk == pindexFork ||
                !pindexWalk->phashBlock || !pindexWalk->IsInMainChain())
            {
                strErrorOut = "shielded wallet recovery connect path is truncated or non-canonical";
                return false;
            }
            vConnectReverse.push_back(
                CShieldedWalletRecoveryWork(pindexWalk, true));
            pindexWalk = pindexWalk->pprev;
        }
        if (pindexWalk != pindexFork)
        {
            strErrorOut = "shielded wallet recovery connect count does not reach its recorded fork";
            return false;
        }
        std::reverse(vConnectReverse.begin(), vConnectReverse.end());

        std::vector<CShieldedWalletEffectDigestEntry> vDigestEntries;
        vDigestEntries.reserve(vDisconnect.size() + vConnectReverse.size());
        for (size_t phase = 0; phase < 2; ++phase)
        {
            std::vector<CShieldedWalletRecoveryWork>& vWork =
                phase == 0 ? vDisconnect : vConnectReverse;
            for (std::vector<CShieldedWalletRecoveryWork>::iterator it =
                     vWork.begin(); it != vWork.end(); ++it)
            {
                CBlock block;
                if (!block.ReadFromDisk(it->pindex, true) ||
                    block.GetHash() != it->pindex->GetBlockHash())
                {
                    strErrorOut = strprintf(
                        "shielded wallet recovery block data is missing or corrupt at height %d",
                        it->pindex->nHeight);
                    return false;
                }
                it->setDAGSkippedTxs.clear();
                if (it->pindex->nHeight >= FORK_HEIGHT_DAG)
                {
                    std::string strActiveSetError;
                    const TxDBReadStatus activeSetStatus =
                        txdb.ReadDAGSkippedTxsStatus(
                            block, it->setDAGSkippedTxs,
                            strActiveSetError);
                    if (activeSetStatus != TXDB_READ_FOUND)
                    {
                        strErrorOut = strprintf(
                            "shielded wallet recovery exact DAG active set is %s "
                            "at height %d%s%s",
                            activeSetStatus == TXDB_READ_NOT_FOUND
                                ? "missing" : "corrupt",
                            it->pindex->nHeight,
                            strActiveSetError.empty() ? "" : ": ",
                            strActiveSetError.c_str());
                        return false;
                    }
                }
                vDigestEntries.push_back(CShieldedWalletEffectDigestEntry(
                    it->fConnect, it->pindex->GetBlockHash(),
                    it->setDAGSkippedTxs));
            }
        }
        if (ComputeShieldedWalletEffectPlanDigest(vDigestEntries) !=
            record.hashEffectPlan)
        {
            strErrorOut = "shielded wallet recovery plan digest does not match the committed transition";
            return false;
        }
    }
    catch (const std::exception& e)
    {
        strErrorOut = strprintf("shielded wallet recovery plan construction failed: %s",
                                e.what());
        return false;
    }
    catch (...)
    {
        strErrorOut = "shielded wallet recovery plan construction failed";
        return false;
    }

    printf("Recovering shielded wallet across committed transition: disconnect=%u connect=%u\n",
           record.nDisconnect, record.nConnect);
    for (size_t phase = 0; phase < 2; ++phase)
    {
        std::vector<CShieldedWalletRecoveryWork>& vWork =
            phase == 0 ? vDisconnect : vConnectReverse;
        for (std::vector<CShieldedWalletRecoveryWork>::const_iterator it =
                 vWork.begin(); it != vWork.end(); ++it)
        {
            CBlock block;
            if (!block.ReadFromDisk(it->pindex, true) ||
                block.GetHash() != it->pindex->GetBlockHash())
            {
                strErrorOut = strprintf(
                    "shielded wallet recovery could not reread block at height %d",
                    it->pindex->nHeight);
                return false;
            }
            std::string strWalletError;
            bool fApplied = true;
            if (it->pindex->nHeight >= FORK_HEIGHT_SHIELDED)
            {
                fApplied = it->fConnect
                    ? pwallet->ApplyShieldedBlockRecoveryChecked(
                          block, it->pindex, it->setDAGSkippedTxs,
                          strWalletError)
                    : pwallet->DisconnectShieldedBlockRecoveryChecked(
                          block, it->setDAGSkippedTxs, it->pindex,
                          strWalletError);
            }
            if (fApplied && !it->fConnect)
                fApplied = pwallet->DisconnectAuxiliaryBlockRecoveryChecked(
                    block, it->setDAGSkippedTxs, strWalletError);
            if (!fApplied)
            {
                strErrorOut = strprintf(
                    "shielded wallet recovery %s failed at height %d: %s",
                    it->fConnect ? "connect" : "disconnect",
                    it->pindex->nHeight, strWalletError.c_str());
                return false;
            }
        }
    }

    std::string strReconcileError;
    if (record.nDisconnect > 0 &&
        !pwallet->ReconcileShieldedNoteSpentStateChecked(
            txdb, pindexBest->nHeight, strReconcileError))
    {
        strErrorOut = strprintf(
            "shielded wallet recovery spent-state reconciliation failed: %s",
            strReconcileError.c_str());
        return false;
    }

    // Do not acknowledge here: the LevelDB outbox stays live until replay, rescan, the wallet
    // locator and the Berkeley DB log flush have all succeeded.
    CShieldedWalletRecoveryRecord currentRecord;
    if (txdb.ReadShieldedWalletRecoveryStatus(currentRecord) !=
            TXDB_READ_FOUND ||
        !SameShieldedWalletRecoveryRecordForInit(currentRecord, record))
    {
        strErrorOut = "shielded wallet recovery outbox changed before acknowledgement";
        return false;
    }
    pendingAcknowledgementOut = record;
    fPendingAcknowledgementOut = true;
    printf("Shielded wallet recovery replay completed at %s; "
           "acknowledgement deferred until auxiliary rescan durability\n",
           record.hashNewTip.ToString().substr(0, 20).c_str());
    return true;
}

bool RecoverPendingShieldedWalletTransition(
    CWallet* pwallet,
    bool& fPendingAcknowledgementOut,
    CShieldedWalletRecoveryRecord& pendingAcknowledgementOut,
    std::string& strErrorOut)
{
    fPendingAcknowledgementOut = false;
    pendingAcknowledgementOut = CShieldedWalletRecoveryRecord();
    try
    {
        return RecoverPendingShieldedWalletTransitionImpl(
            pwallet, fPendingAcknowledgementOut,
            pendingAcknowledgementOut, strErrorOut);
    }
    catch (const std::exception& e)
    {
        strErrorOut = strprintf("shielded wallet recovery raised an exception: %s",
                                e.what());
        return false;
    }
    catch (...)
    {
        strErrorOut = "shielded wallet recovery raised an unknown exception";
        return false;
    }
}

bool AcknowledgePendingShieldedWalletTransition(
    const CShieldedWalletRecoveryRecord& expected,
    std::string& strErrorOut)
{
    strErrorOut.clear();
    if (!expected.IsValid())
    {
        strErrorOut = "pending shielded-wallet acknowledgement is invalid";
        return false;
    }

    // Wallet/name Berkeley DB uses DB_TXN_WRITE_NOSYNC.  The wallet's final
    // best-block locator is written before this call; flush every preceding
    // auxiliary mutation and the locator before the LevelDB outbox can clear.
    if (!bitdb.FlushLog())
    {
        strErrorOut = "could not flush auxiliary database logs before shielded-wallet acknowledgement";
        return false;
    }

    CTxDB txdb("r+");
    if (!txdb.AcknowledgeShieldedWalletRecovery(expected))
    {
        strErrorOut = "shielded-wallet recovery outbox is missing, corrupt, changed, or could not be durably acknowledged";
        return false;
    }
    printf("Shielded wallet recovery acknowledged at %s\n",
           expected.hashNewTip.ToString().substr(0, 20).c_str());
    return true;
}

bool HasPendingOrCorruptShieldedWalletRecovery(std::string& strErrorOut)
{
    strErrorOut.clear();
    try
    {
        CTxDB txdb("r");
        CShieldedWalletRecoveryRecord record;
        const TxDBReadStatus status =
            txdb.ReadShieldedWalletRecoveryStatus(record);
        if (status == TXDB_READ_NOT_FOUND)
            return false;
        strErrorOut = status == TXDB_READ_FOUND
            ? "a committed shielded-wallet transition is pending"
            : "the shielded-wallet recovery outbox is corrupt or unreadable";
        return true;
    }
    catch (const std::exception& e)
    {
        strErrorOut = strprintf("could not inspect the shielded-wallet recovery outbox: %s",
                                e.what());
        return true;
    }
    catch (...)
    {
        strErrorOut = "could not inspect the shielded-wallet recovery outbox";
        return true;
    }
}
} // namespace

/** Initialize bitcoin.
 *  @pre Parameters should be parsed and config file should be read.
 */
// -replayblocks is a release gate, so a failed run must exit non-zero. _exit skips
// static destructors that can abort on locks still held by live threads.
static void ReplayExit(int nCode)
{
    fflush(stdout);
    fflush(stderr);
    _exit(nCode);
}

static bool ReplayFail(const std::string& strMsg)
{
    printf("-replayblocks FAILED: %s\n", strMsg.c_str());
    fprintf(stderr, "-replayblocks FAILED: %s\n", strMsg.c_str());
    ReplayExit(1);
    return false;
}

// Restores the DAG prune boundary and block order loaded with the index. Safe to repeat.
static bool RestoreDAGStateAtStartup()
{
    if (!pindexBest || pindexBest->nHeight < FORK_HEIGHT_DAG)
    {
        // Nothing to build yet; mark the record set complete so no seed is ever allowed.
        CTxDB txdbRecords;
        if (!g_dagManager.MigrateAnchorRecords(txdbRecords))
            return InitError(_("DAG anchor records could not be written. Restart with -reindex or resync."));
    }
    if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_DAG)
    {
        // Check for clean height; use incremental rebuild if available
        // Also restore nPrunedBelowHeight for GetBlueSet boundary detection
        CTxDB txdbDAGInit;
        int nDAGPruneBelow = -1;
        if (txdbDAGInit.ReadDAGPruneBoundary(nDAGPruneBelow) && nDAGPruneBelow > 0)
            g_dagManager.SetPrunedBelowHeight(nDAGPruneBelow);
        int nDAGCleanHeight = -1;
        if (!txdbDAGInit.ReadDAGCleanHeight(nDAGCleanHeight))
            nDAGCleanHeight = -1;
        // Written at a clean stop; after a crash the order above it may not match.
        if (fStartupWasUnclean && nDAGCleanHeight > 0)
        {
            printf("IDAG: unclean shutdown, ignoring DAG clean height %d\n", nDAGCleanHeight);
            nDAGCleanHeight = -1;
        }
        // A vertex LoadDAGLinks rebuilt from disk carries no order fields, and the
        // incremental rebuild recolours only blocks above its floor.
        const std::vector<uint256> vRebuilt = g_dagManager.GetRebuiltVertices();
        const int nMinRebuilt = g_dagManager.GetMinRebuiltVertexHeight();
        if (nMinRebuilt >= 0 && nMinRebuilt - 1 < nDAGCleanHeight)
            nDAGCleanHeight = nMinRebuilt - 1;
        g_dagManager.SetOrderCleanHeight(nDAGCleanHeight);
        if (nDAGCleanHeight > 0)
        {
            printf("IDAG: Found DAG clean height %d, using incremental rebuild\n", nDAGCleanHeight);
            if (!g_dagManager.RebuildDAGOrderIncremental(nDAGCleanHeight))
                return InitError(_("DAG state could not be rebuilt. Restart with -reindex or resync."));
        }
        else if (!g_dagManager.GetDAGTips().empty())
        {
            printf("IDAG: No clean height found, full DAG rebuild\n");
            if (!g_dagManager.RebuildDAGOrder())
                return InitError(_("DAG state could not be rebuilt. Restart with -reindex or resync."));
        }
        // Anchor records: built once from this colouring, then never recomputed.
        {
            CTxDB txdbRecords;
            if (!g_dagManager.MigrateAnchorRecords(txdbRecords))
                return InitError(_("DAG anchor records could not be written. Restart with -reindex or resync."));
        }
        // Trust loaded before the record build is re-read from the records, as every later start does.
        ReloadDAGEraChainTrust();
        // The lowered floor recoloured every vertex above it, not only the rebuilt ones;
        // the next start trusts records at or below its own clean height as persisted, so
        // the whole window is written back, or a restart would disagree with this start.
        if (!vRebuilt.empty())
        {
            const std::vector<uint256> vWindow = g_dagManager.GetVerticesAbove(nDAGCleanHeight);
            CTxDB txdbRebuilt;
            bool fOK = txdbRebuilt.TxnBegin();
            for (size_t i = 0; fOK && i < vWindow.size(); i++)
                fOK = g_dagManager.WriteDAGLinks(txdbRebuilt, vWindow[i]);
            if (fOK)
                fOK = txdbRebuilt.TxnCommit();
            else
                txdbRebuilt.TxnAbort();
            printf("IDAG: persisted %d rebuilt DAG vertices and the %d recoloured above height %d%s\n",
                   (int)vRebuilt.size(), (int)vWindow.size(), nDAGCleanHeight,
                   fOK ? "" : " FAILED; they will be rebuilt at the next start");
        }

        std::vector<uint256> vTips = g_dagManager.GetDAGTips();
        printf("IDAG: DAG active at height %d, %d tips, %d entries\n",
               pindexBest->nHeight, (int)vTips.size(), g_dagManager.GetDAGEntryCount());

        // DAGKNIGHT status
        if (pindexBest->nHeight >= FORK_HEIGHT_DAGKNIGHT)
            printf("IDAG Phase 4: DAGKNIGHT adaptive ordering active (no fixed k)\n");
        else
            printf("IDAG: GHOSTDAG ordering active (k=%d), DAGKNIGHT activates at height %d\n",
                   GHOSTDAG_K, FORK_HEIGHT_DAGKNIGHT);
    }
    return true;
}

bool AppInit2()
{
    // ********************************************************* Step 1: setup
#ifdef _MSC_VER
    // Turn off Microsoft heap dump noise
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, CreateFileA("NUL", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, 0));
#endif
#if _MSC_VER >= 1400
    // Disable confusing "helpful" text message on abort, Ctrl-C
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
#ifdef WIN32
    // Enable Data Execution Prevention (DEP)
    // Minimum supported OS versions: WinXP SP3, WinVista >= SP1, Win Server 2008
    // A failure is non-critical and needs no further attention!
#ifndef PROCESS_DEP_ENABLE
// We define this here, because GCCs winbase.h limits this to _WIN32_WINNT >= 0x0601 (Windows 7),
// which is not correct. Can be removed, when GCCs winbase.h is fixed!
#define PROCESS_DEP_ENABLE 0x00000001
#endif
    typedef BOOL (WINAPI *PSETPROCDEPPOL)(DWORD);
    PSETPROCDEPPOL setProcDEPPol = (PSETPROCDEPPOL)GetProcAddress(GetModuleHandleA("Kernel32.dll"), "SetProcessDEPPolicy");
    if (setProcDEPPol != NULL) setProcDEPPol(PROCESS_DEP_ENABLE);
#endif
#ifndef WIN32
    umask(077);

    // Clean shutdown on SIGTERM
    struct sigaction sa;
    sa.sa_handler = HandleSIGTERM;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    // Reopen debug.log on SIGHUP
    struct sigaction sa_hup;
    sa_hup.sa_handler = HandleSIGHUP;
    sigemptyset(&sa_hup.sa_mask);
    sa_hup.sa_flags = 0;
    sigaction(SIGHUP, &sa_hup, NULL);
#endif

    if (!CheckDiskSpace())
        return false;

    // ********************************************************* Step 2: parameter interactions

    nNodeLifespan = GetArg("-addrlifespan", 7);
    fUseFastIndex = GetBoolArg("-fastindex", true);
    nMinStakeInterval = std::max((int64_t)0, std::min((int64_t)600, GetArg("-minstakeinterval", 30)));
    nMinerSleep = std::max((int64_t)100, std::min((int64_t)60000, GetArg("-minersleep", 5000)));

    // Largest block you're willing to create (adaptive post-DAG, default half of ceiling)
    nBlockMaxSize = GetArg("-blockmaxsize", ADAPTIVE_BLOCK_CEILING / 2);
    nBlockMaxSize = std::max((unsigned int)1000, std::min((unsigned int)(ADAPTIVE_BLOCK_CEILING - 1000), nBlockMaxSize));

    // How much of the block should be dedicated to high-priority transactions,
    // included regardless of the fees they pay
    nBlockPrioritySize = GetArg("-blockprioritysize", 27000);
    nBlockPrioritySize = std::min(nBlockMaxSize, nBlockPrioritySize);

    // Minimum block size you want to create; block will be filled with free transactions
    // until there are no more or the block reaches this size:
    nBlockMinSize = GetArg("-blockminsize", 0);
    nBlockMinSize = std::min(nBlockMaxSize, nBlockMinSize);

    // Fee-per-kilobyte amount considered the same as "free"
    // Be careful setting this: if you set it to zero then
    // a transaction spammer can cheaply fill blocks using
    // 1-innovai-fee transactions. It should be set above the real
    // cost to you of processing a transaction.
    if (mapArgs.count("-mintxfee"))
        ParseMoney(mapArgs["-mintxfee"], nMinTxFee);

    if (fDebug)
        printf("nMinerSleep %u\n", nMinerSleep);

    nDerivationMethodIndex = 0;

    fTestNet = GetBoolArg("-testnet");
    fRegTest = GetBoolArg("-regtest");

    if (fTestNet && fRegTest)
    {
        return InitError(_("Cannot use -testnet and -regtest together"));
    }

    if (mapArgs.count("-maxreorgdepth"))
    {
        int32_t nDepth;
        if (!ParseInt32(mapArgs["-maxreorgdepth"], &nDepth) || nDepth < 0)
            return InitError(_("-maxreorgdepth must be an integer from 0 to 2147483647"));
    }

    if (fRegTest)
    {
        SoftSetBoolArg("-dnsseed", false);
        SoftSetBoolArg("-onionseed", false);
        SoftSetBoolArg("-listen", true);
    }

    // Supply-cap rehearsal knobs. Regtest only. The height defaults to the DAG
    // fork like every other network; the amount lets a test chain actually reach
    // the cap instead of having to mine 18,000,000 INN to cross the boundary.
    if (mapArgs.count("-regtestsupplycapheight") || mapArgs.count("-regtestsupplycap"))
    {
        if (!fRegTest)
            return InitError(_("-regtestsupplycapheight and -regtestsupplycap require -regtest"));
        if (mapArgs.count("-regtestsupplycapheight"))
        {
            const int64_t nH = GetArg("-regtestsupplycapheight", -1);
            if (nH < 0 || nH > (int64_t)std::numeric_limits<int>::max())
                return InitError(_("-regtestsupplycapheight is out of range"));
            nRegtestSupplyCapHeight = (int)nH;
        }
        if (mapArgs.count("-regtestsupplycap"))
        {
            const int64_t nAmount = GetArg("-regtestsupplycap", (int64_t)0);
            // Only ever a lower cap: raising it above MAX_MONEY would put the clamp
            // outside MoneyRange and make blocks the rest of the code rejects.
            if (nAmount <= 0 || nAmount > MAX_MONEY)
                return InitError(_("-regtestsupplycap must be above 0 and at most MAX_MONEY"));
            nRegtestSupplyCapAmount = nAmount;
        }
        printf("Supply-cap rehearsal: height=%d cap=%" PRId64 " (regtest only)\n",
               FORK_HEIGHT_SUPPLY_CAP, GetSupplyCapAmount());
    }

    if (mapArgs.count("-poolaudittestoffset") && !fRegTest)
        return InitError(_("-poolaudittestoffset requires -regtest"));

    // Boundary-B rehearsal knobs. Regtest only, and independent by design: a
    // height must never imply the vNext implementation is consensus ready.
    if (mapArgs.count("-regtestboundaryb") || GetBoolArg("-regtestiv5rehearsal", false))
    {
        if (!fRegTest)
            return InitError(_("-regtestboundaryb and -regtestiv5rehearsal require -regtest"));
        if (mapArgs.count("-regtestboundaryb"))
        {
            const int64_t nB = GetArg("-regtestboundaryb", (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET);
            if (nB < 0 || nB > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
                return InitError(_("-regtestboundaryb is out of range"));
            // The IV5 tree is maintained only by the schema-V3 epoch build; a pool active before it
            // would confirm shields whose notes never reach the tree and can never be spent.
            if (nB < (int64_t)FORK_HEIGHT_EPOCH_STATE_V3)
                return InitError(strprintf(
                    _("-regtestboundaryb=%d is below the epoch-state V3 height %d; the IV5 "
                      "tree is not maintained before that height, so shielded value would "
                      "be unspendable"),
                    (int)nB, FORK_HEIGHT_EPOCH_STATE_V3));
            nRegtestBoundaryBHeight = (int)nB;
        }
        fRegtestShieldedVNextRehearsal = GetBoolArg("-regtestiv5rehearsal", false);
        printf("Boundary-B rehearsal: height=%d ready=%d (regtest only; IV5 verifier is NOT wired into consensus)\n",
               nRegtestBoundaryBHeight, (int)fRegtestShieldedVNextRehearsal);
    }

    if (mapArgs.count("-regtestidnsreset"))
    {
        if (!fRegTest)
            return InitError(_("-regtestidnsreset requires -regtest"));
        const int64_t nReset = GetArg("-regtestidnsreset", 0);
        if (nReset < 0 || nReset > (int64_t)INT_MAX)
            return InitError(_("-regtestidnsreset is out of range"));
        nRegtestIDNSResetHeight = (int)nReset;
        printf("IDNS reset rehearsal: height=%d (regtest only)\n",
               nRegtestIDNSResetHeight);
    }

    // The commitment is required from this height and forbidden below it, so a
    // rehearsal chain needs blocks on both sides. Zero would put the gate on
    // genesis, which carries no commitment, and the node would refuse to start.
    if (mapArgs.count("-regtestmstimestamp"))
    {
        if (!fRegTest)
            return InitError(_("-regtestmstimestamp requires -regtest"));
        const int64_t nGate = GetArg("-regtestmstimestamp", 0);
        if (nGate < 1 || nGate > (int64_t)INT_MAX)
            return InitError(_("-regtestmstimestamp is out of range"));
        nRegtestMsTimestampHeight = (int)nGate;
        printf("Millisecond-timestamp gate: height=%d (regtest only)\n",
               nRegtestMsTimestampHeight);
    }

    // Collateralnode payment rehearsal, regtest only. One height moves both payments and their
    // enforcement; the mainnet era condition (> 2,085,000) is unreachable on regtest.
    if (mapArgs.count("-regtestcnpayments"))
    {
        if (!fRegTest)
            return InitError(_("-regtestcnpayments requires -regtest"));
        const int64_t nCN = GetArg("-regtestcnpayments", 0);
        if (nCN < 0 || nCN > (int64_t)INT_MAX)
            return InitError(_("-regtestcnpayments is out of range"));
        nRegtestCNPaymentsHeight = (int)nCN;
        printf("Collateralnode payment rehearsal: height=%d enforcement=%d (regtest only)\n",
               COLLATERALNODE_PAYMENT_ERA_HEIGHT, CollateralnodeEnforcementHeight());
    }

    // Cold-staking rehearsal, regtest only, so ConnectBlock's pre-gate P2CS refusal branch
    // executes.
    if (mapArgs.count("-regtestcoldstaking"))
    {
        if (!fRegTest)
            return InitError(_("-regtestcoldstaking requires -regtest"));
        const int64_t nCS = GetArg("-regtestcoldstaking", 0);
        if (nCS < 0 || nCS > (int64_t)INT_MAX)
            return InitError(_("-regtestcoldstaking is out of range"));
        nRegtestColdStakingHeight = (int)nCS;
        printf("Cold-staking rehearsal: height=%d (regtest only)\n",
               FORK_HEIGHT_COLD_STAKING);
    }

    if (mapArgs.count("-regtestiv5feenote"))
    {
        if (!fRegTest)
            return InitError(_("-regtestiv5feenote requires -regtest"));
        const int64_t nF = GetArg("-regtestiv5feenote", (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET);
        if (nF < 0 || nF > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestiv5feenote is out of range"));
        // The rule set only has meaning once the pool exists: before Boundary B no
        // payload can be mined at all, so an earlier height would gate nothing and
        // would make the pre-fork side of the boundary untestable.
        if (nF < (int64_t)FORK_HEIGHT_BOUNDARY_B)
            return InitError(strprintf(
                _("-regtestiv5feenote=%d is below the Boundary-B height %d"),
                (int)nF, FORK_HEIGHT_BOUNDARY_B));
        nRegtestIV5FeeNoteHeight = (int)nF;
        printf("IV5 fee-note/unshield-retirement fork height: %d (regtest only)\n",
               nRegtestIV5FeeNoteHeight);
    }

    if (mapArgs.count("-regtestiv5notevote"))
    {
        if (!fRegTest)
            return InitError(_("-regtestiv5notevote requires -regtest"));
        const int64_t nF = GetArg("-regtestiv5notevote", (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET);
        if (nF < 0 || nF > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestiv5notevote is out of range"));
        // A note has to exist before it can vote, so an earlier height would gate nothing.
        if (nF < (int64_t)FORK_HEIGHT_BOUNDARY_B)
            return InitError(strprintf(
                _("-regtestiv5notevote=%d is below the Boundary-B height %d"),
                (int)nF, FORK_HEIGHT_BOUNDARY_B));
        nRegtestIV5NoteVoteHeight = (int)nF;
        printf("IV5 note-vote fork height: %d (regtest only)\n",
               nRegtestIV5NoteVoteHeight);
    }

    if (mapArgs.count("-mergesetpayee") && !CBitcoinAddress(mapArgs["-mergesetpayee"]).IsValid())
        return InitError(_("-mergesetpayee is not a valid address"));

    if (mapArgs.count("-regtestmergeset"))
    {
        if (!fRegTest)
            return InitError(_("-regtestmergeset requires -regtest"));
        const int64_t nF = GetArg("-regtestmergeset", (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET);
        if (nF < 0 || nF > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestmergeset is out of range"));
        if (nF < (int64_t)FORK_HEIGHT_DAGKNIGHT ||
            GetEpochBoundaryHeight(GetEpochForHeight((int)nF), (int)nF) != (int)nF)
            return InitError(strprintf(
                _("-regtestmergeset=%d must be an epoch's first height at or above DAGKNIGHT %d"),
                (int)nF, FORK_HEIGHT_DAGKNIGHT));
        nRegtestMergesetHeight = (int)nF;
        fRegtestMergesetEmission = GetBoolArg("-regtestmergesetemission", false);
        printf("Mergeset acceptance fork height: %d (regtest only)%s\n", nRegtestMergesetHeight,
               fRegtestMergesetEmission ? ", mainnet emission curve" : "");
    }

    if (mapArgs.count("-regtestcnpayee"))
    {
        if (!fRegTest)
            return InitError(_("-regtestcnpayee requires -regtest"));
        const int64_t nF = GetArg("-regtestcnpayee", (int64_t)711);
        if (nF < FORK_HEIGHT_DAG || nF > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestcnpayee is out of range"));
        nRegtestCNPayeeHeight = (int)nF;
    }

    if (mapArgs.count("-regtestidnscommit"))
    {
        if (!fRegTest)
            return InitError(_("-regtestidnscommit requires -regtest"));
        const int64_t nF = GetArg("-regtestidnscommit", (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET);
        if (nF < 1 || nF > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestidnscommit is out of range"));
        nRegtestIDNSCommitHeight = (int)nF;
    }

    if (mapArgs.count("-regtestprivatefinality"))
    {
        if (!fRegTest)
            return InitError(_("-regtestprivatefinality requires -regtest"));
        const int64_t nF = GetArg("-regtestprivatefinality", (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET);
        if (nF < 1 || nF > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestprivatefinality is out of range"));
        nRegtestPrivateFinalityHeight = (int)nF;
    }
    {
        const std::string strPF = CheckPrivateFinalityForkConfig();
        if (!strPF.empty())
            return InitError(strprintf(_("Private finality configuration: %s"), strPF.c_str()));
        if (IsPrivateFinalityConfigured())
            printf("Private finality fork height: %d (first private epoch %d)\n",
                   FORK_HEIGHT_PRIVATE_FINALITY, GetFirstPrivateFinalityEpoch());
    }

    if (mapArgs.count("-regtestdagwork"))
    {
        if (!fRegTest)
            return InitError(_("-regtestdagwork requires -regtest"));
        const int64_t nF = GetArg("-regtestdagwork", (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET);
        if (!IsMergesetConfigured() || nF < (int64_t)FORK_HEIGHT_MERGESET ||
            nF > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestdagwork must be at or above the mergeset height"));
        nRegtestDAGWorkHeight = (int)nF;
        printf("Work-weighted fork choice height: %d (regtest only)\n", nRegtestDAGWorkHeight);
    }

    if (mapArgs.count("-regtestdagknightshadowheight"))
    {
        if (!fRegTest)
            return InitError(_("-regtestdagknightshadowheight requires -regtest"));
        const int64_t nH = GetArg("-regtestdagknightshadowheight", 0);
        if (nH < 0 || nH > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestdagknightshadowheight out of range"));
        extern int nRegtestDAGKnightShadowHeight;
        nRegtestDAGKnightShadowHeight = (int)nH;
    }

    if (mapArgs.count("-regtestdagknightconsensus"))
    {
        if (!fRegTest)
            return InitError(_("-regtestdagknightconsensus requires -regtest"));
        const int64_t nG = GetArg("-regtestdagknightconsensus", 0);
        if (nG < (int64_t)GetForkHeightDAG() || nG >= (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestdagknightconsensus must be at or above the DAG height"));
        nRegtestDAGKnightConsensusHeight = (int)nG;
        printf("DAGKnight consensus height: %d (regtest only)\n", nRegtestDAGKnightConsensusHeight);
    }

    if (mapArgs.count("-regtestdagprunedepth") || mapArgs.count("-regtestkillatdagrecord"))
    {
        if (!fRegTest)
            return InitError(_("-regtestdagprunedepth and -regtestkillatdagrecord require -regtest"));
        const int64_t nDepth = GetArg("-regtestdagprunedepth", 0);
        if (nDepth < 0 || (nDepth > 0 && nDepth < 2 * DAG_ANCHOR_RECORD_MARGIN) || nDepth > DAG_PRUNE_DEPTH)
            return InitError(_("-regtestdagprunedepth is out of range"));
        nRegtestDAGPruneDepth = (int)nDepth;
    }

    if (mapArgs.count("-regtestmigration"))
    {
        if (!fRegTest)
            return InitError(_("-regtestmigration requires -regtest"));
        const int64_t nF = GetArg("-regtestmigration", (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET);
        if (nF < 1 || nF > (int64_t)PRIVACY_VNEXT_HEIGHT_UNSET)
            return InitError(_("-regtestmigration is out of range"));
        nRegtestMigrationHeight = (int)nF;
        printf("Fee-exempt migration fork height: %d (regtest only)\n", nRegtestMigrationHeight);
    }

    // Backstop for the whole ladder: Boundary B below A would run the privacy encodings A
    // quarantines. Refuse to start.
    if (!BoundaryOrderingHolds())
        return InitError(strprintf(
            _("Boundary B (%d) is below Boundary A (%d). Boundary B restores the "
              "privacy modes Boundary A quarantines, so this would activate them "
              "before the quarantine. Refusing to start."),
            FORK_HEIGHT_BOUNDARY_B, FORK_HEIGHT_BOUNDARY_A));

    // Every post-IDAG PoS block is refused, so the privacy boundaries must stay above the DAG
    // gate or a privacy-encoded coinstake becomes buildable again.
    if (!PrivateStakeIsFinalityOnly())
        return InitError(strprintf(
            _("Boundary A (%d) is not above the DAG gate (%d). Private staking is "
              "finality-voting only after the DAG gate, so opening a privacy "
              "boundary at or below it would make a private coinstake reachable. "
              "Refusing to start."),
            FORK_HEIGHT_BOUNDARY_A, FORK_HEIGHT_DAG));

    // Holding leaf-index assignment leaves received notes unspendable, so it exists
    // only to let a harness reproduce that state deliberately.
    if (GetBoolArg("-regtestiv5holdleafindex", false))
    {
        if (!fRegTest)
            return InitError(_("-regtestiv5holdleafindex requires -regtest"));
        fRegtestHoldPrivacyVNextLeafIndex = true;
        printf("IV5 leaf-index assignment held (regtest only); notes will stay "
               "unspendable until it is released\n");
    }

    // Reports the ladder without touching chain state or the datadir lock. Exits rather than
    // returning false, since an init failure removes the running daemon's pid file.
    if (GetBoolArg("-printactivations", false))
    {
        fprintf(stdout, "%s", GetActivationLadderJSON().c_str());
        fflush(stdout);
        exit(0);
    }

    fCNLock = GetBoolArg("-cnconflock");
    fNativeTor = GetBoolArg("-nativetor");
#ifndef USE_NATIVETOR
    // fNativeTor also gates network limiting, listening and discovery, and those
    // branches are compiled in regardless. Accepting the flag on a build without
    // a bundled Tor would confine the node to Tor, start none, and bind nothing.
    if (fNativeTor)
        return InitError(_("This build has no bundled Tor daemon, so -nativetor=1 "
                           "would leave the node confined to Tor with none "
                           "running. Rebuild with USE_NATIVETOR=1, or reach Tor "
                           "with -tor=<addr> and an external client."));
#endif

    // Nyx Messaging defaults (overridable in innova.conf).
    // Secure messaging is opt-in: -smsg defaults to off and there is deliberately
    // no SoftSet here. See the -smsg/-nosmsg resolution further down.
    SoftSetBoolArg("-nyx", true);
    SoftSetArg("-nyxmaxfilesize", "10995116277760");

    // Default IPFS gateway
    SoftSetBoolArg("-hyperfilelocal", true);
    SoftSetArg("-hyperfileip", "ipfs.innova-foundation.com:5001");
    fHyperfileLocal = GetBoolArg("-hyperfilelocal");
    IpfsApplyArgs();

    if (mapArgs.count("-bind"))
    {
        // when specifying an explicit binding address, you want to listen on it
        // even when -connect or -proxy is specified
        SoftSetBoolArg("-listen", true);
    }

    // Rate and per-netgroup caps are waived for -whitelist peers; loopback is always trusted.
    {
        CSubNet loopback4("127.0.0.0/8");
        if (loopback4.IsValid())
            CNode::AddWhitelistedRange(loopback4);
        CSubNet loopback6("::1/128");
        if (loopback6.IsValid())
            CNode::AddWhitelistedRange(loopback6);
        for (const std::string& strNet : mapMultiArgs["-whitelist"]) {
            CSubNet subnet(strNet);
            if (!subnet.IsValid())
                return InitError(strprintf(_("Invalid netmask specified in -whitelist: '%s'"), strNet.c_str()));
            CNode::AddWhitelistedRange(subnet);
        }
    }

    if (mapArgs.count("-connect") && mapMultiArgs["-connect"].size() > 0)
    {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        SoftSetBoolArg("-dnsseed", false);
        SoftSetBoolArg("-listen", false);
        SoftSetBoolArg("-onionseed", false);
    }

    if (mapArgs.count("-proxy"))
    {
        // to protect privacy, do not listen by default if a proxy server is specified
        SoftSetBoolArg("-listen", false);
    }

    if (!GetBoolArg("-listen", true))
    {
        // do not map ports or try to retrieve public IP when not listening (pointless)
        SoftSetBoolArg("-upnp", false);
        SoftSetBoolArg("-discover", false);
    }

    if (mapArgs.count("-externalip"))
    {
        // if an explicit public IP is specified, do not try to find others
        SoftSetBoolArg("-discover", false);
    }

    if (GetBoolArg("-salvagewallet"))
    {
        // Rewrite just private keys: rescan to find transactions
        SoftSetBoolArg("-rescan", true);
    }

    // -zapwallettx implies a rescan
    if (GetBoolArg("-zapwallettxes", false)) {
        if (SoftSetBoolArg("-rescan", true))
            printf("AppInit2 : parameter interaction: -zapwallettxes=1 -> setting -rescan=1\n");
    }

    // Process Collateralnode config
    std::string err;
    collateralnodeConfig.read(err);
    if (!err.empty())
        InitWarning("error while parsing collateralnode.conf Error: " + err);

    if (mapArgs.count("-connect") && mapMultiArgs["-connect"].size() > 0) {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        if (SoftSetBoolArg("-dnsseed", false))
            InitWarning(_("AppInit2 : parameter interaction: -connect set -> setting -dnsseed=0\n"));
        if (SoftSetBoolArg("-listen", false))
            InitWarning(_("AppInit2 : parameter interaction: -connect set -> setting -listen=0\n"));
    }
    // ********************************************************* Step 3: parameter-to-internal-flags

    fDebug = GetBoolArg("-debug");
    fBlockProfile = GetBoolArg("-blockprofile", false);

    // - debug implies fDebug*, unless otherwise specified, except net/fs/smsg since they are -really- noisy.
    if (fDebug)
    {
        SoftSetBoolArg("-debugnet", false);
        SoftSetBoolArg("-debugfs", false);
        SoftSetBoolArg("-debugsmsg", false);
        SoftSetBoolArg("-debugchain", true);
        SoftSetBoolArg("-debugringsig", true);
    };

    fDebugNet = GetBoolArg("-debugnet");
    fDebugSmsg = GetBoolArg("-debugsmsg");
    fDebugChain = GetBoolArg("-debugchain");
    fDebugCN = GetBoolArg("-debugfs");
    fDebugRingSig = GetBoolArg("-debugringsig");

    fDisableStealth = GetBoolArg("-disablestealth"); // force-disable stealth transaction scanning

    fSPVMode = GetBoolArg("-spv", false);
    nSPVStartHeight = GetArg("-spvstartheight", 0);
    fHybridSPV = GetBoolArg("-hybridspv", false);

#ifdef QT_GUI
    // Desktop wallet: fewer peers, less block-relay CPU; 8 outbound keeps 8 inbound slots.
    if (!mapArgs.count("-maxconnections"))
    {
        SoftSetArg("-maxconnections", "16");
        SoftSetArg("-maxoutbound", "8");
    }
#endif

    if (fHybridSPV)
    {
        printf("Hybrid SPV mode enabled - headers + wallet blocks only\n");
        printf("  Optimized for low-memory devices (Pi Zero/3, 256-512MB RAM)\n");
        fSPVMode = true;
        fSPVHeadersOnly = false;
        fSPVStakingEnabled = GetBoolArg("-staking", true);

        // Constrained device defaults: reduce memory footprint
        if (!mapArgs.count("-dbcache"))
            SoftSetArg("-dbcache", "50");
        if (!mapArgs.count("-maxconnections"))
            SoftSetArg("-maxconnections", "16");
        if (!mapArgs.count("-maxmempool"))
            SoftSetArg("-maxmempool", "10");       // 10MB mempool (vs 300MB default)
        if (!mapArgs.count("-maxorphantx"))
            SoftSetArg("-maxorphantx", "10");       // Reduce orphan tx limit
        if (!mapArgs.count("-maxorphanblocks"))
            SoftSetArg("-maxorphanblocks", "100");  // Reduce orphan block limit
        if (!mapArgs.count("-maxorphanmem"))
            SoftSetArg("-maxorphanmem", strprintf("%u", LOWMEM_MAX_ORPHAN_BLOCKS_MEM));  // Reduce orphan block pool ceiling

        // Messaging defaults are resolved below.

        // Header pruning: keep only recent headers to save memory
        int nMaxHeaders = GetArg("-maxheaders", 50000);
        printf("  Max headers in memory: %d\n", nMaxHeaders);
        printf("  Mempool limit: %s MB\n", GetArg("-maxmempool", "10").c_str());
        printf("  Staking: %s\n", fSPVStakingEnabled ? "enabled" : "disabled");
    }
    else if (fSPVMode)
    {
        printf("SPV mode enabled - operating as light client\n");
        fSPVHeadersOnly = true;
        SoftSetBoolArg("-staking", false);
        SoftSetBoolArg("-listen", false);

        if (!mapArgs.count("-maxmempool"))
            SoftSetArg("-maxmempool", "10");
        if (!mapArgs.count("-maxorphantx"))
            SoftSetArg("-maxorphantx", "10");
    }

    // -maxconnections below the outbound reserve leaves no inbound slots at all,
    // which otherwise shows up only as peers being dropped as "full". Read this
    // after the SPV blocks, which soft-set -maxconnections themselves.
    {
        int nConn = GetArg("-maxconnections", 125);
        int nOut = min((int)GetArg("-maxoutbound", MAX_OUTBOUND_CONNECTIONS), nConn);
        if (nConn - nOut <= 0)
            InitWarning(strprintf(_("-maxconnections=%d leaves no inbound slots after "
                                    "reserving %d for outbound; this node will accept no "
                                    "incoming connections."), nConn, nOut));
    }

    // Secure messaging is on by default; -smsg=0 or -nosmsg turns it off. Resolved after the SPV
    // block so every parameter interaction is seen.
    {
        const bool fSmsgRequested = GetBoolArg("-smsg", true);
        const bool fSmsgForcedOff = GetBoolArg("-nosmsg", false);
        fNoSmsg = !fSmsgRequested || fSmsgForcedOff;

        if (fSmsgRequested && fSmsgForcedOff)
            printf("Secure messaging: -nosmsg overrides -smsg, messaging stays disabled\n");
        else
            printf("Secure messaging: %s\n", fNoSmsg
                       ? "disabled by -smsg=0"
                       : "enabled");
    }

    {
        const string strStakingMode = GetArg("-stakingmode", "transparent");
        StakingMode eRequestedStakingMode = STAKE_TRANSPARENT;
        if (strStakingMode == "nullstake" || strStakingMode == "private" || strStakingMode == "1")
            eRequestedStakingMode = STAKE_NULLSTAKE;
        else if (strStakingMode == "cold" || strStakingMode == "2")
            eRequestedStakingMode = STAKE_COLD;
        else if (strStakingMode == "coldprivate" || strStakingMode == "nullstakecold" || strStakingMode == "3")
            eRequestedStakingMode = STAKE_NULLSTAKE_COLD;
        else if (strStakingMode != "transparent" && strStakingMode != "0")
            return InitError(strprintf(_("Unknown -stakingmode '%s' (use transparent or cold)"), strStakingMode.c_str()));

        if (IsLegacyPrivateStakingMode(eRequestedStakingMode) &&
            IsLegacyPrivacyPolicyDisabled())
        {
            return InitError(_("Legacy private staking modes are disabled on public networks pending privacy vNext; use -stakingmode=transparent or -stakingmode=cold."));
        }

        LOCK(cs_stakingMode);
        nStakingMode = eRequestedStakingMode;
    }

    {
        // One node, one lane per epoch: an identity vote and an anonymous note vote emitted
        // from the same node link the tag to the wallet on any single connection.
        const std::string strMode = GetConfiguredFinalityVoteMode();
        if (GetConfiguredFinalityVoteLane() == FINALITY_VOTE_LANE_ANONYMOUS)
            printf("Finality vote lane: anonymous (note vote, mode %s).\n", strMode.c_str());
        else
            printf("Finality vote lane: identity (transparent, mode %s).\n", strMode.c_str());
        if (IsPrivateFinalityConfigured())
        {
            printf("Transparent finality voting is retired from block %d (first private epoch "
                   "%d); from then only note votes count.\n",
                   (int)GetEpochBoundaryHeight64(GetFirstPrivateFinalityEpoch()),
                   GetFirstPrivateFinalityEpoch());
            if (strMode == "transparent")
                printf("WARNING: -finalityvotemode=transparent casts no finality vote after "
                       "block %d; use auto or note to keep voting.\n",
                       (int)GetEpochBoundaryHeight64(GetFirstPrivateFinalityEpoch()));
            else if (strMode == "auto")
                printf("Under auto this node votes after the fork only with a note designated "
                       "for voting (finalityprovision / finalityvotenote).\n");
        }
    }

    {
        CFinalityTallyConfig tallyConfig = GetFinalityTallyConfig();
        if (!tallyConfig.fModeValid)
            printf("WARNING: Unknown -finalitytallymode, using off\n");
        if (tallyConfig.fEnabled && !tallyConfig.CanRelayPrivateVotes())
        {
            printf("WARNING: finality tally mode '%s' is enabled but requires ordered -finalitytallypubkey entries, a valid -finalitytallythreshold=<m-of-n>, and encrypted tally support; private finality promotion will stay disabled\n",
                   tallyConfig.strMode.c_str());
        }
        if (tallyConfig.fEnabled && tallyConfig.fPrivKeyConfigured && !tallyConfig.CanProduceCertificates())
        {
            printf("WARNING: -finalitytallyprivkey is configured but tally certificate production is disabled until committee pubkey and threshold config are valid\n");
        }
    }

    bitdb.SetDetach(GetBoolArg("-detachdb", false));

#if !defined(WIN32) && !defined(QT_GUI)
    fDaemon = GetBoolArg("-daemon");
#else
    fDaemon = false;
#endif

    if (fDaemon)
        fServer = true;
    else
        fServer = GetBoolArg("-server");

    /* force fServer when running without GUI */
#if !defined(QT_GUI)
    fServer = true;
#endif
    fPrintToConsole = GetBoolArg("-printtoconsole");
    fPrintToDebugger = GetBoolArg("-printtodebugger");
    fLogTimestamps = GetBoolArg("-logtimestamps");

    if (mapArgs.count("-timeout"))
    {
        int nNewTimeout = GetArg("-timeout", 5000);
        if (nNewTimeout > 0 && nNewTimeout < 600000)
            nConnectTimeout = nNewTimeout;
    };

    if (mapArgs.count("-paytxfee"))
    {
        if (!ParseMoney(mapArgs["-paytxfee"], nTransactionFee))
            return InitError(strprintf(_("Invalid amount for -paytxfee=<amount>: '%s'"), mapArgs["-paytxfee"].c_str()));
        if (nTransactionFee > 0.25 * COIN)
            InitWarning(_("Warning: -paytxfee is set very high! This is the transaction fee you will pay if you send a transaction."));
    };

    fConfChange = GetBoolArg("-confchange", false);
    fEnforceCanonical = GetBoolArg("-enforcecanonical", true);

    if (mapArgs.count("-mininput"))
    {
        if (!ParseMoney(mapArgs["-mininput"], nMinimumInputValue))
            return InitError(strprintf(_("Invalid amount for -mininput=<amount>: '%s'"), mapArgs["-mininput"].c_str()));
    };

    // ********************************************************* Step 4: application initialization: dir lock, daemonize, pidfile, debug log
    // Sanity check
    if (!InitSanityCheck())
        return InitError(_("Initialization sanity check failed. Innova is shutting down."));

    std::string strDataDir = GetDataDir().string();
    std::string strWalletFileName = GetArg("-wallet", "wallet.dat");

    // strWalletFileName must be a plain filename without a directory
    fs::path walletPath(strWalletFileName);
    if (strWalletFileName != (walletPath.stem().string() + walletPath.extension().string()))
        return InitError(strprintf(_("Wallet %s resides outside data directory %s."), strWalletFileName.c_str(), strDataDir.c_str()));

    // Make sure only a single Innova process is using the data directory.
    fs::path pathLockFile = GetDataDir() / ".lock";
    FILE* file = fopen(pathLockFile.string().c_str(), "a"); // empty lock file; created if it doesn't exist.
    if (file)
        fclose(file);

    static boost::interprocess::file_lock lock(pathLockFile.string().c_str());
    bool fLocked = lock.try_lock();
    // A GUI restart starts before the old process exits
    for (int nWait = 0; !fLocked && nWait < 120 && GetBoolArg("-waitforlock", false); ++nWait) {
        MilliSleep(500);
        fLocked = lock.try_lock();
    }
    if (!fLocked)
        return InitError(strprintf(_("Cannot obtain a lock on data directory %s. Innova is probably already running."), strDataDir.c_str()));
    // Taken: from here the pid file and the databases in this directory are this
    // process's to remove and close. A start refused the lock owns neither.
    fDataDirLockHeld = true;
    try
    {
        fStartupWasUnclean = !ConsumeCleanShutdownMarker();
    }
    catch (const std::exception& e)
    {
        return InitError(strprintf("Cannot clear clean-shutdown marker: %s", e.what()));
    }

    hooks = InitHook(); //Initialized Innova Name Hooks
    if (GetBoolArg("-shrinkdebugfile", !fDebug))
        ShrinkDebugFile();
    printf("\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n");
    printf("Innova version %s (%s)\n", FormatFullVersion().c_str(), CLIENT_DATE.c_str());
#if (OPENSSL_VERSION_NUMBER < 0x10100000L) //WIP OpenSSL 1.0.x only, OpenSSL 1.1 not supported yet
    printf("Using OpenSSL version %s\n", SSLeay_version(SSLEAY_VERSION));
#else
    printf("Using OpenSSL version %s\n", OpenSSL_version(OPENSSL_VERSION));
#endif

    printf("Using Boost Version %d.%d.%d\n", BOOST_VERSION / 100000, BOOST_VERSION / 100 % 1000, BOOST_VERSION % 100);

    if (!fLogTimestamps)
        printf("Startup time: %s\n", DateTimeStrFormat("%x %H:%M:%S", GetTime()).c_str());
    printf("Default data directory %s\n", GetDefaultDataDir().string().c_str());
    printf("Used data directory %s\n", strDataDir.c_str());
    std::ostringstream strErrors;

    if (mapArgs.count("-collateralnodepaymentskey")) // collateralnode payments priv key
    {
        if (!collateralnodePayments.SetPrivKey(GetArg("-collateralnodepaymentskey", "")))
            return InitError(_("Unable to sign collateralnode payment winner, wrong key?"));
    }

    //ignore collateralnodes below protocol version
    CCollateralNode::minProtoVersion = GetArg("-collateralnodeminprotocol", MIN_MN_PROTO_VERSION);

    // Added maxuploadtarget=MB Tries to keep outbound traffic under the given target (in MiB per 24h), 0 = no limit
    if (mapArgs.count("-maxuploadtarget")) {
        CNode::SetMaxOutboundTarget(GetArg("-maxuploadtarget", 0)*1024*1024);
    }

    if (fDaemon)
        fprintf(stdout, "Innova server starting\n");

    int64_t nStart;
    int64_t nStart2;

    // SMSG_RELAY Node Enum
    if (fNoSmsg)
        nLocalServices &= ~(SMSG_RELAY);

    // Off by default: a client run has not been soaked on the fleet yet.
    fDAGHeadersSync = GetBoolArg("-dagheaderssync", false) && !fSPVMode;
    fDAGHeadersServe = GetBoolArg("-dagheadersserve", true) && !fSPVMode;
    fDAGReachabilityIndex = GetBoolArg("-dagreachindex", true);
    fDAGReachabilityCheck = GetBoolArg("-dagreachcheck", false);
    InitDAGHeaders((size_t)std::max<int64_t>(MAX_DAGHEADERS_PER_MSG,
        std::min<int64_t>(MAX_DAGHEADERS_WINDOW, GetArg("-dagheaderswindow", DEFAULT_DAGHEADERS_WINDOW))));
    if (fDAGHeadersServe)
        nLocalServices |= NODE_DAGHEADERS;

    // Anonymous Ring Signatures ~ I n n o v a - v3.0.0.0
    if (initialiseRingSigs() != 0)
        return InitError("initialiseRingSigs() failed.");


    // ********************************************************* Step 5: verify database integrity

    RAND_poll();
    RandAddSeedOS();

    uiInterface.InitMessage(_("Verifying database integrity..."));

    if (!bitdb.Open(GetDataDir()))
    {
        string msg = strprintf(_("Error initializing database environment %s!"
                                 " To recover, BACKUP THAT DIRECTORY, then remove"
                                 " everything from it except for wallet.dat."), strDataDir.c_str());
        return InitError(msg);
    }

    if (GetBoolArg("-salvagewallet"))
    {
        // Recover readable keypairs:
        if (!CWalletDB::Recover(bitdb, strWalletFileName, true))
            return false;
    };

    if (fs::exists(GetDataDir() / strWalletFileName))
    {
        CDBEnv::VerifyResult r = bitdb.Verify(strWalletFileName, CWalletDB::Recover);
        if (r == CDBEnv::RECOVER_OK)
        {
            string msg = strprintf(_("Warning: wallet.dat corrupt, data salvaged!"
                                     " Original wallet.dat saved as wallet.{timestamp}.bak in %s; if"
                                     " your balance or transactions are incorrect you should"
                                     " restore from a backup."), strDataDir.c_str());
            uiInterface.ThreadSafeMessageBox(msg, _("Innova"), CClientUIInterface::OK | CClientUIInterface::ICON_EXCLAMATION | CClientUIInterface::MODAL);
        };

        if (r == CDBEnv::RECOVER_FAIL)
            return InitError(_("wallet.dat corrupt, salvage failed"));
    };

    // ********************************************************* Step 6: network initialization

    nBloomFilterElements = GetArg("-bloomfilterelements", 1536);

    int nSocksVersion = GetArg("-socks", 5);

    if (nSocksVersion != 4 && nSocksVersion != 5)
        return InitError(strprintf(_("Unknown -socks proxy version requested: %i"), nSocksVersion));

    // Native Tor Onion Relay Integration
    if(fNativeTor)
    {
        do {
            std::set<enum Network> nets;
            nets.insert(NET_TOR);

            for (int n = 0; n < NET_MAX; n++) {
                enum Network net = (enum Network)n;
                if (!nets.count(net))
                    SetLimited(net);
            }
        } while (false);
    };

    if(!fNativeTor)
    {
        if (mapArgs.count("-onlynet"))
        {
            std::set<enum Network> nets;
            for (std::string snet : mapMultiArgs["-onlynet"])
            {
                enum Network net = ParseNetwork(snet);
                if (net == NET_UNROUTABLE)
                    return InitError(strprintf(_("Unknown network specified in -onlynet: '%s'"), snet.c_str()));
                nets.insert(net);
            };
            for (int n = 0; n < NET_MAX; n++)
            {
                enum Network net = (enum Network)n;
                if (!nets.count(net))
                    SetLimited(net);
            };
        };

        CService addrProxy;
        bool fProxy = false;
        if (mapArgs.count("-proxy"))
        {
            addrProxy = CService(mapArgs["-proxy"], 9089);
            if (!addrProxy.IsValid())
                return InitError(strprintf(_("Invalid -proxy address: '%s'"), mapArgs["-proxy"].c_str()));

            if (!IsLimited(NET_IPV4))
                SetProxy(NET_IPV4, addrProxy, nSocksVersion);
            if (nSocksVersion > 4)
            {
                if (!IsLimited(NET_IPV6))
                    SetProxy(NET_IPV6, addrProxy, nSocksVersion);
                SetNameProxy(addrProxy, nSocksVersion);
            };
            fProxy = true;
        };

        // -tor can override normal proxy, -notor disables tor entirely
        if (!(mapArgs.count("-tor") && mapArgs["-tor"] == "0") && (fProxy || mapArgs.count("-tor")))
        {
            CService addrOnion;
            if (!mapArgs.count("-tor"))
                addrOnion = addrProxy;
            else
                addrOnion = CService(mapArgs["-tor"], onion_port);

            if (!addrOnion.IsValid())
                return InitError(strprintf(_("Invalid -tor address: '%s'"), mapArgs["-tor"].c_str()));
            SetProxy(NET_TOR, addrOnion, 5);
            SetReachable(NET_TOR);
        };

    };

    // Native Tor Onion and -tor flag integration
    if(fNativeTor)
    {
        if (mapArgs.count("-tor") && mapArgs["-tor"] != "0")
        {
            CService addrOnion;
            if (mapArgs.count("-tor"))
                addrOnion = CService(mapArgs["-tor"], onion_port);
            else
                addrOnion = CService("127.0.0.1", onion_port);

            if (!addrOnion.IsValid())
                return InitError(strprintf(_("Invalid -tor address: '%s'"), mapArgs["-tor"].c_str()));
            SetProxy(NET_TOR, addrOnion);
            SetReachable(NET_TOR);
        };
    };

    // see Step 2: parameter interactions for more information about these
    if(!fNativeTor) // Available if nativetor is disabled
    {
        fNoListen = !GetBoolArg("-listen", true);
        fDiscover = GetBoolArg("-discover", true);
    };

    fNameLookup = GetBoolArg("-dns", true);
#ifdef USE_UPNP
    fUseUPnP = GetBoolArg("-upnp", USE_UPNP);
#endif

    bool fBound = false;
    if(!fNativeTor)
    {
        if (!fNoListen)
        {
            std::string strError;
            if (mapArgs.count("-bind"))
            {
                for (std::string strBind : mapMultiArgs["-bind"]) {
                    CService addrBind;
                    if (!Lookup(strBind.c_str(), addrBind, GetListenPort(), false))
                        return InitError(strprintf(_("Cannot resolve -bind address: '%s'"), strBind.c_str()));
                    fBound |= Bind(addrBind);
                }
            } else
            {
                struct in_addr inaddr_any;
                inaddr_any.s_addr = INADDR_ANY;
                if (!IsLimited(NET_IPV6))
                    fBound |= Bind(CService(in6addr_any, GetListenPort()), false);
                if (!IsLimited(NET_IPV4))
                    fBound |= Bind(CService(inaddr_any, GetListenPort()), !fBound);
            };
            if (!fBound)
                return InitError(_("Failed to listen on any port. Use -listen=0 if you want this."));
        };
    };

#ifdef USE_NATIVETOR
    // Native Tor Integration Continued - I n n o v a v3
    if(fNativeTor)
    {
        CService addrBind;
        if (!Lookup("127.0.0.1", addrBind, GetListenPort(), false))
            return InitError(strprintf(_("Cannot resolve binding address: '%s'"), "127.0.0.1"));

        fBound |= Bind(addrBind);

        if (!fBound)
            return InitError(_("Failed to listen on any port."));

        if (!(mapArgs.count("-tor") && mapArgs["-tor"] != "0")) {
              if (!NewThread(StartTor, NULL))
                      return InitError(_("Error: Could Not Start Tor Onion Node"));
        }
        // Poll for the hostname file with a bound. No onion address is not fatal.
        string automatic_onion;
        fs::path const hostname_path = GetOnionHostnameFile();

        for (int i = 0; i < NATIVETOR_HOSTNAME_TIMEOUT_SECS && !fShutdown; i++) {
            if (fs::exists(hostname_path)) {
                ifstream file(hostname_path.string().c_str());
                file >> automatic_onion;
                if (!automatic_onion.empty())
                    break;
            }
            MilliSleep(1000);
        }

        if (automatic_onion.empty()) {
            printf("Native tor: no onion hostname after %ds; continuing without one\n",
                   NATIVETOR_HOSTNAME_TIMEOUT_SECS);
        } else {
            printf("Native tor: onion service is %s\n", automatic_onion.c_str());
            // Lookup is off so the onion hostname never reaches the system resolver.
            CService onionService(automatic_onion, GetListenPort(), false);
            if (onionService.IsValid()) {
                AddLocal(onionService, LOCAL_MANUAL);
            } else {
                printf("Native tor: cannot advertise %s to peers; onion addresses "
                       "of this form are not representable as a CNetAddr\n",
                       automatic_onion.c_str());
            }
        }
    };
#endif

    if (mapArgs.count("-externalip"))
    {
        for (string strAddr : mapMultiArgs["-externalip"])
        {
            CService addrLocal(strAddr, GetListenPort(), fNameLookup);
            if (!addrLocal.IsValid())
                return InitError(strprintf(_("Cannot resolve -externalip address: '%s'"), strAddr.c_str()));
            AddLocal(CService(strAddr, GetListenPort(), fNameLookup), LOCAL_MANUAL);
        };
    };

    if (mapArgs.count("-reservebalance")) // ppcoin: reserve balance amount
    {
        if (!ParseMoney(mapArgs["-reservebalance"], nReserveBalance))
        {
            InitError(_("Invalid amount for -reservebalance=<amount>"));
            return false;
        };
    };

    for (string strDest : mapMultiArgs["-seednode"])
        AddOneShot(strDest);

    // ********************************************************* Step 6.5: Bootstrap download (optional)

    // The journal names the stage directory, so recover before any cleanup
    Bootstrap::RecoverJournal(GetDataDir());
    // An unfinished reindex resumes whether or not -reindex is given again.
    const bool fReindexStart = GetBoolArg("-reindex", false) || !Bootstrap::ReadReindexState(GetDataDir()).empty();
    bool fBootstrapRun = false;
    // An unfinished rollback must not be overwritten by a new apply
    const bool fJournalLeft = fs::exists(GetDataDir() / Bootstrap::JOURNAL_FILENAME);
    if (fJournalLeft)
        printf("Bootstrap: %s still present, not applying a bootstrap this start\n", Bootstrap::JOURNAL_FILENAME.c_str());
    if (!fTestNet && !fRegTest && !fJournalLeft && !fReindexStart)
    {
      try
      {
        std::string strRequestUrl;
        // Cleared once the apply returns: a crash mid-apply retries, a failure does not
        bool fRequested = Bootstrap::ReadRequest(GetDataDir(), strRequestUrl);
        bool fEmpty = Bootstrap::IsNeeded(GetDataDir());
        bool fGetBootstrap = GetBoolArg("-getbootstrap", false) || fRequested;
        bool fNoBootstrap = GetBoolArg("-nobootstrap", false);

        if (fEmpty && !fNoBootstrap && !fGetBootstrap && !fDaemon)
        {
#ifdef QT_GUI
            fGetBootstrap = false;
#else
#ifdef WIN32
            const bool fTty = _isatty(_fileno(stdin)) && _isatty(_fileno(stdout));
#else
            const bool fTty = isatty(fileno(stdin)) && isatty(fileno(stdout));
#endif
            // No terminal to answer: sync from the network rather than wait unseen
            if (fTty)
            {
                startupBanner.End();
                fprintf(stdout, "\n");
                fprintf(stdout, "===============================================================\n");
                fprintf(stdout, "  Innova Core - First Time Setup\n");
                fprintf(stdout, "===============================================================\n");
                fprintf(stdout, "\n");
                fprintf(stdout, "  No blockchain data found. How would you like to sync?\n\n");
                fprintf(stdout, "  [1] Download bootstrap (faster, several GB download)\n");
                fprintf(stdout, "  [2] Sync from genesis block (slower, full verification)\n");
                fprintf(stdout, "\n");
                fprintf(stdout, "  Enter choice [1/2]: ");
                fflush(stdout);

                char choice = '2';
                if (scanf(" %c", &choice) != 1) {
                    choice = '2';
                }
                fGetBootstrap = (choice == '1');
            }
            else
                printf("Bootstrap: no terminal for the first-run prompt, syncing from the network (use -getbootstrap)\n");
#endif
        }

        if (fGetBootstrap && !fNoBootstrap && !fEmpty && !fRequested)
        {
            int nLocal = 0, nPublished = -1;
            if (Bootstrap::Evaluate(GetDataDir(), GetTime(), &nLocal, &nPublished,
                                    GetArg("-bootstrapurl", "")) != Bootstrap::OFFER_BEHIND)
            {
                printf("Bootstrap: local chain (height %d) is not far behind, keeping it\n", nLocal);
                fGetBootstrap = false;
            }
        }

        if (fRequested && (!fGetBootstrap || fNoBootstrap))
            Bootstrap::ClearRequest(GetDataDir());

        if (fGetBootstrap && !fNoBootstrap)
        {
            fBootstrapRun = true;
            Bootstrap::CleanupTempFiles(GetDataDir(), true);
            Bootstrap::SetNativeTorReady(fNativeTor);
            std::string url = GetArg("-bootstrapurl", strRequestUrl);
            printf("\n");

            int64_t nLastUi = 0, nLastLine = 0, nLastPercent = -1, nLoggedPercent = -1;
            Bootstrap::RateMeter meter;
            auto progressCallback = [&](int64_t downloaded, int64_t total) {
                if (total <= 0)
                    return;
                const int64_t nNow = GetTimeMillis();
                meter.Add(downloaded, nNow);
                const int64_t percent = std::max<int64_t>(0, std::min<int64_t>(100, downloaded * 100 / total));
                // Refreshed on a timer too, so a slow link shows its rate
                if (percent != nLastPercent || nNow - nLastUi >= 2000) {
                    uiInterface.InitMessage(_("Downloading blockchain bootstrap...") + " " + meter.Describe(downloaded, total));
                    nLastUi = nNow;
                    nLastPercent = percent;
                }
                if (percent / 5 != nLoggedPercent / 5 || nNow - nLastLine >= 15000) {
                    printf("Bootstrap download: %s\n", meter.Describe(downloaded, total).c_str());
                    fflush(stdout);
                    nLastLine = nNow;
                    nLoggedPercent = percent;
                }
            };

            bool fApplied = Bootstrap::DownloadAndApply(url, GetDataDir(), progressCallback);
            if (!fApplied && ShutdownRequested())
            {
                // Resume on the next start from the verified parts
                if (!fRequested)
                    Bootstrap::WriteRequest(GetDataDir(), url);
                printf("Bootstrap: stopped by shutdown, it resumes on the next start\n");
                return false;
            }
            Bootstrap::ClearRequest(GetDataDir());
            if (fApplied && !fEmpty)
                printf("Bootstrap: applied over existing chain data, rescanning the wallet\n");
            if (!fApplied)
            {
                printf(fEmpty ? "Bootstrap download failed. Starting normal sync from genesis block.\n"
                              : "Bootstrap download failed. Keeping the existing chain data.\n");
#ifdef QT_GUI
                uiInterface.ThreadSafeMessageBox(_("The bootstrap could not be downloaded or applied, so Innova will sync from the network instead. See debug.log for the reason."),
                                                 _("Innova"), CClientUIInterface::OK | CClientUIInterface::ICON_EXCLAMATION | CClientUIInterface::MODAL);
#endif
            }
            printf("\n");
        }
      }
      catch (const std::exception& e)
      {
          printf("Bootstrap: failed: %s\n", e.what());
          try { Bootstrap::ClearRequest(GetDataDir()); } catch (...) {}
      }
    }
    // Leftovers of an interrupted run that is not being resumed
    if (!fBootstrapRun && !fJournalLeft)
        Bootstrap::CleanupTempFiles(GetDataDir());
    if (ShutdownRequested())
        return false;

    const bool fBootstrapRescan = fs::exists(GetDataDir() / Bootstrap::RESCAN_FILENAME);
    if (fBootstrapRescan)
        mapArgs["-rescan"] = "1";

    if (fReindexStart)
    {
        std::string strReindexError;
        uiInterface.InitMessage(_("Preparing to reindex..."));
        if (!Bootstrap::StageReindex(GetDataDir(), strReindexError))
            return InitError(strprintf(_("Could not start the reindex: %s"), strReindexError.c_str()));
        printf("Reindex: block files staged, chain database cleared\n");
    }

    // ********************************************************* Step 7: load blockchain

    if (!bitdb.Open(GetDataDir()))
    {
        string msg = strprintf(_("Error initializing database environment %s!"
                                 " To recover, BACKUP THAT DIRECTORY, then remove"
                                 " everything from it except for wallet.dat."), strDataDir.c_str());
        return InitError(msg);
    };

    if (GetBoolArg("-loadblockindextest"))
    {
        CTxDB txdb("r");
        txdb.LoadBlockIndex();
        PrintBlockTree();
        return false;
    };

    {
        const int nVerifyThreads = ParallelVerifyThreadsForArg(
            (int)GetArg("-par", 0), (int)boost::thread::hardware_concurrency());
        StartParallelVerify(nVerifyThreads - 1);
        printf("Using %d block verification threads\n", nVerifyThreads);
    }

    InitIBDBatching();

    uiInterface.InitMessage(_("Loading block index (this can take several minutes)..."));
    printf("Loading block index...\n");
    nStart = GetTimeMillis();
    if (!LoadBlockIndex())
        return InitError(strLoadBlockIndexError.empty() ? _("Error loading blkindex.dat") : strLoadBlockIndexError);
    {
        std::string strShadowError;
        if (!StartDAGKnightShadow(strShadowError))
            return InitError(strShadowError);
    }


    // as LoadBlockIndex can take several minutes, it's possible the user
    // requested to kill bitcoin-qt during the last operation. If so, exit.
    // As the program has not fully started yet, Shutdown() is possibly overkill.
    if (fRequestShutdown)
    {
        printf("Shutdown requested. Exiting.\n");
        return false;
    };
    printf(" block index %15" PRId64"ms\n", GetTimeMillis() - nStart);

    // Shielded CN rewards share the anchor-maturity rule with note votes.
    if (FORK_HEIGHT_CN_PAYEE != PRIVACY_VNEXT_HEIGHT_UNSET && IsIV5NoteVoteConfigured() &&
        nCoinbaseMaturity > FINALITY_NOTE_VOTE_INCLUSION_WINDOW)
        return InitError(_("Coinbase maturity exceeds the note-vote inclusion window"));
    if (FORK_HEIGHT_CN_PAYEE != PRIVACY_VNEXT_HEIGHT_UNSET &&
        FORK_HEIGHT_BOUNDARY_B != PRIVACY_VNEXT_HEIGHT_UNSET &&
        (FORK_HEIGHT_IV5_FEE_NOTE == PRIVACY_VNEXT_HEIGHT_UNSET ||
         FORK_HEIGHT_IV5_FEE_NOTE > std::max(FORK_HEIGHT_CN_PAYEE, FORK_HEIGHT_BOUNDARY_B)))
        printf("WARNING: shielded CN rewards need the coinbase fee-note fork active by the CN payee fork\n");

    // Regtest only: drop the newest payee undo records (and with -regtestcnpayeedropstate
    // the state), as a database synced past activation without the payee rule lacks them.
    if (fRegTest && mapArgs.count("-regtestcnpayeedropundo"))
    {
        LOCK(cs_main);
        CTxDB txdb;
        int nDrop = (int)GetArg("-regtestcnpayeedropundo", 0);
        if (GetBoolArg("-regtestcnpayeedropstate")) txdb.EraseCNPayeeState();
        for (const CBlockIndex* p = pindexBest; p && nDrop > 0; p = p->pprev, --nDrop)
            txdb.EraseCNPayeeUndo(p->GetBlockHash());
    }

    uiInterface.InitMessage(_("Loading addresses..."));
    printf("Loading addresses...\n");
    nStart = GetTimeMillis();

    {
        CAddrDB adb;
        if (!adb.Read(addrman))
            printf("Invalid or missing peers.dat; recreating\n");
    }

    printf("Loaded %i addresses from peers.dat  %" PRId64"ms\n",
           addrman.size(), GetTimeMillis() - nStart);


    // Restore queued bodies locally before waiting for peers. Import new blocks after recovery.
    if (IsBlockDataRepairPending())
    {
        std::vector<fs::path> repairFiles;
        for (const std::string& file : mapMultiArgs["-loadblock"])
            repairFiles.push_back(fs::path(file));
        repairFiles.push_back(GetDataDir() / "bootstrap.dat");
        for (const fs::path& path : repairFiles)
        {
            if (!IsBlockDataRepairPending() || ShutdownRequested())
                break;
            FILE* file = fopen(path.string().c_str(), "rb");
            if (file)
                LoadExternalBlockFile(file, true);
        }
        if (ShutdownRequested())
            return false;
    }

    // Fetch remaining bodies before any wallet or state checks use them.
    const bool fNodeStartedForRepair = IsBlockDataRepairPending();
    if (fNodeStartedForRepair)
    {
        SetStartupRecoveryActive(true);
        printf("Block data repair mode: fetching missing blocks before startup recovery\n");
        uiInterface.InitMessage(_("Repairing block data from peers..."));
        if (!NewThread(StartNode, NULL))
            return InitError(_("Could not start block data repair networking"));
        // Fails with a clear error when no block arrives for -repairstalltimeout seconds.
        const int64_t nStallTimeout = std::max<int64_t>(60, GetArg("-repairstalltimeout", 1800));
        unsigned int nLeft = BlockDataRepairRemaining();
        const unsigned int nTotal = nLeft;
        int64_t nLastProgress = GetTime(), nLastReport = 0;
        while (nLeft > 0 && !ShutdownRequested())
        {
            MilliSleep(100);
            const unsigned int nNow = BlockDataRepairRemaining();
            const int64_t nTime = GetTime();
            if (nNow < nLeft)
                nLastProgress = nTime;
            nLeft = nNow;
            if (nTime - nLastReport >= 2)
            {
                nLastReport = nTime;
                int nPeers = 0;
                {
                    LOCK(cs_vNodes);
                    nPeers = vNodes.size();
                }
                uiInterface.InitMessage(strprintf(_("Repairing block data from peers... %u of %u left, %d peers"),
                                                  nLeft, nTotal, nPeers));
            }
            if (nLeft > 0 && nTime - nLastProgress > nStallTimeout)
                return InitError(strprintf(_("Block data repair received no blocks for %d minutes; %u blocks are still "
                                             "missing. Check the network connection, or put a bootstrap.dat or -loadblock "
                                             "file that holds them in place, then restart."),
                                           (int)(nStallTimeout / 60), nLeft));
        }
        if (ShutdownRequested())
            return false;
    }

    // Validate the retained connect-time DAG plans before loading any wallet or worker. Legacy
    // databases recover only with an exact CTxIndex position for every tx; otherwise fail closed.
    {
        CTxDB txdbDAGActiveSets("r+");
        std::string strDAGActiveSetError;
        if (!ValidateAndRecoverDAGActiveSetPersistence(
                txdbDAGActiveSets, strDAGActiveSetError))
            return InitError(strprintf(_(
                "DAG active-set persistence validation/recovery failed: %s. "
                "Do not infer the historical plan from the current DAG. If the "
                "message reports an ambiguous legacy transaction, preserve "
                "wallet.dat and resync the chain database."),
                strDAGActiveSetError.c_str()));
    }

    if (pindexBest && IsBoundaryBActiveAtHeight(pindexBest->nHeight))
    {
        CTxDB txdbPrivacyVNext("r");
        std::string strPrivacyVNextError;
        if (!ValidatePrivacyVNextIndexPersistence(
                txdbPrivacyVNext, strPrivacyVNextError))
            return InitError(strprintf(_(
                "IV5 index persistence validation failed: %s. "
                "The chain database is incomplete or inconsistent; preserve "
                "wallet.dat and resync."),
                strPrivacyVNextError.c_str()));
    }

    // A datadir an older binary carried past the 5.2.0.5 fork is rewound below it.
    if (!IsBlockDataRepairPending())
    {
        bool fLateUpgrade = false;
        {
            CTxDB txdbLateUpgrade("r");
            fLateUpgrade = IsRules5205LateUpgradePending(txdbLateUpgrade);
        }
        if (fLateUpgrade)
        {
            // The reconnect runs ConnectBlock, which needs the ZK context and the DAG state.
            if (!CZKContext::Initialize())
                return InitError(_("Failed to initialize the zero-knowledge proof context for the 5.2.0.5 upgrade."));
            if (!RestoreDAGStateAtStartup())
                return false;
            std::string strLateUpgradeError;
            if (!ApplyRules5205LateUpgrade(strLateUpgradeError))
            {
                if (pindexBest && pindexBest->nHeight < GetRules5205Height())
                    return InitError(strprintf(_(
                        "This chain database was rewound below the 5.2.0.5 fork, but reconnecting "
                        "past it failed (%s). Restart the node; it syncs the rest from peers."),
                        strLateUpgradeError.c_str()));
                return InitError(strprintf(_(
                    "This chain database was synced past the 5.2.0.5 fork by an older version and "
                    "could not be rewound (%s). Restart with -reindex."),
                    strLateUpgradeError.c_str()));
            }
        }
    }

    // Validate and backfill the missing auxiliary records for the 16 shielded genesis decoys
    // before starting threads. Never recreate a commitment or overwrite a conflicting record.
    if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_SHIELDED)
    {
        if (!CZKContext::Initialize())
            return InitError(_("Failed to initialize the zero-knowledge proof context while validating shielded genesis commitments."));

        CTxDB txdbShieldedGenesis("r+");
        std::string strShieldedGenesisError;
        if (!ValidateAndMigrateShieldedGenesisCommitmentIndexes(
                txdbShieldedGenesis, strShieldedGenesisError))
            return InitError(strprintf(_(
                "Shielded genesis commitment index validation failed: %s. "
                "The chain database is incomplete or conflicting; restart with "
                "preserve wallet.dat and resync."),
                strShieldedGenesisError.c_str()));

        int nEpochSchema = 0;
        if (txdbShieldedGenesis.ReadEpochStateSchema(nEpochSchema) &&
            nEpochSchema >= EPOCHSTATE_SCHEMA_V3)
        {
            std::string strShieldedV3Error;
            if (!txdbShieldedGenesis.ValidateShieldedCommitmentIndexV3(
                    strShieldedV3Error))
                return InitError(strprintf(_(
                    "Shielded schema-V3 persistence validation failed: %s. "
                    "The reverse index/tree snapshot is incomplete or "
                    "conflicting; preserve wallet.dat "
                    "and resync."), strShieldedV3Error.c_str()));

            CIncrementalMerkleTree currentShieldedTree;
            int nCurrentAnchorHeight = -1;
            if (!txdbShieldedGenesis.ReadShieldedTree(
                    currentShieldedTree) ||
                txdbShieldedGenesis.ReadShieldedAnchorStatus(
                    currentShieldedTree.Root()) != TXDB_READ_FOUND ||
                txdbShieldedGenesis.ReadShieldedAnchorHeightStatus(
                    currentShieldedTree.Root(), nCurrentAnchorHeight) !=
                    TXDB_READ_FOUND ||
                nCurrentAnchorHeight < FORK_HEIGHT_SHIELDED ||
                nCurrentAnchorHeight > pindexBest->nHeight)
                return InitError(_(
                    "Shielded schema-V3 current tree/anchor pair is missing "
                    "or corrupt; preserve wallet.dat "
                    "and resync."));
        }
    }

    // Persisted relayed tally shares can outlive their pending votes across
    // a restart (pending votes are memory-only). Purge any share whose vote
    // no longer resolves so the miner never embeds a share that would make
    // its own block fail ConnectBlock. Must run after LoadBlockIndex so
    // connected votes and pindexBest are available.
    {
        CTxDB txdbFinality("r+");
        if (!g_finalityTracker.PurgeUnresolvableTallyShares(txdbFinality))
            return InitError(_("Failed to purge stale finality tally shares; "
                               "resync the chain database."));
    }

    //Create Innova Name index - this must happen before ReacceptWalletTransactions()
    uiInterface.InitMessage(_("Loading name index..."));
    printf("Loading Innova name index...\n");
    nStart2 = GetTimeMillis();

    extern bool createNameIndexFile();
    extern bool ValidateNameIndexTip(const CBlockIndex*, std::string&);
    extern bool CatchUpNameIndex(CBlockIndex*, std::string&);

    {
        fs::path pathNamesDB = GetDataDir() / "innovanamesindex.dat";
        const bool fNameDBExists = fs::exists(pathNamesDB);
        bool fNeedRebuild = !fNameDBExists;
        std::string strNameIndexError;

        if (!fNeedRebuild &&
            !ValidateNameIndexTip(pindexBest, strNameIndexError))
        {
            std::string strCatchUpError;
            if (CatchUpNameIndex(pindexBest, strCatchUpError) &&
                ValidateNameIndexTip(pindexBest, strCatchUpError))
                printf("Name index caught up from its cursor (%s)\n", strNameIndexError.c_str());
            else
            {
                fNeedRebuild = true;
                printf("Name index recovery cursor is not current: %s (%s). Rebuilding...\n",
                       strNameIndexError.c_str(), strCatchUpError.c_str());
            }
        }
        else if (fNeedRebuild)
        {
            strNameIndexError = "name-index database is missing";
            printf("Name index is missing. Rebuilding...\n");
        }

        if (fNeedRebuild)
        {
            // Berkeley DB handles must be closed through the environment before
            // removal.  Removing the path directly can leave a cached handle
            // referring to the old, partially applied index.
            if (fNameDBExists && !bitdb.RemoveDb("innovanamesindex.dat"))
                return InitError(strprintf(_(
                    "Name index recovery required (%s), but the stale database "
                    "could not be removed. Stop all Innova processes and retry."),
                    strNameIndexError.c_str()));

            if (!createNameIndexFile())
                return InitError(_(
                    "Failed to rebuild innovanamesindex.dat from the canonical "
                    "chain. Block/index data may be missing or corrupt; restart "
                    "with preserve wallet.dat and resync."));

            strNameIndexError.clear();
            if (!ValidateNameIndexTip(pindexBest, strNameIndexError))
                return InitError(strprintf(_(
                    "Name index rebuild completed without an exact canonical-tip "
                    "recovery cursor (%s). Preserve "
                    "wallet.dat and resync."), strNameIndexError.c_str()));
        }
    }

    printf("Loaded Name DB %15" PRId64"ms\n", GetTimeMillis() - nStart2);


    if (GetBoolArg("-printblockindex") || GetBoolArg("-printblocktree"))
    {
        PrintBlockTree();
        return false;
    };

    if (mapArgs.count("-printblock"))
    {
        string strMatch = mapArgs["-printblock"];
        int nFound = 0;
        for (map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.begin(); mi != mapBlockIndex.end(); ++mi)
        {
            uint256 hash = (*mi).first;
            if (strncmp(hash.ToString().c_str(), strMatch.c_str(), strMatch.size()) == 0)
            {
                CBlockIndex* pindex = (*mi).second;
                CBlock block;
                block.ReadFromDisk(pindex);
                block.BuildMerkleTree();
                block.print();
                printf("\n");
                nFound++;
            };
        };
        if (nFound == 0)
            printf("No blocks matching %s were found\n", strMatch.c_str());
        return false;
    };

    // ********************************************************* Step 8: load wallet

    if (GetBoolArg("-zapwallettxes", false)) {
        uiInterface.InitMessage(_("Zapping all transactions from INN wallet..."));

        pwalletMain = new CWallet("wallet.dat");
        DBErrors nZapWalletRet = pwalletMain->ZapWalletTx();
        if (nZapWalletRet != DB_LOAD_OK) {
            uiInterface.InitMessage(_("Error loading wallet.dat: INN Wallet corrupted"));
            return false;
        }

        delete pwalletMain;
        pwalletMain = NULL;
    }

    uiInterface.InitMessage(_("Loading your Innova wallet..."));
    printf("Loading your Innova wallet...\n");
    nStart = GetTimeMillis();
    bool fFirstRun = true;
    pwalletMain = new CWallet(strWalletFileName);
    DBErrors nLoadWalletRet = pwalletMain->LoadWallet(fFirstRun);
    if (nLoadWalletRet != DB_LOAD_OK)
    {
        if (nLoadWalletRet == DB_CORRUPT)
            strErrors << _("Error loading wallet.dat: Wallet corrupted") << "\n";
        else
        if (nLoadWalletRet == DB_NONCRITICAL_ERROR)
        {
            string msg(_("Warning: error reading wallet.dat! All keys read correctly, but transaction data"
                         " or address book entries might be missing or incorrect."));
            uiInterface.ThreadSafeMessageBox(msg, _("Innova"), CClientUIInterface::OK | CClientUIInterface::ICON_EXCLAMATION | CClientUIInterface::MODAL);
        }
        else
        if (nLoadWalletRet == DB_TOO_NEW)
            strErrors << _("Error loading wallet.dat: Wallet requires newer version of Innova") << "\n";
        else
        if (nLoadWalletRet == DB_NEED_REWRITE)
        {
            strErrors << _("Wallet needed to be rewritten: restart Innova to complete") << "\n";
            printf("%s", strErrors.str().c_str());
            return InitError(strErrors.str());
        }
        else
        {
            strErrors << _("Error loading wallet.dat") << "\n";
        };
    };

    if (GetBoolArg("-upgradewallet", fFirstRun))
    {
        int nMaxVersion = GetArg("-upgradewallet", 0);
        if (nMaxVersion == 0) // the -upgradewallet without argument case
        {
            printf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
            nMaxVersion = CLIENT_VERSION;
            pwalletMain->SetMinVersion(FEATURE_LATEST); // permanently upgrade the wallet immediately
        } else
        {
            printf("Allowing wallet upgrade up to %i\n", nMaxVersion);
        };

        if (nMaxVersion < pwalletMain->GetVersion())
            strErrors << _("Cannot downgrade wallet") << "\n";
        pwalletMain->SetMaxVersion(nMaxVersion);
    };

    if (fFirstRun)
    {
        // Create new keyUser and set as default key
        RandAddSeedPerfmon();

        CPubKey newDefaultKey;
        if (pwalletMain->GetKeyFromPool(newDefaultKey, false))
        {
            pwalletMain->SetDefaultKey(newDefaultKey);
            if (!pwalletMain->SetAddressBookName(pwalletMain->vchDefaultKey.GetID(), ""))
                strErrors << _("Cannot write default address") << "\n";
        };
    };

    printf("%s", strErrors.str().c_str());
    printf("Innova Wallet %15" PRId64"ms\n", GetTimeMillis() - nStart);

    bool fPendingShieldedWalletAcknowledgement = false;
    CShieldedWalletRecoveryRecord pendingShieldedWalletAcknowledgement;
    if (nLoadWalletRet == DB_LOAD_OK)
    {
        std::string strShieldedRecoveryError;
        if (!RecoverPendingShieldedWalletTransition(
                pwalletMain,
                fPendingShieldedWalletAcknowledgement,
                pendingShieldedWalletAcknowledgement,
                strShieldedRecoveryError))
            return InitError(strprintf(
                "Shielded wallet recovery failed: %s. Preserve both wallet.dat "
                "and txleveldb and retry after restoring the missing block/index "
                "data. Do not delete txleveldb while this marker "
                "is pending; doing so can destroy the abandoned-branch cleanup "
                "plan.",
                strShieldedRecoveryError.c_str()));
    }
    else if (nLoadWalletRet == DB_NONCRITICAL_ERROR)
    {
        std::string strPendingRecoveryError;
        if (HasPendingOrCorruptShieldedWalletRecovery(
                strPendingRecoveryError))
            return InitError(strprintf(
                "Wallet data loaded with noncritical errors while %s. The "
                "shielded recovery marker was preserved and cannot be "
                "acknowledged against an incomplete wallet. Restore or repair "
                "wallet.dat without deleting txleveldb, then restart.",
                strPendingRecoveryError.c_str()));
    }

    if (!pwalletMain->CacheAnonStats())
        printf("CacheAnonStats() failed; legacy anonymous balances will remain unavailable until a successful rescan\n");

    RegisterWallet(pwalletMain);

    if (!pindexBest || !pindexGenesisBlock)
        return InitError("Wallet recovery requires a loaded canonical chain; resync the chain database.");

    CBlockIndex *pindexRescan = pindexBest;
    bool fRepairWalletLocator = false;
    if (GetBoolArg("-rescan"))
    {
        pindexRescan = pindexGenesisBlock;
        fRepairWalletLocator = true;
    } else
    {
        CWalletDB walletdb(strWalletFileName);
        CBlockLocator locator;
        if (walletdb.ReadBestBlock(locator))
            pindexRescan = locator.GetBlockIndex();
        else
        {
            // A missing/unreadable locator can mean the process stopped after
            // the chain commit but before wallet effects completed.  Starting
            // at pindexBest would silently skip recovery.
            printf("Wallet best-block locator is missing or unreadable; rescanning from genesis\n");
            pindexRescan = pindexGenesisBlock;
            fRepairWalletLocator = true;
        }
    };

    if (!pindexRescan)
    {
        printf("Wallet best-block locator does not resolve to the canonical chain; rescanning from genesis\n");
        pindexRescan = pindexGenesisBlock;
        fRepairWalletLocator = true;
    }

    if (fPendingShieldedWalletAcknowledgement)
    {
        // Replay the committed canonical suffix from the recorded fork even if the locator already
        // reached the new tip, so transparent wallet connects recover before the outbox ack.
        CBlockIndex* pindexRecoveryRescan = pindexGenesisBlock;
        if (pendingShieldedWalletAcknowledgement.hashFork != 0)
        {
            std::map<uint256, CBlockIndex*>::const_iterator itFork =
                mapBlockIndex.find(
                    pendingShieldedWalletAcknowledgement.hashFork);
            if (itFork == mapBlockIndex.end() || !itFork->second ||
                !itFork->second->IsInMainChain())
                return InitError(
                    "Shielded wallet recovery fork is no longer canonical; "
                    "the recovery outbox was preserved.");
            pindexRecoveryRescan = itFork->second;
        }
        if (!pindexRecoveryRescan)
            return InitError(
                "Shielded wallet recovery has no safe transparent-wallet "
                "rescan start; the recovery outbox was preserved.");
        if (!pindexRescan ||
            pindexRecoveryRescan->nHeight < pindexRescan->nHeight)
            pindexRescan = pindexRecoveryRescan;
        fRepairWalletLocator = true;
    }

    if (pindexBest != pindexRescan && pindexBest && pindexRescan &&
        pindexBest->nHeight > pindexRescan->nHeight)
    {
        uiInterface.InitMessage(strprintf(_("Rescanning wallet: blocks %d to %d..."), pindexRescan->nHeight, pindexBest->nHeight));
        printf("Rescanning last %i blocks (from block %i)...\n", pindexBest->nHeight - pindexRescan->nHeight, pindexRescan->nHeight);
        nStart = GetTimeMillis();
        int nWalletTransactionsFound = 0;
        std::string strRescanError;
        if (!pwalletMain->ScanForWalletTransactionsChecked(
                pindexRescan, true, nWalletTransactionsFound,
                strRescanError))
            return InitError(strprintf("Wallet rescan failed: %s. Restore the wallet from a known-good backup or restart with -rescan after repairing block data.",
                                       strRescanError.c_str()));
        fRepairWalletLocator = true;
        printf(" rescan      %15" PRId64"ms\n", GetTimeMillis() - nStart);
    };

    {
        LOCK(pwalletMain->cs_wallet);
        if (pwalletMain->nHDScanGapHeight >= 0)
            InitWarning(strprintf(_("The wallet was locked during a rescan and may be missing "
                "transparent outputs from height %d. Unlock it with walletpassphrase to rescan "
                "from there, or run scanforalltxns while unlocked."), pwalletMain->nHDScanGapHeight));
    }

    if (fRepairWalletLocator &&
        !pwalletMain->SetBestChainChecked(CBlockLocator(pindexBest)))
        return InitError("Wallet rescan completed but its best-block locator could not be persisted; check wallet storage and restart with -rescan.");
    if (fBootstrapRescan)
    {
        boost::system::error_code ecRescan;
        fs::remove(GetDataDir() / Bootstrap::RESCAN_FILENAME, ecRescan);
    }

    // Close a recorded IV5 scan gap here: its notes are unrecoverable by any other route now
    // that unshield is retired.
    {
        const int nScanGap = pwalletMain->GetPrivacyVNextScanGapHeight();
        if (nScanGap >= 0 && !pwalletMain->IsPrivacyVNextSeedUnlocked())
        {
            // No seed (locked, or no IV5 seed): not damage and not repairable in init. Keep the gap
            // recorded and log it.
            printf("Wallet has an IV5 scan gap at height %d and no unlocked IV5 seed; "
                   "leaving it recorded\n", nScanGap);
            InitWarning(strprintf(_("Shielded payloads from height %d have not been "
                "reprocessed because this wallet has no unlocked IV5 seed. Unlock the "
                "wallet with walletpassphrase and the node reprocesses them in the "
                "background; z_getshieldedinfo reports privacy_vnext_scan_gap_close "
                "until it is complete."), nScanGap));
        }
        else if (nScanGap >= 0)
        {
            uiInterface.InitMessage(_("Reprocessing shielded payloads..."));
            printf("Wallet has an IV5 scan gap at height %d; reprocessing from there\n",
                   nScanGap);
            int nGapBlocks = 0;
            std::string strGapError;
            if (!pwalletMain->RescanPrivacyVNextBlocks(nScanGap, nGapBlocks,
                                                       strGapError))
                return InitError(strprintf(
                    "Shielded payload reprocessing failed at the recorded scan gap (height %d): %s. "
                    "Notes paid to this wallet in the affected blocks would stay undetected; "
                    "repair block data and restart, or run z_rescaniv5 once the node is up.",
                    nScanGap, strGapError.c_str()));
            printf("IV5 scan gap closed: reprocessed %d block(s) from height %d\n",
                   nGapBlocks, nScanGap);
        }
    }

    if (fPendingShieldedWalletAcknowledgement)
    {
        std::string strAcknowledgementError;
        if (!AcknowledgePendingShieldedWalletTransition(
                pendingShieldedWalletAcknowledgement,
                strAcknowledgementError))
            return InitError(strprintf(
                "Shielded wallet recovery replay and transparent rescan "
                "completed, but durable acknowledgement failed: %s. "
                "The recovery outbox was preserved; keep wallet.dat and "
                "txleveldb together and restart.",
                strAcknowledgementError.c_str()));
    }

    // Add wallet transactions that aren't already in a block to mapTransactions
    pwalletMain->ReacceptWalletTransactions();

    if (fHybridSPV)
    {
        uiInterface.InitMessage(_("Loading SPV UTXO cache..."));
        if (!pwalletMain->LoadSPVUtxoCache())
        {
            uiInterface.InitMessage(_("Building SPV UTXO cache..."));
            pwalletMain->PopulateSPVUtxosFromWallet();
        }
    }

    // Init Bloom Filters
    //pwalletMain->InitBloomFilter();

    // ********************************************************* Step 10.1: startup secure messaging

    if (!fNoSmsg && GetBoolArg("-nyxv2", false))
    {
        std::string authError;
        if (!NyxLoadSenderAuthPolicy(authError))
            return InitError(authError);
    }
    SecureMsgStart(fNoSmsg, GetBoolArg("-smsgscanchain"));

    // ********************************************************* Step 11: start node

    if (!CheckDiskSpace())
    {
        return InitError(_("Error: not enough disk space to start Innova."));
    }

    if (!strErrors.str().empty())
        return InitError(strErrors.str());

    fCollateralNode = GetBoolArg("-collateralnode", false);
    strCollateralNodePrivKey = GetArg("-collateralnodeprivkey", "");
    if(fCollateralNode) {
        printf("Collateralnode Enabled\n");
        strCollateralNodeAddr = GetArg("-collateralnodeaddr", "");

        printf("Collateralnode address: %s\n", strCollateralNodeAddr.c_str());

        if(!strCollateralNodeAddr.empty()){
            CService addrTest = CService(strCollateralNodeAddr);
            if (!addrTest.IsValid()) {
                return InitError("Invalid -collateralnodeaddr address: " + strCollateralNodeAddr);
            }
        }

        if(strCollateralNodePrivKey.empty()){
            return InitError(_("You must specify a collateralnodeprivkey in the configuration. Please see documentation for help."));
        }
    }

    if(!strCollateralNodePrivKey.empty()){
        std::string errorMessage;

        CKey key;
        CPubKey pubkey;

        if(!colLateralSigner.SetKey(strCollateralNodePrivKey, errorMessage, key, pubkey))
        {
            return InitError(_("Invalid collateralnodeprivkey. Please see documenation."));
        }

        activeCollateralnode.pubKeyCollateralnode = pubkey;

    }

    if (pwalletMain) {
        if(GetBoolArg("-cnconflock", true)) {
            LOCK(pwalletMain->cs_wallet);
            printf("Locking Collateralnodes:\n");
            uint256 mnTxHash;
            int outputIndex;
            for (CCollateralnodeConfig::CCollateralnodeEntry mne : collateralnodeConfig.getEntries()) {
                mnTxHash.SetHex(mne.getTxHash());
                outputIndex = boost::lexical_cast<unsigned int>(mne.getOutputIndex());
                COutPoint outpoint = COutPoint(mnTxHash, outputIndex);
                // don't lock non-spendable outpoint (i.e. it's already spent or it's not from this wallet at all)
                if(pwalletMain->IsMine(CTxIn(outpoint)) != ISMINE_SPENDABLE) {
                    printf("  %s %s - IS NOT SPENDABLE, was not locked\n", mne.getTxHash().c_str(), mne.getOutputIndex().c_str());
                    continue;
                }
                pwalletMain->LockCoin(outpoint);
                printf("  %s %s - locked successfully\n", mne.getTxHash().c_str(), mne.getOutputIndex().c_str());
            }
        }
    }

    // Add any collateralnode.conf collateralnodes to the adrenaline nodes
    for (CCollateralnodeConfig::CCollateralnodeEntry mne : collateralnodeConfig.getEntries())
    {
        CAdrenalineNodeConfig c(mne.getAlias(), mne.getIp(), mne.getPrivKey(), mne.getTxHash(), mne.getOutputIndex());
        CWalletDB walletdb(strWalletFileName);

        // add it to wallet db if doesn't exist already
        if (!walletdb.ReadAdrenalineNodeConfig(c.sAddress, c))
        {
            if (!walletdb.WriteAdrenalineNodeConfig(c.sAddress, c))
                printf("Could not add collateralnode config %s to adrenaline nodes.", c.sAddress.c_str());
        }
        // add it to adrenaline nodes if it doesn't exist already
        if (!pwalletMain->mapMyAdrenalineNodes.count(c.sAddress))
            pwalletMain->mapMyAdrenalineNodes.insert(make_pair(c.sAddress, c));

        uiInterface.NotifyAdrenalineNodeChanged(c);
    }

    // DAG manager initialized via global constructor
    // Links loaded during LoadBlockIndex() in txdb-leveldb.cpp
    if (!RestoreDAGStateAtStartup())
        return false;
    {
        LOCK(cs_main);
        CTxDB txdbDK;
        if (!DAGKnightFollowVirtual(txdbDK))
            printf("DAGKnight virtual switch at startup deferred\n");
    }

    // ------------------------------------------------------------------------------------------------
    // Epoch-state upgrade-safety guard (fail-closed). A binary that ACTIVATES the deterministic epoch
    // anchor (FORK_HEIGHT_EPOCH_STATE_V2) must not silently consume epoch-state records that a PRIOR
    // binary wrote under the old node-local (non-deterministic) regime -- doing so gives this node a
    // finalized-epoch root that diverges from the fleet, so a fleet-valid block is deterministically
    // rejected here (the exact stuck-node failure seen in testing). Records written under the
    // deterministic anchor stamp EPOCHSTATE_SCHEMA_V2 (main.cpp). If we are past the fork but the marker
    // is absent while epoch records exist, refuse to start rather than serve divergent roots. Escape
    // hatches: a fresh/empty epoch cache is stamped and proceeds; an operator certain the existing
    // records were produced by a deterministic-anchor build can grandfather them with -acceptepochstate.
    if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_EPOCH_STATE_V2)
    {
        CTxDB txdbEpochChk("rw");
        int nEpochSchema = 0;
        txdbEpochChk.ReadEpochStateSchema(nEpochSchema);
        if (nEpochSchema < EPOCHSTATE_SCHEMA_V2)
        {
            size_t nLoadedEpochs = g_dagManager.GetLoadedEpochStateCount();
            if (nLoadedEpochs == 0)
            {
                txdbEpochChk.WriteEpochStateSchema(EPOCHSTATE_SCHEMA_V2);
                printf("EpochState: stamped schema V2 (no pre-existing epoch records)\n");
            }
            else if (GetBoolArg("-acceptepochstate", false))
            {
                txdbEpochChk.WriteEpochStateSchema(EPOCHSTATE_SCHEMA_V2);
                printf("EpochState: -acceptepochstate given; grandfathered %d pre-marker epoch records to schema V2\n",
                       (int)nLoadedEpochs);
            }
            else
            {
                return InitError(strprintf(_(
                    "Epoch-state records (%d) predate the deterministic-epoch schema marker and may have been "
                    "computed under the old non-deterministic regime; consuming them could split this node from "
                    "the network. Refusing to start. Recover by removing the chain database (keep wallet.dat) and "
                    "resyncing. Only if you are certain these records were written by a deterministic-anchor "
                    "build, restart with -acceptepochstate to grandfather them in."),
                    (int)nLoadedEpochs));
            }
        }
    }

    // Schema V3 is not grandfatherable: crossing its activation requires the V3 marker in the
    // same batch. V5 moved only the record's finalized height, so V3/V4 databases are admitted
    // with -acceptepochstate when every record names a boundary or nothing.
    if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_EPOCH_STATE_V3)
    {
        CTxDB txdbEpochV3("rw");
        int nEpochSchema = 0;
        const bool fSchemaRead = txdbEpochV3.ReadEpochStateSchema(nEpochSchema);
        bool fStampV5 = false;
        std::string strEpochError;
        if (!g_dagManager.CheckEpochStateSchemaAtTip(
                fSchemaRead, nEpochSchema, pindexBest,
                GetBoolArg("-acceptepochstate", false), fStampV5, strEpochError))
            return InitError(strEpochError);
        if (fStampV5)
        {
            if (!txdbEpochV3.WriteEpochStateSchema(EPOCHSTATE_SCHEMA_V5))
                return InitError(_("Epoch-state schema marker write failed."));
            printf("EpochState: -acceptepochstate given; %d epoch records under schema %d "
                   "name only epoch boundaries; stamped schema %d\n",
                   (int)g_dagManager.GetLoadedEpochStateCount(), nEpochSchema,
                   EPOCHSTATE_SCHEMA_V5);
        }
    }

    // Recover after the DAG and epoch-state guards, before imports advance the tip.
    {
        std::string strRecoveryError;
        if (!VerifyAndRecoverStartupChain(strRecoveryError))
            return InitError("Startup chain recovery failed: " + strRecoveryError);
    }

    // ********************************************************* Step 9: import blocks

    fFullReplayVerify = GetBoolArg("-fullreplayverify", false);

    // Every import below runs ConnectBlock, which needs the ZK proof context.
    fs::path pathBootstrap = GetDataDir() / "bootstrap.dat";
    if (mapArgs.count("-replayblocks") || mapArgs.count("-loadblock") || fReindexStart ||
        fs::exists(pathBootstrap))
    {
        if (!CZKContext::Initialize())
            return InitError(_("Failed to initialize the zero-knowledge proof context for block import."));
    }

    // -replayblocks=<dir|file>: in-binary full-validation replay. Imports every
    // blkNNNN.dat in <dir> (or a single file) through the real ProcessBlock pipeline
    // with full ECDSA verification forced (no checkpoint signature skip), into the
    // active datadir. Used to re-validate chain history end to end without an
    // external tool. Files are imported in name order. An empty source, an unreadable file,
    // or a file yielding no new block fails the replay; release evidence uses a fresh datadir.
    if (mapArgs.count("-replayblocks"))
    {
        fFullReplayVerify = true;
        fs::path pathSrc = fs::path(GetArg("-replayblocks", ""));
        uiInterface.InitMessage(_("Replaying blocks with full verification..."));

        if (!mapArgs.count("-replayexpectedheight") ||
            !mapArgs.count("-replayexpectedhash"))
            return ReplayFail(
                "-replayblocks requires both -replayexpectedheight and "
                "-replayexpectedhash so a partial history cannot pass");
        const int64_t nExpectedHeight64 =
            GetArg("-replayexpectedheight", (int64_t)-1);
        const std::string strExpectedHash =
            GetArg("-replayexpectedhash", "");
        if (nExpectedHeight64 < 0 ||
            nExpectedHeight64 > std::numeric_limits<int>::max() ||
            strExpectedHash.size() != 64 || !IsHex(strExpectedHash))
            return ReplayFail(
                "-replayexpectedheight/-replayexpectedhash are malformed");
        uint256 hashExpected;
        hashExpected.SetHex(strExpectedHash);

        std::vector<fs::path> vFiles;
        if (fs::is_directory(pathSrc))
        {
            for (fs::directory_iterator it(pathSrc), end; it != end; ++it)
            {
                std::string name = it->path().filename().string();
                if (name.size() >= 8 && name.compare(0, 3, "blk") == 0 &&
                    name.compare(name.size() - 4, 4, ".dat") == 0)
                    vFiles.push_back(it->path());
            }
            std::sort(vFiles.begin(), vFiles.end());
        }
        else if (fs::exists(pathSrc))
        {
            vFiles.push_back(pathSrc);
        }

        if (vFiles.empty())
            return ReplayFail(strprintf(
                "-replayblocks found no blkNNNN.dat files at %s",
                pathSrc.string().c_str()));

        printf("-replayblocks: %d block file(s) from %s, full ECDSA verify ON\n",
               (int)vFiles.size(), pathSrc.string().c_str());
        for (const fs::path& f : vFiles)
        {
            FILE *file = fopen(f.string().c_str(), "rb");
            if (!file)
                return ReplayFail(strprintf(
                    "-replayblocks could not open %s",
                    f.string().c_str()));
            if (!LoadExternalBlockFile(file))
                return ReplayFail(strprintf(
                    "-replayblocks did not cleanly validate every block in %s",
                    f.string().c_str()));
        }
        if (!pindexBest ||
            pindexBest->nHeight != (int)nExpectedHeight64 ||
            pindexBest->GetBlockHash() != hashExpected)
            return ReplayFail(strprintf(
                "-replayblocks terminal tip mismatch: expected %d/%s, got %d/%s",
                (int)nExpectedHeight64, hashExpected.ToString().c_str(),
                pindexBest ? pindexBest->nHeight : -1,
                pindexBest ? pindexBest->GetBlockHash().ToString().c_str()
                           : uint256(0).ToString().c_str()));
        printf("-replayblocks: trusted terminal tip verified at %d/%s\n",
               (int)nExpectedHeight64, hashExpected.ToString().c_str());
        AppendStateDigest(true);
        ReplayExit(0);
    }

    if (fReindexStart)
    {
        CBlockImportScope importScope(true);
        const std::vector<fs::path> vReindex = Bootstrap::ReindexFiles(GetDataDir());
        bool fReindexDone = true;
        int nReindexFailed = 0;
        for (size_t i = 0; i < vReindex.size() && fReindexDone; i++)
        {
            printf("Reindex: block file %u of %u (%s)\n", (unsigned)i + 1, (unsigned)vReindex.size(),
                   vReindex[i].filename().string().c_str());
            uiInterface.InitMessage(strprintf(_("Reindexing block file %u of %u..."),
                                              (unsigned)i + 1, (unsigned)vReindex.size()));
            FILE* file = fopen(vReindex[i].string().c_str(), "rb");
            if (!file)
                return InitError(strprintf(_("Could not open %s for the reindex"), vReindex[i].string().c_str()));
            bool fComplete = false;
            int nFailed = 0;
            LoadExternalBlockFile(file, false, &fComplete, &nFailed);
            nReindexFailed += nFailed;
            fReindexDone = fComplete && !ShutdownRequested();
        }
        if (ShutdownRequested())
        {
            printf("Reindex: interrupted; it resumes on the next start\n");
            return false;
        }
        if (!fReindexDone)
            return InitError(_("The reindex stopped before the end of a block file; restart to resume it. See debug.log."));
        bool fOrphans = false;
        const int nHighest = HighestIndexedHeight(&fOrphans);
        if (nReindexFailed == 0 && !fOrphans && nHighest <= nBestHeight)
        {
            if (!Bootstrap::FinishReindex(GetDataDir()))
                printf("Reindex: could not remove %s\n", (GetDataDir() / Bootstrap::REINDEX_DIRNAME).string().c_str());
            printf("Reindex: complete at height %d\n", nBestHeight);
        }
        else
        {
            strMiscWarning = strprintf(_("Reindex incomplete: %d block(s) failed, tip %d of %d. "
                                         "The original block files are kept in %s and the reindex resumes on the next start."),
                                       nReindexFailed, nBestHeight, nHighest,
                                       (GetDataDir() / Bootstrap::REINDEX_DIRNAME).string().c_str());
            printf("Reindex: INCOMPLETE: %d failed, %s, tip %d, highest indexed %d; %s kept\n",
                   nReindexFailed, fOrphans ? "blocks without a parent remain" : "no unconnected blocks",
                   nBestHeight, nHighest, (GetDataDir() / Bootstrap::REINDEX_DIRNAME).string().c_str());
            InitWarning(strMiscWarning);
        }
    }

    if (mapArgs.count("-loadblock"))
    {
        uiInterface.InitMessage(_("Importing blockchain data file."));
        CBlockImportScope importScope(false);

        for (string strFile : mapMultiArgs["-loadblock"])
        {
            FILE *file = fopen(strFile.c_str(), "rb");
            if (!file)
                printf("-loadblock: cannot open %s\n", strFile.c_str());
            else if (!LoadExternalBlockFile(file))
                printf("-loadblock: %s did not import cleanly\n", strFile.c_str());
            if (ShutdownRequested())
                break;
        }
        AppendStateDigest(true);
        // Import-only run: stop through Shutdown so the index is flushed and marked clean.
        fSuccessfullyLoaded = true;
        fRequestShutdown = true;
#ifdef QT_GUI
        Shutdown(NULL);
        fflush(stdout);
        _exit(0);
#endif
        return false;
    }

    if (fs::exists(pathBootstrap)) {
        uiInterface.InitMessage(_("Importing bootstrap blockchain data file."));

        FILE *file = fopen(pathBootstrap.string().c_str(), "rb");
        if (file) {
            CBlockImportScope importScope(false);
            fs::path pathBootstrapOld = GetDataDir() / "bootstrap.dat.old";
            bool fComplete = false;
            int nFailed = 0;
            LoadExternalBlockFile(file, false, &fComplete, &nFailed);
            bool fOrphans = false;
            const int nHighest = HighestIndexedHeight(&fOrphans);
            // Anything short of a clean, complete import keeps the file for the next start.
            if (fComplete && nFailed == 0 && !fOrphans && nHighest <= nBestHeight)
                RenameOver(pathBootstrap, pathBootstrapOld);
            else if (!fComplete)
                printf("bootstrap.dat import interrupted; it resumes on the next start\n");
            else
                printf("bootstrap.dat import INCOMPLETE: %d failed, tip %d, highest indexed %d; file kept\n",
                       nFailed, nBestHeight, nHighest);
        }
    }

    // Start workers after recovery and imports.
    LoadCollateralnodeAnnouncements();
    NewThread(ThreadCheckCollaTeralPool, NULL);
    // Closes a recorded IV5 scan gap once a seed exists. The unlock path must not: it runs
    // under cs_main and cs_wallet.
    NewThread(ThreadPrivacyVNextScanGapCloser, NULL);
    if (pwalletMain)
    {
        if (GetBoolArg("-finalityprovision", false) && !pwalletMain->GetVoteProvisionState().fConsent)
        {
            std::string strProvisionError;
            if (!pwalletMain->SetVoteProvisionConsent(true, "", 0, strProvisionError))
                printf("-finalityprovision: %s\n", strProvisionError.c_str());
        }
        NewThread(ThreadVoteProvisioner, NULL);
    }
    // Re-proves the payloads assume-valid skipped, so a node that synced fast does not
    // trust this binary's assertion forever.
    NewThread(ThreadPrivacyVNextBackgroundVerify, NULL);
    if (GetBoolArg("-poolaudit", true))
        NewThread(ThreadPoolAudit, NULL);
    fPrivacyVNextTreeStoreStale = true;
    NewThread(ThreadPrivacyVNextTreeStore, NULL);
    LoadFinalityVoteLaneHistory();
    // Also prunes tracker state once per epoch, so it runs with voting disabled too.
    NewThread(ThreadFinalityVoter, NULL);
    {
        std::string strMixError;
        if (!StartMixService(pwalletMain, strMixError))
            return InitError("NullSend: " + strMixError);
    }

    RandAddSeedPerfmon();

    // reindex addresses found in blockchain
    if(GetBoolArg("-reindexaddr", false))
    {
        uiInterface.InitMessage(_("Rebuilding address index..."));
        nStart = GetTimeMillis();
        CBlockIndex *pblockAddrIndex = pindexBest;
    CTxDB txdbAddr("rw");
    while(pblockAddrIndex)
    {
        uiInterface.InitMessage(strprintf("Rebuilding address index, Block %i", pblockAddrIndex->nHeight));
        bool ReadFromDisk(const CBlockIndex* pindex, bool fReadTransactions=true);
        CBlock pblockAddr;
        if(pblockAddr.ReadFromDisk(pblockAddrIndex, true))
            pblockAddr.RebuildAddressIndex(txdbAddr);
        pblockAddrIndex = pblockAddrIndex->pprev;
    }

    printf("Rebuilt address index of %i blocks in %" PRId64"ms\n",
           pblockAddrIndex->nHeight, GetTimeMillis() - nStart);
    }

    //// debug print
    printf("mapBlockIndex.size() = %" PRIszu"\n",   mapBlockIndex.size());
    printf("nBestHeight = %d\n",            nBestHeight);
    printf("setKeyPool.size() = %" PRIszu"\n",      pwalletMain->setKeyPool.size());
    printf("mapWallet.size() = %" PRIszu"\n",       pwalletMain->mapWallet.size());
    printf("mapAddressBook.size() = %" PRIszu"\n",  pwalletMain->mapAddressBook.size());

    if(fNativeTor)
        printf("Native Tor Onion Relay Node Enabled\n");
    else
        printf("Native Tor Onion Relay Disabled, Using Regular Peers...\n");

    if (fDebug)
        printf("Debugging is Enabled.\n");
	else
        printf("Debugging is not enabled.\n");

    if (!fNodeStartedForRepair && !NewThread(StartNode, NULL))
        InitError(_("Error: could not start node"));

    if (fServer)
        NewThread(ThreadRPCServer, NULL);

    // Init Innova DNS.
    if (GetBoolArg("-idns", true))
    {
        #define IDNS_PORT 6565
        int port = GetArg("-idnsport", IDNS_PORT);
        int verbose = GetArg("-idnsverbose", 0);
        if (port <= 0 || port > 65535)
            port = IDNS_PORT;
        string suffix  = GetArg("-idnssuffix", "");
        string bind_ip = GetArg("-idnsbindip", IDNS_DEFAULT_BIND);
        string allowed = GetArg("-idnsallowed", "");
        string localcf = GetArg("-idnslocalcf", "");
        try {
            idns = new IDns(bind_ip.c_str(), port,
            suffix.c_str(), allowed.c_str(), localcf.c_str(), verbose);
            printf("Innova DNS Server started on %d!\n", port);
        } catch (const std::exception& e) {
            printf("WARNING: IDNS failed to start: %s\n", e.what());
            printf("         Node will continue without IDNS service.\n");
            idns = NULL;
        }
    }

    // Step 11.5: ZK proof context
    if (!CZKContext::Initialize())
    {
        printf("ERROR: Failed to initialize ZK proof context. Shielded transactions will be rejected.\n");
        printf("       This node will not be able to validate shielded blocks post fork height.\n");
    }

    // Step 11.6: Dandelion++
    if (GetBoolArg("-dandelion", true))
    {
        dandelionState.SetEnabled(true);
        printf("Dandelion++ network privacy enabled\n");
    }
    else
    {
        dandelionState.SetEnabled(false);
        printf("Dandelion++ network privacy disabled\n");
    }

    // ********************************************************* Step 12: finished

    uiInterface.InitMessage(_("Done loading"));
    printf("Done loading\n");

    if (!strErrors.str().empty())
        return InitError(strErrors.str());

    fSuccessfullyLoaded = true;
    SetStartupRecoveryActive(false);
    if (fNodeStartedForRepair && !StartStakeMiner())
        return InitError(_("Could not start staking after block data recovery"));

#if !defined(QT_GUI)
    startupBanner.Ready();
    // Loop until process is exit()ed from shutdown() function,
    // called from ThreadRPCServer thread when a "stop" command is received.
    while (1)
        //MilliSleep(5000);
        sleep(5);
#endif

    return true;
}
