#include "guiwatchdog.h"

#include "util.h"

#include <QTimer>
#include <algorithm>
#include <chrono>
#include <cstring>

#if defined(__linux__) || defined(__APPLE__)
#include <execinfo.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#define GUIWATCHDOG_TRACE 1
#endif

static const int TICK_MS = 20;

#ifdef GUIWATCHDOG_TRACE
static pthread_t guiThread;
static void *traceFrames[64];
static std::atomic<int> traceDepth(-1);

static void TraceHandler(int)
{
    traceDepth = backtrace(traceFrames, 64);
}
#endif

void GuiWatchdog::install(QObject *parent)
{
    if (!mapArgs.count("-guiwatchdog"))
        return;
    int ms = GetArg("-guiwatchdog", 100);
    new GuiWatchdog(parent, ms > 0 ? ms : 100);
}

GuiWatchdog::GuiWatchdog(QObject *parent, int thresholdMs) :
    QObject(parent), thresholdMs(thresholdMs), lastTick(0), heartbeat(0), stop(false)
{
    clock.start();
#ifdef GUIWATCHDOG_TRACE
    guiThread = pthread_self();
    // The first backtrace() loads the unwinder; do it here, not in the handler.
    traceDepth = backtrace(traceFrames, 64);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = TraceHandler;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR2, &sa, NULL);
#endif
    tickTimer = new QTimer(this);
    tickTimer->setTimerType(Qt::PreciseTimer);
    connect(tickTimer, SIGNAL(timeout()), this, SLOT(tick()));
    tickTimer->start(TICK_MS);
    reportTimer = new QTimer(this);
    connect(reportTimer, SIGNAL(timeout()), this, SLOT(report()));
    reportTimer->start(30000);
    int cycleMs = GetArg("-guiwatchdogcycle", 0);
    if (cycleMs > 0) {
        QTimer *cycle = new QTimer(this);
        connect(cycle, SIGNAL(timeout()), this, SLOT(nextPage()));
        cycle->start(cycleMs);
    }
    lastTick = clock.elapsed();
    heartbeat = lastTick;
    watcher = std::thread(&GuiWatchdog::watch, this);
    OutputDebugStringF("guiwatchdog: on, threshold %d ms\n", thresholdMs);
}

GuiWatchdog::~GuiWatchdog()
{
    stop = true;
    if (watcher.joinable())
        watcher.join();
    report();
}

void GuiWatchdog::tick()
{
    qint64 now = clock.elapsed();
    int late = std::max<qint64>(0, now - lastTick - TICK_MS);
    samples.push_back(late);
    lastTick = now;
    heartbeat = now;
    if (late >= thresholdMs)
        OutputDebugStringF("guiwatchdog: stall %d ms\n", late);
}

// -guiwatchdogcycle=<ms>: walk the main pages so their refresh paths run under measurement.
void GuiWatchdog::nextPage()
{
    static const char *pages[] = {"gotoOverviewPage", "gotoHistoryPage", "gotoStakingPage",
        "gotoPrivacyPage", "gotoMintingPage", "gotoReceiveCoinsPage", "gotoSendCoinsPage",
        "gotoAddressBookPage", "gotoIDAGPage", "gotoStatisticsPage", "gotoBlockBrowser",
        "gotoManageNamesPage", "gotoCollateralnodeManagerPage", "gotoMessagePage", "gotoMultisigPage"};
    static size_t next = 0;
    const char *page = pages[next++ % (sizeof(pages) / sizeof(pages[0]))];
    OutputDebugStringF("guiwatchdog: page %s\n", page);
    QMetaObject::invokeMethod(parent(), page);
}

void GuiWatchdog::report()
{
    if (samples.empty())
        return;
    std::vector<int> s(samples);
    std::sort(s.begin(), s.end());
    auto pct = [&](double p) { return s[std::min(s.size() - 1, (size_t)(p * s.size()))]; };
    int over = s.end() - std::lower_bound(s.begin(), s.end(), thresholdMs);
    OutputDebugStringF("guiwatchdog: n=%u p50=%d p99=%d p999=%d max=%d over%d=%d\n",
              (unsigned)s.size(), pct(0.5), pct(0.99), pct(0.999), s.back(), thresholdMs, over);
}

void GuiWatchdog::watch()
{
    qint64 traced = -1;
    while (!stop) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        qint64 beat = heartbeat;
        if (clock.elapsed() - beat < thresholdMs || beat == traced)
            continue;
        traced = beat;
#ifdef GUIWATCHDOG_TRACE
        traceDepth = -1;
        pthread_kill(guiThread, SIGUSR2);
        for (int i = 0; i < 100 && traceDepth < 0; i++)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        int depth = traceDepth;
        if (depth <= 0)
            continue;
        char **names = backtrace_symbols(traceFrames, depth);
        std::string trace;
        for (int i = 2; i < depth && names; i++)
            trace += std::string("  ") + names[i] + "\n";
        free(names);
        OutputDebugStringF("guiwatchdog: gui thread blocked > %d ms, %d frames\n%s", thresholdMs, depth, trace.c_str());
#endif
    }
}
