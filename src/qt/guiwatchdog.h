#ifndef GUIWATCHDOG_H
#define GUIWATCHDOG_H

#include <QObject>
#include <QElapsedTimer>
#include <atomic>
#include <cstdint>
#include <thread>
#include <vector>

class QTimer;

/** -guiwatchdog=<ms>: measures GUI event-loop latency and logs every stall over
 *  the threshold with a backtrace of the GUI thread. Off unless the option is set. */
class GuiWatchdog : public QObject
{
    Q_OBJECT

public:
    static void install(QObject *parent);
    ~GuiWatchdog();

private Q_SLOTS:
    void tick();
    void report();
    void nextPage();

private:
    GuiWatchdog(QObject *parent, int thresholdMs);
    void watch();

    int thresholdMs;
    QTimer *tickTimer;
    QTimer *reportTimer;
    QElapsedTimer clock;
    qint64 lastTick;
    // Fixed-size latency histogram, 1 ms buckets; the last bucket holds everything above.
    static const int HIST_MAX = 60000;
    std::vector<uint32_t> hist = std::vector<uint32_t>(HIST_MAX + 1, 0);
    uint64_t nSamples = 0;
    int maxLate = 0;
    std::atomic<qint64> heartbeat;
    std::atomic<bool> stop;
    std::thread watcher;
};

#endif // GUIWATCHDOG_H
