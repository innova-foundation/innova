// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "parallelverify.h"

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace {

std::mutex g_mutex;
std::condition_variable g_cvWork;
std::condition_variable g_cvDone;
std::vector<std::thread> g_threads;
bool g_fStop = false;

const std::vector<std::function<void()> >* g_pBatch = nullptr;
uint64_t g_nGeneration = 0;
std::atomic<size_t> g_nNext(0);
size_t g_nDone = 0;
int g_nActive = 0;
std::atomic<int> g_nWorkers(0);

// One batch at a time; a second caller runs its jobs inline.
std::mutex g_batchMutex;

void RunJob(const std::function<void()>& job)
{
    try {
        job();
    } catch (...) {
        // A failed warm-up leaves the cache cold; the serial check decides.
    }
}

// Claims jobs until none are left; returns how many this thread ran.
size_t Drain(const std::vector<std::function<void()> >& vJobs)
{
    size_t nRan = 0;
    while (true) {
        const size_t i = g_nNext.fetch_add(1);
        if (i >= vJobs.size())
            break;
        RunJob(vJobs[i]);
        ++nRan;
    }
    return nRan;
}

std::atomic<size_t> g_nWorkerJobs(0);

void WorkerLoop()
{
    uint64_t nSeen = 0;
    std::unique_lock<std::mutex> lock(g_mutex);
    while (true) {
        g_cvWork.wait(lock, [&] { return g_fStop || (g_pBatch && g_nGeneration != nSeen); });
        if (g_fStop)
            return;
        nSeen = g_nGeneration;
        const std::vector<std::function<void()> >* pBatch = g_pBatch;
        ++g_nActive;
        lock.unlock();
        const size_t nRan = Drain(*pBatch);
        g_nWorkerJobs += nRan;
        lock.lock();
        g_nDone += nRan;
        --g_nActive;
        g_cvDone.notify_all();
    }
}

} // namespace

int ParallelVerifyThreadsForArg(int nPar, int nCores)
{
    if (nCores < 1)
        nCores = 1;
    int n = nPar <= 0 ? nCores + nPar : nPar;
    if (n < 1)
        n = 1;
    if (n > MAX_PARALLEL_VERIFY_THREADS)
        n = MAX_PARALLEL_VERIFY_THREADS;
    return n;
}

void StartParallelVerify(int nWorkers)
{
    StopParallelVerify();
    if (nWorkers > MAX_PARALLEL_VERIFY_THREADS - 1)
        nWorkers = MAX_PARALLEL_VERIFY_THREADS - 1;
    if (nWorkers <= 0)
        return;
    std::lock_guard<std::mutex> batch(g_batchMutex);
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_fStop = false;
    }
    for (int i = 0; i < nWorkers; i++)
        g_threads.emplace_back(WorkerLoop);
    g_nWorkers = nWorkers;
}

void StopParallelVerify()
{
    std::lock_guard<std::mutex> batch(g_batchMutex);
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_fStop = true;
    }
    g_cvWork.notify_all();
    for (std::thread& t : g_threads)
        t.join();
    g_threads.clear();
    g_nWorkers = 0;
}

int ParallelVerifyWorkers()
{
    return g_nWorkers.load();
}

size_t RunParallelVerify(const std::vector<std::function<void()> >& vJobs)
{
    std::unique_lock<std::mutex> batch(g_batchMutex, std::try_to_lock);
    if (!batch.owns_lock() || g_nWorkers.load() == 0 || vJobs.size() < 2) {
        for (const std::function<void()>& job : vJobs)
            RunJob(job);
        return 0;
    }

    const size_t nBefore = g_nWorkerJobs.load();
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_nNext = 0;
        g_nDone = 0;
        g_pBatch = &vJobs;
        ++g_nGeneration;
    }
    g_cvWork.notify_all();

    const size_t nMine = Drain(vJobs);

    std::unique_lock<std::mutex> lock(g_mutex);
    g_nDone += nMine;
    g_cvDone.wait(lock, [&] { return g_nDone >= vJobs.size() && g_nActive == 0; });
    g_pBatch = nullptr;
    return g_nWorkerJobs.load() - nBefore;
}
