// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef INNOVA_PARALLELVERIFY_H
#define INNOVA_PARALLELVERIFY_H

#include <cstddef>
#include <functional>
#include <vector>

static const int MAX_PARALLEL_VERIFY_THREADS = 16;

// Total verification threads for a -par value, the caller included: 0 = one per core,
// a negative value leaves that many cores free. Clamped to [1, MAX_PARALLEL_VERIFY_THREADS].
int ParallelVerifyThreadsForArg(int nPar, int nCores);

// Starts nWorkers threads beside the calling thread; 0 runs every batch inline.
void StartParallelVerify(int nWorkers);
void StopParallelVerify();
int ParallelVerifyWorkers();

// Runs every job before returning; the caller takes jobs too. Jobs only warm caches, so a
// job must not take node locks or touch state other than those caches. When another batch
// is running the jobs run inline. Returns how many ran on worker threads.
size_t RunParallelVerify(const std::vector<std::function<void()> >& vJobs);

#endif
