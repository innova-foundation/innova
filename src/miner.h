// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2013 The NovaCoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef NOVACOIN_MINER_H
#define NOVACOIN_MINER_H

#include "main.h"
#include "wallet.h"

/* Generate a new block, without valid proof-of-work. pnCNPaymentOut: CN payment index or -1. */
CBlock* CreateNewBlock(CWallet* pwallet, bool fProofOfStake=false, int64_t* pFees = 0,
                       int* pnCNPaymentOut = 0, const CScript* pPayoutScript = 0);

/** Why the last CreateNewBlock on this thread returned NULL. */
std::string GetCreateNewBlockError();
/** A cached mergeset template's parent set still passes the parent-set rule. */
bool MergesetTemplateParentsValid(const CBlock* pblock, const CBlockIndex* pindexPrev);

/** Random sort key for tx selection; dUniform in (0,1). */
double FeeWeightedSelectionKey(double dFeePerKb, double dUniform);

/** Modify the extranonce in a block */
void IncrementExtraNonce(CBlock* pblock, CBlockIndex* pindexPrev, unsigned int& nExtraNonce);

/** Do mining precalculation */
void FormatHashBuffers(CBlock* pblock, char* pmidstate, char* pdata, char* phash1);

/** Check mined proof-of-work block */
bool CheckWork(CBlock* pblock, CWallet& wallet, CReserveKey& reservekey);

/** Check mined proof-of-stake block */
bool CheckStake(CBlock* pblock, CWallet& wallet);

/** Base sha256 mining transform */
void SHA256Transform(void* pstate, void* pinput, const void* pinit);

/** Background CPU PoW miner (testnet/regtest) */
struct CPUMinerThreadArg { CWallet* pwallet; uint64_t nGeneration; };
void ThreadCPUMiner(void* parg);
void CPUMiner(CWallet* pwallet, uint64_t nGeneration);
uint64_t CPUMinerBegin(int nThreads, int nTarget);
void CPUMinerStop();
int CPUMinerLiveThreads();
bool CPUMinerWaitIdle(int64_t nTimeoutMs);
bool CPUMinerGenerationActive(uint64_t nGeneration);
void CPUMinerConsumeAcceptedBlock(uint64_t nGeneration);
/** Stops any running CPU miner, waits for its threads to exit, then starts nThreads. */
int StartCPUMinerThreads(CWallet* pwallet, int nThreads, int nTarget);
extern bool fCPUMining;
extern int nCPUMinerThreads;
extern int nCPUMineTarget;

#endif // NOVACOIN_MINER_H
