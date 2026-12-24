// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Block validation with and without the verification threads: same verdict, same
// failing transaction, same log.

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <stdio.h>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include "../bignum.h"
#include "../key.h"
#include "../main.h"
#include "../miner.h"
#include "../parallelverify.h"
#include "../script.h"
#include "../txdb.h"
#include "../util.h"
#include "../verifycache.h"
#include "../wallet.h"

extern CWallet* pwalletMain;
extern bool fPrintToConsole;

BOOST_AUTO_TEST_SUITE(parallel_verify_tests)

namespace {

const int kTestWorkers = 3;

struct DetachedWalletGuard
{
    DetachedWalletGuard() { UnregisterWallet(pwalletMain); }
    ~DetachedWalletGuard() { RegisterWallet(pwalletMain); }
};

struct MockClockGuard
{
    ~MockClockGuard() { SetMockTime(0); }
};

// Regtest reads the mainnet checkpoints; without this ECDSA is skipped at fixture heights.
struct FullReplayVerifyGuard
{
    bool fSaved;
    FullReplayVerifyGuard() : fSaved(fFullReplayVerify) { fFullReplayVerify = true; }
    ~FullReplayVerifyGuard() { fFullReplayVerify = fSaved; }
};

// Leaves the suite's worker count in place whatever an arm changed.
struct WorkersGuard
{
    ~WorkersGuard() { StartParallelVerify(kTestWorkers); }
};

class CaptureLog
{
public:
    CaptureLog() : nSavedFd(-1), fSavedPrintToConsole(fPrintToConsole), pFile(NULL) {}

    bool Begin()
    {
        pFile = tmpfile();
        if (pFile == NULL)
            return false;
        fflush(stdout);
        nSavedFd = dup(fileno(stdout));
        if (nSavedFd == -1 || dup2(fileno(pFile), fileno(stdout)) == -1)
            return false;
        fPrintToConsole = true;
        return true;
    }

    std::string End()
    {
        fPrintToConsole = fSavedPrintToConsole;
        fflush(stdout);
        if (nSavedFd != -1)
        {
            dup2(nSavedFd, fileno(stdout));
            close(nSavedFd);
            nSavedFd = -1;
        }
        std::string out;
        if (pFile != NULL)
        {
            rewind(pFile);
            char buf[4096];
            size_t n;
            while ((n = fread(buf, 1, sizeof(buf), pFile)) > 0)
                out.append(buf, n);
            fclose(pFile);
            pFile = NULL;
        }
        return out;
    }

    ~CaptureLog()
    {
        if (pFile != NULL || nSavedFd != -1)
            End();
    }

private:
    int nSavedFd;
    bool fSavedPrintToConsole;
    FILE* pFile;
};

CBlockIndex* BestIndex()
{
    LOCK(cs_main);
    return pindexBest;
}

bool GrindHeader(CBlock* pblock)
{
    CBigNum target;
    target.SetCompact(pblock->nBits);
    const uint256 hashTarget = target.getuint256();
    unsigned int nHashes = 0;
    while (pblock->GetPoWHash() > hashTarget)
    {
        ++pblock->nNonce;
        if (pblock->nNonce == 0)
            ++pblock->nTime;
        if (++nHashes > 4000000U)
            return false;
    }
    return true;
}

bool MineTo(int nTarget)
{
    unsigned int nExtraNonce = 0;
    while (BestIndex() != NULL && BestIndex()->nHeight < nTarget)
    {
        CBlockIndex* pindexPrev = BestIndex();
        std::unique_ptr<CBlock> pblock(CreateNewBlock(pwalletMain));
        if (pblock.get() == NULL)
            return false;
        IncrementExtraNonce(pblock.get(), pindexPrev, nExtraNonce);
        if (!GrindHeader(pblock.get()))
            return false;
        if (!ProcessBlock(NULL, pblock.get()))
            return false;
        if (BestIndex()->nHeight != pindexPrev->nHeight + 1)
            return false;
    }
    return BestIndex() != NULL && BestIndex()->nHeight >= nTarget;
}

CBlockIndex* AncestorAt(int nHeight)
{
    LOCK(cs_main);
    CBlockIndex* p = pindexBest;
    while (p != NULL && p->nHeight > nHeight)
        p = p->pprev;
    return (p != NULL && p->nHeight == nHeight) ? p : NULL;
}

// The largest unspent wallet-owned output at or below nMaxHeight.
bool FindFundingOutput(int nMaxHeight, CTransaction& txOut, unsigned int& nOutIndex)
{
    int64_t nBest = 0;
    CTxDB txdb("r");
    for (int h = nMaxHeight; h >= 1; h--)
    {
        CBlockIndex* pindex = AncestorAt(h);
        if (pindex == NULL)
            continue;
        CBlock block;
        if (!block.ReadFromDisk(pindex, true))
            continue;
        for (const CTransaction& tx : block.vtx)
        {
            CTxIndex txindex;
            if (!txdb.ReadTxIndex(tx.GetHash(), txindex))
                continue;
            for (unsigned int n = 0; n < tx.vout.size(); n++)
            {
                if (tx.vout[n].nValue <= 0)
                    continue;
                if (n >= txindex.vSpent.size() || !txindex.vSpent[n].IsNull())
                    continue;
                if (IsMine(*pwalletMain, tx.vout[n].scriptPubKey) == MINE_NO)
                    continue;
                if (tx.vout[n].nValue <= nBest)
                    continue;
                nBest = tx.vout[n].nValue;
                txOut = tx;
                nOutIndex = n;
            }
        }
    }
    return nBest > 0;
}

CBlockIndex* ParentIndexOf(const CBlock& block)
{
    LOCK(cs_main);
    std::map<uint256, CBlockIndex*>::const_iterator mi =
        mapBlockIndex.find(block.hashPrevBlock);
    return mi == mapBlockIndex.end() ? NULL : mi->second;
}

struct Candidate
{
    CBlock block;
    uint256 hash;
    CBlockIndex index;
    CBlockIndex* pparent;

    Candidate() : pparent(NULL) {}
    CBlockIndex* Index() { return &index; }
};

bool BuildCandidate(Candidate& out)
{
    std::unique_ptr<CBlock> pblock(CreateNewBlock(pwalletMain));
    if (pblock.get() == NULL)
        return false;
    CBlockIndex* pindexParent = ParentIndexOf(*pblock);
    if (pindexParent == NULL)
        return false;
    unsigned int nExtraNonce = 0;
    IncrementExtraNonce(pblock.get(), pindexParent, nExtraNonce);
    out.block = *pblock;
    out.pparent = pindexParent;
    return true;
}

bool SealCandidate(Candidate& out)
{
    out.block.hashMerkleRoot = out.block.BuildMerkleTree();
    if (!GrindHeader(&out.block))
        return false;
    out.hash = out.block.GetHash();
    out.index = CBlockIndex(0, 0, out.block);
    out.index.pprev = out.pparent;
    out.index.nHeight = out.pparent->nHeight + 1;
    out.index.phashBlock = &out.hash;
    return true;
}

struct ConnectOutcome
{
    CBlock::ConnectResult result;
    bool fConnected;
    std::string strErrors;
    int64_t nMicros;
};

std::string ErrorLines(const std::string& strLog)
{
    std::string out;
    size_t nPos = 0;
    while (nPos < strLog.size())
    {
        size_t nEnd = strLog.find('\n', nPos);
        if (nEnd == std::string::npos)
            nEnd = strLog.size();
        const std::string line = strLog.substr(nPos, nEnd - nPos);
        if (line.find("ERROR") != std::string::npos || line.find("WARNING") != std::string::npos)
            out += line + "\n";
        nPos = nEnd + 1;
    }
    return out;
}

// Connect with cold caches and discard every write.
ConnectOutcome ConnectCold(Candidate& cb, int nWorkers)
{
    StartParallelVerify(nWorkers);
    ClearSignatureCache();
    VerifyProofCacheClear();
    ConnectOutcome out;
    LOCK(cs_main);
    CTxDB txdb;
    out.result = CBlock::CONNECT_RESULT_INVALID;
    BOOST_REQUIRE(txdb.TxnBegin());
    CaptureLog log;
    BOOST_REQUIRE(log.Begin());
    const int64_t nStart = GetTimeMicros();
    out.fConnected = cb.block.ConnectBlock(txdb, cb.Index(), false, false, &out.result);
    out.nMicros = GetTimeMicros() - nStart;
    out.strErrors = ErrorLines(log.End());
    BOOST_REQUIRE(txdb.TxnAbort());
    return out;
}

// A wallet-owned transaction with nOutputs equal outputs, mined into the chain.
bool MineSplit(unsigned int nOutputs, CTransaction& txSplit, int64_t& nEach)
{
    CTransaction txFund;
    unsigned int nFundOut = 0;
    if (!FindFundingOutput(BestIndex()->nHeight, txFund, nFundOut))
        return false;
    const CScript scriptOwn = txFund.vout[nFundOut].scriptPubKey;
    const int64_t nValue = txFund.vout[nFundOut].nValue;
    nEach = (nValue - CENT) / nOutputs;
    if (nEach <= 2 * CENT)
        return false;

    std::unique_ptr<CBlock> pblock(CreateNewBlock(pwalletMain));
    if (pblock.get() == NULL)
        return false;
    CBlockIndex* pindexParent = ParentIndexOf(*pblock);
    if (pindexParent == NULL)
        return false;
    unsigned int nExtraNonce = 0;
    IncrementExtraNonce(pblock.get(), pindexParent, nExtraNonce);

    txSplit = CTransaction();
    txSplit.nTime = pblock->nTime;
    txSplit.vin.push_back(CTxIn(txFund.GetHash(), nFundOut));
    for (unsigned int i = 0; i < nOutputs; i++)
        txSplit.vout.push_back(CTxOut(nEach, scriptOwn));
    if (!SignSignature(*pwalletMain, txFund, txSplit, 0, SIGHASH_ALL))
        return false;
    pblock->vtx.push_back(txSplit);
    pblock->hashMerkleRoot = pblock->BuildMerkleTree();
    if (!GrindHeader(pblock.get()))
        return false;
    const int nBefore = BestIndex()->nHeight;
    if (!ProcessBlock(NULL, pblock.get()))
        return false;
    return BestIndex()->nHeight == nBefore + 1;
}

// nTx spends of nPerTx split outputs each, starting at split output nFirst.
std::vector<CTransaction> BuildSpends(const CTransaction& txSplit, int64_t nEach,
                                      unsigned int nFirst, unsigned int nTx,
                                      unsigned int nPerTx, unsigned int nTime)
{
    std::vector<CTransaction> vtx;
    for (unsigned int t = 0; t < nTx; t++)
    {
        CTransaction tx;
        tx.nTime = nTime;
        for (unsigned int k = 0; k < nPerTx; k++)
            tx.vin.push_back(CTxIn(txSplit.GetHash(), nFirst + t * nPerTx + k));
        tx.vout.push_back(CTxOut(nEach * nPerTx - CENT, txSplit.vout[0].scriptPubKey));
        for (unsigned int k = 0; k < nPerTx; k++)
            BOOST_REQUIRE(SignSignature(*pwalletMain, txSplit, tx, k, SIGHASH_ALL));
        vtx.push_back(tx);
    }
    return vtx;
}

void BreakSignature(CTransaction& tx, unsigned int nIn)
{
    CScript& script = tx.vin[nIn].scriptSig;
    BOOST_REQUIRE(script.size() > 20);
    script[12] ^= 0x01;
}

void Overspend(CTransaction& tx, const CTransaction& txSplit, int64_t nEach)
{
    tx.vout[0].nValue = nEach * tx.vin.size() + CENT;
    for (unsigned int k = 0; k < tx.vin.size(); k++)
        BOOST_REQUIRE(SignSignature(*pwalletMain, txSplit, tx, k, SIGHASH_ALL));
}

std::string ShortHash(const CTransaction& tx)
{
    return tx.GetHash().ToString().substr(0, 10);
}

} // namespace

BOOST_AUTO_TEST_CASE(thread_count_follows_par)
{
    BOOST_CHECK_EQUAL(ParallelVerifyThreadsForArg(0, 8), 8);
    BOOST_CHECK_EQUAL(ParallelVerifyThreadsForArg(-2, 8), 6);
    BOOST_CHECK_EQUAL(ParallelVerifyThreadsForArg(-20, 8), 1);
    BOOST_CHECK_EQUAL(ParallelVerifyThreadsForArg(1, 8), 1);
    BOOST_CHECK_EQUAL(ParallelVerifyThreadsForArg(3, 8), 3);
    BOOST_CHECK_EQUAL(ParallelVerifyThreadsForArg(64, 8), MAX_PARALLEL_VERIFY_THREADS);
    BOOST_CHECK_EQUAL(ParallelVerifyThreadsForArg(0, 0), 1);
}

BOOST_AUTO_TEST_CASE(every_job_runs_once_and_workers_take_some)
{
    WorkersGuard guard;
    StartParallelVerify(kTestWorkers);
    BOOST_REQUIRE_EQUAL(ParallelVerifyWorkers(), kTestWorkers);

    size_t nWorkerTotal = 0;
    for (int round = 0; round < 50; round++)
    {
        std::vector<std::atomic<int> > vCount(200);
        for (std::atomic<int>& c : vCount)
            c = 0;
        std::vector<std::function<void()> > vJobs;
        for (size_t i = 0; i < vCount.size(); i++)
            vJobs.push_back([&vCount, i]() {
                std::this_thread::sleep_for(std::chrono::microseconds(20));
                ++vCount[i];
                if (i % 17 == 0)
                    throw std::runtime_error("job failure stays contained");
            });
        const size_t nWorker = RunParallelVerify(vJobs);
        for (size_t i = 0; i < vCount.size(); i++)
            BOOST_REQUIRE_EQUAL(vCount[i].load(), 1);
        BOOST_CHECK(nWorker <= vJobs.size());
        nWorkerTotal += nWorker;
    }
    BOOST_CHECK(nWorkerTotal > 0);

    StopParallelVerify();
    BOOST_CHECK_EQUAL(ParallelVerifyWorkers(), 0);
    std::atomic<int> nRan(0);
    std::vector<std::function<void()> > vInline(10, [&nRan]() { ++nRan; });
    BOOST_CHECK_EQUAL(RunParallelVerify(vInline), 0U);
    BOOST_CHECK_EQUAL(nRan.load(), 10);
}

BOOST_AUTO_TEST_CASE(a_second_caller_runs_inline)
{
    WorkersGuard guard;
    StartParallelVerify(kTestWorkers);
    std::atomic<bool> fStarted(false), fRelease(false);
    std::atomic<int> nOuter(0);
    std::vector<std::function<void()> > vSlow;
    for (int i = 0; i < 8; i++)
        vSlow.push_back([&]() {
            fStarted = true;
            while (!fRelease)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            ++nOuter;
        });
    std::thread outer([&]() { RunParallelVerify(vSlow); });
    while (!fStarted)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));

    std::atomic<int> nInner(0);
    std::vector<std::function<void()> > vInner(5, [&nInner]() { ++nInner; });
    BOOST_CHECK_EQUAL(RunParallelVerify(vInner), 0U);
    BOOST_CHECK_EQUAL(nInner.load(), 5);

    fRelease = true;
    outer.join();
    BOOST_CHECK_EQUAL(nOuter.load(), 8);
}

// The same blocks, valid and invalid, connected with no workers and with workers.
BOOST_AUTO_TEST_CASE(connect_verdicts_match_serial_validation)
{
    BOOST_REQUIRE(fRegTest);
    BOOST_REQUIRE(pindexBest != NULL);

    DetachedWalletGuard walletGuard;
    MockClockGuard clockGuard;
    FullReplayVerifyGuard replayGuard;
    WorkersGuard workersGuard;

    BOOST_REQUIRE_MESSAGE(MineTo(BestIndex()->nHeight + 2), "could not extend the fixture");
    SetMockTime(GetTime() + 10 * CollateralnodePaymentWindowSeconds());

    const unsigned int nTx = 12, nPerTx = 4;
    CTransaction txSplit;
    int64_t nEach = 0;
    BOOST_REQUIRE_MESSAGE(MineSplit(nTx * nPerTx, txSplit, nEach), "could not fund the arms");

    struct Arm
    {
        const char* name;
        std::vector<int> vBadSig;
        std::vector<int> vOverspend;
        int nExpectFail;
    };
    const Arm arms[] = {
        { "all valid",                    {},     {},     -1 },
        { "one bad signature",            {5},    {},      5 },
        { "two bad signatures",           {3, 8}, {},      3 },
        { "overspend before bad sig",     {7},    {4},     4 },
        { "bad sig before overspend",     {6},    {9},     6 },
        { "last tx bad",                  {11},   {},     11 },
    };

    for (const Arm& arm : arms)
    {
        Candidate cb;
        BOOST_REQUIRE(BuildCandidate(cb));
        std::vector<CTransaction> vSpend =
            BuildSpends(txSplit, nEach, 0, nTx, nPerTx, cb.block.nTime);
        for (int i : arm.vOverspend)
            Overspend(vSpend[i], txSplit, nEach);
        for (int i : arm.vBadSig)
            BreakSignature(vSpend[i], (unsigned int)(i % nPerTx));
        for (const CTransaction& tx : vSpend)
            cb.block.vtx.push_back(tx);
        BOOST_REQUIRE(SealCandidate(cb));

        const ConnectOutcome serial = ConnectCold(cb, 0);
        const ConnectOutcome parallel = ConnectCold(cb, kTestWorkers);

        BOOST_CHECK_MESSAGE(serial.result == parallel.result && serial.fConnected == parallel.fConnected,
                            arm.name << ": serial " << (int)serial.result << " parallel "
                                     << (int)parallel.result);
        BOOST_CHECK_MESSAGE(serial.strErrors == parallel.strErrors,
                            arm.name << ": logs differ\nserial:\n" << serial.strErrors
                                     << "parallel:\n" << parallel.strErrors);
        if (arm.nExpectFail < 0)
        {
            BOOST_CHECK_MESSAGE(serial.result == CBlock::CONNECT_RESULT_OK,
                                arm.name << ": " << serial.strErrors);
        }
        else
        {
            BOOST_CHECK_MESSAGE(serial.result == CBlock::CONNECT_RESULT_INVALID,
                                arm.name << ": result " << (int)serial.result);
            const std::string strFail = ShortHash(vSpend[arm.nExpectFail]);
            BOOST_CHECK_MESSAGE(parallel.strErrors.find(strFail) != std::string::npos,
                                arm.name << ": failing tx " << strFail << " not named:\n"
                                         << parallel.strErrors);
            for (size_t i = 0; i < vSpend.size(); i++)
                if ((int)i != arm.nExpectFail)
                    BOOST_CHECK_MESSAGE(parallel.strErrors.find(ShortHash(vSpend[i])) == std::string::npos,
                                        arm.name << ": tx " << i << " named as failing");
        }
    }

    // The warm-up reaches the workers. The caller can drain a batch before one wakes, so retry cold.
    Candidate cb;
    BOOST_REQUIRE(BuildCandidate(cb));
    for (const CTransaction& tx : BuildSpends(txSplit, nEach, 0, nTx, nPerTx, cb.block.nTime))
        cb.block.vtx.push_back(tx);
    BOOST_REQUIRE(SealCandidate(cb));
    StartParallelVerify(kTestWorkers);
    {
        LOCK(cs_main);
        CTxDB txdb("r");
        size_t nWorker = 0;
        for (int i = 0; i < 200 && nWorker == 0; i++)
        {
            ClearSignatureCache();
            nWorker = PrewarmBlockSignatures(txdb, cb.block, cb.Index(), SCRIPT_VERIFY_P2SH);
        }
        BOOST_CHECK(nWorker > 0);
    }
    StartParallelVerify(0);
    {
        LOCK(cs_main);
        CTxDB txdb("r");
        BOOST_CHECK_EQUAL(PrewarmBlockSignatures(txdb, cb.block, cb.Index(),
                                                 SCRIPT_VERIFY_P2SH), 0U);
    }
}

// Malformed IV5 payloads: CheckBlock names the same transaction either way.
BOOST_AUTO_TEST_CASE(check_block_verdicts_match_serial_validation)
{
    BOOST_REQUIRE(fRegTest);
    WorkersGuard workersGuard;

    std::unique_ptr<CBlock> ptemplate(CreateNewBlock(pwalletMain));
    BOOST_REQUIRE(ptemplate.get() != NULL);

    struct Arm
    {
        const char* name;
        int nEmptyVout;
        int nIV5;
    };
    const Arm arms[] = {
        { "payloads only",         -1, 4 },
        { "bad shape first",        0, 4 },
        { "bad shape after",        3, 3 },
    };

    for (const Arm& arm : arms)
    {
        int nResult[2];
        std::vector<int> vDoS[2];
        std::string strErr[2];
        for (int pass = 0; pass < 2; pass++)
        {
            CBlock block = *ptemplate;
            for (int i = 0; i < arm.nIV5 + (arm.nEmptyVout >= 0 ? 1 : 0); i++)
            {
                CTransaction tx;
                tx.nTime = block.nTime;
                if (i == arm.nEmptyVout)
                {
                    tx.vin.push_back(CTxIn(GetRandHash(), 0));
                }
                else
                {
                    tx.nVersion = SHIELDED_TX_VERSION_DSP;
                    std::vector<unsigned char> vch(200 + 13 * i);
                    for (size_t b = 0; b < vch.size(); b++)
                        vch[b] = (unsigned char)(b * 31 + i);
                    tx.privacyVNext.vchPayload = vch;
                }
                block.vtx.push_back(tx);
            }
            block.hashMerkleRoot = block.BuildMerkleTree();
            StartParallelVerify(pass == 0 ? 0 : kTestWorkers);
            VerifyProofCacheClear();
            CaptureLog log;
            BOOST_REQUIRE(log.Begin());
            nResult[pass] = block.CheckBlock(false, true, true) ? 1 : 0;
            strErr[pass] = ErrorLines(log.End());
            for (const CTransaction& tx : block.vtx)
                vDoS[pass].push_back(tx.nDoS);
        }
        BOOST_CHECK_MESSAGE(nResult[0] == 0, arm.name << ": malformed block accepted");
        BOOST_CHECK_EQUAL(nResult[0], nResult[1]);
        BOOST_CHECK_MESSAGE(vDoS[0] == vDoS[1], arm.name << ": a different transaction was charged");
        BOOST_CHECK_MESSAGE(strErr[0] == strErr[1],
                            arm.name << ": logs differ\n" << strErr[0] << "--\n" << strErr[1]);
    }
}

// ConnectBlock time for a block of transparent spends, cold caches, serial vs workers.
BOOST_AUTO_TEST_CASE(connect_block_throughput)
{
    BOOST_REQUIRE(fRegTest);
    DetachedWalletGuard walletGuard;
    MockClockGuard clockGuard;
    FullReplayVerifyGuard replayGuard;
    WorkersGuard workersGuard;

    BOOST_REQUIRE_MESSAGE(MineTo(BestIndex()->nHeight + 2), "could not extend the fixture");
    SetMockTime(GetTime() + 10 * CollateralnodePaymentWindowSeconds());

    unsigned int nTx = 100;
    const unsigned int nPerTx = 4;
    CTransaction txSplit;
    int64_t nEach = 0;
    while (!MineSplit(nTx * nPerTx, txSplit, nEach) && nTx > 10)
        nTx /= 2;
    BOOST_REQUIRE_MESSAGE(nEach > 0 && txSplit.vout.size() == nTx * nPerTx, "could not fund the block");

    Candidate cb;
    BOOST_REQUIRE(BuildCandidate(cb));
    for (const CTransaction& tx : BuildSpends(txSplit, nEach, 0, nTx, nPerTx, cb.block.nTime))
        cb.block.vtx.push_back(tx);
    BOOST_REQUIRE(SealCandidate(cb));

    const int vWorkers[] = { 0, 1, 3, 7 };
    for (int nWorkers : vWorkers)
    {
        std::vector<int64_t> vMicros;
        for (int rep = 0; rep < 5; rep++)
        {
            const ConnectOutcome out = ConnectCold(cb, nWorkers);
            BOOST_REQUIRE_MESSAGE(out.result == CBlock::CONNECT_RESULT_OK, out.strErrors);
            vMicros.push_back(out.nMicros);
        }
        std::sort(vMicros.begin(), vMicros.end());
        fprintf(stderr, "connect_block_throughput: %u inputs, %d threads, median %.2f ms (min %.2f)\n",
                nTx * nPerTx, nWorkers + 1, vMicros[2] / 1000.0, vMicros[0] / 1000.0);
    }
}

BOOST_AUTO_TEST_SUITE_END()
