// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// lock ordering requirements:
//   cs_main -> cs_wallet -> cs_spvutxos (never reverse)
//   LOCK2(cs_main, cs_wallet) is the standard pattern used throughout.
//   cs_wallet alone is acceptable when cs_main is not needed.
//   cs_spvutxos is always acquired last when needed.

#include "txdb.h"
#include <memory>
#include "bip39.h"
#include "hdroot.h"
#include "wallet.h"
#include "cn_payee.h"
#include "nyxidentity.h"
#include "nullsend_v2008.h"
#include "nullsend_driver.h"
#include "subsidy.h"
#include "privacy_vnext_builder.h"
#include "ed25519_zk.h"
#include "privacy_vnext_store.h"
#include "privacy_vnext_ffi.h"
#include "privacy_vnext/rust/include/innova_privacy_vnext.h"
#include "walletdb.h"
#include "crypter.h"
#include "ui_interface.h"
#include "base58.h"
#include "kernel.h"
#include "coincontrol.h"
#include "collateral.h"
#include "collateralnode.h"
#include "collateralnodeconfig.h"
#include "bloom.h"
#include "namecoin.h"
#include "silentpayments.h"
#include "nullstake.h"
#include "curvetree.h"
#include "lelantus.h"
#include "dag.h"
#include "finality.h"
#include <openssl/crypto.h>  
#include <boost/algorithm/string/replace.hpp>
#include <boost/range/algorithm.hpp>
#include <boost/numeric/ublas/matrix.hpp>

#if BOOST_VERSION >= 107300
#include <boost/bind/bind.hpp>
using boost::placeholders::_1;
using boost::placeholders::_2;
#else
#include <boost/bind.hpp>
#endif

using namespace std;

unsigned int nStakeSplitAge = 1 * 24 * 60 * 60;
int64_t nStakeCombineThreshold = 1000 * COIN;
int64_t nStakeMinSplitThreshold = 100 * COIN;

bool ComputeWalletShieldedTxPositions(
    const CBlock& block,
    const std::set<uint256>& setDAGSkippedTxs,
    uint64_t nPredecessorMerkleSize,
    bool fHavePredecessorCurveSize,
    uint64_t nPredecessorCurveSize,
    std::vector<CWalletShieldedTxPosition>& vPositionsOut,
    std::string& strErrorOut)
{
    vPositionsOut.clear();
    strErrorOut.clear();

    uint64_t nMerklePosition = nPredecessorMerkleSize;
    uint64_t nCurvePosition = nPredecessorCurveSize;
    std::set<uint256> setSeenTransactions;

    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
    {
        const CTransaction& tx = *it;
        const uint256 hashTx = tx.GetHash();
        if (!setSeenTransactions.insert(hashTx).second)
        {
            strErrorOut = strprintf("duplicate transaction %s while deriving shielded wallet positions",
                                    hashTx.ToString().substr(0, 20).c_str());
            vPositionsOut.clear();
            return false;
        }
        if (setDAGSkippedTxs.count(hashTx) || !tx.IsShielded())
            continue;

        const uint64_t nOutputs = (uint64_t)tx.vShieldedOutput.size();
        if (nOutputs > std::numeric_limits<uint64_t>::max() - nMerklePosition ||
            (fHavePredecessorCurveSize &&
             nOutputs > std::numeric_limits<uint64_t>::max() - nCurvePosition))
        {
            strErrorOut = "shielded wallet output-position arithmetic overflow";
            vPositionsOut.clear();
            return false;
        }
        if (nOutputs > 0 &&
            nMerklePosition + nOutputs - 1 >
                (uint64_t)std::numeric_limits<uint32_t>::max())
        {
            strErrorOut = "shielded wallet note position exceeds persisted uint32 range";
            vPositionsOut.clear();
            return false;
        }

        CWalletShieldedTxPosition position;
        position.hashTx = hashTx;
        position.nMerklePosition = nMerklePosition;
        position.fHasCurveLeafPosition = fHavePredecessorCurveSize;
        position.nCurveLeafPosition =
            fHavePredecessorCurveSize ? nCurvePosition : 0;
        vPositionsOut.push_back(position);

        nMerklePosition += nOutputs;
        if (fHavePredecessorCurveSize)
            nCurvePosition += nOutputs;
    }

    return true;
}

namespace
{
// Wipes a seed copy on every return path.
struct CDigestWipe
{
    PrivacyVNextDigest& d;
    explicit CDigestWipe(PrivacyVNextDigest& dIn) : d(dIn) {}
    ~CDigestWipe() { OPENSSL_cleanse(d.data(), d.size()); }
};

struct CWalletShieldedBlockContext
{
    int nHeight;
    std::set<uint256> setDAGSkippedTxs;
    std::vector<CWalletShieldedTxPosition> vPositions;

    CWalletShieldedBlockContext() : nHeight(0) {}
};

bool AddWalletPositionBase(uint64_t& nBase, uint64_t nDelta,
                           const char* pszWhat, std::string& strErrorOut)
{
    if (nDelta > std::numeric_limits<uint64_t>::max() - nBase)
    {
        strErrorOut = strprintf("%s position arithmetic overflow", pszWhat);
        return false;
    }
    nBase += nDelta;
    return true;
}

bool BuildWalletShieldedBlockContext(const CBlock& block,
                                     const CBlockIndex* pindex,
                                     CWalletShieldedBlockContext& contextOut,
                                     std::string& strErrorOut,
                                     const std::set<uint256>* pDAGSkippedTxs)
{
    contextOut = CWalletShieldedBlockContext();
    strErrorOut.clear();

    LOCK(cs_main);
    if (!pindex || !pindex->phashBlock ||
        pindex->GetBlockHash() != block.GetHash())
    {
        strErrorOut = "shielded wallet scan received a missing or mismatched block index";
        return false;
    }
    if (pindex->nHeight < FORK_HEIGHT_SHIELDED)
    {
        strErrorOut = strprintf("shielded wallet scan received pre-activation block height %d",
                                pindex->nHeight);
        return false;
    }

    contextOut.nHeight = pindex->nHeight;
    CTxDB txdb("r");
    if (pDAGSkippedTxs)
        contextOut.setDAGSkippedTxs = *pDAGSkippedTxs;
    else if (pindex->nHeight >= FORK_HEIGHT_DAG)
    {
        const TxDBReadStatus status = txdb.ReadDAGSkippedTxsStatus(
            block, contextOut.setDAGSkippedTxs, strErrorOut);
        if (status != TXDB_READ_FOUND)
        {
            if (strErrorOut.empty())
                strErrorOut = status == TXDB_READ_NOT_FOUND
                    ? "exact connect-time DAG active set is missing"
                    : "exact connect-time DAG active set is corrupt";
            return false;
        }
    }
    CIncrementalMerkleTree predecessorTree;
    if (!txdb.ReadShieldedTreeAtBlock(pindex->GetBlockHash(), predecessorTree))
    {
        strErrorOut = "missing or corrupt per-block predecessor shielded-tree snapshot";
        return false;
    }

    uint64_t nMerkleBase = predecessorTree.Size();
    if (pindex->nHeight == FORK_HEIGHT_SHIELDED)
    {
        if (nMerkleBase != 0)
        {
            strErrorOut = "shielded activation predecessor tree is unexpectedly non-empty";
            return false;
        }
        if (!AddWalletPositionBase(nMerkleBase,
                                   (uint64_t)LELANTUS_GENESIS_SEED_COUNT,
                                   "shielded Merkle", strErrorOut))
            return false;
    }

    const bool fMutableCurveTree =
        pindex->nHeight >= FORK_HEIGHT_FCMP &&
        pindex->nHeight < FORK_HEIGHT_EPOCH_ROOT_FCMP;
    uint64_t nCurveBase = 0;
    if (fMutableCurveTree)
    {
        CCurveTree predecessorCurveTree;
        if (!txdb.ReadCurveTreeAtBlock(pindex->GetBlockHash(), predecessorCurveTree))
        {
            strErrorOut = "missing or corrupt per-block predecessor curve-tree snapshot";
            return false;
        }
        nCurveBase = predecessorCurveTree.nLeafCount;
        if (pindex->nHeight == FORK_HEIGHT_SHIELDED)
        {
            if (nCurveBase != 0)
            {
                strErrorOut = "shielded activation predecessor curve tree is unexpectedly non-empty";
                return false;
            }
            if (!AddWalletPositionBase(nCurveBase,
                                       (uint64_t)LELANTUS_GENESIS_SEED_COUNT,
                                       "shielded curve leaf", strErrorOut))
                return false;
        }
    }

    return ComputeWalletShieldedTxPositions(
        block, contextOut.setDAGSkippedTxs, nMerkleBase,
        fMutableCurveTree, nCurveBase, contextOut.vPositions, strErrorOut);
}

const CWalletShieldedTxPosition* FindWalletShieldedTxPosition(
    const CWalletShieldedBlockContext& context, const uint256& hashTx)
{
    for (std::vector<CWalletShieldedTxPosition>::const_iterator it =
             context.vPositions.begin(); it != context.vPositions.end(); ++it)
    {
        if (it->hashTx == hashTx)
            return &*it;
    }
    return NULL;
}

bool PersistWalletShieldedChanges(
    CWallet& wallet,
    const std::vector<CWallet::CShieldedWalletNote>& vNewNotes,
    const std::vector<size_t>& vSpentNoteIndices,
    bool fSpent,
    std::string& strErrorOut)
{
    if (!wallet.fFileBacked ||
        (vNewNotes.empty() && vSpentNoteIndices.empty()))
        return true;

    CWalletDB walletdb(wallet.strWalletFile, "r+");
    if (!walletdb.TxnBegin())
    {
        strErrorOut = "could not begin shielded wallet-note database transaction";
        return false;
    }

    for (std::vector<CWallet::CShieldedWalletNote>::const_iterator it =
             vNewNotes.begin(); it != vNewNotes.end(); ++it)
    {
        if (!walletdb.WriteShieldedNote(it->txhash, it->nPosition, it->note,
                                        it->fSpent, it->nHeight))
        {
            walletdb.TxnAbort();
            strErrorOut = strprintf("failed to persist shielded wallet note %s:%u",
                                    it->txhash.ToString().substr(0, 20).c_str(),
                                    it->nPosition);
            return false;
        }
    }

    for (std::vector<size_t>::const_iterator it = vSpentNoteIndices.begin();
         it != vSpentNoteIndices.end(); ++it)
    {
        if (*it >= wallet.vShieldedNotes.size())
        {
            walletdb.TxnAbort();
            strErrorOut = "shielded wallet-note mutation index is out of range";
            return false;
        }
        const CWallet::CShieldedWalletNote& note = wallet.vShieldedNotes[*it];
        if (!walletdb.WriteShieldedNoteSpent(note.txhash, note.nPosition, fSpent))
        {
            walletdb.TxnAbort();
            strErrorOut = strprintf("failed to persist shielded wallet-note spent state %s:%u",
                                    note.txhash.ToString().substr(0, 20).c_str(),
                                    note.nPosition);
            return false;
        }
    }

    if (!walletdb.TxnCommit())
    {
        strErrorOut = "failed to commit shielded wallet-note database transaction";
        return false;
    }
    return true;
}

bool BuildWalletShieldedNullifierCandidates(
    CWallet& wallet, const CWallet::CShieldedWalletNote& note,
    std::set<uint256>& setCandidatesOut,
    bool& fHaveBoundOut, bool& fHaveLegacyOwnerOut,
    bool& fHaveLegacyColdOut,
    std::string& strErrorOut)
{
    setCandidatesOut.clear();
    fHaveBoundOut = false;
    fHaveLegacyOwnerOut = false;
    fHaveLegacyColdOut = false;

    // Binding-era spends use the note-blind-derived, key-independent tag.
    // Keep legacy candidates too because a pre-binding note may already have
    // been spent under one of those rules.
    if (note.note.vchBlind.size() == BLINDING_FACTOR_SIZE)
    {
        std::vector<unsigned char> vchNullifierPoint;
        if (!ComputeNullifierPoint(note.note.vchBlind,
                                   vchNullifierPoint))
        {
            strErrorOut = "failed to derive a bound shielded wallet nullifier";
            return false;
        }
        const uint256 hashBound = NullifierTagFromPoint(vchNullifierPoint);
        if (hashBound == 0)
        {
            strErrorOut = "derived a zero bound shielded wallet nullifier";
            return false;
        }
        setCandidatesOut.insert(hashBound);
        fHaveBoundOut = true;
    }

    std::map<CShieldedPaymentAddress, CShieldedSpendingKey>::const_iterator
        keyIt = wallet.mapShieldedSpendingKeys.find(note.note.addr);
    if (keyIt != wallet.mapShieldedSpendingKeys.end())
    {
        CShieldedFullViewingKey fvk;
        if (!DeriveShieldedFullViewingKey(keyIt->second, fvk))
        {
            strErrorOut = "failed to derive a shielded wallet full viewing key";
            return false;
        }
        const uint256 hashLegacy = note.note.GetNullifier(fvk.nk);
        if (hashLegacy == 0)
        {
            strErrorOut = "derived a zero legacy shielded wallet nullifier";
            return false;
        }
        setCandidatesOut.insert(hashLegacy);
        fHaveLegacyOwnerOut = true;
    }

    // Legacy delegated cold staking used a distinct nk derived from the
    // delegated staking secret. Imported/created delegations retain that
    // secret locally; binding-era cold spends are already covered above.
    for (std::map<uint256, CColdStakeDelegation>::const_iterator delegIt =
             wallet.mapColdStakeDelegations.begin();
         delegIt != wallet.mapColdStakeDelegations.end(); ++delegIt)
    {
        const CColdStakeDelegation& deleg = delegIt->second;
        if (!(deleg.ownerAddr == note.note.addr) ||
            deleg.vchSkStakeEnc.size() != 32)
            continue;
        uint256 skStake;
        memcpy(skStake.begin(), deleg.vchSkStakeEnc.data(), 32);
        CHashWriter ssNk(SER_GETHASH, 0);
        ssNk << std::string("Innova/ColdStake/Nk/v1");
        ssNk << skStake;
        const uint256 hashLegacyCold =
            note.note.GetNullifier(ssNk.GetHash());
        OPENSSL_cleanse(skStake.begin(), 32);
        if (hashLegacyCold == 0)
        {
            strErrorOut = "derived a zero legacy cold-stake nullifier";
            return false;
        }
        setCandidatesOut.insert(hashLegacyCold);
        fHaveLegacyColdOut = true;
    }
    return true;
}

bool CollectWalletShieldedSpends(
    CWallet& wallet,
    const std::vector<const CTransaction*>& vTransactions,
    bool fCurrentlySpent,
    std::vector<size_t>& vNoteIndicesOut,
    std::string& strErrorOut)
{
    vNoteIndicesOut.clear();
    std::map<uint256, std::set<size_t> > mapNullifierToNoteIndices;
    for (size_t i = 0; i < wallet.vShieldedNotes.size(); ++i)
    {
        const CWallet::CShieldedWalletNote& note = wallet.vShieldedNotes[i];
        if (note.fSpent != fCurrentlySpent)
            continue;

        std::set<uint256> setCandidates;
        bool fHaveBound = false;
        bool fHaveLegacyOwner = false;
        bool fHaveLegacyCold = false;
        if (!BuildWalletShieldedNullifierCandidates(
                wallet, note, setCandidates, fHaveBound,
                fHaveLegacyOwner, fHaveLegacyCold,
                strErrorOut))
            return false;

        for (std::set<uint256>::const_iterator candidateIt =
                 setCandidates.begin(); candidateIt != setCandidates.end();
             ++candidateIt)
        {
            mapNullifierToNoteIndices[*candidateIt].insert(i);
        }
    }

    std::set<size_t> setNoteIndices;
    for (std::vector<const CTransaction*>::const_iterator txIt =
             vTransactions.begin(); txIt != vTransactions.end(); ++txIt)
    {
        for (std::vector<CShieldedSpendDescription>::const_iterator spendIt =
                 (*txIt)->vShieldedSpend.begin();
             spendIt != (*txIt)->vShieldedSpend.end(); ++spendIt)
        {
            std::map<uint256, std::set<size_t> >::const_iterator match =
                mapNullifierToNoteIndices.find(spendIt->nullifier);
            if (match != mapNullifierToNoteIndices.end())
                setNoteIndices.insert(match->second.begin(),
                                      match->second.end());
        }
    }
    vNoteIndicesOut.assign(setNoteIndices.begin(), setNoteIndices.end());
    return true;
}

bool ApplyWalletShieldedBlock(CWallet& wallet,
                              const CBlock& block,
                              const CBlockIndex* pindex,
                              const uint256* pOnlyTx,
                              bool& fFoundOwnedOutputOut,
                              std::string& strErrorOut,
                              const std::set<uint256>* pDAGSkippedTxs = NULL)
{
    fFoundOwnedOutputOut = false;
    CWalletShieldedBlockContext context;
    if (!BuildWalletShieldedBlockContext(block, pindex, context,
                                         strErrorOut, pDAGSkippedTxs))
        return false;

    std::vector<const CTransaction*> vTransactions;
    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
    {
        if (!it->IsShielded() || context.setDAGSkippedTxs.count(it->GetHash()))
            continue;
        if (!pOnlyTx || it->GetHash() == *pOnlyTx)
            vTransactions.push_back(&*it);
    }
    if (pOnlyTx && vTransactions.empty())
    {
        strErrorOut = "connected shielded transaction is absent or DAG-inactive in its passed block";
        return false;
    }

    LOCK2(wallet.cs_wallet, wallet.cs_shielded);
    std::vector<CWallet::CShieldedWalletNote> vNewNotes;
    for (std::vector<const CTransaction*>::const_iterator txIt =
             vTransactions.begin(); txIt != vTransactions.end(); ++txIt)
    {
        const CTransaction& tx = **txIt;
        const CWalletShieldedTxPosition* position =
            FindWalletShieldedTxPosition(context, tx.GetHash());
        if (!position)
        {
            strErrorOut = "missing deterministic shielded wallet transaction position";
            return false;
        }

        for (size_t i = 0; i < tx.vShieldedOutput.size(); ++i)
        {
            CShieldedNote noteOut;
            if (!wallet.IsShieldedOutputMine(tx.vShieldedOutput[i],
                                             tx.nVersion, noteOut))
                continue;

            const uint64_t nPosition64 = position->nMerklePosition + (uint64_t)i;
            if (nPosition64 > (uint64_t)std::numeric_limits<uint32_t>::max())
            {
                strErrorOut = "shielded wallet note position exceeds persisted uint32 range";
                return false;
            }
            const uint32_t nPosition = (uint32_t)nPosition64;
            bool fDuplicate = false;
            for (std::vector<CWallet::CShieldedWalletNote>::const_iterator existing =
                     wallet.vShieldedNotes.begin();
                 existing != wallet.vShieldedNotes.end(); ++existing)
            {
                if (existing->txhash == tx.GetHash() &&
                    existing->nPosition == nPosition)
                {
                    fDuplicate = true;
                    break;
                }
            }
            for (std::vector<CWallet::CShieldedWalletNote>::const_iterator pending =
                     vNewNotes.begin();
                 !fDuplicate && pending != vNewNotes.end(); ++pending)
            {
                if (pending->txhash == tx.GetHash() &&
                    pending->nPosition == nPosition)
                    fDuplicate = true;
            }
            if (fDuplicate)
                continue;

            CWallet::CShieldedWalletNote walletNote;
            walletNote.note = noteOut;
            walletNote.txhash = tx.GetHash();
            walletNote.nPosition = nPosition;
            walletNote.fSpent = false;
            walletNote.nHeight = context.nHeight;
            walletNote.nLeafIndex = position->fHasCurveLeafPosition
                ? position->nCurveLeafPosition + (uint64_t)i : 0;
            vNewNotes.push_back(walletNote);
        }
    }

    std::vector<size_t> vSpentNoteIndices;
    if (!CollectWalletShieldedSpends(wallet, vTransactions, false,
                                     vSpentNoteIndices, strErrorOut))
        return false;
    if (!PersistWalletShieldedChanges(wallet, vNewNotes, vSpentNoteIndices,
                                      true, strErrorOut))
        return false;

    for (std::vector<CWallet::CShieldedWalletNote>::const_iterator it =
             vNewNotes.begin(); it != vNewNotes.end(); ++it)
    {
        wallet.vShieldedNotes.push_back(*it);
        if (fDebug)
            printf("ApplyWalletShieldedBlock() : added note in tx %s pos=%u leafIdx=%" PRIu64 "\n",
                   it->txhash.ToString().substr(0, 10).c_str(),
                   it->nPosition, it->nLeafIndex);
    }
    for (std::vector<size_t>::const_iterator it = vSpentNoteIndices.begin();
         it != vSpentNoteIndices.end(); ++it)
        wallet.vShieldedNotes[*it].fSpent = true;

    fFoundOwnedOutputOut = !vNewNotes.empty();
    return true;
}
} // namespace

static bool LoadWalletFCMPProofTree(CTxDB& txdb, int nBlockHeight,
                                    CCurveTree& treeOut,
                                    uint256& hashRootOut,
                                    std::string& strErrorOut)
{
    if (nBlockHeight >= FORK_HEIGHT_EPOCH_ROOT_FCMP)
    {
        // Anchor the spend's FCMP proof to the SAME deterministic finalized epoch the
        // validator uses for the including block (LoadFCMPValidationRoot, same height),
        // not the node-local live tip -- otherwise the spend fails validation on peers.
        CEpochState finalizedEpochState;
        if (!g_dagManager.GetFinalizedEpochStateAsOf(nBlockHeight, finalizedEpochState))
        {
            strErrorOut = "No finalized epoch curve-tree root is available yet";
            return false;
        }
        if (!txdb.ReadCurveTreeAtEpoch(finalizedEpochState.nEpoch, treeOut))
        {
            strErrorOut = "Finalized epoch curve-tree snapshot is missing";
            return false;
        }
        if (!treeOut.IsEmpty())
            treeOut.RebuildParentNodes();
        hashRootOut = treeOut.GetRoot();
        if (hashRootOut == 0 || hashRootOut != finalizedEpochState.hashCurveRoot)
        {
            strErrorOut = "Finalized epoch curve-tree snapshot root mismatch";
            return false;
        }
        return true;
    }

    if (!txdb.ReadCurveTree(treeOut))
    {
        strErrorOut = "Mutable curve tree is missing";
        return false;
    }
    if (!treeOut.IsEmpty())
        treeOut.RebuildParentNodes();
    hashRootOut = treeOut.GetRoot();
    return true;
}

int64_t gcd(int64_t n,int64_t m) { return m == 0 ? n : gcd(m, n % m); }
static uint64_t CoinWeightCost(const COutput &out)
{
    int64_t nTimeWeight = (int64_t)GetTime() - (int64_t)out.tx->nTime;
    CBigNum bnCoinDayWeight = CBigNum(out.tx->vout[out.i].nValue) * nTimeWeight / (24 * 60 * 60);
    return bnCoinDayWeight.getuint64();
}

//////////////////////////////////////////////////////////////////////////////
//
// mapWallet
//

struct CompareValueOnly
{
    bool operator()(const pair<int64_t, pair<const CWalletTx*, unsigned int> >& t1,
                    const pair<int64_t, pair<const CWalletTx*, unsigned int> >& t2) const
    {
        return t1.first < t2.first;
    }
};

namespace
{
bool Fail(std::string& strErrorOut, const std::string& strError)
{
    strErrorOut = strError;
    return false;
}

bool ParseHDExternalIndex(const std::string& strPath, uint32_t& nIndexOut)
{
    std::string strBase = HDKeyPath(HD_CHAIN_EXTERNAL, 0);
    strBase.resize(strBase.size() - 1);
    if (strPath.size() <= strBase.size() || strPath.compare(0, strBase.size(), strBase) != 0)
        return false;
    uint64_t n = 0;
    for (size_t i = strBase.size(); i < strPath.size(); i++)
    {
        if (strPath[i] < '0' || strPath[i] > '9' || n > 0x7fffffffu)
            return false;
        n = n * 10 + (strPath[i] - '0');
    }
    if (n >= BIP32_HARDENED)
        return false;
    nIndexOut = (uint32_t)n;
    return true;
}
} // namespace

// Next key on a chain, derived from the recovery phrase when the wallet has one.
// A phrase wallet refuses on failure rather than falling back to a random key the
// phrase cannot restore.
bool CWallet::DeriveHDKey(unsigned int nChain, CKey& keyOut, std::string& strPathOut,
                          std::string& strErrorOut)
{
    AssertLockHeld(cs_wallet);
    strPathOut.clear();
    strErrorOut.clear();
    if (!hdChainRecord.IsPresent())
        return Fail(strErrorOut, "this wallet does not derive from a recovery phrase");
    if (nChain != HD_CHAIN_EXTERNAL && nChain != HD_CHAIN_INTERNAL)
        return Fail(strErrorOut, "a BIP44 chain is either receive or change");

    // Deriving needs the unlocked seed; refuse rather than emit a random key the
    // phrase would not cover.
    if (IsLocked() || !IsPrivacyVNextSeedUnlocked())
        return Fail(strErrorOut,
                    "unlock the wallet first: a new address derives from the seed");
    std::vector<unsigned char> vEntropy(vchPrivacyVNextSeed.begin(),
                                        vchPrivacyVNextSeed.end());
    if (vEntropy.size() != BIP39_ENTROPY_BYTES)
        return Fail(strErrorOut, "the wallet's seed is not a recovery phrase's entropy");

    CExtKey account;
    if (!HDAccountKeyFromEntropy(vEntropy, account, strErrorOut))
        return false;

    const uint32_t nIndex = (nChain == HD_CHAIN_EXTERNAL)
                                ? hdChainRecord.nExternalCount
                                : hdChainRecord.nInternalCount;
    if (!HDDeriveTransparentKey(account, nChain, nIndex, keyOut, strErrorOut))
        return false;

    // The count moves only once the key is in hand and persisted, so a failure anywhere
    // above leaves the next call deriving the same index rather than skipping one.
    CHDChainRecord advanced = hdChainRecord;
    if (nChain == HD_CHAIN_EXTERNAL)
        advanced.nExternalCount = nIndex + 1;
    else
        advanced.nInternalCount = nIndex + 1;
    CWalletDB walletdb(strWalletFile);
    if (!walletdb.WriteHDChainRecord(advanced))
        return Fail(strErrorOut, "could not record the wallet's next address index");
    hdChainRecord = advanced;

    strPathOut = HDKeyPath(nChain, nIndex);
    return true;
}

int64_t CWallet::CountNonHDKeys() const
{
    LOCK(cs_wallet);
    int64_t nCount = 0;
    for (std::map<CKeyID, CKeyMetadata>::const_iterator it = mapKeyMetadata.begin();
         it != mapKeyMetadata.end(); ++it)
        if (!it->second.IsHDDerived())
            ++nCount;
    return nCount;
}

CPubKey CWallet::GenerateNewKey()
{
    return GenerateNewKey(HD_CHAIN_EXTERNAL);
}

CPubKey CWallet::GenerateNewKey(unsigned int nChain)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    bool fCompressed = CanSupportFeature(FEATURE_COMPRPUBKEY); // default to compressed public keys if we want 0.6.0 wallets

    CKey key;
    std::string strHDPath;
    if (hdChainRecord.IsPresent())
    {
        std::string strHDError;
        if (!DeriveHDKey(nChain, key, strHDPath, strHDError))
            throw std::runtime_error("CWallet::GenerateNewKey() : " + strHDError);
        fCompressed = true;   // BIP44 addresses are compressed
    }
    else
    {
        RandAddSeedPerfmon();
        key.MakeNewKey(fCompressed);
    }

    if (!key.IsValid())
        throw std::runtime_error("CWallet::GenerateNewKey() : MakeNewKey failed");

    // Compressed public keys were introduced in version 0.6.0
    if (fCompressed)
        SetMinVersion(FEATURE_COMPRPUBKEY);

    CPubKey pubkey = key.GetPubKey();
    if (!pubkey.IsValid())
        throw std::runtime_error("CWallet::GenerateNewKey() : GetPubKey returned invalid key");

    // Create new metadata; a look-ahead key keeps its earlier creation time.
    int64_t nCreationTime = GetTime();
    std::map<CKeyID, CKeyMetadata>::const_iterator itMeta = mapKeyMetadata.find(pubkey.GetID());
    if (itMeta != mapKeyMetadata.end() && !strHDPath.empty() &&
        itMeta->second.strHDKeyPath == strHDPath)
        nCreationTime = itMeta->second.nCreateTime;
    CKeyMetadata metadata(nCreationTime);
    metadata.strHDKeyPath = strHDPath;
    mapKeyMetadata[pubkey.GetID()] = metadata;
    NoteHDKeyMetadata(pubkey.GetID(), metadata);
    if (!nTimeFirstKey || (nCreationTime && nCreationTime < nTimeFirstKey))
        nTimeFirstKey = nCreationTime;

    if (!AddKey(key))
        throw std::runtime_error("CWallet::GenerateNewKey() : AddKey failed");
    return key.GetPubKey();
}

bool CWallet::AddKeyPubKey(const CKey& key, const CPubKey &pubkey)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata

    if (!CCryptoKeyStore::AddKeyPubKey(key, pubkey))
        return false;

    // check if we need to remove from watch-only
    CScript script;
    script = GetScriptForDestination(pubkey.GetID());
    if (HaveWatchOnly(script))
        RemoveWatchOnly(script);

    if (!fFileBacked)
        return true;
    if (!IsCrypted())
        return CWalletDB(strWalletFile).WriteKey(pubkey, key.GetPrivKey(), mapKeyMetadata[pubkey.GetID()]);
    return true;
}

bool CWallet::AddKeyInDBTxn(CWalletDB* pdb, const CKey& key)
{
    LOCK(cs_KeyStore);
    // -- can't use CWallet::AddKey(), as in a db transaction
    //    hack: pwalletdbEncryption CCryptoKeyStore::AddKey calls CWallet::AddCryptedKey
    //    DB Write() uses activeTxn
    CWalletDB *pwalletdbEncryptionOld = pwalletdbEncryption;
    pwalletdbEncryption = pdb;

    if (!CCryptoKeyStore::AddKey(key))
    {
        pwalletdbEncryption = pwalletdbEncryptionOld;
        printf("CCryptoKeyStore::AddKey failed.\n");
        return false;
    };

    CPubKey pubkey = key.GetPubKey();

    pwalletdbEncryption = pwalletdbEncryptionOld;

    if (fFileBacked
        && !IsCrypted())
    {
        if (!pdb->WriteKey(pubkey, key.GetPrivKey(), mapKeyMetadata[pubkey.GetID()]))
        {
            printf("WriteKey() failed.\n");
            return false;
        };
    };
    return true;
};

bool CWallet::AddCryptedKey(const CPubKey &vchPubKey, const vector<unsigned char> &vchCryptedSecret)
{
    if (!CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret))
        return false;
    if (!fFileBacked)
        return true;
    {
        LOCK(cs_wallet);
        if (pwalletdbEncryption)
            return pwalletdbEncryption->WriteCryptedKey(vchPubKey, vchCryptedSecret, mapKeyMetadata[vchPubKey.GetID()]);
        else
            return CWalletDB(strWalletFile).WriteCryptedKey(vchPubKey, vchCryptedSecret, mapKeyMetadata[vchPubKey.GetID()]);
    }
    return false;
}

bool CWallet::LoadKeyMetadata(const CPubKey &pubkey, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    if (meta.nCreateTime && (!nTimeFirstKey || meta.nCreateTime < nTimeFirstKey))
        nTimeFirstKey = meta.nCreateTime;

    mapKeyMetadata[pubkey.GetID()] = meta;
    NoteHDKeyMetadata(pubkey.GetID(), meta);
    return true;
}

unsigned int CWallet::TransparentGapLimit()
{
    int64_t n = GetArg("-transparentgaplimit", DEFAULT_TRANSPARENT_GAP_LIMIT);
    return (unsigned int)std::max<int64_t>(20, std::min<int64_t>(n, 100000));
}

void CWallet::NoteHDKeyMetadata(const CKeyID& keyID, const CKeyMetadata& meta)
{
    uint32_t nIndex;
    if (!meta.IsHDDerived() || !ParseHDExternalIndex(meta.strHDKeyPath, nIndex))
        return;
    mapHDExternalIndex[keyID] = nIndex;
    nHDLookaheadEnd = std::max(nHDLookaheadEnd, nIndex + 1);
}

// Keep derived external keys a full gap limit past max(nUsedEnd, issued count). nMaxNew
// bounds the derivations in one call (0 = none).
bool CWallet::EnsureHDLookahead(uint32_t nUsedEnd, CWalletDB* pdb, std::string& strError,
                                uint32_t nMaxNew)
{
    AssertLockHeld(cs_wallet);
    strError.clear();
    if (!hdChainRecord.IsPresent())
        return true;
    const uint32_t nGap = TransparentGapLimit();
    const uint32_t nBase = std::max(nUsedEnd, hdChainRecord.nExternalCount);
    if (nHDLookaheadEnd >= nBase + nGap)
        return true;
    if (IsLocked() || !IsPrivacyVNextSeedUnlocked())
    {
        strError = "wallet locked: transparent look-ahead not extended";
        if (!fHDLookaheadLockedLogged)
            printf("HD: %s past index %u\n", strError.c_str(), nHDLookaheadEnd);
        fHDLookaheadLockedLogged = true;
        return false;
    }
    std::vector<unsigned char> vEntropy(vchPrivacyVNextSeed.begin(), vchPrivacyVNextSeed.end());
    struct Wipe
    {
        std::vector<unsigned char>& v;
        ~Wipe() { if (!v.empty()) OPENSSL_cleanse(&v[0], v.size()); }
    } wipeEntropy = {vEntropy};
    if (vEntropy.size() != BIP39_ENTROPY_BYTES)
        return Fail(strError, "the wallet's seed is not a recovery phrase's entropy");
    CExtKey account;
    if (!HDAccountKeyFromEntropy(vEntropy, account, strError))
        return false;

    std::unique_ptr<CWalletDB> pdbOwned;
    if (!pdb && fFileBacked)
    {
        pdbOwned.reset(new CWalletDB(strWalletFile));
        pdb = pdbOwned.get();
    }
    const uint32_t nFrom = std::max(nHDLookaheadEnd, hdChainRecord.nExternalCount);
    uint32_t nEnd = nBase + nGap;
    if (nMaxNew && nEnd - nFrom > nMaxNew)
        nEnd = nFrom + nMaxNew;
    uint32_t nAdded = 0;
    for (uint32_t i = nFrom; i < nEnd; i++)
    {
        CKey key;
        if (!HDDeriveTransparentKey(account, HD_CHAIN_EXTERNAL, i, key, strError))
            return false;
        const CPubKey pubkey = key.GetPubKey();
        CKeyMetadata meta(nTimeFirstKey);
        meta.strHDKeyPath = HDKeyPath(HD_CHAIN_EXTERNAL, i);
        if (!HaveKey(pubkey.GetID()))
        {
            mapKeyMetadata[pubkey.GetID()] = meta;
            if (pdb ? !AddKeyInDBTxn(pdb, key) : !CCryptoKeyStore::AddKey(key))
                return Fail(strError, "could not store a look-ahead key");
            nAdded++;
        }
        NoteHDKeyMetadata(pubkey.GetID(), meta);
    }
    nHDLookaheadEnd = std::max(nHDLookaheadEnd, nEnd);
    if (nAdded)
        printf("HD: transparent look-ahead to index %u (+%u)\n", nHDLookaheadEnd, nAdded);
    return true;
}

// An output paying a derived external key moves the issued count past it, so the key is
// never handed out again, and extends the look-ahead once one is established.
void CWallet::MarkHDKeysUsed(const CTransaction& tx, CWalletDB* pdb, int nHeight)
{
    AssertLockHeld(cs_wallet);
    if (mapHDExternalIndex.empty() || !hdChainRecord.IsPresent())
        return;
    bool fFound = false;
    uint32_t nMax = 0;
    BOOST_FOREACH(const CTxOut& out, tx.vout)
    {
        CTxDestination dest;
        if (!ExtractDestination(out.scriptPubKey, dest))
            continue;
        const CKeyID* pid = boost::get<CKeyID>(&dest);
        if (!pid)
            continue;
        std::map<CKeyID, uint32_t>::const_iterator it = mapHDExternalIndex.find(*pid);
        if (it == mapHDExternalIndex.end())
            continue;
        if (fHDScanActive)
            setHDUsedSeen.insert(*pid);
        nMax = fFound ? std::max(nMax, it->second) : it->second;
        fFound = true;
    }
    if (!fFound)
        return;
    const bool fLookahead = nHDLookaheadEnd > hdChainRecord.nExternalCount;
    if (nMax >= hdChainRecord.nExternalCount)
    {
        CHDChainRecord advanced = hdChainRecord;
        advanced.nExternalCount = nMax + 1;
        bool fWritten = pdb ? pdb->WriteHDChainRecord(advanced)
                            : (!fFileBacked || CWalletDB(strWalletFile).WriteHDChainRecord(advanced));
        if (!fWritten)
        {
            printf("HD: could not record external index %u as used\n", nMax);
            return;
        }
        hdChainRecord = advanced;
    }
    if (!fLookahead)
        return;
    // Block connect extends at most 64 keys a call unless near the end.
    const uint32_t nGap = TransparentGapLimit();
    const bool fNearEnd = nHDLookaheadEnd < nMax + 1 + nGap / 2;
    std::string strError;
    if (EnsureHDLookahead(nMax + 1, pdb, strError, (fHDScanActive || fNearEnd) ? 0 : 64))
        return;
    if ((!IsLocked() && IsPrivacyVNextSeedUnlocked()) || nHDLookaheadEnd >= nMax + 1 + nGap)
        return;
    // Locked with a paid index within a gap of the end: later outputs may go unseen.
    if (fHDScanActive)
        fHDLookaheadShort = true;
    const int nGapHeight = fHDScanActive ? nHDScanStartHeight : std::max(0, nHeight);
    const int nPrev = nHDScanGapHeight;
    if (!MarkHDScanGap(nGapHeight))
        printf("HD: could not record the transparent scan gap at height %d\n", nGapHeight);
    else if (nHDScanGapHeight != nPrev)
        printf("HD: wallet locked, transparent outputs from height %d are rescanned on unlock\n",
               nHDScanGapHeight);
}

// Drop keypool entries a rescan found already paid, so they are not issued again.
unsigned int CWallet::PruneUsedKeyPool()
{
    AssertLockHeld(cs_wallet);
    unsigned int nPruned = 0;
    if (setHDUsedSeen.empty())
        return 0;
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile);
        std::set<int64_t> setPool = setKeyPool;
        BOOST_FOREACH(int64_t nIndex, setPool)
        {
            CKeyPool keypool;
            if (!walletdb.ReadPool(nIndex, keypool))
                continue;
            if (setHDUsedSeen.count(keypool.vchPubKey.GetID()))
            {
                walletdb.ErasePool(nIndex);
                setKeyPool.erase(nIndex);
                nPruned++;
            }
        }
    }
    setHDUsedSeen.clear();
    if (nPruned)
        printf("HD: removed %u already-paid keys from the keypool\n", nPruned);
    return nPruned;
}

bool CWallet::LoadCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret)
{
    return CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret);
}

bool CWallet::AddCScript(const CScript& redeemScript)
{
    if (!CCryptoKeyStore::AddCScript(redeemScript))
        return false;
    if (!fFileBacked)
        return true;
    return CWalletDB(strWalletFile).WriteCScript(Hash160(redeemScript), redeemScript);
}

// optional setting to unlock wallet for staking only
// serves to disable the trivial sendmoney when OS account compromised
// provides no real security
bool fWalletUnlockStakingOnly = false;

bool CWallet::LoadCScript(const CScript& redeemScript)
{
    /* A sanity check was added in pull #3843 to avoid adding redeemScripts
     * that never can be redeemed. However, old wallets may still contain
     * these. Do not add them to the wallet and warn. */
    if (redeemScript.size() > MAX_SCRIPT_ELEMENT_SIZE)
    {
        std::string strAddr = CBitcoinAddress(redeemScript.GetID()).ToString();
        printf("%s: Warning: This wallet contains a redeemScript of size %" PRIszu" which exceeds maximum size %i thus can never be redeemed. Do not use address %s.\n",
            __func__, redeemScript.size(), MAX_SCRIPT_ELEMENT_SIZE, strAddr.c_str());
        return true;
    }

    return CCryptoKeyStore::AddCScript(redeemScript);
}

bool CWallet::Lock()
{
    if (IsLocked())
        return true;

    if (fDebug)
        printf("Locking wallet.\n");

    {
        LOCK(cs_wallet);
        CWalletDB wdb(strWalletFile);

        // -- load encrypted spend_secret of stealth addresses
        CStealthAddress sxAddrTemp;
        std::set<CStealthAddress>::iterator it;
        for (it = stealthAddresses.begin(); it != stealthAddresses.end(); ++it)
        {
            if (it->scan_secret.size() < 32)
                continue; // stealth address is not owned
            // -- CStealthAddress are only sorted on spend_pubkey
            CStealthAddress &sxAddr = const_cast<CStealthAddress&>(*it);
            if (fDebug)
                printf("Recrypting stealth key %s\n", sxAddr.Encoded().c_str());

            sxAddrTemp.scan_pubkey = sxAddr.scan_pubkey;
            if (!wdb.ReadStealthAddress(sxAddrTemp))
            {
                printf("Error: Failed to read stealth key from db %s\n", sxAddr.Encoded().c_str());
                continue;
            }
            sxAddr.spend_secret = sxAddrTemp.spend_secret;
        };
        vchPrivacyVNextSeed.clear();
    }
    ClearPrivacyVNextScanCache();
    return LockKeyStore();
};

bool CWallet::AddWatchOnly(const CScript &dest)
{
    if (!CCryptoKeyStore::AddWatchOnly(dest))
        return false;
    nTimeFirstKey = 1; // No birthday information for watch-only keys.
    NotifyWatchonlyChanged(true);
    if (!fFileBacked)
        return true;
    return CWalletDB(strWalletFile).WriteWatchOnly(dest);
}

bool CWallet::RemoveWatchOnly(const CScript &dest)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::RemoveWatchOnly(dest))
        return false;
    if (!HaveWatchOnly())
        NotifyWatchonlyChanged(false);
    if (fFileBacked)
        if (!CWalletDB(strWalletFile).EraseWatchOnly(dest))
            return false;

    return true;
}

bool CWallet::LoadWatchOnly(const CScript &dest)
{
    return CCryptoKeyStore::AddWatchOnly(dest);
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase)
{
    CCrypter crypter;
    CKeyingMaterial vMasterKey;

    {
        LOCK(cs_wallet);
        if (!IsLocked())
            return false;

        BOOST_FOREACH(MasterKeyMap::value_type& pMasterKey, mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, vMasterKey))
                return false;
            if (!CCryptoKeyStore::Unlock(vMasterKey))
                return false;

            static const unsigned int MIN_DERIVE_ITERATIONS = 25000;
            if (pMasterKey.second.nDeriveIterations < MIN_DERIVE_ITERATIONS)
            {
                printf("Upgrading legacy wallet encryption from %u to %u iterations\n",
                       pMasterKey.second.nDeriveIterations, MIN_DERIVE_ITERATIONS);

                unsigned int nOldIterations = pMasterKey.second.nDeriveIterations;
                pMasterKey.second.nDeriveIterations = MIN_DERIVE_ITERATIONS;

                CCrypter upgrader;
                if (upgrader.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt,
                                                   pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                {
                    std::vector<unsigned char> vchNewCryptedKey;
                    if (upgrader.Encrypt(vMasterKey, vchNewCryptedKey))
                    {
                        pMasterKey.second.vchCryptedKey = vchNewCryptedKey;
                        CWalletDB(strWalletFile).WriteMasterKey(pMasterKey.first, pMasterKey.second);
                        printf("Successfully upgraded and persisted wallet encryption iterations\n");
                    }
                    else
                    {
                        pMasterKey.second.nDeriveIterations = nOldIterations;
                        printf("WARNING: Failed to re-encrypt master key during iteration upgrade\n");
                    }
                }
                else
                {
                    pMasterKey.second.nDeriveIterations = nOldIterations;
                    printf("WARNING: Failed to derive key during iteration upgrade\n");
                }
            }

            break;
        }

		UnlockStealthAddresses(vMasterKey);
        std::string strPrivacySeedError;
        if (!UnlockPrivacyVNextSeed(vMasterKey, strPrivacySeedError))
        {
            printf("Error: Failed to unlock IV5 seed: %s\n",
                   strPrivacySeedError.c_str());
            vchPrivacyVNextSeed.clear();
            LockKeyStore();
            return false;
        }
        // Every unlock path (RPC, Qt dialogs, collateralnode RPCs) reaches here, so a
        // recorded scan gap is re-requested once a seed exists. Only the request is recorded
        // under cs_wallet; ThreadPrivacyVNextScanGapCloser does the reading.
        {
            int nScanGap = -1;
            std::string strGapError;
            if (!RequestPrivacyVNextScanGapClose(nScanGap, strGapError))
                printf("IV5 scan gap at height %d was not queued: %s\n",
                       nScanGap, strGapError.c_str());
            else if (nScanGap >= 0)
                printf("IV5 scan gap at height %d queued for reprocessing; watch "
                       "privacy_vnext_scan_gap_close in z_getshieldedinfo\n", nScanGap);
        }
        if (nHDScanGapHeight >= 0)
        {
            fHDScanGapCloseRequested = true;
            printf("transparent scan gap at height %d queued for rescan\n", nHDScanGapHeight);
        }
		    ProcessLockedAnonOutputs(); //Process Locked Anon Outputs when unlocked, I n n o v a - v3.1
        SecureMsgWalletUnlocked();
        return true;
    }
    return false;
}

namespace
{
uint256 PrivacyVNextSeedEncryptionIV()
{
    CHashWriter writer(SER_GETHASH, 0);
    writer << std::string("Innova/IV5/WalletSeedEncryption/v1");
    return writer.GetHash();
}

bool PrivacyVNextSeedRecordIsCanonical(
    const CPrivacyVNextSeedRecord& record, std::string& error)
{
    if (record.nGeneration != PRIVACY_VNEXT_WALLET_SEED_GENERATION)
    {
        error = "unsupported IV5 wallet seed generation";
        return false;
    }
    if (record.vchCryptedSeed.size() !=
        PRIVACY_VNEXT_WALLET_SEED_CIPHERTEXT_SIZE)
    {
        error = "invalid IV5 wallet seed ciphertext length";
        return false;
    }
    if (record.hashSeedCommitment == 0)
    {
        error = "zero IV5 wallet seed commitment";
        return false;
    }
    return true;
}
}

bool CWallet::LoadHDChainRecord(const CHDChainRecord& record, std::string& strErrorOut)
{
    LOCK(cs_wallet);
    strErrorOut.clear();
    if (hdChainRecord.IsPresent())
    {
        strErrorOut = "the wallet holds more than one HD chain record";
        return false;
    }
    if (record.nVersion != CHDChainRecord::CURRENT_VERSION)
    {
        // Fail rather than ignore. A record this build cannot read means keys were issued
        // under rules it does not know, and carrying on would issue more under different
        // ones -- the phrase would then cover some of the wallet and not the rest.
        strErrorOut = strprintf(
            "the wallet's HD chain record is version %d, which this build cannot read",
            record.nVersion);
        return false;
    }
    if (!record.IsPresent())
    {
        strErrorOut = "the wallet's HD chain record carries no adoption time";
        return false;
    }
    hdChainRecord = record;
    return true;
}

bool CWallet::HaveHDChain() const
{
    LOCK(cs_wallet);
    return hdChainRecord.IsPresent();
}

bool CWallet::AdoptHDChainFromSeed(std::string& strErrorOut)
{
    LOCK(cs_wallet);
    strErrorOut.clear();
    if (hdChainRecord.IsPresent())
    {
        strErrorOut = "this wallet already derives from a recovery phrase";
        return false;
    }
    if (privacyVNextSeedRecord.nGeneration == 0)
    {
        strErrorOut = "this wallet has no seed to adopt a phrase for";
        return false;
    }
    if (IsLocked() || !IsPrivacyVNextSeedUnlocked())
    {
        strErrorOut = "unlock the wallet first: adopting a phrase reads the seed";
        return false;
    }

    // Round-trip the phrase through the encoding before recording that it matches the
    // seed.
    std::vector<unsigned char> vSeed(vchPrivacyVNextSeed.begin(),
                                     vchPrivacyVNextSeed.end());
    if (vSeed.size() != BIP39_ENTROPY_BYTES)
    {
        strErrorOut = "the wallet's seed is not a recovery phrase's worth of entropy";
        return false;
    }
    std::string strMnemonic;
    if (!BIP39EntropyToMnemonic(vSeed, strMnemonic, strErrorOut))
        return false;
    std::vector<unsigned char> vBack;
    if (!BIP39MnemonicToEntropy(strMnemonic, vBack, strErrorOut))
        return false;
    if (vBack != vSeed)
    {
        strErrorOut = "the phrase for this seed does not reproduce it";
        return false;
    }
    CExtKey account;
    if (!HDAccountKeyFromEntropy(vSeed, account, strErrorOut))
        return false;

    CHDChainRecord record;
    record.nVersion = CHDChainRecord::CURRENT_VERSION;
    record.nCoinType = HDCoinType();
    record.nAccount = HD_ACCOUNT;
    record.nExternalCount = 0;
    record.nInternalCount = 0;
    record.nCreateTime = GetTime();

    // Bump the wallet version before writing the chain, so an older build refuses to
    // open the wallet instead of generating random keys into it.
    CWalletDB walletdb(strWalletFile);
    if (!SetMinVersion(FEATURE_HD, &walletdb, true))
    {
        strErrorOut = "could not record the wallet's minimum version";
        return false;
    }
    if (!walletdb.WriteHDChainRecord(record))
    {
        strErrorOut = "could not write the wallet's HD chain record";
        return false;
    }
    hdChainRecord = record;
    printf("HD: adopted a recovery phrase for the existing seed, %s\n",
           HDKeyPath(HD_CHAIN_EXTERNAL, 0).c_str());
    // Pre-phrase coinbase keys are outside the phrase: drop them.
    vCoinbaseRing.clear();
    nCoinbaseRingPos = 0;
    coinbaseHDKey = CKeyID();
    fCoinbaseRingChecked = false;
    // Pooled keys predate the phrase; refill so new addresses and change are derived.
    if (!NewKeyPool())
    {
        strErrorOut = "could not refill the key pool from the phrase";
        return false;
    }
    if (!WriteCoinbaseKeys(&walletdb))
    {
        strErrorOut = "could not reset the coinbase keys";
        return false;
    }
    return true;
}

bool CWallet::LoadPrivacyVNextSeedRecord(
    const CPrivacyVNextSeedRecord& record, std::string& strError)
{
    LOCK(cs_wallet);
    strError.clear();
    if (privacyVNextSeedRecord.nGeneration != 0)
    {
        strError = "duplicate IV5 wallet seed record";
        return false;
    }
    if (!PrivacyVNextSeedRecordIsCanonical(record, strError))
        return false;
    privacyVNextSeedRecord = record;
    vchPrivacyVNextSeed.clear();
    return true;
}

bool CWallet::UnlockPrivacyVNextSeed(
    const CKeyingMaterial& vMasterKeyIn, std::string& strError)
{
    LOCK(cs_wallet);
    strError.clear();
    vchPrivacyVNextSeed.clear();
    if (privacyVNextSeedRecord.nGeneration == 0)
        return true;
    if (!PrivacyVNextSeedRecordIsCanonical(
            privacyVNextSeedRecord, strError))
        return false;

    CSecret seed;
    if (!DecryptSecret(vMasterKeyIn,
                       privacyVNextSeedRecord.vchCryptedSeed,
                       PrivacyVNextSeedEncryptionIV(), seed) ||
        seed.size() != 32)
    {
        strError = "could not decrypt IV5 wallet seed";
        return false;
    }
    const uint256 commitment = Hash(seed.begin(), seed.end());
    bool fAllZero = true;
    for (size_t i = 0; i < seed.size(); ++i)
        fAllZero = fAllZero && seed[i] == 0;
    if (fAllZero || commitment != privacyVNextSeedRecord.hashSeedCommitment)
    {
        OPENSSL_cleanse(&seed[0], seed.size());
        strError = "IV5 wallet seed commitment mismatch";
        return false;
    }
    vchPrivacyVNextSeed.assign(seed.begin(), seed.end());
    OPENSSL_cleanse(&seed[0], seed.size());
    return true;
}

bool CWallet::CreatePrivacyVNextSeed(std::string& strError)
{
    LOCK(cs_wallet);
    strError.clear();
    if (!fFileBacked)
    {
        strError = "IV5 seed creation requires a file-backed wallet";
        return false;
    }
    if (!IsCrypted())
    {
        strError = "encrypt the wallet before creating an IV5 seed";
        return false;
    }
    if (IsLocked() || vMasterKey.size() != WALLET_CRYPTO_KEY_SIZE)
    {
        strError = "wallet must be unlocked to create an IV5 seed";
        return false;
    }
    if (privacyVNextSeedRecord.nGeneration != 0)
    {
        strError = "IV5 wallet seed already exists";
        return false;
    }

    CSecret seed(32, 0);
    if (RAND_bytes(&seed[0], seed.size()) != 1)
    {
        strError = "secure IV5 wallet seed generation failed";
        return false;
    }
    bool fAllZero = true;
    for (size_t i = 0; i < seed.size(); ++i)
        fAllZero = fAllZero && seed[i] == 0;
    if (fAllZero)
    {
        OPENSSL_cleanse(&seed[0], seed.size());
        strError = "secure IV5 wallet seed generation returned zero";
        return false;
    }

    CPrivacyVNextSeedRecord record;
    record.nGeneration = PRIVACY_VNEXT_WALLET_SEED_GENERATION;
    record.hashSeedCommitment = Hash(seed.begin(), seed.end());
    record.nNextAddressIndex = 0;
    if (!EncryptSecret(vMasterKey, seed, PrivacyVNextSeedEncryptionIV(),
                       record.vchCryptedSeed) ||
        record.vchCryptedSeed.size() !=
            PRIVACY_VNEXT_WALLET_SEED_CIPHERTEXT_SIZE)
    {
        OPENSSL_cleanse(&seed[0], seed.size());
        strError = "could not encrypt IV5 wallet seed";
        return false;
    }

    CWalletDB walletdb(strWalletFile);
    if (!walletdb.WritePrivacyVNextSeed(record))
    {
        OPENSSL_cleanse(&seed[0], seed.size());
        strError = "could not durably persist IV5 wallet seed";
        return false;
    }
    privacyVNextSeedRecord = record;
    vchPrivacyVNextSeed.assign(seed.begin(), seed.end());
    OPENSSL_cleanse(&seed[0], seed.size());
    return true;
}

// Restore a seed this wallet did not generate; seed plus rescan recovers every note.
// Refuses to overwrite an existing seed, whose recorded notes it could not derive.
bool CWallet::ImportPrivacyVNextSeed(const CKeyingMaterial& seedIn,
                                     uint32_t nAddressIndexHint,
                                     std::string& strError)
{
    LOCK(cs_wallet);
    strError.clear();
    if (!fFileBacked)
    {
        strError = "IV5 seed import requires a file-backed wallet";
        return false;
    }
    if (!IsCrypted())
    {
        strError = "encrypt the wallet before importing an IV5 seed";
        return false;
    }
    if (IsLocked() || vMasterKey.size() != WALLET_CRYPTO_KEY_SIZE)
    {
        strError = "wallet must be unlocked to import an IV5 seed";
        return false;
    }
    if (privacyVNextSeedRecord.nGeneration != 0)
    {
        strError = "this wallet already holds an IV5 seed";
        return false;
    }
    if (seedIn.size() != 32)
    {
        strError = "an IV5 seed is 32 bytes";
        return false;
    }
    // The seed does not record how many addresses were issued under it, and only
    // issued indices are scanned. The caller restores that count here.
    if (nAddressIndexHint > PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES)
    {
        strError = strprintf("an IV5 address index count may not exceed %u",
                             PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES);
        return false;
    }
    bool fAllZero = true;
    for (size_t i = 0; i < seedIn.size(); ++i)
        fAllZero = fAllZero && seedIn[i] == 0;
    if (fAllZero)
    {
        strError = "an IV5 seed may not be zero";
        return false;
    }

    CSecret seed(seedIn.begin(), seedIn.end());
    CPrivacyVNextSeedRecord record;
    record.nGeneration = PRIVACY_VNEXT_WALLET_SEED_GENERATION;
    record.hashSeedCommitment = Hash(seed.begin(), seed.end());
    record.nNextAddressIndex = nAddressIndexHint;
    if (!EncryptSecret(vMasterKey, seed, PrivacyVNextSeedEncryptionIV(),
                       record.vchCryptedSeed) ||
        record.vchCryptedSeed.size() !=
            PRIVACY_VNEXT_WALLET_SEED_CIPHERTEXT_SIZE)
    {
        OPENSSL_cleanse(&seed[0], seed.size());
        strError = "could not encrypt the imported IV5 seed";
        return false;
    }

    CWalletDB walletdb(strWalletFile);
    if (!walletdb.WritePrivacyVNextSeed(record))
    {
        OPENSSL_cleanse(&seed[0], seed.size());
        strError = "could not durably persist the imported IV5 seed";
        return false;
    }
    privacyVNextSeedRecord = record;
    vchPrivacyVNextSeed.assign(seed.begin(), seed.end());
    OPENSSL_cleanse(&seed[0], seed.size());
    // Nothing before this point was scanned under this seed.
    MarkPrivacyVNextScanGap(0);
    return true;
}

bool CWallet::HasPrivacyVNextSeed() const
{
    LOCK(cs_wallet);
    return privacyVNextSeedRecord.nGeneration ==
           PRIVACY_VNEXT_WALLET_SEED_GENERATION;
}

bool CWallet::IsPrivacyVNextSeedUnlocked() const
{
    LOCK(cs_wallet);
    return vchPrivacyVNextSeed.size() == 32;
}

bool CWallet::GetPrivacyVNextSeed(CKeyingMaterial& seedOut) const
{
    LOCK(cs_wallet);
    seedOut.clear();
    if (vchPrivacyVNextSeed.size() != 32)
        return false;
    seedOut.assign(vchPrivacyVNextSeed.begin(), vchPrivacyVNextSeed.end());
    return true;
}

bool CWallet::GenerateNewPrivacyVNextAddress(
    uint8_t addressType, std::string& addressOut,
    uint32_t& indexOut, std::string& strError)
{
    LOCK(cs_wallet);
    addressOut.clear();
    indexOut = 0;
    strError.clear();
    if (!fFileBacked)
    {
        strError = "IV5 address generation requires a file-backed wallet";
        return false;
    }
    if (privacyVNextSeedRecord.nGeneration !=
            PRIVACY_VNEXT_WALLET_SEED_GENERATION ||
        vchPrivacyVNextSeed.size() != 32)
    {
        strError = "unlocked IV5 wallet seed is unavailable";
        return false;
    }
    // Issuance stops where scanning stops. A scan carries one key per issued index
    // plus the change branch, so an address issued at or above the bound could never be
    // scanned for and value paid to it would be invisible.
    if (privacyVNextSeedRecord.nNextAddressIndex >= PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES)
    {
        strError = strprintf(
            "IV5 address indices are exhausted at %u; a further address could not be "
            "scanned for", PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES);
        return false;
    }

    PrivacyVNextDigest seed;
    PrivacyVNextDigest genesis;
    std::memcpy(seed.data(), &vchPrivacyVNextSeed[0], seed.size());
    const uint256& genesisHash = GetGenesisBlockHash();
    std::memcpy(genesis.data(), genesisHash.begin(), genesis.size());
    const uint8_t network = fRegTest ? 2 : (fTestNet ? 1 : 0);
    const uint32_t index = privacyVNextSeedRecord.nNextAddressIndex;

    PrivacyVNextDerivedKeys keys;
    if (!DerivePrivacyVNextKeys(seed, genesis, index, network,
                                addressType, keys, strError))
    {
        OPENSSL_cleanse(seed.data(), seed.size());
        return false;
    }
    OPENSSL_cleanse(seed.data(), seed.size());

    PrivacyVNextAddressComponents components;
    components.nNetwork = network;
    components.nAddressType = addressType;
    components.spendPublic = keys.spendPublic;
    components.viewPublic = keys.viewPublic;
    std::string address;
    if (!EncodePrivacyVNextAddress(components, address, strError))
        return false;

    CWalletDB walletdb(strWalletFile);
    if (!walletdb.AdvancePrivacyVNextSeedIndex(
            privacyVNextSeedRecord, index + 1))
    {
        strError = "could not durably advance IV5 address index";
        return false;
    }
    privacyVNextSeedRecord.nNextAddressIndex = index + 1;
    addressOut = address;
    indexOut = index;
    return true;
}

void CWallet::LockCoin(COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.insert(output);
}

void CWallet::UnlockCoin(COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.erase(output);
}

void CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.clear();
}

bool CWallet::IsLockedCoin(uint256 hash, unsigned int n) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    COutPoint outpt(hash, n);

    return (setLockedCoins.count(outpt) > 0);
}

bool CWallet::IsSpent(const uint256& hash, unsigned int n) const
{
    AssertLockHeld(cs_wallet);

    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(hash);
    if (it != mapWallet.end())
    {
        if (n >= it->second.vout.size())
            return false;
        return it->second.IsSpent(n);
    }

    if (fHybridSPV)
    {
        // lock ordering: cs_wallet -> cs_spvutxos (never reverse)
        LOCK(cs_spvutxos);
        COutPoint outpoint(hash, n);
        std::map<COutPoint, SPVUtxo>::const_iterator spvIt = mapSPVUtxos.find(outpoint);
        if (spvIt != mapSPVUtxos.end())
        {
            return spvIt->second.fSpent;
        }
    }

    return false;
}

bool CWallet::AbandonTransaction(const uint256& hashTx)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    map<uint256, CWalletTx>::iterator it = mapWallet.find(hashTx);
    if (it == mapWallet.end())
        return false;
    CWalletTx& wtx = it->second;

    if (wtx.GetDepthInMainChain() > 0 || mempool.exists(hashTx))
        return false;

    wtx.setAbandoned();
    wtx.MarkDirty();
    if (!wtx.WriteToDisk())
        return false;

    // free coins this tx spent, unless another non-abandoned wallet tx also spends them
    BOOST_FOREACH(const CTxIn& txin, wtx.vin)
    {
        map<uint256, CWalletTx>::iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi == mapWallet.end())
            continue;
        CWalletTx& prev = mi->second;
        if (txin.prevout.n >= prev.vout.size() || !prev.IsSpent(txin.prevout.n))
            continue;

        bool fStillSpent = false;
        for (map<uint256, CWalletTx>::iterator mj = mapWallet.begin(); !fStillSpent && mj != mapWallet.end(); ++mj)
        {
            if (mj->first == hashTx || mj->second.isAbandoned())
                continue;
            BOOST_FOREACH(const CTxIn& txin2, mj->second.vin)
            {
                if (txin2.prevout == txin.prevout)
                {
                    fStillSpent = true;
                    break;
                }
            }
        }

        if (!fStillSpent)
        {
            prev.MarkUnspent(txin.prevout.n);
            prev.WriteToDisk();
        }
    }

    NotifyTransactionChanged(this, hashTx, CT_UPDATED);
    return true;
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    for (std::set<COutPoint>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        COutPoint outpt = (*it);
        vOutpts.push_back(outpt);
    }
}

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    bool fWasLocked = IsLocked();
    bool fResult = false;

    {
        LOCK(cs_wallet);
        Lock();

        CCrypter crypter;
        CKeyingMaterial vMasterKey;
        BOOST_FOREACH(MasterKeyMap::value_type& pMasterKey, mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strOldWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
            {
                if (!vMasterKey.empty())
                    OPENSSL_cleanse(&vMasterKey[0], vMasterKey.size());
                return false;
            }
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, vMasterKey))
            {
                if (!vMasterKey.empty())
                    OPENSSL_cleanse(&vMasterKey[0], vMasterKey.size());
                return false;
            }
            if (CCryptoKeyStore::Unlock(vMasterKey)
                && UnlockStealthAddresses(vMasterKey))
            {
                int64_t nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = pMasterKey.second.nDeriveIterations * (100 / ((double)(GetTimeMillis() - nStartTime)));

                nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = (pMasterKey.second.nDeriveIterations + pMasterKey.second.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime))) / 2;

                if (pMasterKey.second.nDeriveIterations < 25000)
                    pMasterKey.second.nDeriveIterations = 25000;

                printf("Wallet passphrase changed to an nDeriveIterations of %i\n", pMasterKey.second.nDeriveIterations);

                if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                {
                    if (!vMasterKey.empty())
                        OPENSSL_cleanse(&vMasterKey[0], vMasterKey.size());
                    return false;
                }
                if (!crypter.Encrypt(vMasterKey, pMasterKey.second.vchCryptedKey))
                {
                    if (!vMasterKey.empty())
                        OPENSSL_cleanse(&vMasterKey[0], vMasterKey.size());
                    return false;
                }

                CWalletDB(strWalletFile).WriteMasterKey(pMasterKey.first, pMasterKey.second);
                if (fWasLocked)
                    Lock();
                fResult = true;
            }
            if (!vMasterKey.empty())
                OPENSSL_cleanse(&vMasterKey[0], vMasterKey.size());
            if (fResult)
                return true;
        }
    }

    return false;
}

bool CWallet::SetBestChainChecked(const CBlockLocator& loc)
{
    if (!fFileBacked)
        return true;
    CWalletDB walletdb(strWalletFile);
    return walletdb.WriteBestBlock(loc);
}

bool CWallet::SetMinVersion(enum WalletFeature nVersion, CWalletDB* pwalletdbIn, bool fExplicit)
{
    LOCK(cs_wallet); // nWalletVersion
    if (nWalletVersion >= nVersion)
        return true;

    // when doing an explicit upgrade, if we pass the max version permitted, upgrade all the way
    if (fExplicit && nVersion > nWalletMaxVersion)
            nVersion = FEATURE_LATEST;

    nWalletVersion = nVersion;

    if (nVersion > nWalletMaxVersion)
        nWalletMaxVersion = nVersion;

    if (fFileBacked)
    {
        CWalletDB* pwalletdb = pwalletdbIn ? pwalletdbIn : new CWalletDB(strWalletFile);
        if (nWalletVersion > 40000)
            pwalletdb->WriteMinVersion(nWalletVersion);
        if (!pwalletdbIn)
            delete pwalletdb;
    }

    return true;
}

bool CWallet::SetMaxVersion(int nVersion)
{
    LOCK(cs_wallet); // nWalletVersion, nWalletMaxVersion
    // cannot downgrade below current version
    if (nWalletVersion > nVersion)
        return false;

    nWalletMaxVersion = nVersion;

    return true;
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
    if (IsCrypted())
        return false;

    CKeyingMaterial vMasterKey;
    RandAddSeedPerfmon();

    vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    if (RAND_bytes(&vMasterKey[0], WALLET_CRYPTO_KEY_SIZE) != 1)
        return error("EncryptWallet : RAND_bytes failed for master key");

    CMasterKey kMasterKey(nDerivationMethodIndex);

    RandAddSeedPerfmon();
    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    if (RAND_bytes(&kMasterKey.vchSalt[0], WALLET_CRYPTO_SALT_SIZE) != 1)
        return error("EncryptWallet : RAND_bytes failed for salt");

    CCrypter crypter;
    int64_t nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = 2500000 / ((double)(GetTimeMillis() - nStartTime));

    nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + kMasterKey.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime))) / 2;

    if (kMasterKey.nDeriveIterations < 25000)
        kMasterKey.nDeriveIterations = 25000;

    printf("Encrypting Wallet with an nDeriveIterations of %i\n", kMasterKey.nDeriveIterations);

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
        return false;
    if (!crypter.Encrypt(vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    {
        LOCK(cs_wallet);
        mapMasterKeys[++nMasterKeyMaxID] = kMasterKey;
        if (fFileBacked)
        {
            pwalletdbEncryption = new CWalletDB(strWalletFile);
            if (!pwalletdbEncryption->TxnBegin())
                return false;
            pwalletdbEncryption->WriteMasterKey(nMasterKeyMaxID, kMasterKey);
        }

        if (!EncryptKeys(vMasterKey))
        {
            if (fFileBacked)
                pwalletdbEncryption->TxnAbort();
            return false;
        }

        std::set<CStealthAddress>::iterator it;
        for (it = stealthAddresses.begin(); it != stealthAddresses.end(); ++it)
        {
            if (it->scan_secret.size() < 32)
                continue; // stealth address is not owned
            // -- CStealthAddress is only sorted on spend_pubkey
            CStealthAddress &sxAddr = const_cast<CStealthAddress&>(*it);

            if (fDebug)
                printf("Encrypting stealth key %s\n", sxAddr.Encoded().c_str());

            std::vector<unsigned char> vchCryptedSecret;

            CSecret vchSecret;
            vchSecret.resize(32);
            if (sxAddr.spend_secret.size() != 32)
            {
                printf("EncryptWallet() : stealth spend_secret wrong size %d\n", (int)sxAddr.spend_secret.size());
                continue;
            }
            memcpy(&vchSecret[0], &sxAddr.spend_secret[0], 32);

            uint256 iv = Hash(sxAddr.spend_pubkey.begin(), sxAddr.spend_pubkey.end());
            if (!EncryptSecret(vMasterKey, vchSecret, iv, vchCryptedSecret))
            {
                printf("Error: Failed encrypting stealth key %s\n", sxAddr.Encoded().c_str());
                continue;
            };

            sxAddr.spend_secret = vchCryptedSecret;
            pwalletdbEncryption->WriteStealthAddress(sxAddr);
        };

        // Encryption was introduced in version 0.4.0
        SetMinVersion(FEATURE_WALLETCRYPT, pwalletdbEncryption, true);

        if (fFileBacked)
        {
            if (!pwalletdbEncryption->TxnCommit())
            {
                // Keys encrypted in memory but not persisted to disk
                printf("ERROR: EncryptWallet - failed to commit encrypted keys to disk. Wallet may be in inconsistent state.\n");
                delete pwalletdbEncryption;
                pwalletdbEncryption = NULL;
                return false;
            }

            delete pwalletdbEncryption;
            pwalletdbEncryption = NULL;
        }

        Lock();
        Unlock(strWalletPassphrase);
        NyxIdOnWalletEncrypted(this);
        NewKeyPool();
        Lock();

        // Need to completely rewrite the wallet file; if we don't, bdb might keep
        // bits of the unencrypted private key in slack space in the database file.
        CDB::Rewrite(strWalletFile);

    }
    NotifyStatusChanged(this);

    return true;
}

int64_t CWallet::IncOrderPosNext(CWalletDB *pwalletdb)
{
    AssertLockHeld(cs_wallet); // nOrderPosNext
    int64_t nRet = nOrderPosNext++;
    if (pwalletdb) {
        pwalletdb->WriteOrderPosNext(nOrderPosNext);
    } else {
        CWalletDB(strWalletFile).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

CWallet::TxItems CWallet::OrderedTxItems(std::list<CAccountingEntry>& acentries, std::string strAccount, bool fShowCoinstake,
                                         CWalletDB* pwalletdb)
{
    AssertLockHeld(cs_wallet); // mapWallet
    std::unique_ptr<CWalletDB> pdbOwned;
    if (!pwalletdb)
    {
        pdbOwned.reset(new CWalletDB(strWalletFile));
        pwalletdb = pdbOwned.get();
    }
    CWalletDB& walletdb = *pwalletdb;

    // First: get all CWalletTx and CAccountingEntry into a sorted-by-order multimap.
    TxItems txOrdered;

    // Note: maintaining indices in the database of (account,time) --> txid and (account, time) --> acentry
    // would make this much faster for applications that do this a lot.
    for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
    {
        CWalletTx* wtx = &((*it).second);
        txOrdered.insert(make_pair(wtx->nOrderPos, TxPair(wtx, (CAccountingEntry*)0)));
    }
    acentries.clear();
    walletdb.ListAccountCreditDebit(strAccount, acentries);
    BOOST_FOREACH(CAccountingEntry& entry, acentries)
    {
        txOrdered.insert(make_pair(entry.nOrderPos, TxPair((CWalletTx*)0, &entry)));
    }

    return txOrdered;
}

bool CWallet::WalletUpdateSpentChecked(const CTransaction& tx, bool fBlock,
                                       std::string& strErrorOut, CWalletDB* pwalletdb)
{
    strErrorOut.clear();
    // Anytime a signature is successfully verified, it's proof the outpoint is spent.
    // Update the wallet spent flag if it doesn't know due to wallet.dat being
    // restored from backup or the user making copies of wallet.dat.
    {
        LOCK(cs_wallet);
        BOOST_FOREACH(const CTxIn& txin, tx.vin)
        {
            if (tx.nVersion == ANON_TXN_VERSION
                && txin.IsAnonInput())
            {
                printf("WalletUpdateSpent() : anon input for tx %s\n", tx.GetHash().ToString().c_str());
                continue;
            }

            std::map<uint256, CWalletTx>::iterator mi = mapWallet.find(txin.prevout.hash);
            //map<uint256, CWalletTx>::iterator mi = mapWallet.find(txin.prevout.hash);
            if (mi != mapWallet.end())
            {
                CWalletTx& wtx = (*mi).second;
                if (txin.prevout.n >= wtx.vout.size())
                    printf("WalletUpdateSpent: bad wtx %s\n", wtx.GetHash().ToString().c_str());
                else if (!wtx.IsSpent(txin.prevout.n) && IsMine(wtx.vout[txin.prevout.n]))
                {
                    printf("WalletUpdateSpent found spent coins\n");
                    wtx.MarkSpent(txin.prevout.n);
                    if (!wtx.WriteToDisk(pwalletdb))
                    {
                        strErrorOut = strprintf("failed to persist spent wallet input %s:%u",
                                                txin.prevout.hash.ToString().substr(0, 20).c_str(),
                                                txin.prevout.n);
                        return false;
                    }
                    NotifyTransactionChanged(this, txin.prevout.hash, CT_UPDATED);
					vMintingWalletUpdated.push_back(txin.prevout.hash);
                    if (fHybridSPV)
                    {
                        MarkSPVUtxoSpent(txin.prevout);
                    }
                }
            }
        }

        if (fBlock)
        {
            uint256 hash = tx.GetHash();
            map<uint256, CWalletTx>::iterator mi = mapWallet.find(hash);
            if (mi == mapWallet.end())
                return true;
            CWalletTx& wtx = (*mi).second;

            BOOST_FOREACH(const CTxOut& txout, tx.vout)
            {
                if (tx.nVersion == ANON_TXN_VERSION
                    && txout.IsAnonOutput())
                {
                    // anon output
                    // TODO
                    continue;
                }
                if (IsMine(txout))
                {
                    wtx.MarkUnspent(&txout - &tx.vout[0]);
                    if (!wtx.WriteToDisk(pwalletdb))
                    {
                        strErrorOut = strprintf("failed to persist wallet output state for %s",
                                                hash.ToString().substr(0, 20).c_str());
                        return false;
                    }
                    NotifyTransactionChanged(this, hash, CT_UPDATED);
					vMintingWalletUpdated.push_back(hash);
                }
            }
        }

    }
    return true;
}

void CWallet::WalletUpdateSpent(const CTransaction& tx, bool fBlock)
{
    std::string strError;
    if (!WalletUpdateSpentChecked(tx, fBlock, strError))
        error("CWallet::WalletUpdateSpent() : %s", strError.c_str());
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        BOOST_FOREACH(PAIRTYPE(const uint256, CWalletTx)& item, mapWallet)
            item.second.MarkDirty();
    }
}

bool CWallet::AddToWallet(const CWalletTx& wtxIn, CWalletDB* pwalletdb)
{
    uint256 hash = wtxIn.GetHash();
    {
        LOCK(cs_wallet);
        // One handle for every write below: each close of a temporary one syncs the log.
        std::unique_ptr<CWalletDB> pdbOwned;
        if (!pwalletdb)
        {
            pdbOwned.reset(new CWalletDB(strWalletFile));
            pwalletdb = pdbOwned.get();
        }
        // Inserts only if not already there, returns tx inserted or tx found
        pair<map<uint256, CWalletTx>::iterator, bool> ret = mapWallet.insert(make_pair(hash, wtxIn));
        CWalletTx& wtx = (*ret.first).second;
        wtx.BindWallet(this);
        bool fInsertedNew = ret.second;
        if (wtx.IsCoinBase() && (coinbaseHDKey != CKeyID() || !vCoinbaseRing.empty()))
        {
            const bool fHD = coinbaseHDKey != CKeyID();
            const CScript scriptCoinbase = GetScriptForDestination(fHD ? coinbaseHDKey
                : vCoinbaseRing[nCoinbaseRingPos % vCoinbaseRing.size()]);
            bool fPaid = false;
            BOOST_FOREACH(const CTxOut& out, wtx.vout)
                if (out.scriptPubKey == scriptCoinbase)
                    fPaid = true;
            if (fPaid)
            {
                if (fHD)
                    coinbaseHDKey = CKeyID();
                else
                    nCoinbaseRingPos = (nCoinbaseRingPos + 1) % vCoinbaseRing.size();
                fCoinbaseKeysDirty = !WriteCoinbaseKeys(pwalletdb);
                if (fCoinbaseKeysDirty)
                    printf("AddToWallet: could not record the paid coinbase key\n");
            }
        }
        int nTxHeight = nBestHeight;
        if (wtx.hashBlock != 0)
        {
            std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(wtx.hashBlock);
            if (mi != mapBlockIndex.end() && mi->second)
                nTxHeight = mi->second->nHeight;
        }
        MarkHDKeysUsed(wtx, pwalletdb, nTxHeight);
        if (fInsertedNew)
        {
            wtx.nTimeReceived = GetAdjustedTime();
            wtx.nOrderPos = IncOrderPosNext(pwalletdb);

            wtx.nTimeSmart = wtx.nTimeReceived;
            if (wtxIn.hashBlock != 0)
            {
                if (mapBlockIndex.count(wtxIn.hashBlock))
                {
                    unsigned int latestNow = wtx.nTimeReceived;
                    unsigned int latestEntry = 0;
                    {
                        // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
                        int64_t latestTolerated = latestNow + 300;
                        std::list<CAccountingEntry> acentries;
                        TxItems txOrdered = OrderedTxItems(acentries, "", true, pwalletdb);
                        for (TxItems::reverse_iterator it = txOrdered.rbegin(); it != txOrdered.rend(); ++it)
                        {
                            CWalletTx *const pwtx = (*it).second.first;
                            if (pwtx == &wtx)
                                continue;
                            CAccountingEntry *const pacentry = (*it).second.second;
                            int64_t nSmartTime;
                            if (pwtx)
                            {
                                nSmartTime = pwtx->nTimeSmart;
                                if (!nSmartTime)
                                    nSmartTime = pwtx->nTimeReceived;
                            }
                            else
                                nSmartTime = pacentry->nTime;
                            if (nSmartTime <= latestTolerated)
                            {
                                latestEntry = nSmartTime;
                                if (nSmartTime > latestNow)
                                    latestNow = nSmartTime;
                                break;
                            }
                        }
                    }

                    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(wtxIn.hashBlock);
                    if (mi != mapBlockIndex.end() && mi->second) {
                        unsigned int blocktime = mi->second->nTime;
                        wtx.nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
                    }
                }
                else
                    printf("AddToWallet() : found %s in block %s not in index\n",
                           wtxIn.GetHash().ToString().substr(0,10).c_str(),
                           wtxIn.hashBlock.ToString().c_str());
            }
        }

        bool fUpdated = false;
        if (!fInsertedNew)
        {
            // Merge
            if (wtxIn.hashBlock != 0 && wtxIn.hashBlock != wtx.hashBlock)
            {
                wtx.hashBlock = wtxIn.hashBlock;
                fUpdated = true;
            }
            if (wtxIn.nIndex != -1 && (wtxIn.vMerkleBranch != wtx.vMerkleBranch || wtxIn.nIndex != wtx.nIndex))
            {
                wtx.vMerkleBranch = wtxIn.vMerkleBranch;
                wtx.nIndex = wtxIn.nIndex;
                fUpdated = true;
            }
            if (wtxIn.fFromMe && wtxIn.fFromMe != wtx.fFromMe)
            {
                wtx.fFromMe = wtxIn.fFromMe;
                fUpdated = true;
            }
            fUpdated |= wtx.UpdateSpent(wtxIn.vfSpent);
        }

        //// debug print
        printf("AddToWallet %s  %s%s\n", wtxIn.GetHash().ToString().substr(0,10).c_str(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""));

        // Write to disk
        if (fInsertedNew || fUpdated)
            if (!wtx.WriteToDisk(pwalletdb))
                return false;
#ifndef QT_GUI
        // If default receiving address gets used, replace it with a new one
        if (vchDefaultKey.IsValid()) {
            CScript scriptDefaultKey;
            scriptDefaultKey.SetDestination(vchDefaultKey.GetID());
            BOOST_FOREACH(const CTxOut& txout, wtx.vout)
            {
                if (txout.scriptPubKey == scriptDefaultKey)
                {
                    CPubKey newDefaultKey;
                    if (GetKeyFromPool(newDefaultKey, false))
                    {
                        SetDefaultKey(newDefaultKey);
                        SetAddressBookName(vchDefaultKey.GetID(), "");
                    }
                }
            }
        }
#endif
        // since AddToWallet is called directly for self-originating transactions, check for consumption of own coins
        std::string strSpentError;
        if (!WalletUpdateSpentChecked(wtx, (wtxIn.hashBlock != 0),
                                      strSpentError, pwalletdb))
            return error("AddToWallet() : %s", strSpentError.c_str());

        // Notify UI of new or updated transaction
        NotifyTransactionChanged(this, hash, fInsertedNew ? CT_NEW : CT_UPDATED);

		vMintingWalletUpdated.push_back(hash);

        // notify an external script when a wallet transaction comes in or is updated
        std::string strCmd = GetArg("-walletnotify", "");

        if ( !strCmd.empty())
        {
            boost::replace_all(strCmd, "%s", wtxIn.GetHash().GetHex());
            boost::thread t(runCommand, strCmd); // thread runs free
        }

    }
    return true;
}

// Add a transaction to the wallet, or update it.
// pblock is optional, but should be provided if the transaction is known to be in a block.
// If fUpdate is true, existing transactions will be updated.
bool CWallet::AddToWalletIfInvolvingMe(const CTransaction& tx, const CBlock* pblock,
                                       bool fUpdate, bool fFindBlock,
                                       std::string* pErrorOut,
                                       const std::set<uint256>* pDAGSkippedTxs)
{
    //printf("AddToWalletIfInvolvingMe() %s\n", hash.ToString().c_str()); // happens often

    if (pErrorOut)
        pErrorOut->clear();

    uint256 hash = tx.GetHash();
    bool fShieldedMine = false;
    if (tx.IsShielded() && pblock)
    {
        CBlockIndex* pindex = NULL;
        {
            LOCK(cs_main);
            std::map<uint256, CBlockIndex*>::const_iterator mi =
                mapBlockIndex.find(pblock->GetHash());
            if (mi != mapBlockIndex.end())
                pindex = mi->second;
        }
        std::string strShieldedError;
        if (!ApplyWalletShieldedBlock(*this, *pblock, pindex, &hash,
                                      fShieldedMine, strShieldedError,
                                      pDAGSkippedTxs))
        {
            if (pErrorOut)
                *pErrorOut = strShieldedError;
            return error("AddToWalletIfInvolvingMe() : shielded block update failed for %s: %s",
                         hash.ToString().substr(0, 20).c_str(),
                         strShieldedError.c_str());
        }
    }

    {
        LOCK(cs_wallet);
        bool fExisted = mapWallet.count(hash);
        if (fExisted && !fUpdate)
        {
            return false;
        };

        mapValue_t mapNarr;
        if (stealthAddresses.size() > 0 && !fDisableStealth) FindStealthTransactions(tx, mapNarr);

        bool fIsMine = false;
        if (tx.nVersion == ANON_TXN_VERSION)
        {
            LOCK(cs_main); // cs_wallet is already locked
            CWalletDB walletdb(strWalletFile, "cr+");
            CTxDB txdb("cr+");

            uint256 blockHash = 0;
            blockHash = pblock ? ((CBlock*)pblock)->GetHash() : 0;

            if (!walletdb.TxnBegin())
            {
                if (pErrorOut)
                    *pErrorOut = "could not begin anonymous wallet transaction";
                return false;
            }
            if (!txdb.TxnBegin())
            {
                walletdb.TxnAbort();
                if (pErrorOut)
                    *pErrorOut = "could not begin anonymous chain-state transaction";
                return false;
            }
            std::vector<std::map<uint256, CWalletTx>::iterator> vUpdatedTxns;
            if (!ProcessAnonTransaction(&walletdb, &txdb, tx, blockHash, fIsMine, mapNarr, vUpdatedTxns))
            {
                printf("ProcessAnonTransaction failed %s\n", hash.ToString().c_str());
                walletdb.TxnAbort();
                txdb.TxnAbort();
                if (pErrorOut)
                    *pErrorOut = "anonymous wallet transaction processing failed";
                return false;
            } else
            {
                if (!walletdb.TxnCommit())
                {
                    txdb.TxnAbort();
                    if (pErrorOut)
                        *pErrorOut = "anonymous wallet transaction commit failed";
                    return false;
                }
                if (!txdb.TxnCommit())
                {
                    if (pErrorOut)
                        *pErrorOut = "anonymous chain-state transaction commit failed";
                    return false;
                }
                for (std::vector<std::map<uint256, CWalletTx>::iterator>::iterator it = vUpdatedTxns.begin();
                    it != vUpdatedTxns.end(); ++it)
                    NotifyTransactionChanged(this, (*it)->first, CT_UPDATED);
            };
        };

        if (fShieldedMine)
            fIsMine = true;

        // A mempool transaction has no stable commitment position.  Defer
        // receiving-note creation until a passed block supplies its exact
        // predecessor snapshot, but retain the existing spent-note behavior.
        if (tx.IsShielded() && !pblock)
        {
            LOCK(cs_shielded);
            std::vector<const CTransaction*> vTransactions(1, &tx);
            std::vector<size_t> vSpentNoteIndices;
            std::string strShieldedError;
            if (!CollectWalletShieldedSpends(*this, vTransactions, false,
                                             vSpentNoteIndices,
                                             strShieldedError) ||
                !PersistWalletShieldedChanges(*this,
                    std::vector<CShieldedWalletNote>(), vSpentNoteIndices,
                    true, strShieldedError))
            {
                if (pErrorOut)
                    *pErrorOut = strShieldedError;
                return error("AddToWalletIfInvolvingMe() : shielded mempool spent-state update failed: %s",
                             strShieldedError.c_str());
            }
            for (std::vector<size_t>::const_iterator it =
                     vSpentNoteIndices.begin(); it != vSpentNoteIndices.end(); ++it)
                vShieldedNotes[*it].fSpent = true;
        }

        if (fExisted || fIsMine || fShieldedMine || IsMine(tx) || IsFromMe(tx))
        {
            CWalletTx wtx(this, tx);

            if (!mapNarr.empty())
                wtx.mapValue.insert(mapNarr.begin(), mapNarr.end());

            // Get merkle branch if transaction was found in a block
            const CBlock* pcblock = (CBlock*)pblock;
            if (pcblock)
                wtx.SetMerkleBranch(pcblock);

            if (!AddToWallet(wtx))
            {
                if (pErrorOut)
                    *pErrorOut = "wallet transaction persistence failed";
                return false;
            }
            return true;
        } else
        {
            std::string strSpentError;
            if (!WalletUpdateSpentChecked(tx, false, strSpentError))
            {
                if (pErrorOut)
                    *pErrorOut = strSpentError;
                return false;
            }
        };
    }
    return false;
}

bool CWallet::EraseFromWallet(uint256 hash)
{
    if (!fFileBacked)
        return false;
    {
        LOCK(cs_wallet);
        if (mapWallet.erase(hash))
            CWalletDB(strWalletFile).EraseTx(hash);
    }
    return true;
}


isminetype CWallet::IsMine(const CTxIn &txin) const
{
    {
        LOCK(cs_wallet);
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.vout.size())
                return IsMine(prev.vout[txin.prevout.n]);
        }
    }
    return MINE_NO;
}

int64_t CWallet::GetDebit(const CTxIn &txin, const isminefilter& filter) const
{
    {
        LOCK(cs_wallet);
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.vout.size())
                if (IsMine(prev.vout[txin.prevout.n]) & filter)
                    return prev.vout[txin.prevout.n].nValue;
        }
    }
    return 0;
}

int64_t CWallet::GetAnonDebit(const CTxIn& txin) const
{
    if (!txin.IsAnonInput())
        return 0;

    // -- amount of owned innova decreased
    // TODO: store links in memory

    {
        LOCK(cs_wallet);

        CWalletDB walletdb(strWalletFile, "r");

        std::vector<uint8_t> vchImage;
        txin.ExtractKeyImage(vchImage);

        COwnedAnonOutput oao;
        if (!walletdb.ReadOwnedAnonOutput(vchImage, oao))
            return 0;
        //return oao.nValue

        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(oao.outpoint.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (oao.outpoint.n < prev.vout.size())
                return prev.vout[oao.outpoint.n].nValue;
        };

    }

    return 0;
};

int64_t CWallet::GetAnonCredit(const CTxOut& txout) const
{
    if (!txout.IsAnonOutput())
        return 0;

    // TODO: store links in memory

    const CScript &s = txout.scriptPubKey;

    {
        LOCK(cs_wallet);

        CWalletDB walletdb(strWalletFile, "r");

        CPubKey pkCoin    = CPubKey(&s[2+1], ec_compressed_size);

        std::vector<uint8_t> vchImage;
        if (!walletdb.ReadOwnedAnonOutputLink(pkCoin, vchImage))
            return 0;

        COwnedAnonOutput oao;
        if (!walletdb.ReadOwnedAnonOutput(vchImage, oao))
            return 0;

        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(oao.outpoint.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (oao.outpoint.n < prev.vout.size())
            {
                return prev.vout[oao.outpoint.n].nValue;
            }
        };

    }

    return 0;
};

bool CWallet::IsDenominated(const CTxIn &txin) const
{
    {
        LOCK(cs_wallet);
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.vout.size()) return IsDenominatedAmount(prev.vout[txin.prevout.n].nValue);
        }
    }
    return false;
}

bool CWallet::IsDenominatedAmount(int64_t nInputAmount) const
{
    BOOST_FOREACH(int64_t d, colLateralDenominations)
        if(nInputAmount == d)
            return true;
    return false;
}

bool CWallet::IsChange(const CTxOut& txout) const
{
    CTxDestination address;

    // TODO: fix handling of 'change' outputs. The assumption is that any
    // payment to a script that is ours but is not in the address book
    // is change. That assumption is likely to break when we implement multisignature
    // wallets that return change back into a multi-signature-protected address;
    // a better way of identifying which outputs are 'the send' and which are
    // 'the change' will need to be implemented (maybe extend CWalletTx to remember
    // which output, if any, was change).
    if (::IsMine(*this, txout.scriptPubKey))
    {
        CTxDestination address;
        if (!ExtractDestination(txout.scriptPubKey, address) && txout.scriptPubKey[0] != OP_RETURN) //Fix Null TX Data
            return true;

        LOCK(cs_wallet);
        if (!mapAddressBook.count(address))
            return true;
    }
    return false;
}

int64_t CWalletTx::GetTxTime() const
{
    int64_t n = nTimeSmart;
    return n ? n : nTimeReceived;
}

int CWalletTx::GetRequestCount() const
{
    // Returns -1 if it wasn't being tracked
    int nRequests = -1;
    {
        LOCK(pwallet->cs_wallet);
        if (IsCoinBase() || IsCoinStake())
        {
            // Generated block
            if (hashBlock != 0)
            {
                map<uint256, int>::const_iterator mi = pwallet->mapRequestCount.find(hashBlock);
                if (mi != pwallet->mapRequestCount.end())
                    nRequests = (*mi).second;
            }
        }
        else
        {
            // Did anyone request this transaction?
            map<uint256, int>::const_iterator mi = pwallet->mapRequestCount.find(GetHash());
            if (mi != pwallet->mapRequestCount.end())
            {
                nRequests = (*mi).second;

                // How about the block it's in?
                if (nRequests == 0 && hashBlock != 0)
                {
                    map<uint256, int>::const_iterator mi = pwallet->mapRequestCount.find(hashBlock);
                    if (mi != pwallet->mapRequestCount.end())
                        nRequests = (*mi).second;
                    else
                        nRequests = 1; // If it's in someone else's block it must have got out
                }
            }
        }
    }
    return nRequests;
}

void CWalletTx::GetAmounts(list<COutputEntry>& listReceived,
                           list<COutputEntry>& listSent, int64_t& nFee, string& strSentAccount, const isminefilter& filter, bool ignoreNameTx) const
{
    nFee = 0;
    listReceived.clear();
    listSent.clear();
    strSentAccount = strFromAccount;

    // Compute fee:
    int64_t nDebit = GetDebit(filter);
    if (nDebit > 0) // debit>0 means we signed/sent this transaction
    {
        int64_t nValueOut = GetValueOut();
        nFee = nDebit - nValueOut;
    };

    // treat coinstake as a single "recieve" entry
    if (IsCoinStake())
    {
        for (unsigned int i = 0; i < vout.size(); ++i)
        {
            const CTxOut& txout = vout[i];
            isminetype fIsMine = pwallet->IsMine(txout);

            // get my vout with positive output
            if (!(fIsMine & filter) || txout.nValue <= 0)
                        continue;

            // get address
            CTxDestination address = CNoDestination();
            ExtractDestination(txout.scriptPubKey, address);

            // nfee is negative for coinstake generation, because we are gaining money from it
            COutputEntry output = {address, -nFee, (int)i};
            listReceived.push_back(output);
            nFee = 0;
            return;
        }

        // if we reach here there is probably a mistake
        COutputEntry output = {CNoDestination(), 0, 0};
        listReceived.push_back(output);
        return;
    }

	// Sent/received.
    for (unsigned int i = 0; i < vout.size(); ++i)
    {
		const CTxOut& txout = vout[i];
        if (nVersion == ANON_TXN_VERSION
            && txout.IsAnonOutput())
        {
            const CScript &s = txout.scriptPubKey;
            CKeyID ckidD = CPubKey(&s[2+1], 33).GetID();

            bool fIsMine = pwallet->HaveKey(ckidD);

            CTxDestination address = ckidD;

			COutputEntry output = {address, txout.nValue, (int)i};

            // If we are debited by the transaction, add the output as a "sent" entry
            if (nDebit > 0)
                listSent.push_back(output);

            // If we are receiving the output, add it as a "received" entry
            if (fIsMine || (!ignoreNameTx && hooks->IsMine(txout)))
                listReceived.push_back(output);

            continue;
        };

		// Skip special stake out
        if (txout.scriptPubKey.empty())
            continue;

        opcodetype firstOpCode;
        CScript::const_iterator pc = txout.scriptPubKey.begin();
        if (txout.scriptPubKey.GetOp(pc, firstOpCode)
            && firstOpCode == OP_RETURN)
            continue;


        bool fIsMine;
        // Only need to handle txouts if AT LEAST one of these is true:
        //   1) they debit from us (sent)
        //   2) the output is to us (received)
        if (nDebit > 0)
        {
            // Don't report 'change' txouts
            if (pwallet->IsChange(txout))
                continue;
            fIsMine = pwallet->IsMine(txout);
        } else
        if (!(fIsMine = pwallet->IsMine(txout)))
            continue;

        // In either case, we need to get the destination address
        CTxDestination address;
        if (!ExtractDestination(txout.scriptPubKey, address) && !txout.scriptPubKey.IsUnspendable())
        {
            printf("CWalletTx::GetAmounts: Unknown transaction type found, txid %s\n",
                this->GetHash().ToString().c_str());
            address = CNoDestination();
        };

		COutputEntry output = {address, txout.nValue, (int)i};

        // If we are debited by the transaction, add the output as a "sent" entry
        if (nDebit > 0)
            listSent.push_back(output);

        // If we are receiving the output, add it as a "received" entry
        if (fIsMine || (!ignoreNameTx && hooks->IsMine(txout)))
            listReceived.push_back(output);
    };
}

void CWalletTx::GetAccountAmounts(const string& strAccount, int64_t& nReceived,
                                  int64_t& nSent, int64_t& nFee, const isminefilter& filter) const
{
    nReceived = nSent = nFee = 0;

    int64_t allFee;
    string strSentAccount;
    list<COutputEntry> listReceived;
    list<COutputEntry> listSent;
    GetAmounts(listReceived, listSent, allFee, strSentAccount, filter);

    if (strAccount == strSentAccount)
    {
        BOOST_FOREACH(const COutputEntry& s, listSent)
            nSent += s.amount;
        nFee = allFee;
    }
    {
        LOCK(pwallet->cs_wallet);
        BOOST_FOREACH(const COutputEntry& r, listReceived)
        {
            if (pwallet->mapAddressBook.count(r.destination))
            {
                map<CTxDestination, string>::const_iterator mi = pwallet->mapAddressBook.find(r.destination);
                if (mi != pwallet->mapAddressBook.end() && (*mi).second == strAccount)
                    nReceived += r.amount;
            }
            else if (strAccount.empty())
            {
                nReceived += r.amount;
            }
        }
    }
}

void CWalletTx::AddSupportingTransactions(CTxDB& txdb)
{
    vtxPrev.clear();

    const int COPY_DEPTH = 3;
    if (SetMerkleBranch() < COPY_DEPTH)
    {
        vector<uint256> vWorkQueue;
        BOOST_FOREACH(const CTxIn& txin, vin)
            vWorkQueue.push_back(txin.prevout.hash);

        // This critsect is OK because txdb is already open
        {
            LOCK(pwallet->cs_wallet);
            map<uint256, const CMerkleTx*> mapWalletPrev;
            set<uint256> setAlreadyDone;
            for (unsigned int i = 0; i < vWorkQueue.size(); i++)
            {
                uint256 hash = vWorkQueue[i];
                if (setAlreadyDone.count(hash))
                    continue;
                setAlreadyDone.insert(hash);

                CMerkleTx tx;
                map<uint256, CWalletTx>::const_iterator mi = pwallet->mapWallet.find(hash);
                if (mi != pwallet->mapWallet.end())
                {
                    tx = (*mi).second;
                    BOOST_FOREACH(const CMerkleTx& txWalletPrev, (*mi).second.vtxPrev)
                        mapWalletPrev[txWalletPrev.GetHash()] = &txWalletPrev;
                }
                else if (mapWalletPrev.count(hash))
                {
                    tx = *mapWalletPrev[hash];
                }
                else if (txdb.ReadDiskTx(hash, tx))
                {
                    ;
                }
                else
                {
                    printf("ERROR: AddSupportingTransactions() : unsupported transaction\n");
                    continue;
                }

                int nDepth = tx.SetMerkleBranch();
                vtxPrev.push_back(tx);

                if (nDepth < COPY_DEPTH)
                {
                    BOOST_FOREACH(const CTxIn& txin, tx.vin)
                        vWorkQueue.push_back(txin.prevout.hash);
                }
            }
        }
    }

    reverse(vtxPrev.begin(), vtxPrev.end());
}

bool CWalletTx::WriteToDisk(CWalletDB* pwalletdb)
{
    if (pwalletdb)
        return pwalletdb->WriteTx(GetHash(), *this);
    return CWalletDB(pwallet->strWalletFile).WriteTx(GetHash(), *this);
}

// Scan the block chain (starting in pindexStart) for transactions
// from or to us. If fUpdate is true, found transactions that already
// exist in the wallet will be updated.
// A connected block was validated already: match its stored header against the index (the
// hash covers exactly these fields) and its merkle root, instead of rehashing Tribus.
static bool ReadConnectedBlock(CBlock& block, const CBlockIndex* pindex)
{
    if (!block.ReadFromDisk(pindex->nFile, pindex->nBlockPos, true, false))
        return false;
    const CBlock header = pindex->GetBlockHeader();
    return block.nVersion == header.nVersion && block.hashPrevBlock == header.hashPrevBlock &&
           block.hashMerkleRoot == header.hashMerkleRoot && block.nTime == header.nTime &&
           block.nBits == header.nBits && block.nNonce == header.nNonce &&
           block.BuildMerkleTree() == block.hashMerkleRoot;
}

bool CWallet::ScanForWalletTransactionsChecked(CBlockIndex* pindexStart,
                                               bool fUpdate, int& nFoundOut,
                                               std::string& strErrorOut)
{
    nFoundOut = 0;
    strErrorOut.clear();

    CBlockIndex* pindex = pindexStart;
    {

        int dProgressTop;
        {
            LOCK(cs_main);
            if (!pindexBest)
            {
                strErrorOut = "wallet rescan cannot run without a best-chain tip";
                return false;
            }
            dProgressTop = pindexBest->nHeight;
        }

        int dProgressStart = pindex ? pindex->nHeight : 0;
        int dProgressCurrent = dProgressStart;
        int dProgressTotal =  dProgressTop - dProgressStart;
        double dProgressShow = 0;
        double dProgressShowPrev = 0;
        bool fLoggedLockedSeedGap = false;
        int nSinceCheckpoint = 0;
        int64_t nRescanStartMs = GetTimeMillis();
        // Each wallet write would otherwise force a full checkpoint; take one at the end.
        CLazyCheckpoint lazyCheckpoint;
        int nRescanStartHeight = pindex ? pindex->nHeight : 0;
        {
            LOCK(cs_wallet);
            std::string strLookaheadError;
            fHDScanActive = true;
            fHDLookaheadShort = false;
            nHDScanStartHeight = nRescanStartHeight;
            if (hdChainRecord.IsPresent())
                EnsureHDLookahead(0, NULL, strLookaheadError);
        }
        struct ScanFlagReset
        {
            CWallet* p;
            ~ScanFlagReset() { LOCK(p->cs_wallet); p->fHDScanActive = false; p->PruneUsedKeyPool(); }
        } scanFlagReset = {this};

        while (pindex && !fShutdown)
        {
            if (dProgressCurrent > 0)
                dProgressShow = ((static_cast<double>(dProgressCurrent) / dProgressTop) * 100.0);

            if ((pindex->nHeight % 100 == 0) && (dProgressTotal > 0))
            {
                if (dProgressShowPrev != dProgressShow)
                {
                    dProgressShowPrev = dProgressShow;
                    uiInterface.InitMessage(strprintf("%s %d/%d %s... (%.2f%%)",_("Rescanning").c_str(), dProgressCurrent , dProgressTop,_("blocks").c_str(),dProgressShow));
                }
            }
            // no need to read and scan block, if block was created before
            // our wallet birthday (as adjusted for block time variability)
            if (nTimeFirstKey && (pindex->nTime < (nTimeFirstKey - 7200))) {
                pindex = pindex->pnext;
                continue;
            }

            CBlock block;
            if (!ReadConnectedBlock(block, pindex))
            {
                strErrorOut = strprintf("wallet rescan could not read canonical block at height %d",
                                        pindex->nHeight);
                return false;
            }
            BOOST_FOREACH(CTransaction& tx, block.vtx)
            {
                std::string strWalletError;
                if (AddToWalletIfInvolvingMe(tx, &block, fUpdate, false,
                                             &strWalletError))
                    nFoundOut++;
                else if (!strWalletError.empty())
                {
                    strErrorOut = strWalletError;
                    return false;
                }
            }

            // Notes are found by trial-decrypting the block's payloads, which
            // AddToWalletIfInvolvingMe does not do. Mirrors the connect-side scan; idempotent.
            if (pindex->nHeight >= FORK_HEIGHT_SHIELDED)
            {
                std::string strShieldedError;
                bool fSeedLocked = false;
                if (!ScanBlockForShieldedNotesChecked(block, pindex,
                                                      strShieldedError,
                                                      &fSeedLocked))
                {
                    // A locked seed at startup cannot be unlocked yet (no RPC server), so treat
                    // it as a recorded scan gap instead of a fatal error; the gap closes on the
                    // next unlock. Every other failure is still fatal.
                    const int nGap = GetPrivacyVNextScanGapHeight();
                    if (fSeedLocked && HasPrivacyVNextSeed() &&
                        !IsPrivacyVNextSeedUnlocked() &&
                        nGap >= 0 && nGap <= pindex->nHeight &&
                        PrivacyVNextScanGapIsPersisted())
                    {
                        if (!fLoggedLockedSeedGap)
                        {
                            fLoggedLockedSeedGap = true;
                            printf("startup rescan: IV5 seed is locked; payloads from "
                                   "height %d left for z_rescaniv5\n", nGap);
                        }
                        pindex = pindex->pnext;
                        if (pindex) dProgressCurrent = pindex->nHeight;
                        continue;
                    }
                    strErrorOut = strprintf(
                        "wallet rescan could not scan shielded payloads at height %d: %s",
                        pindex->nHeight, strShieldedError.c_str());
                    return false;
                }
            }

            // Persist progress so an interrupted rescan resumes here instead of from the start.
            if (++nSinceCheckpoint >= 50000)
            {
                nSinceCheckpoint = 0;
                SetBestChainChecked(CBlockLocator(pindex));
                const int64_t nElapsedMs = std::max<int64_t>(1, GetTimeMillis() - nRescanStartMs);
                printf("rescan: height %d (%.0f blocks/s)\n", pindex->nHeight,
                       1000.0 * (pindex->nHeight - nRescanStartHeight) / nElapsedMs);
            }

            pindex = pindex->pnext;

            // Update current height for progress
            if (pindex) dProgressCurrent = pindex->nHeight;

        }

        if (fShutdown && pindex)
        {
            strErrorOut = "wallet rescan interrupted by shutdown";
            return false;
        }

        {
            LOCK(cs_wallet);
            if (fHDLookaheadShort)
            {
                if (!MarkHDScanGap(nRescanStartHeight))
                {
                    strErrorOut = "could not record the transparent scan gap";
                    return false;
                }
                printf("rescan: wallet locked, transparent look-ahead ran out; "
                       "outputs from height %d are rescanned on unlock\n", nRescanStartHeight);
            }
            else if (!IsLocked() && IsPrivacyVNextSeedUnlocked() &&
                     nHDScanGapHeight >= nRescanStartHeight && !ClearHDScanGap())
            {
                strErrorOut = "could not clear the transparent scan gap";
                return false;
            }
        }

        uiInterface.InitMessage(_("Rescanning complete."));
    }
    return true;
}

int CWallet::ScanForWalletTransactions(CBlockIndex* pindexStart, bool fUpdate)
{
    int nFound = 0;
    std::string strError;
    if (!ScanForWalletTransactionsChecked(pindexStart, fUpdate, nFound,
                                          strError))
        error("CWallet::ScanForWalletTransactions() : %s", strError.c_str());
    return nFound;
}

/*
void CWallet::ReacceptWalletTransactions()
{
    LOCK2(cs_main, cs_wallet);
    BOOST_FOREACH(PAIRTYPE(const uint256, CWalletTx)& item, mapWallet)
    {
        const uint256& wtxid = item.first;
        CWalletTx& wtx = item.second;
        if (wtx.GetHash() != wtxid)
        {
            printf("ERROR: ResendWalletTransactions: hash mismatch for tx %s\n", wtxid.ToString().c_str());
            continue;
        }

        int nDepth = wtx.GetDepthInMainChain();

        if (!wtx.IsCoinBase() || wtx.IsCoinStake() && nDepth < 0)
        {
            // Try to add to memory pool
            LOCK(mempool.cs);
            wtx.AcceptToMemoryPool(false);
        }
    }
}*/

void CWallet::ReacceptWalletTransactions()
{
    CTxDB txdb("r");
    bool fRepeat = true;
    while (fRepeat)
    {
        LOCK2(cs_main, cs_wallet);
        fRepeat = false;
        vector<CDiskTxPos> vMissingTx;
        BOOST_FOREACH(PAIRTYPE(const uint256, CWalletTx)& item, mapWallet)
        {
            CWalletTx& wtx = item.second;
            if (wtx.IsCoinBase() && wtx.IsSpent(0))
                continue;
            if (wtx.IsCoinStake() && wtx.vout.size() > 1 && wtx.IsSpent(1))
                continue;
            if (wtx.isAbandoned())
                continue;

            CTxIndex txindex;
            bool fUpdated = false;
            if (txdb.ReadTxIndex(wtx.GetHash(), txindex))
            {
                // Update fSpent if a tx got spent somewhere else by a copy of wallet.dat
                if (txindex.vSpent.size() != wtx.vout.size())
                {
                    printf("ERROR: ReacceptWalletTransactions() : txindex.vSpent.size() %" PRIszu" != wtx.vout.size() %" PRIszu"\n", txindex.vSpent.size(), wtx.vout.size());
                    continue;
                }
                for (unsigned int i = 0; i < txindex.vSpent.size(); i++)
                {
                    if (wtx.IsSpent(i))
                        continue;
                    if (!txindex.vSpent[i].IsNull() && IsMine(wtx.vout[i]))
                    {
                        wtx.MarkSpent(i);
                        fUpdated = true;
                        vMissingTx.push_back(txindex.vSpent[i]);
                        if (fHybridSPV)
                        {
                            COutPoint outpoint(wtx.GetHash(), i);
                            MarkSPVUtxoSpent(outpoint);
                        }
                    }
                }
                if (fUpdated)
                {
                    printf("ReacceptWalletTransactions found spent coins\n");
                    wtx.MarkDirty();
                    wtx.WriteToDisk();
                }
            }
            else
            {
                // Re-accept any txes of ours that aren't already in a block
                if (!(wtx.IsCoinBase() || wtx.IsCoinStake()))
                    wtx.AcceptWalletTransaction(txdb);
            }
        }
        if (!vMissingTx.empty())
        {
            // TODO: optimize this to scan just part of the block chain?
            if (ScanForWalletTransactions(pindexGenesisBlock))
                fRepeat = true;  // Found missing transactions: re-do re-accept.
        }
    }
}


void CWalletTx::RelayWalletTransaction(CTxDB& txdb, bool fForceRelay)
{
    BOOST_FOREACH(const CMerkleTx& tx, vtxPrev)
    {
        if (!(tx.IsCoinBase() || tx.IsCoinStake()))
        {
            const int nCandidateHeight = pindexBest ? pindexBest->nHeight + 1 : 0;
            if ((tx.nVersion == ANON_TXN_VERSION &&
                 (IsLegacyPrivacyPolicyDisabled() ||
                  nCandidateHeight >= FORK_HEIGHT_RINGSIG_DEPRECATION)) ||
                (IsLegacyShieldedTransactionVersion(tx.nVersion) &&
                 (IsLegacyPrivacyPolicyDisabled() ||
                  IsBoundaryAActiveAtHeight(nCandidateHeight))) ||
                (tx.nVersion == SHIELDED_TX_VERSION_DSP &&
                 (!IsBoundaryBActiveAtHeight(nCandidateHeight) ||
                  !IsShieldedVNextConsensusReady())))
                continue;
            uint256 hash = tx.GetHash();
            if (!txdb.ContainsTx(hash) && mempool.exists(hash))
            {
                if (fDebugNet || GetBoolArg("-debugtxrelay", false))
                    printf("TXRELAY wallet-local-prev tx=%s force=%d\n",
                           hash.ToString().substr(0,10).c_str(), fForceRelay);
                RelayTransaction((CTransaction)tx, hash, fForceRelay);
            }
        }
    }
    if (!(IsCoinBase() || IsCoinStake()))
    {
        const int nCandidateHeight = pindexBest ? pindexBest->nHeight + 1 : 0;
        if ((nVersion == ANON_TXN_VERSION &&
             (IsLegacyPrivacyPolicyDisabled() ||
              nCandidateHeight >= FORK_HEIGHT_RINGSIG_DEPRECATION)) ||
            (IsLegacyShieldedTransactionVersion(nVersion) &&
             (IsLegacyPrivacyPolicyDisabled() ||
              IsBoundaryAActiveAtHeight(nCandidateHeight))) ||
            (nVersion == SHIELDED_TX_VERSION_DSP &&
             (!IsBoundaryBActiveAtHeight(nCandidateHeight) ||
              !IsShieldedVNextConsensusReady())))
            return;
        uint256 hash = GetHash();
        if (mapValue.count("privrelay"))
            MarkPrivateRelayOrigin(hash);
        // Only what our mempool accepts: a conflicted spend would get us banned.
        if (!txdb.ContainsTx(hash) && mempool.exists(hash))
        {
            printf("Relaying wtx %s\n", hash.ToString().substr(0,10).c_str());
            if (fDebugNet || GetBoolArg("-debugtxrelay", false))
                printf("TXRELAY wallet-local tx=%s force=%d\n",
                       hash.ToString().substr(0,10).c_str(), fForceRelay);
            RelayTransaction((CTransaction)*this, hash, fForceRelay);
        }
    }
}

void CWalletTx::RelayWalletTransaction(bool fForceRelay)
{
   CTxDB txdb("r");
   RelayWalletTransaction(txdb, fForceRelay);
}

void CWallet::ResendPendingMigrations()
{
    static int64_t nNextTime;
    if (GetTime() < nNextTime)
        return;
    nNextTime = GetTime() + 60;

    LOCK2(cs_main, cs_wallet);
    CTxDB txdb("r");
    std::vector<uint256> vAbandon;
    for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
    {
        CWalletTx& wtx = it->second;
        if (wtx.isAbandoned() || wtx.IsCoinBase() || wtx.IsCoinStake() ||
            wtx.GetDepthInMainChain() > 0 || !MigrationDeclaresZeroFee(wtx))
            continue;
        if (mempool.exists(it->first))
            wtx.RelayWalletTransaction(txdb, true);
        else if (!IsMigrationActiveAtHeight(nBestHeight + 1))
            vAbandon.push_back(it->first);
        // A refused re-accept may be temporary (sub-cap full); peers can still mine it, so retry.
        else if (wtx.AcceptToMemoryPool(txdb))
            wtx.RelayWalletTransaction(txdb, true);
    }
    for (size_t i = 0; i < vAbandon.size(); ++i)
        printf("ResendPendingMigrations: free migration %s no longer exempt, abandon=%d\n",
               vAbandon[i].ToString().c_str(), AbandonTransaction(vAbandon[i]));
}

void CWallet::ResendWalletTransactions(bool fForce)
{
    ResendPendingMigrations();
    if (!fForce)
    {
        // Do this infrequently and randomly to avoid giving away
        // that these are our transactions.
        static int64_t nNextTime;
        if (GetTime() < nNextTime)
            return;
        bool fFirst = (nNextTime == 0);
        nNextTime = GetTime() + GetRand(30 * 60);
        if (fFirst)
            return;

        // Only do it if there's been a new block since last time
        static int64_t nLastTime;
        if (nTimeBestReceived < nLastTime)
            return;
        nLastTime = GetTime();
    }

    // Rebroadcast any of our txes that aren't in a block yet
    printf("ResendWalletTransactions(force=%d)\n", fForce);
    CTxDB txdb("r");
    std::vector<uint256> vClosedVotes;
    {
        LOCK(cs_wallet);
        // Sort them in chronological order
        multimap<unsigned int, CWalletTx*> mapSorted;
        BOOST_FOREACH(PAIRTYPE(const uint256, CWalletTx)& item, mapWallet)
        {
            CWalletTx& wtx = item.second;
            if (wtx.isAbandoned())
                continue;
            // A note vote is never re-broadcast; the voter re-proves instead, and a vote
            // whose window has closed is abandoned so its note is free again.
            if (IsPrivacyVNextNoteVoteShape(wtx))
            {
                if (wtx.GetDepthInMainChain() <= 0 && !mempool.exists(item.first))
                {
                    PrivacyVNextStateEffects effects;
                    const PrivacyVNextPayloadValidation decoded =
                        ExtractPrivacyVNextPayloadEffectsAssumeValid(
                            (uint32_t)wtx.nVersion, wtx.privacyVNext.vchPayload, effects);
                    if (!decoded.IsValid() || !effects.HasVoteBoundary() ||
                        (int64_t)effects.nVoteBoundaryHeight + FINALITY_NOTE_VOTE_INCLUSION_WINDOW <=
                            (int64_t)nBestHeight + 1)
                        vClosedVotes.push_back(item.first);
                }
                continue;
            }
            // Don't rebroadcast until it's had plenty of time that
            // it should have gotten in already by now.
            if (fForce || nTimeBestReceived - (int64_t)wtx.nTimeReceived > 5 * 60)
                mapSorted.insert(make_pair(wtx.nTimeReceived, &wtx));
        }
        BOOST_FOREACH(PAIRTYPE(const unsigned int, CWalletTx*)& item, mapSorted)
        {
            CWalletTx& wtx = *item.second;
            if (wtx.CheckTransaction())
                wtx.RelayWalletTransaction(txdb, fForce);
            else
                printf("ResendWalletTransactions() : CheckTransaction failed for transaction %s\n", wtx.GetHash().ToString().c_str());
        }
    }
    if (!vClosedVotes.empty())
    {
        LOCK2(cs_main, cs_wallet);
        for (size_t i = 0; i < vClosedVotes.size(); ++i)
            printf("ResendWalletTransactions: note vote %s window closed, abandon=%d\n",
                   vClosedVotes[i].ToString().substr(0,10).c_str(),
                   AbandonTransaction(vClosedVotes[i]));
    }
}






//////////////////////////////////////////////////////////////////////////////
//
// Actions
//


int64_t CWallet::GetBalance() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted())
            {
                int64_t nCredit = pcoin->GetAvailableCredit();
                if (nCredit > 0 && nTotal > std::numeric_limits<int64_t>::max() - nCredit)
                {
                    printf("ERROR: GetBalance() : balance overflow detected\n");
                    return std::numeric_limits<int64_t>::max();
                }
                nTotal += nCredit;
            }
        }
    }

    return nTotal;
}

static void AddCapped(int64_t& nTotal, int64_t nCredit)
{
    if (nCredit > 0 && nTotal > std::numeric_limits<int64_t>::max() - nCredit)
        nTotal = std::numeric_limits<int64_t>::max();
    else
        nTotal += nCredit;
}

CWallet::Balances CWallet::GetBalances(bool fWatch) const
{
    Balances b;
    LOCK2(cs_main, cs_wallet);
    for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
    {
        const CWalletTx* pcoin = &(*it).second;
        const bool fTrusted = pcoin->IsTrusted();
        const int nDepth = pcoin->GetDepthInMainChain();
        if (fTrusted)
            AddCapped(b.nBalance, pcoin->GetAvailableCredit());
        if (fTrusted && pcoin->nVersion == ANON_TXN_VERSION)
            AddCapped(b.nAnon, pcoin->GetAvailableAnonCredit());
        if (!pcoin->IsFinal() || (!fTrusted && nDepth == 0))
            AddCapped(b.nUnconfirmed, pcoin->GetAvailableCredit());
        if (fTrusted && nDepth > 0)
        {
            AddCapped(b.nUnlocked, pcoin->GetUnlockedCredit());
            AddCapped(b.nLocked, pcoin->GetLockedCredit());
            b.nStakeAmount += pcoin->GetAvailableCredit();
        }
        if (fWatch)
        {
            if (fTrusted)
                AddCapped(b.nWatch, pcoin->GetAvailableWatchOnlyCredit());
            if (!IsFinalTx(*pcoin) || (!fTrusted && nDepth == 0))
                b.nWatchUnconfirmed += pcoin->GetAvailableWatchOnlyCredit();
        }
        if (!pcoin->IsCoinBase() && !pcoin->IsCoinStake())
            continue;
        const int nToMaturity = pcoin->GetBlocksToMaturity();
        if (nToMaturity > 0 && nDepth > 0)
        {
            AddCapped(b.nImmature, pcoin->GetImmatureCredit());
            if (fWatch)
                b.nWatchImmature += pcoin->GetImmatureWatchOnlyCredit();
            if (pcoin->IsCoinStake())
                b.nStake += pcoin->GetCredit(ISMINE_SPENDABLE);
            else
                b.nNewMint += pcoin->GetCredit(ISMINE_SPENDABLE);
        }
    }
    return b;
}

int64_t CWallet::GetAnonBalance() const
{
    int64_t nTotal = 0;

    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted() && pcoin->nVersion == ANON_TXN_VERSION)
            {
                int64_t nCredit = pcoin->GetAvailableAnonCredit();
                if (nCredit > 0 && nTotal > std::numeric_limits<int64_t>::max() - nCredit)
                    return std::numeric_limits<int64_t>::max();
                nTotal += nCredit;
            }
        };
    }

    return nTotal;
};

int64_t CWallet::GetUnlockedBalance() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
            const CWalletTx* pcoin = &(*it).second;

            if (pcoin->IsTrusted() && pcoin->GetDepthInMainChain() > 0)
            {
                int64_t nCredit = pcoin->GetUnlockedCredit();
                if (nCredit > 0 && nTotal > std::numeric_limits<int64_t>::max() - nCredit)
                    return std::numeric_limits<int64_t>::max();
                nTotal += nCredit;
            }
        }
    }

    return nTotal;
}

int64_t CWallet::GetLockedBalance() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
            const CWalletTx* pcoin = &(*it).second;

            if (pcoin->IsTrusted() && pcoin->GetDepthInMainChain() > 0)
            {
                int64_t nCredit = pcoin->GetLockedCredit();
                if (nCredit > 0 && nTotal > std::numeric_limits<int64_t>::max() - nCredit)
                    return std::numeric_limits<int64_t>::max();
                nTotal += nCredit;
            }
        }
    }
    return nTotal;
}

int64_t CWallet::GetUnconfirmedBalance() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (!pcoin->IsFinal() || (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0))
            {
                int64_t nCredit = pcoin->GetAvailableCredit();
                if (nCredit > 0 && nTotal > std::numeric_limits<int64_t>::max() - nCredit)
                    return std::numeric_limits<int64_t>::max();
                nTotal += nCredit;
            }
        }
    }
    return nTotal;
}

int64_t CWallet::GetImmatureBalance() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if ((pcoin->IsCoinBase() || pcoin->IsCoinStake()) && pcoin->GetBlocksToMaturity() > 0 && pcoin->IsInMainChain())
            {
                int64_t nCredit = pcoin->GetImmatureCredit();
                if (nCredit > 0 && nTotal > std::numeric_limits<int64_t>::max() - nCredit)
                    return std::numeric_limits<int64_t>::max();
                nTotal += nCredit;
            }
        }
    }
    return nTotal;
}

int64_t CWallet::GetWatchOnlyBalance() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted())
            {
                int64_t nCredit = pcoin->GetAvailableWatchOnlyCredit();
                if (nCredit > 0 && nTotal > std::numeric_limits<int64_t>::max() - nCredit)
                    return std::numeric_limits<int64_t>::max();
                nTotal += nCredit;
            }
        }
    }

    return nTotal;
}

int64_t CWallet::GetUnconfirmedWatchOnlyBalance() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (!IsFinalTx(*pcoin) || (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0))
                nTotal += pcoin->GetAvailableWatchOnlyCredit();
        }
    }
    return nTotal;
}

int64_t CWallet::GetImmatureWatchOnlyBalance() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if ((pcoin->IsCoinBase() || pcoin->IsCoinStake()) && pcoin->GetBlocksToMaturity() > 0 && pcoin->IsInMainChain())
                nTotal += pcoin->GetImmatureWatchOnlyCredit();
        }
    }
    return nTotal;
}

CBloomFilter* CWallet::CreateSPVBloomFilter(double nFPRate, unsigned int nFlags) const
{
    LOCK(cs_wallet);

    unsigned int nElements = 0;
    nElements += setKeyPool.size();
    nElements += mapKeyMetadata.size();
    nElements += mapAddressBook.size();

    if (nElements < 10)
        nElements = 10;

    CBloomFilter* pfilter = new CBloomFilter(nElements, nFPRate, GetRandInt(std::numeric_limits<int>::max()), nFlags);

    std::set<CKeyID> setKeys;
    GetKeys(setKeys);
    for (const CKeyID& keyid : setKeys)
    {
        std::vector<unsigned char> vchPubKeyHash(keyid.begin(), keyid.end());
        pfilter->insert(vchPubKeyHash);
    }

    for (const std::pair<CTxDestination, std::string>& item : mapAddressBook)
    {
        const CTxDestination& dest = item.first;
        if (const CKeyID* keyid = boost::get<CKeyID>(&dest))
        {
            std::vector<unsigned char> vchPubKeyHash(keyid->begin(), keyid->end());
            pfilter->insert(vchPubKeyHash);
        }
        else if (const CScriptID* scriptid = boost::get<CScriptID>(&dest))
        {
            std::vector<unsigned char> vchScriptHash(scriptid->begin(), scriptid->end());
            pfilter->insert(vchScriptHash);
        }
    }

    for (const CStealthAddress& sxAddr : stealthAddresses)
    {
        if (sxAddr.scan_pubkey.size() >= 20)
        {
            uint160 hash = Hash160(sxAddr.scan_pubkey);
            std::vector<unsigned char> vchHash(hash.begin(), hash.end());
            pfilter->insert(vchHash);
        }
    }

    printf("SPV: Created bloom filter with %u elements, FP rate %.6f\n", nElements, nFPRate);
    return pfilter;
}

bool CWallet::ProcessMerkleBlock(const CMerkleBlock& merkleBlock, std::vector<uint256>& vMatch)
{
    CPartialMerkleTree txnCopy = merkleBlock.txn;

    uint256 merkleRoot = txnCopy.ExtractMatches(vMatch);

    if (merkleRoot != merkleBlock.header.hashMerkleRoot)
    {
        printf("SPV: Merkle root mismatch in block\n");
        return false;
    }

    if (fDebug)
        printf("SPV: Merkle block validated with %u matching transactions\n", (unsigned int)vMatch.size());

    return true;
}

void CWallet::RequestSPVTransactions(CNode* pnode, int nStartHeight)
{
    if (!pnode)
        return;

    LOCK(cs_main);

    CBloomFilter* pfilter = CreateSPVBloomFilter(0.0001, BLOOM_UPDATE_ALL);
    if (pfilter)
    {
        pnode->PushMessage("filterload", *pfilter);
        printf("SPV: Sent bloom filter to peer %s\n", pnode->addr.ToString().c_str());

        CBlockIndex* pindex = pindexGenesisBlock;
        if (nStartHeight > 0)
        {
            pindex = pindexBest;
            while (pindex && pindex->nHeight > nStartHeight)
                pindex = pindex->pprev;
        }

        if (pindex)
        {
            pnode->PushGetBlocks(pindex, uint256(0));
            printf("SPV: Requested filtered blocks from height %d\n", pindex->nHeight);
        }

        delete pfilter;
    }
}

// populate vCoins with vector of spendable COutputs
// coin availability is checked under LOCK2(cs_main, cs_wallet).
// Callers that use the result for spending (e.g. CreateTransaction) must also hold
// cs_wallet to prevent TOCTOU race between availability check and coin reservation.
void CWallet::AvailableCoins(vector<COutput>& vCoins, bool fOnlyConfirmed, const CCoinControl *coinControl) const
{
    vCoins.clear();

    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;

            if (!pcoin->IsFinal())
                continue;

            if (pcoin->isAbandoned())
                continue;

            if (fOnlyConfirmed && !pcoin->IsTrusted())
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            if(pcoin->IsCoinStake() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain();
            if (nDepth < 0)
                continue;

            for (unsigned int i = 0; i < pcoin->vout.size(); i++) {
                // ignore Innova Name TxOut
                if (pcoin->nVersion == NAMECOIN_TX_VERSION && hooks->IsNameScript(pcoin->vout[i].scriptPubKey))
                    continue;

                isminetype mine = IsMine(pcoin->vout[i]);
                if (!(pcoin->IsSpent(i)) && mine != MINE_NO &&
                    !IsLockedCoin((*it).first, i) && pcoin->vout[i].nValue >= nMinimumInputValue &&
                    (!coinControl || !coinControl->HasSelected() || coinControl->IsSelected((*it).first, i)))
                        vCoins.push_back(COutput(pcoin, i, nDepth, (mine & ISMINE_SPENDABLE) != ISMINE_NO));
            }

        }
    }
}

void CWallet::AvailableCoinsMN(vector<COutput>& vCoins, bool fOnlyConfirmed, bool fOnlyUnlocked, const CCoinControl *coinControl, AvailableCoinsType coin_type) const
{
    vCoins.clear();

    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;

            if (!pcoin->IsFinal())
                continue;

            if (fOnlyConfirmed && !pcoin->IsTrusted())
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            if(pcoin->IsCoinStake() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain();
            if (nDepth <= 0) // NOTE: coincontrol fix / ignore 0 confirm
                continue;

            for (unsigned int i = 0; i < pcoin->vout.size(); i++) {
                bool found = false;
                if(coin_type == ONLY_DENOMINATED) {
                    //should make this a vector

                    found = IsDenominatedAmount(pcoin->vout[i].nValue);
                } else if(coin_type == ONLY_NONDENOMINATED || coin_type == ONLY_NONDENOMINATED_NOTMN) {
                    found = true;
                    if (IsCollateralAmount(pcoin->vout[i].nValue)) continue; // do not use collateral amounts
                    found = !IsDenominatedAmount(pcoin->vout[i].nValue);
                    if(found && coin_type == ONLY_NONDENOMINATED_NOTMN) found = (pcoin->vout[i].nValue != GetMNCollateral()*COIN); // do not use MN funds 25,000 INN
                } else {
                    found = true;
                }
                if(!found) continue;

                if (fOnlyUnlocked)
                {
                    if (IsLockedCoin(pcoin->GetHash(),i))
                        continue;
                }

				        //isminetype mine = IsMine(pcoin->vout[i]);
		            bool mine = IsMine(pcoin->vout[i]);

                    if (!(pcoin->IsSpent(i)) && pcoin->vout[i].nValue > 0 &&
                    (!coinControl || !coinControl->HasSelected() || coinControl->IsSelected((*it).first, i)))
                        vCoins.push_back(COutput(pcoin, i, nDepth, mine));
            }
        }
    }
}

void CWallet::AvailableCoinsForStaking(vector<COutput>& vCoins, unsigned int nSpendTime) const
{
    vCoins.clear();

    {
        AssertLockHeld(cs_main);
        AssertLockHeld(cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;

            // Filtering by tx timestamp instead of block timestamp may give false positives but never false negatives
            if (pcoin->nTime + nStakeMinAge > nSpendTime)
                continue;

            if (pcoin->GetBlocksToMaturity() > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain();
            if (nDepth < 1)
                continue;

            for (unsigned int i = 0; i < pcoin->vout.size(); i++)
            {
                if (pcoin->nVersion == ANON_TXN_VERSION
                    && pcoin->vout[i].IsAnonOutput())
                    continue;
                if (!(pcoin->IsSpent(i)) && IsMine(pcoin->vout[i]) && pcoin->vout[i].nValue >= nMinimumInputValue
                        && !IsLockedCoin((*it).first, i) // ignore outputs that are locked for MNs
                        )
					          vCoins.push_back(COutput(pcoin, i, nDepth, true));
            };
        };
    }
}

static void ApproximateBestSubset(vector<pair<int64_t, pair<const CWalletTx*,unsigned int> > >vValue, int64_t nTotalLower, int64_t nTargetValue,
                                  vector<char>& vfBest, int64_t& nBest, int iterations = 1000)
{
    vector<char> vfIncluded;

    vfBest.assign(vValue.size(), true);
    nBest = nTotalLower;

    for (int nRep = 0; nRep < iterations && nBest != nTargetValue; nRep++)
    {
        vfIncluded.assign(vValue.size(), false);
        int64_t nTotal = 0;
        bool fReachedTarget = false;
        for (int nPass = 0; nPass < 2 && !fReachedTarget; nPass++)
        {
            for (unsigned int i = 0; i < vValue.size(); i++)
            {
                if (nPass == 0 ? (GetRandInt(2) == 0) : !vfIncluded[i])
                {
                    nTotal += vValue[i].first;
                    vfIncluded[i] = true;
                    if (nTotal >= nTargetValue)
                    {
                        fReachedTarget = true;
                        if (nTotal < nBest)
                        {
                            nBest = nTotal;
                            vfBest = vfIncluded;
                        }
                        nTotal -= vValue[i].first;
                        vfIncluded[i] = false;
                    }
                }
            }
        }
    }
}

// innova: total coins available for staking - WIP needs updating
int64_t CWallet::GetStakeAmount() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted() && pcoin->GetDepthInMainChain() > 0) //Just pulls GetBalance() currently
                nTotal += pcoin->GetAvailableCredit();
        }
    }

    return nTotal;
}

int64_t CWallet::GetStake() const
{
    int64_t nTotal = 0;
    LOCK2(cs_main, cs_wallet);
    for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
    {
        const CWalletTx* pcoin = &(*it).second;
        if (pcoin->IsCoinStake() && pcoin->GetBlocksToMaturity() > 0 && pcoin->GetDepthInMainChain() > 0)
            nTotal += pcoin->GetCredit(ISMINE_SPENDABLE);
    }
    return nTotal;
}

int64_t CWallet::GetNewMint() const
{
    int64_t nTotal = 0;
    LOCK2(cs_main, cs_wallet);
    for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
    {
        const CWalletTx* pcoin = &(*it).second;
        if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0 && pcoin->GetDepthInMainChain() > 0)
            nTotal += pcoin->GetCredit(ISMINE_SPENDABLE);
    }
    return nTotal;
}


struct LargerOrEqualThanThreshold
{
    int64_t threshold;
    LargerOrEqualThanThreshold(int64_t threshold) : threshold(threshold) {}
    bool operator()(pair<pair<int64_t,int64_t>,pair<const CWalletTx*,unsigned int> > const &v) const { return v.first.first >= threshold; }
};

bool CWallet::SelectCoinsMinConfByCoinAge(int64_t nTargetValue, unsigned int nSpendTime, int nConfMine, int nConfTheirs, std::vector<COutput> vCoins, set<pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const
{
    setCoinsRet.clear();
    nValueRet = 0;

    vector<pair<COutput, uint64_t> > mCoins;
    BOOST_FOREACH(const COutput& out, vCoins)
    {
        mCoins.push_back(std::make_pair(out, CoinWeightCost(out)));
    }

    // List of values less than target
    pair<pair<int64_t,int64_t>, pair<const CWalletTx*,unsigned int> > coinLowestLarger;
    coinLowestLarger.first.second = std::numeric_limits<int64_t>::max();
    coinLowestLarger.second.first = NULL;
    vector<pair<pair<int64_t,int64_t>,pair<const CWalletTx*,unsigned int> > > vValue;
    int64_t nTotalLower = 0;
    boost::sort(mCoins, boost::bind(&std::pair<COutput, uint64_t>::second, _1) < boost::bind(&std::pair<COutput, uint64_t>::second, _2));

    BOOST_FOREACH(const PAIRTYPE(COutput, uint64_t)& output, mCoins)
    {
        const CWalletTx *pcoin = output.first.tx;

        if (output.first.nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? nConfMine : nConfTheirs))
            continue;

        int i = output.first.i;

        // Follow the timestamp rules
        if (pcoin->nTime > nSpendTime)
            continue;

        int64_t n = pcoin->vout[i].nValue;

        // ignore Innova Name TxOut
        if (pcoin->nVersion == NAMECOIN_TX_VERSION && hooks->IsNameScript(pcoin->vout[i].scriptPubKey))
            continue;

        pair<pair<int64_t,int64_t>,pair<const CWalletTx*,unsigned int> > coin = make_pair(make_pair(n,output.second),make_pair(pcoin, i));

        if (n < nTargetValue + CENT)
        {
            vValue.push_back(coin);
            nTotalLower += n;
        }
        else if (output.second < (uint64_t)coinLowestLarger.first.second)
        {
            coinLowestLarger = coin;
        }
    }

    if (nTotalLower < nTargetValue)
    {
        if (coinLowestLarger.second.first == NULL)
            return false;
        setCoinsRet.insert(coinLowestLarger.second);
        nValueRet += coinLowestLarger.first.first;
        return true;
    }

    // Calculate dynamic programming matrix
    if (vValue.empty())
        return false;  // Safety check - prevent crash on empty vValue
    int64_t nTotalValue = vValue[0].first.first;
    int64_t nGCD = vValue[0].first.first;
    for (unsigned int i = 1; i < vValue.size(); ++i)
    {
        nGCD = gcd(vValue[i].first.first, nGCD);
        nTotalValue += vValue[i].first.first;
    }
    nGCD = gcd(nTargetValue, nGCD);
    int64_t denom = nGCD;
    const int64_t k = 25;
    int64_t nExcess = nTotalValue - nTargetValue;
    int64_t approx;
    if (nExcess > 0 && (int64_t)vValue.size() <= std::numeric_limits<int64_t>::max() / nExcess)
        approx = int64_t(vValue.size() * nExcess) / k;
    else
        approx = std::numeric_limits<int64_t>::max();
    if (approx > nGCD)
    {
        denom = approx; // apply approximation
    }
    if (fDebug) cerr << "nGCD " << nGCD << " denom " << denom << " k " << k << endl;

    if (nTotalValue == nTargetValue)
    {
        for (unsigned int i = 0; i < vValue.size(); ++i)
        {
            setCoinsRet.insert(vValue[i].second);
        }
        nValueRet = nTotalValue;
        return true;
    }

    size_t nBeginBundles = vValue.size();
    size_t nTotalCoinValues = vValue.size();
    size_t nBeginCoinValues = 0;
    int64_t costsum = 0;
    vector<vector<pair<pair<int64_t,int64_t>,pair<const CWalletTx*,unsigned int> > >::iterator> vZeroValueBundles;
    if (denom != nGCD)
    {
        // All coin outputs that with zero value will always be added by the dynamic programming routine
        // So we collect them into bundles of value denom
        vector<pair<pair<int64_t,int64_t>,pair<const CWalletTx*,unsigned int> > >::iterator itZeroValue = std::stable_partition(vValue.begin(), vValue.end(), LargerOrEqualThanThreshold(denom));
        vZeroValueBundles.push_back(itZeroValue);
        pair<int64_t, int64_t> pBundle = make_pair(0, 0);
        nBeginBundles = itZeroValue - vValue.begin();
        nTotalCoinValues = nBeginBundles;
        while (itZeroValue != vValue.end())
        {
            pBundle.first += itZeroValue->first.first;
            pBundle.second += itZeroValue->first.second;
            itZeroValue++;
            if (pBundle.first >= denom)
            {
                vZeroValueBundles.push_back(itZeroValue);
                vValue[nTotalCoinValues].first = pBundle;
                pBundle = make_pair(0, 0);
                nTotalCoinValues++;
            }
        }
        // We need to recalculate the total coin value due to truncation of integer division
        nTotalValue = 0;
        for (unsigned int i = 0; i < nTotalCoinValues; ++i)
        {
            nTotalValue += vValue[i].first.first / denom;
        }
        // Check if dynamic programming is still applicable with the approximation
        if (nTargetValue/denom >= nTotalValue)
        {
            // We lose too much coin value through the approximation, i.e. the residual of the previous recalculation is too large
            // Since the partitioning of the previously sorted list is stable, we can just pick the first coin outputs in the list until we have a valid target value
            for (; nBeginCoinValues < nTotalCoinValues && (nTargetValue - nValueRet)/denom >= nTotalValue; ++nBeginCoinValues)
            {
                if (nBeginCoinValues >= nBeginBundles)
                {
                    if (fDebug) cerr << "prepick bundle item " << FormatMoney(vValue[nBeginCoinValues].first.first) << " normalized " << vValue[nBeginCoinValues].first.first / denom << " cost " << vValue[nBeginCoinValues].first.second << endl;
                    const size_t nBundle = nBeginCoinValues - nBeginBundles;
                    if (nBundle + 1 < vZeroValueBundles.size()) {
                        for (vector<pair<pair<int64_t,int64_t>,pair<const CWalletTx*,unsigned int> > >::iterator it = vZeroValueBundles[nBundle]; it != vZeroValueBundles[nBundle + 1]; ++it)
                        {
                            setCoinsRet.insert(it->second);
                        }
                    }
                }
                else
                {
                    if (fDebug) cerr << "prepicking " << FormatMoney(vValue[nBeginCoinValues].first.first) << " normalized " << vValue[nBeginCoinValues].first.first / denom << " cost " << vValue[nBeginCoinValues].first.second << endl;
                    setCoinsRet.insert(vValue[nBeginCoinValues].second);
                }
                nTotalValue -= vValue[nBeginCoinValues].first.first / denom;
                nValueRet += vValue[nBeginCoinValues].first.first;
                costsum += vValue[nBeginCoinValues].first.second;
            }
            if (nValueRet >= nTargetValue)
            {
                    if (fDebug) cerr << "Done without dynprog: " << "requested " << FormatMoney(nTargetValue) << "\tnormalized " << nTargetValue/denom + (nTargetValue % denom != 0 ? 1 : 0) << "\tgot " << FormatMoney(nValueRet) << "\tcost " << costsum << endl;
                    return true;
            }
        }
    }
    else
    {
        nTotalValue /= denom;
    }

    uint64_t nAppend = 1;
    if ((nTargetValue - nValueRet) % denom != 0)
    {
        // We need to decrease the capacity because of integer truncation
        nAppend--;
    }

    // The capacity (number of columns) corresponds to the amount of coin value we are allowed to discard
    size_t nMatrixRows = (nTotalCoinValues - nBeginCoinValues) + 1;
    int64_t nColCalc = (nTotalValue - (nTargetValue - nValueRet)/denom) + nAppend;
    size_t nMatrixCols = nColCalc > 0 ? (size_t)nColCalc : 1;

    const size_t nMaxMatrixSize = 5000000;
    if (nMatrixRows * nMatrixCols > nMaxMatrixSize || nMatrixRows == 0 || nMatrixCols == 0) {
        if (fDebug) cerr << "SelectCoinsMinConfByCost: matrix too large or invalid (" << nMatrixRows << "x" << nMatrixCols << "), falling back" << endl;
        return false;
    }

    boost::numeric::ublas::matrix<uint64_t> M(nMatrixRows, nMatrixCols, std::numeric_limits<int64_t>::max());
    boost::numeric::ublas::matrix<unsigned int> B(nMatrixRows, nMatrixCols);
    for (unsigned int j = 0; j < M.size2(); ++j)
    {
        M(0,j) = 0;
    }
    for (unsigned int i = 1; i < M.size1(); ++i)
    {
        uint64_t nWeight = vValue[nBeginCoinValues + i - 1].first.first / denom;
        uint64_t nValue = vValue[nBeginCoinValues + i - 1].first.second;
        //cerr << "Weight " << nWeight << " Value " << nValue << endl;
        for (unsigned int j = 0; j < M.size2(); ++j)
        {
            B(i, j) = j;
            if (nWeight <= j)
            {
                uint64_t nStep = M(i - 1, j - nWeight) + nValue;
                if (M(i - 1, j) >= nStep)
                {
                    M(i, j) = M(i - 1, j);
                }
                else
                {
                    M(i, j) = nStep;
                    B(i, j) = j - nWeight;
                }
            }
            else
            {
                M(i, j) = M(i - 1, j);
            }
        }
    }
    // Trace back optimal solution
    int64_t nPrev = M.size2() - 1;
    for (unsigned int i = M.size1() - 1; i > 0; --i)
    {
        //cerr << i - 1 << " " << vValue[i - 1].second.second << " " << vValue[i - 1].first.first << " " << vValue[i - 1].first.second << " " << nTargetValue << " " << nPrev << " " << (nPrev == B(i, nPrev) ? "XXXXXXXXXXXXXXX" : "") << endl;
        if (nPrev == B(i, nPrev))
        {
            const size_t nValue = nBeginCoinValues + i - 1;
            // Check if this is a bundle
            if (nValue >= nBeginBundles)
            {
                if (fDebug) cerr << "pick bundle item " << FormatMoney(vValue[nValue].first.first) << " normalized " << vValue[nValue].first.first / denom << " cost " << vValue[nValue].first.second << endl;
                const size_t nBundle = nValue - nBeginBundles;
                if (nBundle + 1 < vZeroValueBundles.size()) {
                    for (vector<pair<pair<int64_t,int64_t>,pair<const CWalletTx*,unsigned int> > >::iterator it = vZeroValueBundles[nBundle]; it != vZeroValueBundles[nBundle + 1]; ++it)
                    {
                        setCoinsRet.insert(it->second);
                    }
                }
            }
            else
            {
                if (fDebug) cerr << "pick " << nValue << " value " << FormatMoney(vValue[nValue].first.first) << " normalized " << vValue[nValue].first.first / denom << " cost " << vValue[nValue].first.second << endl;
                setCoinsRet.insert(vValue[nValue].second);
            }
            nValueRet += vValue[nValue].first.first;
            costsum += vValue[nValue].first.second;
        }
        nPrev = B(i, nPrev);
    }
    if (nValueRet < nTargetValue && !vZeroValueBundles.empty())
    {
        // If we get here it means that there are either not sufficient funds to pay the transaction or that there are small coin outputs left that couldn't be bundled
        // We try to fulfill the request by adding these small coin outputs
        for (vector<pair<pair<int64_t,int64_t>,pair<const CWalletTx*,unsigned int> > >::iterator it = vZeroValueBundles.back(); it != vValue.end() && nValueRet < nTargetValue; ++it)
        {
             setCoinsRet.insert(it->second);
             nValueRet += it->first.first;
        }
    }
    if (fDebug) cerr << "requested " << FormatMoney(nTargetValue) << "\tnormalized " << nTargetValue/denom + (nTargetValue % denom != 0 ? 1 : 0) << "\tgot " << FormatMoney(nValueRet) << "\tcost " << costsum << endl;
    if (fDebug) cerr << "M " << M.size1() << "x" << M.size2() << "; vValue.size() = " << vValue.size() << endl;
    return true;
}

// TODO: find appropriate place for this sort function
// move denoms down
bool less_then_denom (const COutput& out1, const COutput& out2)
{
    const CWalletTx *pcoin1 = out1.tx;
    const CWalletTx *pcoin2 = out2.tx;

    bool found1 = false;
    bool found2 = false;
    BOOST_FOREACH(int64_t d, colLateralDenominations) // loop through predefined denoms
    {
        if(pcoin1->vout[out1.i].nValue == d) found1 = true;
        if(pcoin2->vout[out2.i].nValue == d) found2 = true;
    }
    return (!found1 && found2);
}

static bool CmpDepth(const CWalletTx* a, const CWalletTx* b) { return a->nTime > b->nTime; }

bool CWallet::SelectCoinsMinConf(int64_t nTargetValue, unsigned int nSpendTime, int nConfMine, int nConfTheirs, vector<COutput> vCoins, set<pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const
{
    setCoinsRet.clear();
    nValueRet = 0;

    // List of values less than target
    pair<int64_t, pair<const CWalletTx*,unsigned int> > coinLowestLarger;
    coinLowestLarger.first = std::numeric_limits<int64_t>::max();
    coinLowestLarger.second.first = NULL;
    vector<pair<int64_t, pair<const CWalletTx*,unsigned int> > > vValue;
    int64_t nTotalLower = 0;

    RandomShuffle(vCoins.begin(), vCoins.end());

    // move denoms down on the list
    sort(vCoins.begin(), vCoins.end(), less_then_denom);

    // try to find nondenom first to prevent unneeded spending of mixed coins
    for (unsigned int tryDenom = 0; tryDenom < 2; tryDenom++)
    {
        if (fDebug) printf("[selectcoins] tryDenom: %d\n", tryDenom);
        vValue.clear();
        nTotalLower = 0;

    BOOST_FOREACH(const COutput &output, vCoins)
    {
        if (!output.fSpendable)
            continue;

        const CWalletTx *pcoin = output.tx;

        if (output.nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? nConfMine : nConfTheirs))
            continue;

        int i = output.i;

        // Follow the timestamp rules
        if (pcoin->nTime > nSpendTime)
            continue;

        int64_t n = pcoin->vout[i].nValue;

        // ignore Innova Name TxOut
        if (pcoin->nVersion == NAMECOIN_TX_VERSION && hooks->IsNameScript(pcoin->vout[i].scriptPubKey))
            continue;

        if (tryDenom == 0 && IsDenominatedAmount(n)) continue; // we don't want denom values on first run

        pair<int64_t,pair<const CWalletTx*,unsigned int> > coin = make_pair(n,make_pair(pcoin, i));

        if (n == nTargetValue)
        {
            setCoinsRet.insert(coin.second);
            nValueRet += coin.first;
            return true;
        }
        else if (n < nTargetValue + CENT)
        {
            vValue.push_back(coin);
            nTotalLower += n;
        }
        else if (n < coinLowestLarger.first)
        {
            coinLowestLarger = coin;
        }
    }

    if (nTotalLower == nTargetValue)
    {
        for (unsigned int i = 0; i < vValue.size(); ++i)
        {
            setCoinsRet.insert(vValue[i].second);
            nValueRet += vValue[i].first;
        }
        return true;
    }

    if (nTotalLower < nTargetValue)
    {
        if (coinLowestLarger.second.first == NULL)
            return false;
        setCoinsRet.insert(coinLowestLarger.second);
        nValueRet += coinLowestLarger.first;
        return true;
    }

    // Solve subset sum by stochastic approximation
    sort(vValue.rbegin(), vValue.rend(), CompareValueOnly());
    vector<char> vfBest;
    int64_t nBest;

    ApproximateBestSubset(vValue, nTotalLower, nTargetValue, vfBest, nBest, 1000);
    if (nBest != nTargetValue && nTotalLower >= nTargetValue + CENT)
        ApproximateBestSubset(vValue, nTotalLower, nTargetValue + CENT, vfBest, nBest, 1000);

    // If we have a bigger coin and (either the stochastic approximation didn't find a good solution,
    //                                   or the next bigger coin is closer), return the bigger coin
    if (coinLowestLarger.second.first &&
        ((nBest != nTargetValue && nBest < nTargetValue + CENT) || coinLowestLarger.first <= nBest))
    {
        setCoinsRet.insert(coinLowestLarger.second);
        nValueRet += coinLowestLarger.first;
    }
    else {
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
            {
                setCoinsRet.insert(vValue[i].second);
                nValueRet += vValue[i].first;
            }

        printf("[selectcoins] SelectCoins() best subset: ");
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
                printf("%s ", FormatMoney(vValue[i].first).c_str());
        printf("[selectcoins] total %s\n", FormatMoney(nBest).c_str());
    }

    return true;
    }
    return false;
}

bool CWallet::SelectCoins(int64_t nTargetValue, unsigned int nSpendTime, set<pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, const CCoinControl* coinControl) const
{
    vector<COutput> vCoins;
    AvailableCoins(vCoins, true, coinControl);

    // coin control -> return all selected outputs (we want all selected to go into the transaction for sure)
    if (coinControl && coinControl->HasSelected())
    {
        BOOST_FOREACH(const COutput& out, vCoins)
        {
            nValueRet += out.tx->vout[out.i].nValue;
            setCoinsRet.insert(make_pair(out.tx, out.i));
        }
        return (nValueRet >= nTargetValue);
    }

    return (SelectCoinsMinConf(nTargetValue, nSpendTime, 1, 10, vCoins, setCoinsRet, nValueRet) ||
            SelectCoinsMinConf(nTargetValue, nSpendTime, 1, 1, vCoins, setCoinsRet, nValueRet) ||
            SelectCoinsMinConf(nTargetValue, nSpendTime, 0, 1, vCoins, setCoinsRet, nValueRet));
}

bool CWallet::SelectCoins2(int64_t nTargetValue, unsigned int nSpendTime, set<pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, const CCoinControl* coinControl) const
{
    vector<COutput> vCoins;
    AvailableCoins(vCoins, true, coinControl);

    // coin control -> return all selected outputs (we want all selected to go into the transaction for sure)
    if (coinControl && coinControl->HasSelected())
    {
        BOOST_FOREACH(const COutput& out, vCoins)
        {
            nValueRet += out.tx->vout[out.i].nValue;
            setCoinsRet.insert(make_pair(out.tx, out.i));
        }
        return (nValueRet >= nTargetValue);
    }

    return (SelectCoinsMinConf(nTargetValue, nSpendTime, 1, 10, vCoins, setCoinsRet, nValueRet) ||
            SelectCoinsMinConf(nTargetValue, nSpendTime, 1, 1, vCoins, setCoinsRet, nValueRet) ||
            SelectCoinsMinConf(nTargetValue, nSpendTime, 0, 1, vCoins, setCoinsRet, nValueRet));
}

// Select some coins without random shuffle or best subset approximation
bool CWallet::SelectCoinsForStaking(int64_t nTargetValue, unsigned int nSpendTime, set<pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const
{
    LOCK2(cs_main, cs_wallet);

    vector<COutput> vCoins;
    AvailableCoinsForStaking(vCoins, nSpendTime);

    setCoinsRet.clear();
    nValueRet = 0;

    BOOST_FOREACH(COutput output, vCoins)
    {
        const CWalletTx *pcoin = output.tx;
        int i = output.i;

        // Stop if we've chosen enough inputs
        if (nValueRet >= nTargetValue)
            break;

        int64_t n = pcoin->vout[i].nValue;

        pair<int64_t,pair<const CWalletTx*,unsigned int> > coin = make_pair(n,make_pair(pcoin, i));

        if (n >= nTargetValue)
        {
            // If input value is greater or equal to target then simply insert
            //    it into the current subset and exit
            setCoinsRet.insert(coin.second);
            nValueRet += coin.first;
            break;
        }
        else if (n < nTargetValue + CENT)
        {
            setCoinsRet.insert(coin.second);
            nValueRet += coin.first;
        }
    }

    return true;
}

struct CompareByPriority
{
    bool operator()(const COutput& t1,
                    const COutput& t2) const
    {
        return t1.Priority() > t2.Priority();
    }
};

bool CWallet::SelectCoinsCollateral(std::vector<CTxIn>& setCoinsRet, int64_t& nValueRet) const
{
    vector<COutput> vCoins;

    //printf(" selecting coins for collateral\n");
    AvailableCoins(vCoins);

    //printf("found coins %d\n", (int)vCoins.size());

    set<pair<const CWalletTx*,unsigned int> > setCoinsRet2;

    BOOST_FOREACH(const COutput& out, vCoins)
    {
        // collateral inputs will always be a multiple of COLLATERALN_COLLATERAL, up to five
        if(IsCollateralAmount(out.tx->vout[out.i].nValue))
        {
            CTxIn vin = CTxIn(out.tx->GetHash(),out.i);

            vin.prevPubKey = out.tx->vout[out.i].scriptPubKey; // the inputs PubKey
            nValueRet += out.tx->vout[out.i].nValue;
            setCoinsRet.push_back(vin);
            setCoinsRet2.insert(make_pair(out.tx, out.i));
            return true;
        }
    }

    return false;
}

int CWallet::CountInputsWithAmount(int64_t nInputAmount)
{
    int64_t nTotal = 0;
    {
        LOCK(cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted()){
                int nDepth = pcoin->GetDepthInMainChain();

                for (unsigned int i = 0; i < pcoin->vout.size(); i++) {
					//isminetype mine = IsMine(pcoin->vout[i]);
		    bool mine = IsMine(pcoin->vout[i]);
                    //COutput out = COutput(pcoin, i, nDepth, (mine & ISMINE_SPENDABLE) != ISMINE_NO);
		    COutput out = COutput(pcoin, i, nDepth, mine);
                    CTxIn vin = CTxIn(out.tx->GetHash(), out.i);

                    if(out.tx->vout[out.i].nValue != nInputAmount) continue;
                    if(!IsDenominatedAmount(pcoin->vout[i].nValue)) continue;
                    //if(IsSpent(out.tx->GetHash(), i) || !IsMine(pcoin->vout[i]) || !IsDenominated(vin)) continue;
		    if(pcoin->IsSpent(i) || !IsMine(pcoin->vout[i]) || !IsDenominated(vin)) continue;

                    nTotal++;
                }
            }
        }
    }

    return nTotal;
}

bool CWallet::HasCollateralInputs() const
{
    vector<COutput> vCoins;
    AvailableCoins(vCoins);

    int nFound = 0;
    BOOST_FOREACH(const COutput& out, vCoins)
        if(IsCollateralAmount(out.tx->vout[out.i].nValue)) nFound++;

    return nFound > 1; // should have more than one just in case
}

bool CWallet::IsCollateralAmount(int64_t nInputAmount) const
{
	return nInputAmount != 0 && nInputAmount % COLLATERALN_COLLATERAL == 0 && nInputAmount < COLLATERALN_COLLATERAL * 5 && nInputAmount > COLLATERALN_COLLATERAL;
}

bool CWallet::CreateCollateralTransaction(CTransaction& txCollateral, std::string strReason)
{
    /*
        To doublespend a collateral transaction, it will require a fee higher than this. So there's
        still a significant cost.
    */
    int64_t nFeeRet = 0.01*COIN;

    txCollateral.vin.clear();
    txCollateral.vout.clear();

    CReserveKey reservekey(this);
    int64_t nValueIn2 = 0;
    std::vector<CTxIn> vCoinsCollateral;

    if (!SelectCoinsCollateral(vCoinsCollateral, nValueIn2))
    {
        strReason = "Error: CollateralN requires a collateral transaction and could not locate an acceptable input!";
        return false;
    }

    // make our change address
    CScript scriptChange;
    CPubKey vchPubKey;

    if (!reservekey.GetReservedKey(vchPubKey))
    {
        strReason = "Error: Failed to get reserved key from keypool";
        return false;
    }
    scriptChange =GetScriptForDestination(vchPubKey.GetID());
    reservekey.KeepKey();

    BOOST_FOREACH(CTxIn v, vCoinsCollateral)
        txCollateral.vin.push_back(v);

    if(nValueIn2 - COLLATERALN_COLLATERAL - nFeeRet > 0) {
        //pay collateral charge in fees
        CTxOut vout3 = CTxOut(nValueIn2 - COLLATERALN_COLLATERAL, scriptChange);
        txCollateral.vout.push_back(vout3);
    }

    int vinNumber = 0;
    BOOST_FOREACH(CTxIn v, txCollateral.vin) {
        if(!SignSignature(*this, v.prevPubKey, txCollateral, vinNumber, int(SIGHASH_ALL|SIGHASH_ANYONECANPAY))) {
            BOOST_FOREACH(CTxIn v, vCoinsCollateral)
                UnlockCoin(v.prevout);

            strReason = "CCollaTeralPool::Sign - Unable to sign collateral transaction! \n";
            return false;
        }
        vinNumber++;
    }

    return true;
}

bool CWallet::ConvertList(std::vector<CTxIn> vCoins, std::vector<int64_t>& vecAmounts)
{
    BOOST_FOREACH(CTxIn i, vCoins){
        if (mapWallet.count(i.prevout.hash))
        {
            CWalletTx& wtx = mapWallet[i.prevout.hash];
            if(i.prevout.n < wtx.vout.size()){
                vecAmounts.push_back(wtx.vout[i.prevout.n].nValue);
            }
        } else {
            printf("ConvertList -- Couldn't find transaction\n");
        }
    }
    return true;
}

bool SumSendAmounts(const vector<pair<CScript, int64_t> >& vecSend, int64_t& nTotalOut)
{
    int64_t nTotal = 0;
    for (const pair<CScript, int64_t>& s : vecSend)
    {
        if (!MoneyRange(s.second) || !MoneyRange(nTotal + s.second))
            return false;
        nTotal += s.second;
    }
    nTotalOut = nTotal;
    return true;
}

// Key IDs a script pays, each in compressed and uncompressed form.
static void ScriptKeyIDs(const CKeyStore* keystore, const CScript& script, set<CKeyID>& ids)
{
    txnouttype type;
    vector<vector<unsigned char> > vSol;
    if (!Solver(script, type, vSol))
        return;
    CPubKey pub;
    if (type == TX_PUBKEY)
        pub = CPubKey(vSol[0]);
    else if (type == TX_PUBKEYHASH)
    {
        CKeyID id = CKeyID(uint160(vSol[0]));
        ids.insert(id);
        if (!keystore || !keystore->GetPubKey(id, pub))
            return;
    }
    else
        return;
    if (!pub.IsValid())
        return;
    ids.insert(pub.GetID());
    vector<unsigned char> v(pub.begin(), pub.end());
    if (pub.IsCompressed())
    {
        CPubKey full(v);
        if (full.Decompress())
            ids.insert(full.GetID());
    }
    else if (v.size() == 65)
    {
        vector<unsigned char> c(v.begin(), v.begin() + 33);
        c[0] = 0x02 | (v[64] & 1);
        ids.insert(CPubKey(c).GetID());
    }
}

// True when the script pays, in any form, a key that one of the spent inputs pays.
bool ScriptMatchesAnyInput(const CKeyStore* keystore, const CScript& script, const set<pair<const CWalletTx*,unsigned int> >& setCoins)
{
    set<CKeyID> idsChange;
    ScriptKeyIDs(keystore, script, idsChange);
    BOOST_FOREACH(const PAIRTYPE(const CWalletTx*,unsigned int)& coin, setCoins)
    {
        const CScript& scriptIn = coin.first->vout[coin.second].scriptPubKey;
        if (scriptIn == script)
            return true;
        set<CKeyID> idsIn;
        ScriptKeyIDs(keystore, scriptIn, idsIn);
        BOOST_FOREACH(const CKeyID& id, idsIn)
            if (idsChange.count(id))
                return true;
    }
    return false;
}

bool CWallet::CreateTransaction(const vector<pair<CScript, int64_t> >& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, int64_t& nFeeRet, int32_t& nChangePos, const CCoinControl* coinControl, const CScript* scriptChangeOverride, std::string* strFailReason)
{
    int64_t nValue = 0;
    if (vecSend.empty() || !SumSendAmounts(vecSend, nValue))
    {
        if (strFailReason) *strFailReason = _("Transaction amounts must be positive");
        return false;
    }
    if (coinControl && coinControl->fSplitBlock && !IsValidSplitBlockCount(coinControl->nSplitBlock))
    {
        if (strFailReason) *strFailReason = _("Invalid UTXO split count");
        return false;
    }

    wtxNew.BindWallet(this);

    {
        LOCK2(cs_main, cs_wallet);
        // txdb must be opened before the mapWallet lock
        CTxDB txdb("r");
        {
            nFeeRet = nTransactionFee;
            while (true)
            {
                wtxNew.vin.clear();
                wtxNew.vout.clear();
                wtxNew.fFromMe = true;

                for (std::vector<COutPoint>::iterator it = wtxNew.vReservedCoins.begin();
                     it != wtxNew.vReservedCoins.end(); ++it)
                {
                    UnlockCoin(*it);
                }
                wtxNew.vReservedCoins.clear();

                int64_t nTotalValue = nValue + nFeeRet;
                double dPriority = 0;

                // vouts to the payees with UTXO splitter - I n n o v a
                if(coinControl && !coinControl->fSplitBlock)
                {
                    BOOST_FOREACH (const PAIRTYPE(CScript, int64_t)& s, vecSend)
                    {
                        wtxNew.vout.push_back(CTxOut(s.second, s.first));
                    }
                }
                else //UTXO Splitter Transaction
                {
                    int nSplitBlock;
                    if(coinControl)
                        nSplitBlock = coinControl->nSplitBlock;
                    else
                        nSplitBlock = 1;

                    BOOST_FOREACH (const PAIRTYPE(CScript, int64_t)& s, vecSend)
                    {
                        for(int i = 0; i < nSplitBlock; i++)
                        {
                            if(i == nSplitBlock - 1)
                            {
                                uint64_t nRemainder = s.second % nSplitBlock;
                                wtxNew.vout.push_back(CTxOut((s.second / nSplitBlock) + nRemainder, s.first));
                            }
                            else
                                wtxNew.vout.push_back(CTxOut(s.second / nSplitBlock, s.first));
                        }
                    }
                }

                // Choose coins to use
                set<pair<const CWalletTx*,unsigned int> > setCoins;
                int64_t nValueIn = 0;
                if (!SelectCoins(nTotalValue, wtxNew.nTime, setCoins, nValueIn, coinControl))
                {
                    if (strFailReason) *strFailReason = _("Insufficient funds: some inputs may be immature or locked");
                    return false;
                }

                BOOST_FOREACH(PAIRTYPE(const CWalletTx*, unsigned int) pcoin, setCoins)
                {
                    COutPoint outpt(pcoin.first->GetHash(), pcoin.second);
                    LockCoin(outpt);
                    wtxNew.vReservedCoins.push_back(outpt);
                }

                BOOST_FOREACH(PAIRTYPE(const CWalletTx*, unsigned int) pcoin, setCoins)
                {
                    //Fix priority calculation in CreateTransaction
                    //Make this projection of priority in 1 block match the
                    //calculation in the low priority reject code.
                    int64_t nCredit = pcoin.first->vout[pcoin.second].nValue;
                    //But mempool inputs might still be in the mempool, so their age stays 0
                    int age = pcoin.first->GetDepthInMainChain();
                    if (age != 0)
                        age += 1;
                    //dPriority += (double)nCredit * pcoin.first->GetDepthInMainChain();
                    dPriority += (double)nCredit * age;
                }

                if (nValueIn < nValue + nFeeRet)
                {
                    if (strFailReason) *strFailReason = _("Insufficient funds to cover the amount and fee");
                    return false;
                }
                int64_t nChange = nValueIn - nValue - nFeeRet;
                // if sub-cent change is required, the fee must be raised to at least MIN_TX_FEE
                // or until nChange becomes zero
                // NOTE: this depends on the exact behaviour of GetMinFee
                if (nFeeRet < MIN_TX_FEE && nChange > 0 && nChange < CENT)
                {
                    int64_t nMoveToFee = min(nChange, MIN_TX_FEE - nFeeRet);
                    nChange -= nMoveToFee;
                    nFeeRet += nMoveToFee;
                }

                if (nChange > 0)
                {
                    CScript scriptChange;

                    if (scriptChangeOverride && !scriptChangeOverride->empty())
                        scriptChange = *scriptChangeOverride;
                    // coin control: send change to custom address
                    else if (coinControl && !boost::get<CNoDestination>(&coinControl->destChange))
                    {
                        if (ScriptMatchesAnyInput(this, GetScriptForDestination(coinControl->destChange), setCoins))
                        {
                            if (strFailReason) *strFailReason = _("Change address must not be the address of a spent input");
                            return false;
                        }
                        scriptChange.SetDestination(coinControl->destChange);
                    }

                    // no coin control: send change to newly generated address
                    else
                    {
                        // Note: We use a new key here to keep it from being obvious which side is the change.
                        //  The drawback is that by not reusing a previous key, the change may be lost if a
                        //  backup is restored, if the backup doesn't have the new private key for the change.
                        //  If we reused the old key, it would be possible to add code to look for and
                        //  rediscover unknown transactions that were written with keys of ours to recover
                        //  post-backup change.

                        // Reserve a new key pair from key pool
                        CPubKey vchPubKey;
                    
                        if (!reservekey.GetReservedKey(vchPubKey))
                        {
                            if (strFailReason) *strFailReason = _("Keypool ran out, please unlock the wallet or call keypoolrefill");
                            return false;
                        }

                        scriptChange.SetDestination(vchPubKey.GetID());
                    }

                    if (wtxNew.vout.empty())
                    {
                        if (strFailReason) *strFailReason = _("Transaction has no outputs");
                        return false;
                    }

                    // Insert change txn at random position:
                    vector<CTxOut>::iterator position = wtxNew.vout.begin()+GetRandInt(wtxNew.vout.size() + 1);

                    // -- don't put change output between value and narration outputs
                    if (position > wtxNew.vout.begin() && position < wtxNew.vout.end())
                    {
                        while (position > wtxNew.vout.begin())
                        {
                            if (position->nValue != 0)
                                break;
                            position--;
                        };
                    };
                    wtxNew.vout.insert(position, CTxOut(nChange, scriptChange));
                    nChangePos = std::distance(wtxNew.vout.begin(), position);
                }
                else
                    reservekey.ReturnKey();

                // Fill vin
                BOOST_FOREACH(const PAIRTYPE(const CWalletTx*,unsigned int)& coin, setCoins)
                    wtxNew.vin.push_back(CTxIn(coin.first->GetHash(),coin.second));

                // Sign
                int nIn = 0;
                BOOST_FOREACH(const PAIRTYPE(const CWalletTx*,unsigned int)& coin, setCoins)
                    if (!SignSignature(*this, *coin.first, wtxNew, nIn++))
                    {
                        if (strFailReason) *strFailReason = _("Signing transaction failed");
                        return false;
                    }

                // Limit size
                unsigned int nBytes = ::GetSerializeSize(*(CTransaction*)&wtxNew, SER_NETWORK, PROTOCOL_VERSION);
                if (nBytes >= MAX_BLOCK_SIZE_GEN/5)
                {
                    if (strFailReason) *strFailReason = _("Transaction too large: too many small inputs, use coin control or consolidate");
                    return false;
                }
                dPriority /= nBytes;

                // Check that enough fee is included
                int64_t nPayFee = nTransactionFee * (1 + (int64_t)nBytes / 1000);
                int64_t nMinFee = wtxNew.GetMinFee(1, GMF_SEND, nBytes);

                if (nFeeRet < max(nPayFee, nMinFee))
                {
                    nFeeRet = max(nPayFee, nMinFee);
                    continue;
                }

                // Fill vtxPrev by copying from previous transactions vtxPrev
                wtxNew.AddSupportingTransactions(txdb);
                wtxNew.fTimeReceivedIsTxTime = true;

                break;
            }
        }
    }
    return true;
}


bool CWallet::CreateTransaction(CScript scriptPubKey, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, CReserveKey& reservekey, int64_t& nFeeRet, const CCoinControl* coinControl, const CScript* scriptChangeOverride)
{
    vector< pair<CScript, int64_t> > vecSend;
    vecSend.push_back(make_pair(scriptPubKey, nValue));

    if (sNarr.length() > 0)
    {
        std::vector<uint8_t> vNarr(sNarr.c_str(), sNarr.c_str() + sNarr.length());
        std::vector<uint8_t> vNDesc;

        vNDesc.resize(2);
        vNDesc[0] = 'n';
        vNDesc[1] = 'p';

        CScript scriptN = CScript() << OP_RETURN << vNDesc << OP_RETURN << vNarr;

        vecSend.push_back(make_pair(scriptN, 0));
    }

    // -- CreateTransaction won't place change between value and narr output.
    //    narration output will be for preceding output

    int nChangePos;

    //bool rv = CreateTransaction(vecSend, wtxNew, reservekey, nFeeRet, nChangePos, strFailReason, coinControl);
    bool rv = CreateTransaction(vecSend, wtxNew, reservekey, nFeeRet, nChangePos, coinControl, scriptChangeOverride);

    // -- narration will be added to mapValue later in FindStealthTransactions From CommitTransaction
    return rv;
}

bool CWallet::CreateTransactionInner(const vector<pair<CScript, CAmount> >& vecSend, const CWalletTx& wtxNameIn, CAmount nFeeInput,
                                CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, std::string& strFailReason, const CCoinControl* coinControl, const CScript* scriptChangeOverride)
{
    CAmount nValue = 0;
    BOOST_FOREACH (const PAIRTYPE(CScript, CAmount)& s, vecSend)
    {
        if (nValue < 0)
        {
            strFailReason = _("Transaction amounts must be positive");
            return false;
        }
        nValue += s.second;
    }
    if (vecSend.empty() || nValue < 0)
    {
        strFailReason = _("Transaction amounts must be positive");
        return false;
    }
    if (coinControl && coinControl->fSplitBlock && !IsValidSplitBlockCount(coinControl->nSplitBlock))
    {
        strFailReason = _("Invalid UTXO split count");
        return false;
    }

    // innova: define some values used in case of namecoin tx creation
    CAmount nNameTxInCredit = 0;
    unsigned int nNameTxOut = 0;
    if (!wtxNameIn.IsNull())
    {
        nNameTxOut = IndexOfNameOutput(wtxNameIn);
        nNameTxInCredit = wtxNameIn.vout[nNameTxOut].nValue;
        if (!MoneyRange(nNameTxInCredit))
        {
            printf("CreateTransactionInner: ERROR: nNameTxInCredit out of range\n");
            return false;
        }
    }

    wtxNew.fTimeReceivedIsTxTime = true;
    wtxNew.BindWallet(this);
    CTransaction txNew;
    txNew.nVersion = wtxNew.nVersion; // innova: important for name transactions

    {
        LOCK2(cs_main, cs_wallet);
        {
            nFeeRet = max(nFeeInput, MIN_TX_FEE);  // innova: a good starting point, probably...
            while (true)
            {
                txNew.vin.clear();
                txNew.vout.clear();
                wtxNew.fFromMe = true;

                CAmount nTotalValue = nValue + nFeeRet;
                // // vouts to the payees
                // BOOST_FOREACH (const PAIRTYPE(CScript, CAmount)& s, vecSend)
                // {
                //     CTxOut txout(s.second, s.first);
                //     if (txout.IsDust(::minRelayTxFee))
                //     {
                //         strFailReason = _("Transaction amount too small");
                //         return false;
                //     }
                //     txNew.vout.push_back(txout);
                // }

                // vouts to the payees with UTXO splitter - I n n o v a
                if(coinControl && !coinControl->fSplitBlock)
                {
                    BOOST_FOREACH (const PAIRTYPE(CScript, int64_t)& s, vecSend)
                    {
                        txNew.vout.push_back(CTxOut(s.second, s.first));
                    }
                }
                else //UTXO Splitter Transaction
                {
                    int nSplitBlock;
                    if(coinControl)
                        nSplitBlock = coinControl->nSplitBlock;
                    else
                        nSplitBlock = 1;

                    BOOST_FOREACH (const PAIRTYPE(CScript, int64_t)& s, vecSend)
                    {
                        for(int i = 0; i < nSplitBlock; i++)
                        {
                            if(i == nSplitBlock - 1)
                            {
                                uint64_t nRemainder = s.second % nSplitBlock;
                                txNew.vout.push_back(CTxOut((s.second / nSplitBlock) + nRemainder, s.first));
                            }
                            else
                                txNew.vout.push_back(CTxOut(s.second / nSplitBlock, s.first));
                        }
                    }
                }

                // Choose coins to use
                set<pair<const CWalletTx*,unsigned int> > setCoins;
                CAmount nValueIn = 0;

                // innova: in case of namecoin tx we have already supplied input.
                // If we have enough money: skip coin selection, unless we have ordered it with coinControl.
                if (!wtxNameIn.IsNull())
                {
                    if ( (nTotalValue - nNameTxInCredit > 0 || (coinControl && coinControl->HasSelected()))
                        && !SelectCoins(nTotalValue - nNameTxInCredit, wtxNew.nTime, setCoins, nValueIn, coinControl) )
                    {
                        strFailReason = _("Insufficient funds");
                        return false;
                    }
                }
                // otherwise proceed as we normaly would in bitcoin
                else
                if (!SelectCoins(nTotalValue, wtxNew.nTime, setCoins, nValueIn, coinControl))
                {
                    strFailReason = _("Insufficient funds");
                    return false;
                }

		        // innova: name tx always at first position
                if (!wtxNameIn.IsNull())
                {
                    setCoins.insert(setCoins.begin(), make_pair(&wtxNameIn, nNameTxOut));
                    nValueIn += nNameTxInCredit;
                }

                if (nValueIn < nValue + nFeeRet)
                {
                    strFailReason = _("Insufficient funds for fee");
                    return false;
                }
                CAmount nChange = nValueIn - nValue - nFeeRet;
                // if sub-cent change is required, the fee must be raised to at least MIN_TX_FEE
                // or until nChange becomes zero
                // NOTE: this depends on the exact behaviour of GetMinFee
                if (nFeeRet < MIN_TX_FEE && nChange > 0 && nChange < CENT)
                {
                    CAmount nMoveToFee = min(nChange, MIN_TX_FEE - nFeeRet);
                    nChange -= nMoveToFee;
                    nFeeRet += nMoveToFee;
                }

                // ppcoin: sub-cent change is moved to fee
                if (nChange > 0 && nChange < MIN_TXOUT_AMOUNT)
                {
                    nFeeRet += nChange;
                    nChange = 0;
                }

                if (nChange > 0)
                {
                    CScript scriptChange;

                    if (scriptChangeOverride && !scriptChangeOverride->empty())
                        scriptChange = *scriptChangeOverride;
                    // coin control: send change to custom address
                    else if (coinControl && !boost::get<CNoDestination>(&coinControl->destChange))
                    {
                        if (ScriptMatchesAnyInput(this, GetScriptForDestination(coinControl->destChange), setCoins))
                        {
                            strFailReason = _("Change address must not be the address of a spent input");
                            return false;
                        }
                        scriptChange = GetScriptForDestination(coinControl->destChange);
                    }

                    // no coin control: send change to newly generated address
                    else
                    {
                        // Note: We use a new key here to keep it from being obvious which side is the change.
                        //  The drawback is that by not reusing a previous key, the change may be lost if a
                        //  backup is restored, if the backup doesn't have the new private key for the change.
                        //  If we reused the old key, it would be possible to add code to look for and
                        //  rediscover unknown transactions that were written with keys of ours to recover
                        //  post-backup change.

                        // Reserve a new key pair from key pool
                        CPubKey vchPubKey;
                    
                        if (!reservekey.GetReservedKey(vchPubKey))
                            return false;

                        scriptChange = GetScriptForDestination(vchPubKey.GetID());
                    }

                    CTxOut newTxOut(nChange, scriptChange);

                    // Never create dust outputs; if we would, just
                    // add the dust to the fee.
                    // if (newTxOut)
                    // {
                    //     nFeeRet += nChange;
                    //     reservekey.ReturnKey();
                    // }
                    // else
                    // {
                    // Insert change txn at random position:
                    vector<CTxOut>::iterator position = txNew.vout.begin()+GetRandInt(txNew.vout.size()+1);
                    txNew.vout.insert(position, newTxOut);
                    // }
                }
                else
                    reservekey.ReturnKey();

                // Fill vin
                BOOST_FOREACH(const PAIRTYPE(const CWalletTx*,unsigned int)& coin, setCoins)
                    txNew.vin.push_back(CTxIn(coin.first->GetHash(),coin.second));

                // Sign
                int nIn = 0;
                BOOST_FOREACH(const PAIRTYPE(const CWalletTx*,unsigned int)& coin, setCoins)
                {
                    // innova: we sign name tx differently.
                    if (coin.first == &wtxNameIn && coin.second == nNameTxOut)
                    {
                        if (!SignNameSignatureINN(*this, *coin.first, txNew, nIn++))
                        {
                            strFailReason = _("Signing name transaction failed");
                            return false;
                        }
                    }
                    else
                    if (!SignSignature(*this, *coin.first, txNew, nIn++))
                    {
                        strFailReason = _("Signing transaction failed");
                        return false;
                    }
                }

                // Embed the constructed transaction data in wtxNew.
                *static_cast<CTransaction*>(&wtxNew) = CTransaction(txNew);

                // Limit size
                unsigned int nBytes = ::GetSerializeSize(*(CTransaction*)&wtxNew, SER_NETWORK, PROTOCOL_VERSION);
                if (nBytes >= MAX_STANDARD_TX_SIZE)
                {
                    strFailReason = _("Transaction too large");
                    return false;
                }

                // Check that enough fee is included (at least MIN_TX_FEE per 1000 bytes)
                CAmount nMinFee = max(nFeeInput, wtxNew.GetMinFee());
                if (nFeeRet < nMinFee)
                {
                    nFeeRet = nMinFee;
                    continue;
                }
                break;
            }
        }
    }
    return true;
}

bool CWallet::CreateNameTx(CScript scriptPubKey, const CAmount& nValue, const CWalletTx& wtxNameIn, CAmount nFeeInput,
                                CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, std::string& strFailReason, const CCoinControl* coinControl)
{
    vector< pair<CScript, CAmount> > vecSend;
    vecSend.push_back(make_pair(scriptPubKey, nValue));
    return CreateTransactionInner(vecSend, wtxNameIn, nFeeInput, wtxNew, reservekey, nFeeRet, strFailReason, coinControl, NULL);
}

bool CWallet::NewStealthAddress(std::string& sError, std::string& sLabel, CStealthAddress& sxAddr)
{
    ec_secret scan_secret;
    ec_secret spend_secret;

    if (GenerateRandomSecret(scan_secret) != 0
        || GenerateRandomSecret(spend_secret) != 0)
    {
        sError = "GenerateRandomSecret failed.";
        printf("Error CWallet::NewStealthAddress - %s\n", sError.c_str());
        return false;
    };

    ec_point scan_pubkey, spend_pubkey;
    if (SecretToPublicKey(scan_secret, scan_pubkey) != 0)
    {
        sError = "Could not get scan public key.";
        printf("Error CWallet::NewStealthAddress - %s\n", sError.c_str());
        return false;
    };

    if (SecretToPublicKey(spend_secret, spend_pubkey) != 0)
    {
        sError = "Could not get spend public key.";
        printf("Error CWallet::NewStealthAddress - %s\n", sError.c_str());
        return false;
    };

    if (fDebug)
    {
        printf("getnewstealthaddress: new stealth address created\n");
    };


    sxAddr.label = sLabel;
    sxAddr.scan_pubkey = scan_pubkey;
    sxAddr.spend_pubkey = spend_pubkey;

    sxAddr.scan_secret.resize(32);
    memcpy(&sxAddr.scan_secret[0], &scan_secret.e[0], 32);
    sxAddr.spend_secret.resize(32);
    memcpy(&sxAddr.spend_secret[0], &spend_secret.e[0], 32);

    OPENSSL_cleanse(&scan_secret, sizeof(scan_secret));
    OPENSSL_cleanse(&spend_secret, sizeof(spend_secret));

    return true;
}

bool CWallet::AddStealthAddress(CStealthAddress& sxAddr)
{
    LOCK(cs_wallet);

    // must add before changing spend_secret
    stealthAddresses.insert(sxAddr);

    bool fOwned = sxAddr.scan_secret.size() == ec_secret_size;



    if (fOwned)
    {
        // -- owned addresses can only be added when wallet is unlocked
        if (IsLocked())
        {
            printf("Error: CWallet::AddStealthAddress wallet must be unlocked.\n");
            stealthAddresses.erase(sxAddr);
            return false;
        };

        if (IsCrypted())
        {
            std::vector<unsigned char> vchCryptedSecret;
            CSecret vchSecret;
            vchSecret.resize(32);
            if (sxAddr.spend_secret.size() != 32)
            {
                printf("AddStealthAddress() : stealth spend_secret wrong size %d\n", (int)sxAddr.spend_secret.size());
                stealthAddresses.erase(sxAddr);
                return false;
            }
            memcpy(&vchSecret[0], &sxAddr.spend_secret[0], 32);

            uint256 iv = Hash(sxAddr.spend_pubkey.begin(), sxAddr.spend_pubkey.end());
            if (!EncryptSecret(vMasterKey, vchSecret, iv, vchCryptedSecret))
            {
                printf("Error: Failed encrypting stealth key %s\n", sxAddr.Encoded().c_str());
                stealthAddresses.erase(sxAddr);
                return false;
            };
            sxAddr.spend_secret = vchCryptedSecret;
        };
    };


    bool rv = CWalletDB(strWalletFile).WriteStealthAddress(sxAddr);

    if (rv)
        NotifyAddressBookChanged(this, sxAddr, sxAddr.label, fOwned, CT_NEW);

    return rv;
}

bool CWallet::UnlockStealthAddresses(const CKeyingMaterial& vMasterKeyIn)
{
    // -- decrypt spend_secret of stealth addresses
    std::set<CStealthAddress>::iterator it;
    for (it = stealthAddresses.begin(); it != stealthAddresses.end(); ++it)
    {
        if (it->scan_secret.size() < EC_SECRET_SIZE)
            continue; // stealth address is not owned

        // -- CStealthAddress are only sorted on spend_pubkey
        CStealthAddress &sxAddr = const_cast<CStealthAddress&>(*it);

        if (fDebug)
            printf("Decrypting stealth key %s\n", sxAddr.Encoded().c_str());

        CSecret vchSecret;
        uint256 iv = Hash(sxAddr.spend_pubkey.begin(), sxAddr.spend_pubkey.end());
        if (!DecryptSecret(vMasterKeyIn, sxAddr.spend_secret, iv, vchSecret)
            || vchSecret.size() != EC_SECRET_SIZE)
        {
            printf("Error: Failed decrypting stealth key %s\n", sxAddr.Encoded().c_str());
            continue;
        };

        ec_secret testSecret;
        memcpy(&testSecret.e[0], &vchSecret[0], EC_SECRET_SIZE);
        ec_point pkSpendTest;

        if (SecretToPublicKey(testSecret, pkSpendTest) != 0
            || pkSpendTest != sxAddr.spend_pubkey)
        {
            printf("Error: Failed decrypting stealth key, public key mismatch %s\n", sxAddr.Encoded().c_str());
            OPENSSL_cleanse(&testSecret.e[0], EC_SECRET_SIZE);
            continue;
        };

        sxAddr.spend_secret.resize(EC_SECRET_SIZE);
        memcpy(&sxAddr.spend_secret[0], &vchSecret[0], EC_SECRET_SIZE);
        OPENSSL_cleanse(&testSecret.e[0], EC_SECRET_SIZE);
    };

    CryptedKeyMap::iterator mi = mapCryptedKeys.begin();
    for (; mi != mapCryptedKeys.end(); ++mi)
    {
        CPubKey &pubKey = (*mi).second.first;
        std::vector<unsigned char> &vchCryptedSecret = (*mi).second.second;
        if (vchCryptedSecret.size() != 0)
            continue;

        CKeyID ckid = pubKey.GetID();
        CBitcoinAddress addr(ckid);

        StealthKeyMetaMap::iterator mi = mapStealthKeyMeta.find(ckid);
        if (mi == mapStealthKeyMeta.end())
        {
            // -- could be an anon output
            if (fDebug)
                printf("Warning: No metadata found to add secret for %s\n", addr.ToString().c_str());
            continue;
        };

        CStealthKeyMetadata& sxKeyMeta = mi->second;

        CStealthAddress sxFind;
        sxFind.SetScanPubKey(sxKeyMeta.pkScan);

        std::set<CStealthAddress>::iterator si = stealthAddresses.find(sxFind);
        if (si == stealthAddresses.end())
        {
            printf("No stealth key found to add secret for %s\n", addr.ToString().c_str());
            continue;
        };

        if (fDebug)
            printf("Expanding secret for %s\n", addr.ToString().c_str());

        ec_secret sSpendR;
        ec_secret sSpend;
        ec_secret sScan;

        if (si->spend_secret.size() != EC_SECRET_SIZE
            || si->scan_secret.size() != EC_SECRET_SIZE)
        {
            printf("Stealth address has no secret key for %s\n", addr.ToString().c_str());
            continue;
        };
        memcpy(&sScan.e[0], &si->scan_secret[0], EC_SECRET_SIZE);
        memcpy(&sSpend.e[0], &si->spend_secret[0], EC_SECRET_SIZE);

        ec_point pkEphem;;
        pkEphem.resize(sxKeyMeta.pkEphem.size());
        memcpy(&pkEphem[0], sxKeyMeta.pkEphem.begin(), sxKeyMeta.pkEphem.size());

        if (StealthSecretSpend(sScan, pkEphem, sSpend, sSpendR) != 0)
        {
            printf("StealthSecretSpend() failed.\n");
            OPENSSL_cleanse(&sScan.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpend.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpendR.e[0], EC_SECRET_SIZE);
            continue;
        };

        //CKey ckey;
        //ckey.Set(&sSpendR.e[0], true);

		CKey ckey;
		CSecret vchSecret;
		vchSecret.resize(ec_secret_size);

		ckey.Set(&sSpendR.e[0], &sSpendR.e[0] + ec_secret_size, true);

        if (!ckey.IsValid())
        {
            printf("Reconstructed key is invalid.\n");
            OPENSSL_cleanse(&sScan.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpend.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpendR.e[0], EC_SECRET_SIZE);
            continue;
        };

        CPubKey cpkT = ckey.GetPubKey();

        if (!cpkT.IsValid())
        {
            printf("%s: cpkT is invalid.\n", __func__);
            OPENSSL_cleanse(&sScan.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpend.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpendR.e[0], EC_SECRET_SIZE);
            continue;
        };

        if (cpkT != pubKey)
        {
            printf("%s: Error: Generated secret does not match.\n", __func__);
            if (fDebug)
            {
                printf("cpkT   %s\n", HexStr(cpkT).c_str());
                printf("pubKey %s\n", HexStr(pubKey).c_str());
            };
            OPENSSL_cleanse(&sScan.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpend.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpendR.e[0], EC_SECRET_SIZE);
            continue;
        };

        if (fDebug)
        {
            CKeyID keyID = cpkT.GetID();
            CBitcoinAddress coinAddress(keyID);
            printf("%s: Adding secret to key %s.\n", __func__, coinAddress.ToString().c_str());
        };

        if (!AddKeyPubKey(ckey, cpkT))
        {
            printf("%s: AddKeyPubKey failed.\n", __func__);
            OPENSSL_cleanse(&sScan.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpend.e[0], EC_SECRET_SIZE);
            OPENSSL_cleanse(&sSpendR.e[0], EC_SECRET_SIZE);
            continue;
        };

        if (!CWalletDB(strWalletFile).EraseStealthKeyMeta(ckid))
            printf("EraseStealthKeyMeta failed for %s\n", addr.ToString().c_str());

        OPENSSL_cleanse(&sScan.e[0], EC_SECRET_SIZE);
        OPENSSL_cleanse(&sSpend.e[0], EC_SECRET_SIZE);
        OPENSSL_cleanse(&sSpendR.e[0], EC_SECRET_SIZE);
    };
    return true;
}

bool CWallet::UpdateStealthAddress(std::string &addr, std::string &label, bool addIfNotExist)
{
    if (fDebug)
        printf("UpdateStealthAddress %s\n", addr.c_str());


    CStealthAddress sxAddr;

    if (!sxAddr.SetEncoded(addr))
        return false;

    std::set<CStealthAddress>::iterator it;
    it = stealthAddresses.find(sxAddr);

    ChangeType nMode = CT_UPDATED;
    CStealthAddress sxFound;
    if (it == stealthAddresses.end())
    {
        if (addIfNotExist)
        {
            sxFound = sxAddr;
            sxFound.label = label;
            stealthAddresses.insert(sxFound);
            nMode = CT_NEW;
        } else
        {
            printf("UpdateStealthAddress %s, not in set\n", addr.c_str());
            return false;
        };
    } else
    {
        sxFound = const_cast<CStealthAddress&>(*it);

        if (sxFound.label == label)
        {
            // no change
            return true;
        };

        it->label = label; // update in .stealthAddresses

        if (sxFound.scan_secret.size() == ec_secret_size)
        {
            printf("UpdateStealthAddress: todo - update owned stealth address.\n");
            return false;
        };
    };

    sxFound.label = label;

    if (!CWalletDB(strWalletFile).WriteStealthAddress(sxFound))
    {
        printf("UpdateStealthAddress(%s) Write to db failed.\n", addr.c_str());
        return false;
    };

    bool fOwned = sxFound.scan_secret.size() == ec_secret_size;
    NotifyAddressBookChanged(this, sxFound, sxFound.label, fOwned, nMode);

    return true;
}

bool CWallet::CreateStealthTransaction(CScript scriptPubKey, int64_t nValue, std::vector<uint8_t>& P, std::vector<uint8_t>& narr, std::string& sNarr, CWalletTx& wtxNew, CReserveKey& reservekey, int64_t& nFeeRet, const CCoinControl* coinControl)
{
    vector< pair<CScript, int64_t> > vecSend;
    vecSend.push_back(make_pair(scriptPubKey, nValue));

    CScript scriptP = CScript() << OP_RETURN << P;
    if (narr.size() > 0)
        scriptP = scriptP << OP_RETURN << narr;

    vecSend.push_back(make_pair(scriptP, 0));

    // -- shuffle inputs, change output won't mix enough as it must be not fully random for plantext narrations
    RandomShuffle(vecSend.begin(), vecSend.end());

    int nChangePos;

    //bool rv = CreateTransaction(vecSend, wtxNew, reservekey, nFeeRet, nChangePos, strFailReason, coinControl);
    bool rv = CreateTransaction(vecSend, wtxNew, reservekey, nFeeRet, nChangePos, coinControl);

    // -- the change txn is inserted in a random pos, check here to match narr to output
    if (rv && narr.size() > 0)
    {
        for (unsigned int k = 0; k < wtxNew.vout.size(); ++k)
        {
            if (wtxNew.vout[k].scriptPubKey != scriptPubKey
                || wtxNew.vout[k].nValue != nValue)
                continue;

            char key[64];
            if (snprintf(key, sizeof(key), "n_%u", k) < 1)
            {
                printf("CreateStealthTransaction(): Error creating narration key.");
                break;
            };
            wtxNew.mapValue[key] = sNarr;
            break;
        };
    };

    return rv;
}

string CWallet::SendStealthMoney(CScript scriptPubKey, int64_t nValue, std::vector<uint8_t>& P, std::vector<uint8_t>& narr, std::string& sNarr, CWalletTx& wtxNew, bool fAskFee)
{
    CReserveKey reservekey(this);
    int64_t nFeeRequired;

    if (IsLocked())
    {
        string strError = _("Error: Wallet locked, unable to create transaction  ");
        printf("SendStealthMoney() : %s", strError.c_str());
        return strError;
    }
    if (fWalletUnlockStakingOnly)
    {
        string strError = _("Error: Wallet unlocked for staking only, unable to create transaction.");
        printf("SendStealthMoney() : %s", strError.c_str());
        return strError;
    }
    if (!CreateStealthTransaction(scriptPubKey, nValue, P, narr, sNarr, wtxNew, reservekey, nFeeRequired))
    {
        string strError;
        if (nValue + nFeeRequired > GetBalance())
            strError = strprintf(_("Error: This transaction requires a transaction fee of at least %s because of its amount, complexity, or use of recently received funds  "), FormatMoney(nFeeRequired).c_str());
        else
            strError = _("Error: Transaction creation failed  ");
        printf("SendStealthMoney() : %s", strError.c_str());
        return strError;
    }

    if (fAskFee && !uiInterface.ThreadSafeAskFee(nFeeRequired, _("Sending...")))
        return "ABORTED";

    if (!CommitTransaction(wtxNew, reservekey))
        return _("Error: The transaction was rejected.  This might happen if some of the coins in your wallet were already spent, such as if you used a copy of wallet.dat and coins were spent in the copy but not marked as spent here.");

    return "";
}

bool CWallet::SendStealthMoneyToDestination(CStealthAddress& sxAddress, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, std::string& sError, bool fAskFee)
{
    // -- Check amount
    if (nValue <= 0)
    {
        sError = "Invalid amount";
        return false;
    };
    if (nValue + nTransactionFee > GetBalance())
    {
        sError = "Insufficient funds";
        return false;
    };


    ec_secret ephem_secret;
    ec_secret secretShared;
    ec_point pkSendTo;
    ec_point ephem_pubkey;

    if (GenerateRandomSecret(ephem_secret) != 0)
    {
        sError = "GenerateRandomSecret failed.";
        return false;
    };

    if (StealthSecret(ephem_secret, sxAddress.scan_pubkey, sxAddress.spend_pubkey, secretShared, pkSendTo) != 0)
    {
        sError = "Could not generate receiving public key.";
        return false;
    };

    CPubKey cpkTo(pkSendTo);
    if (!cpkTo.IsValid())
    {
        sError = "Invalid public key generated.";
        return false;
    };

    CKeyID ckidTo = cpkTo.GetID();

    CBitcoinAddress addrTo(ckidTo);

    if (SecretToPublicKey(ephem_secret, ephem_pubkey) != 0)
    {
        sError = "Could not generate ephem public key.";
        return false;
    };

    if (fDebug)
    {
        printf("Stealth send to generated pubkey %" PRIszu": %s\n", pkSendTo.size(), HexStr(pkSendTo).c_str());
        printf("hash %s\n", addrTo.ToString().c_str());
        printf("ephem_pubkey %" PRIszu": %s\n", ephem_pubkey.size(), HexStr(ephem_pubkey).c_str());
    };

    std::vector<unsigned char> vchNarr;
    if (sNarr.length() > 0)
    {
        // Max 32 chars (AES-256-CBC padding expands to 48 byte limit)
        if (sNarr.length() > 32)
        {
            sError = "Narration too long (max 32 characters).";
            return false;
        };

        SecMsgCrypter crypter;
        crypter.SetKey(&secretShared.e[0], &ephem_pubkey[0]);

        if (!crypter.Encrypt((uint8_t*)&sNarr[0], sNarr.length(), vchNarr))
        {
            sError = "Narration encryption failed.";
            return false;
        };

        if (vchNarr.size() > 48)
        {
            sError = "Encrypted narration is too long.";
            return false;
        };
    };

    // -- Parse Bitcoin address
    CScript scriptPubKey;
    scriptPubKey.SetDestination(addrTo.Get());

    if ((sError = SendStealthMoney(scriptPubKey, nValue, ephem_pubkey, vchNarr, sNarr, wtxNew, fAskFee)) != "")
        return false;


    return true;
}

bool CWallet::FindStealthTransactions(const CTransaction& tx, mapValue_t& mapNarr)
{
    //if (fDebug)
        //printf("FindStealthTransactions() tx: %s\n", tx.GetHash().GetHex().c_str());

    mapNarr.clear();

    LOCK(cs_wallet);
    ec_secret sSpendR;
    ec_secret sSpend;
    ec_secret sScan;
    ec_secret sShared;

    ec_point pkExtracted;

    std::vector<uint8_t> vchEphemPK;
    std::vector<uint8_t> vchDataB;
    std::vector<uint8_t> vchENarr;
    opcodetype opCode;
    char cbuf[256];

    static const size_t MAX_STEALTH_SCAN_OUTPUTS = 500;
    int32_t nOutputIdOuter = -1;
    BOOST_FOREACH(const CTxOut& txout, tx.vout)
    {
        nOutputIdOuter++;
        if ((size_t)nOutputIdOuter >= MAX_STEALTH_SCAN_OUTPUTS)
        {
            printf("FindStealthTransactions: skipping remaining outputs (>%zu)\n", MAX_STEALTH_SCAN_OUTPUTS);
            break;
        }
        // -- for each OP_RETURN need to check all other valid outputs

        // -- skip scan anon outputs
        if (tx.nVersion == ANON_TXN_VERSION
            && txout.IsAnonOutput())
            continue;

        //printf("txout scriptPubKey %s\n",  txout.scriptPubKey.ToString().c_str());
        CScript::const_iterator itTxA = txout.scriptPubKey.begin();

        if (!txout.scriptPubKey.GetOp(itTxA, opCode, vchEphemPK)
            || opCode != OP_RETURN)
            continue;
        else
        if (!txout.scriptPubKey.GetOp(itTxA, opCode, vchEphemPK)
            || vchEphemPK.size() != 33)
        {
            // -- look for plaintext narrations
            if (vchEphemPK.size() > 1
                && vchEphemPK[0] == 'n'
                && vchEphemPK[1] == 'p')
            {
                if (txout.scriptPubKey.GetOp(itTxA, opCode, vchENarr)
                    && opCode == OP_RETURN
                    && txout.scriptPubKey.GetOp(itTxA, opCode, vchENarr)
                    && vchENarr.size() > 0)
                {
                    std::string sNarr = std::string(vchENarr.begin(), vchENarr.end());

                    snprintf(cbuf, sizeof(cbuf), "n_%d", nOutputIdOuter-1); // plaintext narration always matches preceding value output
                    mapNarr[cbuf] = sNarr;
                } else
                {
                    printf("Warning: FindStealthTransactions() tx: %s, Could not extract plaintext narration.\n", tx.GetHash().GetHex().c_str());
                };
            }

            continue;
        }

        int32_t nOutputId = -1;
        nStealth++;
        BOOST_FOREACH(const CTxOut& txoutB, tx.vout)
        {
            nOutputId++;

            // -- skip anon outputs
            if (tx.nVersion == ANON_TXN_VERSION
                && txout.IsAnonOutput())
                continue;

            if (&txoutB == &txout)
                continue;

            bool txnMatch = false; // only 1 txn will match an ephem pk
            //printf("txoutB scriptPubKey %s\n",  txoutB.scriptPubKey.ToString().c_str());

            CTxDestination address;
            if (!ExtractDestination(txoutB.scriptPubKey, address))
                continue;

            if (address.type() != typeid(CKeyID))
                continue;

            CKeyID ckidMatch = boost::get<CKeyID>(address);

            if (HaveKey(ckidMatch)) // no point checking if already have key
                continue;

            std::set<CStealthAddress>::iterator it;
            for (it = stealthAddresses.begin(); it != stealthAddresses.end(); ++it)
            {
                if (it->scan_secret.size() != ec_secret_size)
                    continue; // stealth address is not owned

                //printf("it->Encodeded() %s\n",  it->Encoded().c_str());
                memcpy(&sScan.e[0], &it->scan_secret[0], ec_secret_size);

                if (StealthSecret(sScan, vchEphemPK, it->spend_pubkey, sShared, pkExtracted) != 0)
                {
                    printf("StealthSecret failed.\n");
                    continue;
                };
                //printf("pkExtracted %" PRIszu": %s\n", pkExtracted.size(), HexStr(pkExtracted).c_str());

                CPubKey cpkE(pkExtracted);

                if (!cpkE.IsValid())
                    continue;
                CKeyID ckidE = cpkE.GetID();

                if (ckidMatch != ckidE)
                    continue;

                if (fDebug)
                    printf("Found stealth txn to address %s\n", it->Encoded().c_str());

                if (IsLocked())
                {
                    if (fDebug)
                        printf("Wallet is locked, adding key without secret.\n");

                    // -- add key without secret
                    std::vector<uint8_t> vchEmpty;
                    AddCryptedKey(cpkE, vchEmpty);
                    CKeyID keyId = cpkE.GetID();
                    CBitcoinAddress coinAddress(keyId);
                    std::string sLabel = it->Encoded();
                    SetAddressBookName(keyId, sLabel);

                    CPubKey cpkEphem(vchEphemPK);
                    CPubKey cpkScan(it->scan_pubkey);
                    CStealthKeyMetadata lockedSkMeta(cpkEphem, cpkScan);

                    if (!CWalletDB(strWalletFile).WriteStealthKeyMeta(keyId, lockedSkMeta))
                        printf("WriteStealthKeyMeta failed for %s\n", coinAddress.ToString().c_str());

                    mapStealthKeyMeta[keyId] = lockedSkMeta;
                    nFoundStealth++;
                } else
                {
                    if (it->spend_secret.size() != ec_secret_size)
                        continue;
                    memcpy(&sSpend.e[0], &it->spend_secret[0], ec_secret_size);


                    if (StealthSharedToSecretSpend(sShared, sSpend, sSpendR) != 0)
                    {
                        printf("StealthSharedToSecretSpend() failed.\n");
                        continue;
                    };

                    ec_point pkTestSpendR;
                    if (SecretToPublicKey(sSpendR, pkTestSpendR) != 0)
                    {
                        printf("SecretToPublicKey() failed.\n");
                        continue;
                    };

                    CSecret vchSecret;
                    vchSecret.resize(ec_secret_size);

                    memcpy(&vchSecret[0], &sSpendR.e[0], ec_secret_size);
                    CKey ckey;

                    try {
                        ckey.Set(vchSecret.begin(), vchSecret.end(), true);
                        //ckey.SetSecret(vchSecret, true);
                    } catch (std::exception& e) {
                        printf("ckey.SetSecret() threw: %s.\n", e.what());
                        continue;
                    };

                    CPubKey cpkT = ckey.GetPubKey();
                    if (!cpkT.IsValid())
                    {
                        printf("cpkT is invalid.\n");
                        continue;
                    };

                    if (!ckey.IsValid())
                    {
                        printf("Reconstructed key is invalid.\n");
                        continue;
                    };

                    CKeyID keyID = cpkT.GetID();
                    if (fDebug)
                    {
                        CBitcoinAddress coinAddress(keyID);
                        printf("Adding key %s.\n", coinAddress.ToString().c_str());
                    };

                    if (!AddKey(ckey))
                    {
                        printf("AddKey failed.\n");
                        continue;
                    };

                    std::string sLabel = it->Encoded();
                    SetAddressBookName(keyID, sLabel);
                    nFoundStealth++;
                };

                if (txout.scriptPubKey.GetOp(itTxA, opCode, vchENarr)
                    && opCode == OP_RETURN
                    && txout.scriptPubKey.GetOp(itTxA, opCode, vchENarr)
                    && vchENarr.size() > 0)
                {
                    SecMsgCrypter crypter;
                    crypter.SetKey(&sShared.e[0], &vchEphemPK[0]);
                    std::vector<uint8_t> vchNarr;
                    if (!crypter.Decrypt(&vchENarr[0], vchENarr.size(), vchNarr))
                    {
                        printf("Decrypt narration failed.\n");
                        continue;
                    };
                    std::string sNarr = std::string(vchNarr.begin(), vchNarr.end());

                    snprintf(cbuf, sizeof(cbuf), "n_%d", nOutputId);
                    mapNarr[cbuf] = sNarr;
                };

                txnMatch = true;
                break;
            };
            if (txnMatch)
                break;
        };
    };

    return true;
};



// NovaCoin: get current stake weight
bool CWallet::GetStakeWeight(const CKeyStore& keystore, uint64_t& nMinWeight, uint64_t& nMaxWeight, uint64_t& nWeight)
{
    // Choose coins to use
    int64_t nBalance = GetBalance();

    if (nBalance <= nReserveBalance)
        return false;

    vector<const CWalletTx*> vwtxPrev;

    set<pair<const CWalletTx*,unsigned int> > setCoins;
    int64_t nValueIn = 0;

    if (fHybridSPV)
    {
        if (!SelectCoinsForStakingSPV(setCoins))
            return false;
        for (const auto& pcoin : setCoins)
            nValueIn += pcoin.first->vout[pcoin.second].nValue;
    }
    else
    {
        if (!SelectCoinsForStaking(nBalance - nReserveBalance, GetTime(), setCoins, nValueIn))
            return false;
    }

    if (setCoins.empty())
        return false;


    nMinWeight = nMaxWeight = nWeight = 0;

    // Full-node selection already requires depth >= 1; only SPV coins need the index probe.
    std::unique_ptr<CTxDB> ptxdb;
    if (fHybridSPV)
        ptxdb.reset(new CTxDB("r"));
    BOOST_FOREACH(PAIRTYPE(const CWalletTx*, unsigned int) pcoin, setCoins)
    {
        if (ptxdb)
        {
            CTxIndex txindex;
            LOCK2(cs_main, cs_wallet);
            if (!ptxdb->ReadTxIndex(pcoin.first->GetHash(), txindex))
                continue;
        }

        if ((int64_t)pcoin.first->nTime > GetTime())
            continue;
        int64_t nTimeWeight = GetWeight((int64_t)pcoin.first->nTime, (int64_t)GetTime());
        CBigNum bnCoinDayWeight = CBigNum(pcoin.first->vout[pcoin.second].nValue) * nTimeWeight / COIN / (24 * 60 * 60);

        // Weight is greater than zero
        if (nTimeWeight > 0)
        {
            nWeight += bnCoinDayWeight.getuint64();
        }

        // Weight is greater than zero, but the maximum value isn't reached yet
        if (nTimeWeight > 0 && nTimeWeight < nStakeMaxAge)
        {
            nMinWeight += bnCoinDayWeight.getuint64();
        }

        // Maximum weight was reached
        if (nTimeWeight == nStakeMaxAge)
        {
            nMaxWeight += bnCoinDayWeight.getuint64();
        }
    }

    return true;
}

static bool RandNoteSeeds(CShieldedNote& note)
{
    unsigned char rnd[64];
    bool ok = RAND_bytes(rnd, sizeof(rnd)) == 1;
    if (ok) {
        memcpy(note.rho.begin(), rnd, 32);
        memcpy(note.rcm.begin(), rnd + 32, 32);
    }
    OPENSSL_cleanse(rnd, sizeof(rnd));
    return ok;
}

bool CWallet::CreateCoinStake(const CKeyStore& keystore, unsigned int nBits, int64_t nSearchInterval, int64_t nFees, CTransaction& txNew, CKey& key)
{
    CBlockIndex* pindexPrev = pindexBest;

    // Snapshot the UI-controlled mode once, then enforce the public release
    // policy before mutating the caller's transaction or inspecting wallet
    // state. Historical validation is intentionally unaffected.
    StakingMode eStakingMode;
    {
        LOCK(cs_stakingMode);
        eStakingMode = nStakingMode;
    }
    const int nCandidateHeight = pindexPrev ? pindexPrev->nHeight + 1 : 0;
    if (!IsLegacyPrivateStakeCreationAllowed(eStakingMode,
                                              nCandidateHeight))
    {
        if (fDebug && GetBoolArg("-printcoinstakedebug", false))
            printf("CreateCoinStake() : legacy private staking creation is disabled by release policy\n");
        return false;
    }

    if (pindexPrev && pindexPrev->nHeight + 1 >= FORK_HEIGHT_DAG)
        return false;
    CBigNum bnTargetPerCoinDay;
    bnTargetPerCoinDay.SetCompact(nBits);

    txNew.vin.clear();
    txNew.vout.clear();

    // Mark coin stake transaction
    CScript scriptEmpty;
    scriptEmpty.clear();
    txNew.vout.push_back(CTxOut(0, scriptEmpty));

    // Choose coins to use
    int64_t nBalance = GetBalance();

    if (nBalance <= nReserveBalance)
        return false;

    vector<const CWalletTx*> vwtxPrev;

    set<pair<const CWalletTx*,unsigned int> > setCoins;
    int64_t nValueIn = 0;
    int64_t nCredit = 0;

    bool fTryTransparent = (eStakingMode == STAKE_TRANSPARENT || eStakingMode == STAKE_COLD);

    if (fTryTransparent)
    {
    if (fHybridSPV)
    {
        if (!SelectCoinsForStakingSPV(setCoins))
        {
            if (fDebug && GetBoolArg("-printcoinstakedebug"))
                printf("CreateCoinStake() : SPV staking coins not found\n");
        }
        for (const auto& pcoin : setCoins)
            nValueIn += pcoin.first->vout[pcoin.second].nValue;
    }
    else
    {
        if (!SelectCoinsForStaking(nBalance - nReserveBalance, txNew.nTime, setCoins, nValueIn))
        {
            if (fDebug && GetBoolArg("-printcoinstakedebug"))
                printf("CreateCoinStake() : valid staking coins not found\n");
        }
    }
    } // end fTryTransparent coin selection

    CScript scriptPubKeyKernel;
    CTxDB txdb("r");
    // Post-DAG blocks target 1-second spacing, but the staking thread may
    // sleep longer after an unsuccessful search. Cover the elapsed search
    // interval up to the existing 10-second cap so timestamp slots are not
    // skipped.
    int nMaxStakeSearchInterval = 10;
    {
        LOCK(cs_main);
        if (pindexBest && pindexBest->nHeight >= FORK_HEIGHT_DAG)
        {
            nMaxStakeSearchInterval = (int)std::min(nSearchInterval, (int64_t)10);
            if (nMaxStakeSearchInterval < 2)
                nMaxStakeSearchInterval = 2;
        }
    }

    if (fTryTransparent && !setCoins.empty())
    BOOST_FOREACH(PAIRTYPE(const CWalletTx*, unsigned int) pcoin, setCoins)
    {
        {
            LOCK(cs_main);
            if (pcoin.first->hashBlock != 0) {
                map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(pcoin.first->hashBlock);
                if (mi != mapBlockIndex.end() && mi->second) {
                    if (mi->second->nTime + nStakeMinAge > txNew.nTime - nMaxStakeSearchInterval)
                        continue;
                }
            }
        }

        if (pcoin.first->IsShielded())
            continue;

        if (eStakingMode == STAKE_COLD)
        {
            if (!IsPayToColdStaking(pcoin.first->vout[pcoin.second].scriptPubKey))
                continue;
        }

        CTxIndex txindex;
        {
            LOCK2(cs_main, cs_wallet);
            if (!txdb.ReadTxIndex(pcoin.first->GetHash(), txindex))
                continue;
        }

        // Read block header
        CBlock block;
        {
            LOCK2(cs_main, cs_wallet);
            if (!block.ReadFromDisk(txindex.pos.nFile, txindex.pos.nBlockPos, false))
                continue;
        }

        if (block.GetBlockTime() + nStakeMinAge > txNew.nTime - nMaxStakeSearchInterval)
            continue; // only count coins meeting min age requirement

        bool fKernelFound = false;
        for (unsigned int n=0; n<min(nSearchInterval,(int64_t)nMaxStakeSearchInterval) && !fKernelFound && !fShutdown && pindexPrev == pindexBest; n++)
        {
            if (fDebug && GetBoolArg("-printcoinstakedebug"))
                printf("CreateCoinStake() : searching backward in time from %u for %" PRId64 " seconds to %d\n",
                       txNew.nTime, nSearchInterval, nMaxStakeSearchInterval);
            // Search backward in time from the given txNew timestamp
            // Search nSearchInterval seconds back up to nMaxStakeSearchInterval
            uint256 hashProofOfStake = 0, targetProofOfStake = 0;
            COutPoint prevoutStake = COutPoint(pcoin.first->GetHash(), pcoin.second);
            if (CheckStakeKernelHash(nBits, block, txindex.pos.nTxPos - txindex.pos.nBlockPos, *pcoin.first, prevoutStake, txNew.nTime - n, hashProofOfStake, targetProofOfStake, false, nCandidateHeight))
            {
                // Found a kernel
                if (fDebug && GetBoolArg("-printcoinstake"))
                    printf("CreateCoinStake() : kernel found\n");
                vector<valtype> vSolutions;
                txnouttype whichType;
                CScript scriptPubKeyOut;
                scriptPubKeyKernel = pcoin.first->vout[pcoin.second].scriptPubKey;
                if (!Solver(scriptPubKeyKernel, whichType, vSolutions))
                {
                    if (fDebug && GetBoolArg("-printcoinstake"))
                        printf("CreateCoinStake() : failed to parse kernel\n");
                    break;
                }
                if (fDebug && GetBoolArg("-printcoinstake"))
                    printf("CreateCoinStake() : parsed kernel type=%d\n", whichType);
                if (whichType != TX_PUBKEY && whichType != TX_PUBKEYHASH && whichType != TX_COLDSTAKE)
                {
                    printf("CreateCoinStake() : no support for kernel type=%d\n", whichType);
                    break;
                }
                if (whichType == TX_COLDSTAKE)
                {
                    if (vSolutions.size() < 2)
                    {
                        if (fDebug && GetBoolArg("-printcoinstake"))
                            printf("CreateCoinStake() : cold stake missing owner key in vSolutions\n");
                        break;
                    }

                    if (vSolutions[0].size() != 20 || vSolutions[1].size() != 20)
                    {
                        if (fDebug && GetBoolArg("-printcoinstake"))
                            printf("CreateCoinStake() : cold stake vSolutions wrong size (staker=%zu, owner=%zu)\n",
                                   vSolutions[0].size(), vSolutions[1].size());
                        break;
                    }
                    CKeyID stakerKeyID = CKeyID(uint160(vSolutions[0]));
                    CKeyID ownerKeyID = CKeyID(uint160(vSolutions[1]));

                    CKeyID nullKeyID;  // default constructor = all zeros
                    if (stakerKeyID == nullKeyID || ownerKeyID == nullKeyID)
                    {
                        if (fDebug && GetBoolArg("-printcoinstake"))
                            printf("CreateCoinStake() : cold stake has null key (staker=%s, owner=%s)\n",
                                   (stakerKeyID == nullKeyID) ? "null" : "ok", (ownerKeyID == nullKeyID) ? "null" : "ok");
                        break;
                    }

                    if (stakerKeyID == ownerKeyID)
                    {
                        if (fDebug && GetBoolArg("-printcoinstake"))
                            printf("CreateCoinStake() : cold stake staker and owner keys are identical\n");
                        break;
                    }

                    if (!keystore.GetKey(stakerKeyID, key))
                    {
                        if (fDebug && GetBoolArg("-printcoinstake"))
                            printf("CreateCoinStake() : failed to get staker key for cold stake\n");
                        break;
                    }

                    CScript regeneratedScript = GetScriptForColdStaking(stakerKeyID, ownerKeyID);
                    if (regeneratedScript != scriptPubKeyKernel)
                    {
                        if (fDebug && GetBoolArg("-printcoinstake"))
                            printf("CreateCoinStake() : regenerated cold stake script does not match original\n");
                        break;
                    }

                    scriptPubKeyOut = scriptPubKeyKernel;
                }
                else if (whichType == TX_PUBKEYHASH)
                {
                    // convert to pay to public key type
                    if (!keystore.GetKey(uint160(vSolutions[0]), key))
                    {
                        if (fDebug && GetBoolArg("-printcoinstake"))
                            printf("CreateCoinStake() : failed to get key for kernel type=%d\n", whichType);
                        break;  // unable to find corresponding public key
                    }
                    scriptPubKeyOut << key.GetPubKey() << OP_CHECKSIG;
                }
                else if (whichType == TX_PUBKEY)
                {
                    valtype& vchPubKey = vSolutions[0];
                    if (!keystore.GetKey(Hash160(vchPubKey), key))
                    {
                        if (fDebug && GetBoolArg("-printcoinstake"))
                            printf("CreateCoinStake() : failed to get key for kernel type=%d\n", whichType);
                        break;  // unable to find corresponding public key
                    }

                if (key.GetPubKey() != vchPubKey)
                {
                    if (fDebug && GetBoolArg("-printcoinstake"))
                        printf("CreateCoinStake() : invalid key for kernel type=%d\n", whichType);
                        break; // keys mismatch
                    }

                    scriptPubKeyOut = scriptPubKeyKernel;
                }

                txNew.nTime -= n;
                txNew.vin.push_back(CTxIn(pcoin.first->GetHash(), pcoin.second));
                nCredit += pcoin.first->vout[pcoin.second].nValue;
                vwtxPrev.push_back(pcoin.first);
                txNew.vout.push_back(CTxOut(0, scriptPubKeyOut));

                if (GetWeight(block.GetBlockTime(), (int64_t)txNew.nTime) < nStakeSplitAge && nCredit > nStakeMinSplitThreshold)
                    txNew.vout.push_back(CTxOut(0, scriptPubKeyOut));
                if (fDebug && GetBoolArg("-printcoinstake"))
                    printf("CreateCoinStake() : added kernel type=%d\n", whichType);
                fKernelFound = true;
                break;
            }
        }

        if (fKernelFound || fShutdown)
            break; // if kernel is found stop searching
    }


    if (nCredit == 0 || nCredit > nBalance - nReserveBalance)
    {
        bool fTryNullStake = (eStakingMode == STAKE_NULLSTAKE);
        if (fDebug)
            printf("CreateCoinStake() : nCredit=%" PRId64 " height=%d forkNullStake=%d\n",
                   nCredit, pindexPrev->nHeight + 1, FORK_HEIGHT_NULLSTAKE);
        if (fTryNullStake && pindexPrev->nHeight + 1 >= FORK_HEIGHT_NULLSTAKE)
        {
            // Work on a snapshot so cs_shielded is never held while cs_main is taken.
            CShieldedPaymentAddress zAddr;
            CShieldedSpendingKey sk;
            std::vector<CShieldedWalletNote> vStakeNotes;
            {
                LOCK(cs_shielded);
                if (mapShieldedSpendingKeys.empty())
                    return false;
                zAddr = mapShieldedSpendingKeys.begin()->first;
                sk = mapShieldedSpendingKeys.begin()->second;
                vStakeNotes = vShieldedNotes;
            }
            auto writeBackNote = [this](const CShieldedWalletNote& n) {
                LOCK(cs_shielded);
                for (CShieldedWalletNote& w : vShieldedNotes)
                    if (w.txhash == n.txhash && w.nPosition == n.nPosition)
                    {
                        w.note.vchBlind = n.note.vchBlind;
                        w.fSpent = w.fSpent || n.fSpent;
                        break;
                    }
            };

            CShieldedFullViewingKey fvk;
            if (!DeriveShieldedFullViewingKey(sk, fvk))
                return false;

            if (fDebug)
                printf("CreateCoinStake() : NullStake trying %d shielded notes\n", (int)vStakeNotes.size());

            for (size_t ni = 0; ni < vStakeNotes.size(); ni++)
            {
                // abort if chain tip changed (stale pindexPrev)
                {
                    LOCK(cs_main);
                    if (pindexPrev != pindexBest)
                        return false;
                }

                CShieldedWalletNote& wnote = vStakeNotes[ni];
                if (fDebug)
                    printf("CreateCoinStake() : NullStake note[%d] spent=%d value=%" PRId64 " height=%d\n",
                           (int)ni, wnote.fSpent, wnote.note.nValue, wnote.nHeight);
                if (wnote.fSpent || wnote.note.nValue <= 0)
                    continue;

                if (wnote.nHeight <= 0)
                    continue;

                std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(wnote.txhash);
                CBlockIndex* pNoteBlock = NULL;
                {
                    CBlockIndex* pTest = pindexPrev;
                    while (pTest && pTest->nHeight > wnote.nHeight)
                        pTest = pTest->pprev;
                    if (pTest && pTest->nHeight == wnote.nHeight)
                        pNoteBlock = pTest;
                }
                if (!pNoteBlock)
                {
                    if (fDebug) printf("CreateCoinStake() : NullStake pNoteBlock not found for height %d\n", wnote.nHeight);
                    continue;
                }

                unsigned int nBlockTimeFrom = pNoteBlock->GetBlockTime();
                if (nBlockTimeFrom + nStakeMinAge > txNew.nTime)
                {
                    if (fDebug) printf("CreateCoinStake() : NullStake note too young blockTime=%u minAge=%u txTime=%u\n", nBlockTimeFrom, nStakeMinAge, txNew.nTime);
                    continue;
                }

                uint64_t nStakeModifier = 0;
                {
                    int nStakeModifierHeight = 0;
                    int64_t nStakeModifierTime = 0;
                    uint256 hashBlock = pNoteBlock->GetBlockHash();
                    if (!GetKernelStakeModifier(hashBlock, nStakeModifier, nStakeModifierHeight, nStakeModifierTime, false))
                    {
                        if (fRegTest && pindexPrev)
                        {
                            nStakeModifier = pindexPrev->nStakeModifier;
                            if (fDebug) printf("CreateCoinStake() : NullStake using fallback stake modifier from best block\n");
                        }
                        else
                        {
                            if (fDebug) printf("CreateCoinStake() : NullStake GetKernelStakeModifier failed\n");
                            continue;
                        }
                    }
                }

                int64_t nWeight = GetWeight((int64_t)nBlockTimeFrom, (int64_t)txNew.nTime);

                bool fShieldedKernelFound = false;
                unsigned int nTxPrevOffset = 0; // Shielded: no offset (uses note position)
                unsigned int nVoutN = wnote.nPosition;

                if (fDebug)
                    printf("CreateCoinStake() : NullStake note ni=%d value=%" PRId64 " weight=%" PRId64 " blockTimeFrom=%u nBits=%08x\n",
                           (int)ni, wnote.note.nValue, nWeight, nBlockTimeFrom, nBits);

                bool fUseNullStakeV2 = (pindexPrev->nHeight + 1 >= FORK_HEIGHT_NULLSTAKE_V2);
                // V2 consensus (ConnectBlock) checks the proof modifier against
                // pprev of the NEW block, not the note's origin block (which is
                // what GetKernelStakeModifier above resolves for V1).
                if (fUseNullStakeV2)
                    nStakeModifier = pindexPrev->nStakeModifier;
                // Pinned V2 kernels (consensus rule from FORK_HEIGHT_KERNEL_PINNING):
                // synthetic age, no note metadata in the clear.
                bool fPinnedKernel = fUseNullStakeV2 &&
                                     (pindexPrev->nHeight + 1 >= FORK_HEIGHT_KERNEL_PINNING);
                unsigned int nKernelTTP = pNoteBlock->nTime;
                if (fPinnedKernel)
                    nVoutN = 0;

                for (unsigned int n = 0; n < min(nSearchInterval, (int64_t)nMaxStakeSearchInterval) && !fShieldedKernelFound && !fShutdown; n++)
                {
                    unsigned int nTimeTx = txNew.nTime - n;

                    if (fPinnedKernel)
                    {
                        nBlockTimeFrom = (unsigned int)((int64_t)nTimeTx - NULLSTAKE_PINNED_AGE);
                        nKernelTTP = nBlockTimeFrom;
                        nWeight = GetWeight((int64_t)nBlockTimeFrom, (int64_t)nTimeTx);
                    }

                    bool fKernelOk = false;
                    if (fUseNullStakeV2)
                    {
                        fKernelOk = CheckShieldedStakeKernelHashV2(nBits, nStakeModifier,
                                                                     nBlockTimeFrom, nTxPrevOffset,
                                                                     nKernelTTP, nVoutN,
                                                                     nTimeTx, wnote.note.nValue, nWeight);
                    }
                    else
                    {
                        fKernelOk = CheckShieldedStakeKernelHash(nBits, nStakeModifier,
                                                                   nBlockTimeFrom, nTxPrevOffset,
                                                                   nKernelTTP, nVoutN,
                                                                   nTimeTx, wnote.note.nValue, nWeight);
                    }

                    if (fKernelOk)
                    {
                        if (fDebug)
                            printf("CreateCoinStake() : NullStake%s kernel FOUND at n=%u\n",
                                   fUseNullStakeV2 ? " V2" : "", n);
                        fShieldedKernelFound = true;
                        txNew.nTime -= n;

                        txNew.nVersion = fUseNullStakeV2 ? SHIELDED_TX_VERSION_NULLSTAKE_V2 : SHIELDED_TX_VERSION_NULLSTAKE;
                        txNew.nPrivacyMode = PRIVACY_MODE_FULL;

                        txNew.vin.clear();

                        CShieldedSpendDescription stakeSpend;

                        if (wnote.note.vchBlind.empty())
                        {
                            wnote.note.GenerateBlindingFactor();
                            writeBackNote(wnote);
                        }

                        if (!wnote.note.GetPedersenCommitment(stakeSpend.cv))
                            continue;

                        if (!CreateBulletproofRangeProof(wnote.note.nValue, wnote.note.vchBlind,
                                                          stakeSpend.cv, stakeSpend.rangeProof))
                            continue;

                        // Note-bound nullifier once binding is active: a coinstake
                        // spend is consensus-checked against the binding proof like
                        // any other spend, and key-dependent derivations diverge
                        // between hot and cold staking of the same note.
                        if (!ApplyShieldedSpendNullifier(stakeSpend, wnote.note, fvk.nk,
                                                         pindexPrev->nHeight + 1 >= FORK_HEIGHT_NULLIFIER_BINDING))
                            continue;

                        {
                            CIncrementalMerkleTree tree;
                            if (!txdb.ReadShieldedTree(tree))
                                continue;
                            stakeSpend.anchor = tree.Root();

                            std::vector<CPedersenCommitment> vAllCommitments;
                            uint64_t nGlobalOutputIndex = 0;
                            std::string strSampleError;
                            if (!txdb.ReadBoundedLelantusCommitments(
                                    stakeSpend.cv, vAllCommitments,
                                    nGlobalOutputIndex, strSampleError))
                                continue;

                            CAnonymitySet anonSet;
                            if (!BuildAnonymitySet(stakeSpend.cv, vAllCommitments, stakeSpend.anchor,
                                                    pindexPrev->nHeight, anonSet))
                                continue;

                            int nRealIndex = anonSet.FindIndex(stakeSpend.cv);
                            if (nRealIndex < 0)
                                continue;

                            CLelantusProof lelantusProof;
                            int64_t nSerialIdx =
                                (pindexPrev->nHeight >= FORK_HEIGHT_SERIAL_V2)
                                    ? (int64_t)nGlobalOutputIndex : -1;
                            uint256 serial = ComputeLelantusSerial(sk.skSpend, wnote.note.rho, stakeSpend.cv, nSerialIdx);
                            if (!CreateLelantusProof(anonSet, nRealIndex, wnote.note.nValue,
                                                      wnote.note.vchBlind, serial, lelantusProof))
                                continue;

                            stakeSpend.vchLelantusProof = lelantusProof.vchProof;
                            stakeSpend.lelantusSerial = serial;
                            stakeSpend.vAnonSet = anonSet.vCommitments;
                        }

                        {
                            CCurveTree fcmpTree;
                            uint256 hashFCMPRoot = 0;
                            std::string strFCMPError;
                            if (!LoadWalletFCMPProofTree(txdb, pindexPrev->nHeight + 1,
                                                         fcmpTree, hashFCMPRoot, strFCMPError))
                            {
                                if (fDebug)
                                    printf("CreateCoinStake() : NullStake FCMP root unavailable: %s\n", strFCMPError.c_str());
                                continue;
                            }

                            int64_t nLeafIdx = fcmpTree.FindLeafIndex(stakeSpend.cv);
                            if (nLeafIdx < 0)
                                continue;

                            // Retired: the path-proof layer that produced this
                            // membership proof is gone, so the candidate is skipped.
                            continue;

                            stakeSpend.curveTreeRoot = hashFCMPRoot;
                        }

                        txNew.vShieldedSpend.push_back(stakeSpend);
                        if (fUseNullStakeV2)
                        {
                            CNullStakeKernelProofV2 kernelProofV2;
                            if (!CreateNullStakeKernelProofV2(wnote.note.nValue, wnote.note.vchBlind,
                                                              stakeSpend.cv, nBits,
                                                              nStakeModifier, nBlockTimeFrom,
                                                              nTxPrevOffset, nKernelTTP,
                                                              nVoutN, nTimeTx, kernelProofV2))
                                continue;
                            txNew.nullstakeProofV2 = kernelProofV2;
                        }
                        else
                        {
                            CNullStakeKernelProof kernelProof;
                            if (!CreateNullStakeKernelProof(wnote.note.nValue, wnote.note.vchBlind,
                                                            stakeSpend.cv, nBits, nWeight,
                                                            nStakeModifier, nBlockTimeFrom,
                                                            nTxPrevOffset, nKernelTTP,
                                                            nVoutN, nTimeTx, kernelProof))
                                continue;
                            txNew.nullstakeProof = kernelProof;
                        }

                        int64_t nTimeWeight = nWeight > 0 ? nWeight : 1;
                        uint64_t nCoinAge = (uint64_t)((wnote.note.nValue / COIN) * nTimeWeight / (24 * 60 * 60));
                        if (nCoinAge == 0) nCoinAge = 1; // Minimum 1 coin-day
                        // One subsidy, split at payment, from the shared function.
                        const CBlockSubsidySplit stakeSplit = CBlockSubsidySplit::ForBlock(
                            pindexPrev->nHeight + 1,
                            GetProofOfStakeReward(nCoinAge, 0, pindexPrev, 0), nFees,
                            CollateralnodeShare::Paid);
                        int64_t nReward = stakeSplit.PaidToBlock();
                        if (nReward <= 0)
                            continue;

                        std::vector<std::vector<unsigned char>> vInputBlinds;
                        std::vector<std::vector<unsigned char>> vOutputBlinds;
                        vInputBlinds.push_back(wnote.note.vchBlind);

                        {
                            CShieldedNote returnNote;
                            returnNote.addr = zAddr;
                            returnNote.nValue = wnote.note.nValue;
                            if (!RandNoteSeeds(returnNote))
                                return error("CreateCoinStake : RAND_bytes failed");
                            returnNote.GenerateBlindingFactor();

                            CPedersenCommitment returnCv;
                            returnNote.GetPedersenCommitment(returnCv);
                            CBulletproofRangeProof returnProof;
                            CreateBulletproofRangeProof(returnNote.nValue, returnNote.vchBlind, returnCv, returnProof);

                            CShieldedOutputDescription returnOutput;
                            returnOutput.cv = returnCv;
                            returnOutput.cmu = returnNote.GetCommitment();
                            returnOutput.rangeProof = returnProof;
                            EncryptShieldedNote(returnNote, zAddr, returnOutput.vchEphemeralKey, returnOutput.vchEncCiphertext);
                            EncryptShieldedNoteForSender(returnNote, sk.ovk, returnCv.GetHash(), returnOutput.cmu,
                                                          returnOutput.vchEphemeralKey, returnOutput.vchOutCiphertext);

                            txNew.vShieldedOutput.push_back(returnOutput);
                            vOutputBlinds.push_back(returnNote.vchBlind);
                        }

                        {
                            CShieldedNote rewardNote;
                            rewardNote.addr = zAddr;
                            rewardNote.nValue = nReward;
                            if (!RandNoteSeeds(rewardNote))
                                return error("CreateCoinStake : RAND_bytes failed");
                            rewardNote.GenerateBlindingFactor();

                            CPedersenCommitment rewardCv;
                            rewardNote.GetPedersenCommitment(rewardCv);
                            CBulletproofRangeProof rewardProof;
                            CreateBulletproofRangeProof(rewardNote.nValue, rewardNote.vchBlind, rewardCv, rewardProof);

                            CShieldedOutputDescription rewardOutput;
                            rewardOutput.cv = rewardCv;
                            rewardOutput.cmu = rewardNote.GetCommitment();
                            rewardOutput.rangeProof = rewardProof;
                            EncryptShieldedNote(rewardNote, zAddr, rewardOutput.vchEphemeralKey, rewardOutput.vchEncCiphertext);
                            EncryptShieldedNoteForSender(rewardNote, sk.ovk, rewardCv.GetHash(), rewardOutput.cmu,
                                                          rewardOutput.vchEphemeralKey, rewardOutput.vchOutCiphertext);

                            txNew.vShieldedOutput.push_back(rewardOutput);
                            vOutputBlinds.push_back(rewardNote.vchBlind);
                        }

                        txNew.nValueBalance = -nReward; // negative = value entering shielded pool

                        // CN payment must be added BEFORE the binding sighash is
                        // computed: it mutates vout and nValueBalance, which the
                        // sighash covers, so signing first would invalidate every
                        // coinstake whenever a CN payee resolves.
                        {
                            const bool bCNPayment =
                                CollateralnodePaymentsEnabledAtHeight(pindexPrev->nHeight + 1);

                            if (bCNPayment)
                            {
                                CScript cnPayee;
                                bool hasCNPayee = false;
                                if (collateralnodePayments.GetBlockPayee(pindexPrev->nHeight+1, cnPayee)) {
                                    hasCNPayee = true;
                                } else {
                                    int winningNode = GetCollateralnodeByRank(1);
                                    if (winningNode >= 0) {
                                        BOOST_FOREACH(PAIRTYPE(int, CCollateralNode*)& s, vecCollateralnodeScores)
                                        {
                                            if (s.first == winningNode) {
                                                cnPayee.SetDestination(s.second->pubkey.GetID());
                                                hasCNPayee = true;
                                                break;
                                            }
                                        }
                                    }
                                    if (!hasCNPayee) {
                                        std::string burnAddr = fTestNet ? "8TestXXXXXXXXXXXXXXXXXXXXXXXXbCvpq" : "INNXXXXXXXXXXXXXXXXXXXXXXXXXZeeDTw";
                                        CBitcoinAddress burnDest;
                                        burnDest.SetString(burnAddr);
                                        cnPayee = GetScriptForDestination(burnDest.Get());
                                        hasCNPayee = true;
                                    }
                                }

                                if (hasCNPayee) {
                                    int64_t cnPayment = stakeSplit.Collateralnode();
                                    if (cnPayment > 0 && cnPayment < nReward) {
                                        txNew.vout.push_back(CTxOut(cnPayment, cnPayee));
                                        txNew.nValueBalance += cnPayment;

                                        if (fDebug) {
                                            CTxDestination addr1;
                                            ExtractDestination(cnPayee, addr1);
                                            CBitcoinAddress addr2(addr1);
                                            printf("CreateCoinStake() : NullStake CN payment %" PRId64 " to %s\n",
                                                   cnPayment, addr2.ToString().c_str());
                                        }
                                    }
                                }
                            }
                        }

                        txNew.vShieldedSpend[0].nPlaintextValue = -1;
                        txNew.vShieldedSpend[0].vchPlaintextBlind.clear();
                        txNew.vShieldedOutput[0].nPlaintextValue = -1;
                        txNew.vShieldedOutput[0].vchPlaintextBlind.clear();
                        txNew.vShieldedOutput[1].nPlaintextValue = -1;
                        txNew.vShieldedOutput[1].vchPlaintextBlind.clear();

                        {
                            uint256 spendSighash = txNew.GetBindingSigHash();
                            if (!CreateSpendAuthSignature(sk.skSpend, spendSighash,
                                                           txNew.vShieldedSpend[0].vchRk,
                                                           txNew.vShieldedSpend[0].vchSpendAuthSig))
                                continue;

                            // Coinstake spends carry the same note-bound nullifier
                            // proof as ordinary spends (no consensus exemption).
                            std::vector<int64_t> vSpendValues(1, wnote.note.nValue);
                            std::vector<std::vector<unsigned char> > vSpendBlinds(1, wnote.note.vchBlind);
                            if (!FinalizeShieldedSpendBindings(txNew.vShieldedSpend, vSpendValues,
                                                               vSpendBlinds, spendSighash,
                                                               pindexPrev->nHeight + 1 >= FORK_HEIGHT_NULLIFIER_BINDING))
                                continue;

                            CBindingSignature bindingSig;
                            CreateBindingSignature(vInputBlinds, vOutputBlinds, spendSighash, bindingSig);
                            txNew.bindingSig.bindingSig = bindingSig;
                        }

                        if (fDebug)
                            printf("CreateCoinStake() : NullStake shielded stake found, value=%" PRId64 ", reward=%" PRId64 "\n",
                                   wnote.note.nValue, nReward);

                        wnote.fSpent = true;
                        writeBackNote(wnote);

                        OPENSSL_cleanse(&fvk, sizeof(fvk));

                        // Sign with skSpend (CheckBlockSignature verifies against vchRk = skSpend*G)
                        key.Set(sk.skSpend.begin(), sk.skSpend.end(), true);
                        if (!key.IsValid()) {
                            printf("CreateCoinStake() : NullStake block signing key invalid\n");
                            continue;
                        }

                        return true;
                    }
                }

                if (fShutdown)
                    return false;
            }
        }

        bool fTryNullStakeCold = (eStakingMode == STAKE_NULLSTAKE_COLD);
        if (fTryNullStakeCold && pindexPrev->nHeight + 1 >= FORK_HEIGHT_NULLSTAKE_V3)
        {
            LOCK2(cs_main, cs_shielded);  // Lock ordering: cs_main before cs_shielded

            if (mapColdStakeDelegations.empty())
            {
                if (fDebug) printf("CreateCoinStake() : NullStake V3 no delegations available\n");
                return false;
            }

            for (std::map<uint256, CColdStakeDelegation>::iterator dit = mapColdStakeDelegations.begin();
                 dit != mapColdStakeDelegations.end(); ++dit)
            {
                const CColdStakeDelegation& deleg = dit->second;

                uint256 skStake;
                if (deleg.vchSkStakeEnc.size() == 32)
                {
                    memcpy(skStake.begin(), deleg.vchSkStakeEnc.data(), 32);
                }
                else
                {
                    if (fDebug) printf("CreateCoinStake() : NullStake V3 cannot decrypt delegation key\n");
                    continue;
                }

                for (size_t ni = 0; ni < vShieldedNotes.size(); ni++)
                {
                    if (pindexPrev != pindexBest)
                        return false;

                    CShieldedWalletNote& wnote = vShieldedNotes[ni];
                    if (wnote.fSpent || wnote.note.nValue <= 0)
                        continue;

                    if (deleg.nDelegateAmount > 0 && wnote.note.nValue > deleg.nDelegateAmount)
                        continue;

                    if (wnote.nHeight <= 0)
                        continue;

                    CBlockIndex* pNoteBlock = NULL;
                    {
                        CBlockIndex* pTest = pindexPrev;
                        while (pTest && pTest->nHeight > wnote.nHeight)
                            pTest = pTest->pprev;
                        if (pTest && pTest->nHeight == wnote.nHeight)
                            pNoteBlock = pTest;
                    }
                    if (!pNoteBlock)
                        continue;

                    unsigned int nBlockTimeFrom = pNoteBlock->GetBlockTime();
                    if (nBlockTimeFrom + nStakeMinAge > txNew.nTime)
                        continue;

                    // V3 consensus (ConnectBlock) checks the proof modifier
                    // against pprev of the NEW block.
                    uint64_t nStakeModifier = pindexPrev->nStakeModifier;

                    int64_t nWeight = GetWeight((int64_t)nBlockTimeFrom, (int64_t)txNew.nTime);
                    unsigned int nTxPrevOffset = 0;
                    unsigned int nVoutN = wnote.nPosition;
                    // Pinned V3 kernels (consensus rule from FORK_HEIGHT_KERNEL_PINNING).
                    bool fPinnedKernel = (pindexPrev->nHeight + 1 >= FORK_HEIGHT_KERNEL_PINNING);
                    unsigned int nKernelTTP = pNoteBlock->nTime;
                    if (fPinnedKernel)
                        nVoutN = 0;

                    bool fShieldedKernelFound = false;
                    for (unsigned int n = 0; n < min(nSearchInterval, (int64_t)nMaxStakeSearchInterval) && !fShieldedKernelFound && !fShutdown; n++)
                    {
                        unsigned int nTimeTx = txNew.nTime - n;

                        if (fPinnedKernel)
                        {
                            nBlockTimeFrom = (unsigned int)((int64_t)nTimeTx - NULLSTAKE_PINNED_AGE);
                            nKernelTTP = nBlockTimeFrom;
                            nWeight = GetWeight((int64_t)nBlockTimeFrom, (int64_t)nTimeTx);
                        }

                        bool fKernelOk = CheckShieldedStakeKernelHashV3(nBits, nStakeModifier,
                                                                         nBlockTimeFrom, nTxPrevOffset,
                                                                         nKernelTTP, nVoutN,
                                                                         nTimeTx, wnote.note.nValue, nWeight);
                        if (fKernelOk)
                        {
                            if (fDebug)
                                printf("CreateCoinStake() : NullStake V3 cold stake kernel FOUND at n=%u\n", n);
                            fShieldedKernelFound = true;
                            txNew.nTime -= n;

                            txNew.nVersion = SHIELDED_TX_VERSION_NULLSTAKE_COLD;
                            txNew.nPrivacyMode = PRIVACY_MODE_FULL;
                            txNew.vin.clear();

                            CShieldedSpendDescription stakeSpend;

                            if (wnote.note.vchBlind.empty())
                                wnote.note.GenerateBlindingFactor();
                            if (!wnote.note.GetPedersenCommitment(stakeSpend.cv))
                                continue;
                            if (!CreateBulletproofRangeProof(wnote.note.nValue, wnote.note.vchBlind,
                                                              stakeSpend.cv, stakeSpend.rangeProof))
                                continue;

                            // Nullifier: with binding active it is note-bound (the
                            // canonical NF=r*G_nf tag), identical to what the owner's
                            // own spend would produce — a key-dependent derivation
                            // here lets the same note be spent once hot and once
                            // cold. Pre-binding falls back to the legacy skStake
                            // derivation (staker has no skSpend).
                            if (pindexPrev->nHeight + 1 >= FORK_HEIGHT_NULLIFIER_BINDING)
                            {
                                if (!ApplyShieldedSpendNullifier(stakeSpend, wnote.note, uint256(0), true))
                                    continue;
                            }
                            else
                            {
                                CHashWriter ssNk(SER_GETHASH, 0);
                                ssNk << std::string("Innova/ColdStake/Nk/v1");
                                ssNk << skStake;
                                uint256 nkCold = ssNk.GetHash();
                                stakeSpend.nullifier = wnote.note.GetNullifier(nkCold);
                            }

                            if (mapShieldedSpendingKeys.empty())
                                continue;
                            const CShieldedPaymentAddress& zAddr = mapShieldedSpendingKeys.begin()->first;
                            const CShieldedSpendingKey& sk = mapShieldedSpendingKeys.begin()->second;

                            {
                                CIncrementalMerkleTree tree;
                                if (!txdb.ReadShieldedTree(tree))
                                    continue;
                                stakeSpend.anchor = tree.Root();

                                std::vector<CPedersenCommitment> vAllCommitments;
                                uint64_t nGlobalOutputIndex = 0;
                                std::string strSampleError;
                                if (!txdb.ReadBoundedLelantusCommitments(
                                        stakeSpend.cv, vAllCommitments,
                                        nGlobalOutputIndex, strSampleError))
                                    continue;

                                CAnonymitySet anonSet;
                                if (!BuildAnonymitySet(stakeSpend.cv, vAllCommitments, stakeSpend.anchor,
                                                        pindexPrev->nHeight, anonSet))
                                    continue;

                                int nRealIndex = anonSet.FindIndex(stakeSpend.cv);
                                if (nRealIndex < 0)
                                    continue;

                                int64_t nSerialIdx =
                                    (pindexPrev->nHeight >= FORK_HEIGHT_SERIAL_V2)
                                        ? (int64_t)nGlobalOutputIndex : -1;
                                uint256 serial = ComputeLelantusSerial(skStake, wnote.note.rho, stakeSpend.cv, nSerialIdx);
                                CLelantusProof lelantusProof;
                                if (!CreateLelantusProof(anonSet, nRealIndex, wnote.note.nValue,
                                                          wnote.note.vchBlind, serial, lelantusProof))
                                    continue;

                                stakeSpend.vchLelantusProof = lelantusProof.vchProof;
                                stakeSpend.lelantusSerial = serial;
                                stakeSpend.vAnonSet = anonSet.vCommitments;
                            }

                            {
                                CCurveTree fcmpTree;
                                uint256 hashFCMPRoot = 0;
                                std::string strFCMPError;
                                if (!LoadWalletFCMPProofTree(txdb, pindexPrev->nHeight + 1,
                                                             fcmpTree, hashFCMPRoot, strFCMPError))
                                {
                                    if (fDebug)
                                        printf("CreateCoinStake() : NullStake V3 FCMP root unavailable: %s\n", strFCMPError.c_str());
                                    continue;
                                }

                                int64_t nLeafIdx = fcmpTree.FindLeafIndex(stakeSpend.cv);
                                if (nLeafIdx < 0)
                                    continue;

                                // Retired: the path-proof layer that produced this
                                // membership proof is gone, so the candidate is skipped.
                                continue;

                                stakeSpend.curveTreeRoot = hashFCMPRoot;
                            }

                            txNew.vShieldedSpend.push_back(stakeSpend);

                            std::vector<unsigned char> vchPkOwner = deleg.vchPkOwner;
                            if (vchPkOwner.size() != 33)
                            {
                                printf("CreateCoinStake() : NullStake V3 delegation missing owner pubkey\n");
                                continue;
                            }

                            CNullStakeKernelProofV3 kernelProofV3;
                            uint256 delegHash;
                            if (!ComputeNullStakeV3DelegationHash(wnote.note.nValue,
                                                                  deleg.vchPkStake,
                                                                  vchPkOwner,
                                                                  delegHash))
                                continue;
                            if (!CreateNullStakeKernelProofV3(wnote.note.nValue, wnote.note.vchBlind,
                                                              stakeSpend.cv, nBits,
                                                              nStakeModifier, nBlockTimeFrom,
                                                              nTxPrevOffset, nKernelTTP,
                                                              nVoutN, nTimeTx,
                                                              skStake, vchPkOwner, delegHash,
                                                              kernelProofV3))
                                continue;
                            txNew.nullstakeProofV3 = kernelProofV3;

                            uint64_t nCoinAge = 1;  // Conservative: matches consensus V3 validation
                            int64_t nReward = CBlockSubsidySplit::ForBlock(
                                pindexPrev->nHeight + 1,
                                GetProofOfStakeReward(nCoinAge, 0, pindexPrev, 0), nFees,
                                CollateralnodeShare::None).PaidToBlock();
                            if (nReward <= 0)
                                continue;

                            const CShieldedPaymentAddress& ownerZAddr = deleg.ownerAddr;
                            const uint256& ownerOvk = deleg.ownerOvk;

                            std::vector<std::vector<unsigned char>> vInputBlinds;
                            std::vector<std::vector<unsigned char>> vOutputBlinds;
                            vInputBlinds.push_back(wnote.note.vchBlind);

                            {
                                CShieldedNote returnNote;
                                returnNote.addr = ownerZAddr;
                                returnNote.nValue = wnote.note.nValue;
                                if (!RandNoteSeeds(returnNote))
                                    return error("CreateCoinStake : RAND_bytes failed");
                                returnNote.GenerateBlindingFactor();

                                CPedersenCommitment returnCv;
                                returnNote.GetPedersenCommitment(returnCv);
                                CBulletproofRangeProof returnProof;
                                CreateBulletproofRangeProof(returnNote.nValue, returnNote.vchBlind, returnCv, returnProof);

                                CShieldedOutputDescription returnOutput;
                                returnOutput.cv = returnCv;
                                returnOutput.cmu = returnNote.GetCommitment();
                                returnOutput.rangeProof = returnProof;
                                EncryptShieldedNote(returnNote, ownerZAddr, returnOutput.vchEphemeralKey, returnOutput.vchEncCiphertext);
                                EncryptShieldedNoteForSender(returnNote, ownerOvk, returnCv.GetHash(), returnOutput.cmu,
                                                              returnOutput.vchEphemeralKey, returnOutput.vchOutCiphertext);

                                txNew.vShieldedOutput.push_back(returnOutput);
                                vOutputBlinds.push_back(returnNote.vchBlind);
                            }

                            {
                                CShieldedNote rewardNote;
                                rewardNote.addr = ownerZAddr;
                                rewardNote.nValue = nReward;
                                if (!RandNoteSeeds(rewardNote))
                                    return error("CreateCoinStake : RAND_bytes failed");
                                rewardNote.GenerateBlindingFactor();

                                CPedersenCommitment rewardCv;
                                rewardNote.GetPedersenCommitment(rewardCv);
                                CBulletproofRangeProof rewardProof;
                                CreateBulletproofRangeProof(rewardNote.nValue, rewardNote.vchBlind, rewardCv, rewardProof);

                                CShieldedOutputDescription rewardOutput;
                                rewardOutput.cv = rewardCv;
                                rewardOutput.cmu = rewardNote.GetCommitment();
                                rewardOutput.rangeProof = rewardProof;
                                EncryptShieldedNote(rewardNote, ownerZAddr, rewardOutput.vchEphemeralKey, rewardOutput.vchEncCiphertext);
                                EncryptShieldedNoteForSender(rewardNote, ownerOvk, rewardCv.GetHash(), rewardOutput.cmu,
                                                              rewardOutput.vchEphemeralKey, rewardOutput.vchOutCiphertext);

                                txNew.vShieldedOutput.push_back(rewardOutput);
                                vOutputBlinds.push_back(rewardNote.vchBlind);
                            }

                            txNew.nValueBalance = -nReward;

                            // (staker doesn't have owner's skSpend; skStake is the delegated authority)
                            {
                                uint256 spendSighash = txNew.GetBindingSigHash();
                                if (!CreateSpendAuthSignature(skStake, spendSighash,
                                                               txNew.vShieldedSpend[0].vchRk,
                                                               txNew.vShieldedSpend[0].vchSpendAuthSig))
                                    continue;

                                // Coinstake spends carry the same note-bound nullifier
                                // proof as ordinary spends (no consensus exemption).
                                std::vector<int64_t> vSpendValues(1, wnote.note.nValue);
                                std::vector<std::vector<unsigned char> > vSpendBlinds(1, wnote.note.vchBlind);
                                if (!FinalizeShieldedSpendBindings(txNew.vShieldedSpend, vSpendValues,
                                                                   vSpendBlinds, spendSighash,
                                                                   pindexPrev->nHeight + 1 >= FORK_HEIGHT_NULLIFIER_BINDING))
                                    continue;

                                CBindingSignature bindingSig;
                                CreateBindingSignature(vInputBlinds, vOutputBlinds, spendSighash, bindingSig);
                                txNew.bindingSig.bindingSig = bindingSig;
                            }

                            txNew.vShieldedSpend[0].nPlaintextValue = -1;
                            txNew.vShieldedSpend[0].vchPlaintextBlind.clear();
                            txNew.vShieldedOutput[0].nPlaintextValue = -1;
                            txNew.vShieldedOutput[0].vchPlaintextBlind.clear();
                            txNew.vShieldedOutput[1].nPlaintextValue = -1;
                            txNew.vShieldedOutput[1].vchPlaintextBlind.clear();

                            if (fDebug)
                                printf("CreateCoinStake() : NullStake V3 cold stake found, value=%" PRId64 ", reward=%" PRId64 "\n",
                                       wnote.note.nValue, nReward);

                            wnote.fSpent = true;

                            key.Set(skStake.begin(), skStake.end(), true);
                            if (!key.IsValid()) {
                                printf("CreateCoinStake() : NullStake V3 block signing key invalid\n");
                                continue;
                            }

                            OPENSSL_cleanse(skStake.begin(), 32);
                            return true;
                        }
                    }

                    if (fShutdown)
                        return false;
                }
            }
        }
        return false;
    }

    BOOST_FOREACH(PAIRTYPE(const CWalletTx*, unsigned int) pcoin, setCoins)
    {
        // Attempt to add more inputs
        // Only add coins of the same key/address as kernel
        if (txNew.vout.size() == 2 && ((pcoin.first->vout[pcoin.second].scriptPubKey == scriptPubKeyKernel || pcoin.first->vout[pcoin.second].scriptPubKey == txNew.vout[1].scriptPubKey))
            && pcoin.first->GetHash() != txNew.vin[0].prevout.hash)
        {
            int64_t nTimeWeight = GetWeight((int64_t)pcoin.first->nTime, (int64_t)txNew.nTime);

            // Stop adding more inputs if already too many inputs
            if (txNew.vin.size() >= 100)
                break;
            // Stop adding more inputs if value is already pretty significant
            if (nCredit >= nStakeCombineThreshold)
                break;
            // Stop adding inputs if reached reserve limit
            if (nCredit + pcoin.first->vout[pcoin.second].nValue > nBalance - nReserveBalance)
                break;
            // Do not add additional significant input
            if (pcoin.first->vout[pcoin.second].nValue >= nStakeCombineThreshold)
                continue;
            // Do not add input that is still too young
            if (nTimeWeight < nStakeMinAge)
                continue;

            txNew.vin.push_back(CTxIn(pcoin.first->GetHash(), pcoin.second));
            nCredit += pcoin.first->vout[pcoin.second].nValue;
            vwtxPrev.push_back(pcoin.first);
        }
    }

    // Calculate coin age reward. One subsidy, split at payment: the split object
    // below is the only source of both the credit and the collateralnode leg, so
    // this wallet cannot size a share the validator will not agree with.
    uint64_t nCoinAge = 0;
    {
        CTxDB txdb("r");
        if (!txNew.GetCoinAge(txdb, nCoinAge, nCandidateHeight))
            return error("CreateCoinStake() : failed to calculate coin age");
    }
    const CBlockSubsidySplit stakeSplit = CBlockSubsidySplit::ForBlock(
        pindexPrev->nHeight + 1, GetProofOfStakeReward((int64_t)nCoinAge, 0, pindexPrev, 0),
        nFees, CollateralnodeShare::Paid);
    if (stakeSplit.PaidToBlock() <= 0)
        return false;
    nCredit += stakeSplit.PaidToBlock();

	// Collateralnode Payments
    int payments = 1;
    // start collateralnode payments
    const bool bCollateralNodePayment =
        CollateralnodePaymentsEnabledAtHeight(pindexPrev->nHeight + 1);
    if(fDebug) { printf("CreateCoinStake() : Collateralnode Payments = %i!\n", bCollateralNodePayment); }

    CScript payee;
    bool hasPayment = false;
    if(bCollateralNodePayment) {
        if(!collateralnodePayments.GetBlockPayee(pindexPrev->nHeight+1, payee)){
            int winningNode = GetCollateralnodeByRank(1);
                if(winningNode >= 0){
                    BOOST_FOREACH(PAIRTYPE(int, CCollateralNode*)& s, vecCollateralnodeScores)
                    {
                        if (s.first == winningNode)
                        {
                            payee.SetDestination(s.second->pubkey.GetID());
                            break;
                        }
                    }
                } else {
                    if(fDebug) { printf("CreateCoinStake() : Failed to detect collateralnode to pay\n"); }
                    // collateralnodes are in-eligible for payment, burn the coins in-stead
                    std::string burnAddress;
                    if (fTestNet) burnAddress = "8TestXXXXXXXXXXXXXXXXXXXXXXXXbCvpq";
                    else burnAddress = "INNXXXXXXXXXXXXXXXXXXXXXXXXXZeeDTw";
                    CBitcoinAddress burnDestination;
                    burnDestination.SetString(burnAddress);
                    payee = GetScriptForDestination(burnDestination.Get());
                }
        }
        hasPayment = true; // Payment target resolved (CN, winner, or burn)
    }

    if(hasPayment){
        payments = txNew.vout.size() + 1;
        txNew.vout.resize(payments);

        txNew.vout[payments-1].scriptPubKey = payee;
        txNew.vout[payments-1].nValue = 0;

        CTxDestination address1;
        ExtractDestination(payee, address1);
        CBitcoinAddress address2(address1);

        if(fDebug) { printf("CreateCoinStake() : Collateralnode payment to %s\n", address2.ToString().c_str()); }
    }

    int64_t blockValue = nCredit;
    // The collateralnode leg of the same split the credit above came from.
    int64_t collateralnodePayment = stakeSplit.Collateralnode();


    // Set output amount
    if (!hasPayment && txNew.vout.size() == 3) // 2 stake outputs, stake was split, no collateralnode payment
    {
        if(fDebug) { printf("CreateCoinStake() : 2 stake outputs, No MN payment!\n"); }
        txNew.vout[1].nValue = (blockValue / 2 / CENT) * CENT;
        txNew.vout[2].nValue = blockValue - txNew.vout[1].nValue;
    }
    else if(hasPayment && txNew.vout.size() == 4) // 2 stake outputs, stake was split, plus a collateralnode payment
    {
        if(fDebug) { printf("CreateCoinStake() : 2 stake outputs, Split stake, with MN payment\n"); }
        txNew.vout[payments-1].nValue = collateralnodePayment;
        blockValue -= collateralnodePayment;
        txNew.vout[1].nValue = (blockValue / 2 / CENT) * CENT;
        txNew.vout[2].nValue = blockValue - txNew.vout[1].nValue;
    }
    else if(!hasPayment && txNew.vout.size() == 2) // only 1 stake output, was not split, no collateralnode payment
    {
        if(fDebug) { printf("CreateCoinStake() : 1 Stake output, No MN payment!\n"); }
        txNew.vout[1].nValue = blockValue;
    }
    else if(hasPayment && txNew.vout.size() == 3) // only 1 stake output, was not split, plus a collateralnode payment
    {
        if(fDebug) { printf("CreateCoinStake() : 1 stake output, With MN payment!\n"); }
        txNew.vout[payments-1].nValue = collateralnodePayment;
        blockValue -= collateralnodePayment;
        txNew.vout[1].nValue = blockValue;
    }

    // Sign
    int nIn = 0;
    BOOST_FOREACH(const CWalletTx* pcoin, vwtxPrev)
    {
        if (!SignSignature(*this, *pcoin, txNew, nIn++))
            return error("CreateCoinStake() : failed to sign coinstake");
    }

    // Limit size
    unsigned int nBytes = ::GetSerializeSize(txNew, SER_NETWORK, PROTOCOL_VERSION);
    if (nBytes >= MAX_BLOCK_SIZE_GEN/5)
        return error("CreateCoinStake() : exceeded coinstake size limit");

    // Successfully generated coinstake
    return true;
}


// Call after CreateTransaction unless you want to abort
bool CWallet::CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey)
{

    if (!wtxNew.CheckTransaction())
    {
        printf("CommitTransaction: CheckTransaction() failed %s\n", wtxNew.GetHash().ToString().c_str());
        {
            LOCK(cs_wallet);
            for (std::vector<COutPoint>::iterator it = wtxNew.vReservedCoins.begin();
                 it != wtxNew.vReservedCoins.end(); ++it)
            {
                UnlockCoin(*it);
            }
            wtxNew.vReservedCoins.clear();
        }
        return false;
    };

    mapValue_t mapNarr;
    if (stealthAddresses.size() > 0 && !fDisableStealth) FindStealthTransactions(wtxNew, mapNarr);

    bool fIsMine = false;
    if (wtxNew.nVersion == ANON_TXN_VERSION)
    {
        LOCK2(cs_main, cs_wallet);
        CWalletDB walletdb(strWalletFile, "cr+");
        CTxDB txdb("cr+");

        walletdb.TxnBegin();
        txdb.TxnBegin();
        std::vector<std::map<uint256, CWalletTx>::iterator> vUpdatedTxns;
        if (!ProcessAnonTransaction(&walletdb, &txdb, wtxNew, wtxNew.hashBlock, fIsMine, mapNarr, vUpdatedTxns))
        {
            printf("CommitTransaction: ProcessAnonTransaction() failed %s\n", wtxNew.GetHash().ToString().c_str());
            walletdb.TxnAbort();
            txdb.TxnAbort();
            for (std::vector<COutPoint>::iterator it = wtxNew.vReservedCoins.begin();
                 it != wtxNew.vReservedCoins.end(); ++it)
            {
                UnlockCoin(*it);
            }
            wtxNew.vReservedCoins.clear();
            return false;
        } else
        {
            walletdb.TxnCommit();
            txdb.TxnCommit();
            for (std::vector<std::map<uint256, CWalletTx>::iterator>::iterator it = vUpdatedTxns.begin();
                it != vUpdatedTxns.end(); ++it)
                NotifyTransactionChanged(this, (*it)->first, CT_UPDATED);
        };
    };

    if (!mapNarr.empty())
    {
        BOOST_FOREACH(const PAIRTYPE(string,string)& item, mapNarr)
            wtxNew.mapValue[item.first] = item.second;
    };

    {
        LOCK2(cs_main, cs_wallet);
        printf("CommitTransaction:\n%s", wtxNew.ToString().c_str());
        {
            // This is only to keep the database open to defeat the auto-flush for the
            // duration of this scope.  This is the only place where this optimization
            // maybe makes sense; please don't do it anywhere else.
            CWalletDB* pwalletdb = fFileBacked ? new CWalletDB(strWalletFile,"r") : NULL;

            // Take key pair from key pool so it won't be used again
            reservekey.KeepKey();

            // Add tx to wallet, because if it has change it's also ours,
            // otherwise just for transaction history.
            AddToWallet(wtxNew);

            // Mark old coins as spent
            set<CWalletTx*> setCoins;
            BOOST_FOREACH(const CTxIn& txin, wtxNew.vin)
            {
                if (wtxNew.nVersion == ANON_TXN_VERSION
                    && txin.IsAnonInput())
                    continue;
                std::map<uint256, CWalletTx>::iterator mi = mapWallet.find(txin.prevout.hash);
                if (mi == mapWallet.end())
                    continue;
                CWalletTx &coin = mi->second;
                coin.BindWallet(this);
                coin.MarkSpent(txin.prevout.n);
                coin.WriteToDisk();
                NotifyTransactionChanged(this, coin.GetHash(), CT_UPDATED);
				vMintingWalletUpdated.push_back(coin.GetHash());
            }

            for (std::vector<COutPoint>::iterator it = wtxNew.vReservedCoins.begin();
                 it != wtxNew.vReservedCoins.end(); ++it)
            {
                UnlockCoin(*it);
            }
            wtxNew.vReservedCoins.clear();

            if (fFileBacked)
                delete pwalletdb;
        }

        // Track how many getdata requests our transaction gets
        mapRequestCount[wtxNew.GetHash()] = 0;

        // Broadcast
        if (!wtxNew.AcceptToMemoryPool())
        {
            // This must not fail. The transaction has already been signed and recorded.
            printf("CommitTransaction() : Error: Transaction not valid\n");
            for (std::vector<COutPoint>::iterator it = wtxNew.vReservedCoins.begin();
                 it != wtxNew.vReservedCoins.end(); ++it)
            {
                UnlockCoin(*it);
            }
            wtxNew.vReservedCoins.clear();
            return false;
        }
        wtxNew.RelayWalletTransaction();
    }
    return true;
}

string CWallet::SendMoney(CScript scriptPubKey, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, bool fAskFee)
{
    CReserveKey reservekey(this);
    int64_t nFeeRequired;

    if (IsLocked())
    {
        string strError = _("Error: Wallet locked, unable to create transaction  ");
        printf("SendMoney() : %s", strError.c_str());
        return strError;
    }
    if (fWalletUnlockStakingOnly)
    {
        string strError = _("Error: Wallet unlocked for staking only, unable to create transaction.");
        printf("SendMoney() : %s", strError.c_str());
        return strError;
    }
    if (!CreateTransaction(scriptPubKey, nValue, sNarr, wtxNew, reservekey, nFeeRequired))
    {
        string strError;
        if (nValue + nFeeRequired > GetBalance())
            strError = strprintf(_("Error: This transaction requires a transaction fee of at least %s because of its amount, complexity, or use of recently received funds  "), FormatMoney(nFeeRequired).c_str());
        else
            strError = _("Error: Transaction creation failed  ");
        printf("SendMoney() : %s", strError.c_str());
        return strError;
    }

    if (fAskFee && !uiInterface.ThreadSafeAskFee(nFeeRequired, _("Sending...")))
        return "ABORTED";

    if (!CommitTransaction(wtxNew, reservekey))
        return _("Error: The transaction was rejected.  This might happen if some of the coins in your wallet were already spent, such as if you used a copy of wallet.dat and coins were spent in the copy but not marked as spent here.");

    return "";
}


string CWallet::SendMoneyToDestination(const CTxDestination& address, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, bool fAskFee)
{
    // Check amount
    if (nValue <= 0)
        return _("Invalid amount");
    if (nValue + nTransactionFee > GetBalance())
        return _("Insufficient funds");

    if (sNarr.length() > 24)
        return _("Narration must be 24 characters or less.");

    // Parse Bitcoin address
    CScript scriptPubKey;
    scriptPubKey.SetDestination(address);

    return SendMoney(scriptPubKey, nValue, sNarr, wtxNew, fAskFee);
}

int64_t CWallet::GetTotalValue(std::vector<CTxIn> vCoins) {
    int64_t nTotalValue = 0;
    CWalletTx wtx;
    BOOST_FOREACH(CTxIn i, vCoins){
        if (mapWallet.count(i.prevout.hash))
        {
            CWalletTx& wtx = mapWallet[i.prevout.hash];
            if(i.prevout.n < wtx.vout.size()){
                nTotalValue += wtx.vout[i.prevout.n].nValue;
            }
        } else {
            printf("GetTotalValue -- Couldn't find transaction\n");
        }
    }
    return nTotalValue;
}

DBErrors CWallet::LoadWallet(bool& fFirstRunRet)
{
    if (!fFileBacked)
        return DB_LOAD_OK;
    fFirstRunRet = false;
    DBErrors nLoadWalletRet = CWalletDB(strWalletFile,"cr+").LoadWallet(this);
    if (nLoadWalletRet == DB_NEED_REWRITE)
    {
        if (CDB::Rewrite(strWalletFile, "\x04pool"))
        {
            LOCK(cs_wallet);
            setKeyPool.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // the requires a new key.
        }
    }

    if (nLoadWalletRet != DB_LOAD_OK)
        return nLoadWalletRet;
    std::string collateralError;
    if (!RefreshPrivacyVNextCollateralLocks(collateralError)) return DB_LOAD_FAIL;
    fFirstRunRet = !vchDefaultKey.IsValid();

    if (!StartWalletDBFlushThread(strWalletFile))
        return DB_LOAD_FAIL;
    return DB_LOAD_OK;
}

DBErrors CWallet::ZapWalletTx()
{
    if (!fFileBacked)
        return DB_LOAD_OK;
    DBErrors nZapWalletTxRet = CWalletDB(strWalletFile,"cr+").ZapWalletTx(this);
    if (nZapWalletTxRet == DB_NEED_REWRITE)
    {
        if (CDB::Rewrite(strWalletFile, "\x04pool"))
        {
            LOCK(cs_wallet);
            setKeyPool.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // Users will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nZapWalletTxRet != DB_LOAD_OK)
        return nZapWalletTxRet;

    return DB_LOAD_OK;
}

//I n n o v a
bool CWallet::SetAddressBookName(const CTxDestination& address, const string& strName)
{
    bool fOwned;
    ChangeType nMode;
    {
        LOCK(cs_wallet); // mapAddressBook
        std::map<CTxDestination, std::string>::iterator mi = mapAddressBook.find(address);
        nMode = (mi == mapAddressBook.end()) ? CT_NEW : CT_UPDATED;
        fOwned = ::IsMine(*this, address);

        mapAddressBook[address] = strName;
    }

    if (fOwned)
    {
        const CBitcoinAddress& caddress = address;
        SecureMsgWalletKeyChanged(caddress.ToString(), strName, nMode);
    }
    NotifyAddressBookChanged(this, address, strName, fOwned, nMode);

    if (!fFileBacked)
        return false;
    return CWalletDB(strWalletFile).WriteName(CBitcoinAddress(address).ToString(), strName);
}

bool CWallet::DelAddressBookName(const CTxDestination& address)
{
    {
        LOCK(cs_wallet); // mapAddressBook

        mapAddressBook.erase(address);
    }

    bool fOwned = ::IsMine(*this, address);
    string sName = "";
    if (fOwned)
    {
        const CBitcoinAddress& caddress = address;
        SecureMsgWalletKeyChanged(caddress.ToString(), sName, CT_DELETED);
    }
    NotifyAddressBookChanged(this, address, "", fOwned, CT_DELETED);

    if (!fFileBacked)
        return false;
    return CWalletDB(strWalletFile).EraseName(CBitcoinAddress(address).ToString());
}

/*
void CWallet::PrintWallet(const CBlock& block)
{
    {
        LOCK(cs_wallet);
        if (block.IsProofOfWork() && mapWallet.count(block.vtx[0].GetHash()))
        {
            CWalletTx& wtx = mapWallet[block.vtx[0].GetHash()];
            printf("    mine:  %d  %d  %" PRId64"", wtx.GetDepthInMainChain(), wtx.GetBlocksToMaturity(), FormatMoney(wtx.GetCredit()).c_str());
        }
        if (block.IsProofOfStake() && mapWallet.count(block.vtx[1].GetHash()))
        {
            CWalletTx& wtx = mapWallet[block.vtx[1].GetHash()];
            printf("    stake: %d  %d  %" PRId64"", wtx.GetDepthInMainChain(), wtx.GetBlocksToMaturity(), FormatMoney(wtx.GetCredit()).c_str());
         }

    }
    printf("\n");
}
*/

bool CWallet::GetTransaction(const uint256 &hashTx, CWalletTx& wtx)
{
    {
        LOCK(cs_wallet);
        map<uint256, CWalletTx>::iterator mi = mapWallet.find(hashTx);
        if (mi != mapWallet.end())
        {
            wtx = (*mi).second;
            return true;
        }
    }
    return false;
}

bool CWallet::SetDefaultKey(const CPubKey &vchPubKey)
{
    if (fFileBacked)
    {
        if (!CWalletDB(strWalletFile).WriteDefaultKey(vchPubKey))
            return false;
    }
    vchDefaultKey = vchPubKey;
    return true;
}

bool GetWalletFile(CWallet* pwallet, string &strWalletFileOut)
{
    if (!pwallet->fFileBacked)
        return false;
    strWalletFileOut = pwallet->strWalletFile;
    return true;
}

//
// Mark old keypool keys as used,
// and generate all new keys
//
bool CWallet::NewKeyPool()
{
    {
        LOCK(cs_wallet);
        CWalletDB walletdb(strWalletFile);
        BOOST_FOREACH(int64_t nIndex, setKeyPool)
        {
            walletdb.ErasePool(nIndex);
            nKeyPoolIndexHigh = std::max(nKeyPoolIndexHigh, nIndex);
        }
        setKeyPool.clear();
        nKeyPoolResetBelow = nKeyPoolIndexHigh + 1;

        if (IsLocked())
            return false;

		    int64_t nKeys;

        nKeys = max(GetArg("-keypool", 100), (int64_t)0);

        // Above any index still reserved, so a late ReturnKey cannot collide.
        const int64_t nFirst = nKeyPoolIndexHigh + 1;
        for (int i = 0; i < nKeys; i++)
        {
            int64_t nIndex = nFirst + i;
            if (!walletdb.WritePool(nIndex, CKeyPool(GenerateNewKey())))
                return false;
            setKeyPool.insert(nIndex);
            nKeyPoolIndexHigh = std::max(nKeyPoolIndexHigh, nIndex);
        }
        printf("CWallet::NewKeyPool wrote %" PRId64" new keys\n", nKeys);
    }
    return true;
}

bool CWallet::TopUpKeyPool(unsigned int nSize)
{
    {
        LOCK(cs_wallet);

        if (IsLocked())
            return false;

        CWalletDB walletdb(strWalletFile);

        // Top up key pool
        unsigned int nTargetSize;

        if (nSize > 0)
            nTargetSize = nSize;
        else
            nTargetSize = max(GetArg("-keypool", 100), (int64_t)0);

        while (setKeyPool.size() < (nTargetSize + 1))
        {
            int64_t nEnd = 1;
            if (!setKeyPool.empty())
                nEnd = *(--setKeyPool.end()) + 1;
            nEnd = std::max(nEnd, nKeyPoolIndexHigh + 1);
            if (!walletdb.WritePool(nEnd, CKeyPool(GenerateNewKey())))
                throw runtime_error("TopUpKeyPool() : writing generated key failed");
            setKeyPool.insert(nEnd);
            nKeyPoolIndexHigh = std::max(nKeyPoolIndexHigh, nEnd);
            printf("keypool added key %" PRId64", size=%" PRIszu"\n", nEnd, setKeyPool.size());

			if(!fSuccessfullyLoaded) {
			    double dProgress = nEnd / 10.f;
                std::string strMsg = strprintf(_("Loading Wallet... (Generating Keys: %3.2f %%)"), dProgress);
                uiInterface.InitMessage(strMsg);
			}
        }
    }
    return true;
}

void CWallet::ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool)
{
    nIndex = -1;
    keypool.vchPubKey = CPubKey();
    {
        LOCK(cs_wallet);

        if (!IsLocked())
            TopUpKeyPool();

        // Get the oldest key
        if(setKeyPool.empty())
            return;

        CWalletDB walletdb(strWalletFile);

        nIndex = *(setKeyPool.begin());
        setKeyPool.erase(setKeyPool.begin());
        nKeyPoolIndexHigh = std::max(nKeyPoolIndexHigh, nIndex);
        if (!walletdb.ReadPool(nIndex, keypool))
            throw runtime_error("ReserveKeyFromKeyPool() : read failed");
        if (!HaveKey(keypool.vchPubKey.GetID()))
            throw runtime_error("ReserveKeyFromKeyPool() : unknown key in key pool");
    
        if (!keypool.vchPubKey.IsValid())
            throw runtime_error("ReserveKeyFromKeyPool() : invalid key in key pool");
        if (fDebug && GetBoolArg("-printkeypool"))
            printf("keypool reserve %" PRId64"\n", nIndex);
    }
}

int64_t CWallet::AddReserveKey(const CKeyPool& keypool)
{
    {
        LOCK2(cs_main, cs_wallet);
        CWalletDB walletdb(strWalletFile);

        int64_t nIndex = 1 + std::max(setKeyPool.empty() ? 0 : *(--setKeyPool.end()), nKeyPoolIndexHigh);
        nKeyPoolIndexHigh = nIndex;
        if (!walletdb.WritePool(nIndex, keypool))
            throw runtime_error("AddReserveKey() : writing added key failed");
        setKeyPool.insert(nIndex);
        return nIndex;
    }
    return -1;
}

void CWallet::KeepKey(int64_t nIndex)
{
    // Remove from key pool
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile);
        walletdb.ErasePool(nIndex);
    }
    if(fDebug)
        printf("keypool keep %" PRId64"\n", nIndex);
}

void CWallet::ReturnKey(int64_t nIndex)
{
    // Return to key pool
    {
        LOCK(cs_wallet);
        // Reserved before a NewKeyPool: the pool it came from was replaced.
        if (nIndex < nKeyPoolResetBelow)
        {
            if (fFileBacked)
                CWalletDB(strWalletFile).ErasePool(nIndex);
            return;
        }
        CKeyPool keypool;
        if (fFileBacked && !CWalletDB(strWalletFile).ReadPool(nIndex, keypool))
            return;
        setKeyPool.insert(nIndex);
    }
    if(fDebug)
        printf("keypool return %" PRId64"\n", nIndex);
}

bool CWallet::GetKeyFromPool(CPubKey& result, bool fAllowReuse)
{
    int64_t nIndex = 0;
    CKeyPool keypool;
    {
        LOCK(cs_wallet);
        ReserveKeyFromKeyPool(nIndex, keypool);
        if (nIndex == -1)
        {
            if (fAllowReuse && vchDefaultKey.IsValid())
            {
                result = vchDefaultKey;
                return true;
            }
            if (IsLocked()) return false;
            result = GenerateNewKey();
            return true;
        }
        KeepKey(nIndex);
        result = keypool.vchPubKey;
    }
    return true;
}

bool CWallet::WriteCoinbaseKeys(CWalletDB* pdb)
{
    if (!fFileBacked)
        return true;
    if (pdb)
        return pdb->WriteCoinbaseKeys(vCoinbaseRing, nCoinbaseRingPos, coinbaseHDKey);
    return CWalletDB(strWalletFile).WriteCoinbaseKeys(vCoinbaseRing, nCoinbaseRingPos, coinbaseHDKey);
}

bool CWallet::GetCoinbaseKey(CKeyID& keyID, std::string& strError)
{
    LOCK(cs_wallet);
    strError.clear();
    if (hdChainRecord.IsPresent())
    {
        if (coinbaseHDKey == CKeyID() && !IsLocked() && IsPrivacyVNextSeedUnlocked())
        {
            try
            {
                coinbaseHDKey = GenerateNewKey(HD_CHAIN_EXTERNAL).GetID();
                fCoinbaseKeysDirty = true;
            }
            catch (const std::exception& e)
            {
                strError = e.what();
            }
        }
        if (fCoinbaseKeysDirty)
            fCoinbaseKeysDirty = !WriteCoinbaseKeys();
        if (coinbaseHDKey != CKeyID())
        {
            keyID = coinbaseHDKey;
            return true;
        }
    }
    else if (fCoinbaseKeysDirty)
        fCoinbaseKeysDirty = !WriteCoinbaseKeys();
    const bool fHD = hdChainRecord.IsPresent();

    if (!fCoinbaseRingChecked)
    {
        fCoinbaseRingChecked = true;
        const size_t nLoaded = vCoinbaseRing.size();
        std::vector<CKeyID> vHeld;
        BOOST_FOREACH(const CKeyID& id, vCoinbaseRing)
            if (HaveKey(id) && (!fHD || mapHDExternalIndex.count(id)))
                vHeld.push_back(id);
        if (vHeld.size() != nLoaded)
        {
            printf("GetCoinbaseKey: dropped %u ring keys not held or not phrase-derived\n",
                   (unsigned int)(nLoaded - vHeld.size()));
            vCoinbaseRing.swap(vHeld);
            nCoinbaseRingPos = 0;
            WriteCoinbaseKeys();
        }
    }
    if (vCoinbaseRing.size() < COINBASE_RING_SIZE)
    {
        size_t nBefore = vCoinbaseRing.size();
        while (vCoinbaseRing.size() < COINBASE_RING_SIZE)
        {
            int64_t nIndex = -1;
            CKeyPool keypool;
            ReserveKeyFromKeyPool(nIndex, keypool);
            if (nIndex == -1)
                break;
            KeepKey(nIndex);
            vCoinbaseRing.push_back(keypool.vchPubKey.GetID());
        }
        if (vCoinbaseRing.size() != nBefore)
            WriteCoinbaseKeys();
    }
    if (vCoinbaseRing.empty())
    {
        if (vchDefaultKey.IsValid() && (!fHD || mapHDExternalIndex.count(vchDefaultKey.GetID())))
        {
            keyID = vchDefaultKey.GetID();
            strError = "keypool empty, mining to the default key: unlock the wallet to refill it";
            if (!fCoinbaseFallbackLogged)
                printf("GetCoinbaseKey: %s\n", strError.c_str());
            fCoinbaseFallbackLogged = true;
            return true;
        }
        strError = "keypool empty: unlock the wallet to mine to it";
        return false;
    }
    strError.clear();
    keyID = vCoinbaseRing[nCoinbaseRingPos % vCoinbaseRing.size()];
    return true;
}

int64_t CWallet::GetOldestKeyPoolTime()
{
    int64_t nIndex = 0;
    CKeyPool keypool;
    ReserveKeyFromKeyPool(nIndex, keypool);
    if (nIndex == -1)
        return GetTime();
    ReturnKey(nIndex);
    return keypool.nTime;
}

std::map<CTxDestination, int64_t> CWallet::GetAddressBalances()
{
    map<CTxDestination, int64_t> balances;

    {
        LOCK(cs_wallet);
        BOOST_FOREACH(PAIRTYPE(uint256, CWalletTx) walletEntry, mapWallet)
        {
            CWalletTx *pcoin = &walletEntry.second;

            if (!pcoin->IsFinal() || !pcoin->IsTrusted())
                continue;

            if ((pcoin->IsCoinBase() || pcoin->IsCoinStake()) && pcoin->GetBlocksToMaturity() > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain();
            if (nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? 0 : 1))
                continue;

            for (unsigned int i = 0; i < pcoin->vout.size(); i++)
            {
                CTxDestination addr;
                if (!IsMine(pcoin->vout[i]))
                    continue;
                if(!ExtractDestination(pcoin->vout[i].scriptPubKey, addr))
                    continue;

                int64_t n = pcoin->IsSpent(i) ? 0 : pcoin->vout[i].nValue;

                if (!balances.count(addr))
                    balances[addr] = 0;
                balances[addr] += n;
            }
        }
    }

    return balances;
}

set< set<CTxDestination> > CWallet::GetAddressGroupings()
{
    AssertLockHeld(cs_wallet); // mapWallet
    set< set<CTxDestination> > groupings;
    set<CTxDestination> grouping;

    BOOST_FOREACH(PAIRTYPE(uint256, CWalletTx) walletEntry, mapWallet)
    {
        CWalletTx *pcoin = &walletEntry.second;

        if (pcoin->vin.size() > 0)
        {
            bool any_mine = false;
            // group all input addresses with each other
            BOOST_FOREACH(CTxIn txin, pcoin->vin)
            {
                CTxDestination address;
                if (!IsMine(txin)) /* If this input isn't mine, ignore it */
                    continue;
                if(!ExtractDestination(mapWallet[txin.prevout.hash].vout[txin.prevout.n].scriptPubKey, address))
                    continue;
                grouping.insert(address);
                any_mine = true;
            }

            // group change with input addresses
            if (any_mine) {
            BOOST_FOREACH(CTxOut txout, pcoin->vout)
                if (IsChange(txout))
                {
                    CTxDestination txoutAddr;
                    if(!ExtractDestination(txout.scriptPubKey, txoutAddr))
                        continue;
                    grouping.insert(txoutAddr);
                }
            }
            if (grouping.size() > 0) {
                groupings.insert(grouping);
                grouping.clear();
            }
        }

        // group lone addrs by themselves
        for (unsigned int i = 0; i < pcoin->vout.size(); i++)
            if (IsMine(pcoin->vout[i]))
            {
                CTxDestination address;
                if(!ExtractDestination(pcoin->vout[i].scriptPubKey, address))
                    continue;
                grouping.insert(address);
                groupings.insert(grouping);
                grouping.clear();
            }
    }

    set< set<CTxDestination>* > uniqueGroupings; // a set of pointers to groups of addresses
    map< CTxDestination, set<CTxDestination>* > setmap;  // map addresses to the unique group containing it
    BOOST_FOREACH(set<CTxDestination> grouping, groupings)
    {
        // make a set of all the groups hit by this new group
        set< set<CTxDestination>* > hits;
        map< CTxDestination, set<CTxDestination>* >::iterator it;
        BOOST_FOREACH(CTxDestination address, grouping)
            if ((it = setmap.find(address)) != setmap.end())
                hits.insert((*it).second);

        // merge all hit groups into a new single group and delete old groups
        set<CTxDestination>* merged = new set<CTxDestination>(grouping);
        BOOST_FOREACH(set<CTxDestination>* hit, hits)
        {
            merged->insert(hit->begin(), hit->end());
            uniqueGroupings.erase(hit);
            delete hit;
        }
        uniqueGroupings.insert(merged);

        // update setmap
        BOOST_FOREACH(CTxDestination element, *merged)
            setmap[element] = merged;
    }

    set< set<CTxDestination> > ret;
    BOOST_FOREACH(set<CTxDestination>* uniqueGrouping, uniqueGroupings)
    {
        ret.insert(*uniqueGrouping);
        delete uniqueGrouping;
    }

    return ret;
}

// ppcoin: check 'spent' consistency between wallet and txindex
// ppcoin: fix wallet spent state according to txindex
void CWallet::FixSpentCoins(int& nMismatchFound, int64_t& nBalanceInQuestion, bool fCheckOnly)
{
    nMismatchFound = 0;
    nBalanceInQuestion = 0;

    // A spender still in the mempool has no txindex entry yet; the coin is not lost.
    std::set<COutPoint> setMempoolSpent;
    {
        LOCK(mempool.cs);
        for (std::map<COutPoint, CInPoint>::const_iterator it = mempool.mapNextTx.begin();
             it != mempool.mapNextTx.end(); ++it)
            setMempoolSpent.insert(it->first);
    }

    LOCK(cs_wallet);
    vector<CWalletTx*> vCoins;
    vCoins.reserve(mapWallet.size());
    for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        vCoins.push_back(&(*it).second);

    CTxDB txdb("r");
    BOOST_FOREACH(CWalletTx* pcoin, vCoins)
    {
        // Find the corresponding transaction index
        CTxIndex txindex;
        if (!txdb.ReadTxIndex(pcoin->GetHash(), txindex))
            continue;
        for (unsigned int n=0; n < pcoin->vout.size(); n++)
        {
            if (IsMine(pcoin->vout[n]) && pcoin->IsSpent(n) && (txindex.vSpent.size() <= n || txindex.vSpent[n].IsNull())
                && !setMempoolSpent.count(COutPoint(pcoin->GetHash(), n)))
            {
                printf("FixSpentCoins found lost coin %s INN %s[%d], %s\n",
                    FormatMoney(pcoin->vout[n].nValue).c_str(), pcoin->GetHash().ToString().c_str(), n, fCheckOnly? "repair not attempted" : "repairing");
                nMismatchFound++;
                nBalanceInQuestion += pcoin->vout[n].nValue;
                if (!fCheckOnly)
                {
                    pcoin->MarkUnspent(n);
                    pcoin->WriteToDisk();
                }
            }
            else if (IsMine(pcoin->vout[n]) && !pcoin->IsSpent(n) && (txindex.vSpent.size() > n && !txindex.vSpent[n].IsNull()))
            {
                printf("FixSpentCoins found spent coin %s INN %s[%d], %s\n",
                    FormatMoney(pcoin->vout[n].nValue).c_str(), pcoin->GetHash().ToString().c_str(), n, fCheckOnly? "repair not attempted" : "repairing");
                nMismatchFound++;
                nBalanceInQuestion += pcoin->vout[n].nValue;
                if (!fCheckOnly)
                {
                    pcoin->MarkSpent(n);
                    pcoin->WriteToDisk();
                }
            }
        }
    }
}

// ppcoin: disable transaction (only for coinstake)
bool CWallet::DisableTransactionChecked(const CTransaction& tx,
                                        std::string& strErrorOut)
{
    strErrorOut.clear();
    if (!tx.IsCoinStake() || !IsFromMe(tx))
        return true; // only disconnecting coinstake requires marking input unspent

    LOCK(cs_wallet);
    BOOST_FOREACH(const CTxIn& txin, tx.vin)
    {
        if (tx.nVersion == ANON_TXN_VERSION
            && txin.IsAnonInput())
            continue;
        map<uint256, CWalletTx>::iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.vout.size() && IsMine(prev.vout[txin.prevout.n]))
            {
                prev.MarkUnspent(txin.prevout.n);
                if (!prev.WriteToDisk())
                {
                    strErrorOut = strprintf("failed to persist disconnected coinstake input %s:%u",
                                            txin.prevout.hash.ToString().substr(0, 20).c_str(),
                                            txin.prevout.n);
                    return false;
                }
            }
        }
    }
    return true;
}

void CWallet::DisableTransaction(const CTransaction& tx)
{
    std::string strError;
    if (!DisableTransactionChecked(tx, strError))
        error("CWallet::DisableTransaction() : %s", strError.c_str());
}

bool CReserveKey::GetReservedKey(CPubKey& pubkey)
{
    if (nIndex == -1)
    {
        CKeyPool keypool;
        pwallet->ReserveKeyFromKeyPool(nIndex, keypool);
        if (nIndex != -1)
            vchPubKey = keypool.vchPubKey;
        else {
            if (pwallet->vchDefaultKey.IsValid()) {
                printf("CReserveKey::GetReservedKey(): Warning: Using default key instead of a new key, top up your keypool!");
                vchPubKey = pwallet->vchDefaultKey;
            } else
                return false;
        }
    }

    if (!vchPubKey.IsValid())
        return false;
    pubkey = vchPubKey;
    return true;
}

void CReserveKey::KeepKey()
{
    if (nIndex != -1)
        pwallet->KeepKey(nIndex);
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CReserveKey::ReturnKey()
{
    if (nIndex != -1)
        pwallet->ReturnKey(nIndex);
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CWallet::GetAllReserveKeys(set<CKeyID>& setAddress) const
{
    setAddress.clear();

    CWalletDB walletdb(strWalletFile);

    LOCK2(cs_main, cs_wallet);
    BOOST_FOREACH(const int64_t& id, setKeyPool)
    {
        CKeyPool keypool;
        if (!walletdb.ReadPool(id, keypool))
            throw runtime_error("GetAllReserveKeyHashes() : read failed");
    
        if (!keypool.vchPubKey.IsValid())
            throw runtime_error("GetAllReserveKeyHashes() : invalid key in key pool");
        CKeyID keyID = keypool.vchPubKey.GetID();
        if (!HaveKey(keyID))
            throw runtime_error("GetAllReserveKeyHashes() : unknown key in key pool");
        setAddress.insert(keyID);
    }
}

void CWallet::UpdatedTransaction(const uint256 &hashTx)
{
    {
        LOCK(cs_wallet);
        // Only notify UI if this transaction is in this wallet
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(hashTx);
        if (mi != mapWallet.end())
            NotifyTransactionChanged(this, hashTx, CT_UPDATED);
			vMintingWalletUpdated.push_back(hashTx);
    }
}

void CWallet::GetKeyBirthTimes(std::map<CKeyID, int64_t> &mapKeyBirth) const {
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    mapKeyBirth.clear();

    // get birth times for keys with metadata
    for (std::map<CKeyID, CKeyMetadata>::const_iterator it = mapKeyMetadata.begin(); it != mapKeyMetadata.end(); it++)
        if (it->second.nCreateTime)
            mapKeyBirth[it->first] = it->second.nCreateTime;

    // map in which we'll infer heights of other keys
    CBlockIndex *pindexMax = FindBlockByHeight(std::max(0, nBestHeight - 144)); // the tip can be reorganised; use a 144-block safety margin
    std::map<CKeyID, CBlockIndex*> mapKeyFirstBlock;
    std::set<CKeyID> setKeys;
    GetKeys(setKeys);
    BOOST_FOREACH(const CKeyID &keyid, setKeys) {
        if (mapKeyBirth.count(keyid) == 0)
            mapKeyFirstBlock[keyid] = pindexMax;
    }
    setKeys.clear();

    // if there are no such keys, we're done
    if (mapKeyFirstBlock.empty())
        return;

    // find first block that affects those keys, if there are any left
    std::vector<CKeyID> vAffected;
    for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); it++) {
        // iterate over all wallet transactions...
        const CWalletTx &wtx = (*it).second;
        std::map<uint256, CBlockIndex*>::const_iterator blit = mapBlockIndex.find(wtx.hashBlock);
        if (blit != mapBlockIndex.end() && blit->second->IsInMainChain()) {
            // ... which are already in a block
            int nHeight = blit->second->nHeight;
            BOOST_FOREACH(const CTxOut &txout, wtx.vout) {
                // iterate over all their outputs
                ::ExtractAffectedKeys(*this, txout.scriptPubKey, vAffected);
                BOOST_FOREACH(const CKeyID &keyid, vAffected) {
                    // ... and all their affected keys
                    std::map<CKeyID, CBlockIndex*>::iterator rit = mapKeyFirstBlock.find(keyid);
                    if (rit != mapKeyFirstBlock.end() && nHeight < rit->second->nHeight)
                        rit->second = blit->second;
                }
                vAffected.clear();
            }
        }
    }

    // Extract block timestamps for those keys
    for (std::map<CKeyID, CBlockIndex*>::const_iterator it = mapKeyFirstBlock.begin(); it != mapKeyFirstBlock.end(); it++)
        mapKeyBirth[it->first] = it->second->nTime - 7200; // block times can be 2h off
}

bool CWallet::AddAdrenalineNodeConfig(CAdrenalineNodeConfig nodeConfig)
{
    bool rv = CWalletDB(strWalletFile).WriteAdrenalineNodeConfig(nodeConfig.sAddress, nodeConfig);
    if(rv)
	uiInterface.NotifyAdrenalineNodeChanged(nodeConfig);

    return rv;
}

static int GetRingSigSize(int rsType, int nRingSize)
{
    switch(rsType)
    {
        case RING_SIG_1:
            return 2 + (ec_compressed_size + ec_secret_size + ec_secret_size) * nRingSize;
        case RING_SIG_2:
            return 2 + ec_secret_size + (ec_compressed_size + ec_secret_size) * nRingSize;
        default:
            printf("Unknown ring signature type.\n");
            return 0;
    };
};

static uint8_t *GetRingSigPkStart(int rsType, int nRingSize, uint8_t *pStart)
{
    switch(rsType)
    {
        case RING_SIG_1:
            return pStart + 2;
        case RING_SIG_2:
            return pStart + 2 + ec_secret_size + ec_secret_size * nRingSize;
        default:
            printf("Unknown ring signature type.\n");
            return 0;
    };
}

static int GetBlockHeightFromHash(const uint256& blockHash)
{
    if (blockHash == 0)
        return 0;

    std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(blockHash);
    if (mi == mapBlockIndex.end())
        return 0;
    return mi->second->nHeight;

    return 0;
}

bool CWallet::UpdateAnonTransaction(CTxDB* ptxdb, const CTransaction& tx, const uint256& blockHash)
{
    uint256 txnHash = tx.GetHash();
    if (fDebugRingSig)
        printf("UpdateAnonTransaction() tx: %s\n", txnHash.GetHex().c_str());

    // Canonical ao/ki records are committed by ConnectBlock before wallet
    // replay.  A repeated wallet callback may observe them, but must never
    // author or repair chain state.
    const int nNewHeight = GetBlockHeightFromHash(blockHash);
    if (!ptxdb || blockHash == 0 || nNewHeight <= 0)
        return false;

    for (uint32_t i = 0; i < tx.vin.size(); ++i)
    {
        const CTxIn& txin = tx.vin[i];
        if (!txin.IsAnonInput())
            continue;

        ec_point vchImage;
        txin.ExtractKeyImage(vchImage);
        CKeyImageSpent spentKeyImage;
        if (ptxdb->ReadKeyImageStatus(vchImage, spentKeyImage) !=
                TXDB_READ_FOUND ||
            spentKeyImage.txnHash != txnHash ||
            spentKeyImage.inputNo != i ||
            !MoneyRange(spentKeyImage.nValue))
        {
            printf("UpdateAnonTransaction(): input %u chain key image is missing/corrupt/mismatched.\n",
                   i);
            return false;
        }
    }

    for (uint32_t i = 0; i < tx.vout.size(); ++i)
    {
        const CTxOut& txout = tx.vout[i];
        if (!txout.IsAnonOutput())
            continue;

        const CPubKey pkCoin = txout.ExtractAnonPk();
        const COutPoint expectedOutpoint(txnHash, i);
        CAnonOutput ao;
        if (ptxdb->ReadAnonOutputStatus(pkCoin, ao) !=
                TXDB_READ_FOUND ||
            ao.outpoint != expectedOutpoint ||
            ao.nValue != txout.nValue ||
            ao.nBlockHeight != nNewHeight ||
            ao.nCompromised != 0)
        {
            printf("UpdateAnonTransaction(): output %u chain record is missing/corrupt/mismatched.\n",
                   i);
            return false;
        }

        mapAnonOutputStats[ao.nValue].updateDepth(nNewHeight, ao.nValue);
    }

    return true;
}


bool CWallet::UndoAnonTransaction(const CTransaction& tx)
{
    if (fDebugRingSig)
        printf("UndoAnonTransaction() tx: %s\n", tx.GetHash().GetHex().c_str());
    // -- undo transaction - used if block is unlinked / txn didn't commit

    LOCK2(cs_main, cs_wallet);

    uint256 txnHash = tx.GetHash();

    CWalletDB walletdb(strWalletFile, "cr+");

    for (unsigned int i = 0; i < tx.vin.size(); ++i)
    {
        const CTxIn& txin = tx.vin[i];

        if (!txin.IsAnonInput())
            continue;

        ec_point vchImage;
        txin.ExtractKeyImage(vchImage);

        COwnedAnonOutput oao;
        if (walletdb.ReadOwnedAnonOutput(vchImage, oao))
        {
            if (fDebugRingSig)
                printf("UndoAnonTransaction(): input %d keyimage %s found in wallet (owned).\n", i, HexStr(vchImage).c_str());

            std::map<uint256, CWalletTx>::iterator mi = mapWallet.find(oao.outpoint.hash);
            if (mi == mapWallet.end())
            {
                printf("UndoAnonTransaction(): Error input %d prev txn not in mapwallet %s .\n", i, oao.outpoint.hash.ToString().c_str());
                return false;
            };

            CWalletTx& inTx = (*mi).second;
            if (oao.outpoint.n >= inTx.vout.size())
            {
                printf("UndoAnonTransaction(): bad wtx %s\n", oao.outpoint.hash.ToString().c_str());
                return false;
            } else
            if (inTx.IsSpent(oao.outpoint.n))
            {
                printf("UndoAnonTransaction(): found spent coin %s\n", oao.outpoint.hash.ToString().c_str());


                inTx.MarkUnspent(oao.outpoint.n);
                if (!walletdb.WriteTx(oao.outpoint.hash, inTx))
                {
                    printf("UndoAnonTransaction(): input %d WriteTx failed %s.\n", i, HexStr(vchImage).c_str());
                    return false;
                };
                inTx.MarkDirty(); // recalc balances
                NotifyTransactionChanged(this, oao.outpoint.hash, CT_UPDATED);
            };

            oao.fSpent = false;
            if (!walletdb.WriteOwnedAnonOutput(vchImage, oao))
            {
                printf("UndoAnonTransaction(): input %d WriteOwnedAnonOutput failed %s.\n", i, HexStr(vchImage).c_str());
                return false;
            };
        };
    };


    for (uint32_t i = 0; i < tx.vout.size(); ++i)
    {
        const CTxOut& txout = tx.vout[i];

        if (!txout.IsAnonOutput())
            continue;

        const CPubKey pkCoin = txout.ExtractAnonPk();
        CKeyID  ckCoinId  = pkCoin.GetID();

        // -- only in db if owned
        walletdb.EraseLockedAnonOutput(ckCoinId);

        std::vector<uint8_t> vchImage;

        if (!walletdb.ReadOwnedAnonOutputLink(pkCoin, vchImage))
        {
            printf("ReadOwnedAnonOutputLink(): %u failed - output wasn't owned.\n", i);
            continue;
        };

        if (!walletdb.EraseOwnedAnonOutput(vchImage))
        {
            printf("EraseOwnedAnonOutput(): %u failed.\n", i);
            continue;
        };

        if (!walletdb.EraseOwnedAnonOutputLink(pkCoin))
        {
            printf("EraseOwnedAnonOutputLink(): %u failed.\n", i);
            continue;
        };
    };


    if (mapWallet.count(txnHash) && !walletdb.EraseTx(txnHash))
    {
        printf("UndoAnonTransaction() EraseTx %s failed.\n", txnHash.ToString().c_str());
        return false;
    };

    mapWallet.erase(txnHash);

    return true;
};

bool CWallet::ProcessAnonTransaction(CWalletDB* pwdb, CTxDB* ptxdb, const CTransaction& tx, const uint256& blockHash, bool& fIsMine, mapValue_t& mapNarr, std::vector<std::map<uint256, CWalletTx>::iterator>& vUpdatedTxns)
{
    uint256 txnHash = tx.GetHash();

    if (fDebugRingSig)
        printf("ProcessAnonTransaction() tx: %s\n", txnHash.GetHex().c_str());

    // -- must hold cs_main and cs_wallet lock
    //    txdb and walletdb must be in a transaction (no commit if fail)

    for (uint32_t i = 0; i < tx.vin.size(); ++i)
    {
        const CTxIn& txin = tx.vin[i];

        if (!txin.IsAnonInput())
            continue;

        ec_point vchImage;
        txin.ExtractKeyImage(vchImage);

        CKeyImageSpent spentKeyImage;
        const TxDBReadStatus chainStatus =
            ptxdb->ReadKeyImageStatus(vchImage, spentKeyImage);
        if (chainStatus == TXDB_READ_ERROR)
        {
            printf("ProcessAnonTransaction(): chain key image is corrupt/unreadable.\n");
            return false;
        }
        bool fHaveKeyImage = chainStatus == TXDB_READ_FOUND;
        if (blockHash == 0)
        {
            // A locally-created tx reaches here before AcceptToMemoryPool; mempool
            // admission owns the relay index. Verify the record only if admission
            // already happened (inbound-relay path).
            CKeyImageSpent relayKeyImage;
            if (!fHaveKeyImage &&
                mempool.lookupKeyImage(vchImage, relayKeyImage))
            {
                spentKeyImage = relayKeyImage;
                fHaveKeyImage = true;
            }
        }
        if ((blockHash != 0 && !fHaveKeyImage) ||
            (fHaveKeyImage &&
             (spentKeyImage.txnHash != txnHash ||
              spentKeyImage.inputNo != i ||
              !MoneyRange(spentKeyImage.nValue))))
        {
            printf("ProcessAnonTransaction(): input %u key image is missing or mismatched.\n",
                   i);
            return false;
        }


        COwnedAnonOutput oao;
        if (pwdb->ReadOwnedAnonOutput(vchImage, oao))
        {
            if (fDebugRingSig)
                printf("ProcessAnonTransaction(): input %d keyimage %s found in wallet (owned).\n", i, HexStr(vchImage).c_str());

            std::map<uint256, CWalletTx>::iterator mi = mapWallet.find(oao.outpoint.hash);
            if (mi == mapWallet.end())
            {
                printf("ProcessAnonTransaction(): Error input %d prev txn not in mapwallet %s .\n", i, oao.outpoint.hash.ToString().c_str());
                return false;
            };

            CWalletTx& inTx = (*mi).second;
            if (oao.outpoint.n >= inTx.vout.size())
            {
                printf("ProcessAnonTransaction(): bad wtx %s\n", oao.outpoint.hash.ToString().c_str());
                return false;
            } else
            if (!inTx.IsSpent(oao.outpoint.n))
            {
                printf("ProcessAnonTransaction(): found spent coin %s\n", oao.outpoint.hash.ToString().c_str());

                inTx.MarkSpent(oao.outpoint.n);
                if (!pwdb->WriteTx(oao.outpoint.hash, inTx))
                {
                    printf("ProcessAnonTransaction(): input %d WriteTx failed %s.\n", i, HexStr(vchImage).c_str());
                    return false;
                };

                inTx.MarkDirty();           // recalc balances
                vUpdatedTxns.push_back(mi); // notify updates outside db txn
            };

            if (!oao.fSpent)
            {
                oao.fSpent = true;
                if (!pwdb->WriteOwnedAnonOutput(vchImage, oao))
                {
                    printf("ProcessAnonTransaction(): input %d WriteOwnedAnonOutput failed %s.\n", i, HexStr(vchImage).c_str());
                    return false;
                }
            }
        }
    }

    ec_secret sSpendR;
    ec_secret sSpend;
    ec_secret sScan;
    ec_secret sShared;

    ec_point pkExtracted;

    std::vector<uint8_t> vchEphemPK;
    std::vector<uint8_t> vchDataB;
    std::vector<uint8_t> vchENarr;

    std::vector<std::vector<uint8_t> > vPrevMatch;
    char cbuf[256];

    try { vchEphemPK.resize(ec_compressed_size); } catch (std::exception& e)
    {
        printf("Error: vchEphemPK.resize threw: %s.\n", e.what());
        return false;
    };

    int nBlockHeight = GetBlockHeightFromHash(blockHash);

    for (uint32_t i = 0; i < tx.vout.size(); ++i)
    {
        const CTxOut& txout = tx.vout[i];

        if (!txout.IsAnonOutput())
            continue;

        const CScript &s = txout.scriptPubKey;

        const CPubKey pkCoin = txout.ExtractAnonPk();
        CKeyID  ckCoinId  = pkCoin.GetID();

        COutPoint outpoint = COutPoint(tx.GetHash(), i);

        CAnonOutput ao;
        const TxDBReadStatus outputStatus =
            ptxdb->ReadAnonOutputStatus(pkCoin, ao);
        if (outputStatus == TXDB_READ_ERROR)
        {
            printf("ProcessAnonTransaction(): chain anon output is corrupt/unreadable.\n");
            return false;
        }
        if (blockHash != 0)
        {
            if (outputStatus != TXDB_READ_FOUND ||
                ao.outpoint != outpoint ||
                ao.nValue != txout.nValue ||
                ao.nBlockHeight != nBlockHeight ||
                ao.nCompromised != 0)
            {
                printf("ProcessAnonTransaction(): confirmed output %u chain record is missing/mismatched.\n",
                       i);
                return false;
            }
        }
        else if (outputStatus == TXDB_READ_FOUND)
        {
            printf("ProcessAnonTransaction(): unconfirmed output conflicts with chain state.\n");
            return false;
        }

        memcpy(&vchEphemPK[0], &s[2+ec_compressed_size+2], ec_compressed_size);

        bool fOwnOutput = false;
        CPubKey cpkE;
        std::set<CStealthAddress>::iterator it;
        for (it = stealthAddresses.begin(); it != stealthAddresses.end(); ++it)
        {
            if (it->scan_secret.size() != ec_secret_size)
                continue; // stealth address is not owned

            memcpy(&sScan.e[0], &it->scan_secret[0], ec_secret_size);

            if (StealthSecret(sScan, vchEphemPK, it->spend_pubkey, sShared, pkExtracted) != 0)
            {
                printf("StealthSecret failed.\n");
                continue;
            };

            cpkE = CPubKey(pkExtracted);

            if (!cpkE.IsValid()
                || cpkE != pkCoin)
                continue;
            fOwnOutput = true;
            break;
        };

        if (!fOwnOutput)
            continue;

        if (fDebugRingSig)
            printf("anon output match tx, no %s, %u\n", txnHash.GetHex().c_str(), i);

        fIsMine = true; // mark tx to be added to wallet

        int lenENarr = 0;
        if (s.size() > MIN_ANON_OUT_SIZE)
            lenENarr = s[2+ec_compressed_size+1 + ec_compressed_size+1];

        if (lenENarr > 0)
        {
            if (fDebugRingSig)
                printf("Processing encrypted narration of %d bytes\n", lenENarr);

            try { vchENarr.resize(lenENarr); } catch (std::exception& e)
            {
                printf("Error: vchENarr.resize threw: %s.\n", e.what());
                continue;
            };
            memcpy(&vchENarr[0], &s[2+ec_compressed_size+1+ec_compressed_size+2], lenENarr);

            SecMsgCrypter crypter;
            crypter.SetKey(&sShared.e[0], &vchEphemPK[0]);
            std::vector<uint8_t> vchNarr;
            if (!crypter.Decrypt(&vchENarr[0], vchENarr.size(), vchNarr))
            {
                printf("Decrypt narration failed.\n");
                continue;
            };
            std::string sNarr = std::string(vchNarr.begin(), vchNarr.end());

            snprintf(cbuf, sizeof(cbuf), "n_%u", i);
            mapNarr[cbuf] = sNarr;
        };

        if (IsLocked())
        {
            std::vector<uint8_t> vchEmpty;
            CWalletDB *pwalletdbEncryptionOld = pwalletdbEncryption;
            pwalletdbEncryption = pwdb; // HACK, pass pdb to AddCryptedKey
            AddCryptedKey(cpkE, vchEmpty);
            pwalletdbEncryption = pwalletdbEncryptionOld;

            if (fDebugRingSig)
                printf("Wallet locked, adding key without secret.\n");

            std::string sSxAddr = it->Encoded();
            std::string sLabel = std::string("ao ") + sSxAddr.substr(0, 16) + "...";
            SetAddressBookName(ckCoinId, sLabel);

            CPubKey cpkEphem(vchEphemPK);
            CPubKey cpkScan(it->scan_pubkey);
            CLockedAnonOutput lockedAo(cpkEphem, cpkScan, COutPoint(txnHash, i));
            if (!pwdb->WriteLockedAnonOutput(ckCoinId, lockedAo))
            {
                CBitcoinAddress coinAddress(ckCoinId);
                printf("WriteLockedAnonOutput failed for %s\n", coinAddress.ToString().c_str());
            };
        } else
        {
            if (it->spend_secret.size() != ec_secret_size)
                continue;
            memcpy(&sSpend.e[0], &it->spend_secret[0], ec_secret_size);


            if (StealthSharedToSecretSpend(sShared, sSpend, sSpendR) != 0)
            {
                printf("StealthSharedToSecretSpend() failed.\n");
                continue;
            };


            ec_point pkTestSpendR;
            if (SecretToPublicKey(sSpendR, pkTestSpendR) != 0)
            {
                printf("SecretToPublicKey() failed.\n");
                continue;
            };

            CSecret vchSecret;
            vchSecret.resize(ec_secret_size);

            memcpy(&vchSecret[0], &sSpendR.e[0], ec_secret_size);
            CKey ckey;

            try {
                ckey.Set(vchSecret.begin(), vchSecret.end(), true);
                //ckey.SetSecret(vchSecret, true);
            } catch (std::exception& e)
            {
                printf("ckey.SetSecret() threw: %s.\n", e.what());
                continue;
            };

            if (!ckey.IsValid())
            {
                printf("Reconstructed key is invalid.\n");
                continue;
            };

            CPubKey cpkT = ckey.GetPubKey();
            if (!cpkT.IsValid()
                || cpkT != pkCoin)
            {
                printf("cpkT is invalid.\n");
                continue;
            };

            if (fDebugRingSig)
            {
                CBitcoinAddress coinAddress(ckCoinId);
                printf("Adding key %s.\n", coinAddress.ToString().c_str());
            };

            if (!AddKeyInDBTxn(pwdb, ckey))
            {
                printf("AddKeyInDBTxn failed.\n");
                continue;
            };

            // TODO: groupings?
            std::string sSxAddr = it->Encoded();
            std::string sLabel = std::string("ao ") + sSxAddr.substr(0, 16) + "...";
            SetAddressBookName(ckCoinId, sLabel);


            // -- store keyImage
            ec_point pkImage;
            if (generateKeyImage(pkTestSpendR, sSpendR, pkImage) != 0)
            {
                printf("generateKeyImage() failed.\n");
                continue;
            };

            bool fSpentAOut = false;
            bool fInMemPool;
            CKeyImageSpent kis;
            if (GetKeyImage(ptxdb, pkImage, kis, fInMemPool)
                && !fInMemPool) // shouldn't be possible for kis to be in mempool here
            {
                fSpentAOut = true;
            };

            COwnedAnonOutput oao(outpoint, fSpentAOut);

            if (!pwdb->WriteOwnedAnonOutput(pkImage, oao)
                || !pwdb->WriteOwnedAnonOutputLink(pkCoin, pkImage))
            {
                printf("WriteOwnedAnonOutput() failed.\n");
                continue;
            };

            if (fDebugRingSig)
                printf("Adding anon output to wallet: %s.\n", HexStr(pkImage).c_str());
        };
    };


    return true;
};

bool CWallet::GetAnonChangeAddress(CStealthAddress& sxAddress)
{
    // return owned stealth address to send anon change to.
    // TODO: make an option

    std::set<CStealthAddress>::iterator it;
    for (it = stealthAddresses.begin(); it != stealthAddresses.end(); ++it)
    {
        if (it->scan_secret.size() < 1)
            continue; // stealth address is not owned

        sxAddress = *it;
        return true;
    };

    return false;
};


bool CWallet::CreateStealthOutput(CStealthAddress* sxAddress, int64_t nValue, std::string& sNarr, std::vector<std::pair<CScript, int64_t> >& vecSend, std::map<int, std::string>& mapNarr, std::string& sError)
{
    if (fDebugRingSig)
        printf("CreateAnonOutputs()\n");

    if (!sxAddress)
    {
        sError = "!sxAddress, todo.";
        return false;
    };

    ec_secret ephem_secret;
    ec_secret secretShared;
    ec_point pkSendTo;
    ec_point ephem_pubkey;

    if (GenerateRandomSecret(ephem_secret) != 0)
    {
        sError = "GenerateRandomSecret failed.";
        return false;
    };

    if (StealthSecret(ephem_secret, sxAddress->scan_pubkey, sxAddress->spend_pubkey, secretShared, pkSendTo) != 0)
    {
        sError = "Could not generate receiving public key.";
        return false;
    };

    CPubKey cpkTo(pkSendTo);
    if (!cpkTo.IsValid())
    {
        sError = "Invalid public key generated.";
        return false;
    };

    CKeyID ckidTo = cpkTo.GetID();

    CBitcoinAddress addrTo(ckidTo);

    if (SecretToPublicKey(ephem_secret, ephem_pubkey) != 0)
    {
        sError = "Could not generate ephem public key.";
        return false;
    };

    if (fDebug)
    {
        printf("CreateStealthOutput() to generated pubkey %" PRIszu": %s\n", pkSendTo.size(), HexStr(pkSendTo).c_str());
        printf("hash %s\n", addrTo.ToString().c_str());
        printf("ephem_pubkey %" PRIszu": %s\n", ephem_pubkey.size(), HexStr(ephem_pubkey).c_str());
    };

    std::vector<unsigned char> vchENarr;
    if (sNarr.length() > 0)
    {
        SecMsgCrypter crypter;
        crypter.SetKey(&secretShared.e[0], &ephem_pubkey[0]);

        if (!crypter.Encrypt((uint8_t*)&sNarr[0], sNarr.length(), vchENarr))
        {
            sError = "Narration encryption failed.";
            return false;
        };

        if (vchENarr.size() > MAX_STEALTH_NARRATION_SIZE)
        {
            sError = "Encrypted narration is too long.";
            return false;
        };
    };


    CScript scriptPubKey;
    scriptPubKey.SetDestination(addrTo.Get());

    vecSend.push_back(make_pair(scriptPubKey, nValue));

    CScript scriptP = CScript() << OP_RETURN << ephem_pubkey;
    if (vchENarr.size() > 0)
        scriptP = scriptP << OP_RETURN << vchENarr;

    vecSend.push_back(make_pair(scriptP, 0));

    // TODO: shuffle change later?
    if (vchENarr.size() > 0)
    {
        for (unsigned int k = 0; k < vecSend.size(); ++k)
        {
            if (vecSend[k].first != scriptPubKey
                || vecSend[k].second != nValue)
                continue;

            mapNarr[k] = sNarr;
            break;
        };
    };

    return true;
};

bool CWallet::CreateAnonOutputs(CStealthAddress* sxAddress, int64_t nValue, std::string& sNarr, std::vector<std::pair<CScript, int64_t> >& vecSend, CScript& scriptNarration)
{
    if (fDebugRingSig)
        printf("CreateAnonOutputs()\n");

    ec_secret scEphem;
    ec_secret scShared;
    ec_point  pkSendTo;
    ec_point  pkEphem;

    CPubKey   cpkTo;

    // -- output scripts OP_RETURN ANON_TOKEN pkTo R enarr
    //    Each outputs split from the amount must go to a unique pk, or the key image would be the same
    //    Only the first output of the group carries the enarr (if present)


    std::vector<int64_t> vOutAmounts;
    if (splitAmount(nValue, vOutAmounts) != 0)
    {
        printf("splitAmount() failed.\n");
        return false;
    };

    for (uint32_t i = 0; i < vOutAmounts.size(); ++i)
    {
        if (GenerateRandomSecret(scEphem) != 0)
        {
            printf("GenerateRandomSecret failed.\n");
            return false;
        };

        if (sxAddress) // NULL for test only
        {
            if (StealthSecret(scEphem, sxAddress->scan_pubkey, sxAddress->spend_pubkey, scShared, pkSendTo) != 0)
            {
                printf("Could not generate receiving public key.\n");
                return false;
            };

            cpkTo = CPubKey(pkSendTo);
            if (!cpkTo.IsValid())
            {
                printf("Invalid public key generated.\n");
                return false;
            };

            if (SecretToPublicKey(scEphem, pkEphem) != 0)
            {
                printf("Could not generate ephem public key.\n");
                return false;
            };
        };

        CScript scriptSendTo;
        scriptSendTo.push_back(OP_RETURN);
        scriptSendTo.push_back(OP_ANON_MARKER);
        scriptSendTo << cpkTo;
        scriptSendTo << pkEphem;

        if (i == 0 && sNarr.length() > 0)
        {
            std::vector<unsigned char> vchNarr;
            SecMsgCrypter crypter;
            crypter.SetKey(&scShared.e[0], &pkEphem[0]);

            if (!crypter.Encrypt((uint8_t*)&sNarr[0], sNarr.length(), vchNarr))
            {
                printf("Narration encryption failed.\n");
                return false;
            };

            if (vchNarr.size() > MAX_STEALTH_NARRATION_SIZE)
            {
                printf("Encrypted narration is too long.\n");
                return false;
            };
            scriptSendTo << vchNarr;
            scriptNarration = scriptSendTo;
        };

        if (fDebug)
        {
            CKeyID ckidTo = cpkTo.GetID();
            CBitcoinAddress addrTo(ckidTo);

            printf("CreateAnonOutput to generated pubkey %" PRIszu": %s\n", pkSendTo.size(), HexStr(pkSendTo).c_str());
            if (!sxAddress)
                printf("Test Mode\n");
            printf("hash %s\n", addrTo.ToString().c_str());
            printf("ephemeral pubkey %" PRIszu ": %s\n", pkEphem.size(), HexStr(pkEphem).c_str());

            printf("scriptPubKey %s\n", scriptSendTo.ToString().c_str());
        };
        vecSend.push_back(make_pair(scriptSendTo, vOutAmounts[i]));
    };

    OPENSSL_cleanse(&scShared.e[0], ec_secret_size);

    return true;
};

static bool checkCombinations(int64_t nReq, int m, std::vector<COwnedAnonOutput*>& vData, std::vector<int>& v)
{
    // -- m of n combinations, check smallest coins first

    if (fDebugRingSig)
        printf("checkCombinations() %d, %" PRIszu "\n", m, vData.size());

    int n = vData.size();

    try { v.resize(m); } catch (std::exception& e)
    {
        printf("Error: checkCombinations() v.resize(%d) threw: %s.\n", m, e.what());
        return false;
    };


    int64_t nCount = 0;

    if (m > n) // ERROR
    {
        printf("Error: checkCombinations() m > n\n");
        return false;
    };

    int i, l, startL = 0;

    // -- pick better start point
    //    lAvailableCoins is sorted, if coin i * m < nReq, no combinations of lesser coins will be < either
    for (l = m; l <= n; ++l)
    {
        if (vData[l-1]->nValue * m < nReq)
            continue;
        startL = l;
        break;
    };

    if (fDebugRingSig)
        printf("Starting at level %d\n", startL);

    if (startL == 0)
    {
        printf("checkCombinations() No possible combinations.\n");
        return false;
    };


    for (l = startL; l <= n; ++l)
    {
        for (i = 0; i < m; ++i)
            v[i] = (m - i)-1;
        v[0] = l-1;

        // -- m must be > 2 to use coarse seeking
        bool fSeekFine = m > 2 ? false : true;

        // -- coarse
        while(!fSeekFine && v[1] < v[0]-1)
        {
            for (i = 1; i < m; ++i)
                v[i] = v[i]+1;

            int64_t nTotal = 0;

            for (i = 0; i < m; ++i)
                nTotal += vData[v[i]]->nValue;

            nCount++;

            if (nTotal == nReq)
            {
                if (fDebugRingSig)
                {
                    printf("Found match of total %" PRId64 ", in %" PRId64 " tries\n", nTotal, nCount);
                    for (i = m; i--;) printf("%d%c", v[i], i ? ' ': '\n');
                };
                return true;
            };
            if (nTotal > nReq)
            {
                for (i = 1; i < m; ++i) // rewind
                    v[i] = v[i]-1;

                if (fDebugRingSig)
                {
                    printf("Found coarse match of total %" PRId64 ", in %" PRId64 " tries\n", nTotal, nCount);
                    for (i = m; i--;) printf("%d%c", v[i], i ? ' ': '\n');
                };
                fSeekFine = true;
            };
        };

        if (!fSeekFine)
            continue;

        // -- fine
        i = m-1;
        for (;;)
        {
            if (v[0] == l-1) // otherwise get duplicate combinations
            {
                int64_t nTotal = 0;

                for (i = 0; i < m; ++i)
                    nTotal += vData[v[i]]->nValue;

                nCount++;

                if (nTotal >= nReq)
                {
                    if (fDebugRingSig)
                    {
                        printf("Found match of total %" PRId64 ", in %" PRId64 " tries\n", nTotal, nCount);
                        for (i = m; i--;) printf("%d%c", v[i], i ? ' ': '\n');
                    };
                    return true;
                };

                if (fDebugRingSig && !(nCount % 500))
                {
                    printf("checkCombinations() nCount: %" PRId64" - l: %d, n: %d, m: %d, i: %d, nReq: %" PRId64", v[0]: %d, nTotal: %" PRId64" \n", nCount, l, n, m, i, nReq, v[0], nTotal);
                    for (i = m; i--;) printf("%d%c", v[i], i ? ' ': '\n');
                };
            };

            for (i = 0; v[i] >= l - i;) // 0 is largest element
            {
                if (++i >= m)
                    goto EndInner;
            };

            // -- fill the set with the next values
            for (v[i]++; i; i--)
                v[i-1] = v[i] + 1;
        };
        EndInner:
        if (i+1 > n)
            break;
    };

    return false;
}

int CWallet::PickAnonInputs(int rsType, int64_t nValue, int64_t& nFee, int nRingSize, CWalletTx& wtxNew, int nOutputs, int nSizeOutputs, int& nExpectChangeOuts, std::list<COwnedAnonOutput>& lAvailableCoins, std::vector<COwnedAnonOutput*>& vPickedCoins, std::vector<std::pair<CScript, int64_t> >& vecChange, bool fTest, std::string& sError)
{
    if (fDebugRingSig)
        printf("PickAnonInputs(), ChangeOuts %d\n", nExpectChangeOuts);
    // - choose the smallest coin that can cover the amount + fee
    //   or least no. of smallest coins


    int64_t nAmountCheck = 0;

    std::vector<COwnedAnonOutput*> vData;
    try { vData.resize(lAvailableCoins.size()); } catch (std::exception& e)
    {
        printf("Error: PickAnonInputs() vData.resize threw: %s.\n", e.what());
        return false;
    };

    uint32_t vi = 0;
    for (std::list<COwnedAnonOutput>::iterator it = lAvailableCoins.begin(); it != lAvailableCoins.end(); ++it)
    {
        vData[vi++] = &(*it);
        nAmountCheck += it->nValue;
    };

    uint32_t nByteSizePerInCoin;
    switch(rsType)
    {
        case RING_SIG_1:
            nByteSizePerInCoin = (sizeof(COutPoint) + sizeof(unsigned int)) // CTxIn
                + GetSizeOfCompactSize(2 + (33 + 32 + 32) * nRingSize)
                + 2 + (33 + 32 + 32) * nRingSize;
            break;
        case RING_SIG_2:
            nByteSizePerInCoin = (sizeof(COutPoint) + sizeof(unsigned int)) // CTxIn
                + GetSizeOfCompactSize(2 + 32 + (33 + 32) * nRingSize)
                + 2 + 32 + (33 + 32) * nRingSize;
            break;
        default:
            sError = "Unknown ring signature type.";
            return false;
    };

    if (fDebugRingSig)
        printf("nByteSizePerInCoin: %d\n", nByteSizePerInCoin);

    // -- repeat until all levels are tried (1 coin, 2 coins, 3 coins etc)
    for (uint32_t i = 0; i < lAvailableCoins.size(); ++i)
    {
        if (fDebugRingSig)
            printf("Input loop %u\n", i);

        uint32_t nTotalBytes = (4 + 4 + 4) // Ctx: nVersion, nTime, nLockTime
            + GetSizeOfCompactSize(nOutputs + nExpectChangeOuts)
            + nSizeOutputs
            + (GetSizeOfCompactSize(MIN_ANON_OUT_SIZE) + MIN_ANON_OUT_SIZE + sizeof(int64_t)) * nExpectChangeOuts
            + GetSizeOfCompactSize((i+1))
            + nByteSizePerInCoin * (i+1);

        nFee = wtxNew.GetMinFee(0, GMF_ANON, nTotalBytes);

        if (fDebugRingSig)
            printf("nValue + nFee: %" PRId64 ", nValue: %" PRId64 ", nAmountCheck: %" PRId64 ", nTotalBytes: %u\n",
                   nValue + nFee, nValue, nAmountCheck, nTotalBytes);

        if (nValue + nFee > nAmountCheck)
        {
            sError = "Not enough mature coins with requested ring size.";
            return 3;
        };

        vPickedCoins.clear();
        vecChange.clear();

        std::vector<int> vecInputIndex;
        if (checkCombinations(nValue + nFee, i+1, vData, vecInputIndex))
        {
            if (fDebugRingSig)
            {
                printf("Found combination %u, ", i+1);
                for (int ic = vecInputIndex.size(); ic--;)
                    printf("%d%c", vecInputIndex[ic], ic ? ' ': '\n');

                printf("nTotalBytes %u\n", nTotalBytes);
                printf("nFee %" PRId64 "\n", nFee);
            };

            int64_t nTotalIn = 0;
            vPickedCoins.resize(vecInputIndex.size());
            for (uint32_t ic = 0; ic < vecInputIndex.size(); ++ic)
            {
                vPickedCoins[ic] = vData[vecInputIndex[ic]];
                nTotalIn += vPickedCoins[ic]->nValue;
            };

            int64_t nChange = nTotalIn - (nValue + nFee);


            CStealthAddress sxChange;
            if (!GetAnonChangeAddress(sxChange))
            {
                sError = "GetAnonChangeAddress() change failed.";
                return 3;
            };

            std::string sNone;
            sNone.clear();
            CScript scriptNone;
            if (!CreateAnonOutputs(fTest ? NULL : &sxChange, nChange, sNone, vecChange, scriptNone))
            {
                sError = "CreateAnonOutputs() change failed.";
                return 3;
            };


            // -- get nTotalBytes again, using actual no. of change outputs
            uint32_t nTotalBytes = (4 + 4 + 4) // Ctx: nVersion, nTime, nLockTime
                + GetSizeOfCompactSize(nOutputs + vecChange.size())
                + nSizeOutputs
                + (GetSizeOfCompactSize(MIN_ANON_OUT_SIZE) + MIN_ANON_OUT_SIZE + sizeof(int64_t)) * vecChange.size()
                + GetSizeOfCompactSize((i+1))
                + nByteSizePerInCoin * (i+1);

            int64_t nTestFee = wtxNew.GetMinFee(0, GMF_ANON, nTotalBytes);

            if (nTestFee > nFee)
            {
                if (fDebugRingSig)
                    printf("Try again - nTestFee > nFee %" PRId64 ", %" PRId64 ", nTotalBytes %u\n",
                           nTestFee, nFee, nTotalBytes);
                nExpectChangeOuts = vecChange.size();
                return 2; // up changeOutSize
            };

            nFee = nTestFee;
            return 1; // found
        };
    };

    return 0; // not found
};

int CWallet::GetTxnPreImage(CTransaction& txn, uint256& hash)
{
    return GetAnonTxnPreImage(txn, hash);
};

int CWallet::PickHidingOutputs(int64_t nValue, int nRingSize, CPubKey& pkCoin, int skip, uint8_t* p)
{
    if (fDebug)
        printf("PickHidingOutputs() %" PRId64 ", %d\n", nValue, nRingSize);

    // TODO: process multiple inputs in 1 db loop?

    // -- offset skip is pre filled with the real coin

    LOCK(cs_main);
    CTxDB txdb("r");

    leveldb::DB* pdb = txdb.GetInstance();
    if (!pdb)
        throw runtime_error("CWallet::PickHidingOutputs() : cannot get leveldb instance");

    leveldb::Iterator *iterator = pdb->NewIterator(leveldb::ReadOptions());

    std::vector<CPubKey> vHideKeys;

    // Seek to start key.
    CPubKey pkZero;
    pkZero.SetZero();

    CDataStream ssStartKey(SER_DISK, CLIENT_VERSION);
    ssStartKey << make_pair(string("ao"), pkZero);
    iterator->Seek(ssStartKey.str());

    CPubKey pkAo;
    CAnonOutput anonOutput;
    while (iterator->Valid())
    {
        // Unpack keys and values.
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.write(iterator->key().data(), iterator->key().size());
        string strType;
        ssKey >> strType;

        if (strType != "ao")
            break;

        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        ssValue.write(iterator->value().data(), iterator->value().size());


        ssKey >> pkAo;

        if (pkAo != pkCoin
            && pkAo.IsValid())
        {
            ssValue >> anonOutput;

            if ((anonOutput.nBlockHeight > 0 && nBestHeight - anonOutput.nBlockHeight >= MIN_ANON_SPEND_DEPTH)
                && anonOutput.nValue == nValue
                && anonOutput.nCompromised == 0)
                try { vHideKeys.push_back(pkAo); } catch (std::exception& e)
                {
                    printf("Error: PickHidingOutputs() vHideKeys.push_back threw: %s.\n", e.what());
                    return 1;
                };

        };

        iterator->Next();
    };

    delete iterator;

    if ((int)vHideKeys.size() < nRingSize-1)
    {
        printf("Not enough keys found.\n");
        return 1;
    };

    for (int i = 0; i < nRingSize; ++i)
    {
        if (i == skip)
            continue;

        if (vHideKeys.size() < 1)
        {
            printf("vHideKeys.size() < 1\n");
            return 1;
        };

        uint32_t pick = GetRand(vHideKeys.size());

        memcpy(p + i * 33, vHideKeys[pick].begin(), 33);

        vHideKeys.erase(vHideKeys.begin()+pick);
    };


    return 0;
};

bool CWallet::AreOutputsUnique(CWalletTx& wtxNew)
{
    LOCK(cs_main);
    CTxDB txdb;

    for (uint32_t i = 0; i < wtxNew.vout.size(); ++i)
    {
        const CTxOut& txout = wtxNew.vout[i];

        if (txout.IsAnonOutput())
            continue;

        const CScript &s = txout.scriptPubKey;

        CPubKey pkCoin = CPubKey(&s[2+1], ec_compressed_size);
        CAnonOutput ao;

        if (txdb.ReadAnonOutput(pkCoin, ao))
        {
            //printf("AreOutputsUnique() pk %s is not unique.\n", pkCoin);
            return false;
        };
    };

    return true;
};

int CWallet::ListUnspentAnonOutputs(std::list<COwnedAnonOutput>& lUAnonOutputs, bool fMatureOnly)
{
    CWalletDB walletdb(strWalletFile, "r");

    Dbc* pcursor = walletdb.GetAtCursor();
    if (!pcursor)
        throw runtime_error("CWallet::ListUnspentAnonOutputs() : cannot create DB cursor");
    unsigned int fFlags = DB_SET_RANGE;
    while (true)
    {
        // Read next record
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        if (fFlags == DB_SET_RANGE)
            ssKey << std::string("oao");
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        int ret = walletdb.ReadAtCursor(pcursor, ssKey, ssValue, fFlags);
        fFlags = DB_NEXT;
        if (ret == DB_NOTFOUND)
        {
            break;
        } else
        if (ret != 0)
        {
            pcursor->close();
            throw runtime_error("CWallet::ListUnspentAnonOutputs() : error scanning DB");
        };

        // Unserialize
        string strType;
        ssKey >> strType;
        if (strType != "oao")
            break;
        COwnedAnonOutput oao;
        ssKey >> oao.vchImage;

        ssValue >> oao;

        if (oao.fSpent)
            continue;

        std::map<uint256, CWalletTx>::iterator mi = mapWallet.find(oao.outpoint.hash);
        if (mi == mapWallet.end()
            || mi->second.nVersion != ANON_TXN_VERSION
            || mi->second.vout.size() <= oao.outpoint.n
            || mi->second.IsSpent(oao.outpoint.n))
            continue;

        // -- txn must be in MIN_ANON_SPEND_DEPTH deep in the blockchain to be spent
        if (fMatureOnly
            && mi->second.GetDepthInMainChain() < MIN_ANON_SPEND_DEPTH)
        {
            continue;
        };

        // TODO: check ReadAnonOutput?

        oao.nValue = mi->second.vout[oao.outpoint.n].nValue;


        // -- insert by nValue asc
        bool fInserted = false;
        for (std::list<COwnedAnonOutput>::iterator it = lUAnonOutputs.begin(); it != lUAnonOutputs.end(); ++it)
        {
            if (oao.nValue > it->nValue)
                continue;
            lUAnonOutputs.insert(it, oao);
            fInserted = true;
            break;
        };
        if (!fInserted)
            lUAnonOutputs.push_back(oao);
    };

    pcursor->close();
    return 0;
};

int CWallet::CountAnonOutputs(std::map<int64_t, int>& mOutputCounts, bool fMatureOnly)
{
    LOCK(cs_main);
    CTxDB txdb("r");

    leveldb::DB* pdb = txdb.GetInstance();
    if (!pdb)
        throw runtime_error("CWallet::CountAnonOutputs() : cannot get leveldb instance");

    leveldb::Iterator *iterator = pdb->NewIterator(leveldb::ReadOptions());


    // Seek to start key.
    CPubKey pkZero;
    pkZero.SetZero();

    CDataStream ssStartKey(SER_DISK, CLIENT_VERSION);
    ssStartKey << make_pair(string("ao"), pkZero);
    iterator->Seek(ssStartKey.str());


    while (iterator->Valid())
    {
        // Unpack keys and values.
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.write(iterator->key().data(), iterator->key().size());
        string strType;
        ssKey >> strType;

        if (strType != "ao")
            break;

        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        ssValue.write(iterator->value().data(), iterator->value().size());

        CAnonOutput anonOutput;
        ssValue >> anonOutput;

        if (!fMatureOnly
            || (anonOutput.nBlockHeight > 0 && nBestHeight - anonOutput.nBlockHeight >= MIN_ANON_SPEND_DEPTH))
        {
            std::map<int64_t, int>::iterator mi = mOutputCounts.find(anonOutput.nValue);
            if (mi != mOutputCounts.end())
                mi->second++;
        };

        iterator->Next();
    };

    delete iterator;

    return 0;
};

int CWallet::CountAllAnonOutputs(std::list<CAnonOutputCount>& lOutputCounts, bool fMatureOnly)
{
    if (fDebugRingSig)
        printf("CountAllAnonOutputs()\n");

    // TODO: there are few enough possible coin values to preinitialise a vector with all of them

    LOCK(cs_main);
    CTxDB txdb("r");

    leveldb::DB* pdb = txdb.GetInstance();
    if (!pdb)
        throw runtime_error("CWallet::CountAnonOutputs() : cannot get leveldb instance");

    leveldb::Iterator *iterator = pdb->NewIterator(leveldb::ReadOptions());


    // Seek to start key.
    CPubKey pkZero;
    pkZero.SetZero();

    CDataStream ssStartKey(SER_DISK, CLIENT_VERSION);
    ssStartKey << make_pair(string("ao"), pkZero);
    iterator->Seek(ssStartKey.str());


    while (iterator->Valid())
    {
        // Unpack keys and values.
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.write(iterator->key().data(), iterator->key().size());
        string strType;
        ssKey >> strType;

        if (strType != "ao")
            break;

        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        ssValue.write(iterator->value().data(), iterator->value().size());

        CAnonOutput ao;
        ssValue >> ao;

        int nHeight = ao.nBlockHeight > 0 ? nBestHeight - ao.nBlockHeight : 0;


        if (fMatureOnly
            && nHeight < MIN_ANON_SPEND_DEPTH)
        {
            // -- skip
        } else
        {
            // -- insert by nValue asc
            bool fProcessed = false;
            for (std::list<CAnonOutputCount>::iterator it = lOutputCounts.begin(); it != lOutputCounts.end(); ++it)
            {
                if (ao.nValue == it->nValue)
                {
                    it->nExists++;
                    if (it->nLeastDepth > nHeight)
                        it->nLeastDepth = nHeight;
                    fProcessed = true;
                    break;
                };
                if (ao.nValue > it->nValue)
                    continue;
                lOutputCounts.insert(it, CAnonOutputCount(ao.nValue, 1, 0, 0, nHeight));
                fProcessed = true;
                break;
            };
            if (!fProcessed)
                lOutputCounts.push_back(CAnonOutputCount(ao.nValue, 1, 0, 0, nHeight));
        };

        iterator->Next();
    };

    delete iterator;


    // -- count spends

    iterator = pdb->NewIterator(leveldb::ReadOptions());
    ssStartKey.clear();
    ssStartKey << make_pair(string("ki"), pkZero);
    iterator->Seek(ssStartKey.str());

    while (iterator->Valid())
    {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.write(iterator->key().data(), iterator->key().size());
        string strType;
        ssKey >> strType;

        if (strType != "ki")
            break;

        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        ssValue.write(iterator->value().data(), iterator->value().size());

        CKeyImageSpent kis;
        ssValue >> kis;


        bool fProcessed = false;
        for (std::list<CAnonOutputCount>::iterator it = lOutputCounts.begin(); it != lOutputCounts.end(); ++it)
        {
            if (kis.nValue != it->nValue)
                continue;
            it->nSpends++;
            fProcessed = true;
            break;
        };
        if (!fProcessed)
            printf("WARNING: CountAllAnonOutputs found keyimage without matching anon output value.\n");

        iterator->Next();
    };

    delete iterator;

    return 0;
};

int CWallet::CountOwnedAnonOutputs(std::map<int64_t, int>& mOwnedOutputCounts, bool fMatureOnly)
{
    if (fDebugRingSig)
        printf("CountOwnedAnonOutputs()\n");

    CWalletDB walletdb(strWalletFile, "r");

    Dbc* pcursor = walletdb.GetAtCursor();
    if (!pcursor)
        throw runtime_error("CWallet::CountOwnedAnonOutputs() : cannot create DB cursor");
    unsigned int fFlags = DB_SET_RANGE;
    while (true)
    {
        // Read next record
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        if (fFlags == DB_SET_RANGE)
            ssKey << std::string("oao");
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        int ret = walletdb.ReadAtCursor(pcursor, ssKey, ssValue, fFlags);
        fFlags = DB_NEXT;
        if (ret == DB_NOTFOUND)
        {
            break;
        } else
        if (ret != 0)
        {
            pcursor->close();
            throw runtime_error("CWallet::CountOwnedAnonOutputs() : error scanning DB");
        };

        // Unserialize
        string strType;
        ssKey >> strType;
        if (strType != "oao")
            break;
        COwnedAnonOutput oao;
        ssKey >> oao.vchImage;

        ssValue >> oao;

        if (oao.fSpent)
            continue;

        std::map<uint256, CWalletTx>::iterator mi = mapWallet.find(oao.outpoint.hash);
        if (mi == mapWallet.end()
            || mi->second.nVersion != ANON_TXN_VERSION
            || mi->second.vout.size() <= oao.outpoint.n
            || mi->second.IsSpent(oao.outpoint.n))
            continue;

        //printf("[rem] mi->second.GetDepthInMainChain() %d \n", mi->second.GetDepthInMainChain());
        //printf("[rem] mi->second.hashBlock %s \n", mi->second.hashBlock.ToString().c_str());
        // -- txn must be in MIN_ANON_SPEND_DEPTH deep in the blockchain to be spent
        if (fMatureOnly
            && mi->second.GetDepthInMainChain() < MIN_ANON_SPEND_DEPTH)
        {
            continue;
        };

        // TODO: check ReadAnonOutput?

        oao.nValue = mi->second.vout[oao.outpoint.n].nValue;

        mOwnedOutputCounts[oao.nValue]++;
    };

    pcursor->close();
    return 0;
};

bool CWallet::EraseAllAnonData()
{
    printf("EraseAllAnonData()\n");

    LOCK2(cs_main, cs_wallet);
    CWalletDB walletdb(strWalletFile, "cr+");
    CTxDB txdb("cr+");

    string strType;
    txdb.TxnBegin();
    leveldb::DB* pdb = txdb.GetInstance();
    if (!pdb)
        throw runtime_error("EraseAllAnonData() : cannot get leveldb instance");

    leveldb::Iterator *iterator = pdb->NewIterator(leveldb::ReadOptions());

    iterator->SeekToFirst();
    leveldb::WriteOptions writeOptions;
    writeOptions.sync = true;
    while (iterator->Valid())
    {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.write(iterator->key().data(), iterator->key().size());

        ssKey >> strType;

        if (strType == "ao"
            || strType == "ki")
        {
            printf("Erasing from txdb %s\n", strType.c_str());
            leveldb::Status s = pdb->Delete(writeOptions, iterator->key());

            if (!s.ok())
                printf("EraseAllAnonData() erase failed: %s\n", s.ToString().c_str());
        };

        iterator->Next();
    };

    delete iterator;
    txdb.TxnCommit();


    walletdb.TxnBegin();
    Dbc* pcursor = walletdb.GetTxnCursor();

    if (!pcursor)
        throw runtime_error("EraseAllAnonData() : cannot create DB cursor");
    unsigned int fFlags = DB_NEXT;
    while (true)
    {
        // Read next record
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        int ret = walletdb.ReadAtCursor(pcursor, ssKey, ssValue, fFlags);
        fFlags = DB_NEXT;
        if (ret == DB_NOTFOUND)
        {
            break;
        } else
        if (ret != 0)
        {
            pcursor->close();
            throw runtime_error("EraseAllAnonData() : error scanning DB");
        };

        ssKey >> strType;
        if (strType == "lao"
            || strType == "oao"
            || strType == "oal")
        {
            printf("Erasing from walletdb %s\n", strType.c_str());
            //continue;
            if ((ret = pcursor->del(0)) != 0)
               printf("Delete failed %d, %s\n", ret, db_strerror(ret));
        };
    };

    pcursor->close();

    walletdb.TxnCommit();


    return true;
};

bool CWallet::CacheAnonStats()
{
    if (fDebugRingSig)
        printf("CacheAnonStats()\n");

    mapAnonOutputStats.clear();

    std::list<CAnonOutputCount> lOutputCounts;
    if (CountAllAnonOutputs(lOutputCounts, false) != 0)
    {
        printf("Error: CountAllAnonOutputs() failed.\n");
        return false;
    } else
    {
        for (std::list<CAnonOutputCount>::iterator it = lOutputCounts.begin(); it != lOutputCounts.end(); ++it)
            mapAnonOutputStats[it->nValue].set(
                it->nValue, it->nExists, it->nSpends, it->nOwned,
                it->nLeastDepth < 1 ? 0 : nBestHeight - it->nLeastDepth); // mapAnonOutputStats stores height in chain instead of depth
    };

    return true;
};


bool CWallet::SendINNToAnon(CStealthAddress& sxAddress, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, std::string& sError, bool fAskFee)
{
    if (fDebugRingSig)
        printf("SendINNToAnon()\n");

    if (IsLegacyPrivacyPolicyDisabled())
    {
        sError = "Legacy ANON creation is permanently disabled.";
        return false;
    }

    if (IsLocked())
    {
        sError = _("Error: Wallet locked, unable to create transaction.");
        return false;
    };

    if (fWalletUnlockStakingOnly)
    {
        sError = _("Error: Wallet unlocked for staking, unable to create transaction.");
        return false;
    };

    if (nBestHeight < GetNumBlocksOfPeers()-1)
    {
        sError = _("Error: Blockchain must be fully synced first.");
        return false;
    };

    if (vNodes.empty())
    {
        sError = _("Error: Innova is not connected!");
        return false;
    };


    // -- Check amount
    if (nValue <= 0)
    {
        sError = "Invalid amount";
        return false;
    };

    if (nValue + nTransactionFee > GetBalance())
    {
        sError = "Insufficient funds";
        return false;
    };

    wtxNew.nVersion = ANON_TXN_VERSION;

    CScript scriptNarration; // needed to match output id of narr
    std::vector<std::pair<CScript, int64_t> > vecSend;
    CReserveKey reservekey(this);

    if (!CreateAnonOutputs(&sxAddress, nValue, sNarr, vecSend, scriptNarration))
    {
        sError = "CreateAnonOutputs() failed.";
        return false;
    };

    if (scriptNarration.size() > 0)
    {
        vecSend.push_back(make_pair(scriptNarration, 0));
    };

    // -- shuffle outputs
    RandomShuffle(vecSend.begin(), vecSend.end());

    int64_t nFeeRequired;
    int32_t nChangePos = -1;
    if (!CreateTransaction(vecSend, wtxNew, reservekey, nFeeRequired, nChangePos, NULL))
    {
        sError = "CreateTransaction() failed.";
        return false;
    };

    if (scriptNarration.size() > 0)
    {
        for (uint32_t k = 0; k < wtxNew.vout.size(); ++k)
        {
            if (wtxNew.vout[k].scriptPubKey != scriptNarration)
                continue;
            char key[64];
            if (snprintf(key, sizeof(key), "n_%u", k) < 1)
            {
                sError = "Error creating narration key.";
                return false;
            };
            wtxNew.mapValue[key] = sNarr;
            break;
        };
    };

    if (fAskFee && !uiInterface.ThreadSafeAskFee(nFeeRequired, _("Sending...")))
    {
        sError = "ABORTED";
        return false;
    };

    // -- check if new coins already exist (in case random is broken ?)
    if (!AreOutputsUnique(wtxNew))
    {
        sError = "Error: Anon outputs are not unique - is random working!.";
        return false;
    };


    if (!CommitTransaction(wtxNew, reservekey))
    {
        sError = "Error: The transaction was rejected.  This might happen if some of the coins in your wallet were already spent, such as if you used a copy of wallet.dat and coins were spent in the copy but not marked as spent here.";
        UndoAnonTransaction(wtxNew);
        return false;
    };


    return true;
};

bool CWallet::SendAnonToAnon(CStealthAddress& sxAddress, int64_t nValue, int nRingSize, std::string& sNarr, CWalletTx& wtxNew, std::string& sError, bool fAskFee)
{
    if (fDebugRingSig)
        printf("SendAnonToAnon()\n");

    if (IsLegacyPrivacyPolicyDisabled())
    {
        sError = "Legacy ANON creation is permanently disabled.";
        return false;
    }

    if (IsLocked())
    {
        sError = _("Error: Wallet locked, unable to create transaction.");
        return false;
    };

    if (fWalletUnlockStakingOnly)
    {
        sError = _("Error: Wallet unlocked for staking only, unable to create transaction.");
        return false;
    };

    if (nBestHeight < GetNumBlocksOfPeers()-1)
    {
        sError = _("Error: Blockchain must be fully synced first.");
        return false;
    };

    if (vNodes.empty())
    {
        sError = _("Error: Innova is not connected!");
        return false;
    };

    // -- Check amount
    if (nValue <= 0)
    {
        sError = "Invalid amount";
        return false;
    };

    if (nValue + nTransactionFee > GetAnonBalance())
    {
        sError = "Insufficient Anonymous INN funds";
        return false;
    };

    wtxNew.nVersion = ANON_TXN_VERSION;

    CScript scriptNarration; // needed to match output id of narr
    std::vector<std::pair<CScript, int64_t> > vecSend;
    std::vector<std::pair<CScript, int64_t> > vecChange;


    if (!CreateAnonOutputs(&sxAddress, nValue, sNarr, vecSend, scriptNarration))
    {
        sError = "CreateAnonOutputs() failed.";
        return false;
    };

    // -- shuffle outputs (any point?)
    //std::random_shuffle(vecSend.begin(), vecSend.end());
    CReserveKey reservekey(this);
    int64_t nFeeRequired;
    std::string sError2;

    if (!AddAnonInputs(nRingSize == 1 ? RING_SIG_1 : RING_SIG_2, nValue, nRingSize, vecSend, vecChange, wtxNew, nFeeRequired, false, sError2))
    {
        printf("SendAnonToAnon() AddAnonInputs failed %s.\n", sError2.c_str());
        sError = "AddAnonInputs() failed : " + sError2;
        return false;
    };


    if (scriptNarration.size() > 0)
    {
        for (uint32_t k = 0; k < wtxNew.vout.size(); ++k)
        {
            if (wtxNew.vout[k].scriptPubKey != scriptNarration)
                continue;
            char key[64];
            if (snprintf(key, sizeof(key), "n_%u", k) < 1)
            {
                sError = "Error creating narration key.";
                return false;
            };
            wtxNew.mapValue[key] = sNarr;
            break;
        };
    };

    if (!CommitTransaction(wtxNew, reservekey))
    {
        sError = "Error: The transaction was rejected.  This might happen if some of the coins in your wallet were already spent, such as if you used a copy of wallet.dat and coins were spent in the copy but not marked as spent here.";
        UndoAnonTransaction(wtxNew);
        return false;
    };

    return true;
};

bool CWallet::SendAnonToINN(CStealthAddress& sxAddress, int64_t nValue, int nRingSize, std::string& sNarr, CWalletTx& wtxNew, std::string& sError, bool fAskFee)
{
    if (fDebug)
        printf("SendAnonToINN()\n");

    if (IsLegacyPrivacyPolicyDisabled())
    {
        sError = "Legacy ANON creation is permanently disabled.";
        return false;
    }

    if (IsLocked())
    {
        sError = _("Error: Wallet locked, unable to create transaction.");
        return false;
    };

    if (fWalletUnlockStakingOnly)
    {
        sError = _("Error: Wallet unlocked for staking only, unable to create transaction.");
        return false;
    };

    if (nBestHeight < GetNumBlocksOfPeers()-1)
    {
        sError = _("Error: Blockchain must be fully synced first.");
        return false;
    };

    if (vNodes.empty())
    {
        sError = _("Error: Innova is not connected!");
        return false;
    };

    // -- Check amount
    if (nValue <= 0)
    {
        sError = "Invalid amount";
        return false;
    };

    if (nValue + nTransactionFee > GetAnonBalance())
    {
        sError = "Insufficient Anonymous INN Funds";
        return false;
    };

    wtxNew.nVersion = ANON_TXN_VERSION;

    std::vector<std::pair<CScript, int64_t> > vecSend;
    std::vector<std::pair<CScript, int64_t> > vecChange;
    std::map<int, std::string> mapStealthNarr;
    if (!CreateStealthOutput(&sxAddress, nValue, sNarr, vecSend, mapStealthNarr, sError))
    {
        printf("SendCoinsAnon() CreateStealthOutput failed %s.\n", sError.c_str());
        return false;
    };
    std::map<int, std::string>::iterator itN;
    for (itN = mapStealthNarr.begin(); itN != mapStealthNarr.end(); ++itN)
    {
        int pos = itN->first;
        char key[64];
        if (snprintf(key, sizeof(key), "n_%u", pos) < 1)
        {
            printf("SendCoinsAnon(): Error creating narration key.");
            continue;
        };
        wtxNew.mapValue[key] = itN->second;
    };

    // -- get anon inputs
    CReserveKey reservekey(this);
    int64_t nFeeRequired;
    std::string sError2;
    if (!AddAnonInputs(nRingSize == 1 ? RING_SIG_1 : RING_SIG_2, nValue, nRingSize, vecSend, vecChange, wtxNew, nFeeRequired, false, sError2))
    {
        printf("SendAnonToINN() AddAnonInputs failed %s.\n", sError2.c_str());
        sError = "AddAnonInputs() failed: " + sError2;
        return false;
    };

    if (!CommitTransaction(wtxNew, reservekey))
    {
        sError = "Error: The transaction was rejected.  This might happen if some of the coins in your wallet were already spent, such as if you used a copy of wallet.dat and coins were spent in the copy but not marked as spent here.";
        UndoAnonTransaction(wtxNew);
        return false;
    };

    return true;
};

bool CWallet::AddAnonInputs(int rsType, int64_t nTotalOut, int nRingSize, std::vector<std::pair<CScript, int64_t> >&vecSend, std::vector<std::pair<CScript, int64_t> >&vecChange, CWalletTx& wtxNew, int64_t& nFeeRequired, bool fTestOnly, std::string& sError)
{
    if (fDebugRingSig)
        printf("AddAnonInputs() %" PRId64 ", %d, rsType:%d\n", nTotalOut, nRingSize, rsType);

    std::list<COwnedAnonOutput> lAvailableCoins;
    if (ListUnspentAnonOutputs(lAvailableCoins, true) != 0)
    {
        sError = "ListUnspentAnonOutputs() failed";
        return false;
    };

    std::map<int64_t, int> mOutputCounts;
    for (std::list<COwnedAnonOutput>::iterator it = lAvailableCoins.begin(); it != lAvailableCoins.end(); ++it)
        mOutputCounts[it->nValue] = 0;

    if (CountAnonOutputs(mOutputCounts, true) != 0)
    {
        sError = "CountAnonOutputs() failed";
        return false;
    };

    if (fDebugRingSig)
    {
        for (std::map<int64_t, int>::iterator it = mOutputCounts.begin(); it != mOutputCounts.end(); ++it)
            printf("mOutputCounts %" PRId64 " %d\n", it->first, it->second);
    };

    int64_t nAmountCheck = 0;
    // -- remove coins that don't have enough same value anonoutputs in the system for the ring size
    std::list<COwnedAnonOutput>::iterator it = lAvailableCoins.begin();
    while (it != lAvailableCoins.end())
    {
        std::map<int64_t, int>::iterator mi = mOutputCounts.find(it->nValue);
        if (mi == mOutputCounts.end()
            || mi->second < nRingSize)
        {
            // -- not enough coins of same value, drop coin
            lAvailableCoins.erase(it++);
            continue;
        };

        nAmountCheck += it->nValue;
        ++it;
    };

    if (fDebugRingSig)
        printf("%zu coins available with ring size %d, total %" PRId64 "\n",
               lAvailableCoins.size(), nRingSize, nAmountCheck);

    // -- estimate fee

    uint32_t nSizeOutputs = 0;
    for (uint32_t i = 0; i < vecSend.size(); ++i) // need to sum due to narration
        nSizeOutputs += GetSizeOfCompactSize(vecSend[i].first.size()) + vecSend[i].first.size() + sizeof(int64_t); // CTxOut

    bool fFound = false;
    int64_t nFee;
    int nExpectChangeOuts = 1;
    std::string sPickError;
    std::vector<COwnedAnonOutput*> vPickedCoins;
    for (int k = 0; k < 50; ++k) // safety
    {
        // -- nExpectChangeOuts is raised if needed (rv == 2)
        int rv = PickAnonInputs(rsType, nTotalOut, nFee, nRingSize, wtxNew, vecSend.size(), nSizeOutputs, nExpectChangeOuts, lAvailableCoins, vPickedCoins, vecChange, false, sPickError);
        if (rv == 0)
            break;
        if (rv == 3)
        {
            nFeeRequired = nFee; // set in PickAnonInputs()
            sError = sPickError;
            return false;
        };
        if (rv == 1)
        {
            fFound = true;
            break;
        };
    };

    if (!fFound)
    {
        sError = "No combination of coins matches amount and ring size.";
        return false;
    };

    nFeeRequired = nFee; // set in PickAnonInputs()
    int nSigSize = GetRingSigSize(rsType, nRingSize);

    // -- need hash of tx without signatures
    std::vector<int> vCoinOffsets;
    uint32_t ii = 0;
    wtxNew.vin.resize(vPickedCoins.size());
    vCoinOffsets.resize(vPickedCoins.size());
    for (std::vector<COwnedAnonOutput*>::iterator it = vPickedCoins.begin(); it != vPickedCoins.end(); ++it)
    {
        CTxIn& txin = wtxNew.vin[ii];
        if (fDebugRingSig)
            printf("pickedCoin %s %" PRId64 "\n",
                   HexStr((*it)->vchImage).c_str(), (*it)->nValue);

        // -- overload prevout to hold keyImage
        memcpy(txin.prevout.hash.begin(), &(*it)->vchImage[0], EC_SECRET_SIZE);

        txin.prevout.n = 0 | (((*it)->vchImage[32]) & 0xFF) | (int32_t)(((int16_t) nRingSize) << 16);

        // -- size for full signature, signature is added later after hash
        try { txin.scriptSig.resize(nSigSize); } catch (std::exception& e)
        {
            printf("Error: AddAnonInputs() txin.scriptSig.resize threw: %s.\n", e.what());
            sError = "resize failed.\n";
            return false;
        };

        txin.scriptSig[0] = OP_RETURN;
        txin.scriptSig[1] = OP_ANON_MARKER;

        if (fTestOnly)
            continue;

        int nCoinOutId = (*it)->outpoint.n;
        WalletTxMap::iterator mi = mapWallet.find((*it)->outpoint.hash);
        if (mi == mapWallet.end()
            || mi->second.nVersion != ANON_TXN_VERSION
            || (int)mi->second.vout.size() < nCoinOutId)
        {
            printf("Error: AddAnonInputs() picked coin not in wallet, %s version %d.\n", (*it)->outpoint.hash.ToString().c_str(), (*mi).second.nVersion);
            sError = "picked coin not in wallet.\n";
            return false;
        };

        CWalletTx& wtxAnonCoin = mi->second;

        const CTxOut& txout = wtxAnonCoin.vout[nCoinOutId];
        const CScript &s = txout.scriptPubKey;

        if (!txout.IsAnonOutput())
        {
            sError = "picked coin not an anon output.\n";
            return false;
        };

        CPubKey pkCoin = CPubKey(&s[2+1], EC_COMPRESSED_SIZE);

        if (!pkCoin.IsValid())
        {
            sError = "pkCoin is invalid.\n";
            return false;
        };

        vCoinOffsets[ii] = GetRand(nRingSize);

        uint8_t *pPubkeyStart = GetRingSigPkStart(rsType, nRingSize, &txin.scriptSig[0]);

        memcpy(pPubkeyStart + vCoinOffsets[ii] * EC_COMPRESSED_SIZE, pkCoin.begin(), EC_COMPRESSED_SIZE);
        if (PickHidingOutputs((*it)->nValue, nRingSize, pkCoin, vCoinOffsets[ii], pPubkeyStart) != 0)
        {
            sError = "PickHidingOutputs() failed.\n";
            return false;
        };
        ii++;
    };

    for (uint32_t i = 0; i < vecSend.size(); ++i)
        wtxNew.vout.push_back(CTxOut(vecSend[i].second, vecSend[i].first));
    for (uint32_t i = 0; i < vecChange.size(); ++i)
        wtxNew.vout.push_back(CTxOut(vecChange[i].second, vecChange[i].first));

    std::sort(wtxNew.vout.begin(), wtxNew.vout.end());

    if (fTestOnly)
        return true;

    uint256 preimage;
    if (GetTxnPreImage(wtxNew, preimage) != 0)
    {
        sError = "GetPreImage() failed.\n";
        return false;
    };

    for (uint32_t i = 0; i < wtxNew.vin.size(); ++i)
    {
        CTxIn& txin = wtxNew.vin[i];

        // Test
        std::vector<uint8_t> vchImageTest;
        txin.ExtractKeyImage(vchImageTest);

        int nTestRingSize = txin.ExtractRingSize();
        if (nTestRingSize != nRingSize)
        {
            sError = "nRingSize embed error.";
            return false;
        };

        if (txin.scriptSig.size() < nSigSize)
        {
            sError = "Error: scriptSig too small.";
            return false;
        };

        int nSecretOffset = vCoinOffsets[i];

        uint8_t *pPubkeyStart = GetRingSigPkStart(rsType, nRingSize, &txin.scriptSig[0]);

        // -- get secret
        CPubKey pkCoin = CPubKey(pPubkeyStart + EC_COMPRESSED_SIZE * nSecretOffset, EC_COMPRESSED_SIZE);
        CKeyID pkId = pkCoin.GetID();

        CKey key;
        if (!GetKey(pkId, key))
        {
            sError = "Error: don't have key for output.";
            return false;
        };

        ec_secret ecSecret;
        if (key.size() != EC_SECRET_SIZE)
        {
            sError = "Error: key.size() != EC_SECRET_SIZE.";
            return false;
        };

        memcpy(&ecSecret.e[0], key.begin(), key.size());

        switch(rsType)
        {
            case RING_SIG_1:
                {
                uint8_t *pPubkeys = &txin.scriptSig[2];
                uint8_t *pSigc    = &txin.scriptSig[2 + EC_COMPRESSED_SIZE * nRingSize];
                uint8_t *pSigr    = &txin.scriptSig[2 + (EC_COMPRESSED_SIZE + EC_SECRET_SIZE) * nRingSize];
                if (generateRingSignature(vchImageTest, preimage, nRingSize, nSecretOffset, ecSecret, pPubkeys, pSigc, pSigr) != 0)
                {
                    sError = "Error: generateRingSignature() failed.";
                    return false;
                };
                // -- test verify
                if (verifyRingSignature(vchImageTest, preimage, nRingSize, pPubkeys, pSigc, pSigr) != 0)
                {
                    sError = "Error: verifyRingSignature() failed.";
                    return false;
                };
                }
                break;
            case RING_SIG_2:
                {
                ec_point pSigC;
                uint8_t *pSigS    = &txin.scriptSig[2 + EC_SECRET_SIZE];
                uint8_t *pPubkeys = &txin.scriptSig[2 + EC_SECRET_SIZE + EC_SECRET_SIZE * nRingSize];
                if (generateRingSignatureAB(vchImageTest, preimage, nRingSize, nSecretOffset, ecSecret, pPubkeys, pSigC, pSigS) != 0)
                {
                    sError = "Error: generateRingSignatureAB() failed.";
                    return false;
                };
                if (pSigC.size() == EC_SECRET_SIZE)
                    memcpy(&txin.scriptSig[2], &pSigC[0], EC_SECRET_SIZE);
                else
                    printf("pSigC.size() : %zu Invalid!!\n", pSigC.size());

                // -- test verify
                if (verifyRingSignatureAB(vchImageTest, preimage, nRingSize, pPubkeys, pSigC, pSigS) != 0)
                {
                    sError = "Error: verifyRingSignatureAB() failed.";
                    return false;
                };
                }
                break;
            default:
                sError = "Unknown ring signature type.";
                return false;
        };

        OPENSSL_cleanse(&ecSecret.e[0], EC_SECRET_SIZE);
    };

    // -- check if new coins already exist (in case random is broken ?)
    if (!AreOutputsUnique(wtxNew))
    {
        sError = "Error: Anon outputs are not unique - is random working!.";
        return false;
    };

    return true;
};

bool CWallet::EstimateAnonFee(int64_t nValue, int nRingSize, std::string& sNarr, CWalletTx& wtxNew, int64_t& nFeeRet, std::string& sError)
{
    if (fDebugRingSig)
        printf("EstimateAnonFee()\n");

    nFeeRet = 0;

    // -- Check amount
    if (nValue <= 0)
    {
        sError = "Invalid amount";
        return false;
    };

    if (nValue + nTransactionFee > GetAnonBalance())
    {
        sError = "Insufficient Anonymous INN funds";
        return false;
    };

    CScript scriptNarration; // needed to match output id of narr
    std::vector<std::pair<CScript, int64_t> > vecSend;
    std::vector<std::pair<CScript, int64_t> > vecChange;

    if (!CreateAnonOutputs(NULL, nValue, sNarr, vecSend, scriptNarration))
    {
        sError = "CreateAnonOutputs() failed.";
        return false;
    };

    int64_t nFeeRequired;
	if (!AddAnonInputs(nRingSize == 1 ? RING_SIG_1 : RING_SIG_2, nValue, nRingSize, vecSend, vecChange, wtxNew, nFeeRequired, true, sError))
    {
        printf("EstimateAnonFee() AddAnonInputs failed %s.\n", sError.c_str());
        sError = "AddAnonInputs() failed.";
        return false;
    };

    nFeeRet = nFeeRequired;

    return true;
};

bool CWallet::ExpandLockedAnonOutput(CWalletDB *pwdb, CKeyID &ckeyId, CLockedAnonOutput &lao, std::set<uint256> &setUpdated)
{
    if (fDebugRingSig)
    {
        CBitcoinAddress addrTo(ckeyId);
        printf("%s %s\n", __func__, addrTo.ToString().c_str());
        AssertLockHeld(cs_main);
        AssertLockHeld(cs_wallet);
    };

    CStealthAddress sxFind;
    //sxFind.SetScanPubKey(lao.pkScan);

    bool fFound = false;
    ec_secret sSpendR;
    ec_secret sSpend;
    ec_secret sScan;

    ec_point pkEphem;


    std::set<CStealthAddress>::iterator si = stealthAddresses.find(sxFind);
    if (si != stealthAddresses.end())
    {
        fFound = true;

        if (si->spend_secret.size() != EC_SECRET_SIZE
         || si->scan_secret .size() != EC_SECRET_SIZE)
            return error("%s: Stealth address has no secret.", __func__);

        memcpy(&sScan.e[0], &si->scan_secret[0], EC_SECRET_SIZE);
        memcpy(&sSpend.e[0], &si->spend_secret[0], EC_SECRET_SIZE);

        pkEphem.resize(lao.pkEphem.size());
        memcpy(&pkEphem[0], lao.pkEphem.begin(), lao.pkEphem.size());

        if (StealthSecretSpend(sScan, pkEphem, sSpend, sSpendR) != 0)
            return error("%s: StealthSecretSpend() failed.", __func__);

    };
	/*
    // - check ext account stealth keys
    ExtKeyAccountMap::const_iterator mi;
    if (!fFound)
    for (mi = mapExtAccounts.begin(); mi != mapExtAccounts.end(); ++mi)
    {
        fFound = true;

        CExtKeyAccount *ea = mi->second;

        CKeyID sxId = lao.pkScan.GetID();

        AccStealthKeyMap::const_iterator miSk = ea->mapStealthKeys.find(sxId);
        if (miSk == ea->mapStealthKeys.end())
            continue;

        const CEKAStealthKey &aks = miSk->second;
        if (ea->IsLocked(aks))
            return error("%s: Stealth is locked.", __func__);

        ec_point pkExtracted;
        ec_secret sShared;

        pkEphem.resize(lao.pkEphem.size());
        memcpy(&pkEphem[0], lao.pkEphem.begin(), lao.pkEphem.size());
        memcpy(&sScan.e[0], aks.skScan.begin(), EC_SECRET_SIZE);

        // - need sShared to extract key
        if (StealthSecret(sScan, pkEphem, aks.pkSpend, sShared, pkExtracted) != 0)
            return error("%s: StealthSecret() failed.", __func__);

        CKey kChild;

        if (0 != ea->ExpandStealthChildKey(&aks, sShared, kChild))
            return error("%s: ExpandStealthChildKey() failed %s.", __func__, aks.ToStealthAddress().c_str());

        memcpy(&sSpendR.e[0], kChild.begin(), EC_SECRET_SIZE);
    };
	*/


    if (!fFound)
        return error("%s: No stealth key found.", __func__);

    ec_point pkTestSpendR;
    if (SecretToPublicKey(sSpendR, pkTestSpendR) != 0)
        return error("%s: SecretToPublicKey() failed.", __func__);


    //CKey key;
    CKey key;
  	CSecret vchSecret;
  	vchSecret.resize(ec_secret_size);

   	key.Set(&vchSecret[0], &sSpendR.e[0], true);

    if (!key.IsValid())
        return error("%s: Reconstructed key is invalid.", __func__);

    CPubKey pkCoin = key.GetPubKey();
    if (!pkCoin.IsValid())
        return error("%s: pkCoin is invalid.", __func__);

    CKeyID keyIDTest = pkCoin.GetID();
    if (keyIDTest != ckeyId)
    {
        printf("%s: Error: Generated secret does not match.\n", __func__);
        if (fDebugRingSig)
        {
            printf("test   %s\n", keyIDTest.ToString().c_str());
            printf("gen    %s\n", ckeyId.ToString().c_str());
        };
        return false;
    };

    if (fDebugRingSig)
    {
        CBitcoinAddress coinAddress(keyIDTest);
        printf("Adding secret to key %s.\n", coinAddress.ToString().c_str());
    };

    if (!AddKeyInDBTxn(pwdb, key))
        return error("%s: AddKeyInDBTxn failed.", __func__);

    // -- store keyimage
    ec_point pkImage;
    ec_point pkOldImage;
    getOldKeyImage(pkCoin, pkOldImage);
    if (generateKeyImage(pkTestSpendR, sSpendR, pkImage) != 0)
        return error("%s: generateKeyImage failed.", __func__);

    bool fSpentAOut = false;


    setUpdated.insert(lao.outpoint.hash);

    {
        // -- check if this output is already spent
        CTxDB txdb;

        CKeyImageSpent kis;

        bool fInMemPool;
        CAnonOutput ao;
        txdb.ReadAnonOutput(pkCoin, ao);
        if ((GetKeyImage(&txdb, pkImage, kis, fInMemPool) && !fInMemPool)
          ||(GetKeyImage(&txdb, pkOldImage, kis, fInMemPool) && !fInMemPool)) // shouldn't be possible for kis to be in mempool here
        {
            fSpentAOut = true;

            WalletTxMap::iterator miw = mapWallet.find(lao.outpoint.hash);
            if (miw != mapWallet.end())
            {
                CWalletTx& wtx = (*miw).second;
                wtx.MarkSpent(lao.outpoint.n);

                if (!pwdb->WriteTx(lao.outpoint.hash, wtx))
                    return error("%s: WriteTx %s failed.", __func__, wtx.ToString().c_str());

                wtx.MarkDirty();
            };
        };
    } // txdb

    COwnedAnonOutput oao(lao.outpoint, fSpentAOut);
    if (!pwdb->WriteOwnedAnonOutput(pkImage, oao)
      ||!pwdb->WriteOldOutputLink(pkOldImage, pkImage)
      ||!pwdb->WriteOwnedAnonOutputLink(pkCoin, pkImage))
    {
        return error("%s: WriteOwnedAnonOutput() failed.", __func__);
    };

    if (fDebugRingSig)
        printf("Adding anon output to wallet: %s.\n", HexStr(pkImage).c_str());

    return true;
};

bool CWallet::ProcessLockedAnonOutputs()
{
    if (fDebugRingSig)
    {
        printf("%s\n", __func__);
        AssertLockHeld(cs_main);
        AssertLockHeld(cs_wallet);
    };
    // -- process owned anon outputs received when wallet was locked.


    std::set<uint256> setUpdated;

    CWalletDB walletdb(strWalletFile, "cr+");
    walletdb.TxnBegin();
    Dbc *pcursor = walletdb.GetTxnCursor();

    if (!pcursor)
        throw runtime_error(strprintf("%s : cannot create DB cursor.", __func__).c_str());
    unsigned int fFlags = DB_SET_RANGE;
    while (true)
    {
        // Read next record
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        if (fFlags == DB_SET_RANGE)
            ssKey << std::string("lao");
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        int ret = walletdb.ReadAtCursor(pcursor, ssKey, ssValue, fFlags);
        fFlags = DB_NEXT;
        if (ret == DB_NOTFOUND)
        {
            break;
        } else
        if (ret != 0)
        {
            pcursor->close();
            throw runtime_error(strprintf("%s : error scanning DB.", __func__).c_str());
        };

        // Unserialize
        string strType;
        ssKey >> strType;
        if (strType != "lao")
            break;
        CLockedAnonOutput lockedAnonOutput;
        CKeyID ckeyId;
        ssKey >> ckeyId;
        ssValue >> lockedAnonOutput;

        if (ExpandLockedAnonOutput(&walletdb, ckeyId, lockedAnonOutput, setUpdated))
        {
            if ((ret = pcursor->del(0)) != 0)
               printf("%s : Delete failed %d, %s\n", __func__, ret, db_strerror(ret));
        };
    };

    pcursor->close();

    walletdb.TxnCommit();

    std::set<uint256>::iterator it;
    for (it = setUpdated.begin(); it != setUpdated.end(); ++it)
    {
        WalletTxMap::iterator miw = mapWallet.find(*it);
        if (miw == mapWallet.end())
            continue;
        CWalletTx& wtx = (*miw).second;
        wtx.MarkDirty();
        wtx.fDebitCached = 2; // force update

        NotifyTransactionChanged(this, *it, CT_UPDATED);
    };

    return true;
};

extern CWallet* pwalletMain;
void SendMoneyCheck(CAmount nValue)
{
    // Check amount
    if (nValue <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid amount");

    if (nValue > pwalletMain->GetBalance())
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");

    string strError;
    if (pwalletMain->IsLocked())
    {
        strError = "Error: Wallet locked, unable to create transaction!";
        printf("SendMoney() : %s", strError.c_str());
        throw JSONRPCError(RPC_WALLET_ERROR, strError);
    }

    if (fWalletUnlockStakingOnly)
    {
        string strError = ("Error: Wallet unlocked for block minting only, unable to create transaction.");
        printf("SendMoney() : %s", strError.c_str());
        throw JSONRPCError(RPC_WALLET_ERROR, strError);
    }
}

void SendName(CScript scriptPubKey, CAmount nValue, CWalletTx& wtxNew, const CWalletTx& wtxNameIn, CAmount nFeeInput)
{
    SendMoneyCheck(nValue);

    // Create and send the transaction
    string strError;
    CReserveKey reservekey(pwalletMain);
    CAmount nFeeRequired;
    if (!pwalletMain->CreateNameTx(scriptPubKey, nValue, wtxNameIn, nFeeInput, wtxNew, reservekey, nFeeRequired, strError))
    {
        if (nValue + nFeeRequired > pwalletMain->GetBalance())
            strError = strprintf("Error: This transaction requires a transaction fee of at least %s because of its amount, complexity, or use of recently received funds!", FormatMoney(nFeeRequired).c_str());
        printf("SendMoney() : %s\n", strError.c_str());
        throw JSONRPCError(RPC_WALLET_ERROR, strError);
    }
    if (!pwalletMain->CommitTransaction(wtxNew, reservekey))
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: The transaction was rejected! This might happen if some of the coins in your wallet were already spent, such as if you used a copy of wallet.dat and coins were spent in the copy but not marked as spent here.");
}

static const int64_t MIN_COLD_STAKE_AMOUNT = 100 * COIN; // 100 min

bool CWallet::CreateColdStakeDelegation(const CKeyID& stakerKeyID, const CKeyID& ownerKeyID,
                                        int64_t nValue, CWalletTx& wtxNew, std::string& strError)
{
    if (nValue <= 0)
    {
        strError = "Invalid amount";
        return false;
    }

    if (nValue < MIN_COLD_STAKE_AMOUNT)
    {
        strError = strprintf("Minimum cold stake delegation is %s INN", FormatMoney(MIN_COLD_STAKE_AMOUNT).c_str());
        return false;
    }

    if (nValue + nTransactionFee > GetBalance())
    {
        strError = "Insufficient funds";
        return false;
    }

    CScript scriptColdStake = GetScriptForColdStaking(stakerKeyID, ownerKeyID);

    CReserveKey reservekey(this);
    int64_t nFeeRequired;
    int32_t nChangePos;

    vector<pair<CScript, int64_t> > vecSend;
    vecSend.push_back(make_pair(scriptColdStake, nValue));

    if (!CreateTransaction(vecSend, wtxNew, reservekey, nFeeRequired, nChangePos))
    {
        if (nValue + nFeeRequired > GetBalance())
            strError = strprintf("Error: This transaction requires a fee of at least %s", FormatMoney(nFeeRequired).c_str());
        else
            strError = "Transaction creation failed";
        return false;
    }

    if (!CommitTransaction(wtxNew, reservekey))
    {
        strError = "Error: The transaction was rejected";
        return false;
    }

    return true;
}

int64_t CWallet::GetColdStakingBalance() const
{
    int64_t nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (!pcoin->IsFinal() || !pcoin->IsTrusted())
                continue;

            for (unsigned int i = 0; i < pcoin->vout.size(); i++)
            {
                if (pcoin->IsSpent(i))
                    continue;
                if (IsPayToColdStaking(pcoin->vout[i].scriptPubKey))
                {
                    isminetype mine = IsMine(pcoin->vout[i]);
                    if (mine != MINE_NO)
                    {
                        if (pcoin->vout[i].nValue > 0 && nTotal <= MAX_MONEY - pcoin->vout[i].nValue)
                            nTotal += pcoin->vout[i].nValue;
                    }
                }
            }
        }
    }
    return nTotal;
}

bool CWallet::NeedsStakingPreparation() const
{
    StakingMode eMode;
    {
        LOCK(cs_stakingMode);
        eMode = nStakingMode;
    }
    if (eMode == STAKE_NULLSTAKE)
        return (GetBalance() > 0 && GetShieldedBalance() == 0);
    if (eMode == STAKE_COLD)
        return (GetColdStakingBalance() == 0 && GetBalance() > 0);
    if (eMode == STAKE_NULLSTAKE_COLD)
        return (GetShieldedBalance() == 0 && GetBalance() > 0);
    return false;
}

bool CWallet::AddColdStakeDelegation(const CColdStakeDelegation& deleg)
{
    LOCK(cs_shielded);
    mapColdStakeDelegations[deleg.hashOwner] = deleg;
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile);
        walletdb.WriteColdStakeDelegation(deleg.hashOwner, deleg);
    }
    return true;
}

bool CWallet::ImportColdStakeDelegation(const CColdStakeDelegation& deleg)
{
    if (deleg.IsNull())
        return false;
    if (deleg.vchPkStake.size() != 33)
        return false;

    return AddColdStakeDelegation(deleg);
}

bool CWallet::RevokeColdStakeDelegation(const uint256& hashOwner)
{
    LOCK(cs_shielded);
    std::map<uint256, CColdStakeDelegation>::iterator it = mapColdStakeDelegations.find(hashOwner);
    if (it == mapColdStakeDelegations.end())
        return false;

    mapColdStakeDelegations.erase(it);
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile);
        walletdb.EraseColdStakeDelegation(hashOwner);
    }
    return true;
}

std::vector<CWallet::CShieldedWalletNote> CWallet::SelectShieldedNotesForColdStaking(const CColdStakeDelegation& deleg) const
{
    std::vector<CShieldedWalletNote> vSelected;
    LOCK(cs_shielded);
    for (size_t i = 0; i < vShieldedNotes.size(); i++)
    {
        const CShieldedWalletNote& wnote = vShieldedNotes[i];
        if (wnote.fSpent || wnote.note.nValue <= 0)
            continue;
        if (deleg.nDelegateAmount > 0 && wnote.note.nValue > deleg.nDelegateAmount)
            continue;
        vSelected.push_back(wnote);
    }
    return vSelected;
}


static const int64_t SPV_BLOCK_REQUEST_INTERVAL = 30;
static size_t GetSPVUtxoCacheMaxSize()
{
    return (size_t)GetArg("-spvutxocachesize", 10000);
}

void CWallet::UpdateSPVUtxo(const COutPoint& outpoint, const SPVUtxo& utxo)
{
    LOCK(cs_spvutxos);

    SPVUtxo verifiedUtxo = utxo;

    if (!utxo.vMerkleBranch.empty())
    {
        verifiedUtxo.fVerified = verifiedUtxo.VerifyMerkleProof();
        if (!verifiedUtxo.fVerified)
        {
            printf("SPV: Rejected UTXO %s:%d - merkle proof verification failed\n",
                   outpoint.hash.ToString().c_str(), outpoint.n);
            return;
        }
    }
    else if (utxo.fVerified)
    {
        LOCK(cs_main);
        if (!mapBlockIndex.count(utxo.hashBlock))
        {
            printf("SPV: Rejected UTXO %s:%d - claimed verified but block %s not in index\n",
                   outpoint.hash.ToString().c_str(), outpoint.n,
                   utxo.hashBlock.ToString().c_str());
            verifiedUtxo.fVerified = false;
        }
    }

    mapSPVUtxos[outpoint] = verifiedUtxo;

    if (mapSPVUtxos.size() > GetSPVUtxoCacheMaxSize())
    {
        PruneSPVUtxos();
    }
}

void CWallet::RemoveSPVUtxo(const COutPoint& outpoint)
{
    LOCK(cs_spvutxos);
    mapSPVUtxos.erase(outpoint);
}

void CWallet::MarkSPVUtxoSpent(const COutPoint& outpoint)
{
    LOCK(cs_spvutxos);
    auto it = mapSPVUtxos.find(outpoint);
    if (it != mapSPVUtxos.end())
    {
        it->second.fSpent = true;
    }
}

bool CWallet::IsSPVUtxoSpent(const COutPoint& outpoint) const
{
    LOCK(cs_spvutxos);
    auto it = mapSPVUtxos.find(outpoint);
    if (it != mapSPVUtxos.end())
    {
        return it->second.fSpent;
    }
    return IsSpent(outpoint.hash, outpoint.n);
}

void CWallet::PruneSPVUtxos()
{
    size_t nMaxSize = GetSPVUtxoCacheMaxSize();

    std::vector<COutPoint> toRemove;
    for (const auto& item : mapSPVUtxos)
    {
        if (item.second.fSpent)
        {
            toRemove.push_back(item.first);
        }
    }
    for (const COutPoint& outpoint : toRemove)
    {
        mapSPVUtxos.erase(outpoint);
    }

    if (mapSPVUtxos.size() > nMaxSize)
    {
        std::vector<std::pair<int, COutPoint>> vecByPriority; // (priority, outpoint)
        for (const auto& item : mapSPVUtxos)
        {
            int nPriority = item.second.fVerified ? 1000000 : 0;
            nPriority += item.second.nHeight;
            vecByPriority.push_back(std::make_pair(nPriority, item.first));
        }
        std::sort(vecByPriority.begin(), vecByPriority.end());

        size_t nToEvict = mapSPVUtxos.size() - nMaxSize;
        for (size_t i = 0; i < nToEvict && i < vecByPriority.size(); i++)
        {
            mapSPVUtxos.erase(vecByPriority[i].second);
        }

        if (fDebug)
            printf("SPV: LRU-evicted %zu UTXOs from cache (limit: %zu)\n", nToEvict, nMaxSize);
    }

    if (!toRemove.empty() && fDebug)
    {
        printf("SPV: Pruned %zu spent UTXOs from cache\n", toRemove.size());
    }
}

void CWallet::PopulateSPVUtxosFromWallet()
{
    LOCK2(cs_main, cs_wallet);
    LOCK(cs_spvutxos);

    printf("SPV: Populating UTXO cache from wallet...\n");
    int nCount = 0;
    int nVerified = 0;

    std::map<uint256, CBlock> mapBlockCache;

    for (const auto& item : mapWallet)
    {
        const CWalletTx& wtx = item.second;
        const uint256& txhash = item.first;

        if (wtx.GetDepthInMainChain() < 1)
            continue;

        if (wtx.GetBlocksToMaturity() > 0)
            continue;

        uint256 hashBlock = wtx.hashBlock;
        int nHeight = 0;
        CBlockIndex* pindex = NULL;
        if (mapBlockIndex.count(hashBlock))
        {
            pindex = mapBlockIndex[hashBlock];
            nHeight = pindex->nHeight;
        }

        for (unsigned int i = 0; i < wtx.vout.size(); i++)
        {
            if (wtx.IsSpent(i))
                continue;

            if (!IsMine(wtx.vout[i]))
                continue;

            if (wtx.nVersion == ANON_TXN_VERSION && wtx.vout[i].IsAnonOutput())
                continue;

            if (IsLockedCoin(txhash, i))
                continue;

            COutPoint outpoint(txhash, i);

            SPVUtxo utxo;
            utxo.txhash = txhash;
            utxo.n = i;
            utxo.nValue = wtx.vout[i].nValue;
            utxo.nHeight = nHeight;
            utxo.hashBlock = hashBlock;
            utxo.nTime = wtx.nTime;
            utxo.scriptPubKey = wtx.vout[i].scriptPubKey;
            utxo.fHaveBlock = true;
            utxo.fSpent = false;
            utxo.fVerified = false;
            utxo.nLastBlockRequest = 0;
            utxo.nTxIndex = -1;

            if (pindex && pindex->nFile > 0)
            {
                if (mapBlockCache.find(hashBlock) == mapBlockCache.end())
                {
                    CBlock block;
                    if (block.ReadFromDisk(pindex, true))
                    {
                        block.BuildMerkleTree();
                        mapBlockCache[hashBlock] = block;
                    }
                }

                if (mapBlockCache.count(hashBlock))
                {
                    CBlock& block = mapBlockCache[hashBlock];

                    int nTxIndex = -1;
                    for (size_t j = 0; j < block.vtx.size(); j++)
                    {
                        if (block.vtx[j].GetHash() == txhash)
                        {
                            nTxIndex = j;
                            break;
                        }
                    }

                    if (nTxIndex >= 0)
                    {
                        utxo.nTxIndex = nTxIndex;
                        utxo.hashMerkleRoot = block.hashMerkleRoot;
                        utxo.vMerkleBranch = block.GetMerkleBranch(nTxIndex);
                        utxo.fVerified = utxo.VerifyMerkleProof();
                        if (utxo.fVerified)
                            nVerified++;
                    }
                }
            }

            if (!utxo.fVerified)
            {
                utxo.fVerified = true;
            }

            mapSPVUtxos[outpoint] = utxo;
            nCount++;
        }
    }

    printf("SPV: Populated %d UTXOs into cache (%d with merkle proofs)\n", nCount, nVerified);
}

bool CWallet::SaveSPVUtxoCache()
{
    if (!fHybridSPV)
        return true;

    LOCK(cs_spvutxos);

    boost::filesystem::path pathCache = GetDataDir() / "spvutxos.dat";
    FILE* file = fopen(pathCache.string().c_str(), "wb");
    if (!file)
    {
        printf("SPV: Failed to open %s for writing\n", pathCache.string().c_str());
        return false;
    }

    CAutoFile fileout(file, SER_DISK, CLIENT_VERSION);

    try {
        fileout << (uint32_t)mapSPVUtxos.size();
        for (const auto& item : mapSPVUtxos)
        {
            fileout << item.first;
            fileout << item.second.txhash;
            fileout << item.second.n;
            fileout << item.second.nValue;
            fileout << item.second.nHeight;
            fileout << item.second.hashBlock;
            fileout << item.second.hashMerkleRoot;
            fileout << item.second.vMerkleBranch;
            fileout << item.second.nTxIndex;
            fileout << item.second.fHaveBlock;
            fileout << item.second.fSpent;
            fileout << item.second.fVerified;
            fileout << item.second.nTime;
            fileout << item.second.scriptPubKey;
        }
    }
    catch (std::exception& e) {
        printf("SPV: Error saving UTXO cache: %s\n", e.what());
        return false;
    }

    printf("SPV: Saved %zu UTXOs to cache file\n", mapSPVUtxos.size());
    return true;
}

bool CWallet::LoadSPVUtxoCache()
{
    if (!fHybridSPV)
        return true;

    boost::filesystem::path pathCache = GetDataDir() / "spvutxos.dat";
    if (!boost::filesystem::exists(pathCache))
    {
        printf("SPV: No cached UTXO file found, will rebuild from wallet\n");
        return false;
    }

    FILE* file = fopen(pathCache.string().c_str(), "rb");
    if (!file)
        return false;

    CAutoFile filein(file, SER_DISK, CLIENT_VERSION);

    LOCK(cs_spvutxos);
    mapSPVUtxos.clear();

    try {
        uint32_t nCount;
        filein >> nCount;

        for (uint32_t i = 0; i < nCount; i++)
        {
            COutPoint outpoint;
            SPVUtxo utxo;

            filein >> outpoint;
            filein >> utxo.txhash;
            filein >> utxo.n;
            filein >> utxo.nValue;
            filein >> utxo.nHeight;
            filein >> utxo.hashBlock;
            filein >> utxo.hashMerkleRoot;
            filein >> utxo.vMerkleBranch;
            filein >> utxo.nTxIndex;
            filein >> utxo.fHaveBlock;
            filein >> utxo.fSpent;
            filein >> utxo.fVerified;
            filein >> utxo.nTime;
            filein >> utxo.scriptPubKey;

            utxo.nLastBlockRequest = 0;
            mapSPVUtxos[outpoint] = utxo;
        }
    }
    catch (std::exception& e) {
        printf("SPV: Error loading UTXO cache: %s\n", e.what());
        mapSPVUtxos.clear();
        return false;
    }

    printf("SPV: Loaded %zu UTXOs from cache file\n", mapSPVUtxos.size());
    return true;
}

void CWallet::AvailableCoinsForStakingSPV(std::vector<COutPoint>& vCoins) const
{
    vCoins.clear();
    unsigned int nSpendTime = GetAdjustedTime();

    LOCK(cs_spvutxos);
    for (const auto& item : mapSPVUtxos)
    {
        const SPVUtxo& utxo = item.second;

        if (utxo.fSpent)
            continue;

        if (utxo.nTime + nStakeMinAge > nSpendTime)
            continue;

        if (utxo.nValue < nMinimumInputValue)
            continue;

        if (!utxo.fVerified && !utxo.fHaveBlock)
        {
            continue;
        }

        vCoins.push_back(item.first);
    }
}

void CWallet::MarkSPVBlockAvailable(const uint256& hashBlock)
{
    LOCK(cs_spvutxos);
    for (auto& item : mapSPVUtxos)
    {
        if (item.second.hashBlock == hashBlock)
        {
            item.second.fHaveBlock = true;
            item.second.fVerified = true;
        }
    }
}

bool CWallet::RequestBlockForStaking(const uint256& hashBlock, bool fWait)
{
    int64_t nNow = GetTime();

    {
        LOCK(cs_spvutxos);
        for (auto& item : mapSPVUtxos)
        {
            if (item.second.hashBlock == hashBlock)
            {
                if (nNow - item.second.nLastBlockRequest < SPV_BLOCK_REQUEST_INTERVAL)
                {
                    return false;
                }
                item.second.nLastBlockRequest = nNow;
                break;
            }
        }
    }

    extern bool FetchBlockForStaking(const uint256& hashBlock);
    bool fRequested = FetchBlockForStaking(hashBlock);

    if (fWait && fRequested)
    {
        int64_t nWaitUntil = GetTime() + 10;
        while (GetTime() < nWaitUntil)
        {
            MilliSleep(100);

            {
                LOCK(cs_main);
                if (mapBlockIndex.count(hashBlock))
                {
                    CBlockIndex* pindex = mapBlockIndex[hashBlock];
                    if (pindex->nFile > 0)
                    {
                        MarkSPVBlockAvailable(hashBlock);
                        return true;
                    }
                }
            }
        }
        return false;
    }

    return fRequested;
}

bool CWallet::SelectCoinsForStakingSPV(std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet) const
{
    std::vector<COutPoint> vSPVCoins;
    AvailableCoinsForStakingSPV(vSPVCoins);

    setCoinsRet.clear();

    LOCK2(cs_main, cs_wallet);

    std::vector<uint256> vBlocksNeeded;

    for (const COutPoint& outpoint : vSPVCoins)
    {
        if (IsSpent(outpoint.hash, outpoint.n))
        {
            const_cast<CWallet*>(this)->MarkSPVUtxoSpent(outpoint);
            continue;
        }

        std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(outpoint.hash);
        if (it != mapWallet.end())
        {
            const CWalletTx* pcoin = &(it->second);
            if (outpoint.n < pcoin->vout.size())
            {
                if (pcoin->hashBlock != 0 && mapBlockIndex.count(pcoin->hashBlock))
                {
                    CBlockIndex* pindex = mapBlockIndex[pcoin->hashBlock];
                    if (pindex->nFile > 0)
                    {
                        setCoinsRet.insert(std::make_pair(pcoin, outpoint.n));
                    }
                    else
                    {
                        vBlocksNeeded.push_back(pcoin->hashBlock);
                    }
                }
            }
        }
        else
        {
            LOCK(cs_spvutxos);
            auto spvIt = mapSPVUtxos.find(outpoint);
            if (spvIt != mapSPVUtxos.end())
            {
                if (spvIt->second.fHaveBlock && spvIt->second.fVerified)
                {
                    if (mapBlockIndex.count(spvIt->second.hashBlock))
                    {
                        CBlockIndex* pindex = mapBlockIndex[spvIt->second.hashBlock];
                        if (pindex->nFile > 0)
                        {
                            CBlock block;
                            if (block.ReadFromDisk(pindex, true))
                            {
                                for (const CTransaction& tx : block.vtx)
                                {
                                    if (tx.GetHash() == outpoint.hash)
                                    {
                                        CWalletTx wtx(const_cast<CWallet*>(this), tx);
                                        wtx.hashBlock = spvIt->second.hashBlock;
                                        wtx.nTime = spvIt->second.nTime;
                                        const_cast<CWallet*>(this)->AddToWallet(wtx);

                                        auto newIt = mapWallet.find(outpoint.hash);
                                        if (newIt != mapWallet.end())
                                        {
                                            const CWalletTx* pcoin = &(newIt->second);
                                            if (outpoint.n < pcoin->vout.size())
                                                setCoinsRet.insert(std::make_pair(pcoin, outpoint.n));
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                else if (!spvIt->second.fHaveBlock)
                {
                    vBlocksNeeded.push_back(spvIt->second.hashBlock);
                }
            }
        }
    }

    for (const uint256& hashBlock : vBlocksNeeded)
    {
        const_cast<CWallet*>(this)->RequestBlockForStaking(hashBlock, false);
    }

    return !setCoinsRet.empty();
}

CShieldedPaymentAddress CWallet::GenerateNewShieldedAddress()
{
    LOCK(cs_shielded);

    CShieldedSpendingKey sk;
    if (!GenerateShieldedSpendingKey(sk))
        throw std::runtime_error("GenerateNewShieldedAddress() : failed to generate spending key");

    CShieldedFullViewingKey fvk;
    if (!DeriveShieldedFullViewingKey(sk, fvk))
        throw std::runtime_error("GenerateNewShieldedAddress() : failed to derive full viewing key");

    CShieldedIncomingViewingKey ivk;
    if (!DeriveShieldedIncomingViewingKey(fvk, ivk))
        throw std::runtime_error("GenerateNewShieldedAddress() : failed to derive incoming viewing key");

    std::vector<unsigned char> d;
    if (!GenerateShieldedDiversifier(d))
        throw std::runtime_error("GenerateNewShieldedAddress() : failed to generate diversifier");

    CShieldedPaymentAddress addr;
    if (!DeriveShieldedPaymentAddress(ivk, d, addr))
        throw std::runtime_error("GenerateNewShieldedAddress() : failed to derive payment address");

    mapShieldedSpendingKeys[addr] = sk;
    mapShieldedViewingKeys[addr] = ivk;

    {
        CWalletDB walletdb(strWalletFile);
        walletdb.WriteShieldedKey(addr, sk);
        walletdb.WriteShieldedViewingKey(addr, ivk);
    }

    if (fDebug)
        printf("GenerateNewShieldedAddress() : generated new shielded address\n");

    return addr;
}

bool CWallet::AddShieldedSpendingKey(const CShieldedPaymentAddress& addr, const CShieldedSpendingKey& key)
{
    LOCK(cs_shielded);
    mapShieldedSpendingKeys[addr] = key;

    CShieldedFullViewingKey fvk;
    DeriveShieldedFullViewingKey(key, fvk);
    CShieldedIncomingViewingKey ivk;
    DeriveShieldedIncomingViewingKey(fvk, ivk);
    mapShieldedViewingKeys[addr] = ivk;

    {
        CWalletDB walletdb(strWalletFile);
        walletdb.WriteShieldedKey(addr, key);
        walletdb.WriteShieldedViewingKey(addr, ivk);
    }

    return true;
}

bool CWallet::AddShieldedViewingKey(const CShieldedPaymentAddress& addr, const CShieldedIncomingViewingKey& ivk)
{
    LOCK(cs_shielded);
    mapShieldedViewingKeys[addr] = ivk;
    return true;
}

bool CWallet::HaveShieldedSpendingKey(const CShieldedPaymentAddress& addr) const
{
    LOCK(cs_shielded);
    return mapShieldedSpendingKeys.count(addr) > 0;
}

bool CWallet::HaveShieldedViewingKey(const CShieldedPaymentAddress& addr) const
{
    LOCK(cs_shielded);
    return mapShieldedViewingKeys.count(addr) > 0;
}

bool CWallet::IsShieldedOutputMine(
    const CShieldedOutputDescription& output, int nTxVersion,
    CShieldedNote& noteOut) const
{
    LOCK(cs_shielded);

    if (!output.vchRecipientScript.empty())
    {
        ShieldedRecipientPayloadKind kind = SHIELDED_RECIPIENT_NONE;
        CShieldedPaymentAddress publicAddr;
        CShieldedNote plainNote;
        if (!DecodeShieldedRecipientPayload(
                nTxVersion, output.vchRecipientScript, kind,
                publicAddr, plainNote))
            return false;

        if (kind == SHIELDED_RECIPIENT_LEGACY_NOTE)
        {
            if (mapShieldedViewingKeys.count(plainNote.addr) > 0)
            {
                uint256 expectedCmu = plainNote.GetCommitment();
                if (expectedCmu == output.cmu)
                {
                    noteOut = plainNote;
                    return true;
                }
            }
        }
        else if (kind == SHIELDED_RECIPIENT_ADDRESS)
        {
            std::map<CShieldedPaymentAddress, CShieldedIncomingViewingKey>::const_iterator it =
                mapShieldedViewingKeys.find(publicAddr);
            if (it != mapShieldedViewingKeys.end() &&
                DecryptShieldedNote(output.vchEncCiphertext, output.vchEphemeralKey,
                                    publicAddr.vchPkD, publicAddr.vchDiversifier,
                                    it->second, noteOut))
            {
                uint256 expectedCmu = noteOut.GetCommitment();
                if (expectedCmu == output.cmu)
                    return true;
            }
        }
    }

    for (const auto& pair : mapShieldedViewingKeys)
    {
        if (DecryptShieldedNote(output.vchEncCiphertext, output.vchEphemeralKey,
                                pair.first.vchPkD, pair.first.vchDiversifier,
                                pair.second, noteOut))
        {
            uint256 expectedCmu = noteOut.GetCommitment();
            if (expectedCmu == output.cmu)
                return true;
        }
    }
    return false;
}

int64_t CWallet::GetShieldedBalance() const
{
    LOCK(cs_shielded);
    int64_t nBalance = 0;
    for (const CShieldedWalletNote& wnote : vShieldedNotes)
    {
        if (!wnote.fSpent)
        {
            if (wnote.note.nValue > 0 && nBalance > std::numeric_limits<int64_t>::max() - wnote.note.nValue)
                return std::numeric_limits<int64_t>::max();
            nBalance += wnote.note.nValue;
        }
    }
    return nBalance;
}

bool CWallet::DisconnectShieldedBlockChecked(const CBlock& block,
                                             const CBlockIndex* pindex,
                                             std::string& strErrorOut)
{
    // No global tree is necessarily this block's predecessor; notes are erased by their
    // creating tx hash and persisted key.
    strErrorOut.clear();
    std::set<uint256> setDAGSkippedTxs;
    {
        LOCK(cs_main);
        if (!pindex || !pindex->phashBlock ||
            pindex->GetBlockHash() != block.GetHash())
        {
            strErrorOut = "shielded wallet disconnect received a missing or mismatched block index";
            return false;
        }
        if (pindex->nHeight < FORK_HEIGHT_SHIELDED)
        {
            strErrorOut = strprintf("shielded wallet disconnect received pre-activation block height %d",
                                    pindex->nHeight);
            return false;
        }
        if (pindex->nHeight >= FORK_HEIGHT_DAG)
        {
            CTxDB txdb("r");
            const TxDBReadStatus status = txdb.ReadDAGSkippedTxsStatus(
                block, setDAGSkippedTxs, strErrorOut);
            if (status != TXDB_READ_FOUND)
            {
                if (strErrorOut.empty())
                    strErrorOut = status == TXDB_READ_NOT_FOUND
                        ? "exact connect-time DAG active set is missing"
                        : "exact connect-time DAG active set is corrupt";
                return false;
            }
        }
    }

    return DisconnectShieldedBlockChecked(block, pindex,
                                           setDAGSkippedTxs,
                                           strErrorOut);
}

bool CWallet::DisconnectShieldedBlockChecked(
    const CBlock& block, const CBlockIndex* pindex,
    const std::set<uint256>& setDAGSkippedTxs,
    std::string& strErrorOut)
{
    strErrorOut.clear();
    {
        LOCK(cs_main);
        if (!pindex || !pindex->phashBlock ||
            pindex->GetBlockHash() != block.GetHash())
        {
            strErrorOut = "shielded wallet recovery disconnect received a missing or mismatched block index";
            return false;
        }
        if (pindex->nHeight < FORK_HEIGHT_SHIELDED)
        {
            strErrorOut = strprintf("shielded wallet recovery disconnect received pre-activation block height %d",
                                    pindex->nHeight);
            return false;
        }
        std::set<uint256> setBlockTxHashes;
        for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
             it != block.vtx.end(); ++it)
            setBlockTxHashes.insert(it->GetHash());
        for (std::set<uint256>::const_iterator it = setDAGSkippedTxs.begin();
             it != setDAGSkippedTxs.end(); ++it)
        {
            if (!setBlockTxHashes.count(*it))
            {
                strErrorOut = "shielded wallet recovery plan names a skipped transaction absent from its block";
                return false;
            }
        }
    }

    std::vector<const CTransaction*> vTransactions;
    std::set<uint256> setActiveShieldedTxHashes;
    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
    {
        if (it->IsShielded() &&
            !setDAGSkippedTxs.count(it->GetHash()))
        {
            vTransactions.push_back(&*it);
            setActiveShieldedTxHashes.insert(it->GetHash());
        }
    }

    LOCK2(cs_wallet, cs_shielded);
    std::set<size_t> setCreatedNoteIndices;
    for (size_t noteIndex = 0; noteIndex < vShieldedNotes.size(); ++noteIndex)
    {
        if (setActiveShieldedTxHashes.count(vShieldedNotes[noteIndex].txhash))
            setCreatedNoteIndices.insert(noteIndex);
    }

    std::vector<size_t> vUnspentNoteIndices;
    if (!CollectWalletShieldedSpends(*this, vTransactions, true,
                                     vUnspentNoteIndices, strErrorOut))
        return false;
    vUnspentNoteIndices.erase(
        std::remove_if(vUnspentNoteIndices.begin(), vUnspentNoteIndices.end(),
            [&setCreatedNoteIndices](size_t i) {
                return setCreatedNoteIndices.count(i) != 0;
            }),
        vUnspentNoteIndices.end());

    if (fFileBacked &&
        (!setCreatedNoteIndices.empty() || !vUnspentNoteIndices.empty()))
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.TxnBegin())
        {
            strErrorOut = "could not begin shielded wallet disconnect transaction";
            return false;
        }
        for (std::set<size_t>::const_iterator it = setCreatedNoteIndices.begin();
             it != setCreatedNoteIndices.end(); ++it)
        {
            const CShieldedWalletNote& note = vShieldedNotes[*it];
            if (!walletdb.EraseShieldedNote(note.txhash, note.nPosition))
            {
                walletdb.TxnAbort();
                strErrorOut = strprintf("failed to erase disconnected shielded wallet note %s:%u",
                                        note.txhash.ToString().substr(0, 20).c_str(),
                                        note.nPosition);
                return false;
            }
        }
        for (std::vector<size_t>::const_iterator it =
                 vUnspentNoteIndices.begin();
             it != vUnspentNoteIndices.end(); ++it)
        {
            const CShieldedWalletNote& note = vShieldedNotes[*it];
            if (!walletdb.WriteShieldedNoteSpent(note.txhash, note.nPosition,
                                                 false))
            {
                walletdb.TxnAbort();
                strErrorOut = strprintf("failed to restore disconnected shielded wallet note %s:%u",
                                        note.txhash.ToString().substr(0, 20).c_str(),
                                        note.nPosition);
                return false;
            }
        }
        if (!walletdb.TxnCommit())
        {
            strErrorOut = "failed to commit shielded wallet disconnect transaction";
            return false;
        }
    }

    for (std::vector<size_t>::const_iterator it = vUnspentNoteIndices.begin();
         it != vUnspentNoteIndices.end(); ++it)
        vShieldedNotes[*it].fSpent = false;
    for (std::set<size_t>::const_reverse_iterator it =
             setCreatedNoteIndices.rbegin();
         it != setCreatedNoteIndices.rend(); ++it)
        vShieldedNotes.erase(vShieldedNotes.begin() + *it);

    return DisconnectPrivacyVNextBlock(block, setDAGSkippedTxs, pindex,
                                       strErrorOut);
}

// The commitment the payload must carry for the transaction it will travel in.
static void PrivacyVNextBindingOf(const CTransaction& tx,
                                  PrivacyVNextDigest& bindingOut)
{
    const uint256 binding = GetPrivacyVNextTransparentBinding(tx);
    std::memcpy(bindingOut.data(), binding.begin(), 32);
}

// Re-derive the binding from the finished transaction before it is committed. The
// payload is already proven at this point, so a transparent side that changed after
// the binding was taken would spend the notes for a transaction consensus rejects.
static bool PrivacyVNextBindingHolds(const CTransaction& tx,
                                     const PrivacyVNextDigest& binding,
                                     std::string& strErrorOut)
{
    PrivacyVNextDigest actual;
    PrivacyVNextBindingOf(tx, actual);
    if (actual != binding)
    {
        strErrorOut = "the built IV5 transaction no longer matches the transparent "
                      "binding its payload proved";
        return false;
    }
    return true;
}

// Spread a value across two notes at a uniformly random point. A fixed split lets an
// observer who can compute the total -- which the cleartext balance and fee give for a
// shield -- read both note values straight off it.
static void SplitPrivacyVNextValue(int64_t nTotal, uint64_t& nFirstOut,
                                   uint64_t& nSecondOut)
{
    nFirstOut = nTotal > 0 ? GetRand((uint64_t)nTotal + 1) : 0;
    nSecondOut = (uint64_t)nTotal - nFirstOut;
}

bool CWallet::BuildPrivacyVNextFeeNote(
    int64_t nAmount,
    const CTransaction& txCoinbase,
    std::vector<unsigned char>& vchPayloadOut,
    std::string& strErrorOut)
{
    extern uint8_t PrivacyVNextNetworkIdForWallet();
    vchPayloadOut.clear();
    strErrorOut.clear();

    if (nAmount <= 0 || !MoneyRange(nAmount))
    {
        strErrorOut = "IV5 fee-note amount is out of range";
        return false;
    }
    if (vchPrivacyVNextSeed.size() != 32)
    {
        strErrorOut = "the wallet has no unlocked IV5 seed; run z_createiv5seed first";
        return false;
    }

    // Same finalized state a validator anchors against. An output-only payload
    // carries no membership proof, so the seed anchor serves before any epoch has
    // held the pool.
    std::vector<unsigned char> vchRoot;
    std::vector<unsigned char> vchParameterDigest;
    uint64_t nTreeSize = 0;
    {
        LOCK(cs_main);
        CTxDB txdb("r");
        CEpochState finalized;
        if (g_dagManager.GetFinalizedEpochStateAsOf(txdb, nBestHeight, finalized) &&
            finalized.nSerVersion >= EPOCHSTATE_SER_VERSION_V4 &&
            finalized.vchVNextRoot.size() == EPOCHSTATE_VNEXT_DIGEST_SIZE)
        {
            vchRoot = finalized.vchVNextRoot;
            nTreeSize = finalized.nVNextTreeSize;
            // The digest belongs to the same record as the anchor: a validator reads
            // both from the state this height names.
            vchParameterDigest = finalized.vchVNextParameterDigest;
        }
        else
        {
            PrivacyVNextEpochSeed seed;
            if (!LoadPrivacyVNextEpochSeed(seed, strErrorOut))
                return false;
            vchRoot = seed.vchRoot;
            nTreeSize = seed.nTreeSize;
            vchParameterDigest = seed.vchParameterDigest;
        }
    }
    if (vchRoot.size() != 32)
    {
        strErrorOut = "IV5 finalized root is unavailable";
        return false;
    }

    PrivacyVNextDigest seedDigest;
    std::memcpy(seedDigest.data(), &vchPrivacyVNextSeed[0], 32);
    const CDigestWipe seedDigestWipe(seedDigest);
    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    const uint8_t nNetwork = PrivacyVNextNetworkIdForWallet();

    // The transparent side is settled before the self-pay index is drawn, because the
    // index is drawn from it: a fee note spends no note, so the binding is the only
    // thing separating this payload's self-pay address from the last one's.
    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(txCoinbase, transparentBinding);

    // Self-pay: the internal range, never an index the user was given.
    PrivacyVNextDerivedKeys keys;
    const uint32_t nChangeIndex = PrivacyVNextChangeIndexFor(
        genesis, nNetwork, transparentBinding,
        std::vector<PrivacyVNextDigest>());
    if (!DerivePrivacyVNextChangeKeys(seedDigest, genesis, nNetwork, nChangeIndex,
                                      keys, strErrorOut))
        return false;

    // One note: consensus keys on the declared balance, not on the output count, but
    // a single output is the smallest payload that carries the whole sum.
    std::vector<PrivacyVNextNewOutput> vOutputs(1);
    vOutputs[0].recipient.nNetwork = nNetwork;
    vOutputs[0].recipient.nAddressType = 0;
    vOutputs[0].recipient.spendPublic = keys.spendPublic;
    vOutputs[0].recipient.viewPublic = keys.viewPublic;
    vOutputs[0].nAmount = (uint64_t)nAmount;

    PrivacyVNextDigest finalizedRoot;
    std::memcpy(finalizedRoot.data(), &vchRoot[0], 32);

    // The amount is published with its opening so anyone can check the note against the
    // block's IV5 fee sum; the recipient stays hidden and no range proof is needed.
    return BuildPrivacyVNextShieldPayload(nNetwork,
                                          iv5::COINBASE_FEE_NOTE_DISCLOSURE_MASK,
                                          genesis,
                                          keys.outgoingViewSecret, finalizedRoot,
                                          nTreeSize, transparentBinding,
                                          (uint64_t)nAmount, 0, vOutputs,
                                          vchPayloadOut, strErrorOut,
                                          &vchParameterDigest);
}

// Called by the miner under cs_main and mempool.cs, like BuildPrivacyVNextFeeNote, so
// neither takes cs_wallet.
bool CWallet::CanBuildPrivacyVNextFeeNote() const
{
    return vchPrivacyVNextSeed.size() == 32;
}

bool CWallet::GetPrivacyVNextFeeNoteRecipient(const CTransaction& txCoinbase,
                                              PrivacyVNextNewOutput& recipientOut,
                                              PrivacyVNextDigest& outgoingSecretOut,
                                              std::string& strErrorOut)
{
    extern uint8_t PrivacyVNextNetworkIdForWallet();
    strErrorOut.clear();
    outgoingSecretOut.fill(0);
    if (vchPrivacyVNextSeed.size() != 32)
    {
        strErrorOut = "the wallet has no unlocked IV5 seed";
        return false;
    }
    PrivacyVNextDigest seedDigest;
    std::memcpy(seedDigest.data(), &vchPrivacyVNextSeed[0], 32);
    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    const uint8_t nNetwork = PrivacyVNextNetworkIdForWallet();
    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(txCoinbase, transparentBinding);
    PrivacyVNextDerivedKeys keys;
    const uint32_t nChangeIndex = PrivacyVNextChangeIndexFor(
        genesis, nNetwork, transparentBinding, std::vector<PrivacyVNextDigest>());
    const bool fDerived = DerivePrivacyVNextChangeKeys(seedDigest, genesis, nNetwork,
                                                       nChangeIndex, keys, strErrorOut);
    OPENSSL_cleanse(seedDigest.data(), seedDigest.size());
    if (!fDerived) return false;
    recipientOut.recipient.nNetwork = nNetwork;
    recipientOut.recipient.nAddressType = 0;
    recipientOut.recipient.spendPublic = keys.spendPublic;
    recipientOut.recipient.viewPublic = keys.viewPublic;
    outgoingSecretOut = keys.outgoingViewSecret;
    return true;
}

bool PoolMigrationOwnerScript(const CScript& scriptPubKey, CScript& scriptOwnerOut)
{
    scriptOwnerOut.clear();
    txnouttype whichType;
    std::vector<valtype> vSolutions;
    if (Solver(scriptPubKey, whichType, vSolutions))
    {
        if (whichType == TX_PUBKEY)
        {
            scriptOwnerOut.SetDestination(CPubKey(vSolutions[0]).GetID());
            return true;
        }
        if (whichType == TX_COLDSTAKE)
        {
            scriptOwnerOut.SetDestination(CKeyID(uint160(vSolutions[1])));
            return true;
        }
    }
    CTxDestination dest;
    if (!ExtractDestination(scriptPubKey, dest))
        return false;
    CScript scriptRoundTrip;
    scriptRoundTrip.SetDestination(dest);
    if (scriptRoundTrip != scriptPubKey)
        return false;
    scriptOwnerOut = scriptRoundTrip;
    return true;
}

void GroupPoolMigrationOutputs(const std::vector<std::pair<CScript, int64_t> >& vOutputs,
                               std::map<CScript, std::vector<int64_t> >& mapByOwnerOut,
                               int64_t& nUnaddressedOutputsOut,
                               int64_t& nUnaddressedValueOut)
{
    mapByOwnerOut.clear();
    nUnaddressedOutputsOut = 0;
    nUnaddressedValueOut = 0;
    for (size_t i = 0; i < vOutputs.size(); ++i)
    {
        CScript scriptOwner;
        if (!PoolMigrationOwnerScript(vOutputs[i].first, scriptOwner))
        {
            ++nUnaddressedOutputsOut;
            nUnaddressedValueOut += vOutputs[i].second;
            continue;
        }
        mapByOwnerOut[scriptOwner].push_back(vOutputs[i].second);
    }
}

bool PoolMigrationCoinIsFree(const CScript& scriptPubKey, int nConfirmedHeight, int nNextHeight)
{
    if (!IsMigrationActiveAtHeight(nNextHeight) ||
        nNextHeight >= GetMigrationEndHeight() - MIGRATION_WALLET_END_MARGIN ||
        nConfirmedHeight <= 0 ||
        nConfirmedHeight > GetMigrationSnapshotHeight())
        return false;
    CScript scriptOwner;
    CTxDestination dest;
    if (!PoolMigrationOwnerScript(scriptPubKey, scriptOwner) ||
        !ExtractDestination(scriptPubKey, dest))
        return false;
    CScript scriptConsensus;
    scriptConsensus.SetDestination(dest);
    return !scriptConsensus.empty() && scriptConsensus == scriptOwner;
}

CMigrationRelayBudget g_migrationRelayBudget;

void CMigrationRelayBudget::Expire(int64_t nNow)
{
    while (!vSent.empty() && (nNow - vSent.front() >= 60 || vSent.front() > nNow))
        vSent.pop_front();
}

int64_t CMigrationRelayBudget::RetryAfter(int64_t nNow)
{
    LOCK(cs);
    Expire(nNow);
    if (vSent.size() < MIGRATION_RELAY_PER_MINUTE)
        return 0;
    return std::max<int64_t>(1, vSent.front() + 60 - nNow);
}

void CMigrationRelayBudget::Record(int64_t nNow)
{
    LOCK(cs);
    Expire(nNow);
    vSent.push_back(nNow);
}

bool CWallet::CreatePrivacyVNextShield(
    const std::string& strFromAddress,
    size_t nMaxInputs,
    bool fCommit,
    CWalletTx& wtxNew,
    int64_t& nValueShieldedOut,
    size_t& nInputsUsedOut,
    std::string& strErrorOut,
    bool fAllowFree,
    int64_t* pnFeeOut,
    bool* pfFreeOut)
{
    if (pnFeeOut)
        *pnFeeOut = 0;
    if (pfFreeOut)
        *pfFreeOut = false;
    extern uint8_t PrivacyVNextNetworkIdForWallet();
    wtxNew.SetNull();
    nValueShieldedOut = 0;
    nInputsUsedOut = 0;
    strErrorOut.clear();

    if (nMaxInputs == 0 || nMaxInputs > PRIVACY_VNEXT_SHIELD_MAX_INPUTS)
        nMaxInputs = PRIVACY_VNEXT_SHIELD_MAX_INPUTS;

    CBitcoinAddress fromAddress(strFromAddress);
    if (!fromAddress.IsValid())
    {
        strErrorOut = "invalid transparent address to shield from";
        return false;
    }
    CScript scriptFrom;
    scriptFrom.SetDestination(fromAddress.Get());

    if (vchPrivacyVNextSeed.size() != 32)
    {
        strErrorOut = "the wallet has no unlocked IV5 seed; run z_createiv5seed first";
        return false;
    }

    // Take the anchor from the same finalized state a validator will check against.
    std::vector<unsigned char> vchRoot;
    std::vector<unsigned char> vchParameterDigest;
    uint64_t nTreeSize = 0;
    {
        LOCK(cs_main);
        CTxDB txdb("r");
        CEpochState finalized;
        if (g_dagManager.GetFinalizedEpochStateAsOf(txdb, nBestHeight, finalized) &&
            finalized.nSerVersion >= EPOCHSTATE_SER_VERSION_V4 &&
            finalized.vchVNextRoot.size() == EPOCHSTATE_VNEXT_DIGEST_SIZE)
        {
            vchRoot = finalized.vchVNextRoot;
            nTreeSize = finalized.nVNextTreeSize;
            // The digest belongs to the same record as the anchor: a validator reads
            // both from the state this height names.
            vchParameterDigest = finalized.vchVNextParameterDigest;
        }
        else
        {
            // Before any epoch has carried the pool, the canonical empty accumulator is
            // what consensus compares against.
            PrivacyVNextEpochSeed seed;
            if (!LoadPrivacyVNextEpochSeed(seed, strErrorOut))
                return false;
            vchRoot = seed.vchRoot;
            nTreeSize = seed.nTreeSize;
            vchParameterDigest = seed.vchParameterDigest;
        }
    }
    if (vchRoot.size() != 32)
    {
        strErrorOut = "IV5 finalized root is unavailable";
        return false;
    }

    // Select only this address's confirmed outputs, largest first so the residue shrinks
    // fastest across repeated sweeps.
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::vector<const COutput*> vSelected;
    std::vector<const COutput*> vFree;
    int64_t nSelected = 0;
    int nNextHeight = 0;
    {
        LOCK(cs_main);
        nNextHeight = nBestHeight + 1;
        for (size_t i = 0; i < vCoins.size(); ++i)
        {
            if (!vCoins[i].fSpendable)
                continue;
            const CScript& scriptCoin = vCoins[i].tx->vout[vCoins[i].i].scriptPubKey;
            CScript scriptOwner;
            if (!PoolMigrationOwnerScript(scriptCoin, scriptOwner) || scriptOwner != scriptFrom)
                continue;
            vSelected.push_back(&vCoins[i]);
            if (fAllowFree && vCoins[i].nDepth > 0 &&
                PoolMigrationCoinIsFree(scriptCoin, nBestHeight - vCoins[i].nDepth + 1,
                                        nNextHeight))
                vFree.push_back(&vCoins[i]);
        }
    }
    // Snapshot coins go free on their own; later coins wait for a fee-paying shield.
    const bool fFree = !vFree.empty();
    if (fFree)
    {
        vSelected.swap(vFree);
        if (nMaxInputs > MIGRATION_MAX_INPUTS)
            nMaxInputs = MIGRATION_MAX_INPUTS;
    }
    std::sort(vSelected.begin(), vSelected.end(),
              [](const COutput* a, const COutput* b) {
                  return a->tx->vout[a->i].nValue > b->tx->vout[b->i].nValue;
              });
    if (vSelected.size() > nMaxInputs)
        vSelected.resize(nMaxInputs);
    for (size_t i = 0; i < vSelected.size(); ++i)
        nSelected += vSelected[i]->tx->vout[vSelected[i]->i].nValue;

    if (vSelected.empty())
    {
        strErrorOut = "no spendable outputs for that address";
        return false;
    }

    // The fee is flat, so every selected output is worth including once a shield exists at
    // all; only the group as a whole has to clear it.
    const int64_t nFee = fFree ? 0 : MIN_TX_FEE_SHIELDED;
    if (nSelected <= nFee)
    {
        strErrorOut = strprintf(
            "selected %s which does not cover the %s shield fee",
            FormatMoney(nSelected).c_str(), FormatMoney(nFee).c_str());
        return false;
    }
    const int64_t nShielded = nSelected - nFee;

    // One internal receiver, two notes. A constant arity keeps every shield the same
    // shape on the wire; the split is drawn below so that knowing the balance and the
    // fee -- both cleartext -- does not give either note's value.
    PrivacyVNextDigest seedDigest;
    std::memcpy(seedDigest.data(), &vchPrivacyVNextSeed[0], 32);
    const CDigestWipe seedDigestWipe(seedDigest);
    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    const uint8_t nNetwork = PrivacyVNextNetworkIdForWallet();

    // Settle the transparent side before proving: the payload commits to it, the proofs
    // bind to the payload, and the self-pay index is drawn from that binding.
    CTransaction txNew;
    txNew.nVersion = SHIELDED_TX_VERSION_DSP;
    for (size_t i = 0; i < vSelected.size(); ++i)
        txNew.vin.push_back(
            CTxIn(vSelected[i]->tx->GetHash(), vSelected[i]->i));
    // No transparent output at all: the entire selected value crosses into the pool, so
    // there is no change address to tie back to the inputs.
    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(txNew, transparentBinding);

    // Self-pay: the internal range, never an index the user was given.
    PrivacyVNextDerivedKeys keys;
    const uint32_t nChangeIndex = PrivacyVNextChangeIndexFor(
        genesis, nNetwork, transparentBinding,
        std::vector<PrivacyVNextDigest>());
    if (!DerivePrivacyVNextChangeKeys(seedDigest, genesis, nNetwork, nChangeIndex,
                                      keys, strErrorOut))
        return false;

    // A free migration must be exactly one pool output.
    std::vector<PrivacyVNextNewOutput> vOutputs(fFree ? 1 : 2);
    for (size_t i = 0; i < vOutputs.size(); ++i)
    {
        vOutputs[i].recipient.nNetwork = nNetwork;
        vOutputs[i].recipient.nAddressType = 0;
        vOutputs[i].recipient.spendPublic = keys.spendPublic;
        vOutputs[i].recipient.viewPublic = keys.viewPublic;
    }
    if (fFree)
        vOutputs[0].nAmount = nShielded;
    else
        SplitPrivacyVNextValue(nShielded, vOutputs[0].nAmount, vOutputs[1].nAmount);

    PrivacyVNextDigest finalizedRoot;
    std::memcpy(finalizedRoot.data(), &vchRoot[0], 32);

    std::vector<unsigned char> vchPayload;
    if (!BuildPrivacyVNextShieldPayload(nNetwork,
                                        iv5::WALLET_DEFAULT_DISCLOSURE_MASK,
                                        genesis,
                                        keys.outgoingViewSecret, finalizedRoot,
                                        nTreeSize, transparentBinding,
                                        (uint64_t)nSelected,
                                        (uint64_t)nFee, vOutputs, vchPayload,
                                        strErrorOut, &vchParameterDigest))
        return false;
    txNew.privacyVNext.vchPayload = vchPayload;

    // Stamp the clock only now that the proving work is done. Doing it before, as the
    // legacy builders must because their binding signature covers it, would publish how
    // long this wallet took to build the transaction.
    txNew.nTime = GetAdjustedTime();

    if (!PrivacyVNextBindingHolds(txNew, transparentBinding, strErrorOut))
        return false;

    int nIn = 0;
    for (size_t i = 0; i < vSelected.size(); ++i)
    {
        if (!SignSignature(*this, vSelected[i]->tx->vout[vSelected[i]->i].scriptPubKey,
                           txNew, nIn++))
        {
            strErrorOut = "failed to sign a transparent input of the shield";
            return false;
        }
    }

    std::string strReason;
    if (!IsStandardTx(txNew, strReason))
    {
        strErrorOut = "the built shield is nonstandard: " + strReason;
        return false;
    }

    *static_cast<CTransaction*>(&wtxNew) = txNew;
    wtxNew.BindWallet(this);
    wtxNew.fTimeReceivedIsTxTime = true;
    nValueShieldedOut = nShielded;
    nInputsUsedOut = vSelected.size();
    if (pnFeeOut)
        *pnFeeOut = nFee;
    if (pfFreeOut)
        *pfFreeOut = fFree;

    if (fCommit)
    {
        CReserveKey reservekey(this);
        // A self-shield's notes wait before they may vote.
        RecordSelfShieldVoteDelay(wtxNew.GetHash());
        if (!CommitTransaction(wtxNew, reservekey))
        {
            strErrorOut = "the shield was built but could not be committed";
            return false;
        }
        if (fFree)
            g_migrationRelayBudget.Record(GetTime());
    }
    return true;
}

static uint8_t PrivacyVNextNetworkId()
{
    extern bool fTestNet;
    extern bool fRegTest;
    if (fRegTest)
        return 2;
    return fTestNet ? 1 : 0;
}

uint8_t PrivacyVNextNetworkIdForWallet()
{
    return PrivacyVNextNetworkId();
}

// Notes reach the IV5 tree when their epoch finalizes, not when their block
// connects, so a note's tree position is unknown here and is filled in later.
static bool PrivacyVNextNoteIsSpendable(const CPrivacyVNextWalletNote& note,
                                        int nSpendHeight)
{
    return !note.fSpent && note.fLeafIndexKnown && note.IsComplete() &&
           note.nHeight > 0 &&
           nSpendHeight - note.nHeight >= MIN_SHIELDED_SPEND_DEPTH;
}

static bool PrivacyVNextNoteKeyImage(const CPrivacyVNextWalletNote& note,
                                     uint256& keyImageOut)
{
    if (note.vchKeyImage.size() != 32)
        return false;
    std::memcpy(keyImageOut.begin(), &note.vchKeyImage[0], 32);
    return true;
}

bool CWallet::AddPrivacyVNextCollateralRegistration(
    const CPrivacyVNextCollateralRegistration& record, std::string& strErrorOut)
{
    if (!record.IsValid())
    {
        strErrorOut = "collateral registration record is incomplete";
        return false;
    }
    LOCK(cs_shielded);
    if (mapPrivacyVNextCollateral.count(record.keyImage) ||
        setPrivacyVNextInFlight.count(record.keyImage))
    {
        strErrorOut = "this note already holds a collateral registration";
        return false;
    }
    // Persisted before the map, so a wallet that dies mid-call comes back holding the
    // lock rather than believing the note is free.
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.WritePrivacyVNextCollateral(record))
        {
            strErrorOut = "could not persist the collateral registration record";
            return false;
        }
    }
    mapPrivacyVNextCollateral[record.keyImage] = record;
    return true;
}

bool CWallet::SetPrivacyVNextCollateralAttestationTx(
    const uint256& keyImage, const uint256& hashAttestation,
    std::string& strErrorOut)
{
    LOCK(cs_shielded);
    std::map<uint256, CPrivacyVNextCollateralRegistration>::iterator it =
        mapPrivacyVNextCollateral.find(keyImage);
    if (it == mapPrivacyVNextCollateral.end())
    {
        strErrorOut = "no collateral registration is held for this note";
        return false;
    }
    CPrivacyVNextCollateralRegistration record = it->second;
    record.attestationTxHash = hashAttestation;
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.WritePrivacyVNextCollateral(record))
        {
            strErrorOut = "could not persist the collateral registration record";
            return false;
        }
    }
    it->second = record;
    return true;
}

// Cancel an unpublished record. Live attestations exit only by spending the note.
bool CWallet::ReleasePrivacyVNextCollateralRegistration(const uint256& keyImage,
                                                        std::string& strErrorOut)
{
    LOCK(cs_shielded);
    if (!mapPrivacyVNextCollateral.count(keyImage))
    {
        strErrorOut = "no collateral registration is held for this note";
        return false;
    }
    {
        CTxDB txdb("r");
        CPrivacyVNextCollateralAttestation attested;
        bool pending;
        { LOCK(mempool.cs); pending = mempool.mapPrivacyVNextAttestation.count(keyImage) != 0; }
        if (pending || txdb.ReadPrivacyVNextCollateralStatus(keyImage, attested) != TXDB_READ_NOT_FOUND)
        {
            strErrorOut = "use collateralnode retireshielded for an atomic exit";
            return false;
        }
    }
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.ErasePrivacyVNextCollateral(keyImage))
        {
            strErrorOut = "could not erase the collateral registration record";
            return false;
        }
    }
    mapPrivacyVNextCollateral.erase(keyImage);
    return true;
}

bool CWallet::GetPrivacyVNextCollateralRegistration(
    const uint256& keyImage,
    CPrivacyVNextCollateralRegistration& recordOut) const
{
    LOCK(cs_shielded);
    std::map<uint256, CPrivacyVNextCollateralRegistration>::const_iterator it =
        mapPrivacyVNextCollateral.find(keyImage);
    if (it == mapPrivacyVNextCollateral.end())
        return false;
    recordOut = it->second;
    return true;
}

void CWallet::ListPrivacyVNextCollateralRegistrations(
    std::vector<CPrivacyVNextCollateralRegistration>& vRecordsOut) const
{
    vRecordsOut.clear();
    LOCK(cs_shielded);
    for (std::map<uint256, CPrivacyVNextCollateralRegistration>::const_iterator
             it = mapPrivacyVNextCollateral.begin();
         it != mapPrivacyVNextCollateral.end(); ++it)
        vRecordsOut.push_back(it->second);
}

bool CWallet::IsPrivacyVNextCollateralLocked(const uint256& keyImage, CTxDB* pTxdb) const
{
    LOCK(cs_shielded);
    const auto record = mapPrivacyVNextCollateral.find(keyImage);
    std::unique_ptr<CTxDB> pOwned;
    if (!pTxdb)
    {
        pOwned.reset(new CTxDB("r"));
        pTxdb = pOwned.get();
    }
    CTxDB& txdb = *pTxdb;
    CPrivacyVNextCollateralAttestation attested;
    const TxDBReadStatus watch = txdb.ReadPrivacyVNextCollateralStatus(keyImage, attested);
    if (watch == TXDB_READ_ERROR) return true;
    if (watch != TXDB_READ_FOUND) return record != mapPrivacyVNextCollateral.end();
    CPrivacyVNextNullifierSpent spent;
    return txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent) != TXDB_READ_FOUND;
}

bool CWallet::IsPrivacyVNextNoteCollateralLocked(const CPrivacyVNextWalletNote& note,
                                                  CTxDB* pTxdb) const
{
    uint256 keyImage;
    return PrivacyVNextNoteKeyImage(note, keyImage) && IsPrivacyVNextCollateralLocked(keyImage, pTxdb);
}

bool CWallet::IsFreshCNPayeeKey(const CKeyID& key) const
{
    LOCK2(cs_wallet, cs_shielded);
    if (setCNPayeeKeys.count(key) || mapAddressBook.count(key)) return false;
    const CScript script = GetScriptForDestination(key);
    for (const auto& entry : mapWallet)
        for (const auto& out : entry.second.vout)
            if (out.scriptPubKey == script) return false;
    for (const auto& entry : mapPrivacyVNextCollateral)
        if (entry.second.nKind == IV5_COLLATERAL_SHIELDED_CN && entry.second.payoutKeyId == key)
            return false;
    return true;
}

bool CWallet::ReserveCNPayeeKey(CPubKey& keyOut, std::string& strErrorOut)
{
    LOCK(cs_wallet);
    if (!GetKeyFromPool(keyOut, false))
    {
        strErrorOut = "the key pool is empty; run keypoolrefill";
        return false;
    }
    const CKeyID key = keyOut.GetID();
    if (!IsFreshCNPayeeKey(key))
    {
        strErrorOut = "CN payout key has history; a fresh key is required";
        return false;
    }
    if (fFileBacked && !CWalletDB(strWalletFile).WriteCNPayeeKey(key))
    {
        strErrorOut = "could not persist the CN payout key";
        return false;
    }
    setCNPayeeKeys.insert(key);
    if (!SetAddressBookName(key, "shielded CN payout") && fFileBacked)
    {
        strErrorOut = "could not label the CN payout key";
        return false;
    }
    return true;
}

bool CWallet::RefreshPrivacyVNextCollateralLocks(std::string& strErrorOut)
{
    LOCK(cs_shielded);
    CTxDB txdb("r");
    for (const auto& note : vPrivacyVNextNotes)
    {
        uint256 key;
        if (note.fSpent || !PrivacyVNextNoteKeyImage(note, key)) continue;
        CPrivacyVNextCollateralAttestation attested;
        CPrivacyVNextNullifierSpent spent;
        const TxDBReadStatus watch = txdb.ReadPrivacyVNextCollateralStatus(key, attested);
        const TxDBReadStatus status = txdb.ReadPrivacyVNextNullifierStatus(key, spent);
        if (watch == TXDB_READ_ERROR || status == TXDB_READ_ERROR)
        {
            strErrorOut = "IV5 collateral indexes unreadable";
            return false;
        }
    }
    return true;
}

// A secret-derived delay survives seed restoration without publishing a schedule.
int CWallet::PrivacyVNextCNAttestationHeight(const CPrivacyVNextWalletNote& note) const
{
    LOCK(cs_wallet);
    if (vchPrivacyVNextSeed.size() != 32) return std::numeric_limits<int>::max();
    CHashWriter delay(SER_GETHASH, 0);
    delay << std::string("ICNS-delay") << vchPrivacyVNextSeed << note.txhash << note.nOutputIndex;
    const int64_t earliest = (int64_t)note.nHeight + MIN_SHIELDED_SPEND_DEPTH + 100 +
                             (int)(delay.GetHash().Get64() % 901);
    return earliest > std::numeric_limits<int>::max() ? std::numeric_limits<int>::max() : (int)earliest;
}

static bool LoadPrivacyVNextSpendAnchor(std::vector<unsigned char>& vchStateOut,
                                        std::vector<unsigned char>& vchRootOut,
                                        uint64_t& nTreeSizeOut,
                                        std::vector<unsigned char>& vchParameterDigestOut,
                                        std::string& strErrorOut);

// The tree size of the anchor a spend made now would prove against, or zero when there
// is none. Taken before cs_shielded: it needs cs_main, and the order is cs_main first.
static uint64_t PrivacyVNextSpendAnchorTreeSize()
{
    std::vector<unsigned char> vchState;
    std::vector<unsigned char> vchRoot;
    std::vector<unsigned char> vchDigest;
    uint64_t nTreeSize = 0;
    std::string strError;
    if (!LoadPrivacyVNextSpendAnchor(vchState, vchRoot, nTreeSize, vchDigest, strError))
        return 0;
    return nTreeSize;
}

int64_t CWallet::GetPrivacyVNextBalance() const
{
    return GetPrivacyVNextBalance(PrivacyVNextSpendAnchorTreeSize());
}

int64_t CWallet::GetPrivacyVNextBalance(uint64_t nAnchorTreeSize) const
{
    int nSpendHeight = 0;
    {
        LOCK(cs_main);
        nSpendHeight = nBestHeight;
    }
    LOCK(cs_shielded);
    CTxDB txdbLocks("r");
    int64_t nTotal = 0;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        if (!PrivacyVNextNoteIsSpendable(note, nSpendHeight) ||
            note.nLeafIndex >= nAnchorTreeSize)
            continue;
        if (IsPrivacyVNextNoteCollateralLocked(note, &txdbLocks) || IsPrivacyVNextNoteHeld(note))
            continue;
        if (note.nAmount > (uint64_t)std::numeric_limits<int64_t>::max() - nTotal)
            return std::numeric_limits<int64_t>::max();
        nTotal += (int64_t)note.nAmount;
    }
    return nTotal;
}

int64_t CWallet::GetPrivacyVNextSpendableCNRewards() const
{
    const uint64_t nAnchorTreeSize = PrivacyVNextSpendAnchorTreeSize();
    int nSpendHeight = 0;
    {
        LOCK(cs_main);
        nSpendHeight = nBestHeight;
    }
    LOCK(cs_shielded);
    CTxDB txdbLocks("r");
    int64_t nTotal = 0;
    for (const CPrivacyVNextWalletNote& note : vPrivacyVNextNotes)
    {
        if (note.nOutputIndex != 0 || !mapPrivacyVNextCNReceipts.count(note.txhash))
            continue;
        if (!PrivacyVNextNoteIsSpendable(note, nSpendHeight) || note.nLeafIndex >= nAnchorTreeSize)
            continue;
        if (IsPrivacyVNextNoteCollateralLocked(note, &txdbLocks) || IsPrivacyVNextNoteHeld(note))
            continue;
        if (note.nAmount > (uint64_t)std::numeric_limits<int64_t>::max() - nTotal)
            return std::numeric_limits<int64_t>::max();
        nTotal += (int64_t)note.nAmount;
    }
    return nTotal;
}

// Value held against a collateral registration: owned and unspent, but excluded from
// both spendable and unconfirmed so no total counts it twice.
int64_t CWallet::GetPrivacyVNextCollateralBalance() const
{
    LOCK(cs_shielded);
    CTxDB txdbLocks("r");
    int64_t nTotal = 0;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        if (note.fSpent || !note.IsComplete())
            continue;
        if (!IsPrivacyVNextNoteCollateralLocked(note, &txdbLocks))
            continue;
        if (note.nAmount > (uint64_t)std::numeric_limits<int64_t>::max() - nTotal)
            return std::numeric_limits<int64_t>::max();
        nTotal += (int64_t)note.nAmount;
    }
    return nTotal;
}

// Everything owned and unspent that cannot be spent yet: too shallow, or still
// waiting for the epoch that gives it a tree position.
int64_t CWallet::GetPrivacyVNextUnconfirmedBalance() const
{
    return GetPrivacyVNextUnconfirmedBalance(PrivacyVNextSpendAnchorTreeSize());
}

int64_t CWallet::GetPrivacyVNextUnconfirmedBalance(uint64_t nAnchorTreeSize) const
{
    int nSpendHeight = 0;
    {
        LOCK(cs_main);
        nSpendHeight = nBestHeight;
    }
    LOCK(cs_shielded);
    CTxDB txdbLocks("r");
    int64_t nTotal = 0;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        if (note.fSpent || !note.IsComplete())
            continue;
        if (PrivacyVNextNoteIsSpendable(note, nSpendHeight) &&
            note.nLeafIndex < nAnchorTreeSize)
            continue;
        if (IsPrivacyVNextNoteCollateralLocked(note, &txdbLocks) || IsPrivacyVNextNoteHeld(note))
            continue;
        if (note.nAmount > (uint64_t)std::numeric_limits<int64_t>::max() - nTotal)
            return std::numeric_limits<int64_t>::max();
        nTotal += (int64_t)note.nAmount;
    }
    return nTotal;
}

int64_t CWallet::GetPrivacyVNextUnplacedBalance() const
{
    LOCK(cs_shielded);
    CTxDB txdbLocks("r");
    int64_t nTotal = 0;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        if (note.fSpent || !note.IsComplete() || note.fLeafIndexKnown ||
            IsPrivacyVNextNoteCollateralLocked(note, &txdbLocks) || IsPrivacyVNextNoteHeld(note))
            continue;
        if (note.nAmount > (uint64_t)std::numeric_limits<int64_t>::max() - nTotal)
            return std::numeric_limits<int64_t>::max();
        nTotal += (int64_t)note.nAmount;
    }
    return nTotal;
}

// Value the operator set aside: owned, unspent and held, and in no other total.
int64_t CWallet::GetPrivacyVNextHeldBalance() const
{
    LOCK(cs_shielded);
    CTxDB txdbLocks("r");
    int64_t nTotal = 0;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        if (note.fSpent || !note.IsComplete() || IsPrivacyVNextNoteCollateralLocked(note, &txdbLocks) ||
            !IsPrivacyVNextNoteHeld(note))
            continue;
        if (note.nAmount > (uint64_t)std::numeric_limits<int64_t>::max() - nTotal)
            return std::numeric_limits<int64_t>::max();
        nTotal += (int64_t)note.nAmount;
    }
    return nTotal;
}

bool CWallet::SetPrivacyVNextHold(const uint256& txhash, uint32_t nOutputIndex, bool fHold,
                                  std::string& strErrorOut)
{
    strErrorOut.clear();
    if (txhash == 0)
    {
        strErrorOut = "a hold names a transaction";
        return false;
    }
    const std::pair<uint256, uint32_t> outpoint(txhash, nOutputIndex);
    LOCK(cs_shielded);
    if (fHold == (setPrivacyVNextHolds.count(outpoint) > 0))
        return true;
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile);
        const bool fWritten = fHold ? walletdb.WritePrivacyVNextHold(txhash, nOutputIndex)
                                    : walletdb.ErasePrivacyVNextHold(txhash, nOutputIndex);
        if (!fWritten)
        {
            strErrorOut = "the hold could not be written to the wallet";
            return false;
        }
    }
    if (fHold)
        setPrivacyVNextHolds.insert(outpoint);
    else
        setPrivacyVNextHolds.erase(outpoint);
    return true;
}

bool CWallet::IsPrivacyVNextNoteHeld(const CPrivacyVNextWalletNote& note) const
{
    LOCK(cs_shielded);
    return setPrivacyVNextHolds.count(std::make_pair(note.txhash, note.nOutputIndex)) > 0;
}

bool CWallet::MarkPrivacyVNextMixPrepared(const uint256& txhash, uint32_t nOutputIndex,
                                          std::string& strErrorOut)
{
    strErrorOut.clear();
    const std::pair<uint256, uint32_t> outpoint(txhash, nOutputIndex);
    LOCK(cs_shielded);
    if (setPrivacyVNextMixPrepared.count(outpoint))
        return true;
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile);
        if (!walletdb.WritePrivacyVNextMixPrepared(txhash, nOutputIndex))
        {
            strErrorOut = "the prepared note could not be recorded in the wallet";
            return false;
        }
    }
    setPrivacyVNextMixPrepared.insert(outpoint);
    return true;
}

void CWallet::EndPrivacyVNextMixAttempt(const uint256& txhash, uint32_t nOutputIndex)
{
    const std::pair<uint256, uint32_t> outpoint(txhash, nOutputIndex);
    bool fPrepared = false;
    {
        LOCK(cs_shielded);
        setPrivacyVNextMixInUse.erase(outpoint);
        fPrepared = setPrivacyVNextMixPrepared.count(outpoint) > 0;
    }
    std::string strError;
    if (!fPrepared)
        SetPrivacyVNextHold(txhash, nOutputIndex, false, strError);
}

bool CWallet::MarkPrivacyVNextMixCommitted(const uint256& txhash, uint32_t nOutputIndex,
                                           int64_t nRoundEnds, std::string& strErrorOut)
{
    strErrorOut.clear();
    const std::pair<uint256, uint32_t> outpoint(txhash, nOutputIndex);
    LOCK(cs_shielded);
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile);
        if (!walletdb.WritePrivacyVNextMixCommitted(txhash, nOutputIndex, nRoundEnds))
        {
            strErrorOut = "the committed note could not be recorded in the wallet";
            return false;
        }
    }
    mapPrivacyVNextMixCommitted[outpoint] = nRoundEnds;
    return true;
}

bool CWallet::ReleasePrivacyVNextMixNote(const uint256& txhash, uint32_t nOutputIndex,
                                         bool& fWasCommittedOut, std::string& strErrorOut)
{
    strErrorOut.clear();
    const std::pair<uint256, uint32_t> outpoint(txhash, nOutputIndex);
    LOCK(cs_shielded);
    fWasCommittedOut = mapPrivacyVNextMixCommitted.count(outpoint) > 0;
    const bool fWasPrepared = setPrivacyVNextMixPrepared.count(outpoint) > 0;
    if (fFileBacked && (fWasCommittedOut || fWasPrepared))
    {
        // The committed mark goes first: of the two it is the one whose loss matters.
        CWalletDB walletdb(strWalletFile);
        if ((fWasCommittedOut && !walletdb.ErasePrivacyVNextMixCommitted(txhash, nOutputIndex)) ||
            (fWasPrepared && !walletdb.ErasePrivacyVNextMixPrepared(txhash, nOutputIndex)))
        {
            strErrorOut = "the note could not be released from mixing in the wallet";
            return false;
        }
    }
    mapPrivacyVNextMixCommitted.erase(outpoint);
    setPrivacyVNextMixPrepared.erase(outpoint);
    return true;
}

// Whether a mix may take this note: not in another attempt, not committed to a round whose
// transaction may still be mined, and not held unless the hold is the one preparing it.
static bool PrivacyVNextMixMayTake(const CWallet& wallet, const CPrivacyVNextWalletNote& note)
{
    const std::pair<uint256, uint32_t> outpoint(note.txhash, note.nOutputIndex);
    LOCK(wallet.cs_shielded);
    if (wallet.setPrivacyVNextMixInUse.count(outpoint))
        return false;
    if (wallet.mapPrivacyVNextMixCommitted.count(outpoint))
        return false;
    return !wallet.IsPrivacyVNextNoteHeld(note) ||
           wallet.setPrivacyVNextMixPrepared.count(outpoint) > 0;
}

void CWallet::ListPrivacyVNextHolds(std::vector<std::pair<uint256, uint32_t> >& vOut) const
{
    LOCK(cs_shielded);
    vOut.assign(setPrivacyVNextHolds.begin(), setPrivacyVNextHolds.end());
}

bool CPrivacyVNextSpendClaim::Claim(const std::vector<uint256>& vKeyImages)
{
    LOCK(pwallet->cs_shielded);
    for (size_t i = 0; i < vKeyImages.size(); ++i)
        if (pwallet->setPrivacyVNextInFlight.count(vKeyImages[i]) && !Contains(vKeyImages[i]))
            return false;
    for (size_t i = 0; i < vKeyImages.size(); ++i)
    {
        if (Contains(vKeyImages[i]))
            continue;
        pwallet->setPrivacyVNextInFlight.insert(vKeyImages[i]);
        vClaimed.push_back(vKeyImages[i]);
    }
    return true;
}

void CPrivacyVNextSpendClaim::Release()
{
    if (vClaimed.empty())
        return;
    LOCK(pwallet->cs_shielded);
    for (size_t i = 0; i < vClaimed.size(); ++i)
        pwallet->setPrivacyVNextInFlight.erase(vClaimed[i]);
    vClaimed.clear();
}

bool CPrivacyVNextSpendClaim::Contains(const uint256& keyImage) const
{
    return std::find(vClaimed.begin(), vClaimed.end(), keyImage) != vClaimed.end();
}

size_t CWallet::GetPrivacyVNextNoteCount() const
{
    LOCK(cs_shielded);
    size_t nCount = 0;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
        if (!vPrivacyVNextNotes[i].fSpent)
            nCount++;
    return nCount;
}

// Largest first, to stay inside the per-proof input bound. `nAnchorTreeSize` drops notes
// the anchor's tree does not contain yet.
bool CWallet::SelectPrivacyVNextNotes(
    int64_t nTargetValue, int nSpendHeight,
    std::vector<CPrivacyVNextWalletNote>& vSelected,
    int64_t& nSelectedValue,
    uint64_t nAnchorTreeSize,
    CPrivacyVNextSpendClaim* pClaim) const
{
    vSelected.clear();
    nSelectedValue = 0;
    if (nTargetValue <= 0)
        return false;

    LOCK(cs_shielded);
    // Spendability comes from the chain's spent-key index, not fSpent: the two
    // diverge when a block went unscanned, and trusting fSpent reselects a consumed note.
    CTxDB txdb("r");
    std::vector<const CPrivacyVNextWalletNote*> vCandidates;
    std::vector<const CPrivacyVNextWalletNote*> vConsumed;
    size_t nCollateralLocked = 0;
    size_t nPendingSpend = 0;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        if (!PrivacyVNextNoteIsSpendable(vPrivacyVNextNotes[i], nSpendHeight) ||
            vPrivacyVNextNotes[i].nLeafIndex >= nAnchorTreeSize)
            continue;
        uint256 keyImage;
        std::memcpy(keyImage.begin(), &vPrivacyVNextNotes[i].vchKeyImage[0], 32);
        // Largest-first would otherwise make a collateral note the first pick of every
        // ordinary spend, and that spend deregisters the collateralnode irreversibly.
        if (IsPrivacyVNextCollateralLocked(keyImage))
        {
            nCollateralLocked++;
            continue;
        }
        if (IsPrivacyVNextNoteHeld(vPrivacyVNextNotes[i]) ||
            setPrivacyVNextInFlight.count(keyImage))
            continue;
        CPrivacyVNextNullifierSpent spent;
        if (txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent) ==
            TXDB_READ_FOUND)
        {
            vConsumed.push_back(&vPrivacyVNextNotes[i]);
            continue;
        }
        // fSpent is set at block connect, so skip notes our own mempool spend already
        // consumes; the mempool would reject the proof as a reserved key image.
        {
            LOCK(mempool.cs);
            if (mempool.mapPrivacyVNextNullifier.count(keyImage) ||
                mempool.mapPrivacyVNextAttestation.count(keyImage))
            {
                nPendingSpend++;
                continue;
            }
        }
        vCandidates.push_back(&vPrivacyVNextNotes[i]);
    }
    if (!vConsumed.empty())
        printf("SelectPrivacyVNextNotes: %u note(s) marked unspent here are already "
               "spent on chain and were skipped; run z_rescaniv5\n",
               (unsigned)vConsumed.size());
    if (nPendingSpend != 0)
        printf("SelectPrivacyVNextNotes: %u note(s) named by an unconfirmed "
               "transaction were skipped; they return if it does not confirm\n",
               (unsigned)nPendingSpend);
    if (nCollateralLocked != 0)
        printf("SelectPrivacyVNextNotes: %u note(s) held against a collateral "
               "registration were skipped\n",
               (unsigned)nCollateralLocked);
    std::sort(vCandidates.begin(), vCandidates.end(),
              [](const CPrivacyVNextWalletNote* a,
                 const CPrivacyVNextWalletNote* b) {
                  if (a->nAmount != b->nAmount)
                      return a->nAmount > b->nAmount;
                  if (a->txhash != b->txhash)
                      return a->txhash < b->txhash;
                  return a->nOutputIndex < b->nOutputIndex;
              });

    for (size_t i = 0; i < vCandidates.size(); ++i)
    {
        if (vSelected.size() >= PRIVACY_VNEXT_MAX_SPEND_INPUTS)
            break;
        vSelected.push_back(*vCandidates[i]);
        nSelectedValue += (int64_t)vCandidates[i]->nAmount;
        if (nSelectedValue >= nTargetValue)
        {
            if (pClaim)
            {
                std::vector<uint256> vKeyImages;
                for (size_t j = 0; j < vSelected.size(); ++j)
                {
                    uint256 keyImage;
                    std::memcpy(keyImage.begin(), &vSelected[j].vchKeyImage[0], 32);
                    vKeyImages.push_back(keyImage);
                }
                if (!pClaim->Claim(vKeyImages))
                    break;
            }
            return true;
        }
    }

    vSelected.clear();
    nSelectedValue = 0;
    return false;
}

bool CWallet::SelectPrivacyVNextVoteNote(
    CTxDB& txdb,
    const std::vector<unsigned char>& vchAnchorState,
    const std::vector<unsigned char>& vchAnchorRoot,
    uint64_t nAnchorTreeSize,
    int nSpendHeight,
    int64_t nMinAmount,
    const std::set<uint256>& setSkipKeyImages,
    CPrivacyVNextWalletNote& noteOut,
    std::vector<unsigned char>& vchWitnessRecordOut,
    std::string& strErrorOut,
    CPrivacyVNextSpendClaim* pClaim,
    bool fDesignatedOnly,
    bool fApplyVoteDelay) const
{
    noteOut = CPrivacyVNextWalletNote();
    vchWitnessRecordOut.clear();
    strErrorOut.clear();

    if (vchAnchorRoot.size() != EPOCHSTATE_VNEXT_DIGEST_SIZE ||
        vchAnchorState.empty() || nAnchorTreeSize == 0)
    {
        strErrorOut = "the finalized anchor carries no IV5 tree to prove against";
        return false;
    }
    if (nMinAmount <= 0)
    {
        strErrorOut = "a note vote needs a positive weight floor";
        return false;
    }

    LOCK(cs_shielded);
    const CPrivacyVNextWalletNote* pBest = NULL;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        if (!PrivacyVNextNoteIsSpendable(note, nSpendHeight) ||
            note.nLeafIndex >= nAnchorTreeSize)
            continue;
        if (note.nAmount > (uint64_t)MAX_MONEY || (int64_t)note.nAmount < nMinAmount)
            continue;
        uint256 keyImage;
        if (!PrivacyVNextNoteKeyImage(note, keyImage))
            continue;
        if (setSkipKeyImages.count(keyImage) || setPrivacyVNextInFlight.count(keyImage) ||
            IsPrivacyVNextNoteHeld(note))
            continue;
        // A vote spends and reissues its note. Voting and CN collateral are exclusive.
        if (IsPrivacyVNextCollateralLocked(keyImage))
            continue;
        // Consent: under auto only a note designated for voting is used.
        if (fDesignatedOnly && !IsVoteNoteDesignated(note))
            continue;
        if (fApplyVoteDelay)
        {
            const int nEarliest = GetVoteNoteEarliestHeight(note);
            if (nEarliest > 0 && nSpendHeight + 1 < nEarliest)
                continue;
        }
        // The chain's spent-key index, not the local flag, decides what is still ours.
        CPrivacyVNextNullifierSpent spent;
        if (txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent) == TXDB_READ_FOUND)
            continue;
        // A note whose vote is still in the mempool is not yet fSpent; skip it, since
        // the mempool refuses a second vote with the same key image.
        {
            LOCK(mempool.cs);
            if (mempool.mapPrivacyVNextNullifier.count(keyImage) ||
                mempool.mapPrivacyVNextAttestation.count(keyImage))
                continue;
        }
        // The smallest note that clears the floor. The reward is flat per vote and weight
        // has no tier effect, so a larger note buys nothing and ties up the value a user
        // is most likely to spend or register.
        if (!pBest || note.nAmount < pBest->nAmount ||
            (note.nAmount == pBest->nAmount &&
             (note.txhash < pBest->txhash ||
              (note.txhash == pBest->txhash &&
               note.nOutputIndex < pBest->nOutputIndex))))
            pBest = &note;
    }
    if (!pBest)
    {
        strErrorOut = "no unspent IV5 note reaches the minimum vote weight under this anchor";
        return false;
    }
    if (pClaim)
    {
        uint256 keyImage;
        if (!PrivacyVNextNoteKeyImage(*pBest, keyImage) ||
            !pClaim->Claim(std::vector<uint256>(1, keyImage)))
        {
            strErrorOut = "the vote note is claimed by another build in progress";
            return false;
        }
    }

    std::vector<uint64_t> vLeafIndexes(1, pBest->nLeafIndex);
    std::vector<unsigned char> vchPaths;
    if (!ReadPrivacyVNextTreePaths(txdb, nAnchorTreeSize, vchAnchorState,
                                   vLeafIndexes, vchPaths, strErrorOut))
        return false;

    std::vector<PrivacyVNextMembershipWitness> vWitnesses;
    PrivacyVNextDigest treeRoot;
    if (!BuildPrivacyVNextWitnessesFromPaths(vchAnchorState, vLeafIndexes, vchPaths,
                                             vWitnesses, treeRoot, strErrorOut))
        return false;
    if (vWitnesses.size() != 1 ||
        !std::equal(treeRoot.begin(), treeRoot.end(), vchAnchorRoot.begin()))
    {
        // A witness that does not fold usually means a phantom note from an abandoned
        // branch; point the operator at a rescan.
        strErrorOut = "the IV5 witness does not fold onto the finalized anchor root. If "
                      "this persists, a note may remain from a chain this wallet no "
                      "longer follows: run z_rescaniv5 to drop it.";
        return false;
    }

    noteOut = *pBest;
    vchWitnessRecordOut = vWitnesses[0].vchRecord;
    return true;
}

// Anchor and tree state for a spend; both must come from the same finalized epoch.
// Uses the newest of the last EPOCHSTATE_VNEXT_MAX_ANCHOR_AGE_EPOCHS finalized roots
// that the local tree store can serve witnesses for.
static bool LoadPrivacyVNextSpendAnchor(std::vector<unsigned char>& vchStateOut,
                                        std::vector<unsigned char>& vchRootOut,
                                        uint64_t& nTreeSizeOut,
                                        std::vector<unsigned char>& vchParameterDigestOut,
                                        std::string& strErrorOut)
{
    vchParameterDigestOut.clear();
    vchStateOut.clear();
    vchRootOut.clear();
    nTreeSizeOut = 0;

    LOCK(cs_main);
    CatchUpPrivacyVNextTreeStore();
    CTxDB txdb("r");
    uint64_t nStored = 0;
    if (!txdb.ReadPrivacyVNextTreeStoreSize(nStored))
        nStored = 0;

    bool fSawFinalized = false;
    bool fSawEmptyTree = false;
    for (int nBack = 0; nBack < EPOCHSTATE_VNEXT_MAX_ANCHOR_AGE_EPOCHS; ++nBack)
    {
        CEpochState finalized;
        const bool fHave =
            nBack == 0
                ? g_dagManager.GetFinalizedEpochStateAsOf(txdb, nBestHeight,
                                                          finalized)
                : g_dagManager.GetFinalizedEpochStateAsOf(txdb, nBestHeight,
                                                          nBack, finalized);
        if (!fHave)
            break;
        if (finalized.nSerVersion < EPOCHSTATE_SER_VERSION_V4 ||
            finalized.vchVNextRoot.size() != EPOCHSTATE_VNEXT_DIGEST_SIZE)
            continue;
        fSawFinalized = true;
        if (finalized.nVNextTreeSize == 0)
        {
            fSawEmptyTree = true;
            continue;
        }
        if (finalized.nVNextTreeSize > nStored)
            continue;
        // From F consensus admits only an anchor a coinbase maturity older than the carrier.
        if (IsCNPayeeActiveAtHeight(nBestHeight + 1) &&
            (int64_t)nBestHeight + 1 - finalized.nHeightEnd < nCoinbaseMaturity)
            continue;
        vchStateOut = finalized.vchVNextTreeState;
        vchRootOut = finalized.vchVNextRoot;
        nTreeSizeOut = finalized.nVNextTreeSize;
        // Same record as the anchor, because a validator reads both from the state the
        // spend's height names.
        vchParameterDigestOut = finalized.vchVNextParameterDigest;
        return true;
    }

    if (!fSawFinalized)
        strErrorOut = "no finalized IV5 epoch state is available to spend against";
    else if (fSawEmptyTree)
        strErrorOut = "the IV5 tree is empty; nothing has been shielded yet";
    else
        strErrorOut = strprintf(
            "the IV5 tree store holds %" PRIu64 " leaves and covers none of the "
            "last %d finalized roots; wait for it to catch up",
            nStored, EPOCHSTATE_VNEXT_MAX_ANCHOR_AGE_EPOCHS);
    return false;
}

// Shared body of the two spend paths. `nTransparentOut` is zero for a transfer
// and the released amount for an unshield; `vShieldedOutputs` carries whatever
// stays in the pool, which for an unshield is only the change.
static bool BuildPrivacyVNextSpend(
    const std::vector<CPrivacyVNextWalletNote>& vNotes,
    const std::vector<PrivacyVNextNewOutput>& vShieldedOutputs,
    const PrivacyVNextDigest& genesis,
    const PrivacyVNextDigest& outgoingViewSecret,
    const PrivacyVNextDigest& transparentBinding,
    uint8_t nNetwork,
    uint8_t nDisclosureMask,
    int64_t nFee,
    int64_t nTransparentOut,
    std::vector<unsigned char>& vchPayloadOut,
    std::string& strErrorOut)
{
    vchPayloadOut.clear();

    std::vector<unsigned char> vchTreeState;
    std::vector<unsigned char> vchRoot;
    std::vector<unsigned char> vchParameterDigest;
    uint64_t nTreeSize = 0;
    if (!LoadPrivacyVNextSpendAnchor(vchTreeState, vchRoot, nTreeSize,
                                     vchParameterDigest, strErrorOut))
        return false;

    std::vector<uint64_t> vLeafIndexes(vNotes.size());
    for (size_t i = 0; i < vNotes.size(); ++i)
    {
        // Selection already excluded these, so reaching one means the anchor moved
        // backwards between selection and build.
        if (vNotes[i].nLeafIndex >= nTreeSize)
        {
            strErrorOut = strprintf(
                "a selected note sits at IV5 leaf %" PRIu64 " but the anchor tree "
                "holds %" PRIu64 "; retry the spend",
                vNotes[i].nLeafIndex, nTreeSize);
            return false;
        }
        vLeafIndexes[i] = vNotes[i].nLeafIndex;
    }

    std::vector<unsigned char> vchPaths;
    {
        LOCK(cs_main);
        CTxDB txdb("r");
        if (!ReadPrivacyVNextTreePaths(txdb, nTreeSize, vchTreeState,
                                       vLeafIndexes, vchPaths, strErrorOut))
            return false;
    }

    std::vector<PrivacyVNextMembershipWitness> vWitnesses;
    PrivacyVNextDigest treeRoot;
    if (!BuildPrivacyVNextWitnessesFromPaths(vchTreeState, vLeafIndexes,
                                             vchPaths, vWitnesses, treeRoot,
                                             strErrorOut))
        return false;
    if (vWitnesses.size() != vNotes.size())
    {
        strErrorOut = "the node returned the wrong number of IV5 witnesses";
        return false;
    }
    if (!std::equal(treeRoot.begin(), treeRoot.end(), vchRoot.begin()))
    {
        strErrorOut = "IV5 witnesses do not fold onto the finalized root";
        return false;
    }

    std::vector<PrivacyVNextSpendNote> vSpends(vNotes.size());
    for (size_t i = 0; i < vNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vNotes[i];
        std::memcpy(vSpends[i].spendSecret.data(), &note.vchSpendSecret[0], 32);
        std::memcpy(vSpends[i].y.data(), &note.vchY[0], 32);
        std::memcpy(vSpends[i].mask.data(), &note.vchMask[0], 32);
        std::memcpy(vSpends[i].leaf.owner.data(), &note.vchOwner[0], 32);
        std::memcpy(vSpends[i].leaf.nullifierBase.data(),
                    &note.vchNullifierBase[0], 32);
        std::memcpy(vSpends[i].leaf.commitment.data(), &note.vchCommitment[0], 32);
        vSpends[i].nAmount = note.nAmount;
        vSpends[i].vchWitnessRecord = vWitnesses[i].vchRecord;
    }

    PrivacyVNextDigest finalizedRoot;
    std::memcpy(finalizedRoot.data(), &vchRoot[0], 32);

    if (nTransparentOut > 0)
        return BuildPrivacyVNextUnshieldPayload(
            nNetwork, nDisclosureMask, genesis, outgoingViewSecret,
            finalizedRoot, nTreeSize, transparentBinding,
            (uint64_t)nTransparentOut, (uint64_t)nFee, vSpends,
            vShieldedOutputs, vchPayloadOut, strErrorOut, &vchParameterDigest);

    return BuildPrivacyVNextTransferPayload(
        nNetwork, nDisclosureMask, genesis, outgoingViewSecret, finalizedRoot,
        nTreeSize, transparentBinding, (uint64_t)nFee, vSpends,
        vShieldedOutputs, vchPayloadOut, strErrorOut, &vchParameterDigest);
}

// Common front half: validate the amount, pick notes and derive the wallet's own
// change recipient. The caller supplies where the value goes, and the transparent
// binding of the transaction it will build, because the change index is drawn from it.
static bool PreparePrivacyVNextSpend(
    CWallet* pwallet,
    int64_t nAmount,
    const PrivacyVNextDigest& transparentBinding,
    int64_t& nFeeOut,
    std::vector<CPrivacyVNextWalletNote>& vNotesOut,
    int64_t& nSelectedOut,
    PrivacyVNextDigest& genesisOut,
    PrivacyVNextDerivedKeys& changeKeysOut,
    uint8_t& nNetworkOut,
    std::string& strErrorOut,
    CPrivacyVNextSpendClaim* pClaim,
    const uint256* pCollateralExit = NULL)
{
    vNotesOut.clear();
    nSelectedOut = 0;
    nFeeOut = 0;

    // Zero is a stamp: it pays nobody and selects only enough to cover the fee. The
    // paying callers reject it before they get here.
    if (nAmount < 0)
    {
        strErrorOut = "amount must not be negative";
        return false;
    }
    if (pwallet->vchPrivacyVNextSeed.size() != 32)
    {
        strErrorOut = "the wallet has no unlocked IV5 seed; run z_createiv5seed first";
        return false;
    }
    // Note selection reads a note set built by a scan that skipped blocks, so it can
    // neither see every note this wallet owns nor know which of them the unscanned
    // span already spent. Refuse rather than sign over that.
    if (pwallet->PrivacyVNextScanGapBlocksSpend(strErrorOut))
        return false;

    const int64_t nFee = MIN_TX_FEE_SHIELDED;
    if (nAmount > MAX_MONEY - nFee)
    {
        strErrorOut = "amount is out of range";
        return false;
    }

    int nSpendHeight = 0;
    {
        LOCK(cs_main);
        nSpendHeight = nBestHeight;
    }

    // Pick the anchor before the notes: only notes already inside that anchor's
    // tree can be proved against it, and a shortfall caused by the anchor lagging
    // is a different problem from an empty wallet.
    std::vector<unsigned char> vchAnchorState;
    std::vector<unsigned char> vchAnchorRoot;
    std::vector<unsigned char> vchAnchorParameterDigest;
    uint64_t nAnchorTreeSize = 0;
    if (!LoadPrivacyVNextSpendAnchor(vchAnchorState, vchAnchorRoot,
                                     nAnchorTreeSize, vchAnchorParameterDigest,
                                     strErrorOut))
        return false;

    if (pCollateralExit)
    {
        LOCK(pwallet->cs_shielded);
        CTxDB txdb("r");
        CPrivacyVNextNullifierSpent spent;
        CPrivacyVNextCollateralAttestation attested;
        CPrivacyVNextCollateralRegistration record;
        const bool local = pwallet->GetPrivacyVNextCollateralRegistration(*pCollateralExit, record);
        const TxDBReadStatus watch = txdb.ReadPrivacyVNextCollateralStatus(*pCollateralExit, attested);
        if (watch == TXDB_READ_ERROR ||
            (!local && watch != TXDB_READ_FOUND) ||
            txdb.ReadPrivacyVNextNullifierStatus(*pCollateralExit, spent) != TXDB_READ_NOT_FOUND)
        {
            strErrorOut = "no unspent shielded CN registration names this key image";
            return false;
        }
        for (const auto& note : pwallet->vPrivacyVNextNotes)
        {
            uint256 key;
            if (!PrivacyVNextNoteKeyImage(note, key) || key != *pCollateralExit) continue;
            if (!PrivacyVNextNoteIsSpendable(note, nSpendHeight) ||
                note.nLeafIndex >= nAnchorTreeSize || note.nAmount != (uint64_t)(nAmount + nFee))
                break;
            {
                LOCK(mempool.cs);
                if (mempool.mapPrivacyVNextNullifier.count(key) ||
                    mempool.mapPrivacyVNextAttestation.count(key)) break;
            }
            if (!pClaim || !pClaim->Claim(std::vector<uint256>(1, key))) break;
            vNotesOut.push_back(note);
            nSelectedOut = note.nAmount;
            break;
        }
        if (vNotesOut.size() != 1)
        {
            strErrorOut = "the named CN note is unavailable under the finalized anchor";
            return false;
        }
    }
    else
    {
        if (!pwallet->SelectPrivacyVNextNotes(nAmount + nFee, nSpendHeight, vNotesOut,
                                              nSelectedOut, nAnchorTreeSize, pClaim))
        {
            int64_t nIgnored = 0;
            std::vector<CPrivacyVNextWalletNote> vAll;
            if (pwallet->SelectPrivacyVNextNotes(nAmount + nFee, nSpendHeight, vAll,
                                                 nIgnored))
                strErrorOut = strprintf(
                    "%s is spendable only once the finalized IV5 tree reaches the "
                    "notes holding it; the anchor tree holds %" PRIu64 " leaves",
                    FormatMoney(nAmount + nFee).c_str(), nAnchorTreeSize);
            else
            {
                // Distinguish "not yet indexed" from "insufficient": change notes wait for the
                // next epoch build.
                const int64_t nSpendable = pwallet->GetPrivacyVNextBalance();
                const int64_t nPending = pwallet->GetPrivacyVNextUnconfirmedBalance();
                const int64_t nHeld = pwallet->GetPrivacyVNextCollateralBalance();
                strErrorOut = strprintf(
                    "insufficient spendable shielded balance: need %s including the %s "
                    "fee, and %s of %s is spendable now",
                    FormatMoney(nAmount + nFee).c_str(), FormatMoney(nFee).c_str(),
                    FormatMoney(nSpendable).c_str(),
                    FormatMoney(nSpendable + nPending + nHeld).c_str());
                if (nPending > 0)
                    strErrorOut += strprintf(
                        "; %s is waiting for %d confirmations or for the epoch build "
                        "that gives it a tree position",
                        FormatMoney(nPending).c_str(), MIN_SHIELDED_SPEND_DEPTH);
                if (nHeld > 0)
                    strErrorOut += strprintf(
                        "; %s is held against a collateral registration",
                        FormatMoney(nHeld).c_str());
            }
            return false;
        }
    }

    PrivacyVNextDigest seedDigest;
    std::memcpy(seedDigest.data(), &pwallet->vchPrivacyVNextSeed[0], 32);
    const CDigestWipe seedDigestWipe(seedDigest);
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesisOut.data(), hashGenesis.begin(), 32);
    nNetworkOut = PrivacyVNextNetworkIdForWallet();

    // Change goes to the internal self-pay range so a receiver disclosure never
    // publishes an issued address. The index is drawn from this spend's key images,
    // which are unique chain-wide.
    std::vector<PrivacyVNextDigest> vKeyImages(vNotesOut.size());
    for (size_t i = 0; i < vNotesOut.size(); ++i)
    {
        if (vNotesOut[i].vchKeyImage.size() != 32)
        {
            // The index would otherwise be drawn from something a later scan cannot
            // reproduce, and change nothing can open is value with no recovery path.
            strErrorOut = "a selected IV5 note carries no key image";
            return false;
        }
        std::memcpy(vKeyImages[i].data(), &vNotesOut[i].vchKeyImage[0], 32);
    }
    const uint32_t nChangeIndex = PrivacyVNextChangeIndexFor(
        genesisOut, nNetworkOut, transparentBinding, vKeyImages);
    if (!DerivePrivacyVNextChangeKeys(seedDigest, genesisOut, nNetworkOut,
                                      nChangeIndex, changeKeysOut, strErrorOut))
        return false;

    nFeeOut = nFee;
    return true;
}

// A 32-byte wallet field as the digest the prover takes. Anything shorter is a note the
// wallet should never have kept: IsComplete refuses it at load.
static PrivacyVNextDigest PrivacyVNextDigestFromBytes(const std::vector<unsigned char>& vch)
{
    PrivacyVNextDigest out;
    out.fill(0);
    if (vch.size() == out.size())
        std::memcpy(out.data(), &vch[0], out.size());
    return out;
}

bool CWallet::DerivePrivacyVNextMixRecipient(const std::vector<uint256>& vRosterKeyImages,
                                             PrivacyVNextDerivedKeys& keysOut,
                                             std::string& strErrorOut) const
{
    keysOut.Clear();
    strErrorOut.clear();
    if (vRosterKeyImages.empty() || vRosterKeyImages.size() > iv5::MAX_NULLSEND_INPUTS)
    {
        strErrorOut = "a mix roster carries between one and sixteen key images";
        return false;
    }
    if (vchPrivacyVNextSeed.size() != 32)
    {
        strErrorOut = "this wallet has no IV5 seed to pay itself with";
        return false;
    }
    PrivacyVNextDigest seedDigest;
    std::memcpy(seedDigest.data(), &vchPrivacyVNextSeed[0], 32);
    const CDigestWipe seedDigestWipe(seedDigest);
    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    const uint8_t nNetwork = PrivacyVNextNetworkIdForWallet();

    // The same index the round's own input set derives, over the mix's transparent binding:
    // a seat that took its recipient from anywhere else would be paid to a key its scanner
    // never reconstructs, and the value would be gone as surely as if it had been burnt.
    std::vector<PrivacyVNextDigest> vImages;
    for (size_t i = 0; i < vRosterKeyImages.size(); ++i)
    {
        PrivacyVNextDigest image;
        std::memcpy(image.data(), vRosterKeyImages[i].begin(), 32);
        vImages.push_back(image);
    }
    const uint32_t nIndex = PrivacyVNextChangeIndexFor(genesis, nNetwork,
                                                       MixTransparentBinding(), vImages);
    return DerivePrivacyVNextChangeKeys(seedDigest, genesis, nNetwork, nIndex, keysOut,
                                        strErrorOut);
}

size_t CWallet::CountPrivacyVNextMixNotes(CTxDB& txdb, uint64_t nRequired,
                                          int nSpendHeight) const
{
    if (nRequired == 0)
        return 0;
    LOCK(cs_shielded);
    size_t nCount = 0;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        if (!PrivacyVNextNoteIsSpendable(note, nSpendHeight) || note.nAmount != nRequired)
            continue;
        uint256 keyImage;
        if (!PrivacyVNextNoteKeyImage(note, keyImage))
            continue;
        if (setPrivacyVNextInFlight.count(keyImage) || !PrivacyVNextMixMayTake(*this, note) ||
            IsPrivacyVNextCollateralLocked(keyImage))
            continue;
        CPrivacyVNextNullifierSpent spent;
        if (txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent) == TXDB_READ_FOUND)
            continue;
        nCount++;
    }
    return nCount;
}

void CWallet::ListPrivacyVNextMixNoteFacts(CTxDB& txdb, const std::vector<uint64_t>& vAmounts,
                                           int nSpendHeight,
                                           std::vector<CMixNoteFacts>& vOut) const
{
    vOut.clear();
    LOCK(cs_shielded);
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        if (note.fSpent ||
            std::find(vAmounts.begin(), vAmounts.end(), note.nAmount) == vAmounts.end())
            continue;
        const std::pair<uint256, uint32_t> outpoint(note.txhash, note.nOutputIndex);
        CMixNoteFacts facts;
        facts.txhash = note.txhash;
        facts.nOutputIndex = note.nOutputIndex;
        facts.nAmount = note.nAmount;
        facts.nHeight = note.nHeight;
        facts.fLeafIndexKnown = note.fLeafIndexKnown;
        facts.nLeafIndex = note.nLeafIndex;
        facts.fPrepared = setPrivacyVNextMixPrepared.count(outpoint) > 0;
        // The same order of checks SelectPrivacyVNextMixNote applies.
        uint256 keyImage;
        if (!note.IsComplete() || note.nHeight <= 0 || !PrivacyVNextNoteKeyImage(note, keyImage))
            facts.strUnusable = "the note is not complete in this wallet";
        else if (nSpendHeight - note.nHeight < MIN_SHIELDED_SPEND_DEPTH)
            facts.strUnusable = strprintf("the note needs %d confirmations",
                                          MIN_SHIELDED_SPEND_DEPTH);
        else if (mapPrivacyVNextMixCommitted.count(outpoint))
            facts.strUnusable = "a round's final share for this note has left; it is out of "
                                "rounds until that transaction is mined or it is released by hand";
        else if (setPrivacyVNextMixInUse.count(outpoint))
            facts.strUnusable = "a seat is using this note now";
        else if (IsPrivacyVNextNoteHeld(note) && !facts.fPrepared)
            facts.strUnusable = "the note is held by hand and was not prepared for mixing";
        else if (setPrivacyVNextInFlight.count(keyImage))
            facts.strUnusable = "a transaction being built is spending this note";
        else if (IsPrivacyVNextCollateralLocked(keyImage))
            facts.strUnusable = "the note is registered collateral";
        else
        {
            CPrivacyVNextNullifierSpent spent;
            if (txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent) == TXDB_READ_FOUND)
                facts.strUnusable = "the note is spent on chain";
            else
            {
                LOCK(mempool.cs);
                if (mempool.mapPrivacyVNextNullifier.count(keyImage) ||
                    mempool.mapPrivacyVNextAttestation.count(keyImage))
                    facts.strUnusable = "a transaction in the mempool spends this note";
            }
        }
        vOut.push_back(facts);
    }
}

bool CWallet::PreparePrivacyVNextMixNote(const CMixPolicy& policy, uint64_t nDenomination,
                                         bool fCommit, CWalletTx& wtxNew, int64_t& nFeeOut,
                                         std::string& strErrorOut)
{
    wtxNew.SetNull();
    nFeeOut = 0;
    strErrorOut.clear();
    if (!policy.Allows(nDenomination) || policy.nFeeSharePerSeat == 0)
    {
        strErrorOut = "that denomination is not one this wallet mixes at";
        return false;
    }
    const uint64_t nNoteValue = nDenomination + policy.nFeeSharePerSeat;
    if (nNoteValue > (uint64_t)MAX_MONEY)
    {
        strErrorOut = "a mix note of that size is out of range";
        return false;
    }
    // Paid to an address of this wallet's own, through the ordinary transfer path, and held
    // the moment it exists: a note prepared for a round and then spent by something else is
    // a round this wallet cannot join.
    std::string strAddress;
    uint32_t nIndex = 0;
    if (!GenerateNewPrivacyVNextAddress(0, strAddress, nIndex, strErrorOut))
        return false;
    size_t nNotesUsed = 0;
    int nRecipientOutput = -1;
    if (!CreatePrivacyVNextTransfer(strAddress, (int64_t)nNoteValue,
                                    iv5::WALLET_DEFAULT_DISCLOSURE_MASK, fCommit, wtxNew,
                                    nFeeOut, nNotesUsed, strErrorOut, true, &nRecipientOutput))
        return false;
    // Held against everything but a round. The transfer has committed by now, so a failure
    // here leaves an ordinary held note rather than failing the call.
    if (fCommit && nRecipientOutput >= 0)
    {
        std::string strMark;
        if (!MarkPrivacyVNextMixPrepared(wtxNew.GetHash(), (uint32_t)nRecipientOutput, strMark))
            printf("PreparePrivacyVNextMixNote : %s\n", strMark.c_str());
    }
    return true;
}

bool CWallet::SelectPrivacyVNextMixNote(CTxDB& txdb, uint64_t nRequired, int nSpendHeight,
                                        uint64_t nAnchorTreeSize,
                                        CPrivacyVNextWalletNote& noteOut,
                                        std::string& strErrorOut) const
{
    noteOut = CPrivacyVNextWalletNote();
    strErrorOut.clear();
    if (nRequired == 0 || nAnchorTreeSize == 0)
    {
        strErrorOut = "a mix note needs a positive amount and an anchor to prove against";
        return false;
    }
    LOCK(cs_shielded);
    const CPrivacyVNextWalletNote* pChosen = NULL;
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        // Exactly the amount, because a round has no change: a note worth more cannot be
        // spent into it and a note worth less cannot make up the difference.
        if (!PrivacyVNextNoteIsSpendable(note, nSpendHeight) ||
            note.nLeafIndex >= nAnchorTreeSize || note.nAmount != nRequired)
            continue;
        uint256 keyImage;
        if (!PrivacyVNextNoteKeyImage(note, keyImage))
            continue;
        if (setPrivacyVNextInFlight.count(keyImage) || !PrivacyVNextMixMayTake(*this, note) ||
            IsPrivacyVNextCollateralLocked(keyImage))
            continue;
        CPrivacyVNextNullifierSpent spent;
        if (txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent) == TXDB_READ_FOUND)
            continue;
        {
            LOCK(mempool.cs);
            if (mempool.mapPrivacyVNextNullifier.count(keyImage) ||
                mempool.mapPrivacyVNextAttestation.count(keyImage))
                continue;
        }
        if (!pChosen || note.nHeight < pChosen->nHeight ||
            (note.nHeight == pChosen->nHeight &&
             (note.txhash < pChosen->txhash ||
              (note.txhash == pChosen->txhash &&
               note.nOutputIndex < pChosen->nOutputIndex))))
            pChosen = &note;
    }
    if (!pChosen)
    {
        strErrorOut = strprintf("no spendable IV5 note is worth exactly %" PRIu64
                                " under this anchor", nRequired);
        return false;
    }
    noteOut = *pChosen;
    return true;
}

bool CWallet::BuildPrivacyVNextMixMaterial(CTxDB& txdb, const CMixRoundAnnouncement& announce,
                                           uint64_t nRequired, CMixSeatMaterial& materialOut,
                                           uint256& txhashOut, uint32_t& nOutputIndexOut,
                                           std::string& strErrorOut)
{
    materialOut = CMixSeatMaterial();
    txhashOut = 0;
    nOutputIndexOut = 0;
    strErrorOut.clear();
    const size_t nSeats = announce.nParticipants > 0 ? (size_t)announce.nParticipants : 0;
    if (nRequired == 0 || nSeats < (size_t)NULLSEND_MIN_PARTICIPANTS ||
        nSeats > iv5::MAX_NULLSEND_INPUTS)
    {
        strErrorOut = "a mix attempt needs a positive amount and a seat count a round can carry";
        return false;
    }

    AssertLockHeld(cs_main);
    if (!CatchUpPrivacyVNextTreeStore(250) || fPrivacyVNextTreeStoreStale)
    {
        strErrorOut = MIX_MATERIAL_TREE_CATCHING_UP;
        return false;
    }

    // The round's anchor, as consensus resolves it here, and the tree state its record
    // carries: every seat proves against the same root, so a witness to this wallet's own
    // newer anchor would be a proof no co-seat's transaction can carry.
    int nAnchorEpoch = -1;
    bool fLocalFailure = false;
    if (!CheckPrivacyVNextSpendAnchor(txdb, nBestHeight + 1, announce.finalizedRoot,
                                      announce.nFinalizedTreeSize, announce.parameterDigest,
                                      nAnchorEpoch, fLocalFailure, strErrorOut) ||
        nAnchorEpoch < 0)
    {
        strErrorOut = "the round's anchor is not accepted here: " + strErrorOut;
        return false;
    }
    CEpochState anchor;
    if (!txdb.ReadEpochState(nAnchorEpoch, anchor) || anchor.nEpoch != nAnchorEpoch ||
        anchor.nVNextTreeSize != announce.nFinalizedTreeSize ||
        anchor.vchVNextRoot.size() != announce.finalizedRoot.size() ||
        !std::equal(announce.finalizedRoot.begin(), announce.finalizedRoot.end(),
                    anchor.vchVNextRoot.begin()))
    {
        strErrorOut = "the round's anchor record cannot be read";
        return false;
    }
    const std::vector<unsigned char>& vchAnchorState = anchor.vchVNextTreeState;
    const std::vector<unsigned char>& vchAnchorRoot = anchor.vchVNextRoot;
    const uint64_t nAnchorTreeSize = anchor.nVNextTreeSize;
    const int nSpendHeight = nBestHeight + 1;

    CPrivacyVNextWalletNote note;
    if (!SelectPrivacyVNextMixNote(txdb, nRequired, nSpendHeight, nAnchorTreeSize, note,
                                   strErrorOut))
        return false;
    materialOut.input.leaf.owner = PrivacyVNextDigestFromBytes(note.vchOwner);
    materialOut.input.leaf.nullifierBase = PrivacyVNextDigestFromBytes(note.vchNullifierBase);
    materialOut.input.leaf.commitment = PrivacyVNextDigestFromBytes(note.vchCommitment);
    materialOut.input.spendScalar = PrivacyVNextDigestFromBytes(note.vchSpendSecret);
    materialOut.input.commitmentScalar = PrivacyVNextDigestFromBytes(note.vchY);
    materialOut.noteMask = PrivacyVNextDigestFromBytes(note.vchMask);
    txhashOut = note.txhash;
    nOutputIndexOut = note.nOutputIndex;

    // Held for the attempt, and in use by it. A round runs for minutes, and an ordinary spend,
    // a note vote or a second attempt taking this note halfway through costs the seat the
    // round and leaves its co-seats short of an input they have already proved against.
    {
        LOCK(cs_shielded);
        setPrivacyVNextMixInUse.insert(std::make_pair(txhashOut, nOutputIndexOut));
    }
    if (!SetPrivacyVNextHold(txhashOut, nOutputIndexOut, true, strErrorOut))
    {
        EndPrivacyVNextMixAttempt(txhashOut, nOutputIndexOut);
        return false;
    }

    std::string strError;
    const std::vector<uint64_t> vLeafIndexes(1, note.nLeafIndex);
    std::vector<unsigned char> vchPaths;
    std::vector<PrivacyVNextMembershipWitness> vWitnesses;
    PrivacyVNextDigest treeRoot;
    bool fBuilt = ReadPrivacyVNextTreePaths(txdb, nAnchorTreeSize, vchAnchorState, vLeafIndexes,
                                            vchPaths, strError) &&
                  BuildPrivacyVNextWitnessesFromPaths(vchAnchorState, vLeafIndexes, vchPaths,
                                                      vWitnesses, treeRoot, strError);
    if (fBuilt && (vWitnesses.size() != 1 ||
                   !std::equal(treeRoot.begin(), treeRoot.end(), vchAnchorRoot.begin())))
    {
        strError = "the IV5 witness does not fold onto the round's anchor root. If this "
                   "persists, a note may remain from a chain this wallet no longer "
                   "follows: run z_rescaniv5 to drop it.";
        fBuilt = false;
    }
    if (fBuilt)
    {
        materialOut.input.vchWitnessRecord = vWitnesses[0].vchRecord;
        // Drawn here, for this attempt and no other. Derived entropy would repeat across a
        // restart, and a membership proof repeated under a second statement or a balance
        // nonce reused under a second challenge gives up the secret each was protecting.
        fBuilt = RandomScalar(materialOut.membershipEntropy, strError) &&
                 RandomScalar(materialOut.balanceEntropy, strError) &&
                 RandomScalar(materialOut.outputY, strError) &&
                 RandomScalar(materialOut.outputMask, strError);
        for (size_t i = 0; fBuilt && i < nSeats; ++i)
        {
            PrivacyVNextDigest noteEphemeral, tweakEphemeral;
            fBuilt = RandomScalar(noteEphemeral, strError) &&
                     RandomScalar(tweakEphemeral, strError);
            if (fBuilt)
                materialOut.vEphemerals.push_back(std::make_pair(noteEphemeral, tweakEphemeral));
        }
    }
    if (!fBuilt)
    {
        EndPrivacyVNextMixAttempt(txhashOut, nOutputIndexOut);
        materialOut = CMixSeatMaterial();
        strErrorOut = strError;
        return false;
    }
    return true;
}

bool CWallet::CreatePrivacyVNextTransfer(
    const std::string& strToAddress,
    int64_t nAmount,
    uint8_t nDisclosureMask,
    bool fCommit,
    CWalletTx& wtxNew,
    int64_t& nFeeOut,
    size_t& nNotesUsedOut,
    std::string& strErrorOut,
    bool fHoldRecipient,
    int* pnRecipientOutputOut)
{
    wtxNew.SetNull();
    nFeeOut = 0;
    nNotesUsedOut = 0;
    if (pnRecipientOutputOut)
        *pnRecipientOutputOut = -1;
    strErrorOut.clear();

    if (nDisclosureMask > iv5::DISCLOSURE_MASK)
    {
        strErrorOut = "an IV5 disclosure mask is three bits";
        return false;
    }
    if (nAmount <= 0)
    {
        strErrorOut = "amount must be positive";
        return false;
    }

    // A transfer consumes notes, not outputs: it names no transparent input or output,
    // and the payload commits to exactly that. Settled first, because the change index
    // is drawn from this binding as well as from the key images.
    CTransaction txNew;
    txNew.nVersion = SHIELDED_TX_VERSION_DSP;
    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(txNew, transparentBinding);

    std::vector<CPrivacyVNextWalletNote> vNotes;
    int64_t nSelected = 0;
    int64_t nFee = 0;
    PrivacyVNextDigest genesis;
    PrivacyVNextDerivedKeys changeKeys;
    uint8_t nNetwork = 0;
    // Held from selection through commit, so no concurrent build proves over these notes.
    CPrivacyVNextSpendClaim claim(this);
    if (!PreparePrivacyVNextSpend(this, nAmount, transparentBinding, nFee, vNotes,
                                  nSelected, genesis, changeKeys, nNetwork,
                                  strErrorOut, &claim))
        return false;

    PrivacyVNextAddressComponents recipient;
    if (!DecodePrivacyVNextAddress(strToAddress, nNetwork, recipient,
                                   strErrorOut))
        return false;

    // Two outputs whatever the split, so a transfer and its change are the same
    // shape as every other IV5 transaction on the wire.
    const int64_t nChange = nSelected - nAmount - nFee;
    std::vector<PrivacyVNextNewOutput> vOutputs(2);
    vOutputs[0].recipient = recipient;
    vOutputs[0].nAmount = (uint64_t)nAmount;
    vOutputs[1].recipient.nNetwork = nNetwork;
    vOutputs[1].recipient.nAddressType = 0;
    vOutputs[1].recipient.spendPublic = changeKeys.spendPublic;
    vOutputs[1].recipient.viewPublic = changeKeys.viewPublic;
    vOutputs[1].nAmount = (uint64_t)nChange;
    // A fixed position tells the payee which output is the sender's change, and the
    // payee is the one party who can already open the other one.
    int nRecipientOutput = 0;
    if (GetRandInt(2) == 1)
    {
        std::swap(vOutputs[0], vOutputs[1]);
        nRecipientOutput = 1;
    }

    std::vector<unsigned char> vchPayload;
    if (!BuildPrivacyVNextSpend(vNotes, vOutputs, genesis,
                                changeKeys.outgoingViewSecret, transparentBinding,
                                nNetwork, nDisclosureMask, nFee, 0, vchPayload,
                                strErrorOut))
        return false;

    txNew.privacyVNext.vchPayload = vchPayload;
    txNew.nTime = GetAdjustedTime();

    if (!PrivacyVNextBindingHolds(txNew, transparentBinding, strErrorOut))
        return false;

    *static_cast<CTransaction*>(&wtxNew) = txNew;
    wtxNew.BindWallet(this);
    wtxNew.fTimeReceivedIsTxTime = true;
    nFeeOut = nFee;
    nNotesUsedOut = vNotes.size();
    if (pnRecipientOutputOut)
        *pnRecipientOutputOut = nRecipientOutput;

    if (fCommit)
    {
        // Held before commit, so the note is never selectable without its hold.
        bool fPlacedHold = false;
        {
            LOCK(cs_shielded);
            fPlacedHold = fHoldRecipient &&
                setPrivacyVNextHolds.count(std::make_pair(wtxNew.GetHash(),
                                                          (uint32_t)nRecipientOutput)) == 0;
        }
        if (fHoldRecipient &&
            !SetPrivacyVNextHold(wtxNew.GetHash(), (uint32_t)nRecipientOutput, true,
                                 strErrorOut))
            return false;
        CReserveKey reservekey(this);
        if (!CommitTransaction(wtxNew, reservekey))
        {
            std::string strIgnored;
            if (fPlacedHold)
                SetPrivacyVNextHold(wtxNew.GetHash(), (uint32_t)nRecipientOutput, false,
                                    strIgnored);
            strErrorOut = "the transfer was built but could not be committed";
            return false;
        }
    }
    return true;
}

bool CWallet::CreatePrivacyVNextCollateralExit(const uint256& keyImage, bool fCommit,
                                               CWalletTx& wtxNew, int64_t& nFeeOut,
                                               std::string& strErrorOut)
{
    LOCK2(cs_main, cs_wallet);
    wtxNew.SetNull();
    nFeeOut = 0;
    strErrorOut.clear();
    const int64_t amount = INNOVA_PRIVACY_VNEXT_COLLATERAL_ATTESTATION_AMOUNT - MIN_TX_FEE_SHIELDED;
    CTransaction tx;
    tx.nVersion = SHIELDED_TX_VERSION_DSP;
    PrivacyVNextDigest binding, genesis;
    PrivacyVNextBindingOf(tx, binding);
    PrivacyVNextDerivedKeys keys;
    uint8_t network = 0;
    std::vector<CPrivacyVNextWalletNote> notes;
    int64_t selected = 0;
    CPrivacyVNextSpendClaim claim(this);
    if (!PreparePrivacyVNextSpend(this, amount, binding, nFeeOut, notes, selected,
                                  genesis, keys, network, strErrorOut, &claim, &keyImage))
        return false;
    std::vector<PrivacyVNextNewOutput> outputs(2);
    for (auto& out : outputs)
    {
        out.recipient.nNetwork = network;
        out.recipient.nAddressType = 0;
        out.recipient.spendPublic = keys.spendPublic;
        out.recipient.viewPublic = keys.viewPublic;
    }
    SplitPrivacyVNextValue(amount, outputs[0].nAmount, outputs[1].nAmount);
    if (!BuildPrivacyVNextSpend(notes, outputs, genesis, keys.outgoingViewSecret, binding,
                                network, iv5::WALLET_DEFAULT_DISCLOSURE_MASK, nFeeOut, 0,
                                tx.privacyVNext.vchPayload, strErrorOut)) return false;
    tx.nTime = GetAdjustedTime();
    if (!PrivacyVNextBindingHolds(tx, binding, strErrorOut)) return false;
    *static_cast<CTransaction*>(&wtxNew) = tx;
    wtxNew.BindWallet(this);
    wtxNew.fTimeReceivedIsTxTime = true;
    if (!fCommit) return true;
    CReserveKey reserve(this);
    if (!CommitTransaction(wtxNew, reserve))
    {
        strErrorOut = "the CN exit could not be committed; collateral remains locked";
        return false;
    }
    // Keep the record through confirmation and reorgs. The committed spend is the exit.
    return true;
}

// C0 = G + H: the commitment to the template's one unit under mask one.
static bool PrivacyVNextCNTemplateCommitment(PrivacyVNextDigest& commitmentOut, std::string& strErrorOut)
{
    std::vector<PrivacyVNextCombineTerm> terms(2);
    terms[0].nSource = PRIVACY_VNEXT_TERM_ED25519_G;
    terms[0].scalar.fill(0);
    terms[0].scalar[0] = 1;
    terms[1].nSource = PRIVACY_VNEXT_TERM_MONERO_H;
    terms[1].scalar.fill(0);
    terms[1].scalar[0] = 1;
    return CombinePrivacyVNextPoints(terms, commitmentOut, strErrorOut);
}

// Opens a capsule template with one key; the template is never a ledger note.
static bool OpenPrivacyVNextCNCapsule(const CCNPayoutCapsule& capsule, const PrivacyVNextScanKey& key,
                                      PrivacyVNextScannedNote& scanned, std::string& strErrorOut)
{
    PrivacyVNextEncryptedNote note;
    note.nOutputIndex = 0;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(note.genesis.data(), hashGenesis.begin(), 32);
    note.leafO = capsule.owner;
    if (!PrivacyVNextCNTemplateCommitment(note.leafC, strErrorOut))
        return false;
    note.noteEphemeral = capsule.noteEphemeral;
    note.tweakEphemeral = capsule.tweakEphemeral;
    const uint256 context = CNPayoutTemplateContext(capsule);
    std::memcpy(note.inputContext.data(), context.begin(), 32);
    note.vchCiphertext = capsule.vchCiphertext;
    PrivacyVNextDigest one;
    one.fill(0);
    one[0] = 1;
    if (!ScanPrivacyVNextNote(PRIVACY_VNEXT_SCAN_FULL, capsule.nNetwork, capsule.nAddressType, note,
                              key.scanSecret, key.spendMaterial, scanned, strErrorOut))
        return false;
    if (scanned.nAmount != 1 || scanned.mask != one)
    {
        strErrorOut = "CN payout template does not carry the fixed unit opening";
        return false;
    }
    return true;
}

// x_h = x0 + s and K_h = x_h * I for one derived reward; refuses a degenerate x_h.
static bool PrivacyVNextCNRewardSecrets(const PrivacyVNextDigest& x0, const PrivacyVNextDigest& s,
                                        const PrivacyVNextDigest& nullifierBase,
                                        PrivacyVNextDigest& spendOut, PrivacyVNextDigest& keyImageOut,
                                        std::string& strErrorOut)
{
    std::vector<unsigned char> sum;
    std::vector<unsigned char> a(x0.begin(), x0.end()), b(s.begin(), s.end());
    const bool fAdded = Ed25519ScalarAdd(a, b, sum);
    OPENSSL_cleanse(a.data(), a.size());
    OPENSSL_cleanse(b.data(), b.size());
    if (!fAdded || sum.size() != 32 || Ed25519ScalarIsZero(sum))
    {
        OPENSSL_cleanse(sum.data(), sum.size());
        strErrorOut = "CN reward spend key is degenerate";
        return false;
    }
    std::memcpy(spendOut.data(), &sum[0], 32);
    OPENSSL_cleanse(&sum[0], sum.size());
    std::vector<PrivacyVNextCombineTerm> terms(1);
    terms[0].nSource = PRIVACY_VNEXT_TERM_SUPPLIED;
    terms[0].scalar = spendOut;
    terms[0].point = nullifierBase;
    const bool fOk = CombinePrivacyVNextPoints(terms, keyImageOut, strErrorOut);
    OPENSSL_cleanse(terms[0].scalar.data(), terms[0].scalar.size());
    return fOk;
}

bool CWallet::CreatePrivacyVNextCNCapsule(uint8_t nKind, const uint256& id,
                                          CPrivacyVNextCNCapsule& capsuleOut,
                                          std::string& strErrorOut)
{
    capsuleOut = CPrivacyVNextCNCapsule();
    strErrorOut.clear();
    if (nKind != CN_PAYOUT_KIND_ATTESTED || id == 0)
    {
        strErrorOut = "a CN payout capsule names one attested collateral";
        return false;
    }
    if (PrivacyVNextNetworkId() != PrivacyVNextLocalNetworkId())
    {
        strErrorOut = "wallet and node disagree on the IV5 network";
        return false;
    }
    std::string strAddress;
    uint32_t nIndex = 0;
    if (!GenerateNewPrivacyVNextAddress(0, strAddress, nIndex, strErrorOut))
        return false;

    PrivacyVNextDigest seed, genesis;
    {
        LOCK(cs_wallet);
        if (vchPrivacyVNextSeed.size() != 32)
        {
            strErrorOut = "unlocked IV5 wallet seed is unavailable";
            return false;
        }
        std::memcpy(seed.data(), &vchPrivacyVNextSeed[0], 32);
    }
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    PrivacyVNextDerivedKeys keys;
    const bool fDerived = DerivePrivacyVNextKeys(seed, genesis, nIndex, PrivacyVNextNetworkId(), 0,
                                                 keys, strErrorOut);
    OPENSSL_cleanse(seed.data(), seed.size());
    if (!fDerived)
        return false;

    CCNPayoutCapsule capsule;
    capsule.nNetwork = PrivacyVNextNetworkId();
    capsule.nAddressType = 0;
    capsule.nKind = nKind;
    capsule.id = id;
    do capsule.nonce = GetRandHash(); while (capsule.nonce == 0);
    const uint256 context = CNPayoutTemplateContext(capsule);
    PrivacyVNextDigest inputContext;
    std::memcpy(inputContext.data(), context.begin(), 32);

    PrivacyVNextDigest outgoing, noteEphemeral, tweakEphemeral, y, one, expectedC;
    one.fill(0);
    one[0] = 1;
    if (!RandomScalar(outgoing, strErrorOut) || !RandomScalar(noteEphemeral, strErrorOut) ||
        !RandomScalar(tweakEphemeral, strErrorOut) || !RandomScalar(y, strErrorOut) ||
        !PrivacyVNextCNTemplateCommitment(expectedC, strErrorOut))
        return false;
    PrivacyVNextEncryptedOutput encrypted;
    const bool fEncrypted = EncryptPrivacyVNextNote(
        capsule.nNetwork, 0, 0, genesis, keys.spendPublic, keys.viewPublic, outgoing,
        noteEphemeral, tweakEphemeral, 1, y, one, inputContext, encrypted, strErrorOut);
    OPENSSL_cleanse(outgoing.data(), outgoing.size());
    OPENSSL_cleanse(noteEphemeral.data(), noteEphemeral.size());
    OPENSSL_cleanse(tweakEphemeral.data(), tweakEphemeral.size());
    OPENSSL_cleanse(y.data(), y.size());
    if (!fEncrypted)
        return false;
    if (encrypted.leaf.commitment != expectedC ||
        encrypted.vchRecipientCiphertext.size() != CN_PAYOUT_CIPHERTEXT_BYTES)
    {
        strErrorOut = "CN payout template has an unexpected commitment or ciphertext";
        return false;
    }
    capsule.owner = encrypted.leaf.owner;
    capsule.noteEphemeral = encrypted.noteEphemeral;
    capsule.tweakEphemeral = encrypted.tweakEphemeral;
    capsule.vchCiphertext = encrypted.vchRecipientCiphertext;
    const std::vector<unsigned char> bytes = capsule.Encode();
    CCNPayoutCapsule decoded;
    if (DecodeCNPayoutCapsule(bytes, decoded) != CN_PAYOUT_VALID)
    {
        strErrorOut = "CN payout capsule does not decode";
        return false;
    }

    // Receive self-check: the template opens, and a sample reward is spendable.
    PrivacyVNextScanKey key;
    key.scanSecret = keys.viewSecret;
    key.spendMaterial = keys.spendSecret;
    PrivacyVNextScannedNote scanned;
    const bool fOpened = OpenPrivacyVNextCNCapsule(decoded, key, scanned, strErrorOut);
    OPENSSL_cleanse(key.scanSecret.data(), key.scanSecret.size());
    OPENSSL_cleanse(key.spendMaterial.data(), key.spendMaterial.size());
    if (!fOpened)
    {
        strErrorOut = "CN payout capsule failed its receive self-check: " + strErrorOut;
        return false;
    }
    const uint256 descriptor = CNPayoutDescriptor(bytes);
    CCNPayoutOutput sample;
    bool fLocalFailure = false;
    if (!DeriveCNPayoutOutput(decoded, descriptor, GetRandHash(), 1, GetRandHash(), 1, sample,
                              fLocalFailure, strErrorOut))
        return false;
    std::vector<unsigned char> sum;
    std::vector<unsigned char> a(scanned.spendSecret.begin(), scanned.spendSecret.end());
    std::vector<unsigned char> b(sample.s.begin(), sample.s.end());
    const bool fAdded = Ed25519ScalarAdd(a, b, sum);
    OPENSSL_cleanse(a.data(), a.size());
    OPENSSL_cleanse(b.data(), b.size());
    if (!fAdded || sum.size() != 32 || Ed25519ScalarIsZero(sum))
    {
        OPENSSL_cleanse(sum.data(), sum.size());
        strErrorOut = "CN payout capsule failed its spend self-check";
        return false;
    }
    OPENSSL_cleanse(&sum[0], sum.size());

    capsuleOut.descriptor = descriptor;
    capsuleOut.vchCapsule = bytes;
    capsuleOut.nAddressIndex = nIndex;
    return true;
}

bool CWallet::AddPrivacyVNextCNCapsule(const CPrivacyVNextCNCapsule& capsule, std::string& strErrorOut)
{
    if (capsule.vchCapsule.size() != CN_PAYOUT_CAPSULE_BYTES ||
        CNPayoutDescriptor(capsule.vchCapsule) != capsule.descriptor)
    {
        strErrorOut = "CN payout capsule record is malformed";
        return false;
    }
    LOCK(cs_shielded);
    if (fFileBacked && !CWalletDB(strWalletFile, "r+").WritePrivacyVNextCNCapsule(capsule))
    {
        strErrorOut = "could not persist the CN payout capsule";
        return false;
    }
    mapPrivacyVNextCNCapsules[capsule.descriptor] = capsule;
    return true;
}

bool CWallet::AdvancePrivacyVNextCNRegistration(const uint256& keyImage, std::string& strStatusOut)
{
    LOCK2(cs_main, cs_wallet);
    strStatusOut.clear();
    CPrivacyVNextCollateralRegistration record;
    CPrivacyVNextCNCapsule capsule;
    CPrivacyVNextWalletNote note;
    bool fNote = false;
    {
        LOCK(cs_shielded);
        const auto it = mapPrivacyVNextCollateral.find(keyImage);
        if (it == mapPrivacyVNextCollateral.end() || !it->second.IsCapsule())
        {
            strStatusOut = "no capsule registration is held for this note";
            return false;
        }
        record = it->second;
        const auto cap = mapPrivacyVNextCNCapsules.find(record.hashContext);
        if (cap == mapPrivacyVNextCNCapsules.end())
        {
            strStatusOut = "the registration's capsule is missing from this wallet";
            return false;
        }
        capsule = cap->second;
        for (const auto& candidate : vPrivacyVNextNotes)
        {
            uint256 key;
            if (PrivacyVNextNoteKeyImage(candidate, key) && key == keyImage)
            {
                note = candidate;
                fNote = true;
                break;
            }
        }
    }
    if (record.attestationTxHash != 0)
    {
        strStatusOut = "attested";
        return true;
    }
    if (!fNote)
    {
        strStatusOut = "the collateral note is not in this wallet";
        return false;
    }
    if (!IsCNPayeeActiveAtHeight(nBestHeight + 1))
    {
        strStatusOut = "shielded CN registration has not activated";
        return false;
    }

    CTxDB txdb("r");
    CCNPayeeState state;
    if (!LoadCNPayeeState(txdb, pindexBest, state))
    {
        strStatusOut = "CN payee state unavailable";
        return false;
    }
    const CCNPayoutPublication* publication =
        FindCNPayoutPublication(state, capsule.descriptor, nBestHeight + 1);
    int nDepth = 0;
    if (capsule.publicationTxHash != 0)
    {
        const auto wtx = mapWallet.find(capsule.publicationTxHash);
        if (wtx != mapWallet.end())
            nDepth = wtx->second.GetDepthInMainChain();
    }
    // Publish (or republish after a reorg or expiry) when nothing is pending, timed so
    // the publication matures as the migration delay ends.
    bool fPending = false;
    if (capsule.publicationTxHash != 0)
        fPending = mempool.exists(capsule.publicationTxHash);
    const int nEarliest = PrivacyVNextCNAttestationHeight(note);
    if (!publication && !fPending && nDepth == 0 &&
        nBestHeight + 1 + CN_PAYEE_MIN_DEPTH < nEarliest)
    {
        strStatusOut = strprintf("capsule publication scheduled from height %d",
                                 nEarliest - CN_PAYEE_MIN_DEPTH);
        return true;
    }
    if (!publication && !fPending)
    {
        CWalletTx wtx;
        int64_t nFee = 0;
        size_t nUsed = 0;
        std::string strError;
        if (!CreatePrivacyVNextStamp(CNPayoutCapsuleScript(capsule.vchCapsule),
                                     iv5::DISCLOSURE_MASK, true, wtx, nFee, nUsed, strError))
        {
            strStatusOut = "capsule publication failed: " + strError;
            return false;
        }
        capsule.publicationTxHash = wtx.GetHash();
        if (!AddPrivacyVNextCNCapsule(capsule, strError))
        {
            strStatusOut = strError;
            return false;
        }
        strStatusOut = "capsule published in " + wtx.GetHash().ToString();
        return true;
    }
    if (!publication || nBestHeight + 1 - publication->height < CN_PAYEE_MIN_DEPTH)
    {
        strStatusOut = strprintf("waiting for %d confirmations of the capsule publication",
                                 CN_PAYEE_MIN_DEPTH);
        return true;
    }
    if (publication->capsule != capsule.vchCapsule)
    {
        strStatusOut = "the indexed capsule differs from this wallet's";
        return false;
    }
    if (nBestHeight + 1 < nEarliest)
    {
        strStatusOut = strprintf("migration delay: attestation from height %d", nEarliest);
        return true;
    }
    CWalletTx wtx;
    uint256 key;
    std::string strError;
    if (!CreatePrivacyVNextCollateralAttestation(note, capsule.descriptor, false, wtx, key, strError))
    {
        strStatusOut = strError;
        return false;
    }
    if (key != keyImage)
    {
        strStatusOut = "attestation key image differs from the held note";
        return false;
    }
    if (!SetPrivacyVNextCollateralAttestationTx(keyImage, wtx.GetHash(), strError))
    {
        strStatusOut = strError;
        return false;
    }
    CReserveKey reserve(this);
    if (!CommitTransaction(wtx, reserve))
    {
        SetPrivacyVNextCollateralAttestationTx(keyImage, 0, strError);
        strStatusOut = "the attestation could not be committed";
        return false;
    }
    strStatusOut = "attested in " + wtx.GetHash().ToString();
    return true;
}

void CWallet::AdvancePrivacyVNextCNRegistrations()
{
    std::vector<uint256> vPending;
    {
        LOCK(cs_shielded);
        for (const auto& entry : mapPrivacyVNextCollateral)
            if (entry.second.IsCapsule() && entry.second.attestationTxHash == 0)
                vPending.push_back(entry.first);
    }
    if (vPending.empty() || !IsPrivacyVNextSeedUnlocked())
        return;
    for (const uint256& keyImage : vPending)
    {
        std::string strStatus;
        if (!AdvancePrivacyVNextCNRegistration(keyImage, strStatus))
            printf("CN capsule registration %s: %s\n", keyImage.ToString().substr(0, 16).c_str(),
                   strStatus.c_str());
    }
}

bool CWallet::CreatePrivacyVNextStamp(
    const CScript& scriptStamp,
    uint8_t nDisclosureMask,
    bool fCommit,
    CWalletTx& wtxNew,
    int64_t& nFeeOut,
    size_t& nNotesUsedOut,
    std::string& strErrorOut)
{
    wtxNew.SetNull();
    nFeeOut = 0;
    nNotesUsedOut = 0;
    strErrorOut.clear();

    if (nDisclosureMask > iv5::DISCLOSURE_MASK)
    {
        strErrorOut = "an IV5 disclosure mask is three bits";
        return false;
    }
    if (scriptStamp.empty())
    {
        strErrorOut = "the stamp script is empty";
        return false;
    }
    // The shapes the standardness carve-outs admit -- a standard OP_RETURN, or a mix
    // rendezvous record, which is longer than one -- checked here so a stamp that could
    // not relay is refused before it spends anything.
    txnouttype whichType;
    std::vector<std::vector<unsigned char> > vSolutions;
    CMixRendezvousRecord rendezvous;
    std::vector<unsigned char> vchCapsule;
    if ((!Solver(scriptStamp, whichType, vSolutions) || whichType != TX_NULL_DATA) &&
        !DecodeMixRendezvousScript(scriptStamp, rendezvous) &&
        ReadCNPayoutCapsuleScript(scriptStamp, vchCapsule) != CN_PAYOUT_VALID)
    {
        strErrorOut = "an IV5 stamp output must be a standard OP_RETURN";
        return false;
    }

    // The stamp output must be settled before the binding is taken: the payload commits
    // to vout, the proofs bind to the payload, and the change index derives from it.
    CTransaction txNew;
    txNew.nVersion = SHIELDED_TX_VERSION_DSP;
    txNew.vout.push_back(CTxOut(0, scriptStamp));
    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(txNew, transparentBinding);

    // Pays nobody: the notes are spent, the fee is paid, and the remainder returns to
    // this wallet. Selection therefore only has to cover the fee.
    std::vector<CPrivacyVNextWalletNote> vNotes;
    int64_t nSelected = 0;
    int64_t nFee = 0;
    PrivacyVNextDigest genesis;
    PrivacyVNextDerivedKeys changeKeys;
    uint8_t nNetwork = 0;
    // Held from selection through commit, so no concurrent build proves over these notes.
    CPrivacyVNextSpendClaim claim(this);
    if (!PreparePrivacyVNextSpend(this, 0, transparentBinding, nFee, vNotes,
                                  nSelected, genesis, changeKeys, nNetwork,
                                  strErrorOut, &claim))
        return false;

    // Two outputs to one internal receiver, split at a random point: the same arity
    // every other IV5 spend carries, so the stamp's own notes read no differently from
    // a transfer's recipient-and-change pair.
    const int64_t nReturned = nSelected - nFee;
    std::vector<PrivacyVNextNewOutput> vOutputs(2);
    for (size_t i = 0; i < vOutputs.size(); ++i)
    {
        vOutputs[i].recipient.nNetwork = nNetwork;
        vOutputs[i].recipient.nAddressType = 0;
        vOutputs[i].recipient.spendPublic = changeKeys.spendPublic;
        vOutputs[i].recipient.viewPublic = changeKeys.viewPublic;
    }
    SplitPrivacyVNextValue(nReturned, vOutputs[0].nAmount, vOutputs[1].nAmount);

    // No transparent output receives value, so the payload declares a balance of zero
    // and the pool releases only the fee.
    std::vector<unsigned char> vchPayload;
    if (!BuildPrivacyVNextSpend(vNotes, vOutputs, genesis,
                                changeKeys.outgoingViewSecret, transparentBinding,
                                nNetwork, nDisclosureMask, nFee, 0, vchPayload,
                                strErrorOut))
        return false;

    txNew.privacyVNext.vchPayload = vchPayload;
    txNew.nTime = GetAdjustedTime();

    if (!PrivacyVNextBindingHolds(txNew, transparentBinding, strErrorOut))
        return false;

    std::string strReason;
    if (!IsStandardTx(txNew, strReason))
    {
        strErrorOut = "the built stamp is nonstandard: " + strReason;
        return false;
    }

    *static_cast<CTransaction*>(&wtxNew) = txNew;
    wtxNew.BindWallet(this);
    wtxNew.fTimeReceivedIsTxTime = true;
    nFeeOut = nFee;
    nNotesUsedOut = vNotes.size();

    if (fCommit)
    {
        CReserveKey reservekey(this);
        if (!CommitTransaction(wtxNew, reservekey))
        {
            strErrorOut = "the stamp was built but could not be committed";
            return false;
        }
    }
    return true;
}

// Classify a note's funding from the creating tx's declared operation and mask;
// mapWallet membership separates self-carved notes from third-party ones.
static int ClassifyPrivacyVNextFunding(const CWallet* pwallet,
                                       const uint256& hashFunding)
{
    bool fSelfBuilt = false;
    {
        LOCK(pwallet->cs_wallet);
        fSelfBuilt = pwallet->mapWallet.count(hashFunding) != 0;
    }

    CTransaction txFunding;
    uint256 hashBlock = 0;
    if (!GetTransaction(hashFunding, txFunding, hashBlock, true) ||
        !txFunding.IsPrivacyVNext() ||
        txFunding.privacyVNext.vchPayload.empty())
        return IV5_NOTE_PROVENANCE_UNKNOWN;

    uint8_t nOperation = 0;
    uint8_t nMask = 0;
    if (!iv5::ReadDeclaredEnvelope(&txFunding.privacyVNext.vchPayload[0],
                                   txFunding.privacyVNext.vchPayload.size(),
                                   nOperation, nMask))
        return IV5_NOTE_PROVENANCE_UNKNOWN;

    if (nOperation == iv5::NOTE_SHIELD)
        return IV5_NOTE_SHIELD_FUNDED;
    if (nOperation != iv5::NOTE_TRANSFER)
        return IV5_NOTE_PROVENANCE_UNKNOWN;
    if (nMask != iv5::DISCLOSURE_MASK)
        return IV5_NOTE_DISCLOSED_TRANSFER;
    return fSelfBuilt ? IV5_NOTE_SELF_TRANSFER : IV5_NOTE_RECEIVED_TRANSFER;
}

// Attestable notes ranked by provenance class, then oldest first, then
// (txhash, index) so a dry run and the register that follows pick the same note.
bool CWallet::ListPrivacyVNextCollateralCandidates(
    std::vector<CPrivacyVNextCollateralCandidate>& vOut,
    std::string& strErrorOut) const
{
    vOut.clear();
    strErrorOut.clear();

    std::vector<unsigned char> vchAnchorState;
    std::vector<unsigned char> vchAnchorRoot;
    std::vector<unsigned char> vchAnchorParameterDigest;
    uint64_t nAnchorTreeSize = 0;
    if (!LoadPrivacyVNextSpendAnchor(vchAnchorState, vchAnchorRoot,
                                     nAnchorTreeSize, vchAnchorParameterDigest,
                                     strErrorOut))
        return false;

    int nSpendHeight = 0;
    {
        LOCK(cs_main);
        nSpendHeight = nBestHeight;
    }

    CTxDB txdb("r");
    {
        LOCK(cs_shielded);
        for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
        {
            const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
            if (note.nAmount != INNOVA_PRIVACY_VNEXT_COLLATERAL_ATTESTATION_AMOUNT)
                continue;
            if (!PrivacyVNextNoteIsSpendable(note, nSpendHeight) ||
                note.nLeafIndex >= nAnchorTreeSize)
                continue;

            uint256 keyImage;
            std::memcpy(keyImage.begin(), &note.vchKeyImage[0], 32);
            if (IsPrivacyVNextCollateralLocked(keyImage))
                continue;

            // One attestation per key image, ever: the chain's watch record survives
            // the spend, so a note already attested can never be registered again.
            CPrivacyVNextNullifierSpent spent;
            if (txdb.ReadPrivacyVNextNullifierStatus(keyImage, spent) !=
                TXDB_READ_NOT_FOUND)
                continue;
            CPrivacyVNextCollateralAttestation attested;
            if (txdb.ReadPrivacyVNextCollateralStatus(keyImage, attested) !=
                TXDB_READ_NOT_FOUND)
                continue;
            {
                LOCK(mempool.cs);
                if (mempool.mapPrivacyVNextNullifier.count(keyImage) ||
                    mempool.mapPrivacyVNextAttestation.count(keyImage))
                    continue;
            }

            CPrivacyVNextCollateralCandidate candidate;
            candidate.note = note;
            candidate.keyImage = keyImage;
            candidate.nAgeBlocks = nSpendHeight - note.nHeight;
            vOut.push_back(candidate);
        }
    }

    // Classification reads mapWallet and the block index, so it runs with cs_shielded
    // released rather than nesting the two.
    for (size_t i = 0; i < vOut.size(); ++i)
        vOut[i].nProvenance = ClassifyPrivacyVNextFunding(this, vOut[i].note.txhash);

    std::sort(vOut.begin(), vOut.end(),
              PrivacyVNextCollateralCandidateBetter);
    return true;
}

// Build the attestation. It spends nothing: the note is named, its key image is
// published to the watch set, and the note stays where it is.
bool CWallet::GetPrivacyVNextAttestationSignedContext(const uint256& hashContext, int nHeight,
                                                      uint256& hashSigned, bool& fCapsule,
                                                      std::string& strErrorOut) const
{
    {
        LOCK(cs_shielded);
        fCapsule = mapPrivacyVNextCNCapsules.count(hashContext) != 0;
    }
    if (fCapsule)
    {
        hashSigned = CNPayoutAttestationContext(hashContext);
        return true;
    }
    // From F a tagged context names a capsule; an ordinary one carrying the tag is refused.
    if (IsCNPayeeActiveAtHeight(nHeight) && IsCNPayoutAttestationContext(hashContext))
    {
        strErrorOut = "the registration context collides with the capsule tag; "
                      "derive a new context";
        return false;
    }
    hashSigned = hashContext;
    return true;
}

bool CWallet::CreatePrivacyVNextCollateralAttestation(
    const CPrivacyVNextWalletNote& note,
    const uint256& hashContext,
    bool fCommit,
    CWalletTx& wtxNew,
    uint256& keyImageOut,
    std::string& strErrorOut)
{
    wtxNew.SetNull();
    keyImageOut = 0;
    strErrorOut.clear();

    if (!HasPrivacyVNextSeed())
    {
        strErrorOut = "this wallet has no IV5 seed; run z_createiv5seed";
        return false;
    }
    if (!IsPrivacyVNextSeedUnlocked() || vchPrivacyVNextSeed.size() != 32)
    {
        strErrorOut = "the IV5 seed is locked; run walletpassphrase first";
        return false;
    }
    if (PrivacyVNextScanGapBlocksSpend(strErrorOut))
        return false;
    if (!note.IsComplete() ||
        note.nAmount != INNOVA_PRIVACY_VNEXT_COLLATERAL_ATTESTATION_AMOUNT)
    {
        strErrorOut = "a collateral attestation names a complete note of exactly "
                      "25000 INN";
        return false;
    }
    bool fCapsuleContext = false;
    uint256 hashSigned;
    int nNextHeight = 0;
    {
        LOCK(cs_main);
        nNextHeight = nBestHeight + 1;
    }
    if (!GetPrivacyVNextAttestationSignedContext(hashContext, nNextHeight, hashSigned,
                                                 fCapsuleContext, strErrorOut))
        return false;
    if (fCapsuleContext)
    {
        LOCK(cs_main);
        if (!IsCNPayeeActiveAtHeight(nBestHeight + 1))
        {
            strErrorOut = "shielded CN registration has not activated";
            return false;
        }
        if (nBestHeight + 1 < PrivacyVNextCNAttestationHeight(note))
        {
            strErrorOut = "the shielded CN migration delay has not elapsed";
            return false;
        }
    }
    // A registration takes the note it names, held or not, but never one another build
    // is already proving over.
    CPrivacyVNextSpendClaim claim(this);
    {
        uint256 keyImage;
        if (!PrivacyVNextNoteKeyImage(note, keyImage) ||
            !claim.Claim(std::vector<uint256>(1, keyImage)))
        {
            strErrorOut = "the note is claimed by another build in progress";
            return false;
        }
    }

    std::vector<unsigned char> vchAnchorState;
    std::vector<unsigned char> vchAnchorRoot;
    std::vector<unsigned char> vchAnchorParameterDigest;
    uint64_t nTreeSize = 0;
    if (!LoadPrivacyVNextSpendAnchor(vchAnchorState, vchAnchorRoot, nTreeSize,
                                     vchAnchorParameterDigest, strErrorOut))
        return false;
    if (!note.fLeafIndexKnown || note.nLeafIndex >= nTreeSize)
    {
        strErrorOut = "the note has no position under the anchor this node can prove "
                      "against; wait for its epoch to finalize";
        return false;
    }

    std::vector<uint64_t> vLeafIndexes(1, note.nLeafIndex);
    std::vector<unsigned char> vchPaths;
    {
        LOCK(cs_main);
        CTxDB txdb("r");
        if (!ReadPrivacyVNextTreePaths(txdb, nTreeSize, vchAnchorState,
                                       vLeafIndexes, vchPaths, strErrorOut))
            return false;
    }
    std::vector<PrivacyVNextMembershipWitness> vWitnesses;
    PrivacyVNextDigest treeRoot;
    if (!BuildPrivacyVNextWitnessesFromPaths(vchAnchorState, vLeafIndexes,
                                             vchPaths, vWitnesses, treeRoot,
                                             strErrorOut))
        return false;
    if (vWitnesses.size() != 1 ||
        !std::equal(treeRoot.begin(), treeRoot.end(), vchAnchorRoot.begin()))
    {
        strErrorOut = "the IV5 witness does not fold onto the finalized root";
        return false;
    }

    PrivacyVNextSpendNote collateral;
    std::memcpy(collateral.spendSecret.data(), &note.vchSpendSecret[0], 32);
    std::memcpy(collateral.y.data(), &note.vchY[0], 32);
    std::memcpy(collateral.mask.data(), &note.vchMask[0], 32);
    std::memcpy(collateral.leaf.owner.data(), &note.vchOwner[0], 32);
    std::memcpy(collateral.leaf.nullifierBase.data(), &note.vchNullifierBase[0], 32);
    std::memcpy(collateral.leaf.commitment.data(), &note.vchCommitment[0], 32);
    collateral.nAmount = note.nAmount;
    collateral.vchWitnessRecord = vWitnesses[0].vchRecord;

    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    PrivacyVNextDigest finalizedRoot;
    std::memcpy(finalizedRoot.data(), &vchAnchorRoot[0], 32);
    PrivacyVNextDigest context;
    std::memcpy(context.data(), hashSigned.begin(), 32);

    CTransaction txNew;
    txNew.nVersion = SHIELDED_TX_VERSION_DSP;
    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(txNew, transparentBinding);

    std::vector<unsigned char> vchPayload;
    PrivacyVNextDigest keyImage;
    if (!BuildPrivacyVNextCollateralAttestationPayload(
            PrivacyVNextNetworkIdForWallet(), genesis, finalizedRoot,
            nTreeSize, transparentBinding, context, collateral,
            vchPayload, keyImage, strErrorOut,
            &vchAnchorParameterDigest))
        return false;

    txNew.privacyVNext.vchPayload = vchPayload;
    // Stamped after proving, not before: proving takes seconds and a build-time stamp
    // would date the wallet pipeline rather than the broadcast.
    txNew.nTime = GetAdjustedTime();

    if (!PrivacyVNextBindingHolds(txNew, transparentBinding, strErrorOut))
        return false;

    std::memcpy(keyImageOut.begin(), keyImage.data(), 32);

    *static_cast<CTransaction*>(&wtxNew) = txNew;
    wtxNew.BindWallet(this);
    wtxNew.fTimeReceivedIsTxTime = true;

    if (fCommit)
    {
        CReserveKey reservekey(this);
        if (!CommitTransaction(wtxNew, reservekey))
        {
            strErrorOut = "the attestation was built but could not be committed";
            return false;
        }
    }
    return true;
}

// Anchor for an epoch-E note vote: epoch state E-1, which is fixed by ancestors of
// any block that can carry the vote. `hashBoundaryParent` (the block at H_E - 1) must
// identify the record, as in the validator.
bool LoadPrivacyVNextNoteVoteAnchor(CTxDB& txdb,
                                    int nEpoch,
                                    const uint256& hashBoundaryParent,
                                    int nBoundaryHeight,
                                    CEpochState& anchorOut,
                                    std::string& strErrorOut)
{
    anchorOut = CEpochState();
    strErrorOut.clear();

    if (nEpoch < 1 || nBoundaryHeight < 1)
    {
        strErrorOut = "an IV5 note finality vote needs an epoch with a predecessor to "
                      "anchor to";
        return false;
    }
    const int nAnchorEpoch = nEpoch - 1;
    if (!txdb.ReadEpochState(nAnchorEpoch, anchorOut))
    {
        strErrorOut = strprintf("epoch state %d is not available on this node",
                                nAnchorEpoch);
        return false;
    }
    if (anchorOut.nEpoch != nAnchorEpoch ||
        anchorOut.nHeightEnd != nBoundaryHeight - 1 ||
        anchorOut.hashBoundaryBlock != hashBoundaryParent)
    {
        strErrorOut = strprintf("epoch state %d on this node is not the voting chain's",
                                nAnchorEpoch);
        return false;
    }
    if (anchorOut.nSerVersion < EPOCHSTATE_SER_VERSION_V4 ||
        anchorOut.vchVNextRoot.size() != EPOCHSTATE_VNEXT_DIGEST_SIZE ||
        anchorOut.vchVNextParameterDigest.size() != EPOCHSTATE_VNEXT_DIGEST_SIZE)
    {
        strErrorOut = strprintf("epoch state %d carries no IV5 root to anchor a vote to",
                                nAnchorEpoch);
        return false;
    }
    if (anchorOut.nVNextTreeSize == 0 || anchorOut.vchVNextTreeState.empty())
    {
        strErrorOut = strprintf("epoch state %d carries an empty IV5 tree", nAnchorEpoch);
        return false;
    }
    // Node-local, not a consensus rule: without the leaves behind the anchor no witness
    // can be cut, and proving against a root the store cannot serve fails after the cost.
    uint64_t nStored = 0;
    if (!txdb.ReadPrivacyVNextTreeStoreSize(nStored) ||
        nStored < anchorOut.nVNextTreeSize)
    {
        strErrorOut = strprintf(
            "the IV5 tree store holds %" PRIu64 " leaves and epoch state %d needs %" PRIu64
            "; wait for it to catch up",
            nStored, nAnchorEpoch, anchorOut.nVNextTreeSize);
        return false;
    }
    return true;
}

// Build the epoch's note vote: spend one note, reissue the same value to this wallet,
// and bind the epoch boundary in the signing hash. The reissue is found by the normal
// block scan. Caller holds cs_main and cs_wallet and supplies anchor and boundary.
bool CWallet::CreatePrivacyVNextNoteVote(
    CTxDB& txdb,
    const CEpochState& anchor,
    const uint256& hashBoundaryBlock,
    int nBoundaryHeight,
    int nSpendHeight,
    int64_t nMinVoteWeight,
    bool fCommit,
    CWalletTx& wtxNew,
    uint256& keyImageOut,
    std::string& strErrorOut,
    bool fDesignatedOnly)
{
    wtxNew.SetNull();
    keyImageOut = 0;
    strErrorOut.clear();

    if (!HasPrivacyVNextSeed())
    {
        strErrorOut = "this wallet has no IV5 seed; run z_createiv5seed";
        return false;
    }
    if (!IsPrivacyVNextSeedUnlocked() || vchPrivacyVNextSeed.size() != 32)
    {
        strErrorOut = "the IV5 seed is locked; run walletpassphrase first";
        return false;
    }
    // A scan that skipped blocks can neither see every note nor know which the unscanned
    // span already spent. A vote is a spend, so it is refused on the same terms.
    if (PrivacyVNextScanGapBlocksSpend(strErrorOut))
        return false;
    if (hashBoundaryBlock == 0 || nBoundaryHeight < 1)
    {
        strErrorOut = "an IV5 note finality vote must name an epoch boundary block";
        return false;
    }
    if (anchor.vchVNextRoot.size() != EPOCHSTATE_VNEXT_DIGEST_SIZE ||
        anchor.vchVNextTreeState.empty() || anchor.nVNextTreeSize == 0)
    {
        strErrorOut = "the vote anchor carries no IV5 tree to prove against";
        return false;
    }
    if (nMinVoteWeight <= 0)
    {
        strErrorOut = "a note finality vote needs a positive weight floor";
        return false;
    }

    // The vote names no transparent input or output at all, and the payload commits to
    // exactly that. Settled first: the reissue's self-pay index is drawn from this
    // binding as well as from the key image.
    // nTime and nLockTime sit outside the proof binding; both are fixed at 0 so the vote
    // has one serialization and carries no wallet clock.
    CTransaction txNew;
    txNew.nVersion = SHIELDED_TX_VERSION_DSP;
    txNew.nTime = 0;
    txNew.nLockTime = 0;
    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(txNew, transparentBinding);

    const bool fPrivateEpoch = IsPrivateFinalityActiveAtBoundary(nBoundaryHeight);
    CPrivacyVNextWalletNote note;
    std::vector<unsigned char> vchWitnessRecord;
    CPrivacyVNextSpendClaim claim(this);
    if (!SelectPrivacyVNextVoteNote(txdb, anchor.vchVNextTreeState,
                                    anchor.vchVNextRoot, anchor.nVNextTreeSize,
                                    nSpendHeight, nMinVoteWeight,
                                    std::set<uint256>(), note, vchWitnessRecord,
                                    strErrorOut, &claim,
                                    fDesignatedOnly && fPrivateEpoch, fPrivateEpoch))
        return false;
    const bool fNoteDesignated = IsVoteNoteDesignated(note);
    if (!note.IsComplete() || vchWitnessRecord.empty())
    {
        strErrorOut = "the selected IV5 vote note is incomplete";
        return false;
    }

    PrivacyVNextDigest seedDigest;
    std::memcpy(seedDigest.data(), &vchPrivacyVNextSeed[0], 32);
    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    const uint8_t nNetwork = PrivacyVNextNetworkIdForWallet();

    // The index the reissue derives at, drawn from the one key image this vote publishes.
    // The block scan recomputes it from the payload, so the wallet recognises its own
    // reissue with no vote-specific code and a seed restore recovers it the same way.
    std::vector<PrivacyVNextDigest> vKeyImages(1);
    std::memcpy(vKeyImages[0].data(), &note.vchKeyImage[0], 32);
    const uint32_t nReissueIndex = PrivacyVNextChangeIndexFor(
        genesis, nNetwork, transparentBinding, vKeyImages);
    PrivacyVNextDerivedKeys reissueKeys;
    if (!DerivePrivacyVNextChangeKeys(seedDigest, genesis, nNetwork, nReissueIndex,
                                      reissueKeys, strErrorOut))
    {
        OPENSSL_cleanse(seedDigest.data(), seedDigest.size());
        return false;
    }
    OPENSSL_cleanse(seedDigest.data(), seedDigest.size());

    PrivacyVNextAddressComponents reissueTo;
    reissueTo.nNetwork = nNetwork;
    reissueTo.nAddressType = 0;
    reissueTo.spendPublic = reissueKeys.spendPublic;
    reissueTo.viewPublic = reissueKeys.viewPublic;

    PrivacyVNextSpendNote spend;
    std::memcpy(spend.spendSecret.data(), &note.vchSpendSecret[0], 32);
    std::memcpy(spend.y.data(), &note.vchY[0], 32);
    std::memcpy(spend.mask.data(), &note.vchMask[0], 32);
    std::memcpy(spend.leaf.owner.data(), &note.vchOwner[0], 32);
    std::memcpy(spend.leaf.nullifierBase.data(), &note.vchNullifierBase[0], 32);
    std::memcpy(spend.leaf.commitment.data(), &note.vchCommitment[0], 32);
    spend.nAmount = note.nAmount;
    spend.vchWitnessRecord = vchWitnessRecord;

    PrivacyVNextDigest finalizedRoot;
    std::memcpy(finalizedRoot.data(), &anchor.vchVNextRoot[0], 32);
    PrivacyVNextDigest boundaryHash;
    std::memcpy(boundaryHash.data(), hashBoundaryBlock.begin(), 32);

    // The epoch's entitlement, from the consensus function ConnectBlock and the epoch
    // build pin the declared balance against. Any other figure builds a vote no node
    // will connect, so the wallet reads it rather than choosing it.
    const int64_t nVoteReward =
        GetFinalityNoteVoteReward(GetEpochForHeight(nBoundaryHeight));

    std::vector<unsigned char> vchPayload;
    PrivacyVNextDigest keyImage;
    const bool fBuilt = BuildPrivacyVNextNoteVotePayload(
        nNetwork, genesis, reissueKeys.outgoingViewSecret, finalizedRoot,
        anchor.nVNextTreeSize, transparentBinding, boundaryHash,
        (uint32_t)nBoundaryHeight, nVoteReward, spend, reissueTo, vchPayload, keyImage,
        strErrorOut, &anchor.vchVNextParameterDigest);
    if (!fBuilt)
        return false;

    // The scan-time key image must equal the one the proof publishes, or the reissue
    // derives at an index no later scan reproduces.
    if (std::memcmp(keyImage.data(), &note.vchKeyImage[0], 32) != 0)
    {
        strErrorOut = "the IV5 vote proof published a key image this wallet did not "
                      "record for the note";
        return false;
    }

    txNew.privacyVNext.vchPayload = vchPayload;

    if (!PrivacyVNextBindingHolds(txNew, transparentBinding, strErrorOut))
        return false;

    std::memcpy(keyImageOut.begin(), keyImage.data(), 32);

    *static_cast<CTransaction*>(&wtxNew) = txNew;
    wtxNew.BindWallet(this);
    wtxNew.fTimeReceivedIsTxTime = false;

    if (fCommit)
    {
        // A designated note's reissue stays designated.
        if (fNoteDesignated)
            RecordDesignatedVoteReissue(wtxNew.GetHash());
        if (fPrivateEpoch)
            MarkOwnNoteVoteOrigin(wtxNew.GetHash());
        CReserveKey reservekey(this);
        if (!CommitTransaction(wtxNew, reservekey))
        {
            strErrorOut = "the note finality vote was built but could not be committed";
            return false;
        }
    }
    return true;
}

// Whether a relayed wallet tx already votes for this boundary; derived, since the
// wallet keeps no per-epoch record.
static bool PrivacyVNextNoteVotePending(const CWallet& wallet, int nBoundaryHeight)
{
    // The txids are collected under the locks and decoded outside them: a payload decode
    // is proof work, and it has no business running under the mempool lock.
    std::vector<uint256> vPending;
    {
        LOCK2(wallet.cs_shielded, mempool.cs);
        for (size_t i = 0; i < wallet.vPrivacyVNextNotes.size(); ++i)
        {
            uint256 keyImage;
            if (!PrivacyVNextNoteKeyImage(wallet.vPrivacyVNextNotes[i], keyImage))
                continue;
            std::map<uint256, CShieldedNullifierSpent>::const_iterator it =
                mempool.mapPrivacyVNextNullifier.find(keyImage);
            if (it == mempool.mapPrivacyVNextNullifier.end())
                continue;
            vPending.push_back(it->second.txnHash);
        }
    }
    for (size_t i = 0; i < vPending.size(); ++i)
    {
        CTransaction tx;
        if (!mempool.lookup(vPending[i], tx))
            continue;
        if (!IsPrivacyVNextNoteVoteShape(tx))
            continue;
        PrivacyVNextStateEffects effects;
        const PrivacyVNextPayloadValidation validation =
            ExtractPrivacyVNextPayloadEffects((uint32_t)tx.nVersion,
                                              tx.privacyVNext.vchPayload, effects);
        if (!validation.IsValid() || !effects.HasVoteBoundary())
            continue;
        if ((int)effects.nVoteBoundaryHeight == nBoundaryHeight)
            return true;
    }
    return false;
}

// Resolve the anchor for the epoch `pEpochBlock` opens, build this node's vote and
// submit it to the mempool. Returns before touching wallet state below the fork height.
bool ProducePrivacyVNextNoteVote(CTxDB& txdb,
                                 const CBlockIndex* pEpochBlock,
                                 int nIncludingHeight,
                                 uint256& keyImageOut,
                                 std::string& strErrorOut,
                                 bool fDesignatedOnly)
{
    keyImageOut = 0;
    strErrorOut.clear();

    // The lane's gate is the outermost check: below it nothing here reads a wallet, a
    // note or a chain record, so an unset fork height leaves the whole path unreachable.
    if (!IsIV5NoteVoteActiveAtHeight(nIncludingHeight))
    {
        strErrorOut = "IV5 note finality votes are not active at this height";
        return false;
    }
    if (!pwalletMain || pEpochBlock == NULL)
    {
        strErrorOut = "no wallet or no epoch boundary block";
        return false;
    }

    const int nBoundaryHeight = pEpochBlock->nHeight;
    if (nBoundaryHeight < FORK_HEIGHT_DAG || !IsEpochBoundaryHeight(nBoundaryHeight))
    {
        strErrorOut = "the named block opens no post-DAG epoch";
        return false;
    }
    // Post-DAG block production is proof of work, and a vote may only name a proof-of-work
    // boundary, so proving against any other kind produces something every peer rejects.
    if (!pEpochBlock->IsProofOfWork() || pEpochBlock->pprev == NULL)
    {
        strErrorOut = "the named boundary block is not a proof-of-work block with a "
                      "predecessor";
        return false;
    }
    // Outside the window no block may carry the vote, so proving one only spends time.
    // This is the rule ConnectBlock enforces, not a producer margin.
    if (nIncludingHeight < nBoundaryHeight ||
        nIncludingHeight >= nBoundaryHeight + FINALITY_NOTE_VOTE_INCLUSION_WINDOW)
    {
        strErrorOut = "the epoch's inclusion window is not open at this height";
        return false;
    }
    // From F the predecessor root must be a coinbase maturity old; retried next poll.
    if (IsCNPayeeActiveAtHeight(nIncludingHeight) &&
        (int64_t)nIncludingHeight < (int64_t)nBoundaryHeight - 1 + nCoinbaseMaturity)
    {
        strErrorOut = strprintf("the vote anchor matures at height %d",
                                nBoundaryHeight - 1 + nCoinbaseMaturity);
        return false;
    }
    if (PrivacyVNextNoteVotePending(*pwalletMain, nBoundaryHeight))
    {
        strErrorOut = "this wallet already has a note finality vote pending for this "
                      "boundary";
        return false;
    }

    const int nEpoch = GetEpochForHeight(nBoundaryHeight);
    CEpochState anchor;
    if (!LoadPrivacyVNextNoteVoteAnchor(txdb, nEpoch,
                                        pEpochBlock->pprev->GetBlockHash(),
                                        nBoundaryHeight, anchor, strErrorOut))
        return false;

    CWalletTx wtx;
    if (!pwalletMain->CreatePrivacyVNextNoteVote(
            txdb, anchor, pEpochBlock->GetBlockHash(), nBoundaryHeight,
            nIncludingHeight - 1, GetFinalityMinVoteWeight(nBoundaryHeight),
            true /* commit */, wtx, keyImageOut, strErrorOut, fDesignatedOnly))
        return false;

    printf("ProducePrivacyVNextNoteVote: epoch=%d boundary=%d height=%d txid=%s\n",
           nEpoch, nBoundaryHeight, nIncludingHeight,
           wtx.GetHash().ToString().substr(0, 10).c_str());
    return true;
}

// ---------------------------------------------------------------------------
// Finality vote-note policy: designation, self-shield delay, opt-in provisioning
// ---------------------------------------------------------------------------

bool CWallet::IsVoteNoteDesignated(const CPrivacyVNextWalletNote& note) const
{
    if (GetBoolArg("-finalityvoteanynote", false))
        return true;
    LOCK(cs_shielded);
    if (setVoteNoteDesignated.count(std::make_pair(note.txhash, note.nOutputIndex)))
        return true;
    if (setVoteNoteDesignatedVoteTxs.count(note.txhash))
        return true;
    std::map<uint256, int64_t>::const_iterator it = mapVoteProvisionShields.find(note.txhash);
    return it != mapVoteProvisionShields.end() && (uint64_t)it->second == note.nAmount;
}

int CWallet::GetVoteNoteEarliestHeight(const CPrivacyVNextWalletNote& note) const
{
    LOCK(cs_shielded);
    std::map<uint256, int>::const_iterator it = mapVoteNoteDelayEpochs.find(note.txhash);
    if (it == mapVoteNoteDelayEpochs.end())
        return 0;
    if (note.nHeight <= 0)
        return std::numeric_limits<int>::max();
    const int64_t nEarliest = (int64_t)note.nHeight +
                              (int64_t)it->second * FINALITY_EPOCH_INTERVAL_POST_DAG;
    return nEarliest > std::numeric_limits<int>::max() ? std::numeric_limits<int>::max()
                                                        : (int)nEarliest;
}

bool CWallet::SetVoteNoteDesignation(const uint256& txhash, uint32_t nIndex, bool fDesignate,
                                     std::string& strErrorOut)
{
    strErrorOut.clear();
    LOCK(cs_shielded);
    bool fOwned = false;
    for (size_t i = 0; i < vPrivacyVNextNotes.size() && !fOwned; ++i)
        fOwned = vPrivacyVNextNotes[i].txhash == txhash &&
                 vPrivacyVNextNotes[i].nOutputIndex == nIndex;
    if (fDesignate && !fOwned)
    {
        strErrorOut = "this wallet holds no IV5 note at that outpoint";
        return false;
    }
    const std::pair<uint256, uint32_t> outpoint(txhash, nIndex);
    CWalletDB walletdb(strWalletFile);
    if (fDesignate)
    {
        if (!walletdb.WriteVoteNoteDesignation(txhash, nIndex))
        {
            strErrorOut = "the designation could not be written to the wallet";
            return false;
        }
        setVoteNoteDesignated.insert(outpoint);
    }
    else
    {
        walletdb.EraseVoteNoteDesignation(txhash, nIndex);
        setVoteNoteDesignated.erase(outpoint);
    }
    return true;
}

static int DrawVoteNoteDelayEpochs()
{
    extern bool fRegTest;
    if (fRegTest && mapArgs.count("-regtestvotenotedelay"))
        return std::max(0, (int)GetArg("-regtestvotenotedelay", 0));
    return VOTE_NOTE_DELAY_MIN_EPOCHS +
           GetRandInt(VOTE_NOTE_DELAY_MAX_EPOCHS - VOTE_NOTE_DELAY_MIN_EPOCHS + 1);
}

void CWallet::RecordSelfShieldVoteDelay(const uint256& txid)
{
    const int nEpochs = DrawVoteNoteDelayEpochs();
    {
        LOCK(cs_shielded);
        mapVoteNoteDelayEpochs[txid] = nEpochs;
    }
    CWalletDB(strWalletFile).WriteVoteNoteDelay(txid, nEpochs);
}

void CWallet::RecordDesignatedVoteReissue(const uint256& txidVote)
{
    {
        LOCK(cs_shielded);
        setVoteNoteDesignatedVoteTxs.insert(txidVote);
    }
    CWalletDB(strWalletFile).WriteVoteNoteDesignatedVoteTx(txidVote);
}

int CWallet::CountOwnedDesignatedVoteNotes(int64_t nFloor, int nHeight, int& nEligibleNow,
                                           int& nDelayRemaining) const
{
    nEligibleNow = 0;
    nDelayRemaining = 0;
    int nOwned = 0;
    std::set<uint256> setNoteTxs;
    {
        LOCK(cs_shielded);
        for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
        {
            const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
            if (note.fSpent || (int64_t)note.nAmount < nFloor || !IsVoteNoteDesignated(note))
                continue;
            uint256 keyImage;
            if (PrivacyVNextNoteKeyImage(note, keyImage) && mapPrivacyVNextCollateral.count(keyImage))
                continue;
            nOwned++;
            setNoteTxs.insert(note.txhash);
            const int nEarliest = GetVoteNoteEarliestHeight(note);
            if (nEarliest > 0 && nHeight + 1 < nEarliest)
            {
                const int nLeft = nEarliest == std::numeric_limits<int>::max()
                                      ? std::numeric_limits<int>::max()
                                      : nEarliest - (nHeight + 1);
                if (nDelayRemaining == 0 || nLeft < nDelayRemaining)
                    nDelayRemaining = nLeft;
                continue;
            }
            if (PrivacyVNextNoteIsSpendable(note, nHeight + 1))
                nEligibleNow++;
        }
        // In flight: a designated vote or a provisioning shield not yet scanned back.
        for (std::set<uint256>::const_iterator it = setVoteNoteDesignatedVoteTxs.begin();
             it != setVoteNoteDesignatedVoteTxs.end(); ++it)
            if (!setNoteTxs.count(*it) && mempool.exists(*it))
                nOwned++;
        for (std::map<uint256, int64_t>::const_iterator it = mapVoteProvisionShields.begin();
             it != mapVoteProvisionShields.end(); ++it)
            if (!setNoteTxs.count(it->first) && it->second >= nFloor && mempool.exists(it->first))
                nOwned++;
    }
    return nOwned;
}

CVoteProvisionState CWallet::GetVoteProvisionState() const
{
    LOCK(cs_shielded);
    return voteProvision;
}

bool CWallet::SetVoteProvisionConsent(bool fConsent, const std::string& strFromAddress,
                                      int64_t nAmount, std::string& strErrorOut)
{
    strErrorOut.clear();
    if (!strFromAddress.empty() && !CBitcoinAddress(strFromAddress).IsValid())
    {
        strErrorOut = "invalid transparent address to provision from";
        return false;
    }
    if (nAmount < 0 || nAmount > MAX_MONEY)
    {
        strErrorOut = "amount out of range";
        return false;
    }
    CVoteProvisionState state;
    {
        LOCK(cs_shielded);
        voteProvision.fConsent = fConsent;
        voteProvision.strFromAddress = strFromAddress;
        voteProvision.nAmount = nAmount;
        // A fresh consent re-arms a provisioner disabled by failures.
        if (fConsent && voteProvision.nStatus == VOTE_PROVISION_DISABLED)
        {
            voteProvision.nStatus = VOTE_PROVISION_IDLE;
            voteProvision.nFailures = 0;
        }
        state = voteProvision;
    }
    if (!CWalletDB(strWalletFile).WriteVoteProvisionState(state))
    {
        strErrorOut = "the provisioning consent could not be written to the wallet";
        return false;
    }
    return true;
}

// Addresses whose identity is already public: a transparent finality voter, a staker, or a
// collateralnode. Shielding from one ties the vote note to it.
static void GetPublicIdentityScripts(const CWallet& wallet, std::set<CScript>& setOut)
{
    std::set<CKeyID> setVoteKeys;
    g_finalityTracker.GetConnectedVoteKeyIDs(setVoteKeys);
    for (std::set<CKeyID>::const_iterator it = setVoteKeys.begin(); it != setVoteKeys.end(); ++it)
    {
        CScript script;
        script.SetDestination(*it);
        setOut.insert(script);
    }
    for (std::map<uint256, CWalletTx>::const_iterator it = wallet.mapWallet.begin();
         it != wallet.mapWallet.end(); ++it)
    {
        const CWalletTx& wtx = it->second;
        const bool fStake = wtx.IsCoinStake();
        for (unsigned int i = 0; i < wtx.vout.size(); ++i)
        {
            if (!fStake && !wallet.IsLockedCoin(it->first, i))
                continue;
            CScript scriptOwner;
            if (PoolMigrationOwnerScript(wtx.vout[i].scriptPubKey, scriptOwner))
                setOut.insert(scriptOwner);
        }
    }
    std::vector<CCollateralnodeConfig::CCollateralnodeEntry> vEntries = collateralnodeConfig.getEntries();
    for (size_t i = 0; i < vEntries.size(); ++i)
    {
        const uint256 hash(vEntries[i].getTxHash());
        const int nIndex = atoi(vEntries[i].getOutputIndex().c_str());
        std::map<uint256, CWalletTx>::const_iterator it = wallet.mapWallet.find(hash);
        if (it == wallet.mapWallet.end() || nIndex < 0 || (size_t)nIndex >= it->second.vout.size())
            continue;
        CScript scriptOwner;
        if (PoolMigrationOwnerScript(it->second.vout[nIndex].scriptPubKey, scriptOwner))
            setOut.insert(scriptOwner);
    }
}

// Smallest single coin covering nTarget, else largest-first until covered.
static bool SelectMinimalVoteProvisionCoins(std::vector<const COutput*> vCoins, int64_t nTarget,
                                            std::vector<const COutput*>& vSelectedOut,
                                            int64_t& nTotalOut)
{
    vSelectedOut.clear();
    nTotalOut = 0;
    std::sort(vCoins.begin(), vCoins.end(), [](const COutput* a, const COutput* b) {
        return a->tx->vout[a->i].nValue < b->tx->vout[b->i].nValue;
    });
    for (size_t i = 0; i < vCoins.size(); ++i)
    {
        const int64_t nValue = vCoins[i]->tx->vout[vCoins[i]->i].nValue;
        if (nValue >= nTarget)
        {
            vSelectedOut.push_back(vCoins[i]);
            nTotalOut = nValue;
            return true;
        }
    }
    for (size_t i = vCoins.size(); i-- > 0; )
    {
        vSelectedOut.push_back(vCoins[i]);
        nTotalOut += vCoins[i]->tx->vout[vCoins[i]->i].nValue;
        if (nTotalOut >= nTarget)
            return true;
        if (vSelectedOut.size() >= PRIVACY_VNEXT_SHIELD_MAX_INPUTS)
            break;
    }
    vSelectedOut.clear();
    nTotalOut = 0;
    return false;
}

bool CWallet::BuildVoteProvisionShield(const std::string& strFromAddress, int64_t nInputCap,
                                       bool fCommit, CWalletTx& wtxNew, int64_t& nVoteNoteOut,
                                       std::string& strWarningOut, std::string& strErrorOut)
{
    extern uint8_t PrivacyVNextNetworkIdForWallet();
    wtxNew.SetNull();
    nVoteNoteOut = 0;
    strWarningOut.clear();
    strErrorOut.clear();

    if (IsLocked() || fWalletUnlockStakingOnly)
    {
        strErrorOut = "provisioning needs a full wallet unlock (not unlocked for staking only)";
        return false;
    }
    if (vchPrivacyVNextSeed.size() != 32 || !IsPrivacyVNextSeedUnlocked())
    {
        strErrorOut = "the wallet has no unlocked IV5 seed; run z_createiv5seed first";
        return false;
    }

    int nNextHeight = 0;
    std::vector<unsigned char> vchRoot;
    std::vector<unsigned char> vchParameterDigest;
    uint64_t nTreeSize = 0;
    {
        LOCK(cs_main);
        nNextHeight = nBestHeight + 1;
        CTxDB txdb("r");
        CEpochState finalized;
        if (g_dagManager.GetFinalizedEpochStateAsOf(txdb, nBestHeight, finalized) &&
            finalized.nSerVersion >= EPOCHSTATE_SER_VERSION_V4 &&
            finalized.vchVNextRoot.size() == EPOCHSTATE_VNEXT_DIGEST_SIZE)
        {
            vchRoot = finalized.vchVNextRoot;
            nTreeSize = finalized.nVNextTreeSize;
            vchParameterDigest = finalized.vchVNextParameterDigest;
        }
        else
        {
            PrivacyVNextEpochSeed seed;
            if (!LoadPrivacyVNextEpochSeed(seed, strErrorOut))
                return false;
            vchRoot = seed.vchRoot;
            nTreeSize = seed.nTreeSize;
            vchParameterDigest = seed.vchParameterDigest;
        }
    }
    if (vchRoot.size() != 32)
    {
        strErrorOut = "IV5 finalized root is unavailable";
        return false;
    }

    const int64_t nFloor = GetFinalityMinVoteWeight(nNextHeight);
    if (nFloor <= 0)
    {
        strErrorOut = "no note-vote floor is defined at this height";
        return false;
    }
    // Never exactly the floor: a round value marks the note as a vote note.
    const int64_t nVoteNote = nFloor + (nFloor / 10000) * (500 + GetRandInt(4501));
    const int64_t nFee = MIN_TX_FEE_SHIELDED;
    const int64_t nTarget = nVoteNote + nFee + 1;
    const int64_t nCap = nInputCap > 0 ? nInputCap : 2 * nFloor + nFee;
    if (nCap < nTarget)
    {
        strErrorOut = strprintf("the input cap %s is below the %s a vote note needs",
                                FormatMoney(nCap).c_str(), FormatMoney(nTarget).c_str());
        return false;
    }

    std::set<CScript> setPublic;
    GetPublicIdentityScripts(*this, setPublic);

    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::map<CScript, std::vector<const COutput*> > mapByOwner;
    for (size_t i = 0; i < vCoins.size(); ++i)
    {
        if (!vCoins[i].fSpendable || vCoins[i].nDepth <= 0)
            continue;
        CScript scriptOwner;
        if (!PoolMigrationOwnerScript(vCoins[i].tx->vout[vCoins[i].i].scriptPubKey, scriptOwner))
            continue;
        mapByOwner[scriptOwner].push_back(&vCoins[i]);
    }

    CScript scriptChosen;
    std::vector<const COutput*> vSelected;
    int64_t nSelected = 0;
    if (!strFromAddress.empty())
    {
        CBitcoinAddress fromAddress(strFromAddress);
        if (!fromAddress.IsValid())
        {
            strErrorOut = "invalid transparent address to provision from";
            return false;
        }
        scriptChosen.SetDestination(fromAddress.Get());
        if (setPublic.count(scriptChosen))
            strWarningOut = "the source address is already public as a voter, staker or "
                            "collateralnode; the vote note is linked to it";
        std::map<CScript, std::vector<const COutput*> >::const_iterator it =
            mapByOwner.find(scriptChosen);
        if (it == mapByOwner.end() ||
            !SelectMinimalVoteProvisionCoins(it->second, nTarget, vSelected, nSelected))
        {
            strErrorOut = "that address cannot fund a vote note";
            return false;
        }
        if (nSelected > nCap)
        {
            strErrorOut = strprintf("the smallest funding set of that address is %s, above the "
                                    "%s cap; pass an amount", FormatMoney(nSelected).c_str(),
                                    FormatMoney(nCap).c_str());
            return false;
        }
    }
    else
    {
        // The address whose minimal funding set is smallest, among the private ones.
        for (std::map<CScript, std::vector<const COutput*> >::const_iterator it = mapByOwner.begin();
             it != mapByOwner.end(); ++it)
        {
            if (setPublic.count(it->first))
                continue;
            std::vector<const COutput*> vTry;
            int64_t nTry = 0;
            if (!SelectMinimalVoteProvisionCoins(it->second, nTarget, vTry, nTry) || nTry > nCap)
                continue;
            if (vSelected.empty() || nTry < nSelected)
            {
                scriptChosen = it->first;
                vSelected = vTry;
                nSelected = nTry;
            }
        }
        if (vSelected.empty())
        {
            strErrorOut = strprintf("no single private transparent address can fund a %s vote "
                                    "note within the %s cap", FormatMoney(nVoteNote).c_str(),
                                    FormatMoney(nCap).c_str());
            return false;
        }
    }

    const int64_t nShielded = nSelected - nFee;
    PrivacyVNextDigest seedDigest;
    std::memcpy(seedDigest.data(), &vchPrivacyVNextSeed[0], 32);
    const CDigestWipe seedDigestWipe(seedDigest);
    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    const uint8_t nNetwork = PrivacyVNextNetworkIdForWallet();

    CTransaction txNew;
    txNew.nVersion = SHIELDED_TX_VERSION_DSP;
    for (size_t i = 0; i < vSelected.size(); ++i)
        txNew.vin.push_back(CTxIn(vSelected[i]->tx->GetHash(), vSelected[i]->i));
    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(txNew, transparentBinding);

    PrivacyVNextDerivedKeys keys;
    const uint32_t nChangeIndex = PrivacyVNextChangeIndexFor(
        genesis, nNetwork, transparentBinding, std::vector<PrivacyVNextDigest>());
    if (!DerivePrivacyVNextChangeKeys(seedDigest, genesis, nNetwork, nChangeIndex,
                                      keys, strErrorOut))
        return false;

    std::vector<PrivacyVNextNewOutput> vOutputs(2);
    for (size_t i = 0; i < vOutputs.size(); ++i)
    {
        vOutputs[i].recipient.nNetwork = nNetwork;
        vOutputs[i].recipient.nAddressType = 0;
        vOutputs[i].recipient.spendPublic = keys.spendPublic;
        vOutputs[i].recipient.viewPublic = keys.viewPublic;
    }
    vOutputs[0].nAmount = (uint64_t)nVoteNote;
    vOutputs[1].nAmount = (uint64_t)(nShielded - nVoteNote);

    PrivacyVNextDigest finalizedRoot;
    std::memcpy(finalizedRoot.data(), &vchRoot[0], 32);
    std::vector<unsigned char> vchPayload;
    if (!BuildPrivacyVNextShieldPayload(nNetwork, iv5::WALLET_DEFAULT_DISCLOSURE_MASK, genesis,
                                        keys.outgoingViewSecret, finalizedRoot, nTreeSize,
                                        transparentBinding, (uint64_t)nSelected, (uint64_t)nFee,
                                        vOutputs, vchPayload, strErrorOut, &vchParameterDigest))
        return false;
    txNew.privacyVNext.vchPayload = vchPayload;
    txNew.nTime = GetAdjustedTime();
    if (!PrivacyVNextBindingHolds(txNew, transparentBinding, strErrorOut))
        return false;

    int nIn = 0;
    for (size_t i = 0; i < vSelected.size(); ++i)
    {
        if (!SignSignature(*this, vSelected[i]->tx->vout[vSelected[i]->i].scriptPubKey,
                           txNew, nIn++))
        {
            strErrorOut = "failed to sign a transparent input of the provisioning shield";
            return false;
        }
    }
    std::string strReason;
    if (!IsStandardTx(txNew, strReason))
    {
        strErrorOut = "the built provisioning shield is nonstandard: " + strReason;
        return false;
    }

    *static_cast<CTransaction*>(&wtxNew) = txNew;
    wtxNew.BindWallet(this);
    wtxNew.fTimeReceivedIsTxTime = true;
    nVoteNoteOut = nVoteNote;

    // Ordinary relay: never the zero-fee migration path or its forced resend.
    if (fCommit && !CommitVoteProvisionShield(wtxNew, nVoteNote, strErrorOut))
        return false;
    return true;
}

bool CWallet::MaybeProvisionVoteNote(bool fIgnoreSpacing, std::string& strStatusOut)
{
    strStatusOut.clear();
    LOCK2(cs_main, cs_wallet);
    CVoteProvisionState state = GetVoteProvisionState();
    if (!state.fConsent)
    {
        strStatusOut = "no consent";
        return false;
    }
    if (state.nStatus == VOTE_PROVISION_DISABLED)
    {
        strStatusOut = "disabled after repeated failures";
        return false;
    }
    const int nNextHeight = nBestHeight + 1;
    if (!IsIV5NoteVoteActiveAtHeight(nNextHeight))
    {
        strStatusOut = "note votes are not active";
        return false;
    }
    if (IsLocked() || fWalletUnlockStakingOnly || !IsPrivacyVNextSeedUnlocked())
    {
        strStatusOut = "waiting for a full wallet unlock";
        return false;
    }
    const int nEpoch = GetEpochForHeight(nNextHeight);
    if (GetOwnNoteVoteEpoch() == nEpoch)
    {
        strStatusOut = "this wallet voted in the current epoch";
        return false;
    }

    auto persist = [&]() {
        {
            LOCK(cs_shielded);
            voteProvision = state;
        }
        CWalletDB(strWalletFile).WriteVoteProvisionState(state);
    };
    auto fail = [&](const std::string& strReason) -> bool {
        state.nFailures++;
        state.nLastAttemptEpoch = nEpoch;
        if (state.nFailures >= VOTE_PROVISION_MAX_FAILURES)
        {
            state.nStatus = VOTE_PROVISION_DISABLED;
            strMiscWarning = _("Finality vote-note provisioning disabled after repeated failures");
        }
        persist();
        strStatusOut = strReason;
        printf("MaybeProvisionVoteNote: %s (failures %d)\n", strReason.c_str(), state.nFailures);
        return false;
    };

    const int64_t nFloor = GetFinalityMinVoteWeight(nNextHeight);
    int nEligible = 0;
    int nDelay = 0;
    const int nOwned = CountOwnedDesignatedVoteNotes(nFloor, nBestHeight, nEligible, nDelay);

    if (state.nStatus == VOTE_PROVISION_IN_PROGRESS && state.txidInProgress != 0)
    {
        std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(state.txidInProgress);
        const bool fConfirmed = it != mapWallet.end() && it->second.GetDepthInMainChain() > 0;
        const bool fPending = mempool.exists(state.txidInProgress);
        if (fConfirmed && nOwned > 0)
        {
            state.nStatus = VOTE_PROVISION_IDLE;
            state.txidInProgress = 0;
            state.nInProgressSinceEpoch = -1;
            state.nFailures = 0;
            persist();
        }
        else if (!fConfirmed && !fPending &&
                 nEpoch >= state.nInProgressSinceEpoch + VOTE_PROVISION_EPOCH_SPACING)
        {
            state.nStatus = VOTE_PROVISION_IDLE;
            state.txidInProgress = 0;
            state.nInProgressSinceEpoch = -1;
            return fail("the provisioning shield left the pool unconfirmed");
        }
        else
        {
            strStatusOut = "a provisioning shield is in flight";
            return false;
        }
    }
    if (nOwned > 0)
    {
        strStatusOut = "a designated vote note is already held";
        return false;
    }
    if (!fIgnoreSpacing && state.nLastAttemptEpoch >= 0 &&
        nEpoch < state.nLastAttemptEpoch + VOTE_PROVISION_EPOCH_SPACING)
    {
        strStatusOut = "waiting for the next attempt window";
        return false;
    }

    CWalletTx wtx;
    int64_t nVoteNote = 0;
    std::string strWarning;
    std::string strError;
    if (!BuildVoteProvisionShield(state.strFromAddress, state.nAmount, false, wtx, nVoteNote,
                                  strWarning, strError))
        return fail(strError);

    const uint256 txid = wtx.GetHash();
    state.nLastAttemptEpoch = nEpoch;
    persist();
    if (!CommitVoteProvisionShield(wtx, nVoteNote, strError))
    {
        state = GetVoteProvisionState();
        return fail(strError);
    }
    strStatusOut = strprintf("provisioning shield %s broadcast for a %s vote note%s%s",
                             txid.ToString().substr(0, 16).c_str(),
                             FormatMoney(nVoteNote).c_str(),
                             strWarning.empty() ? "" : "; warning: ", strWarning.c_str());
    printf("MaybeProvisionVoteNote: %s\n", strStatusOut.c_str());
    return true;
}

bool CWallet::CommitVoteProvisionShield(CWalletTx& wtx, int64_t nVoteNote, std::string& strErrorOut)
{
    strErrorOut.clear();
    LOCK2(cs_main, cs_wallet);
    const uint256 txid = wtx.GetHash();
    const int nEpoch = GetEpochForHeight(nBestHeight + 1);
    // Records are durable before the broadcast; a one-off shield grants no standing consent.
    const CVoteProvisionState prior = GetVoteProvisionState();
    CVoteProvisionState state = prior;
    const bool fTracked = MarkVoteProvisionInProgress(state, txid, nEpoch);
    {
        LOCK(cs_shielded);
        if (fTracked)
            voteProvision = state;
        mapVoteProvisionShields[txid] = nVoteNote;
    }
    CWalletDB walletdb(strWalletFile);
    if ((fTracked && !walletdb.WriteVoteProvisionState(state)) ||
        !walletdb.WriteVoteProvisionShield(txid, nVoteNote))
    {
        strErrorOut = "the provisioning record could not be written to the wallet";
        return false;
    }
    RecordSelfShieldVoteDelay(txid);
    CReserveKey reservekey(this);
    if (!CommitTransaction(wtx, reservekey))
    {
        if (fTracked)
        {
            {
                LOCK(cs_shielded);
                voteProvision = prior;
            }
            CWalletDB(strWalletFile).WriteVoteProvisionState(prior);
        }
        strErrorOut = "the provisioning shield could not be committed";
        return false;
    }
    return true;
}

void ThreadVoteProvisioner(void* parg)
{
    (void)parg;
    RenameThread("innova-voteprov");
    // A random phase and period, so attempts line up with nothing this node emits.
    while (!fShutdown)
    {
        const int nSleep = 120 + GetRandInt(481);
        for (int i = 0; i < nSleep && !fShutdown; ++i)
            MilliSleep(1000);
        if (fShutdown)
            break;
        if (!pwalletMain || IsInitialBlockDownload())
            continue;
        int nNextHeight = 0;
        {
            LOCK(cs_main);
            nNextHeight = nBestHeight + 1;
        }
        // Clear of the vote window, where this node's own votes are emitted.
        const int nEpoch = GetEpochForHeight(nNextHeight);
        const int nOffset = nNextHeight - GetEpochBoundaryHeight(nEpoch, nNextHeight);
        if (nOffset < FINALITY_NOTE_VOTE_INCLUSION_WINDOW + 30)
            continue;
        std::string strStatus;
        pwalletMain->MaybeProvisionVoteNote(false, strStatus);
    }
}

bool CWallet::CreatePrivacyVNextUnshield(
    const std::string& strToAddress,
    int64_t nAmount,
    bool fCommit,
    CWalletTx& wtxNew,
    int64_t& nFeeOut,
    size_t& nNotesUsedOut,
    std::string& strErrorOut)
{
    wtxNew.SetNull();
    nFeeOut = 0;
    nNotesUsedOut = 0;
    strErrorOut.clear();

    if (!PRIVACY_VNEXT_UNSHIELD_ENABLED)
    {
        strErrorOut = "unshield is not enabled in this build";
        return false;
    }

    // Keyed on the height the transaction would occupy, not the tip: one built at
    // the last pre-fork height would still be relayed and mined after it.
    const int nCandidateHeight = nBestHeight == std::numeric_limits<int>::max()
                                     ? nBestHeight : nBestHeight + 1;
    if (IsIV5FeeNoteActiveAtHeight(nCandidateHeight))
    {
        strErrorOut = strprintf("IV5 unshield is retired at height %d",
                                FORK_HEIGHT_IV5_FEE_NOTE);
        return false;
    }

    if (nAmount <= 0)
    {
        strErrorOut = "amount must be positive";
        return false;
    }

    CBitcoinAddress toAddress(strToAddress);
    if (!toAddress.IsValid())
    {
        strErrorOut = "invalid transparent address to unshield to";
        return false;
    }

    // The recipient output exists before the payload does: it is what the payload
    // commits to, the proofs bind to that commitment, and the change index is drawn
    // from the same binding.
    CTransaction txNew;
    txNew.nVersion = SHIELDED_TX_VERSION_DSP;
    CScript scriptTo;
    scriptTo.SetDestination(toAddress.Get());
    txNew.vout.push_back(CTxOut(nAmount, scriptTo));
    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(txNew, transparentBinding);

    std::vector<CPrivacyVNextWalletNote> vNotes;
    int64_t nSelected = 0;
    int64_t nFee = 0;
    PrivacyVNextDigest genesis;
    PrivacyVNextDerivedKeys changeKeys;
    uint8_t nNetwork = 0;
    // Held from selection through commit, so no concurrent build proves over these notes.
    CPrivacyVNextSpendClaim claim(this);
    if (!PreparePrivacyVNextSpend(this, nAmount, transparentBinding, nFee, vNotes,
                                  nSelected, genesis, changeKeys, nNetwork,
                                  strErrorOut, &claim))
        return false;

    // Only the change stays in the pool. The arity is still two so the payload
    // does not announce whether an unshield left change behind.
    const int64_t nChange = nSelected - nAmount - nFee;
    std::vector<PrivacyVNextNewOutput> vOutputs(2);
    for (size_t i = 0; i < vOutputs.size(); ++i)
    {
        vOutputs[i].recipient.nNetwork = nNetwork;
        vOutputs[i].recipient.nAddressType = 0;
        vOutputs[i].recipient.spendPublic = changeKeys.spendPublic;
        vOutputs[i].recipient.viewPublic = changeKeys.viewPublic;
    }
    SplitPrivacyVNextValue(nChange, vOutputs[0].nAmount, vOutputs[1].nAmount);

    std::vector<unsigned char> vchPayload;
    if (!BuildPrivacyVNextSpend(vNotes, vOutputs, genesis,
                                changeKeys.outgoingViewSecret, transparentBinding,
                                nNetwork, iv5::WALLET_DEFAULT_DISCLOSURE_MASK,
                                nFee, nAmount, vchPayload, strErrorOut))
        return false;

    txNew.privacyVNext.vchPayload = vchPayload;
    txNew.nTime = GetAdjustedTime();

    if (!PrivacyVNextBindingHolds(txNew, transparentBinding, strErrorOut))
        return false;

    std::string strReason;
    if (!IsStandardTx(txNew, strReason))
    {
        strErrorOut = "the built unshield is nonstandard: " + strReason;
        return false;
    }

    *static_cast<CTransaction*>(&wtxNew) = txNew;
    wtxNew.BindWallet(this);
    wtxNew.fTimeReceivedIsTxTime = true;
    nFeeOut = nFee;
    nNotesUsedOut = vNotes.size();

    if (fCommit)
    {
        CReserveKey reservekey(this);
        if (!CommitTransaction(wtxNew, reservekey))
        {
            strErrorOut = "the unshield was built but could not be committed";
            return false;
        }
    }
    return true;
}

// Number of derivation indices a scan must cover, taken from the seed record's
// issuance counter. Self-pay indices are appended separately by
// BuildPrivacyVNextScanKeys and ExtendPrivacyVNextScanKeysForPayload.
uint32_t CWallet::GetPrivacyVNextScanIndexCount() const
{
    LOCK(cs_shielded);
    // Single source of truth: the seed record's issuance counter.
    uint32_t nCount = privacyVNextSeedRecord.nNextAddressIndex;
    if (nCount < 1)
        nCount = 1;
    if (nCount > PRIVACY_VNEXT_MAX_SCAN_KEYS)
        nCount = PRIVACY_VNEXT_MAX_SCAN_KEYS;
    return nCount;
}

uint32_t PrivacyVNextChangeIndexFor(
    const PrivacyVNextDigest& genesis,
    uint8_t nNetwork,
    const PrivacyVNextDigest& transparentBinding,
    const std::vector<PrivacyVNextDigest>& vKeyImages)
{
    static const char* pszDomain = "Innova/IV5/ChangeIndex/v1";
    std::vector<PrivacyVNextDigest> vSorted(vKeyImages);
    std::sort(vSorted.begin(), vSorted.end());

    CHashWriter ss(SER_GETHASH, PROTOCOL_VERSION);
    ss.write(pszDomain, strlen(pszDomain));
    ss.write((const char*)genesis.data(), genesis.size());
    ss << (unsigned char)nNetwork;
    ss.write((const char*)transparentBinding.data(), transparentBinding.size());
    ss << (unsigned int)vSorted.size();
    for (size_t i = 0; i < vSorted.size(); ++i)
        ss.write((const char*)vSorted[i].data(), vSorted[i].size());

    const uint256 hash = ss.GetHash();
    const unsigned char* p = hash.begin();
    const uint32_t nDraw = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    // The top bit is set rather than drawn, so every index this returns sits in the
    // self-pay range whatever the draw was.
    return PRIVACY_VNEXT_INTERNAL_CHANGE_BASE | (nDraw & 0x7fffffffU);
}

bool DerivePrivacyVNextChangeKeys(const PrivacyVNextDigest& seed,
                                  const PrivacyVNextDigest& genesis,
                                  uint8_t nNetwork,
                                  uint32_t nChangeIndex,
                                  PrivacyVNextDerivedKeys& keysOut,
                                  std::string& strErrorOut)
{
    // The whole protection is that self-pay never lands on an index the allocator can
    // issue. Enforced where the key is made, so no caller can compute the index some
    // other way and pay change to a handed-out address.
    if (nChangeIndex < PRIVACY_VNEXT_INTERNAL_CHANGE_BASE)
    {
        strErrorOut = "an IV5 self-pay index must sit outside the issuable range";
        return false;
    }
    return DerivePrivacyVNextKeys(seed, genesis, nChangeIndex, nNetwork,
                                  0, keysOut, strErrorOut);
}

// Key images one payload spends, read without opening any output. Uses the full
// scan's decoder, so both refuse the same payloads.
static bool ReadPrivacyVNextPayloadKeyImages(
    const CTransaction& tx,
    uint8_t nNetwork,
    std::vector<PrivacyVNextDigest>& vKeyImagesOut,
    std::string& strErrorOut)
{
    vKeyImagesOut.clear();
    std::vector<PrivacyVNextScanMatch> vIgnored;
    uint8_t nOutputCount = 0;
    // One unowned key: the ABI requires a non-empty list and nothing here opens.
    const std::vector<PrivacyVNextScanKey> vNoKeys(1);
    return ScanPrivacyVNextPayload(PRIVACY_VNEXT_SCAN_VIEW_ONLY, nNetwork, 0,
                                   (uint32_t)tx.nVersion,
                                   tx.privacyVNext.vchPayload, vNoKeys, vIgnored,
                                   vKeyImagesOut, nOutputCount, strErrorOut);
}

bool CWallet::ExtendPrivacyVNextScanKeysForPayload(
    const PrivacyVNextDigest& seed,
    const PrivacyVNextDigest& genesis,
    uint8_t nNetwork,
    const CTransaction& tx,
    size_t nBaseKeys,
    std::vector<PrivacyVNextScanKey>& vKeys,
    std::string& strErrorOut) const
{
    strErrorOut.clear();
    if (vKeys.size() < nBaseKeys)
    {
        strErrorOut = "the IV5 scan key list is shorter than its own base";
        return false;
    }
    vKeys.resize(nBaseKeys);
    // Before anything is read: a list already at the ABI bound cannot take the key,
    // and dropping it quietly would hide this wallet's own change.
    if (vKeys.size() + 1 > (size_t)PRIVACY_VNEXT_MAX_SCAN_KEYS)
    {
        strErrorOut = strprintf(
            "an IV5 scan of %u keys cannot also carry the rotated self-pay key; "
            "move value to a wallet issued under the current bound of %u",
            (unsigned)vKeys.size(), PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES);
        return false;
    }

    std::vector<PrivacyVNextDigest> vKeyImages;
    if (!ReadPrivacyVNextPayloadKeyImages(tx, nNetwork, vKeyImages, strErrorOut))
        return false;

    PrivacyVNextDigest transparentBinding;
    PrivacyVNextBindingOf(tx, transparentBinding);
    const uint32_t nChangeIndex = PrivacyVNextChangeIndexFor(
        genesis, nNetwork, transparentBinding, vKeyImages);

    PrivacyVNextDerivedKeys changeKeys;
    if (!DerivePrivacyVNextChangeKeys(seed, genesis, nNetwork, nChangeIndex,
                                      changeKeys, strErrorOut))
        return false;

    PrivacyVNextScanKey key;
    key.scanSecret = changeKeys.viewSecret;
    key.spendMaterial = changeKeys.spendSecret;
    vKeys.push_back(key);
    return true;
}

// Raise the issued count to cover an index a scan found value at. Best effort: the
// note is already credited. Self-pay keys are ignored.
void CWallet::RaisePrivacyVNextScanIndexForMatch(uint16_t nKeyIndex,
                                                size_t nAddressKeys)
{
    LOCK(cs_shielded);
    if (privacyVNextSeedRecord.nGeneration == 0)
        return;
    const uint32_t nFound = (uint32_t)nKeyIndex;
    // Only address indices raise the issued count; self-pay keys derive outside the
    // issuable range.
    if (nFound >= nAddressKeys)
        return;
    if (nFound >= PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES)
        return;
    if (nFound < privacyVNextSeedRecord.nNextAddressIndex)
        return;

    const uint32_t nRaised = nFound + 1;
    CWalletDB walletdb(strWalletFile);
    if (!walletdb.RaisePrivacyVNextSeedIndex(privacyVNextSeedRecord, nRaised))
    {
        printf("IV5 wallet: found a note at index %u but could not raise the issued "
               "count to %u; the next scan will use the old window\n",
               nFound, nRaised);
        return;
    }
    privacyVNextSeedRecord.nNextAddressIndex = nRaised;
    printf("IV5 wallet: note found at index %u; issued count raised to %u\n",
           nFound, nRaised);
}

bool CWallet::BuildPrivacyVNextScanKeys(const PrivacyVNextDigest& seed,
                                        const PrivacyVNextDigest& genesis,
                                        uint8_t nNetwork,
                                        std::vector<PrivacyVNextScanKey>& vKeysOut,
                                        std::string& strErrorOut) const
{
    vKeysOut.clear();
    strErrorOut.clear();

    const uint32_t nIssued = GetPrivacyVNextScanIndexCount();
    // Reachable only for a wallet that issued into the whole scan budget under an
    // older bound. Refusing loudly leaves a gap the operator can act on; dropping an
    // index quietly would hide received value.
    if ((size_t)nIssued + 2 > PRIVACY_VNEXT_MAX_SCAN_KEYS)  // issued, both self-pay slots
    {
        strErrorOut = strprintf(
            "IV5 wallet holds %u issued indices, more than a scan can carry alongside "
            "both self-pay keys; move value to a wallet issued under the current "
            "bound of %u", nIssued, PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES);
        return false;
    }

    // Lookahead above the issued indices so a restored wallet finds notes at indices
    // the original issued; a hit raises the issued count and slides the window.
    uint32_t nDerive = nIssued;
    if (nDerive < PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES)
    {
        const uint32_t nRoom = PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES - nDerive;
        nDerive += (nRoom < PRIVACY_VNEXT_SCAN_LOOKAHEAD ? nRoom
                                                         : PRIVACY_VNEXT_SCAN_LOOKAHEAD);
    }

    vKeysOut.resize((size_t)nDerive + 1);
    for (uint32_t i = 0; i < nDerive; ++i)
    {
        PrivacyVNextDerivedKeys keys;
        std::string strKeyError;
        if (!DerivePrivacyVNextKeys(seed, genesis, i, nNetwork, 0, keys,
                                    strKeyError))
        {
            vKeysOut.clear();
            strErrorOut = "IV5 wallet key derivation failed: " + strKeyError;
            return false;
        }
        vKeysOut[i].scanSecret = keys.viewSecret;
        vKeysOut[i].spendMaterial = keys.spendSecret;
    }

    // The pre-rotation index. Nothing pays change here any more, but a wallet that did
    // must keep opening those notes: they are spendable value and unshield is retired,
    // so a scan that stopped deriving this key would strand it.
    PrivacyVNextDerivedKeys changeKeys;
    std::string strChangeError;
    if (!DerivePrivacyVNextChangeKeys(seed, genesis, nNetwork,
                                      PRIVACY_VNEXT_INTERNAL_CHANGE_INDEX,
                                      changeKeys, strChangeError))
    {
        vKeysOut.clear();
        strErrorOut = "IV5 change key derivation failed: " + strChangeError;
        return false;
    }
    vKeysOut[nDerive].scanSecret = changeKeys.viewSecret;
    vKeysOut[nDerive].spendMaterial = changeKeys.spendSecret;
    return true;
}

// A block whose payloads were not scanned is a block whose notes this wallet does not
// know it owns. Unshield is retired, so an undetected note is value with no recovery
// path other than reprocessing the block: keep the lowest such height durably.
bool CWallet::MarkPrivacyVNextScanGap(int nHeight)
{
    if (nHeight < 0)
        return false;
    LOCK(cs_shielded);
    // A seedless wallet owns no IV5 note, so it records no scan gap (one it could
    // never close).
    if (privacyVNextSeedRecord.nGeneration == 0 &&
        vchPrivacyVNextSeed.size() != 32)
        return true;
    // The walk reads blocks without cs_main and may never reach this height; hold the
    // gap here and let the walk's final clear retire what it covered.
    if (nPrivacyVNextScanGapWalkDepth > 0 &&
        (nPrivacyVNextScanGapWalkMark < 0 || nHeight < nPrivacyVNextScanGapWalkMark))
        nPrivacyVNextScanGapWalkMark = nHeight;
    if (nPrivacyVNextScanGapHeight >= 0 && nPrivacyVNextScanGapHeight <= nHeight)
        return fPrivacyVNextScanGapPersisted;
    nPrivacyVNextScanGapHeight = nHeight;
    // Whether the mark survives the process is the whole of its value: a caller that
    // keeps running on a degraded scan is safe only while a restart will still be
    // told to reprocess the block.
    bool fWritten = true;
    if (fFileBacked)
    {
        try
        {
            fWritten = CWalletDB(strWalletFile, "r+")
                           .WritePrivacyVNextScanGap(nHeight);
        }
        catch (const std::exception& e)
        {
            printf("CWallet: IV5 scan gap at height %d could not be persisted: %s\n",
                   nHeight, e.what());
            fWritten = false;
        }
    }
    fPrivacyVNextScanGapPersisted = fWritten;
    printf("CWallet: IV5 scan gap recorded at height %d%s; run z_rescaniv5 to "
           "reprocess from there\n", nHeight,
           fWritten ? "" : " (NOT PERSISTED)");
    return fWritten;
}

int CWallet::GetPrivacyVNextScanGapHeight() const
{
    LOCK(cs_shielded);
    return nPrivacyVNextScanGapHeight;
}

bool CWallet::PrivacyVNextScanGapIsPersisted() const
{
    LOCK(cs_shielded);
    return fPrivacyVNextScanGapPersisted;
}

// A recorded gap means payloads this wallet never trial-decrypted, so its note set is
// incomplete: it may hold a note it cannot see, and it certainly cannot tell which of
// its notes a payload in the unscanned span already spent.
bool CWallet::PrivacyVNextScanGapBlocksSpend(std::string& strErrorOut) const
{
    LOCK(cs_shielded);
    const int nGap = nPrivacyVNextScanGapHeight;
    if (nGap < 0)
        return false;
    // An unlock queues the close itself, so telling the user to rescan while it is
    // already running sends them to do by hand what finishes on its own.
    if (nPrivacyVNextScanGapCloseState == PRIVACY_VNEXT_GAP_CLOSE_REQUESTED ||
        nPrivacyVNextScanGapCloseState == PRIVACY_VNEXT_GAP_CLOSE_RUNNING)
        strErrorOut = strprintf(
            "the wallet is catching up on blocks from height %d that it could not scan "
            "while locked; spending resumes when that finishes", nGap);
    else if (nPrivacyVNextScanGapCloseState == PRIVACY_VNEXT_GAP_CLOSE_FAILED)
        strErrorOut = strprintf(
            "an IV5 scan gap is recorded at height %d and the automatic catch-up failed; "
            "run z_rescaniv5", nGap);
    else if (vchPrivacyVNextSeed.size() != 32)
        strErrorOut = strprintf(
            "an IV5 scan gap is recorded at height %d; unlock the wallet so it can "
            "catch up", nGap);
    else
        strErrorOut = strprintf(
            "an IV5 scan gap is recorded at height %d; run z_rescaniv5", nGap);
    return true;
}

// Only a rescan that actually covered the gap may clear it, and only as far as it went.
void CWallet::ClearPrivacyVNextScanGap(int nScannedFromHeight)
{
    LOCK(cs_shielded);
    if (nPrivacyVNextScanGapHeight < 0 ||
        nScannedFromHeight > nPrivacyVNextScanGapHeight)
        return;
    // A block connected while the walk read recorded its own gap, for a block the walk
    // never read. Retiring that one leaves a wallet believing it scanned a block it did
    // not, which is the failure this whole path exists to prevent.
    const int nCarried = (nPrivacyVNextScanGapWalkDepth > 0)
                             ? nPrivacyVNextScanGapWalkMark
                             : -1;
    nPrivacyVNextScanGapHeight = nCarried;
    bool fWritten = true;
    if (fFileBacked)
    {
        try
        {
            fWritten = CWalletDB(strWalletFile, "r+")
                           .WritePrivacyVNextScanGap(nCarried);
        }
        catch (const std::exception& e)
        {
            printf("CWallet: IV5 scan gap height %d could not be persisted: %s\n",
                   nCarried, e.what());
            fWritten = false;
        }
    }
    // A clear that did not reach the file only costs a redundant rescan on the next
    // start; a carried gap that did not reach the file dies with the process, so it
    // keeps the same fail-closed marking a fresh gap gets.
    fPrivacyVNextScanGapPersisted = (nCarried < 0) ? true : fWritten;
    if (nCarried >= 0)
        printf("CWallet: IV5 scan gap at height %d was recorded while the rescan ran "
               "and stands%s\n", nCarried, fWritten ? "" : " (NOT PERSISTED)");
}

// The walk window. Marks landing inside it name blocks the walk did not cover.
CWallet::CPrivacyVNextScanGapWalk::CPrivacyVNextScanGapWalk(CWallet& walletIn)
    : wallet(walletIn)
{
    LOCK(wallet.cs_shielded);
    if (wallet.nPrivacyVNextScanGapWalkDepth++ == 0)
        wallet.nPrivacyVNextScanGapWalkMark = -1;
}

CWallet::CPrivacyVNextScanGapWalk::~CPrivacyVNextScanGapWalk()
{
    LOCK(wallet.cs_shielded);
    if (--wallet.nPrivacyVNextScanGapWalkDepth <= 0)
    {
        wallet.nPrivacyVNextScanGapWalkDepth = 0;
        wallet.nPrivacyVNextScanGapWalkMark = -1;
        wallet.nPrivacyVNextScanGapWalkHeight = -1;
    }
}

bool CWallet::PrivacyVNextScanGapWalkIsActive() const
{
    LOCK(cs_shielded);
    return nPrivacyVNextScanGapWalkDepth > 0;
}

int CWallet::GetPrivacyVNextScanGapWalkMark() const
{
    LOCK(cs_shielded);
    return nPrivacyVNextScanGapWalkMark;
}

int CWallet::GetPrivacyVNextScanGapWalkHeight() const
{
    LOCK(cs_shielded);
    return nPrivacyVNextScanGapWalkHeight;
}

uint64_t CWallet::GetPrivacyVNextDisconnectCount() const
{
    LOCK(cs_shielded);
    return nPrivacyVNextDisconnectCount;
}

bool CWallet::ScanPrivacyVNextPayloadCached(uint8_t nNetwork, const CTransaction& tx,
                                            const std::vector<PrivacyVNextScanKey>& vKeys,
                                            std::vector<PrivacyVNextScanMatch>& vMatches,
                                            std::vector<PrivacyVNextDigest>& vKeyImages,
                                            uint8_t& nOutputCount, std::string& strError)
{
    CHashWriter hasher(SER_GETHASH, 0);
    hasher << tx.GetHash() << tx.nVersion << nNetwork << (uint64_t)vKeys.size();
    for (const PrivacyVNextScanKey& key : vKeys)
    {
        hasher.write((const char*)key.scanSecret.data(), key.scanSecret.size());
        hasher.write((const char*)key.spendMaterial.data(), key.spendMaterial.size());
    }
    const uint256 hashKey = hasher.GetHash();
    {
        LOCK(cs_privacyVNextScanCache);
        std::map<uint256, CPrivacyVNextScanResult>::const_iterator it =
            mapPrivacyVNextScanCache.find(hashKey);
        if (it != mapPrivacyVNextScanCache.end())
        {
            vMatches.clear();
            vKeyImages = it->second.vKeyImages;
            nOutputCount = it->second.nOutputCount;
            strError.clear();
            return true;
        }
    }
    if (!ScanPrivacyVNextPayload(PRIVACY_VNEXT_SCAN_FULL, nNetwork, 0, (uint32_t)tx.nVersion,
                                 tx.privacyVNext.vchPayload, vKeys, vMatches, vKeyImages,
                                 nOutputCount, strError))
        return false;
    // Only payloads that open nothing are kept, so the cache holds no spend material.
    if (!vMatches.empty())
        return true;
    static const size_t MAX_SCAN_CACHE = 4096;
    LOCK(cs_privacyVNextScanCache);
    if (mapPrivacyVNextScanCache.count(hashKey))
        return true;
    CPrivacyVNextScanResult& entry = mapPrivacyVNextScanCache[hashKey];
    entry.vKeyImages = vKeyImages;
    entry.nOutputCount = nOutputCount;
    vPrivacyVNextScanCacheOrder.push_back(hashKey);
    while (vPrivacyVNextScanCacheOrder.size() > MAX_SCAN_CACHE)
    {
        mapPrivacyVNextScanCache.erase(vPrivacyVNextScanCacheOrder.front());
        vPrivacyVNextScanCacheOrder.pop_front();
    }
    return true;
}

void CWallet::ClearPrivacyVNextScanCache()
{
    LOCK(cs_privacyVNextScanCache);
    mapPrivacyVNextScanCache.clear();
    vPrivacyVNextScanCacheOrder.clear();
}

// The one read of the seed bytes a scan makes. Check and copy happen together under
// cs_wallet, which is what CWallet::Lock() clears them under, so a relock either lands
// before this call -- a clean refusal -- or after it, never through it.
bool CWallet::ReadPrivacyVNextScanSeed(PrivacyVNextDigest& seedOut,
                                       bool& fHasSeedRecordOut) const
{
    seedOut.fill(0);
    LOCK(cs_wallet);
    fHasSeedRecordOut = privacyVNextSeedRecord.nGeneration != 0;
    if (vchPrivacyVNextSeed.size() != seedOut.size())
        return false;
    std::memcpy(seedOut.data(), &vchPrivacyVNextSeed[0], seedOut.size());
    return true;
}

// Assign tree positions to notes still missing one, walking the epochs those notes
// wait on (bounded by `nThroughEpoch`). A note without a position cannot be spent.
bool CWallet::AssignPrivacyVNextLeafIndices(int nThroughEpoch,
                                            std::string& strErrorOut)
{
    strErrorOut.clear();
    if (nThroughEpoch < 0)
        return true;

    PrivacyVNextDigest seedProbe;
    bool fHasSeedRecord = false;
    const bool fSeedUnlocked = ReadPrivacyVNextScanSeed(seedProbe, fHasSeedRecord);

    std::set<int> setEpochs;
    {
        LOCK(cs_shielded);
        for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
        {
            const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
            if (note.fLeafIndexKnown || note.nHeight <= 0)
                continue;
            const int nEpoch = GetEpochForHeight(note.nHeight);
            if (nEpoch >= 0 && nEpoch <= nThroughEpoch)
                setEpochs.insert(nEpoch);
        }
        if (!setEpochs.empty() && !fSeedUnlocked && fHasSeedRecord)
        {
            // Without the seed the epoch walk cannot recognise our own outputs, and
            // nothing else will come back to these epochs.
            const int nGapBefore = nPrivacyVNextScanGapHeight;
            MarkPrivacyVNextScanGap(GetEpochBoundaryHeight(*setEpochs.begin(),
                                                           nBestHeight));
            // The state is already recorded and visible; repeating it once per block
            // for as long as the wallet stays locked says nothing new.
            if (nGapBefore == nPrivacyVNextScanGapHeight)
                return true;
            strErrorOut = "IV5 seed is locked; notes are still without a tree position";
            return false;
        }
    }

    bool fOk = true;
    for (std::set<int>::const_iterator it = setEpochs.begin();
         it != setEpochs.end(); ++it)
    {
        std::string strEpochError;
        if (AssignPrivacyVNextLeafIndicesForEpoch(*it, strEpochError))
            continue;
        // One unreadable epoch must not stop the others: each carries different notes.
        fOk = false;
        if (!strErrorOut.empty())
            strErrorOut += "; ";
        strErrorOut += strEpochError;
    }
    return fOk;
}

// A note reaches the IV5 tree when its epoch finalizes, in the order the epoch
// state fixes: active transactions in sequence, each contributing its outputs.
// Walking that order gives every note of ours its exact position.
uint256 CWallet::PrivacyVNextLeafWalkDigest(const CEpochState& state, uint64_t nBase,
                                            std::set<uint256>& setWantedTx,
                                            std::set<uint256>& setWantedPastZero) const
{
    LOCK(cs_shielded);
    // Only transactions carrying a note still without a position need a trial scan.
    setWantedTx.clear();
    setWantedPastZero.clear();
    CHashWriter hasher(SER_GETHASH, 0);
    hasher << state.hashBoundaryBlock << state.nVNextTreeSize << nBase
           << GetPrivacyVNextScanIndexCount();
    for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i];
        if (note.fLeafIndexKnown || note.nHeight > state.nHeightEnd)
            continue;
        setWantedTx.insert(note.txhash);
        if (note.nOutputIndex != 0)
            setWantedPastZero.insert(note.txhash);
        hasher << note.txhash << note.nOutputIndex
               << (bool)mapPrivacyVNextCNReceipts.count(note.txhash);
    }
    return hasher.GetHash();
}

bool CWallet::AssignPrivacyVNextLeafIndicesForEpoch(int nEpoch,
                                                    std::string& strErrorOut)
{
    strErrorOut.clear();

    CEpochState state;
    if (!g_dagManager.GetEpochState(nEpoch, state))
        return true;
    CEpochState previous;
    uint64_t nBase = 0;
    if (nEpoch > 0)
    {
        if (!g_dagManager.GetEpochState(nEpoch - 1, previous))
            return true;
        nBase = previous.nVNextTreeSize;
    }
    if (state.nVNextTreeSize < nBase)
    {
        strErrorOut = "IV5 epoch state tree size moved backwards";
        return false;
    }

    // Same synchronised read as the block scan, and for the same reason: this runs on
    // the walk's thread, so a relock can land alongside it.
    PrivacyVNextDigest seed;
    bool fHasSeedRecord = false;
    const bool fSeedUnlocked = ReadPrivacyVNextScanSeed(seed, fHasSeedRecord);

    LOCK(cs_shielded);
    std::set<uint256> setWantedTx, setWantedPastZero;
    const uint256 hashWalk =
        PrivacyVNextLeafWalkDigest(state, nBase, setWantedTx, setWantedPastZero);
    if (setWantedTx.empty() || state.vVNextActiveTxIds.empty())
        return true;
    // A walk that assigned nothing is not repeated until the epoch state or the notes change.
    std::map<int, uint256>::const_iterator itWalked = mapPrivacyVNextLeafWalkIdle.find(nEpoch);
    if (itWalked != mapPrivacyVNextLeafWalkIdle.end() && itWalked->second == hashWalk)
        return true;

    if (!fSeedUnlocked)
    {
        strErrorOut = strprintf("IV5 seed is locked; epoch %d leaf positions are "
                                "still unassigned", nEpoch);
        return false;
    }
    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    const uint8_t nNetwork = PrivacyVNextNetworkId();

    std::vector<PrivacyVNextScanKey> vKeys;
    if (!BuildPrivacyVNextScanKeys(seed, genesis, nNetwork, vKeys, strErrorOut))
        return false;
    const size_t nBaseKeys = vKeys.size();

    std::vector<std::pair<size_t, uint64_t> > vAssigned;
    uint64_t nRunning = nBase;
    for (size_t t = 0; t < state.vVNextActiveTxIds.size(); ++t)
    {
        const uint256& hashTx = state.vVNextActiveTxIds[t];
        CTransaction tx;
        uint256 hashBlock;
        if (!::GetTransaction(hashTx, tx, hashBlock))
        {
            strErrorOut = strprintf("IV5 epoch transaction %s is not retrievable",
                                    hashTx.ToString().substr(0, 20).c_str());
            return false;
        }
        if (!tx.IsPrivacyVNext() || !tx.privacyVNext.IsPresent())
            continue;

        // A CN reward pays a capsule-derived owner no scan key opens; it is output 0.
        const bool fReceipt = tx.IsCoinBase() && mapPrivacyVNextCNReceipts.count(hashTx);
        if (!setWantedTx.count(hashTx) || (fReceipt && !setWantedPastZero.count(hashTx)))
        {
            PrivacyVNextStateEffects effects;
            const PrivacyVNextPayloadValidation validation =
                ExtractPrivacyVNextConnectedPayloadEffects((uint32_t)tx.nVersion,
                                                           tx.privacyVNext.vchPayload, effects);
            if (!validation.IsValid())
            {
                strErrorOut = "IV5 epoch payload does not decode: " + validation.strError;
                return false;
            }
            if (setWantedTx.count(hashTx) && !effects.outputLeaves.empty())
                for (size_t n = 0; n < vPrivacyVNextNotes.size(); ++n)
                {
                    const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[n];
                    if (!note.fLeafIndexKnown && note.txhash == hashTx && note.nOutputIndex == 0)
                        vAssigned.push_back(std::make_pair(n, nRunning));
                }
            nRunning += effects.outputLeaves.size();
            continue;
        }

        // Self-pay rotates per payload, so the key list does too. The walk below has
        // to count every output of ours, and one missed here is a note left without a
        // tree position, which is a note that can never be spent.
        if (!ExtendPrivacyVNextScanKeysForPayload(seed, genesis, nNetwork, tx,
                                                  nBaseKeys, vKeys, strErrorOut))
        {
            strErrorOut = "IV5 epoch scan keys: " + strErrorOut;
            return false;
        }

        std::vector<PrivacyVNextScanMatch> vMatches;
        std::vector<PrivacyVNextDigest> vKeyImages;
        uint8_t nOutputCount = 0;
        std::string strScanError;
        if (!ScanPrivacyVNextPayloadCached(nNetwork, tx, vKeys, vMatches, vKeyImages,
                                           nOutputCount, strScanError))
        {
            strErrorOut = "IV5 epoch scan failed: " + strScanError;
            return false;
        }

        for (size_t m = 0; m < vMatches.size(); ++m)
        {
            for (size_t n = 0; n < vPrivacyVNextNotes.size(); ++n)
            {
                CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[n];
                if (note.fLeafIndexKnown || note.txhash != hashTx ||
                    note.nOutputIndex != vMatches[m].nOutputIndex)
                    continue;
                vAssigned.push_back(
                    std::make_pair(n, nRunning + vMatches[m].nOutputIndex));
            }
        }
        if (fReceipt && nOutputCount > 0)
        {
            for (size_t n = 0; n < vPrivacyVNextNotes.size(); ++n)
            {
                const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[n];
                if (note.fLeafIndexKnown || note.txhash != hashTx || note.nOutputIndex != 0)
                    continue;
                bool fQueued = false;
                for (size_t a = 0; !fQueued && a < vAssigned.size(); ++a)
                    fQueued = vAssigned[a].first == n;
                if (!fQueued)
                    vAssigned.push_back(std::make_pair(n, nRunning));
            }
        }
        nRunning += nOutputCount;
    }

    if (nRunning != state.nVNextTreeSize)
    {
        // The walk must land exactly on the size the epoch state records, or the
        // positions it produced are not the ones consensus assigned.
        strErrorOut = strprintf("IV5 epoch %d leaf walk ended at %" PRIu64
                                " but the epoch state records %" PRIu64,
                                nEpoch, nRunning, state.nVNextTreeSize);
        return false;
    }
    if (vAssigned.empty())
    {
        mapPrivacyVNextLeafWalkIdle[nEpoch] = hashWalk;
        printf("IV5 wallet: epoch %d walk placed none of %u waiting note transactions (boundary %s)\n",
               nEpoch, (unsigned int)setWantedTx.size(),
               state.hashBoundaryBlock.ToString().substr(0, 16).c_str());
        return true;
    }

    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.TxnBegin())
        {
            strErrorOut = "could not begin IV5 leaf-index transaction";
            return false;
        }
        for (size_t i = 0; i < vAssigned.size(); ++i)
        {
            CPrivacyVNextWalletNote note = vPrivacyVNextNotes[vAssigned[i].first];
            note.nLeafIndex = vAssigned[i].second;
            note.fLeafIndexKnown = true;
            if (!walletdb.WritePrivacyVNextNote(note.txhash, note.nOutputIndex, note))
            {
                walletdb.TxnAbort();
                strErrorOut = "failed to persist an IV5 note tree position";
                return false;
            }
        }
        if (!walletdb.TxnCommit())
        {
            strErrorOut = "failed to commit the IV5 leaf-index transaction";
            return false;
        }
    }

    for (size_t i = 0; i < vAssigned.size(); ++i)
    {
        vPrivacyVNextNotes[vAssigned[i].first].nLeafIndex = vAssigned[i].second;
        vPrivacyVNextNotes[vAssigned[i].first].fLeafIndexKnown = true;
    }
    return true;
}

// `setDAGSkippedTxs` is required: a DAG-skipped tx never connected, so its key images
// spent nothing and its outputs have no tree position.
// Coinbase, merged, own active txs; null if a merged tx is unreadable.
static const std::vector<CTransaction>* GetAppliedTxs(const CBlock& block, const CBlockIndex* pindex,
                                                      const std::set<uint256>& setDAGSkippedTxs,
                                                      std::vector<CTransaction>& vStorage,
                                                      bool& fFiltered)
{
    fFiltered = false;
    if (!pindex || !IsMergesetActiveAtHeight(pindex->nHeight) || block.vtx.empty())
        return &block.vtx;
    CTxDB txdb("r");
    CMergesetAcceptRecord rec;
    if (!txdb.ReadMergesetAccept(pindex->GetBlockHash(), rec))
        return NULL;
    if (rec.vAccepted.empty())
        return &block.vtx;
    std::vector<CTransaction> vMerged;
    if (!ReadMergesetAcceptedTxs(rec, vMerged))
        return NULL;
    vStorage.clear();
    vStorage.push_back(block.vtx[0]);
    vStorage.insert(vStorage.end(), vMerged.begin(), vMerged.end());
    for (size_t i = 1; i < block.vtx.size(); ++i)
        if (!setDAGSkippedTxs.count(block.vtx[i].GetHash()))
            vStorage.push_back(block.vtx[i]);
    fFiltered = true;
    return &vStorage;
}

bool CWallet::ApplyPrivacyVNextBlock(const CBlock& block,
                                     const std::set<uint256>& setDAGSkippedTxs,
                                     const CBlockIndex* pindex,
                                     std::string& strErrorOut,
                                     bool* pfSeedLockedOut,
                                     uint64_t* pnDisconnectCount)
{
    strErrorOut.clear();
    if (pfSeedLockedOut)
        *pfSeedLockedOut = false;
    if (!pindex)
    {
        strErrorOut = "IV5 wallet scan requires a block index";
        return false;
    }

    // Taken under cs_wallet (the relock lock) before cs_shielded, so a relock lands
    // between blocks and this call refuses cleanly.
    PrivacyVNextDigest seed;
    bool fHasSeedRecord = false;
    const bool fSeedUnlocked = ReadPrivacyVNextScanSeed(seed, fHasSeedRecord);

    LOCK(cs_shielded);
    // Same lock the disconnect bumps the count under, so a block that left the chain
    // after the caller's check is seen here before anything is written.
    if (pnDisconnectCount && *pnDisconnectCount != nPrivacyVNextDisconnectCount)
    {
        *pnDisconnectCount = nPrivacyVNextDisconnectCount;
        strErrorOut = strprintf(
            "IV5 wallet scan: a block was disconnected before block %d was applied",
            pindex->nHeight);
        return false;
    }
    std::vector<CTransaction> vAppliedStorage;
    bool fAppliedFiltered = false;
    const std::vector<CTransaction>* pvApplied =
        GetAppliedTxs(block, pindex, setDAGSkippedTxs, vAppliedStorage, fAppliedFiltered);
    if (!pvApplied)
    {
        strErrorOut = "IV5 wallet scan: a merged tx's carrying block is unreadable";
        return false;
    }
    const std::vector<CTransaction>& vApplied = *pvApplied;
    const std::set<uint256> setNoSkips;
    const std::set<uint256>& setAppliedSkips = fAppliedFiltered ? setNoSkips : setDAGSkippedTxs;
    bool fHasPayload = false;
    for (unsigned int i = 0; !fHasPayload && i < vApplied.size(); ++i)
        fHasPayload = vApplied[i].IsPrivacyVNext() &&
                      vApplied[i].privacyVNext.IsPresent() &&
                      !setAppliedSkips.count(vApplied[i].GetHash());
    if (!fHasPayload)
        return true;

    // Viewing keys need no seed, so they scan before the seed checks below.
    {
        std::string strWatchError;
        if (!ApplyPrivacyVNextWatchBlock(block, setDAGSkippedTxs, pindex, strWatchError))
            printf("IV5 watch-only scan at height %d: %s\n", pindex->nHeight,
                   strWatchError.c_str());
    }

    if (!fSeedUnlocked)
    {
        // A locked wallet cannot trial-decrypt; record the height as a scan gap instead of
        // reporting the block scanned.
        if (fHasSeedRecord)
        {
            MarkPrivacyVNextScanGap(pindex->nHeight);
            if (pfSeedLockedOut)
                *pfSeedLockedOut = true;
            strErrorOut = strprintf(
                "IV5 seed is locked; block %d carries shielded payloads that were not "
                "scanned", pindex->nHeight);
            return false;
        }
        return true;
    }

    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    const uint8_t nNetwork = PrivacyVNextNetworkId();

    // Every index this wallet has issued, plus the legacy self-pay index: a note only
    // opens under the index it was sent to, so a missing index hides received value
    // rather than fails. The rotated self-pay index is appended per payload below.
    std::vector<PrivacyVNextScanKey> vKeys;
    if (!BuildPrivacyVNextScanKeys(seed, genesis, nNetwork, vKeys, strErrorOut))
        return false;
    const size_t nBaseKeys = vKeys.size();

    std::vector<CPrivacyVNextWalletNote> vNewNotes;
    std::vector<size_t> vSpentIndices;
    std::map<uint256, CPrivacyVNextCNCapsule> mapNewCapsules;
    std::map<uint256, CPrivacyVNextCNReceipt> mapNewReceipts;
    for (unsigned int i = 0; i < vApplied.size(); ++i)
    {
        const CTransaction& tx = vApplied[i];
        if (!tx.IsPrivacyVNext() || !tx.privacyVNext.IsPresent())
            continue;
        if (setAppliedSkips.count(tx.GetHash()))
            continue;

        if (!ApplyPrivacyVNextCNPayouts(block, tx, pindex, vKeys, nBaseKeys, mapNewCapsules,
                                        mapNewReceipts, vNewNotes, strErrorOut))
        {
            MarkPrivacyVNextScanGap(pindex->nHeight);
            return false;
        }

        // The index this payload's own self-pay outputs derive at. A payload whose
        // rotated key is missing from the list opens none of them, and change nothing
        // detects is value with no recovery path: unshield is retired.
        if (!ExtendPrivacyVNextScanKeysForPayload(seed, genesis, nNetwork, tx,
                                                  nBaseKeys, vKeys, strErrorOut))
        {
            MarkPrivacyVNextScanGap(pindex->nHeight);
            strErrorOut = "IV5 wallet scan keys: " + strErrorOut;
            return false;
        }

        std::vector<PrivacyVNextScanMatch> vMatches;
        std::vector<PrivacyVNextDigest> vKeyImages;
        uint8_t nOutputCount = 0;
        std::string strScanError;
        if (!ScanPrivacyVNextPayloadCached(nNetwork, tx, vKeys, vMatches, vKeyImages,
                                           nOutputCount, strScanError))
        {
            strErrorOut = "IV5 wallet scan failed: " + strScanError;
            return false;
        }

        const uint256 hashTx = tx.GetHash();
        for (size_t m = 0; m < vMatches.size(); ++m)
        {
            // Two notes sharing a key image are one spendable note: I = Hp(O), so a
            // sender who repeats an output key across transactions can otherwise get
            // a wallet that credits on receipt to count value it can never spend.
            bool fDuplicate = false;
            for (size_t n = 0; !fDuplicate && n < vPrivacyVNextNotes.size(); ++n)
                fDuplicate = (vPrivacyVNextNotes[n].txhash == hashTx &&
                              vPrivacyVNextNotes[n].nOutputIndex ==
                                  vMatches[m].nOutputIndex) ||
                             (vPrivacyVNextNotes[n].vchKeyImage.size() == 32 &&
                              std::memcmp(&vPrivacyVNextNotes[n].vchKeyImage[0],
                                          vMatches[m].keyImage.data(), 32) == 0);
            for (size_t n = 0; !fDuplicate && n < vNewNotes.size(); ++n)
                fDuplicate = (vNewNotes[n].txhash == hashTx &&
                              vNewNotes[n].nOutputIndex ==
                                  vMatches[m].nOutputIndex) ||
                             (vNewNotes[n].vchKeyImage.size() == 32 &&
                              std::memcmp(&vNewNotes[n].vchKeyImage[0],
                                          vMatches[m].keyImage.data(), 32) == 0);
            if (fDuplicate)
            {
                // Consensus admits a repeated output key; both leaves share a key image, so the
                // wallet counts the note once.
                printf("IV5 wallet: skipped duplicate note %s:%u (key image %s)\n",
                       hashTx.ToString().substr(0, 10).c_str(),
                       (unsigned int)vMatches[m].nOutputIndex,
                       HexStr(vMatches[m].keyImage.begin(),
                              vMatches[m].keyImage.begin() + 8).c_str());
                continue;
            }

            // A hit above the issued count raises it so the next scan looks further. Address
            // indices only; self-pay keys are not issued indices.
            RaisePrivacyVNextScanIndexForMatch(vMatches[m].nKeyIndex, nBaseKeys - 1);

            CPrivacyVNextWalletNote note;
            note.txhash = hashTx;
            note.nOutputIndex = vMatches[m].nOutputIndex;
            note.nHeight = pindex->nHeight;
            note.fSpent = false;
            note.nAmount = vMatches[m].nAmount;
            note.nLeafIndex = 0;
            note.fLeafIndexKnown = false;
            note.vchOwner.assign(vMatches[m].leaf.owner.begin(),
                                 vMatches[m].leaf.owner.end());
            note.vchNullifierBase.assign(vMatches[m].leaf.nullifierBase.begin(),
                                         vMatches[m].leaf.nullifierBase.end());
            note.vchCommitment.assign(vMatches[m].leaf.commitment.begin(),
                                      vMatches[m].leaf.commitment.end());
            note.vchSpendSecret.assign(vMatches[m].spendSecret.begin(),
                                       vMatches[m].spendSecret.end());
            note.vchY.assign(vMatches[m].y.begin(), vMatches[m].y.end());
            note.vchMask.assign(vMatches[m].mask.begin(), vMatches[m].mask.end());
            note.vchKeyImage.assign(vMatches[m].keyImage.begin(),
                                    vMatches[m].keyImage.end());
            if (!note.IsComplete())
            {
                strErrorOut = "IV5 wallet scan produced an incomplete note";
                return false;
            }
            vNewNotes.push_back(note);
        }

        for (size_t k = 0; k < vKeyImages.size(); ++k)
        {
            for (size_t n = 0; n < vPrivacyVNextNotes.size(); ++n)
            {
                if (vPrivacyVNextNotes[n].fSpent ||
                    vPrivacyVNextNotes[n].vchKeyImage.size() != 32)
                    continue;
                if (std::memcmp(&vPrivacyVNextNotes[n].vchKeyImage[0],
                                vKeyImages[k].data(), 32) != 0)
                    continue;
                if (std::find(vSpentIndices.begin(), vSpentIndices.end(), n) ==
                    vSpentIndices.end())
                    vSpentIndices.push_back(n);
            }
        }
    }

    if (vNewNotes.empty() && vSpentIndices.empty() && mapNewCapsules.empty() &&
        mapNewReceipts.empty())
        return true;

    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.TxnBegin())
        {
            strErrorOut = "could not begin IV5 wallet connect transaction";
            return false;
        }
        for (const auto& capsule : mapNewCapsules)
            if (!walletdb.WritePrivacyVNextCNCapsule(capsule.second))
            {
                walletdb.TxnAbort();
                strErrorOut = "failed to persist a CN payout capsule";
                return false;
            }
        for (const auto& receipt : mapNewReceipts)
            if (!walletdb.WritePrivacyVNextCNReceipt(receipt.first, receipt.second))
            {
                walletdb.TxnAbort();
                strErrorOut = "failed to persist a CN payout receipt";
                return false;
            }
        for (size_t i = 0; i < vNewNotes.size(); ++i)
        {
            if (!walletdb.WritePrivacyVNextNote(vNewNotes[i].txhash,
                                                vNewNotes[i].nOutputIndex,
                                                vNewNotes[i]))
            {
                walletdb.TxnAbort();
                strErrorOut = "failed to persist a connected IV5 note";
                return false;
            }
        }
        for (size_t i = 0; i < vSpentIndices.size(); ++i)
        {
            const CPrivacyVNextWalletNote& note =
                vPrivacyVNextNotes[vSpentIndices[i]];
            if (!walletdb.WritePrivacyVNextNoteSpent(note.txhash,
                                                     note.nOutputIndex, true))
            {
                walletdb.TxnAbort();
                strErrorOut = "failed to persist a spent IV5 note";
                return false;
            }
        }
        if (!walletdb.TxnCommit())
        {
            strErrorOut = "failed to commit the IV5 wallet connect transaction";
            return false;
        }
    }

    for (size_t i = 0; i < vSpentIndices.size(); ++i)
        vPrivacyVNextNotes[vSpentIndices[i]].fSpent = true;
    for (size_t i = 0; i < vNewNotes.size(); ++i)
        vPrivacyVNextNotes.push_back(vNewNotes[i]);
    for (const auto& capsule : mapNewCapsules)
        mapPrivacyVNextCNCapsules[capsule.first] = capsule.second;
    for (const auto& receipt : mapNewReceipts)
        mapPrivacyVNextCNReceipts[receipt.first] = receipt.second;
    return true;
}

// Capsules this wallet opens from publications, and its rewards in the carrier's own
// coinbase. A raw DAG sibling's coinbase is never a merged transaction, so never a receipt.
bool CWallet::ApplyPrivacyVNextCNPayouts(const CBlock& block, const CTransaction& tx,
                                         const CBlockIndex* pindex,
                                         const std::vector<PrivacyVNextScanKey>& vKeys,
                                         size_t nBaseKeys,
                                         std::map<uint256, CPrivacyVNextCNCapsule>& mapNewCapsules,
                                         std::map<uint256, CPrivacyVNextCNReceipt>& mapNewReceipts,
                                         std::vector<CPrivacyVNextWalletNote>& vNewNotes,
                                         std::string& strErrorOut)
{
    AssertLockHeld(cs_shielded);
    const uint256 hashTx = tx.GetHash();
    const size_t nAddressKeys = nBaseKeys > 0 ? nBaseKeys - 1 : 0;
    std::vector<unsigned char> vchCapsule;
    if (IsCNPayoutPublicationShape(tx, &vchCapsule))
    {
        const uint256 descriptor = CNPayoutDescriptor(vchCapsule);
        CCNPayoutCapsule capsule;
        const CNPayoutDecode decoded = DecodeCNPayoutCapsule(vchCapsule, capsule);
        if (decoded == CN_PAYOUT_LOCAL_FAILURE)
        {
            strErrorOut = "CN payout capsule could not be decoded locally";
            return false;
        }
        if (decoded == CN_PAYOUT_VALID && !mapPrivacyVNextCNCapsules.count(descriptor) &&
            !mapNewCapsules.count(descriptor))
            for (size_t k = 0; k < nAddressKeys && k < vKeys.size(); ++k)
            {
                PrivacyVNextScannedNote scanned;
                std::string strOpen;
                if (!OpenPrivacyVNextCNCapsule(capsule, vKeys[k], scanned, strOpen))
                    continue;
                CPrivacyVNextCNCapsule record;
                record.descriptor = descriptor;
                record.vchCapsule = vchCapsule;
                record.nAddressIndex = (uint32_t)k;
                record.publicationTxHash = hashTx;
                mapNewCapsules[descriptor] = record;
                RaisePrivacyVNextScanIndexForMatch((uint16_t)k, nAddressKeys);
                break;
            }
    }

    if (!tx.IsCoinBase() || block.vtx.empty() || hashTx != block.vtx[0].GetHash() ||
        !pindex->pprev || (mapPrivacyVNextCNCapsules.empty() && mapNewCapsules.empty()))
        return true;
    std::vector<CPrivacyVNextOutputRecord> outputs;
    // Only the fixed capsule shapes project; any other coinbase carries no CN reward.
    if (!ProjectPrivacyVNextCoinbasePrefix(tx.privacyVNext.vchPayload, outputs) ||
        outputs[0].nAmount == 0 || outputs[0].nAmount > (uint64_t)MAX_MONEY)
        return true;
    PrivacyVNextStateEffects effects;
    const PrivacyVNextPayloadValidation decoded =
        ExtractPrivacyVNextConnectedPayloadEffects((uint32_t)tx.nVersion, tx.privacyVNext.vchPayload,
                                                   effects);
    if (!decoded.IsValid() || effects.outputLeaves.size() != outputs.size())
    {
        strErrorOut = "IV5 wallet scan could not decode a connected coinbase: " + decoded.strError;
        return false;
    }
    if (mapPrivacyVNextCNReceipts.count(hashTx) || mapNewReceipts.count(hashTx))
        return true;
    const uint256 binding = GetPrivacyVNextTransparentBinding(tx);
    std::vector<const CPrivacyVNextCNCapsule*> vCapsules;
    for (const auto& entry : mapPrivacyVNextCNCapsules) vCapsules.push_back(&entry.second);
    for (const auto& entry : mapNewCapsules) vCapsules.push_back(&entry.second);
    for (const CPrivacyVNextCNCapsule* record : vCapsules)
    {
        CCNPayoutCapsule capsule;
        const CNPayoutDecode capsuleDecoded = DecodeCNPayoutCapsule(record->vchCapsule, capsule);
        if (capsuleDecoded != CN_PAYOUT_VALID)
        {
            strErrorOut = "a stored CN payout capsule no longer decodes";
            return false;
        }
        if (capsule.nKind != CN_PAYOUT_KIND_ATTESTED) continue;
        CCNPayoutOutput expected;
        bool fLocalFailure = false;
        std::string strDerive;
        if (!DeriveCNPayoutOutput(capsule, record->descriptor, pindex->pprev->GetBlockHash(),
                                  pindex->nHeight, binding, (int64_t)outputs[0].nAmount, expected,
                                  fLocalFailure, strDerive))
        {
            if (fLocalFailure)
            {
                strErrorOut = "CN reward derivation failed: " + strDerive;
                return false;
            }
            continue;
        }
        if (expected.owner != outputs[0].owner || expected.commitment != outputs[0].commitment ||
            expected.owner != effects.outputLeaves[0].owner)
            continue;

        PrivacyVNextScannedNote scanned;
        std::string strOpen;
        bool fOpened = record->nAddressIndex < nAddressKeys &&
                       OpenPrivacyVNextCNCapsule(capsule, vKeys[record->nAddressIndex], scanned, strOpen);
        for (size_t k = 0; !fOpened && k < nAddressKeys && k < vKeys.size(); ++k)
            fOpened = OpenPrivacyVNextCNCapsule(capsule, vKeys[k], scanned, strOpen);
        if (!fOpened)
        {
            // Paid to this wallet's capsule, but no issued key opens it here.
            strErrorOut = "a CN reward matched a stored capsule that no wallet key opens";
            return false;
        }
        PrivacyVNextDigest spend, keyImage;
        std::string strSecrets;
        if (!PrivacyVNextCNRewardSecrets(scanned.spendSecret, expected.s,
                                         effects.outputLeaves[0].nullifierBase, spend, keyImage,
                                         strSecrets))
        {
            printf("IV5 wallet: CN reward %s is not spendable: %s\n",
                   hashTx.ToString().substr(0, 16).c_str(), strSecrets.c_str());
            OPENSSL_cleanse(spend.data(), spend.size());
            return true;
        }
        CPrivacyVNextWalletNote note;
        note.txhash = hashTx;
        note.nOutputIndex = 0;
        note.nHeight = pindex->nHeight;
        note.fSpent = false;
        note.nAmount = outputs[0].nAmount;
        note.nLeafIndex = 0;
        note.fLeafIndexKnown = false;
        note.vchOwner.assign(expected.owner.begin(), expected.owner.end());
        note.vchNullifierBase.assign(effects.outputLeaves[0].nullifierBase.begin(),
                                     effects.outputLeaves[0].nullifierBase.end());
        note.vchCommitment.assign(expected.commitment.begin(), expected.commitment.end());
        note.vchSpendSecret.assign(spend.begin(), spend.end());
        note.vchY.assign(scanned.y.begin(), scanned.y.end());
        note.vchMask.assign(expected.r.begin(), expected.r.end());
        note.vchKeyImage.assign(keyImage.begin(), keyImage.end());
        OPENSSL_cleanse(spend.data(), spend.size());
        bool fDuplicate = false;
        for (size_t n = 0; !fDuplicate && n < vPrivacyVNextNotes.size(); ++n)
            fDuplicate = vPrivacyVNextNotes[n].vchKeyImage == note.vchKeyImage ||
                         (vPrivacyVNextNotes[n].txhash == hashTx && vPrivacyVNextNotes[n].nOutputIndex == 0);
        for (size_t n = 0; !fDuplicate && n < vNewNotes.size(); ++n)
            fDuplicate = vNewNotes[n].vchKeyImage == note.vchKeyImage;
        if (fDuplicate || !note.IsComplete())
            return true;
        vNewNotes.push_back(note);
        CPrivacyVNextCNReceipt receipt;
        receipt.descriptor = record->descriptor;
        receipt.hashCarrier = pindex->GetBlockHash();
        receipt.nHeight = pindex->nHeight;
        receipt.nCounter = expected.nCounter;
        mapNewReceipts[hashTx] = receipt;
        return true;
    }
    return true;
}

// Drop notes whose transaction is confirmed only on a branch this wallet no longer
// follows (e.g. after an incomplete disconnect). Requires positive evidence: a failed
// lookup or an unconfirmed tx never drops a note.
unsigned int CWallet::ReconcilePrivacyVNextNotes()
{
    // Never holds cs_shielded while taking cs_main: block connection takes them in the
    // other order.
    std::vector<std::pair<uint256, uint32_t> > vCandidates;
    {
        LOCK(cs_shielded);
        for (size_t i = 0; i < vPrivacyVNextNotes.size(); ++i)
            if (!vPrivacyVNextNotes[i].fSpent)
                vCandidates.push_back(std::make_pair(vPrivacyVNextNotes[i].txhash,
                                                     vPrivacyVNextNotes[i].nOutputIndex));
    }
    std::map<uint256, uint256> mapGone;   // txhash -> the off-chain block holding it
    for (size_t c = 0; c < vCandidates.size(); ++c)
    {
        const uint256& txhash = vCandidates[c].first;
        if (mapGone.count(txhash))
            continue;
        // Drop only on positive evidence; a failed lookup can also mean the tx index lacks
        // the transaction.
        CTransaction tx;
        uint256 hashBlock;
        if (!::GetTransaction(txhash, tx, hashBlock))
            continue;
        if (hashBlock == 0)
            continue;   // retrievable but unconfirmed; not evidence either

        LOCK(cs_main);
        std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hashBlock);
        // Indexed and off the chain this wallet follows is the one case that is
        // positive evidence. Not indexed at all is not: the index may not
        // reach back this far.
        if (mi != mapBlockIndex.end() && mi->second != NULL && !mi->second->IsInMainChain())
            mapGone[txhash] = hashBlock;
    }
    if (mapGone.empty())
        return 0;

    // Re-checked under both locks: a reorg between the passes can put the block back.
    LOCK2(cs_main, cs_shielded);
    std::set<uint256> setGone;
    for (std::map<uint256, uint256>::const_iterator it = mapGone.begin(); it != mapGone.end(); ++it)
    {
        std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(it->second);
        if (mi != mapBlockIndex.end() && mi->second != NULL && !mi->second->IsInMainChain())
            setGone.insert(it->first);
    }
    unsigned int nDropped = 0;
    for (size_t i = vPrivacyVNextNotes.size(); i > 0; --i)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[i - 1];
        if (note.fSpent || !setGone.count(note.txhash))
            continue;

        printf("IV5 wallet: dropping a note for transaction %s, which is no longer on "
               "this chain (%s)\n",
               note.txhash.ToString().substr(0, 16).c_str(),
               FormatMoney((int64_t)note.nAmount).c_str());
        if (fFileBacked)
        {
            CWalletDB walletdb(strWalletFile, "r+");
            if (!walletdb.ErasePrivacyVNextNote(note.txhash, note.nOutputIndex))
            {
                // Keep it in memory to match the file: a note erased from one and not
                // the other reappears on restart, and selection would wedge again.
                printf("IV5 wallet: could not erase that note's record; keeping it\n");
                continue;
            }
        }
        vPrivacyVNextNotes.erase(vPrivacyVNextNotes.begin() + (i - 1));
        ++nDropped;
    }
    return nDropped;
}

bool CWallet::RescanPrivacyVNextBlocks(int nFromHeight, int& nBlocksOut,
                                       std::string& strErrorOut)
{
    nBlocksOut = 0;
    strErrorOut.clear();
    if (nFromHeight < 0)
        nFromHeight = 0;

    // Open for the whole call, including the seed check, so a gap recorded by block
    // connection meanwhile is not cleared by this walk.
    CPrivacyVNextScanGapWalk walk(*this);

    // Before re-reading blocks, drop what the chain no longer holds. A rescan is the only
    // operation that revisits the note set as a whole, so it is the one place a phantom
    // left by a failed disconnect can be removed.
    {
        const unsigned int nDropped = ReconcilePrivacyVNextNotes();
        if (nDropped != 0)
            printf("IV5 wallet: reconciliation dropped %u note(s) before the rescan\n",
                   nDropped);
    }

    if (!IsPrivacyVNextSeedUnlocked())
    {
        strErrorOut = "the IV5 seed must be unlocked to rescan";
        return false;
    }
    {
        LOCK(cs_shielded);
        nPrivacyVNextScanGapWalkHeight = nFromHeight;
    }

    CBlockIndex* pindex = NULL;
    int nTipHeight = 0;
    {
        LOCK(cs_main);
        if (!pindexBest)
        {
            strErrorOut = "IV5 rescan cannot run without a best-chain tip";
            return false;
        }
        nTipHeight = pindexBest->nHeight;
        pindex = pindexGenesisBlock;
        while (pindex && pindex->nHeight < nFromHeight)
            pindex = pindex->pnext;
    }

    // cs_main is held per block only for the membership check and the step to pnext.
    // A concurrent disconnect is caught by the disconnect count compared under
    // cs_shielded; the walk then continues along the main chain.
    const int nStartHeight = pindex ? pindex->nHeight : nFromHeight;
    int nStaleRetries = 0;
    while (pindex && !fShutdown)
    {
        uint64_t nDisconnectCount = 0;
        {
            LOCK2(cs_main, cs_shielded);
            if (!pindex->IsInMainChain())
            {
                const int nHeight = pindex->nHeight;
                if (!pindexBest || nHeight > pindexBest->nHeight)
                {
                    // The chain is now shorter than where the walk stood; every block
                    // from here on was connected while it ran.
                    pindex = NULL;
                    break;
                }
                CBlockIndex* pindexMain = pindexBest;
                while (pindexMain && pindexMain->nHeight > nHeight)
                    pindexMain = pindexMain->pprev;
                printf("IV5 rescan: block at height %d left the main chain during "
                       "the walk; continuing on the main chain\n", nHeight);
                pindex = pindexMain;
                continue;
            }
            nDisconnectCount = nPrivacyVNextDisconnectCount;
            nPrivacyVNextScanGapWalkHeight = pindex->nHeight;
        }

        if (pindex->nHeight >= FORK_HEIGHT_SHIELDED)
        {
            CBlock block;
            if (!block.ReadFromDisk(pindex, true) ||
                block.GetHash() != pindex->GetBlockHash())
            {
                strErrorOut = strprintf(
                    "IV5 rescan could not read canonical block at height %d",
                    pindex->nHeight);
                return false;
            }
            std::set<uint256> setDAGSkippedTxs;
            if (!ReadConnectTimeDAGSkippedTxs(block, pindex, setDAGSkippedTxs,
                                              strErrorOut))
                return false;
            uint64_t nSeenCount = nDisconnectCount;
            if (!ApplyPrivacyVNextBlock(block, setDAGSkippedTxs, pindex,
                                        strErrorOut, NULL, &nSeenCount))
            {
                if (nSeenCount == nDisconnectCount)
                    return false;
                // A disconnect landed between the check and the apply. Nothing was
                // written; re-check this height. Bounded so a chain that will not
                // hold still fails the walk instead of spinning it.
                if (++nStaleRetries > 64)
                {
                    strErrorOut = strprintf(
                        "IV5 rescan could not settle block %d: the chain kept "
                        "reorganising under it", pindex->nHeight);
                    return false;
                }
                continue;
            }
            nStaleRetries = 0;
            nBlocksOut++;
        }
        if ((pindex->nHeight % 1000) == 0 && nTipHeight > nStartHeight)
            uiInterface.InitMessage(strprintf(
                "%s %d/%d %s...", _("Rescanning shielded").c_str(),
                pindex->nHeight, nTipHeight, _("blocks").c_str()));
        {
            LOCK(cs_main);
            pindex = pindex->pnext;
        }
    }
    if (fShutdown && pindex)
    {
        strErrorOut = "IV5 rescan interrupted by shutdown";
        return false;
    }

    // Notes recovered here have no tree position yet; assignment covers every epoch
    // they landed in, so the rescan leaves them spendable rather than merely visible.
    int nAssignThroughEpoch = -1;
    {
        LOCK(cs_main);
        nAssignThroughEpoch = GetEpochForHeight(nBestHeight) - 1;
    }
    std::string strAssignError;
    if (nAssignThroughEpoch >= 0 &&
        !AssignPrivacyVNextLeafIndices(nAssignThroughEpoch, strAssignError))
        printf("RescanPrivacyVNextBlocks: leaf-index assignment through epoch %d: "
               "%s\n", nAssignThroughEpoch, strAssignError.c_str());

    ClearPrivacyVNextScanGap(nStartHeight);
    return true;
}

// Records that the gap is now closable and returns. Deliberately does no reading: the
// caller is CWallet::Unlock, which holds cs_wallet and, from the RPC dispatcher,
// cs_main, and the span to reprocess is the gap height to the tip.
bool CWallet::RequestPrivacyVNextScanGapClose(int& nGapOut,
                                              std::string& strErrorOut)
{
    strErrorOut.clear();
    // Taken before cs_shielded: the seed lives under cs_wallet.
    const bool fSeedUnlocked = IsPrivacyVNextSeedUnlocked();

    LOCK(cs_shielded);
    nGapOut = nPrivacyVNextScanGapHeight;
    if (nGapOut < 0)
        return true;
    if (!fSeedUnlocked)
    {
        strErrorOut = "the IV5 seed must be unlocked to close a scan gap";
        return false;
    }
    // A worker already holds the job; a second request would only make it run twice.
    if (nPrivacyVNextScanGapCloseState != PRIVACY_VNEXT_GAP_CLOSE_RUNNING)
    {
        nPrivacyVNextScanGapCloseState = PRIVACY_VNEXT_GAP_CLOSE_REQUESTED;
        nPrivacyVNextScanGapCloseBlocks = 0;
        strPrivacyVNextScanGapCloseError.clear();
    }
    return true;
}

bool CWallet::PrivacyVNextScanGapCloseIsPending() const
{
    LOCK(cs_shielded);
    return nPrivacyVNextScanGapCloseState == PRIVACY_VNEXT_GAP_CLOSE_REQUESTED &&
           nPrivacyVNextScanGapHeight >= 0;
}

// The half that reads. Runs on the closer thread, holding neither cs_main nor
// cs_wallet across the walk, exactly as z_rescaniv5 does from an unlocked RPC.
bool CWallet::RunPrivacyVNextScanGapClose(int& nGapOut, int& nBlocksOut,
                                          std::string& strErrorOut)
{
    nBlocksOut = 0;
    strErrorOut.clear();
    {
        LOCK(cs_shielded);
        if (nPrivacyVNextScanGapCloseState == PRIVACY_VNEXT_GAP_CLOSE_RUNNING)
        {
            nGapOut = nPrivacyVNextScanGapHeight;
            strErrorOut = "an IV5 scan gap close is already running";
            return false;
        }
        nGapOut = nPrivacyVNextScanGapHeight;
        if (nGapOut < 0)
        {
            nPrivacyVNextScanGapCloseState = PRIVACY_VNEXT_GAP_CLOSE_IDLE;
            return true;
        }
        nPrivacyVNextScanGapCloseState = PRIVACY_VNEXT_GAP_CLOSE_RUNNING;
    }

    // A throw would leave the job stuck RUNNING, which refuses every later request,
    // and would take the closer thread with it.
    bool fOk = false;
    try
    {
        fOk = RescanPrivacyVNextBlocks(nGapOut, nBlocksOut, strErrorOut);
    }
    catch (const std::exception& e)
    {
        fOk = false;
        strErrorOut = strprintf("IV5 scan gap close failed: %s", e.what());
    }

    LOCK(cs_shielded);
    nPrivacyVNextScanGapCloseBlocks = nBlocksOut;
    if (fOk)
    {
        // The walk covered its span, but a block connected while it read recorded a gap
        // the clear kept. Ask for another pass rather than leave it for an operator to
        // notice: each pass starts above the last, so this converges.
        nPrivacyVNextScanGapCloseState =
            (nPrivacyVNextScanGapHeight >= 0) ? PRIVACY_VNEXT_GAP_CLOSE_REQUESTED
                                              : PRIVACY_VNEXT_GAP_CLOSE_COMPLETE;
        strPrivacyVNextScanGapCloseError.clear();
    }
    else
    {
        // A relock part way through lands here: the rescan refuses without a seed and
        // the gap keeps its recorded height, so nothing is lost and the next unlock
        // requests the same work again.
        nPrivacyVNextScanGapCloseState = PRIVACY_VNEXT_GAP_CLOSE_FAILED;
        strPrivacyVNextScanGapCloseError = strErrorOut;
    }
    return fOk;
}

std::string CWallet::GetPrivacyVNextScanGapCloseStatus() const
{
    LOCK(cs_shielded);
    switch (nPrivacyVNextScanGapCloseState)
    {
    case PRIVACY_VNEXT_GAP_CLOSE_REQUESTED: return "pending";
    case PRIVACY_VNEXT_GAP_CLOSE_RUNNING:   return "running";
    case PRIVACY_VNEXT_GAP_CLOSE_COMPLETE:  return "complete";
    case PRIVACY_VNEXT_GAP_CLOSE_FAILED:    return "failed";
    default:                                return "idle";
    }
}

int CWallet::GetPrivacyVNextScanGapCloseBlocks() const
{
    LOCK(cs_shielded);
    return nPrivacyVNextScanGapCloseBlocks;
}

std::string CWallet::GetPrivacyVNextScanGapCloseError() const
{
    LOCK(cs_shielded);
    return strPrivacyVNextScanGapCloseError;
}

bool CWallet::MarkHDScanGap(int nHeight)
{
    AssertLockHeld(cs_wallet);
    if (nHDScanGapHeight >= 0 && nHDScanGapHeight <= nHeight)
        return true;
    if (fFileBacked && !CWalletDB(strWalletFile).WriteHDScanGap(nHeight))
        return false;
    nHDScanGapHeight = nHeight;
    return true;
}

bool CWallet::ClearHDScanGap()
{
    AssertLockHeld(cs_wallet);
    if (nHDScanGapHeight < 0)
        return true;
    if (fFileBacked && !CWalletDB(strWalletFile).EraseHDScanGap())
        return false;
    printf("transparent scan gap at height %d closed\n", nHDScanGapHeight);
    nHDScanGapHeight = -1;
    return true;
}

bool CWallet::HDScanGapClosePending()
{
    LOCK(cs_wallet);
    return fHDScanGapCloseRequested && nHDScanGapHeight >= 0 && !IsLocked() &&
           IsPrivacyVNextSeedUnlocked();
}

// Rescans from the recorded height with the look-ahead now extendable.
bool CWallet::CloseHDScanGap(std::string& strError)
{
    LOCK2(cs_main, cs_wallet);
    fHDScanGapCloseRequested = false;
    if (nHDScanGapHeight < 0)
        return true;
    if (IsLocked() || !IsPrivacyVNextSeedUnlocked())
    {
        strError = "wallet relocked before the rescan";
        return false;
    }
    CBlockIndex* pindex = FindBlockByHeight(std::max(0, nHDScanGapHeight));
    if (!pindex)
        pindex = pindexGenesisBlock;
    MarkDirty();
    int nFound = 0;
    if (!ScanForWalletTransactionsChecked(pindex, true, nFound, strError))
        return false;
    ReacceptWalletTransactions();
    if (nHDScanGapHeight >= 0)
    {
        strError = "wallet relocked during the rescan";
        return false;
    }
    return true;
}

bool CWallet::HoldsPrivacyVNextSeed(const CKeyingMaterial& seed)
{
    LOCK(cs_wallet);
    return privacyVNextSeedRecord.nGeneration != 0 && IsPrivacyVNextSeedUnlocked() &&
           vchPrivacyVNextSeed == seed;
}

extern CWallet* pwalletMain;

// The driver. Nothing else closes a gap on a running node: init's own close cannot
// fire for an encrypted wallet, which always starts locked.
void ThreadPrivacyVNextScanGapCloser(void* parg)
{
    (void)parg;
    RenameThread("innova-iv5gap");
    while (!fShutdown)
    {
        // A request left by an unlock that relocked at once (EncryptWallet, a rolled-
        // back walletpassphrase) waits here as pending rather than failing.
        if (pwalletMain && pwalletMain->PrivacyVNextScanGapCloseIsPending() &&
            pwalletMain->IsPrivacyVNextSeedUnlocked())
        {
            int nGap = -1;
            int nBlocks = 0;
            std::string strError;
            if (pwalletMain->RunPrivacyVNextScanGapClose(nGap, nBlocks, strError))
                printf("IV5 scan gap closed: reprocessed %d block(s) from height %d\n",
                       nBlocks, nGap);
            else
                printf("IV5 scan gap at height %d was not closed: %s\n",
                       nGap, strError.c_str());
        }
        if (pwalletMain && pwalletMain->HDScanGapClosePending())
        {
            std::string strError;
            if (!pwalletMain->CloseHDScanGap(strError))
                printf("transparent scan gap not closed: %s\n", strError.c_str());
        }
        MilliSleep(1000);
    }
}

bool CWallet::DisconnectPrivacyVNextBlock(const CBlock& block,
                                          const std::set<uint256>& setDAGSkippedTxs,
                                          const CBlockIndex* pindex,
                                          std::string& strErrorOut)
{
    strErrorOut.clear();
    
    std::vector<CTransaction> vAppliedStorage;
    bool fAppliedFiltered = false;
    const std::vector<CTransaction>* pvApplied =
        GetAppliedTxs(block, pindex, setDAGSkippedTxs, vAppliedStorage, fAppliedFiltered);
    if (!pvApplied)
    {
        strErrorOut = "IV5 wallet scan: a merged tx's carrying block is unreadable";
        return false;
    }
    const std::vector<CTransaction>& vApplied = *pvApplied;
    const std::set<uint256> setNoSkips;
    const std::set<uint256>& setAppliedSkips = fAppliedFiltered ? setNoSkips : setDAGSkippedTxs;
    LOCK(cs_shielded);
    // Before every early return: a walk compares this count, not the note set.
    ++nPrivacyVNextDisconnectCount;
    if (!vPrivacyVNextWatchNotes.empty())
    {
        std::set<uint256> setWatchTxs;
        for (unsigned int i = 0; i < vApplied.size(); ++i)
            if (vApplied[i].IsPrivacyVNext() && vApplied[i].privacyVNext.IsPresent() &&
                !setAppliedSkips.count(vApplied[i].GetHash()))
                setWatchTxs.insert(vApplied[i].GetHash());
        if (!DisconnectPrivacyVNextWatchNotes(setWatchTxs, strErrorOut))
            return false;
    }
    if (vPrivacyVNextNotes.empty())
        return true;

    std::set<uint256> setBlockTxHashes;
    std::vector<std::vector<unsigned char> > vSpentKeyImages;
    for (unsigned int i = 0; i < vApplied.size(); ++i)
    {
        const CTransaction& tx = vApplied[i];
        if (!tx.IsPrivacyVNext() || !tx.privacyVNext.IsPresent())
            continue;
        // Mirrors the connect side: a skipped transaction created no note and spent
        // none, so undoing it would restore a note this block never consumed.
        if (setAppliedSkips.count(tx.GetHash()))
            continue;
        setBlockTxHashes.insert(tx.GetHash());

        std::vector<PrivacyVNextScanMatch> vIgnored;
        std::vector<PrivacyVNextDigest> vKeyImages;
        uint8_t nOutputCount = 0;
        // Only the key images matter here, so one unowned key reads them.
        const std::vector<PrivacyVNextScanKey> vNoKeys(1);
        std::string strScanError;
        if (!ScanPrivacyVNextPayload(PRIVACY_VNEXT_SCAN_VIEW_ONLY,
                                     PrivacyVNextNetworkId(), 0,
                                     (uint32_t)tx.nVersion,
                                     tx.privacyVNext.vchPayload, vNoKeys,
                                     vIgnored, vKeyImages, nOutputCount, strScanError))
        {
            strErrorOut = "IV5 wallet disconnect could not read a payload: " +
                          strScanError;
            return false;
        }
        for (size_t k = 0; k < vKeyImages.size(); ++k)
            vSpentKeyImages.push_back(
                std::vector<unsigned char>(vKeyImages[k].begin(),
                                           vKeyImages[k].end()));
    }

    std::set<size_t> setCreated;
    std::vector<size_t> vRestored;
    for (size_t n = 0; n < vPrivacyVNextNotes.size(); ++n)
    {
        const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[n];
        if (setBlockTxHashes.count(note.txhash))
        {
            setCreated.insert(n);
            continue;
        }
        if (!note.fSpent || note.vchKeyImage.size() != 32)
            continue;
        for (size_t k = 0; k < vSpentKeyImages.size(); ++k)
        {
            if (vSpentKeyImages[k].size() == 32 &&
                std::memcmp(&note.vchKeyImage[0], &vSpentKeyImages[k][0], 32) == 0)
            {
                vRestored.push_back(n);
                break;
            }
        }
    }

    if (setCreated.empty() && vRestored.empty())
        return true;

    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.TxnBegin())
        {
            strErrorOut = "could not begin IV5 wallet disconnect transaction";
            return false;
        }
        for (std::set<size_t>::const_iterator it = setCreated.begin();
             it != setCreated.end(); ++it)
        {
            const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[*it];
            if (!walletdb.ErasePrivacyVNextNote(note.txhash, note.nOutputIndex) ||
                (mapPrivacyVNextCNReceipts.count(note.txhash) &&
                 !walletdb.ErasePrivacyVNextCNReceipt(note.txhash)))
            {
                walletdb.TxnAbort();
                strErrorOut = "failed to erase a disconnected IV5 note";
                return false;
            }
        }
        for (size_t i = 0; i < vRestored.size(); ++i)
        {
            const CPrivacyVNextWalletNote& note = vPrivacyVNextNotes[vRestored[i]];
            if (!walletdb.WritePrivacyVNextNoteSpent(note.txhash,
                                                     note.nOutputIndex, false))
            {
                walletdb.TxnAbort();
                strErrorOut = "failed to restore a disconnected IV5 note";
                return false;
            }
        }
        if (!walletdb.TxnCommit())
        {
            strErrorOut = "failed to commit the IV5 wallet disconnect transaction";
            return false;
        }
    }

    for (size_t i = 0; i < vRestored.size(); ++i)
        vPrivacyVNextNotes[vRestored[i]].fSpent = false;
    for (std::set<size_t>::const_reverse_iterator it = setCreated.rbegin();
         it != setCreated.rend(); ++it)
    {
        mapPrivacyVNextCNReceipts.erase(vPrivacyVNextNotes[*it].txhash);
        vPrivacyVNextNotes.erase(vPrivacyVNextNotes.begin() + *it);
    }
    return true;
}

bool CWallet::DisconnectShieldedBlockRecoveryChecked(
    const CBlock& block, const std::set<uint256>& setDAGSkippedTxs,
    const CBlockIndex* pindex, std::string& strErrorOut)
{
    strErrorOut.clear();
    int nDisconnectedHeight = -1;
    {
        LOCK(cs_main);
        if (!pindex || !pindex->phashBlock ||
            pindex->GetBlockHash() != block.GetHash())
        {
            strErrorOut = "shielded wallet recovery purge received a missing or mismatched block index";
            return false;
        }
        if (pindex->nHeight < FORK_HEIGHT_SHIELDED)
        {
            strErrorOut = strprintf("shielded wallet recovery purge received pre-activation block height %d",
                                    pindex->nHeight);
            return false;
        }
        nDisconnectedHeight = pindex->nHeight;
    }

    // Pre-V3 sibling ordering may have changed: purge every raw shielded tx at this exact
    // height (the height qualifier protects an older same-txid occurrence).
    std::set<uint256> setRawShieldedTxHashes;
    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
        if (it->IsShielded())
            setRawShieldedTxHashes.insert(it->GetHash());

    LOCK2(cs_wallet, cs_shielded);
    std::set<size_t> setEraseIndices;
    std::vector<CShieldedWalletNote> vRetainedNotes;
    vRetainedNotes.reserve(vShieldedNotes.size());
    for (size_t i = 0; i < vShieldedNotes.size(); ++i)
    {
        const CShieldedWalletNote& note = vShieldedNotes[i];
        if (note.nHeight == nDisconnectedHeight &&
            setRawShieldedTxHashes.count(note.txhash))
            setEraseIndices.insert(i);
        else
            vRetainedNotes.push_back(note);
    }
    // The IV5 side is undone from the same skip set the connect scan used, so a note
    // this block created is erased and one it consumed becomes spendable again.
    if (!DisconnectPrivacyVNextBlock(block, setDAGSkippedTxs, pindex, strErrorOut))
        return false;

    if (setEraseIndices.empty())
        return true;

    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.TxnBegin())
        {
            strErrorOut = "could not begin shielded wallet recovery purge transaction";
            return false;
        }
        for (std::set<size_t>::const_iterator it = setEraseIndices.begin();
             it != setEraseIndices.end(); ++it)
        {
            const CShieldedWalletNote& note = vShieldedNotes[*it];
            if (!walletdb.EraseShieldedNote(note.txhash, note.nPosition))
            {
                walletdb.TxnAbort();
                strErrorOut = strprintf("failed to purge disconnected shielded wallet note %s:%u",
                                        note.txhash.ToString().substr(0, 20).c_str(),
                                        note.nPosition);
                return false;
            }
        }
        if (!walletdb.TxnCommit())
        {
            strErrorOut = "failed to commit shielded wallet recovery purge transaction";
            return false;
        }
    }
    vShieldedNotes.swap(vRetainedNotes);
    return true;
}

bool CWallet::DisconnectAuxiliaryBlockRecoveryChecked(
    const CBlock& block,
    const std::set<uint256>& setDAGSkippedTxs,
    std::string& strErrorOut)
{
    strErrorOut.clear();

    // Bind replay to transactions that actually belong to this block.  The
    // persisted effect-plan digest already commits to this set; validating it
    // again here keeps the wallet method safe when called independently.
    std::set<uint256> setBlockTxHashes;
    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
        setBlockTxHashes.insert(it->GetHash());
    for (std::set<uint256>::const_iterator it = setDAGSkippedTxs.begin();
         it != setDAGSkippedTxs.end(); ++it)
    {
        if (!setBlockTxHashes.count(*it))
        {
            strErrorOut =
                "auxiliary wallet recovery plan names a skipped transaction absent from its block";
            return false;
        }
    }

    // Same idempotent disconnect subset SyncWithWalletsChecked uses after a reorg. Must
    // run at startup before the LevelDB outbox is acknowledged.
    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
    {
        if (setDAGSkippedTxs.count(it->GetHash()))
            continue;

        if (it->IsCoinStake())
        {
            std::string strDisableError;
            if (!DisableTransactionChecked(*it, strDisableError))
            {
                strErrorOut = strDisableError;
                return false;
            }
        }
        if (it->nVersion == ANON_TXN_VERSION && !UndoAnonTransaction(*it))
        {
            strErrorOut = strprintf(
                "failed to replay anonymous wallet disconnect %s",
                it->GetHash().ToString().substr(0, 20).c_str());
            return false;
        }
    }
    return true;
}

bool CWallet::ReconcileShieldedNoteSpentStateChecked(
    CTxDB& txdb, int nCanonicalHeight, std::string& strErrorOut)
{
    strErrorOut.clear();
    uint256 hashDurableBest;
    if (!txdb.ReadHashBestChain(hashDurableBest))
    {
        strErrorOut = "could not read the durable best chain during shielded wallet reconciliation";
        return false;
    }

    LOCK(cs_main);
    if (!pindexBest || !pindexBest->phashBlock ||
        pindexBest->nHeight != nCanonicalHeight ||
        pindexBest->GetBlockHash() != hashDurableBest)
    {
        strErrorOut = "shielded wallet reconciliation target is not the durable canonical tip";
        return false;
    }
    LOCK2(cs_wallet, cs_shielded);

    std::vector<bool> vTargetSpent(vShieldedNotes.size(), false);
    std::vector<bool> vDeterminate(vShieldedNotes.size(), false);
    for (size_t i = 0; i < vShieldedNotes.size(); ++i)
    {
        const CShieldedWalletNote& note = vShieldedNotes[i];
        std::set<uint256> setCandidates;
        bool fHaveBound = false;
        bool fHaveLegacyOwner = false;
        bool fHaveLegacyCold = false;
        if (!BuildWalletShieldedNullifierCandidates(
                *this, note, setCandidates, fHaveBound,
                fHaveLegacyOwner, fHaveLegacyCold, strErrorOut))
            return false;

        bool fFoundCanonicalSpend = false;
        for (std::set<uint256>::const_iterator candidateIt =
                 setCandidates.begin(); candidateIt != setCandidates.end();
             ++candidateIt)
        {
            CShieldedNullifierSpent nfs;
            const TxDBReadStatus status =
                txdb.ReadShieldedNullifierStatus(*candidateIt, nfs);
            if (status == TXDB_READ_ERROR)
            {
                strErrorOut = "canonical shielded nullifier record is corrupt or unreadable";
                return false;
            }
            if (status == TXDB_READ_NOT_FOUND)
                continue;

            CTransaction txSpend;
            CTxIndex txindex;
            if (!txdb.ReadDiskTx(nfs.txnHash, txSpend, txindex) ||
                txSpend.GetHash() != nfs.txnHash ||
                nfs.nIndex >= txSpend.vShieldedSpend.size() ||
                txSpend.vShieldedSpend[nfs.nIndex].nullifier != *candidateIt)
            {
                strErrorOut = "canonical shielded nullifier does not resolve to its recorded spend";
                return false;
            }
            CBlock spendBlock;
            if (!spendBlock.ReadFromDisk(txindex.pos.nFile,
                                         txindex.pos.nBlockPos, true))
            {
                strErrorOut = "canonical shielded nullifier spend block is missing or corrupt";
                return false;
            }
            std::map<uint256, CBlockIndex*>::const_iterator blockIt =
                mapBlockIndex.find(spendBlock.GetHash());
            if (blockIt == mapBlockIndex.end() || !blockIt->second ||
                !blockIt->second->IsInMainChain() ||
                blockIt->second->nHeight > nCanonicalHeight)
            {
                strErrorOut = "canonical shielded nullifier points outside the canonical chain";
                return false;
            }
            bool fTxInBlock = false;
            for (std::vector<CTransaction>::const_iterator txIt =
                     spendBlock.vtx.begin(); txIt != spendBlock.vtx.end(); ++txIt)
                if (txIt->GetHash() == nfs.txnHash)
                    fTxInBlock = true;
            std::set<uint256> setSkipped;
            std::string strActiveSetError;
            if (blockIt->second->nHeight >= FORK_HEIGHT_DAG &&
                txdb.ReadDAGSkippedTxsStatus(
                    spendBlock, setSkipped, strActiveSetError) !=
                    TXDB_READ_FOUND)
            {
                strErrorOut = strprintf(
                    "canonical shielded spend exact DAG active set is unreadable%s%s",
                    strActiveSetError.empty() ? "" : ": ",
                    strActiveSetError.c_str());
                return false;
            }
            if (!fTxInBlock || setSkipped.count(nfs.txnHash))
            {
                strErrorOut = "canonical shielded nullifier points to a missing or DAG-inactive spend";
                return false;
            }
            fFoundCanonicalSpend = true;
        }

        // A binding-era note is determined by its bound tag; an older note's absence is
        // conclusive only if this wallet can derive its owner legacy tag.
        const bool fCanProveUnspent =
            (note.nHeight >= FORK_HEIGHT_NULLIFIER_BINDING && fHaveBound) ||
            (note.nHeight < FORK_HEIGHT_NULLIFIER_BINDING &&
             fHaveLegacyOwner &&
             (nCanonicalHeight < FORK_HEIGHT_NULLIFIER_BINDING || fHaveBound));
        (void)fHaveLegacyCold;
        vDeterminate[i] = fFoundCanonicalSpend || fCanProveUnspent;
        vTargetSpent[i] = fFoundCanonicalSpend ? true : note.fSpent;
        if (fCanProveUnspent && !fFoundCanonicalSpend)
            vTargetSpent[i] = false;
    }

    std::vector<size_t> vChangedIndices;
    std::vector<CShieldedWalletNote> vReconciledNotes = vShieldedNotes;
    for (size_t i = 0; i < vShieldedNotes.size(); ++i)
    {
        if (vDeterminate[i] && vTargetSpent[i] != vShieldedNotes[i].fSpent)
        {
            vChangedIndices.push_back(i);
            vReconciledNotes[i].fSpent = vTargetSpent[i];
        }
    }
    if (vChangedIndices.empty())
        return true;

    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.TxnBegin())
        {
            strErrorOut = "could not begin shielded wallet spent-state reconciliation transaction";
            return false;
        }
        for (std::vector<size_t>::const_iterator it = vChangedIndices.begin();
             it != vChangedIndices.end(); ++it)
        {
            const CShieldedWalletNote& note = vShieldedNotes[*it];
            if (!walletdb.WriteShieldedNoteSpent(
                    note.txhash, note.nPosition, vTargetSpent[*it]))
            {
                walletdb.TxnAbort();
                strErrorOut = strprintf("failed to reconcile shielded wallet note %s:%u",
                                        note.txhash.ToString().substr(0, 20).c_str(),
                                        note.nPosition);
                return false;
            }
        }
        if (!walletdb.TxnCommit())
        {
            strErrorOut = "failed to commit shielded wallet spent-state reconciliation";
            return false;
        }
    }
    vShieldedNotes.swap(vReconciledNotes);
    return true;
}

bool CWallet::ApplyShieldedBlockRecoveryChecked(
    const CBlock& block, const CBlockIndex* pindex,
    const std::set<uint256>& setDAGSkippedTxs,
    std::string& strErrorOut)
{
    std::set<uint256> setBlockTxHashes;
    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
        setBlockTxHashes.insert(it->GetHash());
    for (std::set<uint256>::const_iterator it = setDAGSkippedTxs.begin();
         it != setDAGSkippedTxs.end(); ++it)
    {
        if (!setBlockTxHashes.count(*it))
        {
            strErrorOut = "shielded wallet recovery plan names a skipped transaction absent from its block";
            return false;
        }
    }

    bool fFoundOwnedOutput = false;
    if (!ApplyWalletShieldedBlock(*this, block, pindex, NULL,
                                  fFoundOwnedOutput, strErrorOut,
                                  &setDAGSkippedTxs))
        return false;
    // Recovery replays the legacy shielded side only; the IV5 payloads in these blocks
    // are never trial-decrypted here, so the block is left for a rescan to cover.
    if (pindex)
        MarkPrivacyVNextScanGap(pindex->nHeight);
    return true;
}

// The exact sibling skip set ConnectBlock used for this block. Every wallet-side read
// of a block's contents has to agree with it, or the wallet records effects the chain
// never applied.
bool CWallet::ReadConnectTimeDAGSkippedTxs(const CBlock& block,
                                           const CBlockIndex* pindex,
                                           std::set<uint256>& setOut,
                                           std::string& strErrorOut)
{
    setOut.clear();
    LOCK(cs_main);
    if (!pindex || !pindex->phashBlock ||
        pindex->GetBlockHash() != block.GetHash())
    {
        strErrorOut = "shielded wallet scan received a missing or mismatched block index";
        return false;
    }
    if (pindex->nHeight < FORK_HEIGHT_DAG)
        return true;
    CTxDB txdb("r");
    const TxDBReadStatus status =
        txdb.ReadDAGSkippedTxsStatus(block, setOut, strErrorOut);
    if (status != TXDB_READ_FOUND)
    {
        if (strErrorOut.empty())
            strErrorOut = status == TXDB_READ_NOT_FOUND
                ? "exact connect-time DAG active set is missing"
                : "exact connect-time DAG active set is corrupt";
        return false;
    }
    return true;
}

bool CWallet::ScanBlockForShieldedNotesChecked(const CBlock& block,
                                               const CBlockIndex* pindex,
                                               std::string& strErrorOut,
                                               bool* pfSeedLockedOut)
{
    if (pfSeedLockedOut)
        *pfSeedLockedOut = false;
    bool fFoundOwnedOutput = false;
    if (!ApplyWalletShieldedBlock(*this, block, pindex, NULL,
                                  fFoundOwnedOutput, strErrorOut))
        return false;

    std::set<uint256> setDAGSkippedTxs;
    if (!ReadConnectTimeDAGSkippedTxs(block, pindex, setDAGSkippedTxs,
                                      strErrorOut))
        return false;
    const int nHeight = pindex->nHeight;

    // Deferred key imports (after cs_shielded release to preserve lock ordering)
    struct SPendingKeyImport {
        CKey key;
        CPubKey pubkey;
        uint32_t idx;
    };
    std::vector<SPendingKeyImport> vKeysToImport;

    // Lock ordering: cs_wallet before cs_shielded
    { // Scope for locks
    LOCK2(cs_wallet, cs_shielded);

    for (const CTransaction& tx : block.vtx)
    {
        if (!tx.IsShielded() || setDAGSkippedTxs.count(tx.GetHash()))
            continue;

        if (!vSilentPaymentKeys.empty() && tx.vin.size() > 0)
        {
            std::vector<std::vector<unsigned char>> vInputPubKeys;
            for (const CTxIn& txin : tx.vin)
            {
                CTransaction prevTx;
                uint256 hashBlock = 0;
                if (::GetTransaction(txin.prevout.hash, prevTx, hashBlock))
                {
                    if (txin.prevout.n < prevTx.vout.size())
                    {
                        const CScript& scriptPubKey = prevTx.vout[txin.prevout.n].scriptPubKey;
                        if (txin.scriptSig.size() > 0)
                        {
                            CScript::const_iterator pc = txin.scriptSig.begin();
                            opcodetype opcode;
                            std::vector<unsigned char> vchData;
                            txin.scriptSig.GetOp(pc, opcode, vchData);
                            if (txin.scriptSig.GetOp(pc, opcode, vchData))
                            {
                                if (vchData.size() == 33)
                                {
                                    vInputPubKeys.push_back(vchData);
                                }
                                else if (vchData.size() == 65 && vchData[0] == 0x04)
                                {
                                    std::vector<unsigned char> vchCompressed(33);
                                    vchCompressed[0] = (vchData[64] & 1) ? 0x03 : 0x02;
                                    memcpy(&vchCompressed[1], &vchData[1], 32);
                                    vInputPubKeys.push_back(vchCompressed);
                                }
                            }
                        }
                    }
                }
            }

            if (!vInputPubKeys.empty())
            {
                std::vector<unsigned char> vchSenderPubKeySum;
                if (ComputeInputPubKeySum(vInputPubKeys, vchSenderPubKeySum))
                {
                    std::vector<std::vector<unsigned char>> vTxOutputPubKeys;
                    for (const CTxOut& txout : tx.vout)
                    {
                        CTxDestination dest;
                        if (ExtractDestination(txout.scriptPubKey, dest))
                        {
                            opcodetype opcode;
                            std::vector<unsigned char> vchPubKey;
                            CScript::const_iterator pc = txout.scriptPubKey.begin();
                            if (txout.scriptPubKey.GetOp(pc, opcode, vchPubKey) && vchPubKey.size() == 33)
                            {
                                vTxOutputPubKeys.push_back(vchPubKey);
                            }
                            else
                            {
                                vTxOutputPubKeys.push_back(std::vector<unsigned char>());
                            }
                        }
                        else
                        {
                            vTxOutputPubKeys.push_back(std::vector<unsigned char>());
                        }
                    }

                    for (const CSilentPaymentKey& spKey : vSilentPaymentKeys)
                    {
                        std::vector<uint32_t> vMatched;
                        if (ScanForSilentPayments(spKey, vchSenderPubKeySum, vTxOutputPubKeys, vMatched))
                        {
                            for (uint32_t idx : vMatched)
                            {
                                if (fDebug)
                                    printf("ScanBlockForShieldedNotes() : found silent payment output idx=%u in tx %s at height=%d\n",
                                           idx, tx.GetHash().ToString().c_str(), nHeight);

                                std::vector<unsigned char> vchSpendPrivKey;
                                if (DeriveSilentPaymentSpendKey(spKey, vchSenderPubKeySum, idx, vchSpendPrivKey))
                                {
                                    CKey spendKey;
                                    spendKey.Set(vchSpendPrivKey.begin(), vchSpendPrivKey.end(), true);
                                    OPENSSL_cleanse(vchSpendPrivKey.data(), vchSpendPrivKey.size());

                                    if (spendKey.IsValid())
                                    {
                                        SPendingKeyImport imp;
                                        imp.key = spendKey;
                                        imp.pubkey = spendKey.GetPubKey();
                                        imp.idx = idx;
                                        vKeysToImport.push_back(imp);
                                    }
                                }
                                else
                                {
                                    printf("WARNING: ScanBlockForShieldedNotes() : failed to derive silent payment spend key for idx=%u\n", idx);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    } // End cs_shielded scope

    // Import SP keys after releasing cs_shielded (lock ordering)
    for (const SPendingKeyImport& imp : vKeysToImport)
    {
        if (!HaveKey(imp.pubkey.GetID()))
        {
            if (!AddKeyPubKey(imp.key, imp.pubkey))
            {
                strErrorOut = strprintf("failed to import silent-payment key for output %u",
                                        imp.idx);
                return false;
            }
            if (fDebug)
                printf("ScanBlockForShieldedNotes() : imported silent payment spend key for output idx=%u\n", imp.idx);
        }
    }
    return ApplyPrivacyVNextBlock(block, setDAGSkippedTxs, pindex, strErrorOut,
                                  pfSeedLockedOut);
}

void CWallet::ScanBlockForShieldedNotes(const CBlock& block, int nHeight)
{
    CBlockIndex* pindex = NULL;
    {
        LOCK(cs_main);
        std::map<uint256, CBlockIndex*>::const_iterator mi =
            mapBlockIndex.find(block.GetHash());
        if (mi != mapBlockIndex.end() && mi->second &&
            mi->second->nHeight == nHeight)
            pindex = mi->second;
    }

    std::string strError;
    if (!ScanBlockForShieldedNotesChecked(block, pindex, strError))
        error("CWallet::ScanBlockForShieldedNotes() : %s", strError.c_str());
}

bool CWallet::AddSilentPaymentKey(CSilentPaymentKey&& key)
{
    LOCK(cs_shielded);
    vSilentPaymentKeys.push_back(std::move(key));
    return true;
}

bool CWallet::GenerateNewSilentPaymentKey(CSilentPaymentAddress& addrOut)
{
    CSilentPaymentKey key;
    if (!CSilentPaymentKey::Generate(key))
        return false;
    if (!key.GetAddress(addrOut))
        return false;
    AddSilentPaymentKey(std::move(key));
    return true;
}

// IV5 viewing keys.

std::string PrivacyVNextViewKeyHrp(uint8_t nNetwork)
{
    if (nNetwork == 2)
        return "iv5viewreg";
    if (nNetwork == 1)
        return "iv5viewtest";
    return "iv5view";
}

static std::vector<unsigned char> PrivacyVNextViewKeyBody(
    const CPrivacyVNextViewKeyRecord& record)
{
    std::vector<unsigned char> body;
    body.reserve(PRIVACY_VNEXT_VIEWKEY_HEADER_SIZE +
                 record.vEntries.size() * PRIVACY_VNEXT_VIEWKEY_ENTRY_SIZE);
    body.push_back((unsigned char)record.nVersion);
    body.push_back(record.nNetwork);
    body.insert(body.end(), record.hashGenesis.begin(), record.hashGenesis.end());
    const uint16_t nCount = (uint16_t)record.vEntries.size();
    body.push_back((unsigned char)(nCount & 0xff));
    body.push_back((unsigned char)(nCount >> 8));
    for (size_t i = 0; i < record.vEntries.size(); ++i)
    {
        const CPrivacyVNextViewKeyEntry& entry = record.vEntries[i];
        for (int b = 0; b < 4; ++b)
            body.push_back((unsigned char)((entry.nIndex >> (8 * b)) & 0xff));
        body.insert(body.end(), entry.vchViewSecret.begin(), entry.vchViewSecret.end());
        body.insert(body.end(), entry.vchSpendPublic.begin(), entry.vchSpendPublic.end());
        body.insert(body.end(), entry.vchViewPublic.begin(), entry.vchViewPublic.end());
    }
    return body;
}

static uint256 PrivacyVNextViewKeyChecksum(const std::string& strHrp,
                                           const std::vector<unsigned char>& body)
{
    std::vector<unsigned char> v(strHrp.begin(), strHrp.end());
    v.insert(v.end(), body.begin(), body.end());
    return Hash(v.begin(), v.end());
}

static std::string PrivacyVNextBase32NoPad(const std::vector<unsigned char>& v)
{
    std::string s = EncodeBase32(v.empty() ? NULL : &v[0], v.size());
    const size_t nPad = s.find('=');
    if (nPad != std::string::npos)
        s.erase(nPad);
    return s;
}

uint256 PrivacyVNextViewKeyId(const CPrivacyVNextViewKeyRecord& record)
{
    const std::vector<unsigned char> body = PrivacyVNextViewKeyBody(record);
    return Hash(body.begin(), body.end());
}

std::string EncodePrivacyVNextViewKey(const CPrivacyVNextViewKeyRecord& record)
{
    const std::string strHrp = PrivacyVNextViewKeyHrp(record.nNetwork);
    std::vector<unsigned char> body = PrivacyVNextViewKeyBody(record);
    const uint256 checksum = PrivacyVNextViewKeyChecksum(strHrp, body);
    body.insert(body.end(), checksum.begin(),
                checksum.begin() + PRIVACY_VNEXT_VIEWKEY_CHECKSUM_SIZE);
    const std::string strKey = strHrp + "1" + PrivacyVNextBase32NoPad(body);
    OPENSSL_cleanse(&body[0], body.size());
    return strKey;
}

bool DecodePrivacyVNextViewKey(const std::string& strKeyIn, uint8_t nExpectedNetwork,
                               const uint256& hashExpectedGenesis,
                               CPrivacyVNextViewKeyRecord& recordOut,
                               std::string& strErrorOut)
{
    recordOut.SetNull();
    strErrorOut.clear();

    std::string strKey;
    for (size_t i = 0; i < strKeyIn.size(); ++i)
    {
        const char c = strKeyIn[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        strKey += (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    const size_t nSep = strKey.rfind('1');
    if (nSep == std::string::npos || nSep == 0 || nSep + 1 >= strKey.size())
    {
        strErrorOut = "not an IV5 viewing key";
        return false;
    }
    const std::string strHrp = strKey.substr(0, nSep);
    const std::string strData = strKey.substr(nSep + 1);
    if (strHrp != PrivacyVNextViewKeyHrp(0) && strHrp != PrivacyVNextViewKeyHrp(1) &&
        strHrp != PrivacyVNextViewKeyHrp(2))
    {
        strErrorOut = "not an IV5 viewing key";
        return false;
    }
    if (strData.find_first_not_of("abcdefghijklmnopqrstuvwxyz234567") != std::string::npos)
    {
        strErrorOut = "IV5 viewing key has characters outside its alphabet";
        return false;
    }
    bool fInvalid = false;
    std::vector<unsigned char> vch = DecodeBase32(strData.c_str(), &fInvalid);
    if (fInvalid || PrivacyVNextBase32NoPad(vch) != strData)
    {
        strErrorOut = "IV5 viewing key is not canonically encoded";
        return false;
    }
    if (vch.size() < PRIVACY_VNEXT_VIEWKEY_HEADER_SIZE + PRIVACY_VNEXT_VIEWKEY_ENTRY_SIZE +
                         PRIVACY_VNEXT_VIEWKEY_CHECKSUM_SIZE)
    {
        strErrorOut = "IV5 viewing key is too short";
        return false;
    }

    const std::vector<unsigned char> body(vch.begin(),
                                          vch.end() - PRIVACY_VNEXT_VIEWKEY_CHECKSUM_SIZE);
    const uint256 checksum = PrivacyVNextViewKeyChecksum(strHrp, body);
    if (std::memcmp(checksum.begin(), &vch[body.size()],
                    PRIVACY_VNEXT_VIEWKEY_CHECKSUM_SIZE) != 0)
    {
        strErrorOut = "IV5 viewing key checksum does not match";
        return false;
    }
    if (body[0] != PRIVACY_VNEXT_VIEWKEY_VERSION)
    {
        strErrorOut = strprintf("unsupported IV5 viewing key version %u", (unsigned)body[0]);
        return false;
    }
    const uint8_t nNetwork = body[1];
    if (strHrp != PrivacyVNextViewKeyHrp(nNetwork))
    {
        strErrorOut = "IV5 viewing key prefix does not match its network";
        return false;
    }
    if (nNetwork != nExpectedNetwork)
    {
        strErrorOut = strprintf("IV5 viewing key is for network %u, this node is on %u",
                                (unsigned)nNetwork, (unsigned)nExpectedNetwork);
        return false;
    }
    uint256 hashGenesis;
    std::memcpy(hashGenesis.begin(), &body[2], 32);
    if (hashGenesis != hashExpectedGenesis)
    {
        strErrorOut = "IV5 viewing key belongs to another chain";
        return false;
    }
    const size_t nCount = (size_t)body[34] | ((size_t)body[35] << 8);
    if (nCount == 0 || nCount > PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES ||
        body.size() != PRIVACY_VNEXT_VIEWKEY_HEADER_SIZE +
                           nCount * PRIVACY_VNEXT_VIEWKEY_ENTRY_SIZE)
    {
        strErrorOut = "IV5 viewing key length does not match its address count";
        return false;
    }

    CPrivacyVNextViewKeyRecord record;
    record.nVersion = body[0];
    record.nNetwork = nNetwork;
    record.hashGenesis = hashGenesis;
    for (size_t i = 0; i < nCount; ++i)
    {
        const unsigned char* p = &body[PRIVACY_VNEXT_VIEWKEY_HEADER_SIZE +
                                       i * PRIVACY_VNEXT_VIEWKEY_ENTRY_SIZE];
        CPrivacyVNextViewKeyEntry entry;
        entry.nIndex = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
                       ((uint32_t)p[3] << 24);
        // Issued addresses only, ascending: self-pay is never in a viewing key, and
        // one encoding per key set keeps the id stable.
        if (entry.nIndex >= PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES ||
            (i > 0 && entry.nIndex <= record.vEntries.back().nIndex))
        {
            strErrorOut = "IV5 viewing key entries are out of range or out of order";
            return false;
        }
        entry.vchViewSecret.assign(p + 4, p + 36);
        entry.vchSpendPublic.assign(p + 36, p + 68);
        entry.vchViewPublic.assign(p + 68, p + 100);
        record.vEntries.push_back(entry);
    }
    OPENSSL_cleanse(&vch[0], vch.size());
    recordOut = record;
    return true;
}

bool VerifyPrivacyVNextViewKeyEntry(uint8_t nNetwork, const uint256& hashGenesis,
                                    const CPrivacyVNextViewKeyEntry& entry,
                                    std::string& strErrorOut)
{
    strErrorOut.clear();
    if (!entry.IsWellFormed())
    {
        strErrorOut = "IV5 viewing key entry is malformed";
        return false;
    }
    PrivacyVNextDigest genesis, spendPublic, viewPublic, viewSecret, zero;
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);
    std::memcpy(spendPublic.data(), &entry.vchSpendPublic[0], 32);
    std::memcpy(viewPublic.data(), &entry.vchViewPublic[0], 32);
    std::memcpy(viewSecret.data(), &entry.vchViewSecret[0], 32);
    zero.fill(0);
    // Small canonical scalars: the probe only has to open, never to be private.
    PrivacyVNextDigest outgoing, noteEphemeral, tweakEphemeral, y, mask, context;
    outgoing.fill(0);
    noteEphemeral.fill(0);
    tweakEphemeral.fill(0);
    y.fill(0);
    mask.fill(0);
    context.fill(0x5a);
    outgoing[0] = 11;
    noteEphemeral[0] = 13;
    tweakEphemeral[0] = 17;
    y[0] = 19;
    mask[0] = 23;

    PrivacyVNextEncryptedOutput probe;
    std::string strError;
    if (!EncryptPrivacyVNextNote(nNetwork, 0, 0, genesis, spendPublic, viewPublic, outgoing,
                                 noteEphemeral, tweakEphemeral, 1, y, mask, context, probe,
                                 strError))
    {
        strErrorOut = strprintf("IV5 viewing key entry %u names an invalid address: %s",
                                entry.nIndex, strError.c_str());
        return false;
    }
    PrivacyVNextEncryptedNote note;
    note.nOutputIndex = 0;
    note.genesis = genesis;
    note.leafO = probe.leaf.owner;
    note.leafC = probe.leaf.commitment;
    note.noteEphemeral = probe.noteEphemeral;
    note.tweakEphemeral = probe.tweakEphemeral;
    note.inputContext = context;
    note.vchCiphertext = probe.vchRecipientCiphertext;
    PrivacyVNextScannedNote scanned;
    const bool fOpened = ScanPrivacyVNextNote(PRIVACY_VNEXT_SCAN_VIEW_ONLY, nNetwork, 0, note,
                                              viewSecret, zero, scanned, strError);
    OPENSSL_cleanse(viewSecret.data(), viewSecret.size());
    if (!fOpened || scanned.nAmount != 1 || scanned.recipientSpend != spendPublic ||
        scanned.recipientView != viewPublic)
    {
        strErrorOut = strprintf("IV5 viewing key entry %u: the view secret does not open "
                                "notes paid to its address", entry.nIndex);
        return false;
    }
    return true;
}

bool CWallet::ExportPrivacyVNextViewKey(const std::string& strAddress,
                                        CPrivacyVNextViewKeyRecord& recordOut,
                                        std::vector<std::string>& vAddressesOut,
                                        std::string& strErrorOut) const
{
    recordOut.SetNull();
    vAddressesOut.clear();
    strErrorOut.clear();

    const uint8_t nNetwork = PrivacyVNextNetworkId();
    PrivacyVNextAddressComponents wanted;
    const bool fOne = !strAddress.empty();
    if (fOne && !DecodePrivacyVNextAddress(strAddress, nNetwork, wanted, strErrorOut))
    {
        strErrorOut = "not an IV5 address on this network: " + strErrorOut;
        return false;
    }

    PrivacyVNextDigest seed;
    bool fHasSeedRecord = false;
    if (!ReadPrivacyVNextScanSeed(seed, fHasSeedRecord))
    {
        strErrorOut = fHasSeedRecord ? "the IV5 seed is locked; unlock the wallet first"
                                     : "this wallet has no IV5 seed";
        return false;
    }
    PrivacyVNextDigest genesis;
    const uint256 hashGenesis = GetGenesisBlockHash();
    std::memcpy(genesis.data(), hashGenesis.begin(), 32);

    uint32_t nIssued = GetPrivacyVNextScanIndexCount();
    if (nIssued > PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES)
        nIssued = PRIVACY_VNEXT_MAX_ISSUED_ADDRESSES;

    CPrivacyVNextViewKeyRecord record;
    record.nNetwork = nNetwork;
    record.hashGenesis = hashGenesis;
    bool fOk = true;
    for (uint32_t i = 0; i < nIssued; ++i)
    {
        PrivacyVNextDerivedKeys keys;
        if (!DerivePrivacyVNextKeys(seed, genesis, i, nNetwork, 0, keys, strErrorOut))
        {
            strErrorOut = "IV5 key derivation failed: " + strErrorOut;
            fOk = false;
            break;
        }
        if (fOne && (keys.spendPublic != wanted.spendPublic ||
                     keys.viewPublic != wanted.viewPublic))
            continue;
        CPrivacyVNextViewKeyEntry entry;
        entry.nIndex = i;
        entry.vchViewSecret.assign(keys.viewSecret.begin(), keys.viewSecret.end());
        entry.vchSpendPublic.assign(keys.spendPublic.begin(), keys.spendPublic.end());
        entry.vchViewPublic.assign(keys.viewPublic.begin(), keys.viewPublic.end());
        record.vEntries.push_back(entry);
        if (fOne)
            break;
    }
    OPENSSL_cleanse(seed.data(), seed.size());
    if (!fOk)
        return false;
    if (record.vEntries.empty())
    {
        strErrorOut = "that address was not issued by this wallet's IV5 seed";
        return false;
    }
    for (size_t i = 0; i < record.vEntries.size(); ++i)
    {
        PrivacyVNextAddressComponents components;
        components.nNetwork = nNetwork;
        components.nAddressType = 0;
        std::memcpy(components.spendPublic.data(), &record.vEntries[i].vchSpendPublic[0], 32);
        std::memcpy(components.viewPublic.data(), &record.vEntries[i].vchViewPublic[0], 32);
        std::string strEncoded;
        if (!EncodePrivacyVNextAddress(components, strEncoded, strErrorOut))
            return false;
        vAddressesOut.push_back(strEncoded);
    }
    recordOut = record;
    return true;
}

bool CWallet::ImportPrivacyVNextViewKey(const CPrivacyVNextViewKeyRecord& record,
                                        uint256& idOut, bool& fNewOut,
                                        std::string& strErrorOut)
{
    idOut = 0;
    fNewOut = false;
    strErrorOut.clear();
    if (record.nVersion != PRIVACY_VNEXT_VIEWKEY_VERSION || record.vEntries.empty())
    {
        strErrorOut = "IV5 viewing key record is malformed";
        return false;
    }
    for (size_t i = 0; i < record.vEntries.size(); ++i)
        if (!VerifyPrivacyVNextViewKeyEntry(record.nNetwork, record.hashGenesis,
                                            record.vEntries[i], strErrorOut))
            return false;

    const uint256 id = PrivacyVNextViewKeyId(record);
    LOCK(cs_shielded);
    idOut = id;
    if (mapPrivacyVNextViewKeys.count(id))
        return true;
    CPrivacyVNextViewKeyRecord stored = record;
    stored.nTimeImported = GetTime();
    if (fFileBacked && !CWalletDB(strWalletFile).WritePrivacyVNextViewKey(id, stored))
    {
        strErrorOut = "could not write the IV5 viewing key to the wallet";
        return false;
    }
    mapPrivacyVNextViewKeys[id] = stored;
    fNewOut = true;
    return true;
}

int64_t CWallet::GetPrivacyVNextWatchOnlyBalance() const
{
    LOCK(cs_shielded);
    int64_t nTotal = 0;
    for (size_t i = 0; i < vPrivacyVNextWatchNotes.size(); ++i)
    {
        const CPrivacyVNextWatchNote& watch = vPrivacyVNextWatchNotes[i];
        // A key for this wallet's own addresses: the note is already counted as owned.
        bool fOwned = false;
        for (size_t n = 0; !fOwned && n < vPrivacyVNextNotes.size(); ++n)
            fOwned = vPrivacyVNextNotes[n].txhash == watch.txhash &&
                     vPrivacyVNextNotes[n].nOutputIndex == watch.nOutputIndex;
        if (fOwned)
            continue;
        if (watch.nAmount > (uint64_t)std::numeric_limits<int64_t>::max() - nTotal)
            return std::numeric_limits<int64_t>::max();
        nTotal += (int64_t)watch.nAmount;
    }
    return nTotal;
}

bool CWallet::ApplyPrivacyVNextWatchBlock(const CBlock& block,
                                          const std::set<uint256>& setDAGSkippedTxs,
                                          const CBlockIndex* pindex,
                                          std::string& strErrorOut)
{
    AssertLockHeld(cs_shielded);
    strErrorOut.clear();
    if (mapPrivacyVNextViewKeys.empty() || !pindex)
        return true;

    // One key per distinct address across every imported viewing key.
    std::vector<PrivacyVNextScanKey> vKeys;
    std::vector<std::pair<uint256, const CPrivacyVNextViewKeyEntry*> > vOwners;
    std::set<std::vector<unsigned char> > setSeen;
    for (std::map<uint256, CPrivacyVNextViewKeyRecord>::const_iterator it =
             mapPrivacyVNextViewKeys.begin();
         it != mapPrivacyVNextViewKeys.end(); ++it)
    {
        for (size_t i = 0; i < it->second.vEntries.size(); ++i)
        {
            const CPrivacyVNextViewKeyEntry& entry = it->second.vEntries[i];
            if (!entry.IsWellFormed() || !setSeen.insert(entry.vchViewPublic).second)
                continue;
            PrivacyVNextScanKey key;
            std::memcpy(key.scanSecret.data(), &entry.vchViewSecret[0], 32);
            vKeys.push_back(key);
            vOwners.push_back(std::make_pair(it->first, &entry));
        }
    }
    if (vKeys.empty())
        return true;

    const uint8_t nNetwork = PrivacyVNextNetworkId();
    std::vector<CPrivacyVNextWatchNote> vNew;
    bool fOk = true;
    std::vector<CTransaction> vAppliedStorage;
    bool fAppliedFiltered = false;
    const std::vector<CTransaction>* pvApplied =
        GetAppliedTxs(block, pindex, setDAGSkippedTxs, vAppliedStorage, fAppliedFiltered);
    if (!pvApplied)
    {
        strErrorOut = "IV5 wallet scan: a merged tx's carrying block is unreadable";
        return false;
    }
    const std::vector<CTransaction>& vApplied = *pvApplied;
    const std::set<uint256> setNoSkips;
    const std::set<uint256>& setAppliedSkips = fAppliedFiltered ? setNoSkips : setDAGSkippedTxs;
    for (unsigned int t = 0; fOk && t < vApplied.size(); ++t)
    {
        const CTransaction& tx = vApplied[t];
        if (!tx.IsPrivacyVNext() || !tx.privacyVNext.IsPresent())
            continue;
        if (setAppliedSkips.count(tx.GetHash()))
            continue;
        const uint256 hashTx = tx.GetHash();
        for (size_t nStart = 0; fOk && nStart < vKeys.size();
             nStart += PRIVACY_VNEXT_MAX_SCAN_KEYS)
        {
            const size_t nEnd = std::min(vKeys.size(),
                                         nStart + (size_t)PRIVACY_VNEXT_MAX_SCAN_KEYS);
            const std::vector<PrivacyVNextScanKey> vChunk(vKeys.begin() + nStart,
                                                          vKeys.begin() + nEnd);
            std::vector<PrivacyVNextScanMatch> vMatches;
            std::vector<PrivacyVNextDigest> vKeyImages;
            uint8_t nOutputCount = 0;
            std::string strScanError;
            if (!ScanPrivacyVNextPayload(PRIVACY_VNEXT_SCAN_VIEW_ONLY, nNetwork, 0,
                                         (uint32_t)tx.nVersion, tx.privacyVNext.vchPayload,
                                         vChunk, vMatches, vKeyImages, nOutputCount,
                                         strScanError))
            {
                strErrorOut = "IV5 watch-only scan failed: " + strScanError;
                fOk = false;
                break;
            }
            for (size_t m = 0; m < vMatches.size(); ++m)
            {
                const size_t k = nStart + vMatches[m].nKeyIndex;
                if (k >= nEnd)
                {
                    strErrorOut = "IV5 watch-only scan returned a key outside its list";
                    fOk = false;
                    break;
                }
                const std::vector<unsigned char> vchOwner(vMatches[m].leaf.owner.begin(),
                                                          vMatches[m].leaf.owner.end());
                bool fDuplicate = false;
                for (size_t n = 0; !fDuplicate && n < vPrivacyVNextWatchNotes.size(); ++n)
                    fDuplicate = (vPrivacyVNextWatchNotes[n].txhash == hashTx &&
                                  vPrivacyVNextWatchNotes[n].nOutputIndex ==
                                      vMatches[m].nOutputIndex) ||
                                 vPrivacyVNextWatchNotes[n].vchOwner == vchOwner;
                for (size_t n = 0; !fDuplicate && n < vNew.size(); ++n)
                    fDuplicate = (vNew[n].txhash == hashTx &&
                                  vNew[n].nOutputIndex == vMatches[m].nOutputIndex) ||
                                 vNew[n].vchOwner == vchOwner;
                if (fDuplicate)
                    continue;

                CPrivacyVNextWatchNote watch;
                watch.txhash = hashTx;
                watch.nOutputIndex = vMatches[m].nOutputIndex;
                watch.nHeight = pindex->nHeight;
                watch.nAmount = vMatches[m].nAmount;
                watch.nKeyIndex = vOwners[k].second->nIndex;
                watch.viewKeyId = vOwners[k].first;
                watch.vchOwner = vchOwner;
                watch.vchCommitment.assign(vMatches[m].leaf.commitment.begin(),
                                           vMatches[m].leaf.commitment.end());
                watch.vchSpendPublic.assign(vMatches[m].recipientSpend.begin(),
                                            vMatches[m].recipientSpend.end());
                watch.vchViewPublic.assign(vMatches[m].recipientView.begin(),
                                           vMatches[m].recipientView.end());
                vNew.push_back(watch);
            }
        }
    }
    for (size_t i = 0; i < vKeys.size(); ++i)
        OPENSSL_cleanse(vKeys[i].scanSecret.data(), vKeys[i].scanSecret.size());
    if (!fOk)
        return false;
    if (vNew.empty())
        return true;

    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.TxnBegin())
        {
            strErrorOut = "could not begin the IV5 watch-note transaction";
            return false;
        }
        for (size_t i = 0; i < vNew.size(); ++i)
        {
            if (!walletdb.WritePrivacyVNextWatchNote(vNew[i]))
            {
                walletdb.TxnAbort();
                strErrorOut = "failed to persist an IV5 watch note";
                return false;
            }
        }
        if (!walletdb.TxnCommit())
        {
            strErrorOut = "failed to commit the IV5 watch-note transaction";
            return false;
        }
    }
    vPrivacyVNextWatchNotes.insert(vPrivacyVNextWatchNotes.end(), vNew.begin(), vNew.end());
    return true;
}

bool CWallet::DisconnectPrivacyVNextWatchNotes(const std::set<uint256>& setTxHashes,
                                               std::string& strErrorOut)
{
    AssertLockHeld(cs_shielded);
    strErrorOut.clear();
    std::vector<size_t> vDrop;
    for (size_t n = 0; n < vPrivacyVNextWatchNotes.size(); ++n)
        if (setTxHashes.count(vPrivacyVNextWatchNotes[n].txhash))
            vDrop.push_back(n);
    if (vDrop.empty())
        return true;
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile, "r+");
        if (!walletdb.TxnBegin())
        {
            strErrorOut = "could not begin the IV5 watch-note disconnect transaction";
            return false;
        }
        for (size_t i = 0; i < vDrop.size(); ++i)
        {
            const CPrivacyVNextWatchNote& watch = vPrivacyVNextWatchNotes[vDrop[i]];
            if (!walletdb.ErasePrivacyVNextWatchNote(watch.txhash, watch.nOutputIndex))
            {
                walletdb.TxnAbort();
                strErrorOut = "failed to erase a disconnected IV5 watch note";
                return false;
            }
        }
        if (!walletdb.TxnCommit())
        {
            strErrorOut = "failed to commit the IV5 watch-note disconnect transaction";
            return false;
        }
    }
    for (size_t i = vDrop.size(); i-- > 0;)
        vPrivacyVNextWatchNotes.erase(vPrivacyVNextWatchNotes.begin() + vDrop[i]);
    return true;
}

bool CWallet::RescanPrivacyVNextWatchBlocks(int nFromHeight, int& nBlocksOut,
                                            std::string& strErrorOut)
{
    nBlocksOut = 0;
    strErrorOut.clear();
    if (nFromHeight < 0)
        nFromHeight = 0;
    {
        LOCK(cs_shielded);
        if (mapPrivacyVNextViewKeys.empty())
            return true;
    }

    CBlockIndex* pindex = NULL;
    {
        LOCK(cs_main);
        if (!pindexBest)
        {
            strErrorOut = "IV5 watch rescan cannot run without a best-chain tip";
            return false;
        }
        pindex = pindexGenesisBlock;
        while (pindex && pindex->nHeight < nFromHeight)
            pindex = pindex->pnext;
    }

    int nStaleRetries = 0;
    while (pindex && !fShutdown)
    {
        uint64_t nDisconnectCount = 0;
        {
            LOCK2(cs_main, cs_shielded);
            if (!pindex->IsInMainChain())
            {
                const int nHeight = pindex->nHeight;
                if (!pindexBest || nHeight > pindexBest->nHeight)
                {
                    pindex = NULL;
                    break;
                }
                CBlockIndex* pindexMain = pindexBest;
                while (pindexMain && pindexMain->nHeight > nHeight)
                    pindexMain = pindexMain->pprev;
                pindex = pindexMain;
                continue;
            }
            nDisconnectCount = nPrivacyVNextDisconnectCount;
        }

        if (pindex->nHeight >= FORK_HEIGHT_SHIELDED &&
            IsBoundaryBActiveAtHeight(pindex->nHeight))
        {
            CBlock block;
            if (!block.ReadFromDisk(pindex, true) ||
                block.GetHash() != pindex->GetBlockHash())
            {
                strErrorOut = strprintf("IV5 watch rescan could not read block %d",
                                        pindex->nHeight);
                return false;
            }
            std::set<uint256> setDAGSkippedTxs;
            if (!ReadConnectTimeDAGSkippedTxs(block, pindex, setDAGSkippedTxs, strErrorOut))
                return false;
            {
                LOCK(cs_shielded);
                if (nDisconnectCount != nPrivacyVNextDisconnectCount)
                {
                    // The block may have left the chain after the check; look again.
                    if (++nStaleRetries > 64)
                    {
                        strErrorOut = strprintf("IV5 watch rescan could not settle block %d",
                                                pindex->nHeight);
                        return false;
                    }
                    continue;
                }
                if (!ApplyPrivacyVNextWatchBlock(block, setDAGSkippedTxs, pindex,
                                                 strErrorOut))
                    return false;
            }
            nStaleRetries = 0;
            nBlocksOut++;
        }
        {
            LOCK(cs_main);
            pindex = pindex->pnext;
        }
    }
    if (fShutdown && pindex)
    {
        strErrorOut = "IV5 watch rescan interrupted by shutdown";
        return false;
    }
    return true;
}
