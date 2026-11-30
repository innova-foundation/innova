// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/assign/list_of.hpp> // for 'map_list_of()'
#include <boost/foreach.hpp>

#include "checkpoints.h"

#include "txdb.h"
#include "main.h"
#include "uint256.h"


static const int nCheckpointSpan = nCoinbaseMaturity * 2; // twice of coin maturity is a long enough chain

namespace Checkpoints
{
    //typedef std::map<int, uint256> MapCheckpoints;

    // How many times we expect transactions after the last checkpoint to
    // be slower. This number is a compromise, as it can't be accurate for
    // every system. When reindexing from a fast disk with a slow CPU, it
    // can be up to 20, while when downloading from a slow network with a
    // fast multicore CPU, it won't be much higher than 1.
    static const double SIGCHECK_VERIFICATION_FACTOR = 5.0;

    struct CCheckpointData {
        const MapCheckpoints *mapCheckpoints;
        int64_t nTimeLastCheckpoint;
        int64_t nTransactionsLastCheckpoint;
        double fTransactionsPerDay;
    };

    //
    // What makes a good checkpoint block?
    // + Is surrounded by blocks with reasonable timestamps
    //   (no blocks before with a timestamp after, none after with
    //    timestamp before)
    // + Contains no strange transactions
    //
    MapCheckpoints mapCheckpoints =
        boost::assign::map_list_of
        ( 0,       uint256("0x000009bd42d259eb7031ae4f634aede1a690da795e5529786a72c3cd6d989995") )
        ( 2000,    uint256("0x000000007e4fbd38a6072a2725273901d2eafdadbe9ce2e28f22882db6e76817") )
        ( 5000,    uint256("0x0000000090efedc86969fcd821ee8fdde179796547a4bd07c643800d75c1ddbd") )
        ( 10000,   uint256("0x00000000026e6c5aca75f2c3b288f5f68907dbf7fe4525cc39bffc3d40234984") )
        ( 20000,   uint256("0x00000000078317bdc2930e6918491529b42dc399e7d291b5cf1add64afcdce20") )
        ( 30000,   uint256("0x05f89e228fbf708ca70539f8725835c70dbe726cb400a6417ddd1e456008fe96") )
        ( 50000,   uint256("0x00000000062440c503446206ea2b49472b5096dfdcbfa94fd2d60ac2babe7f8d") )
        ( 75000,   uint256("0xa18904ad0c2997b421e1e71375f5d0195d40a0bf5672ce63e387d8d0a794134d") )
        ( 90000,   uint256("0xb173dd04c9a979196bf2eb35764214464ef418013c7cb9306bf1a421865c8d7a") )
        ( 100000,  uint256("0xf20e568304e357a1b47edb451ddeaaa60c41ce16cedc7b3b203cd0b29052955d") )
        ( 150000,  uint256("0xa6396410d82ddb43420d61e8aaa6e99549cc0309517d72b09d26eccda40ac440") )
        ( 200000,  uint256("0x83aff3e1e000dd4429fe6e43fba3d6a18fc1fcdb82088c347851457a00164779") )
        ( 300000,  uint256("0x035f2afd77f628d533e0445bc615deeff181d0618a1857b59328a9828614d1e5") )
        ( 400000,  uint256("0xbc36f854e8a329704dee481edd1ffeb1bcc7fe00b0dcd0e2273ff59510fcff5d") )
        ( 500000,  uint256("0x597cb4a8b906c4a68c91d68b7315c2d22a3374cbbe1f8dd51f7fc1d26ffa39f8") )
        ( 600000,  uint256("0x2bafd6a6b6013062d2e13ec848b31cc051f6b77ef6894689110929a52fde4743") )
        ( 700000,  uint256("0x1a6e5dbcb406c34f93ec89d7dd26cbc97b89b9cb97312d2c08d23fdc92d42a0e") )
        ( 800000,  uint256("0x000dee38aaf0072e3ef0813e8ee55b7621d04f2ffe30198e715fceef47d2accf") )
        ( 900000,  uint256("0x4f71ab6407626c619e5d2dfcd528da4a8fc8fec35f08ff151059ac27ccc87f78") )
        ( 1000000, uint256("0x4e9e1d81e2eac234189d293608b6873b1f341158278e8a3ecaebfa9cf5b04a54") )
        ( 1100000, uint256("0x4dd971be6ab9087558f9870b46361a0a846270525b3af49dedcacc8ae16fbca7") )
        ( 1110000, uint256("0x5368ef0d8c9c931137b129ac729df887de41be6ee1e2d3cb37a214baf5ea1203") )
        ( 1120000, uint256("0x803877c47a918f136c04f2cd3e2e06ec892e4e125a999ce8cdb35ad7f8b8ff50") )
        ( 1130000, uint256("0x077eae09473d73956e0da6452b569d0cabbddeea7657351b115551df44b4b34c") )
        ( 1140000, uint256("0x36676d18d540a72a0c3a94e408405a2a4dcc53fbeeba17809189568a8be08cb3") )
        ( 1150000, uint256("0xf86cc40fb6ff191e577e9386f7d9dba56fd34c5183ac372647b93cc7428a2553") )
        ( 1160000, uint256("0x06b9dac23681f4eb66cd2269259c449b1cd8b938bae8f6a73dbf57d154d2492b") )
        ( 1170000, uint256("0x1b5e51d5b548e7e47d2f70b866bcbfc9558420b82fd016f97d5663a60aabbe94") )
        ( 1108000, uint256("0xc94f1deedee3413ea301b78d15b46e53a6ff1eaee110fceb1b0fec51f202a307") )
        ( 1190000, uint256("0x18dd50254ef59d8ac1987e39af097c24be959abefd12d43027860e9f944ba677") )
        ( 1200000, uint256("0x879fe371bbe58f9b333b99ebf6403d438fe3be4a8f19e599e5aebd87674be54a") )
        ( 1210000, uint256("0x8bd87d74bc13df35504c4b8d5d091a9ff25111e0b78f5f694b0b66b591a7de9b") )
        ( 1500000, uint256("0x188abe5b815d27f3d02ba59efc8b600ff21607a27d29bed5c2e5cc996b702b04") )
        ( 1750000, uint256("0xf702251416b21ac460830b469367d90aa493007b3c1f2ae5bd6cd605e80c2403") )
        ( 1840000, uint256("0x69c472731a4d4815f1689b571c0943068be7e074d71083d280a0d83538c40b2e") )
        ( 1848418, uint256("0x5c4effd70e19cbe733119a21578121f74f88013ea7843d0a1bc77d31f82062da") )
        ( 1848420, uint256("0x414eedde45efae3607abd5daa800b16a5a8e4e0da6349c3cd50273bbed4aed90") )
        ( 2000000, uint256("0x9ecac25841b459effd32198d8b315a90266cafd80d2e137b7d212df4b955afd5") )
        ( 2250000, uint256("0x00000000020bd81f16b6735604e1cfcfdc48e33452fb1efbe12f0b57d291b1f6") )
        ( 2500000, uint256("0x000000000789135978f2518fffe7f7e1c514713ffffa4b6377097a74b41d85fe") )
        ( 2750000, uint256("0x00000000487bc235e814fa7449a4ddd4fe8e3a952be2e85e224cbf6e0dba7801") )
        ( 3000000, uint256("0x000000000371241dd6d41b824653a2bcfcf245cef68103e2627c4db900d3a057") )
        ( 4000000, uint256("0x0000000017616bc0c07d126eee9148634ba408772e06a0423f8d08da3458c7dd") )
        ( 4250000, uint256("0x00000000049b6e69fc658a8031fb6f56b87c46dd06680ed979898cf002be7d03") )
        ( 4500000, uint256("0x00000000090633f2e4c2c69ee88c441b44e4c4e93ebbe82e2804e49b06dd6bb8") )
        ( 4750000, uint256("0x00000007975cd663b5fe9e846a6da1ce1a82fb38962a2c81fe1c2dcf5217d10a") )
        ( 5000000, uint256("0x00000000fe96fc559e716b99d3ba4fafbb961154b3f9a73d5ad30db22a0d860a") )
        ( 5250000, uint256("0xc733eb696b8444fb8a9bdb59aca0e6b233fd9e20450b152de574590b0343934a") )
        ( 5500000, uint256("0x00000000ae6f26383b0cd2dc97599249cddb0fc660817ab6a267d1cd739dab57") )
        ( 5750000, uint256("0x00000000c4b7a28e0fb2b69a23a886a13841d107461373c63f7d90e56fad2864") )
        ( 6000000, uint256("0x00000003da828e507f76dfdcd210ec60c1badf55c9320119631328eec3a9302c") )
        ( 6250000, uint256("0x000000d85b4e0798609a31c9e9272e0e1f776cc9ce61d2bc516eaba2068685f0") )
        ( 6500000, uint256("0x0000000072362d64a180a6f36407b0b0ba014d9146d7e67899a6b6a42643d38f") )
        ( 6750000, uint256("0x000000a86c88b161a6c013963911d4bcd5e6a65fd7ba81c3474f5cfa1a384c64") )
        ( 7750000, uint256("0x00000000523d02837bf00acee580aa7e4443b6da34929b8b2caa7116e10c353a") )
        ( 8880000, uint256("0x0000008fd4f2f945d7dbba10cd54a3a18668e2100da7be4dd11a5db22307ede0") )
        ( 8939040, uint256("0x0000021d93edebd93478f16c4cb4e7dafb9ba2e5490e7a1036ba71f6bc6df1c8") )
	;

  static const CCheckpointData data = {
        &mapCheckpoints,
        1795960509, // * UNIX timestamp of last checkpoint block (8,939,040)
        10460000,   // * approximate transactions up to the last checkpoint (progress estimate only)
        5000.0      // * estimated number of transactions per day after checkpoint
    };

    // TestNet has no checkpoints
    MapCheckpoints mapCheckpointsTestnet =
        boost::assign::map_list_of
        ( 0, hashGenesisBlockTestNet )
    ;

    static const CCheckpointData dataTestnet = {
        &mapCheckpointsTestnet,
        1779753600,
        0,
        0
    };

    // Regtest has no pinned hashes; falling through to the mainnet map rejected regtest block 2000.
    MapCheckpoints mapCheckpointsRegtest =
        boost::assign::map_list_of
        ( 0, hashGenesisBlockRegTest )
    ;

    static const CCheckpointData dataRegtest = {
        &mapCheckpointsRegtest,
        0,
        0,
        0
    };

    static MapCheckpoints& ActiveCheckpoints()
    {
        if (fRegTest)
            return mapCheckpointsRegtest;
        if (fTestNet)
            return mapCheckpointsTestnet;
        return mapCheckpoints;
    }

    const CCheckpointData &Checkpoints() {
        if (fRegTest)
            return dataRegtest;
        else if (fTestNet)
            return dataTestnet;
        else
            return data;
    }

    bool CheckHardened(int nHeight, const uint256& hash)
    {
        MapCheckpoints& checkpoints = ActiveCheckpoints();

        MapCheckpoints::const_iterator i = checkpoints.find(nHeight);
        if (i == checkpoints.end()) return true;
        return hash == i->second;
    }

    bool CheckHardenedChain(const MapCheckpoints& checkpoints, int nDagFork,
                            const CBlockIndex* pindexPrev, int nHeight, const uint256& hash)
    {
        for (MapCheckpoints::const_iterator it = checkpoints.begin(); it != checkpoints.end(); ++it)
        {
            if (it->first > nHeight)
                break;
            if (it->first < nDagFork)
            {
                if (it->first == nHeight && hash != it->second)
                    return false;
                continue;
            }
            if (it->first == nHeight)
                continue;
            // From the DAG fork a height has siblings: only the selected-parent chain is pinned.
            const CBlockIndex* pAncestor = pindexPrev ? pindexPrev->GetAncestor(it->first) : NULL;
            if (pAncestor && pAncestor->GetBlockHash() != it->second)
                return false;
        }
        return true;
    }

    bool CheckHardenedChain(const CBlockIndex* pindexPrev, int nHeight, const uint256& hash)
    {
        return CheckHardenedChain(ActiveCheckpoints(), FORK_HEIGHT_DAG, pindexPrev, nHeight, hash);
    }

    // The network's own map. Regtest read the mainnet height here, which is above any
    // regtest chain, so every regtest block skipped script verification and a reorg
    // never returned disconnected transactions to the mempool.
    int GetTotalBlocksEstimate()
    {
        MapCheckpoints& checkpoints = ActiveCheckpoints();

        if (checkpoints.empty())
            return 0;
        return checkpoints.rbegin()->first;
    }

    bool IsCheckpointedAncestor(const MapCheckpoints& checkpoints,
                                const std::map<uint256, CBlockIndex*>& mapIndex,
                                const CBlockIndex* pindex)
    {
        if (pindex == NULL || checkpoints.empty())
            return false;
        // Only up to the highest checkpoint in the index, and only on its ancestry.
        for (MapCheckpoints::const_reverse_iterator it = checkpoints.rbegin(); it != checkpoints.rend(); ++it)
        {
            std::map<uint256, CBlockIndex*>::const_iterator mi = mapIndex.find(it->second);
            if (mi == mapIndex.end() || mi->second == NULL || mi->second->nHeight != it->first)
                continue;
            if (pindex->nHeight > it->first)
                return false;
            return mi->second->GetAncestor(pindex->nHeight) == pindex;
        }
        return false;
    }

    bool IsCheckpointedAncestor(const CBlockIndex* pindex)
    {
        return IsCheckpointedAncestor(ActiveCheckpoints(), mapBlockIndex, pindex);
    }

    CBlockIndex* GetLastCheckpoint(const std::map<uint256, CBlockIndex*>& mapBlockIndex)
    {
        MapCheckpoints& checkpoints = ActiveCheckpoints();

        BOOST_REVERSE_FOREACH(const MapCheckpoints::value_type& i, checkpoints)
        {
            const uint256& hash = i.second;
            std::map<uint256, CBlockIndex*>::const_iterator t = mapBlockIndex.find(hash);
            if (t != mapBlockIndex.end())
                return t->second;
        }
        return NULL;
    }

    // Last hardened checkpoint on the active chain.
    static const CBlockIndex* LastHardenedInMainChain()
    {
        MapCheckpoints& checkpoints = ActiveCheckpoints();
        BOOST_REVERSE_FOREACH(const MapCheckpoints::value_type& i, checkpoints)
        {
            std::map<uint256, CBlockIndex*>::const_iterator t = mapBlockIndex.find(i.second);
            if (t != mapBlockIndex.end() && t->second->IsInMainChain())
                return t->second;
        }
        return NULL;
    }

    const CBlockIndex* AutoSelectSyncCheckpoint()
    {
        const CBlockIndex *pindex = pindexBest;
        if (!pindex)
            return pindexGenesisBlock;
        // Search backward for a block within max span and maturity window
        while (pindex->pprev && (pindex->GetBlockTime() + nCheckpointSpan * nTargetSpacing > pindexBest->GetBlockTime() || pindex->nHeight + nCheckpointSpan > pindexBest->nHeight))
            pindex = pindex->pprev;
        return pindex;
    }

    // Check the chain this block is going to attach to is valid past maturity
    bool CheckSync(const uint256& hashBlock, const CBlockIndex* pindexPrev)
    {
        if (fTestNet) return true; // Testnet has no checkpoints
        int nHeight = pindexPrev->nHeight + 1;
        if (IsInitialBlockDownload()) { // Do a basic check if we are catching up
            const CBlockIndex* pindexSync = AutoSelectSyncCheckpoint();
            if (nHeight <= pindexSync->nHeight){
                return false; // lower height than auto checkpoint
            }
            return true;
        } else {
            const CBlockIndex* pindexSync = LastHardenedInMainChain();
            if (!pindexSync)
                return true;
            const uint256 hashSync = pindexSync->GetBlockHash();

            if (nHeight > pindexSync->nHeight)
            {
                const CBlockIndex* pindex = pindexPrev;
                while (pindex->nHeight > pindexSync->nHeight)
                    if (!(pindex = pindex->pprev))
                        return error("CheckSync: pprev null - block index structure failure");
                if (pindex->nHeight < pindexSync->nHeight || pindex->GetBlockHash() != hashSync)
                    return false; // only descendant of the checkpoint can pass
            };

            if (nHeight == pindexSync->nHeight && hashBlock != hashSync)
                return false;
            if (nHeight < pindexSync->nHeight && !mapBlockIndex.count(hashBlock))
                return false;
            return true;
        }
    }
}
