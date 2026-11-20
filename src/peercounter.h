// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef INNOVA_PEERCOUNTER_H
#define INNOVA_PEERCOUNTER_H

#include <map>
#include <stddef.h>
#include <stdint.h>

// Per-peer counters bounded by evicting the least recently touched entry.
template <typename K>
class CBoundedPeerCounter
{
    struct Entry { int nCount; uint64_t nSeq; };
    std::map<K, Entry> mapEntries;
    std::map<uint64_t, K> mapBySeq;
    uint64_t nNextSeq;
    size_t nMax;

public:
    explicit CBoundedPeerCounter(size_t nMaxIn) : nNextSeq(0), nMax(nMaxIn ? nMaxIn : 1) {}

    int Get(const K& key) const
    {
        typename std::map<K, Entry>::const_iterator it = mapEntries.find(key);
        return it == mapEntries.end() ? 0 : it->second.nCount;
    }

    int Increment(const K& key)
    {
        typename std::map<K, Entry>::iterator it = mapEntries.find(key);
        if (it == mapEntries.end())
        {
            if (mapEntries.size() >= nMax)
            {
                typename std::map<uint64_t, K>::iterator oldest = mapBySeq.begin();
                mapEntries.erase(oldest->second);
                mapBySeq.erase(oldest);
            }
            Entry entry = { 0, 0 };
            it = mapEntries.insert(std::make_pair(key, entry)).first;
        }
        else
            mapBySeq.erase(it->second.nSeq);
        it->second.nSeq = nNextSeq++;
        mapBySeq[it->second.nSeq] = key;
        return ++it->second.nCount;
    }

    void Clear()
    {
        mapEntries.clear();
        mapBySeq.clear();
    }

    size_t Size() const { return mapEntries.size(); }
};

#endif
