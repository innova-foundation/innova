// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "dagknight.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <unordered_map>

namespace dagknight {

const char* StatusName(Status s)
{
    switch (s)
    {
    case OK: return "ok";
    case TIMEOUT: return "timeout";
    case MEMORY: return "memory";
    case BUDGET: return "budget";
    default: return "invalid";
    }
}

namespace {

typedef uint64_t u64;
typedef std::chrono::steady_clock clk;

struct Abort
{
    Status status;
    std::string strWhy;
};

inline int pc(u64 x) { return __builtin_popcountll(x); }
long isqrtl_(long k)
{
    long r = (long)std::sqrt((double)k);
    while (r * r > k) r--;
    while ((r + 1) * (r + 1) <= k) r++;
    return r;
}

// Port of dk-spec proto/dk.cpp modes innova (N1-N4) and innova_r5 (N1-N3), checked against dagknight_ref.py.
struct DK
{
    int W, cap, n = 0, kmax;
    std::vector<u64> bcStamp, acBuf;
    std::vector<int> bcCnt;
    u64 stamp = 0;
    std::vector<u64> pastB, futB, chainB;
    std::vector<std::vector<int>> parents;
    std::vector<u64> hash;
    std::vector<int64_t> npast;
    std::vector<int> sp, depth;
    std::vector<std::vector<Level>> trace;
    struct Col
    {
        size_t blues, chain;
        int nb, bmax;
        bool sat;
        std::vector<int> kids;
        bool frozen;
    };
    bool satOpt = false, incr = false, n4 = false;
    std::vector<u64> arena;
    std::vector<Col> cols;
    std::unordered_map<u64, int> memo, memoL, ncaMemo;
    struct UE { int r; long e; std::vector<u64> U, C; bool res; };
    std::unordered_map<u64, std::vector<UE>> umcMemo;
    struct PrevVote { long e = -1; std::vector<u64> U, C; std::vector<int> order; std::vector<char> sign; };
    std::unordered_map<int, PrevVote> prevVote;
    uint64_t kEvals = 0, colourings = 0, votes = 0;
    u64 specW = 0, wMax = 0;
    bool fDeadline = true;

    clk::time_point deadline;
    size_t maxBytes, peakBytes = 0, umcBytes = 0, kidsBytes = 0, pvBytes = 0;
    const std::atomic<bool>* pfAbort = nullptr;
    unsigned ticks = 0;

    DK(int cap_, int kmax_, const Limits& lim) : cap(cap_), kmax(kmax_)
    {
        W = (cap + 63) / 64;
        maxBytes = lim.nMaxBytes;
        pfAbort = lim.pfAbort;
        wMax = lim.nWMax;
        fDeadline = lim.nTimeoutMs > 0;
        deadline = clk::now() + std::chrono::milliseconds(lim.nTimeoutMs);
        if ((size_t)3 * cap * W * 8 > maxBytes) throw Abort{MEMORY, "graph bitsets"};
        pastB.assign((size_t)cap * W, 0);
        futB.assign((size_t)cap * W, 0);
        chainB.assign((size_t)cap * W, 0);
        arena.assign(W, 0);
        cols.push_back({0, 0, 0, -1, false, {}, true});
        parents.push_back({}); hash.push_back(0); npast.push_back(0); sp.push_back(-1); depth.push_back(0);
        trace.push_back({});
        chainB[0] |= 1;
        n = 1;
    }

    size_t Bytes() const
    {
        // 32 bytes per heap block for allocator overhead
        return (pastB.size() * 3 + arena.capacity()) * 8 + cols.capacity() * sizeof(Col) +
               (memo.size() + memoL.size() + ncaMemo.size()) * 48 + umcBytes + kidsBytes + pvBytes +
               prevVote.size() * 64;
    }
    // refuse growth that would cross the limit, before allocating it
    void Need(size_t add)
    {
        size_t b = Bytes() + add;
        peakBytes = std::max(peakBytes, b);
        if (b > maxBytes) throw Abort{MEMORY, "memory limit"};
    }
    template <class V> static size_t Grow(const V& v, size_t extra)
    {
        if (v.size() + extra <= v.capacity()) return 0;
        return std::max(v.capacity(), extra) * sizeof(typename V::value_type);
    }
    void Check()
    {
        Need(0);
        if ((++ticks & 63) != 0) return;
        if (pfAbort && pfAbort->load(std::memory_order_relaxed)) throw Abort{TIMEOUT, "stopped"};
        if (fDeadline && clk::now() > deadline) throw Abort{TIMEOUT, "time limit"};
    }

    u64* past(int b) { return &pastB[(size_t)b * W]; }
    u64* fut(int b) { return &futB[(size_t)b * W]; }
    u64* chain(int b) { return &chainB[(size_t)b * W]; }
    static bool tb(const u64* s, int i) { return (s[i >> 6] >> (i & 63)) & 1; }
    static void sb(u64* s, int i) { s[i >> 6] |= 1ULL << (i & 63); }
    bool keyLess(int a, int b) const { return npast[a] != npast[b] ? npast[a] < npast[b] : hash[a] < hash[b]; }
    void bitsOf(const u64* s, std::vector<int>& out) const
    {
        out.clear();
        for (int w = 0; w < W; w++)
            for (u64 x = s[w]; x; x &= x - 1) out.push_back(w * 64 + __builtin_ctzll(x));
    }
    int antiCount(int x, const u64* s)
    {
        const u64* p = past(x); const u64* f = fut(x);
        int c = 0;
        for (int w = 0; w < W; w++) c += pc(s[w] & ~p[w] & ~f[w]);
        return c - (tb(s, x) ? 1 : 0);
    }

    int add(std::vector<int> ps, u64 h, int forcedSp, int64_t nPast)
    {
        std::sort(ps.begin(), ps.end());
        ps.erase(std::unique(ps.begin(), ps.end()), ps.end());
        int b = n++;
        if (b >= cap) throw Abort{INVALID, "graph capacity"};
        for (int p : ps)
            if (p < 0 || p >= b) throw Abort{INVALID, "parent order"};
        u64* P = past(b);
        for (int p : ps) { const u64* pp = past(p); for (int w = 0; w < W; w++) P[w] |= pp[w]; sb(P, p); }
        parents.push_back(ps); hash.push_back(h);
        int c = 0;
        for (int w = 0; w < W; w++) c += pc(P[w]);
        npast.push_back(nPast >= 0 ? nPast : c);
        std::vector<int> anc; bitsOf(P, anc);
        for (int a : anc) sb(fut(a), b);
        sp.push_back(-1); depth.push_back(0); trace.push_back({});
        int s = forcedSp;
        if (s >= 0 && std::find(ps.begin(), ps.end(), s) == ps.end()) throw Abort{INVALID, "selected parent not a parent"};
        if (s < 0) s = dk_paper(ps, trace[b], nullptr);
        sp[b] = s;
        u64* C = chain(b); const u64* Cs = chain(s);
        for (int w = 0; w < W; w++) C[w] = Cs[w];
        sb(C, b);
        depth[b] = depth[s] + 1;
        return b;
    }

    int nca(int b, int g)
    {
        if (b == g || !tb(chain(b), g)) return -1;
        u64 key = ((u64)b << 32) | (u64)g;
        auto it = ncaMemo.find(key);
        if (it != ncaMemo.end()) return it->second;
        int x = b;
        while (sp[x] != g) x = sp[x];
        ncaMemo[key] = x;
        return x;
    }
    bool agrees(int x, int nn, int g) { return x == g || nca(x, g) == nn; }

    size_t alloc()
    {
        size_t o = arena.size();
        Need(Grow(arena, W));
        arena.resize(o + W, 0);
        return o;
    }

    int kcol(int g, int k, bool fr, int c)
    {
        u64 key = ((u64)g << 33) | ((u64)k << 22) | ((u64)fr << 21) | (u64)c;
        auto it = memo.find(key);
        if (it != memo.end()) return it->second;
        if (c == g) { memo[key] = 0; return 0; }
        int nn = nca(c, g);
        std::vector<std::pair<int, bool>> cands;
        const u64* fg = fut(g);
        for (int b : parents[c])
        {
            if (b != g && !tb(fg, b)) continue;
            if (nn >= 0 && agrees(b, nn, g)) cands.push_back({b, fr});
            else if (fr) cands.push_back({b, true});  // N3: no line-9 switch
        }
        if (satOpt && k > 0)
        {
            u64 pk = ((u64)g << 33) | ((u64)(k - 1) << 22) | ((u64)fr << 21) | (u64)c;
            auto pi = memo.find(pk);
            if (pi != memo.end() && cols[pi->second].frozen) { memo[key] = pi->second; return pi->second; }
            if (pi != memo.end() && pi->second != 0 && cols[pi->second].sat)
            {
                int prev = pi->second;
                bool same = cols[prev].kids.size() == cands.size();
                for (size_t i = 0; same && i < cands.size(); i++)
                    same = kcol(g, k, cands[i].second, cands[i].first) == cols[prev].kids[i];
                if (same) { memo[key] = prev; return prev; }
            }
        }
        std::vector<u64> view(past(c), past(c) + W);
        int r = merge(g, k, cands, view.data(), true);
        memo[key] = r;
        return r;
    }

    int merge(int g, int k, const std::vector<std::pair<int, bool>>& cands, const u64* view, bool candStable)
    {
        Check();
        colourings++;
        if (cands.empty()) throw Abort{INVALID, "empty candidate set"};
        int bestB = -1, bestC = -1;
        std::vector<int> kids;
        for (auto& cf : cands)
        {
            int cb = kcol(g, k, cf.second, cf.first);
            kids.push_back(cb);
            if (bestB < 0 || cols[cb].nb > cols[bestC].nb || (cols[cb].nb == cols[bestC].nb && hash[cf.first] > hash[bestB]))
            {
                bestB = cf.first;
                bestC = cb;
            }
        }
        size_t ob = alloc(), oc = alloc();
        const size_t srcBlues = cols[bestC].blues, srcChain = cols[bestC].chain;
        const int srcNb = cols[bestC].nb;
        u64* B = &arena[ob]; u64* C = &arena[oc];
        for (int w = 0; w < W; w++) { B[w] = arena[srcBlues + w]; C[w] = arena[srcChain + w]; }
        sb(B, bestB); sb(C, bestB);
        int nb = srcNb + 1;
        const u64* fg = fut(g); const u64* pm = past(bestB); const u64* fm = fut(bestB);
        std::vector<u64> anti(W);
        for (int w = 0; w < W; w++) anti[w] = view[w] & fg[w] & ~pm[w] & ~fm[w];
        if (tb(view, g) && g != bestB && !tb(pm, g) && !tb(fm, g)) sb(anti.data(), g);
        anti[bestB >> 6] &= ~(1ULL << (bestB & 63));
        std::vector<int> xs; bitsOf(anti.data(), xs);
        std::sort(xs.begin(), xs.end(), [&](int a, int b) { return keyLess(a, b); });
        int merged = 0;
        bool sat = true;
        if ((int)bcStamp.size() < cap) { bcStamp.assign(cap, 0); bcCnt.assign(cap, 0); acBuf.assign(W, 0); }
        ++stamp;
        for (int x : xs)
        {
            if (merged >= k) { sat = false; break; }
            // N2: blue-anticone test, per-blue anticone sizes cached for this step
            const u64* p = past(x); const u64* f = fut(x);
            int c = 0;
            u64* ac = acBuf.data();
            for (int w = 0; w < W; w++) { ac[w] = B[w] & ~p[w] & ~f[w]; c += pc(ac[w]); }
            bool ok = c <= k;
            for (int w = 0; ok && w < W; w++)
                for (u64 m = ac[w]; ok && m; m &= m - 1)
                {
                    int y = w * 64 + __builtin_ctzll(m);
                    if (bcStamp[y] != stamp) { bcStamp[y] = stamp; bcCnt[y] = antiCount(y, B); }
                    ok = bcCnt[y] < k;
                }
            if (ok)
            {
                for (int w = 0; w < W; w++)
                    for (u64 m = ac[w]; m; m &= m - 1) bcCnt[w * 64 + __builtin_ctzll(m)]++;
                bcStamp[x] = stamp;
                bcCnt[x] = c;
                sb(B, x);
                nb++;
                merged++;
            }
            else
                sat = false;
        }
        bool fz = sat && candStable;
        for (int kd : kids) fz = fz && cols[kd].frozen;
        Need(Grow(cols, 1) + kids.capacity() * sizeof(int) + 32);
        kidsBytes += kids.capacity() * sizeof(int) + 32;
        cols.push_back({ob, oc, nb, bestB, sat, std::move(kids), fz});
        return (int)cols.size() - 1;
    }

    // Alg 6 resumed from the longest unchanged newest-first prefix of the previous vote of r
    static size_t PvSize(const PrevVote& pv)
    {
        return (pv.U.capacity() + pv.C.capacity()) * 8 + pv.order.capacity() * sizeof(int) + pv.sign.capacity() + 128;
    }

    bool umcIncr(int r, const u64* ctx, const std::vector<u64>& U, long e)
    {
        Check();
        votes++;
        PrevVote& pv = prevVote[r];
        std::vector<int> us; bitsOf(U.data(), us);
        std::sort(us.begin(), us.end(), [&](int a, int b) { return keyLess(b, a); });
        std::vector<u64> pos(W, 0), neg(W, 0);
        size_t start = 0;
        std::vector<char> sign(us.size());
        if (pv.e == e)
        {
            int maxD = -1;
            for (int w = 0; w < W; w++)
                for (u64 x = (U[w] ^ pv.U[w]) | (ctx[w] ^ pv.C[w]); x; x &= x - 1)
                {
                    int b = w * 64 + __builtin_ctzll(x);
                    if (maxD < 0 || keyLess(maxD, b)) maxD = b;
                }
            size_t lim = maxD < 0 ? us.size() : 0;
            if (maxD >= 0) while (lim < pv.order.size() && keyLess(maxD, pv.order[lim])) lim++;
            for (; start < lim; start++) { sign[start] = pv.sign[start]; sb(sign[start] ? pos.data() : neg.data(), us[start]); }
        }
        for (size_t i = start; i < us.size(); i++)
        {
            int b = us[i];
            const u64* f = fut(b);
            long s = e;
            for (int w = 0; w < W; w++)
            {
                u64 fw = f[w] & ctx[w];
                s += pc(fw & pos[w]) - pc(fw & neg[w]) - pc(fw & ~U[w]);
            }
            sign[i] = s >= 0;
            if (s >= 0) sb(pos.data(), b); else sb(neg.data(), b);
        }
        long v = e;
        for (int w = 0; w < W; w++) v += pc(pos[w]) - pc(neg[w]) - pc(ctx[w] & ~U[w]);
        Need((size_t)W * 16 + us.size() * sizeof(int) + sign.size() + 96);
        pvBytes -= std::min(pvBytes, PvSize(pv));
        pv.e = e; pv.U = U; pv.C.assign(ctx, ctx + W); pv.order = std::move(us); pv.sign = std::move(sign);
        pvBytes += PvSize(pv);
        return v >= 0;
    }

    bool umc(const u64* ctx, const u64* U, long e)
    {
        Check();
        votes++;
        std::vector<int> us; bitsOf(U, us);
        std::sort(us.begin(), us.end(), [&](int a, int b) { return keyLess(b, a); });
        std::vector<u64> pos(W, 0), neg(W, 0);
        for (int b : us)
        {
            const u64* f = fut(b);
            long s = e;
            for (int w = 0; w < W; w++)
            {
                u64 fw = f[w] & ctx[w];
                s += pc(fw & pos[w]) - pc(fw & neg[w]) - pc(fw & ~U[w]);
            }
            if (s >= 0) sb(pos.data(), b); else sb(neg.data(), b);
        }
        long v = e;
        for (int w = 0; w < W; w++) v += pc(pos[w]) - pc(neg[w]) - pc(ctx[w] & ~U[w]);
        return v >= 0;
    }

    int lastAcceptK = -1;
    bool rep_accepts(int g, int k, int r, const u64* G, const u64* M)
    {
        lastAcceptK = -1;
        kEvals++;
        std::vector<u64> ctx(W), U(W);
        const u64* fgz = fut(g);
        for (int w = 0; w < W; w++) ctx[w] = fgz[w];
        sb(ctx.data(), g);
        const u64* fr = fut(r);
        for (int w = 0; w < W; w++) ctx[w] &= G[w] & ~fr[w];
        // N1: B_max forced to r, one merge step over anticone(r) within ctx
        u64 key = (1ULL << 63) | ((u64)g << 33) | ((u64)k << 22) | (u64)r;
        int ci;
        auto it = memoL.find(key);
        auto pl = (satOpt && k > 0) ? memoL.find((1ULL << 63) | ((u64)g << 33) | ((u64)(k - 1) << 22) | (u64)r) : memoL.end();
        if (it != memoL.end()) ci = it->second;
        else if (pl != memoL.end() && cols[pl->second].frozen) { ci = pl->second; memoL[key] = ci; }
        else
        {
            std::vector<std::pair<int, bool>> cands{{r, false}};
            ci = merge(g, k, cands, ctx.data(), true);
            memoL[key] = ci;
        }
        const u64* Bl = &arena[cols[ci].blues];
        for (int w = 0; w < W; w++) U[w] = Bl[w];
        sb(U.data(), r);
        if (n4)
        {
            // N4: blues neither agreeing with r's side nor in the side's closure M leave U and the context
            int nn = nca(r, g);
            std::vector<int> us; bitsOf(U.data(), us);
            for (int x : us)
                if (x != g && nca(x, g) != nn && !tb(M, x)) { U[x >> 6] &= ~(1ULL << (x & 63)); ctx[x >> 6] &= ~(1ULL << (x & 63)); }
        }
        long e = isqrtl_(k);
        if (satOpt && cols[ci].frozen)
        {
            // colouring constant for all k' >= k; the vote is monotone in e: first accepting e
            if (umc(ctx.data(), U.data(), e)) { lastAcceptK = k; return true; }
            long lo = e + 1, hi = isqrtl_(kmax), ans = -1;
            while (lo <= hi)
            {
                long m = (lo + hi) / 2;
                if (umc(ctx.data(), U.data(), m)) { ans = m; hi = m - 1; } else lo = m + 1;
            }
            lastAcceptK = ans < 0 ? kmax + 1 : (int)(ans * ans);
            return false;
        }
        if (incr)
        {
            u64 hh = 1469598103934665603ULL ^ ((u64)r * 0x9E3779B97F4A7C15ULL) ^ ((u64)e << 40);
            for (int w = 0; w < W; w++) hh ^= U[w] + 0x9E3779B97F4A7C15ULL + (hh << 6) + (hh >> 2);
            auto& vec = umcMemo[hh];
            for (auto& ent : vec)
                if (ent.r == r && ent.e == e && ent.U == U && ent.C == ctx) return ent.res;
            bool res = satOpt ? umcIncr(r, ctx.data(), U, e) : umc(ctx.data(), U.data(), e);
            Need((size_t)W * 16 + 160);
            vec.push_back({r, e, U, ctx, res});
            umcBytes += (size_t)W * 16 + 160;
            return res;
        }
        return umc(ctx.data(), U.data(), e);
    }

    void reps(int g, const std::vector<int>& zt, const std::vector<int>& X, int nn, const u64* G, std::vector<int>& out)
    {
        std::vector<u64> mine(W, 0), other(W, 0);
        for (int t : zt)
        {
            bool inX = std::find(X.begin(), X.end(), t) != X.end();
            u64* d = inX ? mine.data() : other.data();
            const u64* p = past(t);
            for (int w = 0; w < W; w++) d[w] |= p[w];
            sb(d, t);
        }
        for (int t : X) { const u64* p = past(t); for (int w = 0; w < W; w++) mine[w] |= p[w]; sb(mine.data(), t); }
        const u64* fg = fut(g);
        std::vector<u64> cand(W);
        for (int w = 0; w < W; w++) cand[w] = mine[w] & ~other[w] & fg[w] & G[w];
        std::vector<int> xs; bitsOf(cand.data(), xs);
        out.clear();
        for (int x : xs) if (nca(x, g) == nn) out.push_back(x);
        std::sort(out.begin(), out.end(), [&](int a, int b) { return keyLess(b, a); });
    }

    int virtual_kcol(int g, int k, bool fr, const std::vector<int>& tips, int nn)
    {
        std::vector<std::pair<int, bool>> cands;
        std::vector<u64> view(W, 0);
        for (int t : tips)
        {
            const u64* p = past(t);
            for (int w = 0; w < W; w++) view[w] |= p[w];
            sb(view.data(), t);
            if (!fr && nca(t, g) != nn) continue;
            cands.push_back({t, fr});
        }
        return merge(g, k, cands, view.data(), false);
    }

    // Alg 4
    int tie_paper(int g, int k, const std::vector<int>& zt, const std::vector<int>& cands)
    {
        int kk = std::min(k, kmax);
        int Fi = virtual_kcol(g, (int)isqrtl_(kk), true, zt, -1);
        std::vector<int> F; bitsOf(&arena[cols[Fi].blues], F);
        bool have = false;
        int bestWit = 0, bestN = -1;
        u64 bestH = 0;
        for (int nn : cands)
        {
            int wit = g;
            for (int kp = kk / 2; kp <= kk; kp++)
            {
                int ci = virtual_kcol(g, kp, false, zt, nn);
                size_t ch = cols[ci].chain;
                for (int b : F)
                    if (antiCount(b, &arena[ch]) > kp && keyLess(wit, b)) wit = b;
            }
            bool better = !have || keyLess(wit, bestWit) || (!keyLess(bestWit, wit) && hash[nn] < bestH);
            if (better) { have = true; bestWit = wit; bestH = hash[nn]; bestN = nn; }
        }
        return bestN;
    }

    int lcca(const std::vector<int>& P)
    {
        std::vector<u64> c(W, ~0ULL);
        for (int b : P) { const u64* cb = chain(b); for (int w = 0; w < W; w++) c[w] &= cb[w]; }
        std::vector<int> xs; bitsOf(c.data(), xs);
        int best = xs[0];
        for (int x : xs) if (depth[x] > depth[best]) best = x;
        return best;
    }

    struct LevelOut { int g, k, w; std::vector<int> zt; };
    int dk_paper(std::vector<int> tips, std::vector<Level>& tr, std::vector<LevelOut>* lv)
    {
        std::sort(tips.begin(), tips.end());
        tips.erase(std::unique(tips.begin(), tips.end()), tips.end());
        if (tips.size() == 1) return tips[0];
        memoL.clear(); umcMemo.clear(); prevVote.clear(); umcBytes = 0; pvBytes = 0;
        const u64 specW0 = specW;
        std::vector<u64> G(W, 0);
        for (int t : tips) { const u64* p = past(t); for (int w = 0; w < W; w++) G[w] |= p[w]; sb(G.data(), t); }
        std::vector<int> P = tips;
        while (P.size() > 1)
        {
            int g = lcca(P);
            prevVote.clear();
            pvBytes = 0;
            std::vector<int> keys;
            std::vector<std::vector<int>> grp;
            for (int t : P)
            {
                int nn = nca(t, g);
                auto it = std::find(keys.begin(), keys.end(), nn);
                if (it == keys.end()) { keys.push_back(nn); grp.push_back({t}); }
                else grp[it - keys.begin()].push_back(t);
            }
            std::vector<int> ord(keys.size());
            for (size_t i = 0; i < ord.size(); i++) ord[i] = i;
            std::sort(ord.begin(), ord.end(), [&](int a, int b) { return keys[a] < keys[b]; });
            std::vector<int> zt;
            const u64* fg = fut(g);
            for (int t : tips) if (tb(fg, t)) zt.push_back(t);
            std::vector<std::vector<int>> R(keys.size());
            std::vector<std::vector<u64>> MS(keys.size(), std::vector<u64>(W, 0));
            for (size_t i = 0; i < keys.size(); i++)
                for (int t : grp[i])
                {
                    const u64* p = past(t);
                    for (int w = 0; w < W; w++) MS[i][w] |= p[w];
                    sb(MS[i].data(), t);
                }
            for (size_t i = 0; i < keys.size(); i++) reps(g, zt, grp[i], keys[i], G.data(), R[i]);
            int k = 0;
            std::vector<int> win;
            std::vector<std::vector<int>> AK(keys.size());
            for (size_t i = 0; i < keys.size(); i++) AK[i].assign(R[i].size(), -1);
            // §16.9: the level adds (min(k, kmax) + 1) * |reps|; in budget iff an acceptor exists at k <= klim
            u64 nr = 0;
            for (const std::vector<int>& r : R) nr += r.size();
            int klim = kmax;
            if (wMax && nr)
            {
                const u64 used = specW - specW0, q = used > wMax ? 0 : (wMax - used) / nr;
                if (q == 0) throw Abort{BUDGET, "work budget"};
                if (q - 1 < (u64)kmax) klim = (int)(q - 1);
            }
            for (k = 0; k <= kmax; k++)
            {
                if (k > klim) throw Abort{BUDGET, "work budget"};
                bool allKnown = true;
                int nextK = kmax + 1;
                for (int i : ord)
                {
                    for (size_t j = 0; j < R[i].size(); j++)
                    {
                        int& ak = AK[i][j];
                        bool acc;
                        if (ak >= 0) acc = k >= ak;
                        else
                        {
                            acc = rep_accepts(g, k, R[i][j], G.data(), MS[i].data());
                            if (satOpt && lastAcceptK >= 0) ak = lastAcceptK;
                        }
                        if (ak < 0) allKnown = false;
                        else nextK = std::min(nextK, std::max(ak, k + 1));
                        if (acc) { win.push_back(i); break; }
                    }
                }
                if (!win.empty()) break;
                if (satOpt && allKnown) k = nextK - 1;
            }
            if (win.empty() && klim < kmax) throw Abort{BUDGET, "work budget"};
            if (win.empty()) win = ord;
            specW += (u64)(std::min(k, kmax) + 1) * nr;
            int wi;
            if (win.size() == 1) wi = win[0];
            else
            {
                std::vector<int> cn;
                for (int i : win) cn.push_back(keys[i]);
                int wn = tie_paper(g, k, zt, cn);
                wi = (int)(std::find(keys.begin(), keys.end(), wn) - keys.begin());
            }
            Level L;
            L.g = g; L.k = k; L.nGroups = (int)keys.size(); L.nWinners = (int)win.size();
            tr.push_back(L);
            if (lv) lv->push_back({g, k, keys[wi], zt});
            P = grp[wi];
        }
        return P[0];
    }
};

class InnovaRule : public IRule
{
    const bool fN4;
public:
    explicit InnovaRule(bool fN4In) : fN4(fN4In) {}
    const char* Name() const override { return fN4 ? "innova" : "innova_r5"; }

    Result Run(const std::vector<Block>& vBlocks, const std::vector<int>& vTips, const Limits& limits) const override
    {
        Result res;
        const clk::time_point t0 = clk::now();
        const int nb = (int)vBlocks.size();
        if (nb < 1 || nb > MAX_GRAPH_BLOCKS || vTips.empty())
        {
            res.status = INVALID;
            res.strError = "graph size";
            return res;
        }
        int kmax = limits.nKMax > 0 ? std::min(limits.nKMax, MAX_GRAPH_BLOCKS) : nb;
        std::unique_ptr<DK> pd;
        try
        {
            pd.reset(new DK(nb, kmax, limits));
            DK& d = *pd;
            d.satOpt = d.incr = limits.fOpt;
            d.n4 = fN4;
            for (int i = 1; i < nb; i++)
            {
                const Block& b = vBlocks[i];
                std::vector<int> ps = b.vParents;
                if (ps.empty()) ps.push_back(0);
                d.add(ps, b.nKey, b.nSelectedParent, b.nPast);
            }
            for (int t : vTips)
                if (t < 0 || t >= nb) throw Abort{INVALID, "tip index"};
            std::vector<DK::LevelOut> lv;
            res.nSelected = d.dk_paper(vTips, res.vTrace, limits.fColourings ? &lv : nullptr);
            for (const DK::LevelOut& L : lv)
            {
                int ci = d.virtual_kcol(L.g, std::min(L.k, kmax), false, L.zt, L.w);
                std::vector<int> bl;
                d.bitsOf(&d.arena[d.cols[ci].blues], bl);
                res.vLevelBlues.push_back(bl);
            }
            res.vSelectedParent = d.sp;
            res.vPastCount.resize(nb);
            for (int i = 0; i < nb; i++)
            {
                int c = 0;
                const u64* P = d.past(i);
                for (int w = 0; w < d.W; w++) c += pc(P[w]);
                res.vPastCount[i] = c;
            }
            res.vBlockTrace = d.trace;
            res.status = OK;
            res.nKEvals = d.kEvals;
            res.nColourings = d.colourings;
            res.nVotes = d.votes;
            res.nW = d.specW;
            res.nPeakBytes = std::max(d.peakBytes, d.Bytes());
        }
        catch (const Abort& a)
        {
            if (pd) res.nPeakBytes = std::max(pd->peakBytes, pd->Bytes());
            if (pd) res.nW = pd->specW;
            res.status = a.status;
            res.strError = a.strWhy;
            res.nSelected = -1;
        }
        catch (const std::bad_alloc&)
        {
            if (pd) res.nPeakBytes = pd->peakBytes;
            res.status = MEMORY;
            res.strError = "allocation failed";
            res.nSelected = -1;
        }
        res.dMs = std::chrono::duration<double, std::milli>(clk::now() - t0).count();
        return res;
    }
};

} // namespace

std::unique_ptr<IRule> MakeRule(const std::string& strName)
{
    if (strName == "innova")
        return std::unique_ptr<IRule>(new InnovaRule(true));
    if (strName == "innova_r5")
        return std::unique_ptr<IRule>(new InnovaRule(false));
    return std::unique_ptr<IRule>();
}

} // namespace dagknight
