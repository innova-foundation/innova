// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// Engine body, included by dagknight.cpp once per instruction-set build. No include guard.
namespace {
namespace DK_ENGINE_NS {

typedef uint64_t u64;
typedef std::chrono::steady_clock clk;

struct Abort
{
    Status status;
    std::string strWhy;
};

inline int pc(u64 x) { return __builtin_popcountll(x); }
long isqrtSlow(long k) { long r = (long)std::sqrt((double)k); while (r * r > k) r--; while ((r + 1) * (r + 1) <= k) r++; return r; }
struct IsqrtTab { uint8_t t[4096]; IsqrtTab() { for (int i = 0; i < 4096; i++) t[i] = (uint8_t)isqrtSlow(i); } };
const IsqrtTab g_isq;
inline long isqrtl_(long k) { return (k >= 0 && k < 4096) ? g_isq.t[k] : isqrtSlow(k); }

struct Stats { u64 colourings = 0, votes = 0, vote_pairs = 0, k_evals = 0, word_ops = 0, umc_hits = 0; double umc_ms = 0; };

// Single-threaded: the batch tasks run in order on the calling thread.
struct Pool
{
    std::vector<int> th;
    void run(int n, const std::function<void(int)>& f) { for (int i = 0; i < n; i++) f(i); }
};

// Port of dk-spec check-runs/cost6/dk_final.cpp (modes innova N4, innova + N10; plain, DK_OPT and fast
// paths), value-identical to dagknight_ref.py including the work count W (spec §16.9, §19.6).
struct DK {
  int W, cap, n = 0, kmax; bool i4p; bool inn = false, n4 = false, n4strict = false, n10 = false, n23 = false;  // inn: innova (spec §15); n4: neutral rule N4 (§16); n4strict: closure ignored
  std::vector<u64> bcStamp, acBuf; std::vector<int> bcCnt; u64 stamp = 0;  // innova merge scratch
  std::vector<u64> pastB, futB, chainB;
  std::vector<std::vector<int>> parents;
  std::vector<u64> hash; std::vector<int> npast, sp, depth;
  std::vector<std::vector<std::pair<int, int>>> rank_at;
  std::vector<std::vector<std::array<int, 4>>> trace;
  struct Col { size_t blues, chain; int nb, bmax; bool sat = false; std::vector<int> kids; bool frozen = false; };
  bool satOpt = false;  // colouring reuse across k (value-identical)

  std::vector<u64> arena; std::vector<Col> cols;
  std::unordered_map<u64, int> memo, memoL;
  std::unordered_map<u64, int> ncaMemo;
  std::map<std::tuple<int, int, size_t>, std::vector<std::pair<int, int>>> mergeX;  // per resolution
  Stats st;
  bool incr = false;  // vote reuse across k (optimisation, value-identical)
  struct UE { int r; long e; std::vector<u64> U, C; bool res; };
  std::unordered_map<u64, std::vector<UE>> umcMemo;  // per resolution (ctx depends on G)

  // limits: memory (0 = none), deadline, abort flag
  size_t maxBytes = 0; bool fDeadline = false; clk::time_point deadline; const std::atomic<bool>* pfAbort = nullptr; unsigned ticks = 0;
  DK(int cap_, int kmax_, bool i4p_, const Limits& lim) : cap(cap_), kmax(kmax_), i4p(i4p_) {
    W = (cap + 63) / 64;
    maxBytes = lim.nMaxBytes; pfAbort = lim.pfAbort; wMax = lim.nWMax;
    fDeadline = lim.nTimeoutMs > 0; deadline = clk::now() + std::chrono::milliseconds(lim.nTimeoutMs > 0 ? lim.nTimeoutMs : 0);
    if (maxBytes && (size_t)3 * cap * W * 8 > maxBytes) throw Abort{MEMORY, "graph bitsets"};
    pastB.assign((size_t)cap * W, 0); futB.assign((size_t)cap * W, 0); chainB.assign((size_t)cap * W, 0);
    arena.assign(W, 0);  // offset 0: zero bitset
    cols.push_back({0, 0, 0, -1}); cols[0].frozen = true;
    parents.push_back({}); hash.push_back(0); npast.push_back(0); sp.push_back(-1); depth.push_back(0);
    rank_at.push_back({}); trace.push_back({});
    chainB[0] |= 1; n = 1;
  }
  u64* past(int b) { return &pastB[(size_t)b * W]; }
  u64* fut(int b) { return &futB[(size_t)b * W]; }
  u64* chain(int b) { return &chainB[(size_t)b * W]; }
  static bool tb(const u64* s, int i) { return (s[i >> 6] >> (i & 63)) & 1; }
  static void sb(u64* s, int i) { s[i >> 6] |= 1ULL << (i & 63); }
  bool keyLess(int a, int b) const { return npast[a] != npast[b] ? npast[a] < npast[b] : hash[a] < hash[b]; }
  void bitsOf(const u64* s, std::vector<int>& out) const {
    out.clear();
    for (int w = 0; w < W; w++) for (u64 x = s[w]; x; x &= x - 1) out.push_back(w * 64 + __builtin_ctzll(x));
  }
  // |s & anticone(x)|
  int antiCount(int x, const u64* s) {
    const u64* p = past(x); const u64* f = fut(x); int c = 0;
    for (int w = 0; w < W; w++) c += pc(s[w] & ~p[w] & ~f[w]);
    st.word_ops += W;
    return c - (tb(s, x) ? 1 : 0);
  }

  size_t Bytes() const {
    return (pastB.size() * 3 + arena.capacity() + st8.B.capacity()) * 8 + st8.cnt.capacity() * 2 + cols.capacity() * sizeof(Col) +
           (memo.size() + memoL.size() + ncaMemo.size()) * 48 + umcMemo.size() * (size_t)W * 24 + lz.lp.capacity() * 16;
  }
  // limits only; never part of a verdict on its own (the caller treats MEMORY/TIMEOUT as no verdict)
  void Check() {
    if ((++ticks & 63) != 0) return;
    if (maxBytes && Bytes() > maxBytes) throw Abort{MEMORY, "memory limit"};
    if (pfAbort && pfAbort->load(std::memory_order_relaxed)) throw Abort{TIMEOUT, "stopped"};
    if (fDeadline && clk::now() > deadline) throw Abort{TIMEOUT, "time limit"};
  }
  int add(std::vector<int> ps, u64 h, int forced_sp = -1, long nPast = -1) {
    std::sort(ps.begin(), ps.end()); ps.erase(std::unique(ps.begin(), ps.end()), ps.end());
    int b = n++;
    if (b >= cap) throw Abort{INVALID, "graph capacity"};
    for (int p : ps) if (p < 0 || p >= b) throw Abort{INVALID, "parent order"};
    u64* P = past(b);
    for (int p : ps) { const u64* pp = past(p); for (int w = 0; w < W; w++) P[w] |= pp[w]; sb(P, p); }
    parents.push_back(ps); hash.push_back(h);
    int c = 0; for (int w = 0; w < W; w++) c += pc(P[w]);
    npast.push_back(nPast >= 0 ? (int)nPast : c);
    std::vector<int> anc; bitsOf(P, anc);
    for (int a : anc) sb(fut(a), b);
    sp.push_back(-1); depth.push_back(0); rank_at.push_back({}); trace.push_back({});
    int s = forced_sp;
    if (s >= 0 && std::find(ps.begin(), ps.end(), s) == ps.end()) throw Abort{INVALID, "selected parent not a parent"};
    if (s < 0) {
      std::vector<std::array<int, 4>> tr;
      s = dk_paper(ps, tr, nullptr);
      if (s < 0) throw Abort{BUDGET, "work budget"};
      trace[b] = tr;
      for (auto& t : tr) rank_at[b].push_back({t[0], t[1]});
    }
    sp[b] = s;
    u64* C = chain(b); const u64* Cs = chain(s);
    for (int w = 0; w < W; w++) C[w] = Cs[w];
    sb(C, b); depth[b] = depth[s] + 1;
    return b;
  }

  int nca(int b, int g) {
    if (b == g || !tb(chain(b), g)) return -1;
    u64 key = ((u64)b << 32) | (u64)g;
    auto it = ncaMemo.find(key);
    if (it != ncaMemo.end()) return it->second;
    int x = b; while (sp[x] != g) x = sp[x];
    ncaMemo[key] = x;
    return x;
  }
  bool agrees(int x, int nn, int g) { return x == g || nca(x, g) == nn; }
  int rankAt(int c, int g) { for (auto& p : rank_at[c]) if (p.first == g) return p.second; return -1; }

  size_t alloc() { size_t o = arena.size(); arena.resize(o + W, 0); return o; }

  int kcol(int g, int k, bool fr, int c) {
    u64 key = ((u64)g << 33) | ((u64)k << 22) | ((u64)fr << 21) | (u64)c;
    auto it = memo.find(key);
    if (it != memo.end()) return it->second;
    if (c == g) { memo[key] = 0; return 0; }
    int nn = nca(c, g); int rk = inn ? -1 : rankAt(c, g);  // innova: no line-9 switch (spec §15)
    std::vector<std::pair<int, bool>> cands;
    const u64* fg = fut(g);
    for (int b : parents[c]) {
      if (b != g && !tb(fg, b)) continue;
      if (nn >= 0 && agrees(b, nn, g)) cands.push_back({b, fr});
      else if (fr || (rk >= 0 && k > rk)) cands.push_back({b, true});
    }
    if (satOpt && k > 0 && !(rk >= 0 && k - 1 == rk)) {
      // same candidate list as at k-1; if every child colouring is unchanged and k-1 saturated, reuse
      u64 pk = ((u64)g << 33) | ((u64)(k - 1) << 22) | ((u64)fr << 21) | (u64)c;
      auto pi = memo.find(pk);
      if (pi != memo.end() && cols[pi->second].frozen) { memo[key] = pi->second; return pi->second; }
      if (pi != memo.end() && pi->second != 0 && cols[pi->second].sat) {
        int prev = pi->second; bool same = cols[prev].kids.size() == cands.size();
        for (size_t i = 0; same && i < cands.size(); i++) same = kcol(g, k, cands[i].second, cands[i].first) == cols[prev].kids[i];
        if (same) { memo[key] = prev; return prev; }
      }
    }
    std::vector<u64> view(past(c), past(c) + W);
    int r = merge(g, k, cands, view.data(), rk < 0 || k > rk);
    memo[key] = r;
    return r;
  }

  int merge(int g, int k, const std::vector<std::pair<int, bool>>& cands, const u64* view, bool candStable = false, int xr = -1) {
    Check();
    st.colourings++;
    if (cands.empty()) throw Abort{INVALID, "empty cands"};
    int bestB = -1, bestC = -1;
    std::vector<int> kids;
    for (auto& cf : cands) {
      int cb = kcol(g, k, cf.second, cf.first);
      kids.push_back(cb);
      if (bestB < 0 || cols[cb].nb > cols[bestC].nb || (cols[cb].nb == cols[bestC].nb && hash[cf.first] > hash[bestB])) {
        bestB = cf.first; bestC = cb;
      }
    }
    size_t ob = alloc(), oc = alloc();
    Col src = cols[bestC];
    u64* B = &arena[ob]; u64* C = &arena[oc];
    for (int w = 0; w < W; w++) { B[w] = arena[src.blues + w]; C[w] = arena[src.chain + w]; }
    sb(B, bestB); sb(C, bestB);
    int nb = src.nb + 1;
    const u64* fg = fut(g); const u64* pm = past(bestB); const u64* fm = fut(bestB);
    std::vector<std::pair<int, int>> local; std::vector<std::pair<int, int>>* xl = &local;
    bool fill = true;
    if (xr >= 0 && satOpt) {
      xl = &mergeX[std::make_tuple(xr, g, src.chain)];
      fill = xl->empty();
    }
    if (fill) {
      std::vector<u64> anti(W);
      for (int w = 0; w < W; w++) anti[w] = view[w] & fg[w] & ~pm[w] & ~fm[w];  // g and bmax excluded below
      if (tb(view, g) && g != bestB && !tb(pm, g) && !tb(fm, g)) sb(anti.data(), g);
      anti[bestB >> 6] &= ~(1ULL << (bestB & 63));
      std::vector<int> xs; bitsOf(anti.data(), xs);
      std::sort(xs.begin(), xs.end(), [&](int a, int b) { return keyLess(a, b); });
      if (xs.empty()) xl->push_back({-1, 0});
      for (int x : xs) xl->push_back({x, -1});
    }
    int merged = 0; bool sat = true;
    if (inn) { if ((int)bcStamp.size() < cap) { bcStamp.assign(cap, 0); bcCnt.assign(cap, 0); acBuf.assign(W, 0); } ++stamp; }
    for (auto& xa : *xl) {
      int x = xa.first; if (x < 0) break;
      if (merged >= k) { sat = false; break; }
      bool ok;
      if (inn) {  // blue-anticone test (spec §15); per-blue anticone sizes cached for this step
        const u64* p = past(x); const u64* f = fut(x); int c = 0;
        u64* ac = acBuf.data();
        for (int w = 0; w < W; w++) { ac[w] = B[w] & ~p[w] & ~f[w]; c += pc(ac[w]); }
        st.word_ops += W;
        ok = c <= k;
        for (int w = 0; ok && w < W; w++)
          for (u64 m = ac[w]; ok && m; m &= m - 1) {
            int y = w * 64 + __builtin_ctzll(m);
            if (bcStamp[y] != stamp) { bcStamp[y] = stamp; bcCnt[y] = antiCount(y, B); }
            ok = bcCnt[y] < k;
          }
        if (ok)
          for (int w = 0; w < W; w++)
            for (u64 m = ac[w]; m; m &= m - 1) bcCnt[w * 64 + __builtin_ctzll(m)]++;
        if (ok) { bcStamp[x] = stamp; bcCnt[x] = c; }
      } else {
        if (xa.second < 0) xa.second = antiCount(x, C);
        ok = xa.second <= k;
      }
      if (ok) { sb(B, x); nb++; merged++; } else sat = false;
    }
    bool fz = sat && candStable;
    for (int kd : kids) fz = fz && cols[kd].frozen;
    cols.push_back({ob, oc, nb, bestB, sat, std::move(kids), fz});
    return (int)cols.size() - 1;
  }

  // Alg 6 resumed from the longest unchanged newest-first prefix of the previous vote of rep r
  struct PrevVote { long e = -1; std::vector<u64> U, C; std::vector<int> order; std::vector<char> sign; };
  std::unordered_map<int, PrevVote> prevVote;  // per resolution level
  bool umcIncr(int r, const u64* ctx, const std::vector<u64>& U, long e) {
    Check();
    st.votes++;
    PrevVote& pv = prevVote[r];
    std::vector<int> us; bitsOf(U.data(), us);
    std::sort(us.begin(), us.end(), [&](int a, int b) { return keyLess(b, a); });
    std::vector<u64> pos(W, 0), neg(W, 0);
    size_t start = 0;
    std::vector<char> sign(us.size());
    if (pv.e == e) {
      int maxD = -1;
      for (int w = 0; w < W; w++) for (u64 x = (U[w] ^ pv.U[w]) | (ctx[w] ^ pv.C[w]); x; x &= x - 1) {
        int b = w * 64 + __builtin_ctzll(x); if (maxD < 0 || keyLess(maxD, b)) maxD = b;
      }
      size_t lim = maxD < 0 ? us.size() : 0;
      if (maxD >= 0) while (lim < pv.order.size() && keyLess(maxD, pv.order[lim])) lim++;
      for (; start < lim; start++) { sign[start] = pv.sign[start]; sb(sign[start] ? pos.data() : neg.data(), us[start]); }
    }
    for (size_t i = start; i < us.size(); i++) {
      int b = us[i]; const u64* f = fut(b); long s = e;
      for (int w = 0; w < W; w++) {
        u64 fw = f[w] & ctx[w];
        s += pc(fw & pos[w]) - pc(fw & neg[w]) - pc(fw & ~U[w]);
        st.vote_pairs += pc(fw);
      }
      st.word_ops += W;
      sign[i] = s >= 0;
      if (s >= 0) sb(pos.data(), b); else sb(neg.data(), b);
    }
    long v = e;
    for (int w = 0; w < W; w++) v += pc(pos[w]) - pc(neg[w]) - pc(ctx[w] & ~U[w]);
    pv.e = e; pv.U = U; pv.C.assign(ctx, ctx + W); pv.order = std::move(us); pv.sign = std::move(sign);
    return v >= 0;
  }

  // Alg 6, block counts
  bool umc(const u64* ctx, const u64* U, long e) {
    Check();
    st.votes++;
    std::vector<int> us; bitsOf(U, us);
    std::sort(us.begin(), us.end(), [&](int a, int b) { return keyLess(b, a); });
    std::vector<u64> pos(W, 0), neg(W, 0);
    for (int b : us) {
      const u64* f = fut(b); long s = e;
      for (int w = 0; w < W; w++) {
        u64 fw = f[w] & ctx[w];
        s += pc(fw & pos[w]) - pc(fw & neg[w]) - pc(fw & ~U[w]);
        st.vote_pairs += pc(fw);
      }
      st.word_ops += W;
      if (s >= 0) sb(pos.data(), b); else sb(neg.data(), b);
    }
    long v = e;
    for (int w = 0; w < W; w++) v += pc(pos[w]) - pc(neg[w]) - pc(ctx[w] & ~U[w]);
    return v >= 0;
  }

  void zoneOf(int g, u64* z) { const u64* f = fut(g); for (int w = 0; w < W; w++) z[w] = f[w]; sb(z, g); }

  int lastAcceptK = -1;  // set by rep_accepts when the colouring is frozen: first k >= current that accepts
  bool rep_accepts(int g, int k, int r, const u64* G, const u64* M = nullptr) {
    lastAcceptK = -1;
    st.k_evals++;
    std::vector<u64> ctx(W), U(W);
    zoneOf(g, ctx.data());
    const u64* fr = fut(r);
    for (int w = 0; w < W; w++) ctx[w] &= G[w] & ~fr[w];
    int ci;
    if (inn) {
      u64 key = (1ULL << 63) | ((u64)g << 33) | ((u64)k << 22) | (u64)r;
      auto it = memoL.find(key);
      auto pl = (satOpt && k > 0) ? memoL.find((1ULL << 63) | ((u64)g << 33) | ((u64)(k - 1) << 22) | (u64)r) : memoL.end();
      if (it != memoL.end()) ci = it->second;
      else if (pl != memoL.end() && cols[pl->second].frozen) { ci = pl->second; memoL[key] = ci; }
      else {
        std::vector<std::pair<int, bool>> cands{{r, false}};
        ci = merge(g, k, cands, ctx.data(), true, -1);
        memoL[key] = ci;
      }
    } else if (!i4p) ci = kcol(g, k, false, r);
    else {
      u64 key = ((u64)g << 33) | ((u64)k << 22) | (u64)r;
      auto it = memoL.find(key);
      auto pl = (satOpt && k > 0) ? memoL.find(((u64)g << 33) | ((u64)(k - 1) << 22) | (u64)r) : memoL.end();
      if (it != memoL.end()) ci = it->second;
      else if (pl != memoL.end() && cols[pl->second].frozen) { ci = pl->second; memoL[key] = ci; }
      else {
        int nn = nca(r, g), rk = rankAt(r, g);
        std::vector<std::pair<int, bool>> cands;
        const u64* fg = fut(g);
        for (int b : parents[r]) {
          if (b != g && !tb(fg, b)) continue;
          if (nn >= 0 && agrees(b, nn, g)) cands.push_back({b, false});
          else if (rk >= 0 && k > rk) cands.push_back({b, true});
        }
        std::vector<u64> view = ctx; view[r >> 6] &= ~(1ULL << (r & 63));
        ci = merge(g, k, cands, view.data(), rk < 0 || k > rk, r);
        memoL[key] = ci;
      }
    }
    const u64* Bl = &arena[cols[ci].blues];
    for (int w = 0; w < W; w++) U[w] = Bl[w];
    sb(U.data(), r);
    if (n4) {  // N4: blues neither agreeing with r's side nor in the side's closure M leave U and the context
      int nn = nca(r, g); std::vector<int> us; bitsOf(U.data(), us);
      for (int x : us) if (x != g && nca(x, g) != nn && (n4strict || !M || !tb(M, x))) { U[x >> 6] &= ~(1ULL << (x & 63)); ctx[x >> 6] &= ~(1ULL << (x & 63)); }
    }
    if (n10) {  // N10 (§17.2): a non-blue block of r's own side is neutral
      int nn = nca(r, g); std::vector<int> cs; bitsOf(ctx.data(), cs);
      for (int x : cs) if (x != g && !tb(U.data(), x) && nca(x, g) == nn) ctx[x >> 6] &= ~(1ULL << (x & 63));
    }
    long e = isqrtl_(k);
    if (satOpt && cols[ci].frozen) {
      // colouring constant for all k' >= k; the vote is monotone in e, so find the first accepting e
      bool res = umc(ctx.data(), U.data(), e);
      if (res) { lastAcceptK = k; return true; }
      long lo = e + 1, hi = isqrtl_(kmax), ans = -1;
      while (lo <= hi) { long m = (lo + hi) / 2; if (umc(ctx.data(), U.data(), m)) { ans = m; hi = m - 1; } else lo = m + 1; }
      lastAcceptK = ans < 0 ? kmax + 1 : (int)(ans * ans);
      return false;
    }
    if (incr) {
      u64 hh = 1469598103934665603ULL ^ ((u64)r * 0x9E3779B97F4A7C15ULL) ^ ((u64)e << 40);
      for (int w = 0; w < W; w++) { hh ^= U[w] + 0x9E3779B97F4A7C15ULL + (hh << 6) + (hh >> 2); }
      auto& vec = umcMemo[hh];
      for (auto& ent : vec) if (ent.r == r && ent.e == e && ent.U == U && ent.C == ctx) { st.umc_hits++; return ent.res; }
      auto t0 = std::chrono::steady_clock::now();
      bool res = satOpt ? umcIncr(r, ctx.data(), U, e) : umc(ctx.data(), U.data(), e);
      st.umc_ms += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
      vec.push_back({r, e, U, ctx, res});
      return res;
    }
    auto t0 = std::chrono::steady_clock::now();
    bool res = umc(ctx.data(), U.data(), e);
    st.umc_ms += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return res;
  }

  void reps(int g, const std::vector<int>& zt, const std::vector<int>& X, int nn, const u64* G, std::vector<int>& out) {
    std::vector<u64> mine(W, 0), other(W, 0);
    for (int t : zt) {
      bool inX = std::find(X.begin(), X.end(), t) != X.end();
      u64* d = inX ? mine.data() : other.data(); const u64* p = past(t);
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

  int virtual_kcol(int g, int k, bool fr, const std::vector<int>& tips, int nn) {
    std::vector<std::pair<int, bool>> cands; std::vector<u64> view(W, 0);
    for (int t : tips) {
      const u64* p = past(t); for (int w = 0; w < W; w++) view[w] |= p[w];
      sb(view.data(), t);
      if (!fr && nca(t, g) != nn) continue;
      cands.push_back({t, fr});
    }
    return merge(g, k, cands, view.data());
  }

  // Alg 4 with the committed virtual colouring reduced to what the witness reads: its chain, which is
  // chain(C_k'(B_max)) + B_max for the tip B_max that virtual_kcol's merge selects (value-identical).
  int tie_fast(int g, int k, const std::vector<int>& zt, const std::vector<int>& cands) {
    int kk = std::min(k, kmax);
    int Fi = virtual_kcol(g, (int)isqrtl_(kk), true, zt, -1);
    std::vector<int> F; bitsOf(&arena[cols[Fi].blues], F);
    std::sort(F.begin(), F.end(), [&](int a, int b) { return keyLess(b, a); });
    std::vector<u64> ch(W);
    bool have = false; int bestWit = 0; u64 bestH = 0; int bestN = -1;
    for (int nn : cands) {
      int wit = g;
      for (int kp = kk / 2; kp <= kk; kp++) {
        int bestB = -1, bestC = -1;
        for (int t : zt) {
          if (nca(t, g) != nn) continue;
          int cb = kcol(g, kp, false, t);
          if (bestB < 0 || cols[cb].nb > cols[bestC].nb || (cols[cb].nb == cols[bestC].nb && hash[t] > hash[bestB])) { bestB = t; bestC = cb; }
        }
        if (bestB < 0) throw Abort{INVALID, "empty cands"};
        const u64* sc = &arena[cols[bestC].chain];
        for (int w = 0; w < W; w++) ch[w] = sc[w];
        sb(ch.data(), bestB);
        for (int b : F) { if (!keyLess(wit, b)) break; if (antiCount(b, ch.data()) > kp) { wit = b; break; } }
      }
      bool better = !have || keyLess(wit, bestWit) || (!keyLess(bestWit, wit) && hash[nn] < bestH);
      if (better) { have = true; bestWit = wit; bestH = hash[nn]; bestN = nn; }
    }
    return bestN;
  }

  int zoneSize(int g, const u64* G) { const u64* f = fut(g); int c = 1; for (int w = 0; w < W; w++) c += pc(f[w] & G[w]); return c; }
  int tie_paper(int g, int k, const std::vector<int>& zt, const std::vector<int>& cands) {
    if (fast && inn && satOpt) return tie_fast(g, k, zt, cands);
    int kk = std::min(k, kmax);
    int Fi = virtual_kcol(g, (int)isqrtl_(kk), true, zt, -1);
    std::vector<int> F; bitsOf(&arena[cols[Fi].blues], F);
    bool have = false; int bestWit = 0; u64 bestH = 0; int bestN = -1;
    for (int nn : cands) {
      int wit = g;
      for (int kp = kk / 2; kp <= kk; kp++) {
        int ci = virtual_kcol(g, kp, false, zt, nn);
        size_t ch = cols[ci].chain;
        for (int b : F) if (antiCount(b, &arena[ch]) > kp && keyLess(wit, b)) wit = b;
      }
      bool better = !have || keyLess(wit, bestWit) || (!keyLess(bestWit, wit) && hash[nn] < bestH);
      if (better) { have = true; bestWit = wit; bestH = hash[nn]; bestN = nn; }
    }
    return bestN;
  }

  int lcca(const std::vector<int>& P) {
    std::vector<u64> c(W, ~0ULL);
    for (int b : P) { const u64* cb = chain(b); for (int w = 0; w < W; w++) c[w] &= cb[w]; }
    std::vector<int> xs; bitsOf(c.data(), xs);
    int best = xs[0]; for (int x : xs) if (depth[x] > depth[best]) best = x;
    return best;
  }

  // ---- fast path: mode innova under satOpt, value-identical to rep_accepts ----
  // Zone relabelled in key order (bit order = key order), N2 by a saturation mask, reps evaluated in parallel per k.
  bool fast = false; Pool* pool = nullptr; double tSer = 0, tPar = 0, tTie = 0;
  struct N2State {
    u64 B[8]; std::vector<int> cand, need, cnt; int merged = 0, rejected = 0; bool capped = false, changed = false;
  };
  struct LZ {
    int m = 0, LW = 0, gi = 0; std::vector<int> mem, loc, side; std::vector<u64> lp, lf, all;
    std::unordered_map<int, std::vector<u64>> sideMask;
    std::vector<int> ctxSize, nCand, pastZ;
  } lz;
  void buildLZ(int g, const u64* G) {
    for (int x : lz.mem) lz.loc[x] = -1;
    if ((int)lz.loc.size() < cap) lz.loc.assign(cap, -1);
    std::vector<u64> z(W); zoneOf(g, z.data()); for (int w = 0; w < W; w++) z[w] &= G[w];
    bitsOf(z.data(), lz.mem);
    std::sort(lz.mem.begin(), lz.mem.end(), [&](int a, int b) { return keyLess(a, b); });
    int m = lz.m = (int)lz.mem.size(), LW = lz.LW = (m + 63) / 64;
    for (int i = 0; i < m; i++) lz.loc[lz.mem[i]] = i;
    lz.gi = lz.loc[g];
    lz.lp.assign((size_t)m * LW, 0); lz.lf.assign((size_t)m * LW, 0); lz.all.assign(LW, 0); lz.side.assign(m, -1);
    for (int i = 0; i < m; i++) {
      sb(lz.all.data(), i);
      const u64* p = past(lz.mem[i]); const u64* f = fut(lz.mem[i]);
      for (int w = 0; w < W; w++) {
        for (u64 x = p[w] & z[w]; x; x &= x - 1) sb(&lz.lp[(size_t)i * LW], lz.loc[w * 64 + __builtin_ctzll(x)]);
        for (u64 x = f[w] & z[w]; x; x &= x - 1) sb(&lz.lf[(size_t)i * LW], lz.loc[w * 64 + __builtin_ctzll(x)]);
      }
      lz.side[i] = nca(lz.mem[i], g);
    }
    lz.sideMask.clear(); keepM.clear();
    lz.ctxSize.assign(m, 0); lz.nCand.assign(m, 0); lz.pastZ.assign(m, 0);
    for (int i = 0; i < m; i++) for (int w = 0; w < LW; w++) lz.pastZ[i] += pc(lz.lp[(size_t)i * LW + w]);
    for (int i = 0; i < m; i++) {
      const u64* f = &lz.lf[(size_t)i * LW]; const u64* p = &lz.lp[(size_t)i * LW]; int cs = 0, nc = 0;
      for (int w = 0; w < LW; w++) { u64 c = lz.all[w] & ~f[w]; cs += pc(c); nc += pc(c & ~p[w]); }
      lz.ctxSize[i] = cs; lz.nCand[i] = nc - 1 - (i != lz.gi && !tb(p, lz.gi) ? 1 : 0);
    }
  }
  // N4 hook: local mask of blues that stay in U and ctx for representative r of side i (g handled by the caller)
  std::unordered_map<int, std::vector<u64>> keepM;
  const u64* keepMask(int r, int i, const u64* M) {
    if (n4strict) return sideMaskOf(r);
    auto it = keepM.find(i);
    if (it != keepM.end()) return it->second.data();
    std::vector<u64> mk(sideMaskOf(r), sideMaskOf(r) + lz.LW);
    for (int j = 0; j < lz.m; j++) if (tb(M, lz.mem[j])) sb(mk.data(), j);
    return (keepM[i] = std::move(mk)).data();
  }
  const u64* sideMaskOf(int r) {
    int nn = nca(r, lz.mem[lz.gi]);
    auto it = lz.sideMask.find(nn);
    if (it != lz.sideMask.end()) return it->second.data();
    std::vector<u64> mk(lz.LW, 0);
    for (int i = 0; i < lz.m; i++) if (lz.side[i] == nn) sb(mk.data(), i);
    return (lz.sideMask[nn] = std::move(mk)).data();
  }
  // ---- local committed colourings C_k(c) for every zone block (Alg 5 with N2/N3, mode innova), value-identical
  // to kcol(g, k, false, c). A colouring is an id into the flat store st8 (blues, per-blue anticone counts, size,
  // frozen, nb). Ids are allocated atomically so k ranges can be coloured in parallel.
  struct Store {
    int LW = 0, m = 0, capIds = 0; std::atomic<int> n{0};
    std::vector<u64> B; std::vector<uint16_t> cnt; std::vector<int> size, nb; std::vector<char> frozen;
    void reset(int LW_, int m_) { LW = LW_; m = m_; capIds = 0; n = 0; B.clear(); cnt.clear(); size.clear(); nb.clear(); frozen.clear(); ensure(256); }
    void ensure(int extra) {
      int need = n.load() + extra; if (need <= capIds) return;
      int c = std::max(need, capIds * 2);
      B.resize((size_t)c * LW); cnt.resize((size_t)c * m); size.resize(c); nb.resize(c); frozen.resize(c); capIds = c;
    }
    const u64* b(int id) const { return &B[(size_t)id * LW]; }
    const uint16_t* ct(int id) const { return &cnt[(size_t)id * m]; }
  } st8;
  std::vector<std::vector<int>> lpar;  // local parents of each zone block, in parents[] order
  std::vector<int> lcPrev;  // colouring of each block at the last k of the previous batch
  void lcInit() {
    int m = lz.m; lpar.assign(m, {});
    for (int i = 0; i < m; i++) for (int b : parents[lz.mem[i]]) if (lz.loc[b] >= 0) lpar[i].push_back(lz.loc[b]);
    st8.reset(lz.LW, m);
    int z = st8.n.fetch_add(1);  // id 0: empty colouring of g (frozen, like cols[0])
    std::fill(st8.B.begin() + (size_t)z * lz.LW, st8.B.begin() + (size_t)(z + 1) * lz.LW, 0ULL);
    std::fill(st8.cnt.begin() + (size_t)z * m, st8.cnt.begin() + (size_t)(z + 1) * m, (uint16_t)0);
    st8.size[z] = 0; st8.nb[z] = 0; st8.frozen[z] = 1;
    lcPrev.assign(m, -1); for (auto& v : lcSets) v.clear(); lcCarry = 0;
  }
  // colourings of the needed zone blocks at k = k0+d0 .. k0+d1-1 into out[d][c] (-1: not needed). Blocks in key
  // (= topological) order, each with its own incremental N2 state over k (cs): same B_max and same base blue set
  // as at the previous k it was computed for => roll back and resume, else a fresh run. prev: frozen shortcut.
  struct ColState : N2State { int bestB = -1, lastId = -1; u64 base[8]; };
  std::vector<std::vector<ColState>> lcSets; int lcCarry = 0;
  std::atomic<u64> lcFresh{0}, lcSteps{0};
  void lcRange(std::vector<ColState>& cs, std::vector<int>& prev, int k0, int d0, int d1, std::vector<std::vector<int>>& out,
               const std::vector<std::vector<char>>& need) {
    int m = lz.m, LW = lz.LW; u64 fresh = 0, steps = 0;
    for (int d = d0; d < d1; d++) {
      int kk = k0 + d; std::vector<int>& o = out[d];
      for (int c = 0; c < m; c++) {
        Check();
        if (c == lz.gi) { o[c] = 0; continue; }
        if (lz.side[c] < 0) continue;  // g not on c's selected chain: never a representative nor reached by recursion
        if (prev[c] >= 0 && st8.frozen[prev[c]]) { o[c] = prev[c]; continue; }  // frozen: same at every larger k
        if (!need[d][c]) continue;
        int nn = lz.side[c], bestB = -1, bestC = -1; bool kf = true;
        for (int b : lpar[c]) {
          if (!(b == lz.gi || lz.side[b] == nn)) continue;
          int cb = o[b];
          if (cb < 0) throw Abort{INVALID, "lcBatch: missing parent colouring"};
          kf = kf && st8.frozen[cb];
          if (bestB < 0 || st8.nb[cb] > st8.nb[bestC] || (st8.nb[cb] == st8.nb[bestC] && hash[lz.mem[b]] > hash[lz.mem[bestB]])) { bestB = b; bestC = cb; }
        }
        if (bestB < 0) throw Abort{INVALID, "empty cands"};
        ColState& S = cs[c];
        u64 base[8]; const u64* Bs = st8.b(bestC); bool same = S.bestB == bestB;
        for (int w = 0; w < LW; w++) { base[w] = Bs[w]; if (w == (bestB >> 6)) base[w] |= 1ULL << (bestB & 63); same = same && base[w] == S.base[w]; }
        u64 st_ = 0, un_ = 0;
        if (!same) {
          S.bestB = bestB; S.cand.clear();
          for (int w = 0; w < LW; w++) { S.base[w] = base[w]; S.B[w] = base[w]; }
          const u64* pcc = &lz.lp[(size_t)c * LW]; const u64* pb = &lz.lp[(size_t)bestB * LW]; const u64* fb = &lz.lf[(size_t)bestB * LW];
          for (int w = 0; w < LW; w++) {
            u64 cd = pcc[w] & ~pb[w] & ~fb[w];
            if (w == (bestB >> 6)) cd &= ~(1ULL << (bestB & 63));
            if (w == (lz.gi >> 6)) cd &= ~(1ULL << (lz.gi & 63));
            for (; cd; cd &= cd - 1) S.cand.push_back(w * 64 + __builtin_ctzll(cd));
          }
          const uint16_t* bc = st8.ct(bestC);  // B_max is in the future of every blue of C(B_max)
          S.cnt.assign(bc, bc + m); S.cnt[bestB] = 0;
          S.need.clear(); S.merged = 0; S.rejected = 0; S.capped = false; fresh++;
        } else n2Rollback(S, kk, un_);
        n2Scan(S, kk, st_); steps += st_; S.changed = false;
        bool fz = !S.capped && S.rejected == 0 && kf; int nb = st8.nb[bestC] + 1 + S.merged;
        int id = S.lastId;
        bool reuse = id >= 0 && st8.nb[id] == nb && (bool)st8.frozen[id] == fz;
        for (int w = 0; reuse && w < LW; w++) reuse = st8.b(id)[w] == S.B[w];
        if (!reuse) {
          id = st8.n.fetch_add(1);
          if (id >= st8.capIds) throw Abort{INVALID, "store overflow"};
          u64* B = &st8.B[(size_t)id * LW]; uint16_t* ct = &st8.cnt[(size_t)id * m]; int sz = 0;
          std::fill(ct, ct + m, (uint16_t)0);
          for (int w = 0; w < LW; w++) { B[w] = S.B[w]; for (u64 x = S.B[w]; x; x &= x - 1) { int y = w * 64 + __builtin_ctzll(x); ct[y] = (uint16_t)S.cnt[y]; sz++; } }
          st8.size[id] = sz; st8.frozen[id] = fz; st8.nb[id] = nb;
          S.lastId = id;
        }
        o[c] = id; prev[c] = id;
      }
    }
    lcFresh += fresh; lcSteps += steps;
  }
  // Alg 6 on local bits; voters newest first = descending local index
  bool voteL(const u64* ctx, const u64* U, long e) const {
    int LW = lz.LW; u64 pos[8] = {0}, neg[8] = {0};
    for (int w = LW - 1; w >= 0; w--) for (u64 x = U[w]; x;) {
      int bt = 63 - __builtin_clzll(x); x &= ~(1ULL << bt); int b = w * 64 + bt;
      const u64* f = &lz.lf[(size_t)b * LW]; long s = e;
      for (int v = 0; v < LW; v++) { u64 fw = f[v] & ctx[v]; s += pc(fw & pos[v]) - pc(fw & neg[v]) - pc(fw & ~U[v]); }
      if (s >= 0) pos[w] |= 1ULL << bt; else neg[w] |= 1ULL << bt;
    }
    long v = e;
    for (int w = 0; w < LW; w++) v += pc(pos[w]) - pc(neg[w]) - pc(ctx[w] & ~U[w]);
    return v >= 0;
  }
  struct EvalIn { int ri, k, base; bool kidFrozen; const u64* agree; const u64* own; };
  // Alg 6 resumed below the newest block whose U or ctx membership changed (signs above it are unchanged:
  // a voter's sum reads only its own future, which is newer)
  template <class S_> bool voteInc(S_& S, const u64* ctx, const u64* U, long e) const {
    int LW = lz.LW; u64 pos[8] = {0}, neg[8] = {0}; int top = LW * 64 - 1;
    if (S.ve == e) {
      int md = -1;
      for (int w = LW - 1; w >= 0 && md < 0; w--) { u64 d = (U[w] ^ S.vU[w]) | (ctx[w] ^ S.vC[w]); if (d) md = w * 64 + 63 - __builtin_clzll(d); }
      if (md < 0) md = -1;
      for (int w = 0; w < LW; w++) {
        u64 keep = (md >= (w + 1) * 64 - 1) ? 0 : (md < w * 64 ? ~0ULL : ~((2ULL << (md & 63)) - 1));
        pos[w] = S.vPos[w] & keep; neg[w] = S.vNeg[w] & keep;
      }
      top = md;
    }
    for (int w = top >> 6; w >= 0 && top >= 0; w--) {
      u64 x = U[w]; if (w == (top >> 6) && (top & 63) != 63) x &= (2ULL << (top & 63)) - 1;
      while (x) {
        int bt = 63 - __builtin_clzll(x); x &= ~(1ULL << bt); int b = w * 64 + bt;
        const u64* f = &lz.lf[(size_t)b * LW]; long s = e;
        for (int v = 0; v < LW; v++) { u64 fw = f[v] & ctx[v]; s += pc(fw & pos[v]) - pc(fw & neg[v]) - pc(fw & ~U[v]); }
        if (s >= 0) pos[w] |= 1ULL << bt; else neg[w] |= 1ULL << bt;
      }
    }
    long v = e;
    for (int w = 0; w < LW; w++) { v += pc(pos[w]) - pc(neg[w]) - pc(ctx[w] & ~U[w]); S.vU[w] = U[w]; S.vC[w] = ctx[w]; S.vPos[w] = pos[w]; S.vNeg[w] = neg[w]; }
    S.ve = e;
    return v >= 0;
  }
  struct EvalOut { bool acc; int lak; };
  // Per-representative N2 state carried across k (incremental N2). The run at k is a prefix of decisions over
  // the fixed candidate list (anticone(r) ∩ ctx, key order). Going to k' > k with the same base colouring:
  // admitted stay admitted, a rejected x flips iff need(x) <= k', and a cap stop resumes. So roll the run back
  // to the first flip (undo admissions in reverse), rebuild the saturation mask for k', and continue.
  struct RepState : N2State {
    int base = -1; long e = -1; bool vres = false, voteValid = false;
    long ve = -1; u64 vU[8], vC[8], vPos[8], vNeg[8];  // last vote, for newest-first prefix reuse
    u64 ctx[8];
    u64 cFresh = 0, cSteps = 0, cUndo = 0, cVotes = 0;  // stats, summed after the level
    char pad[64];
  };
  std::vector<RepState> rs;
  u64 n2Fresh = 0, n2Steps = 0, n2Undo = 0, votesRun = 0;
  // ---- incremental N2 run (shared by representative evaluations and zone colourings) ----
  // The run at k is a prefix of decisions over a fixed candidate list (key order). Going to k' > k with the same
  // base blue set: admitted stay admitted, a rejected x flips iff need(x) <= k', a cap stop resumes; so roll back
  // to the first flip (undo admissions in reverse) and continue the scan at k'.
  void n2Rollback(N2State& S, int k, u64& undo) const {
    int LW = lz.LW;
    size_t p = S.need.size();
    for (size_t i = 0; i < S.need.size(); i++) if (S.need[i] >= 0 && S.need[i] <= k) { p = i; break; }
    for (size_t i = S.need.size(); i-- > p;) {
      int x = S.cand[i];
      if (S.need[i] < 0) {
        S.B[x >> 6] &= ~(1ULL << (x & 63)); S.merged--;
        const u64* px = &lz.lp[(size_t)x * LW]; const u64* fx = &lz.lf[(size_t)x * LW];
        for (int v = 0; v < LW; v++) for (u64 q = S.B[v] & ~px[v] & ~fx[v]; q; q &= q - 1) S.cnt[v * 64 + __builtin_ctzll(q)]--;
        undo++; S.changed = true;
      } else S.rejected--;
    }
    S.need.resize(p);
    S.capped = false;
  }
  void n2Scan(N2State& S, int k, u64& steps) const {
    int LW = lz.LW;
    u64 FT[NT][8] = {};
    for (int w = 0; w < LW; w++) for (u64 x = S.B[w]; x; x &= x - 1) {
      int y = w * 64 + __builtin_ctzll(x), cy = S.cnt[y];
      for (int j = 0; j < NT && cy >= thr(k, j); j++) FT[j][w] |= 1ULL << (y & 63);
    }
    const u64* F = FT[0];
    for (size_t i = S.need.size(); i < S.cand.size(); i++) {
      if (S.merged >= k) { S.capped = true; break; }
      int x = S.cand[i]; steps++;
      const u64* px = &lz.lp[(size_t)x * LW]; const u64* fx = &lz.lf[(size_t)x * LW];
      int c = 0; u64 hit = 0; u64 ac[8];
      for (int v = 0; v < LW; v++) { ac[v] = S.B[v] & ~px[v] & ~fx[v]; c += pc(ac[v]); hit |= ac[v] & F[v]; }
      if (c > k || hit) {
        int nd = c;  // need(x) = max(c, max cnt over the blue anticone + 1), or a lower bound of it
        if (hit) {
          int jh = 0;
          for (int j = 1; j < NT; j++) { u64 h = 0; for (int v = 0; v < LW; v++) h |= ac[v] & FT[j][v]; if (!h) break; jh = j; }
          if (jh < NT - 1) nd = std::max(nd, thr(k, jh) + 1);
          else for (int v = 0; v < LW; v++) for (u64 q = ac[v] & F[v]; q; q &= q - 1) nd = std::max(nd, S.cnt[v * 64 + __builtin_ctzll(q)] + 1);
        }
        S.need.push_back(nd); S.rejected++;
        continue;
      }
      admitUpdate(S, x, k, FT, c, ac); S.need.push_back(-1); S.changed = true;
    }
  }
  // saturation masks FT[j] = {blue y : cnt[y] >= k + 2^j - 1}; FT[0] is the N2 test mask, the rest give a lower
  // bound on need(x) for a rejected x without walking its blue anticone
  static constexpr int NT = 6;
  static int thr(int k, int j) { return k + (1 << j) - 1; }
  void admitUpdate(N2State& S, int x, int k, u64 (*FT)[8], int c, const u64* ac) const {
    int LW = lz.LW;
    for (int v = 0; v < LW; v++) for (u64 q = ac[v]; q; q &= q - 1) {
      int y = v * 64 + __builtin_ctzll(q), cy = ++S.cnt[y];
      if (cy >= k) for (int j = 0; j < NT; j++) if (cy == thr(k, j)) { FT[j][v] |= 1ULL << (y & 63); break; }
    }
    S.cnt[x] = c;
    for (int j = 0; j < NT; j++) if (c >= thr(k, j)) sb(FT[j], x);
    sb(S.B, x); S.merged++;
  }
  EvalOut evalRep(RepState& S, const EvalIn& in) {
    Check();
    int LW = lz.LW, k = in.k, ri = in.ri;
    u64 steps = 0, undo = 0;
    if (S.base != in.base && S.base >= 0) {  // a different colouring object with the same blue set is the same base
      const u64* a = st8.b(S.base); const u64* b = st8.b(in.base); bool eq = true;
      for (int w = 0; w < LW && eq; w++) eq = a[w] == b[w];
      if (eq) S.base = in.base;
    }
    if (S.base != in.base) {  // fresh run
      const u64* fr = &lz.lf[(size_t)ri * LW]; const u64* pr = &lz.lp[(size_t)ri * LW];
      for (int w = 0; w < LW; w++) { S.ctx[w] = lz.all[w] & ~fr[w]; S.B[w] = st8.b(in.base)[w]; }
      if (S.cand.empty() && S.base < 0) {
        for (int w = 0; w < LW; w++) {
          u64 cd = S.ctx[w] & ~pr[w];
          if (w == (ri >> 6)) cd &= ~(1ULL << (ri & 63));
          if (w == (lz.gi >> 6)) cd &= ~(1ULL << (lz.gi & 63));
          for (; cd; cd &= cd - 1) S.cand.push_back(w * 64 + __builtin_ctzll(cd));
        }
      }
      const uint16_t* bc = st8.ct(in.base);
      S.cnt.assign(bc, bc + lz.m);
      sb(S.B, ri); S.cnt[ri] = 0;
      S.need.clear(); S.merged = 0; S.rejected = 0; S.capped = false; S.base = in.base; S.voteValid = false; S.changed = false;
      S.cFresh++;
    } else n2Rollback(S, k, undo);
    n2Scan(S, k, steps);
    if (S.changed) { S.voteValid = false; S.changed = false; }
    S.cSteps += steps; S.cUndo += undo;
    bool frozen = !S.capped && S.rejected == 0 && in.kidFrozen;
    u64 U[8], ctx[8];
    for (int w = 0; w < LW; w++) { U[w] = S.B[w]; ctx[w] = S.ctx[w]; }
    if (in.agree) {  // N4 (§16): blues not on r's side leave U and ctx
      for (int w = 0; w < LW; w++) {
        u64 rem = U[w] & ~in.agree[w];
        if (w == (lz.gi >> 6)) rem &= ~(1ULL << (lz.gi & 63));
        U[w] &= ~rem; ctx[w] &= ~rem;
      }
    }
    if (in.own) {  // N10: non-blues of r's own side leave ctx
      for (int w = 0; w < LW; w++) {
        u64 rem = ctx[w] & in.own[w] & ~U[w];
        if (w == (lz.gi >> 6)) rem &= ~(1ULL << (lz.gi & 63));
        ctx[w] &= ~rem;
      }
    }
    long e = isqrtl_(k);
    if (!S.voteValid || S.e != e) { S.vres = voteInc(S, ctx, U, e); S.e = e; S.voteValid = true; S.cVotes++; }
    if (frozen) {
      if (S.vres) return {true, k};
      long lo = e + 1, hi = isqrtl_(kmax), ans = -1;
      while (lo <= hi) { long mm = (lo + hi) / 2; if (voteL(ctx, U, mm)) { ans = mm; hi = mm - 1; } else lo = mm + 1; }
      return {false, ans < 0 ? kmax + 1 : (int)(ans * ans)};
    }
    return {S.vres, -1};
  }
  // linear k scan of one level (Alg 2/3) with the fast evaluator. Reps are evaluated over a batch of k values
  // per task (each rep's state only moves up in k), then the batch is reduced k by k with the same AK bookkeeping
  // as the plain loop. Work past the deciding k is speculative and discarded.
  int batchMin = 4, batchMax = 16; bool traceOn = false;
  // spec work measure E: representative evaluations of the plain linear scan (every k, every side up to its
  // first acceptor); implementation-independent. eMax > 0: abort the run once E exceeds it (over-budget rule).
  u64 specE = 0, specE0 = 0, eMax = 0; bool overBudget = false;
  // W = Σ_levels (rank + 1) · |representatives of the level| (spec-level DK work, a bound on E); wMax > 0: the
  // run is over budget iff W > wMax, decided exactly per level (dk_paper), and no k past the level's limit is scanned.
  u64 specW = 0, specW0 = 0, wMax = 0;
  static u64 nRepsAll(const std::vector<std::vector<int>>& R) { u64 t = 0; for (auto& r : R) t += r.size(); return t; }
  // Batch of k values: (1) colourings in k chunks (one incremental state set per chunk; a chunk after the first
  // starts fresh, which is value-identical), (2) representative evaluations, split into k chunks too when there
  // are fewer active representatives than threads. Results per k are then reduced in order as in the plain scan.
  std::vector<std::vector<RepState>> rsSets;
  int nThreads() const { return pool ? (int)pool->th.size() + 1 : 1; }
  void harvest(RepState& S) { n2Fresh += S.cFresh; n2Steps += S.cSteps; n2Undo += S.cUndo; votesRun += S.cVotes; S.cFresh = S.cSteps = S.cUndo = S.cVotes = 0; }
  int scanFast(int g, const u64* G, const std::vector<int>& ord, const std::vector<std::vector<int>>& R,
               std::vector<std::vector<int>>& AK, std::vector<int>& win, const std::vector<std::vector<u64>>& MS, int klim) {
    buildLZ(g, G); lcInit();
    // rep state per (side, rep) slot: one block can represent two sides, with different N4 masks
    std::vector<int> off(R.size() + 1, 0);
    for (size_t i = 0; i < R.size(); i++) off[i + 1] = off[i] + (int)R[i].size();
    int nS = off[R.size()]; rs.assign(nS, RepState());
    int nT = nThreads();
    if ((int)lcSets.size() < nT) lcSets.resize(nT);
    for (auto& v : lcSets) v.assign(lz.m, ColState());
    if ((int)rsSets.size() < nT) rsSets.resize(nT);
    for (auto& v : rsSets) v.assign(nS, RepState());
    std::vector<std::vector<int>> prevs(nT);
    std::vector<std::vector<int>> colAt; std::vector<std::vector<char>> needC;
    struct T { int i, j, ri, si; const u64* agree; const u64* own; int cl; };
    std::vector<T> act; std::vector<std::vector<EvalOut>> outs;
    int k = 0, Bk = batchMin;
    while (k <= klim) {
      Check();
      int kb = std::min(klim, k + Bk - 1), nk = kb - k + 1;
      auto tq = std::chrono::steady_clock::now();
      // colourings needed at kk: reps not excluded by the vote bound with |C_k(r)| <= |past(r) ∩ zone|, closed
      // under agreeing parents (the recursion of kcol)
      needC.assign(nk, std::vector<char>(lz.m, 0));
      act.clear();
      for (int i : ord) for (size_t j = 0; j < R[i].size(); j++) {
        int ak = AK[i][j];
        if (ak >= 0) { if (k >= ak) break; continue; }
        int r = R[i][j], ri = lz.loc[r];
        // N10 removes non-blues of r's side from ctx only, so the skip bound uses |ctx| minus that side's part
        const u64* own = n10 ? sideMaskOf(r) : nullptr; int cl = lz.ctxSize[ri];
        if (own) { const u64* fr = &lz.lf[(size_t)ri * lz.LW]; for (int w = 0; w < lz.LW; w++) cl -= pc(lz.all[w] & ~fr[w] & own[w]); }
        act.push_back({i, (int)j, ri, off[i] + (int)j, n4 ? keepMask(r, i, MS[i].data()) : nullptr, own, cl});
        for (int kk = k; kk <= kb; kk++)
          if (!(isqrtl_(kk) + 2L * (lz.pastZ[ri] + 1 + std::min(kk, lz.nCand[ri])) < cl)) needC[kk - k][ri] = 1;
      }
      for (int d = 0; d < nk; d++)
        for (int c = lz.m - 1; c >= 0; c--) if (needC[d][c] && c != lz.gi)
          for (int b : lpar[c]) if (b == lz.gi || lz.side[b] == lz.side[c]) needC[d][b] = 1;
      // (1) colourings
      st8.ensure(lz.m * nk + 8);
      colAt.assign(nk, std::vector<int>(lz.m, -1));
      int C = std::max(1, std::min(nk, std::min(nT, lcChunkMax)));
      std::vector<int> sidx(C);  // state set per chunk: chunk 0 continues the carried set
      for (int c = 0, o = 0; c < C; c++) { if (c == 0) sidx[c] = lcCarry; else { if (o == lcCarry) o++; sidx[c] = o++; } }
      for (int c = 1; c < C; c++) { for (auto& S : lcSets[sidx[c]]) { S.bestB = -1; S.lastId = -1; } prevs[c].assign(lz.m, -1); }
      auto lo = [&](int c) { return (int)((long)nk * c / C); };
      std::function<void(int)> fl = [&](int c) { lcRange(lcSets[sidx[c]], c == 0 ? lcPrev : prevs[c], k, lo(c), lo(c + 1), colAt, needC); };
      if (pool && C > 1) pool->run(C, fl); else for (int c = 0; c < C; c++) fl(c);
      if (C > 1) { lcCarry = sidx[C - 1]; std::swap(lcPrev, prevs[C - 1]); }
      tSer += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tq).count(); tq = std::chrono::steady_clock::now();
      // (2) representatives
      int nA = (int)act.size();
      int Cr = (nT > 1 && nA > 0 && nA < nT) ? std::max(1, std::min(nk, (nT + nA - 1) / nA)) : 1;
      for (int c = 1; c < Cr; c++) for (auto& x : act) { RepState& S = rsSets[c][x.si]; harvest(S); S = RepState(); }
      auto lor = [&](int c) { return (int)((long)nk * c / Cr); };
      outs.assign(nA, std::vector<EvalOut>(nk, EvalOut{false, -2}));
      std::function<void(int)> f = [&](int t) {
        int a = t / Cr, c = t % Cr; T& x = act[a];
        RepState& S = c == 0 ? rs[x.si] : rsSets[c][x.si];
        for (int d = lor(c); d < lor(c + 1); d++) {
          int kk = k + d, base = colAt[d][x.ri];
          if (base < 0) { outs[a][d] = {false, -1}; continue; }  // excluded by the bound
          // sound skip: v <= isqrt(k) + 2|U| - |ctx| and |U| <= |C_k(r)| + 1 + min(k, #candidates)
          int ub = st8.size[base] + 1 + std::min(kk, lz.nCand[x.ri]);
          if (isqrtl_(kk) + 2L * ub < x.cl) { outs[a][d] = {false, -1}; continue; }
          EvalOut o = evalRep(S, {x.ri, kk, base, (bool)st8.frozen[base], x.agree, x.own}); outs[a][d] = o;
          if (o.acc || o.lak >= 0) break;  // later k of this rep are decided by AK or not reached
        }
      };
      int nTask = nA * Cr;
      if (pool && nTask >= 2 && nA * nk >= 4) pool->run(nTask, f); else for (int t = 0; t < nTask; t++) f(t);
      if (Cr > 1) for (auto& x : act) std::swap(rs[x.si], rsSets[Cr - 1][x.si]);
      double dtp = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tq).count(); tPar += dtp;
      int jump = -1;
      for (int kk = k; kk <= kb && jump < 0; kk++) {
        size_t t = 0; bool allKnown = true; int nextK = kmax + 1;
        for (int i : ord) {
          for (size_t j = 0; j < R[i].size(); j++) {
            int& ak = AK[i][j]; bool acc; specE++;
            if (ak >= 0) acc = kk >= ak;
            else {
              while (act[t].i != i || act[t].j != (int)j) t++;
              const EvalOut& o = outs[t][kk - k];
              if (o.lak == -2) throw Abort{INVALID, "scanFast: missing eval"};
              st.k_evals++;
              acc = o.acc; if (o.lak >= 0) ak = o.lak;
            }
            if (ak < 0) allKnown = false; else nextK = std::min(nextK, std::max(ak, kk + 1));
            if (acc) { win.push_back(i); break; }
          }
        }
        if (!win.empty()) { sumStats(); return kk; }
        if (allKnown) { jump = nextK; specE += (u64)std::max(0, std::min(nextK, kmax + 1) - kk - 1) * nRepsAll(R); }
        else if (kk == kb) jump = kb + 1;
        if (eMax && specE - specE0 > eMax) { overBudget = true; sumStats(); return kmax + 1; }
      }
      if (jump > kb + 1 || jump < 0) Bk = batchMin; else Bk = std::min(batchMax, Bk * 2);
      k = jump;
    }
    if (klim < kmax) overBudget = true;  // no acceptor at k <= klim: W of this level exceeds the budget
    sumStats();
    return k;
  }
  int lcChunkMax = 64;
  void sumStats() { for (auto& S : rs) harvest(S); for (auto& v : rsSets) for (auto& S : v) harvest(S); }

  // count clause (spec 21.17): least k at which r accepts by it, kmax + 1 if none
  std::unordered_map<u64, int> a18;
  int k18(int g, int r, const u64* G) {
    u64 key = ((u64)g << 32) | (u64)r;
    auto it = a18.find(key);
    if (it != a18.end()) return it->second;
    std::vector<u64> ctx(W), Dr(W); zoneOf(g, ctx.data()); const u64* fr = fut(r); const u64* pr = past(r);
    for (int w = 0; w < W; w++) { ctx[w] &= G[w] & ~fr[w]; Dr[w] = ctx[w] & pr[w]; }
    sb(Dr.data(), r);
    int nn = nca(r, g); std::vector<int> ds; bitsOf(Dr.data(), ds); long ar = 0, own = 0, oth = 0;
    for (int x : ds) {
      const u64* px = past(x); const u64* fx = fut(x); long c2 = -1;
      for (int w = 0; w < W; w++) c2 += pc(Dr[w] & ~px[w] & ~fx[w]);
      if (c2 > ar) ar = c2;
      if (x == g || nca(x, g) == nn) own++;
    }
    std::vector<int> cs; bitsOf(ctx.data(), cs);
    for (int x : cs) if (x != g && nca(x, g) != nn) oth++;
    long need = oth - own + 1, kk = ar; if (need > 0 && need * need > kk) kk = need * need;
    int v = kk > kmax ? kmax + 1 : (int)kk;
    a18.emplace(key, v);
    return v;
  }
  // Lemma P2 inequality for representative r at k (spec 21.2), U = U_k(r) before neutral removal
  bool p2cert(int g, int k, int r, const u64* G, const u64* M) {
    std::vector<u64> ctx(W); zoneOf(g, ctx.data()); const u64* fr = fut(r);
    for (int w = 0; w < W; w++) ctx[w] &= G[w] & ~fr[w];
    u64 key = (1ULL << 63) | ((u64)g << 33) | ((u64)k << 22) | (u64)r; int ci;
    auto it = memoL.find(key);
    if (it != memoL.end()) ci = it->second;
    else { std::vector<std::pair<int, bool>> cands{{r, false}}; ci = merge(g, k, cands, ctx.data(), true, -1); memoL[key] = ci; }
    const u64* Bl = &arena[cols[ci].blues]; int nn = nca(r, g);
    std::vector<int> cs; bitsOf(ctx.data(), cs); long O = 0, SU = 0, OUM = 0, OU = 0;
    for (int x : cs) {
      if (x == g) continue;
      bool blue = tb(Bl, x) || x == r, own = nca(x, g) == nn;
      if (own) { if (blue) SU++; } else { O++; if (blue) { if (tb(M, x)) OUM++; else OU++; } }
    }
    return O <= SU + 2 * OUM + OU + isqrtl_(k);
  }

  struct Level { int g, k, w; std::vector<int> zt; };
  int dk_paper(std::vector<int> tips, std::vector<std::array<int, 4>>& tr, std::vector<Level>* lv) {
    std::sort(tips.begin(), tips.end()); tips.erase(std::unique(tips.begin(), tips.end()), tips.end());
    if (tips.size() == 1) return tips[0];
    memoL.clear(); umcMemo.clear(); mergeX.clear(); prevVote.clear(); a18.clear(); specE0 = specE; specW0 = specW; overBudget = false;
    std::vector<u64> G(W, 0);
    for (int t : tips) { const u64* p = past(t); for (int w = 0; w < W; w++) G[w] |= p[w]; sb(G.data(), t); }
    std::vector<int> P = tips;
    while (P.size() > 1) {
      int g = lcca(P); prevVote.clear();
      std::vector<int> keys; std::vector<std::vector<int>> grp;
      for (int t : P) {
        int nn = nca(t, g);
        auto it = std::find(keys.begin(), keys.end(), nn);
        if (it == keys.end()) { keys.push_back(nn); grp.push_back({t}); } else grp[it - keys.begin()].push_back(t);
      }
      // sorted(groups)
      std::vector<int> ord(keys.size()); for (size_t i = 0; i < ord.size(); i++) ord[i] = i;
      std::sort(ord.begin(), ord.end(), [&](int a, int b) { return keys[a] < keys[b]; });
      std::vector<int> zt; const u64* fg = fut(g);
      for (int t : tips) if (tb(fg, t)) zt.push_back(t);
      std::vector<std::vector<int>> R(keys.size());
      for (size_t i = 0; i < keys.size(); i++) reps(g, zt, grp[i], keys[i], G.data(), R[i]);
      int k = 0; std::vector<int> win;
      std::vector<std::vector<u64>> MS(keys.size(), std::vector<u64>(W, 0));
      for (size_t i = 0; i < keys.size(); i++)
        for (int t : grp[i]) { const u64* p = past(t); for (int w = 0; w < W; w++) MS[i][w] |= p[w]; sb(MS[i].data(), t); }
      std::vector<std::vector<int>> AK(keys.size());
      for (size_t i = 0; i < keys.size(); i++) AK[i].assign(R[i].size(), -1);
      // exact W verdict: this level adds (min(k, kmax) + 1) * |reps| (k = accepting k, kmax + 1 if none), so it is
      // in budget iff an acceptor exists at k <= klim; the scan never looks past klim
      int klim = kmax;
      { u64 nr = nRepsAll(R);
        if (wMax && nr) { u64 used = specW - specW0, q = used > wMax ? 0 : (wMax - used) / nr; if (n23) { if (q < 2) { overBudget = true; return -1; } if (q - 2 < (u64)kmax) klim = (int)(q - 2); }
                       else { if (q == 0) { overBudget = true; return -1; } if (q - 1 < (u64)kmax) klim = (int)(q - 1); } } }
      if (fast && inn && satOpt && zoneSize(g, G.data()) <= 512) { k = scanFast(g, G.data(), ord, R, AK, win, MS, klim); if (overBudget) return -1; }
      else for (k = 0; k <= kmax; k++) {
        if (k > klim) { overBudget = true; return -1; }
        bool allKnown = true; int nextK = kmax + 1;
        for (int i : ord) {
          for (size_t j = 0; j < R[i].size(); j++) {
            int& ak = AK[i][j]; bool acc; specE++;
            if (ak >= 0) acc = k >= ak;
            else { acc = rep_accepts(g, k, R[i][j], G.data(), MS[i].data()); if (satOpt && lastAcceptK >= 0) ak = lastAcceptK; }
            if (ak < 0) allKnown = false; else nextK = std::min(nextK, std::max(ak, k + 1));
            if (acc) { win.push_back(i); break; }
          }
        }
        if (!win.empty()) break;
        if (satOpt && allKnown) { specE += (u64)std::max(0, std::min(nextK, kmax + 1) - k - 1) * nRepsAll(R); k = nextK - 1; }
      }
      if (win.empty() && klim < kmax) { overBudget = true; return -1; }
      if (win.empty()) win = ord;
      auto pick = [&](const std::vector<int>& ws, int kk) {
        if (ws.size() == 1) return ws[0];
        std::vector<int> cn; for (int i : ws) cn.push_back(keys[i]);
        auto tt0 = std::chrono::steady_clock::now();
        int wn = tie_paper(g, kk, zt, cn);
        tTie += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tt0).count();
        return (int)(std::find(keys.begin(), keys.end(), wn) - keys.begin());
      };
      int wi = pick(win, k);
      { u64 nr = 0; for (auto& r : R) nr += r.size(); specW += (u64)(std::min(k, kmax) + (n23 ? 2 : 1)) * nr; }  // N23 (§23.2): + N_L for the clause
      if (n23) {  // N23 (spec §22.4): k* from Alg 6 or the count clause; differs from innova only at X levels
        int kstar = k; std::vector<int> ms(keys.size(), kmax + 1);
        for (int i : ord) { for (int r : R[i]) ms[i] = std::min(ms[i], k18(g, r, G.data())); kstar = std::min(kstar, ms[i]); }
        if (kstar < k) {
          u64 c = (u64)(kstar + 1) * R[wi].size();  // §23.2 c_L, charged before the certificate test
          if (wMax && specW - specW0 + c > wMax) { overBudget = true; return -1; }
          specW += c;
          bool cert = false;
          for (int kk = 0; kk <= kstar && !cert; kk++)
            for (size_t j = 0; j < R[wi].size() && !cert; j++) cert = p2cert(g, kk, R[wi][j], G.data(), MS[wi].data());
          if (!cert) {
            std::vector<int> winC; for (int i : ord) if (ms[i] == kstar) winC.push_back(i);
            k = kstar; win = winC; wi = pick(win, k);
          }
        }
      }
      tr.push_back({g, k, (int)keys.size(), (int)win.size()});
      if (lv) lv->push_back({g, k, keys[wi], zt});
      P = grp[wi];
    }
    return P[0];
  }
};


class InnovaRule : public IRule
{
    const int nMode;  // 2 = N4, 10 = N4 + N10, 23 = N4 + N10 + N23, 0 = N1-N3
public:
    explicit InnovaRule(int nModeIn) : nMode(nModeIn) {}
    const char* Name() const override { return nMode == 23 ? "innova_n23" : nMode == 10 ? "innova" : nMode == 2 ? "innova_n4b" : "innova_r5"; }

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
            pd.reset(new DK(nb, kmax, false, limits));
            DK& d = *pd;
            d.inn = true;
            d.n4 = nMode == 2 || nMode == 10 || nMode == 23;
            d.n10 = nMode == 10 || nMode == 23;
            d.n23 = nMode == 23;
            d.satOpt = d.incr = limits.fOpt;
            d.fast = limits.fOpt;
            for (int i = 1; i < nb; i++)
            {
                const Block& b = vBlocks[i];
                std::vector<int> ps = b.vParents;
                if (ps.empty()) ps.push_back(0);
                d.add(ps, b.nKey, b.nSelectedParent, b.nPast);
            }
            for (int t : vTips)
                if (t < 0 || t >= nb) throw Abort{INVALID, "tip index"};
            std::vector<std::array<int, 4>> tr;
            std::vector<DK::Level> lv;
            res.nSelected = d.dk_paper(vTips, tr, limits.fColourings ? &lv : nullptr);
            if (res.nSelected < 0 || d.overBudget)
                throw Abort{BUDGET, "work budget"};
            for (const auto& t : tr) { Level L; L.g = t[0]; L.k = t[1]; L.nGroups = t[2]; L.nWinners = t[3]; res.vTrace.push_back(L); }
            for (const DK::Level& L : lv)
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
            res.vBlockTrace.resize(nb);
            for (int i = 0; i < nb; i++)
                for (const auto& t : d.trace[i]) { Level L; L.g = t[0]; L.k = t[1]; L.nGroups = t[2]; L.nWinners = t[3]; res.vBlockTrace[i].push_back(L); }
            res.status = OK;
            res.nKEvals = d.st.k_evals;
            res.nColourings = d.st.colourings;
            res.nVotes = d.st.votes;
            res.nW = d.specW;
            res.nPeakBytes = d.Bytes();
        }
        catch (const Abort& a)
        {
            if (pd) { res.nPeakBytes = pd->Bytes(); res.nW = pd->specW; }
            res.status = a.status;
            res.strError = a.strWhy;
            res.nSelected = -1;
        }
        catch (const std::bad_alloc&)
        {
            res.status = MEMORY;
            res.strError = "allocation failed";
            res.nSelected = -1;
        }
        res.dMs = std::chrono::duration<double, std::milli>(clk::now() - t0).count();
        return res;
    }
};

} // namespace DK_ENGINE_NS
} // namespace
