#!/usr/bin/env python3
"""Bounded adversarial search over the private-finality count quorum.

Model (one chain, every counted note vote names the chain's own boundary, so
winners == counted tags):

  ref(E)  = min(CAP, the RANK-th smallest of the LOOKBACK previous epoch counts)
  tier(E) = NONE if c < 2, SOFT if 2*c < ref(E), else HARD
  an epoch finalizes when it and the two before it are HARD.

Honest turnout h(E) is adversarial within [m, 2m] (m in [lo, hi]); an attacker
adds a(E) >= 0 notes, c(E) = min(CAP, h(E) + a(E)). The lookback before the fork
is adversarial too. The search reports the longest run of epochs with no
finalization and fails when it exceeds --bound, or finds a cycle that never
finalizes.

Phases: periodic schedules, the descending-SOFT construction, a depth-first
search with a transposition table over quantized attacker levels, and a
randomized hill climb. All bounded; none is a proof.
"""

from __future__ import annotations

import argparse
import itertools
import random
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

CAP = 128
LOOKBACK = 30
RANK = 10
CONFIRM = 3
MIN_VOTERS = 2


def reference(window: Sequence[int]) -> int:
    return min(CAP, sorted(window)[RANK - 1])


def tier(count: int, ref: int) -> int:
    if count < MIN_VOTERS:
        return 0
    return 1 if 2 * count < ref else 2


def longest_gap(initial: Sequence[int], counts: Iterable[int]) -> Tuple[int, int]:
    """(longest run with no finalization, epochs simulated). A trailing run counts."""
    window = list(initial)
    streak = 0
    gap = 0
    longest = 0
    n = 0
    for c in counts:
        c = min(CAP, c)
        ref = reference(window)
        t = tier(c, ref)
        streak = streak + 1 if t == 2 else 0
        n += 1
        if streak >= CONFIRM:
            longest = max(longest, gap)
            gap = 0
        else:
            gap += 1
        window = window[1:] + [c]
    return max(longest, gap), n


def honest_levels(m: int) -> List[int]:
    return [m, 2 * m]


def attacker_levels(m: int) -> List[int]:
    levels = {0}
    v = 1
    while v <= CAP:
        levels.add(v)
        levels.add(min(CAP, v + v // 2))
        v *= 2
    for k in (1, 2, 3, 4, 6, 8):
        levels.add(min(CAP, k * m))
    return sorted(levels)


def initial_windows(m: int) -> List[List[int]]:
    out = [[m] * LOOKBACK, [2 * m] * LOOKBACK, [CAP] * LOOKBACK, [0] * LOOKBACK]
    out.append([CAP] * 21 + [m] * 9)
    out.append([m] * 9 + [CAP] * 21)
    return out


def phase_periodic(m: int, max_period: int, epochs: int, bound: int) -> Tuple[int, str]:
    worst = 0
    witness = ""
    attack = attacker_levels(m)
    for period in range(1, max_period + 1):
        for pattern in itertools.product(attack, repeat=period):
            for honest in (m, 2 * m):
                seq = [honest + pattern[i % period] for i in range(epochs)]
                for init in initial_windows(m):
                    gap, _ = longest_gap(init, seq)
                    if gap > worst:
                        worst = gap
                        witness = "periodic m=%d h=%d pattern=%s" % (m, honest, list(pattern))
                    if gap >= epochs - LOOKBACK:
                        return gap, witness + " (never finalizes)"
        if worst > bound:
            break
    return worst, witness


def phase_descending(m: int, epochs: int) -> Tuple[int, str]:
    """Floods that step down by just over half, so each new level is SOFT against the last."""
    worst = 0
    witness = ""
    for start in (CAP, CAP // 2, 96, 64):
        for run in (3, 5, 10, 20, 21, 30):
            for low_gap in (1, 2):
                seq: List[int] = []
                level = start
                while len(seq) < epochs and level > 2 * m:
                    for _ in range(run):
                        for _ in range(low_gap):
                            seq.append(m)
                        seq.append(level)
                    level = level // 2 + 1
                seq += [m] * max(0, epochs - len(seq))
                for init in initial_windows(m):
                    gap, _ = longest_gap(init, seq[:epochs])
                    if gap > worst:
                        worst = gap
                        witness = ("descending m=%d start=%d run=%d low_gap=%d"
                                   % (m, start, run, low_gap))
    return worst, witness


class DepthSearch:
    """Longest finalization-free path over (honest, attacker) choices, node-bounded."""

    def __init__(self, m: int, node_budget: int, depth_limit: int):
        self.m = m
        self.options = sorted({min(CAP, h + a) for h in honest_levels(m)
                               for a in attacker_levels(m)}, reverse=True)
        self.node_budget = node_budget
        self.depth_limit = depth_limit
        self.nodes = 0
        self.memo: Dict[Tuple[Tuple[int, ...], int], int] = {}
        self.cycle = False

    def run(self, init: Sequence[int]) -> int:
        on_path: set = set()
        return self._dfs(tuple(init), 0, 0, on_path)

    def _dfs(self, window: Tuple[int, ...], streak: int, depth: int, on_path: set) -> int:
        key = (window, streak)
        if key in on_path:
            self.cycle = True
            return self.depth_limit
        cached = self.memo.get(key)
        if cached is not None:
            return cached
        if depth >= self.depth_limit or self.nodes >= self.node_budget:
            return 0
        self.nodes += 1
        on_path.add(key)
        ref = reference(window)
        best = 0
        for c in self.options:
            t = tier(c, ref)
            next_streak = streak + 1 if t == 2 else 0
            if next_streak >= CONFIRM:
                continue
            length = 1 + self._dfs(window[1:] + (c,), next_streak, depth + 1, on_path)
            if length > best:
                best = length
            if self.cycle or best >= self.depth_limit:
                break
        on_path.discard(key)
        self.memo[key] = best
        return best


def phase_depth(m: int, node_budget: int, depth_limit: int) -> Tuple[int, str, bool]:
    worst = 0
    witness = ""
    for init in initial_windows(m):
        search = DepthSearch(m, node_budget, depth_limit)
        got = search.run(init)
        if search.cycle:
            return depth_limit, "depth m=%d cycle from init=%s" % (m, init[:3]), True
        if got > worst:
            worst = got
            witness = "depth m=%d init=%s nodes=%d" % (m, init[:3], search.nodes)
    return worst, witness, False


def phase_random(m: int, epochs: int, iterations: int, rng: random.Random) -> Tuple[int, str]:
    attack = attacker_levels(m)
    worst = 0
    witness = ""
    seq = [m] * epochs
    init = [CAP] * LOOKBACK
    best_gap, _ = longest_gap(init, seq)
    for _ in range(iterations):
        trial = list(seq)
        for _ in range(rng.randint(1, 6)):
            i = rng.randrange(epochs)
            trial[i] = rng.choice(honest_levels(m)) + rng.choice(attack)
        gap, _ = longest_gap(init, trial)
        if gap >= best_gap:
            seq = trial
            best_gap = gap
        if best_gap > worst:
            worst = best_gap
            witness = "random m=%d" % m
    return worst, witness


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bound", type=int, default=180,
                        help="largest acceptable gap between finalizations, in epochs")
    parser.add_argument("--honest-min", type=int, default=2)
    parser.add_argument("--honest-max", type=int, default=16)
    parser.add_argument("--max-period", type=int, default=2)
    parser.add_argument("--epochs", type=int, default=400)
    parser.add_argument("--depth-limit", type=int, default=400)
    parser.add_argument("--node-budget", type=int, default=200000)
    parser.add_argument("--random-iterations", type=int, default=20000)
    parser.add_argument("--seed", type=int, default=5205)
    parser.add_argument("--quick", action="store_true", help="small budgets, for a smoke run")
    args = parser.parse_args(argv)
    if args.quick:
        args.max_period = 2
        args.epochs = 300
        args.depth_limit = 220
        args.node_budget = 20000
        args.random_iterations = 2000
    if args.honest_min < MIN_VOTERS or args.honest_max < args.honest_min:
        parser.error("honest range must be at least %d" % MIN_VOTERS)

    rng = random.Random(args.seed)
    overall = 0
    overall_witness = ""
    failed = False
    for m in range(args.honest_min, args.honest_max + 1):
        results = []
        results.append(phase_periodic(m, args.max_period, args.epochs, args.bound))
        results.append(phase_descending(m, args.epochs))
        depth_gap, depth_witness, cycle = phase_depth(m, args.node_budget, args.depth_limit)
        results.append((depth_gap, depth_witness))
        results.append(phase_random(m, args.epochs, args.random_iterations, rng))
        gap, witness = max(results, key=lambda r: r[0])
        print("m=%2d longest gap %4d epochs  (%s)%s" % (m, gap, witness,
                                                           "  CYCLE" if cycle else ""))
        if gap > overall:
            overall = gap
            overall_witness = witness
        if cycle or gap > args.bound:
            failed = True
    print("longest gap found: %d epochs (bound %d): %s" % (overall, args.bound, overall_witness))
    if failed:
        print("FAIL: the search exceeded the bound; revisit the rank and lookback")
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
