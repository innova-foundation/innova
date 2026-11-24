// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "dagknight.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <functional>
#include <map>
#include <tuple>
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

// GCC only: clang applies the pragma to template instantiations, which are shared across the binary.
#if defined(__x86_64__) && defined(__GNUC__) && !defined(__clang__) && !defined(DK_NO_POPCNT_DISPATCH)
#define DK_POPCNT_DISPATCH 1
#endif

#define DK_ENGINE_NS engine_base
#include "dagknight_engine.h"
#undef DK_ENGINE_NS

#ifdef DK_POPCNT_DISPATCH
#pragma GCC push_options
#pragma GCC target("popcnt")
#define DK_ENGINE_NS engine_popcnt
#include "dagknight_engine.h"
#undef DK_ENGINE_NS
#pragma GCC pop_options

namespace {
bool HasPopcnt()
{
    static const bool f = [] { __builtin_cpu_init(); return __builtin_cpu_supports("popcnt") != 0; }();
    return f;
}
} // namespace
#endif

std::unique_ptr<IRule> MakeRule(const std::string& strName)
{
    int nMode;
    if (strName == "innova" || strName == "innova_n10")
        nMode = 10;
    else if (strName == "innova_n23")
        nMode = 23;
    else if (strName == "innova_n4b")
        nMode = 2;
    else if (strName == "innova_r5")
        nMode = 0;
    else
        return std::unique_ptr<IRule>();
#ifdef DK_POPCNT_DISPATCH
    if (HasPopcnt())
        return std::unique_ptr<IRule>(new engine_popcnt::InnovaRule(nMode));
#endif
    return std::unique_ptr<IRule>(new engine_base::InnovaRule(nMode));
}

} // namespace dagknight
