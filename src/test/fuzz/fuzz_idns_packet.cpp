// Copyright (c) 2026 The Innova developers
// Fuzz target: IDNS request parser and reply encoder. The first input bytes pick the
// zone value and output cap; the rest is the UDP request.

#include "../../idnspacket.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 3 || size > 4096)
        return 0;
    const size_t nValue = data[0] % 200;
    const size_t nCap = 12 + (data[1] * 2) % 501;
    const uint8_t mode = data[2];
    data += 3;
    size -= 3;
    if (nValue > size)
        return 0;
    const std::string strValue((const char*)data, nValue);
    data += nValue;
    size -= nValue;

    CIDnsZoneConfig cfg;
    if (mode & 1)
        cfg.strGwSuffix = ".gw.example";
    if (mode & 2)
        cfg.setAllowedTld.insert("coin");
    if (mode & 4)
        cfg.mapLocal["router"] = strValue;
    const IDnsLookupFn lookup = [&](const std::string& k, std::string& v) {
        if (mode & 8)
            return IDNS_LOOKUP_BUSY;
        if (k.size() % 3 == 0)
            return IDNS_LOOKUP_MISSING;
        v = strValue + "|A=1.2.3.4,::1|AAAA=::1|NS=ns.coin|MX=m.coin:5|TXT=" + k + "|SD=" + k;
        return IDNS_LOOKUP_FOUND;
    };
    const IDnsRandFn rand = [&](int n) { return (int)(mode % n); };

    std::vector<uint8_t> req(data, data + size);
    std::vector<uint8_t> out(nCap + 64, 0xa5);
    const size_t n = IDnsBuildResponse(req.empty() ? NULL : &req[0], req.size(), &out[0], nCap, cfg, lookup,
                                       (mode & 16) ? rand : IDnsRandFn());
    if (n > nCap || n > IDNS_MAX_UDP)
        abort();
    for (size_t i = nCap; i < out.size(); ++i)
        if (out[i] != 0xa5)
            abort();
    if (n > 0 && (n < IDNS_HEADER_SIZE || out[0] != req[0] || out[1] != req[1] || !(out[2] & 0x80)))
        abort();
    return 0;
}

#ifdef INNOVA_FUZZ_STANDALONE_MAIN
// Without libFuzzer: replay files given as arguments, else run seeded random inputs.
int main(int argc, char** argv)
{
    if (argc > 1)
    {
        for (int i = 1; i < argc; ++i)
        {
            FILE* f = fopen(argv[i], "rb");
            if (f == NULL)
                continue;
            std::vector<uint8_t> b;
            uint8_t chunk[4096];
            size_t r;
            while ((r = fread(chunk, 1, sizeof(chunk), f)) > 0)
                b.insert(b.end(), chunk, chunk + r);
            fclose(f);
            LLVMFuzzerTestOneInput(b.empty() ? NULL : &b[0], b.size());
        }
        return 0;
    }
    const long nIters = getenv("IDNS_FUZZ_ITERS") ? atol(getenv("IDNS_FUZZ_ITERS")) : 2000000;
    uint64_t s = 0x9e3779b97f4a7c15ULL;
    std::vector<uint8_t> b;
    for (long it = 0; it < nIters; ++it)
    {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        const size_t len = 3 + (s % 600);
        b.resize(len);
        for (size_t i = 0; i < len; ++i)
        {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            b[i] = (uint8_t)s;
        }
        // Mostly well-formed headers and short labels, so the deep paths run.
        const size_t nValue = b[0] % 200;
        const size_t h = 3 + nValue;
        if ((s >> 20) % 4 != 0 && len > h + 12)
        {
            b[h + 2] &= 0x01; b[h + 3] &= 0x0f;
            b[h + 4] = 0; b[h + 5] = 1;
            memset(&b[h + 6], 0, 6);
            for (size_t p = h + 12; p < len; )
            {
                const uint8_t l = b[p] % 8;
                b[p] = (p + l + 1 < len && (s >> (p % 40)) % 6) ? l : 0;
                if (b[p] == 0) { if (p + 2 < len) { b[p + 1] = 0; b[p + 2] = (uint8_t)((s >> 8) % 3 == 0 ? 255 : 1); } if (p + 4 < len) { b[p + 3] = 0; b[p + 4] = 1; } break; }
                for (size_t k = 1; k <= l; ++k)
                    b[p + k] = "abcoinrtw.-"[b[p + k] % 11];
                p += l + 1;
            }
        }
        LLVMFuzzerTestOneInput(&b[0], b.size());
    }
    fprintf(stderr, "ran %ld inputs\n", nIters);
    return 0;
}
#endif
