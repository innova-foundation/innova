/* Regtest helper: grind the nonce of an 80-byte header until its Tribus hash meets a target.
   Usage: tribus_grind <header hex> <target hex, big-endian>; prints the solved header hex. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sph_jh.h"
#include "sph_keccak.h"
#include "sph_echo.h"

static void tribus(const unsigned char* in, unsigned char out[32])
{
    unsigned char a[64], b[64], c[64];
    sph_jh512_context jh; sph_keccak512_context kc; sph_echo512_context ec;
    sph_jh512_init(&jh); sph_jh512(&jh, in, 80); sph_jh512_close(&jh, a);
    sph_keccak512_init(&kc); sph_keccak512(&kc, a, 64); sph_keccak512_close(&kc, b);
    sph_echo512_init(&ec); sph_echo512(&ec, b, 64); sph_echo512_close(&ec, c);
    memcpy(out, c, 32);
}

static int unhex(const char* s, unsigned char* out, size_t n)
{
    if (strlen(s) != 2 * n) return 0;
    for (size_t i = 0; i < n; i++) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0; out[i] = (unsigned char)v; }
    return 1;
}

int main(int argc, char** argv)
{
    unsigned char hdr[80], target[32], h[32];
    if (argc != 3 || !unhex(argv[1], hdr, 80) || !unhex(argv[2], target, 32)) return 2;
    for (unsigned long long nonce = 0; nonce <= 0xffffffffULL; nonce++)
    {
        hdr[76] = nonce & 0xff; hdr[77] = (nonce >> 8) & 0xff; hdr[78] = (nonce >> 16) & 0xff; hdr[79] = (nonce >> 24) & 0xff;
        tribus(hdr, h);
        int le = 1; /* little-endian hash vs big-endian target */
        for (int i = 0; i < 32; i++) {
            unsigned char x = h[31 - i];
            if (x < target[i]) break;
            if (x > target[i]) { le = 0; break; }
        }
        if (le) { for (int i = 0; i < 80; i++) printf("%02x", hdr[i]); printf("\n"); return 0; }
    }
    return 1;
}
