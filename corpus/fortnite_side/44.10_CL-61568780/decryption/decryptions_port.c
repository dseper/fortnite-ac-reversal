// decryptions_port.c — pure C transcription of decryptions/*.cpp
// Built as part of STEP 4 verification. No UE dependency.
// Each decode is bit-for-bit equivalent to the shipped decryptions header.
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>

static inline uint32_t rotl32(uint32_t v, unsigned n) { n &= 31; return (v << n) | (v >> (32 - n)); }
static inline uint64_t rotl64(uint64_t v, unsigned n) { n &= 63; return (v << n) | (v >> (64 - n)); }

uint32_t fname_index_of(uint32_t raw) {
    if (!raw) return 0;
    uint32_t v = raw + 0xFFFFFFFFu;
    v ^= 0x8c1e2du;
    v = rotl32(v, 8);
    v ^= 0xa3d73374u;
    v *= 0x943b21cfu;
    v += 1u;
    return v ? v : 0xc67c4a66u;
}
uint32_t fname_number_of(uint32_t raw) {
    uint32_t v = raw + 0xFFFFFFFFu;
    v ^= 0x8c1e2du; v = rotl32(v, 8);
    v ^= 0x63ff6fcau; v *= 0x943b21cfu; return v + 1u;
}

uint64_t gobjects_decode_table(uint64_t v) {
    v ^= 0x94fc7aull; v = rotl64(v, 61); v ^= 0x11306c56ull; v *= 0x7244b983d2f9d73ull; return v;
}
uint32_t gobjects_decode_count(uint32_t v) {
    v ^= 0x8c1e2du; v = rotl32(v, 8); v ^= 0xeb43043u; v *= 0x943b21cfu; return v;
}
uint32_t gobjects_decode_index(uint32_t v) {
    v ^= 0x8c1e2du; v = rotl32(v, 8); v ^= 0x7c4020ffu; v *= 0x943b21cfu; return v;
}
uint32_t gobjects_decode_slot(uint32_t v) {
    v ^= 0x8c1e2du; v = rotl32(v, 8); v ^= 0x5d19916eu; v *= 0x943b21cfu; return v;
}

uint64_t uworld_decode(uint64_t v) {
    v ^= 0x94fc7aull; v = rotl64(v, 61); v ^= 0xa3d73374ull; v *= 0x7244b983d2f9d73ull; return v;
}

uint64_t fieldptr_decode(uint64_t v) {
    if ((v & 1ull) == 0) return v;
    uint64_t rax, rcx, rdx, r8;
    rcx = v & 0xFFFFFFFFFFFFFFFEull;
    rdx = 0x31A4013859DBF158ull ^ rcx;
    rax = 0x137F985358D14650ull + rdx;
    rcx = rax & 0xFFFFull;
    rdx = (rax >> 0x28) & 0xFF0000ull;
    r8  = (rax >> 0x18) & 0xFF000000ull;
    r8 |= rcx; r8 |= rdx;
    rdx = ((rax >> 0x8) & 0xFF00000000ull) | r8;
    rcx = ((rax << 0x8) & 0xFF0000000000ull);
    r8  = rcx | rdx;
    rcx = ((rax & 0xFF000000ull) << 0x18) | r8;
    rax = ((rax & 0xFF0000ull) << 0x28) | rcx;
    return 0xD6E8A5E8DE965A06ull ^ rax;
}

/* round-trip test driver */
int main(void) {
    struct { uint64_t in, exp; } v[] = {
        {0x2F72AC00858CAAC3ull, 0xFEDD29AD88A4FBECull},
        {0x1894B4FB9FEE91F3ull, 0xD0F7B2A66EAAFCFCull},
        {0x0123456789ABCDEFull, 0x97C11634D8D2D900ull},
        {0xFEDCBA9876543211ull, 0xB76056BB2674539Eull},
        {0x5555AAAA3333CCCDull, 0x6F2B40ABAFEED9E2ull},
        {0x00007FF012345679ull, 0x164CBEFFFAD3B776ull},
        {0x8CA96BBFC9DF1E5Full, 0x00007FEA53466F50ull},
        {0xD7696BBFC9DE416Full, 0x00007FEA936CAC80ull},
        {0xEBA96BBFC9DE56CFull, 0x00007FEA537BB7E0ull},
        {0xEBA96BBFC9DECC0Full, 0x00007FEA537BD9A0ull},
        {0xEBA96BBFC9DEC89Full, 0x00007FEA537BDA10ull},
        {0xEBA96BBFC9DE839Full, 0x00007FEA537BE310ull},
        {0xD7696BBFC9DE536Full, 0x00007FEA936CB280ull},
        {0xE6A96BBFC9DED48Full, 0x00007FEA537C3620ull},
    };
    int fail = 0;
    for (size_t i = 0; i < sizeof(v)/sizeof(v[0]); ++i) {
        uint64_t got = fieldptr_decode(v[i].in);
        bool ok = got == v[i].exp;
        printf("%2zu  in=0x%016llx  exp=0x%016llx  got=0x%016llx  %s\n",
               i, (unsigned long long)v[i].in,
               (unsigned long long)v[i].exp,
               (unsigned long long)got, ok ? "OK" : "FAIL");
        if (!ok) fail++;
    }
    printf("fieldptr vectors: %zu total, %d failing\n", sizeof(v)/sizeof(v[0]), fail);
    return fail;
}
