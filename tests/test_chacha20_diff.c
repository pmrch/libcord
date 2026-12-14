// diff_chacha20.c
#include "chacha20.h"
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct ChaCha20State {
    u32 keystream[CHACHA_WORDS];
    u8  block[CHACHA_BLOCK_BYTES];
    u8  used, exhausted;
} ChaCha20State;

// Adapt this if str_ref is not a plain pointer (same wrapper as before)
static i8 enc(ChaCha20State *c, const u8 *in, u64 len, u8 *out) { return chacha20_encrypt(c, (str_ref)in, len, out); }

// Small reproducible PRNG (xorshift64*)
static uint64_t rng_state;
static uint64_t rng(void) {
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1DULL;
}
static void rng_bytes(u8 *p, size_t n) {
    for (size_t i = 0; i < n; i++) p[i] = (u8)rng();
}

static void print_hex(const char *label, const u8 *p, size_t n) {
    printf("  %s: ", label);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

#define MAX_LEN 10000

int main(int argc, char **argv) {
    if (sodium_init() < 0) {
        puts("sodium_init failed");
        return 2;
    }

    uint64_t seed  = argc > 1 ? strtoull(argv[1], NULL, 0) : 12345;
    long     cases = argc > 2 ? strtol(argv[2], NULL, 0) : 200000;
    rng_state      = seed ? seed : 1;
    printf("seed=%llu cases=%ld\n", (unsigned long long)seed, cases);

    static u8 in[MAX_LEN], expected[MAX_LEN], got[MAX_LEN];
    long      failed = 0;

    for (long t = 0; t < cases; t++) {
        u8 key[32], nonce[12];
        rng_bytes(key, 32);
        rng_bytes(nonce, 12);

        // Pick a counter. Sometimes force it near the end of the 32-bit range.
        uint32_t counter = (uint32_t)rng();
        if (rng() % 8 == 0) counter = 0xFFFFFFFFu - (uint32_t)(rng() % 200);
        if (rng() % 16 == 0) counter = 0;

        // Pick a length (biased towards edge sizes), but never past the counter limit,
        // since both implementations treat counter overflow as misuse.
        size_t len;
        switch (rng() % 4) {
            case 0: len = rng() % 130; break; // small, around 1-2 blocks
            case 1:
                len = (rng() % 20) * 64 + (rng() % 3) - 1;
                if ((int64_t)len < 0) len = 0;
                break; // near block multiples
            default: len = rng() % (MAX_LEN + 1); break;
        }
        if (len > MAX_LEN) len = MAX_LEN;
        uint64_t blocks_left = 0x100000000ULL - counter; // blocks available before wrap
        if ((uint64_t)((len + 63) / 64) > blocks_left) len = (size_t)(blocks_left * 64);

        rng_bytes(in, len);

        // Reference: libsodium
        crypto_stream_chacha20_ietf_xor_ic(expected, in, len, nonce, counter, key);

        // Ours: random chunking
        ChaCha20State c = {0};
        chacha20_init(&c, key, counter, nonce);
        size_t off = 0;
        int    err = 0;
        while (off < len) {
            size_t n = (size_t)(rng() % 150) + 1;
            if (rng() % 4 == 0) n = len - off; // sometimes one big call
            if (n > len - off) n = len - off;
            if (enc(&c, in + off, n, got + off) != 0) {
                err = 1;
                break;
            }
            off += n;
        }

        if (err || (len && memcmp(expected, got, len) != 0)) {
            failed++;
            if (failed <= 5) {
                printf("MISMATCH at case %ld: len=%zu counter=%u err=%d\n", t, len, counter, err);
                print_hex("key  ", key, 32);
                print_hex("nonce", nonce, 12);
                size_t i = 0;
                while (i < len && expected[i] == got[i]) i++;
                printf("  first difference at byte %zu\n", i);
            }
        }
    }

    printf("%ld cases, %ld failed\n", cases, failed);
    return failed ? 1 : 0;
}
