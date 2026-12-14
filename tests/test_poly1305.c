// test_poly1305_diff.c
#include "poly1305.h"

#include <inttypes.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- deterministic PRNG (splitmix64) so failures are reproducible ----
static uint64_t rng_state;

static uint64_t rng_next(void) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z          = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z          = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static void rng_fill(u8 *out, size_t len) {
    for (size_t i = 0; i < len; i++) { out[i] = (u8)rng_next(); }
}

// ---- feeding strategies ----
enum feed_mode {
    FEED_ONESHOT,
    FEED_BYTEWISE,
    FEED_RANDOM_CHUNKS,
    FEED_MODE_COUNT
};

static const char *const FEED_NAMES[FEED_MODE_COUNT] = {"oneshot", "bytewise", "random-chunks"};

static void mac_ours(const u8 key[32], const u8 *msg, size_t len, enum feed_mode mode, u8 tag[16]) {
    char                  buf[96] = {0};
    struct Poly1305State *state   = make_poly1305_state(buf, sizeof(buf));

    poly1305_init(state, key);

    switch (mode) {
        case FEED_ONESHOT: poly1305_update(state, msg, len); break;
        case FEED_BYTEWISE:
            for (size_t i = 0; i < len; i++) { poly1305_update(state, msg + i, 1); }
            break;
        case FEED_RANDOM_CHUNKS: {
            size_t pos = 0;
            while (pos < len) {
                size_t n = (size_t)(rng_next() % 41); // 0..40, zero-length updates included
                if (n > len - pos) { n = len - pos; }
                poly1305_update(state, msg + pos, n);
                pos += n;
            }
            break;
        }
        default: break;
    }

    poly1305_finish(state, tag);
}

static void print_hex(FILE *f, const u8 *p, size_t n) {
    for (size_t i = 0; i < n; i++) { fprintf(f, "%02x", p[i]); }
}

static void report_failure(uint64_t seed, size_t iter, const char *data_kind, enum feed_mode mode, const u8 key[32], const u8 *msg,
                           size_t len, const u8 got[16], const u8 want[16]) {
    fprintf(stderr, "\nMISMATCH  seed=%" PRIu64 " iter=%zu data=%s feed=%s len=%zu\n", seed, iter, data_kind, FEED_NAMES[mode], len);
    fprintf(stderr, "  key : ");
    print_hex(stderr, key, 32);
    fprintf(stderr, "\n  got : ");
    print_hex(stderr, got, 16);
    fprintf(stderr, "\n  want: ");
    print_hex(stderr, want, 16);
    if (len <= 128) {
        fprintf(stderr, "\n  msg : ");
        print_hex(stderr, msg, len);
    }
    fprintf(stderr, "\n");
}

static size_t pick_length(void) {
    uint64_t roll = rng_next() % 100;
    if (roll < 60) { return (size_t)(rng_next() % 80); }   // dense around block boundaries
    if (roll < 90) { return (size_t)(rng_next() % 600); }  // a few dozen blocks
    if (roll < 98) { return (size_t)(rng_next() % 5000); } // long
    return 16 * (size_t)(rng_next() % 64);                 // exact multiples of 16 (including 0)
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) {
        fprintf(stderr, "sodium_init failed\n");
        return 2;
    }

    size_t   iterations = (argc > 1) ? (size_t)strtoull(argv[1], NULL, 10) : 100000;
    uint64_t seed       = (argc > 2) ? strtoull(argv[2], NULL, 10) : (uint64_t)randombytes_random() << 32 | randombytes_random();

    rng_state = seed;
    printf("poly1305 diff test: %zu iterations, seed=%" PRIu64 "\n", iterations, seed);

    u8 *msg = malloc(8192);
    if (msg == NULL) { return 2; }

    for (size_t iter = 0; iter < iterations; iter++) {
        u8 key[32];
        rng_fill(key, sizeof(key));

        // Occasionally stress the key extremes (r maxed before clamping, s maxed, etc).
        switch (rng_next() % 8) {
            case 0: memset(key, 0xff, 32); break;
            case 1: memset(key + 16, 0xff, 16); break;
            case 2: memset(key + 16, 0x00, 16); break;
            case 3: memset(key, 0x00, 16); break;
            default: break;
        }

        size_t      len = pick_length();
        const char *data_kind;
        switch (rng_next() % 6) {
            case 0:
                memset(msg, 0xff, len);
                data_kind = "all-ff";
                break;
            case 1:
                memset(msg, 0x00, len);
                data_kind = "all-00";
                break;
            default:
                rng_fill(msg, len);
                data_kind = "random";
                break;
        }

        u8 want[16];
        crypto_onetimeauth_poly1305(want, msg, len, key);

        // Test every feeding strategy against the same libsodium tag.
        for (int m = 0; m < FEED_MODE_COUNT; m++) {
            u8 got[16];
            mac_ours(key, msg, len, (enum feed_mode)m, got);
            if (memcmp(got, want, 16) != 0) {
                report_failure(seed, iter, data_kind, (enum feed_mode)m, key, msg, len, got, want);
                free(msg);
                return 1;
            }
        }
    }

    free(msg);
    printf("poly1305 diff test: all %zu iterations matched libsodium\n", iterations);
    return 0;
}
