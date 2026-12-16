// test_chacha20.c
#include "chacha20.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0, g_run = 0;

#define CHECK(cond, ...) do { g_run++; if (!(cond)) { g_fail++; \
    printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void hexdump(const char *label, const u8 *p, size_t n) {
    printf("    %s:", label);
    for (size_t i = 0; i < n; i++) {
        if (i % 16 == 0) printf("\n     ");
        printf(" %02x", p[i]);
    }
    printf("\n");
}

static str_ref make_str_ref(const u8 *p) { return (str_ref)p; }

static i8 enc(ChaCha20State *c, const u8 *in, u64 len, u8 *out) { return chacha20_encrypt(c, make_str_ref(in), len, out); }

// ---------- vectors ----------
static const char PT[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
#define PT_LEN 114

// RFC 7539 / RFC 8439 section 2.4.2 ciphertext
static const u8 CT[PT_LEN] = {0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81, 0xe9,
                              0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b, 0xf9, 0x1b,
                              0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57, 0x16, 0x39, 0xd6,
                              0x24, 0xe6, 0x51, 0x52, 0xab, 0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8, 0x07, 0xca, 0x0d, 0xbf,
                              0x50, 0x0d, 0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e, 0x52, 0xbc, 0x51, 0x4d, 0x16,
                              0xcc, 0xf8, 0x06, 0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36, 0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3,
                              0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42, 0x87, 0x4d};

// RFC 7539 / RFC 8439 appendix A.1, test vector #1 (zero key/nonce, counter 0), block 0 and first 16 bytes of block 1
static const u8 ZERO_BLK0[64]      = {0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5, 0x53, 0x86, 0xbd, 0x28,
                                      0xbd, 0xd2, 0x19, 0xb8, 0xa0, 0x8d, 0xed, 0x1a, 0xa8, 0x36, 0xef, 0xcc, 0x8b, 0x77, 0x0d, 0xc7,
                                      0xda, 0x41, 0x59, 0x7c, 0x51, 0x57, 0x48, 0x8d, 0x77, 0x24, 0xe0, 0x3f, 0xb8, 0xd8, 0x4a, 0x37,
                                      0x6a, 0x43, 0xb8, 0xf4, 0x15, 0x18, 0xa1, 0x1c, 0xc3, 0x87, 0xb6, 0x69, 0xb2, 0xee, 0x65, 0x86};
static const u8 ZERO_BLK1_HEAD[16] = {0x9f, 0x07, 0xe7, 0xbe, 0x55, 0x51, 0x38, 0x7a, 0x98, 0xba, 0x97, 0x7c, 0x73, 0x2d, 0x08, 0x0d};

static u8       KEY[32];
static const u8 NONCE[12]     = {0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0};
static const u8 NONCE_232[12] = {0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0}; // section 2.3.2 nonce

static void make_key(void) {
    for (int i = 0; i < 32; i++) KEY[i] = (u8)i;
}

// ---------- tests ----------
static void test_init_and_block_232(void) {
    printf("[init & block, RFC 2.3.2]\n");
    ChaCha20State c       = {0};
    u8            blk[64] = {0}, zeros[64] = {0}, ks[64] = {0};
    const u8      exp_head[16] = {0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4};

    chacha20_init(&c, KEY, 1, NONCE_232);
    chacha20_block(&c);
    chacha20_get_serialized(&c, blk);
    CHECK(memcmp(blk, exp_head, 16) == 0, "serialized block head wrong");
    if (memcmp(blk, exp_head, 16)) hexdump("got", blk, 16);

    // A second serialize call on the same block should be idempotent
    u8 blk2[64] = {0};
    chacha20_get_serialized(&c, blk2);
    CHECK(memcmp(blk, blk2, 64) == 0, "chacha20_get_serialized mutated or shifted block");

    // Encrypting 64 zero bytes with a fresh counter=1 state should match the generated block
    ChaCha20State c_enc = {0};
    chacha20_init(&c_enc, KEY, 1, NONCE_232);
    CHECK(enc(&c_enc, zeros, 64, ks) == 0, "encrypt returned error");
    CHECK(memcmp(blk, ks, 64) == 0, "block output != keystream block");

    chacha20_destroy(&c);
    chacha20_destroy(&c_enc);
}

static void test_zero_vector(void) {
    printf("[RFC A.1 zero key/nonce]\n");
    u8            key[32] = {0}, nonce[12] = {0}, zeros[192] = {0}, out[192] = {0};
    ChaCha20State c = {0};

    chacha20_init(&c, key, 0, nonce);
    CHECK(enc(&c, zeros, 128, out) == 0, "encrypt returned error");
    CHECK(memcmp(out, ZERO_BLK0, 64) == 0, "block 0 mismatch");
    if (memcmp(out, ZERO_BLK0, 64)) hexdump("got", out, 64);
    CHECK(memcmp(out + 64, ZERO_BLK1_HEAD, 16) == 0, "block 1 mismatch (counter increment or state mutation?)");
    if (memcmp(out + 64, ZERO_BLK1_HEAD, 16)) hexdump("got", out + 64, 16);

    // Next block after two 64-byte blocks must use counter 2
    ChaCha20State c2       = {0};
    u8            blk2[64] = {0}, enc2[64] = {0};
    chacha20_init(&c2, key, 2, nonce);
    chacha20_block(&c2);
    chacha20_get_serialized(&c2, blk2);
    CHECK(enc(&c, zeros + 128, 64, enc2) == 0, "third block encrypt returned error");
    CHECK(memcmp(enc2, blk2, 64) == 0, "counter progression mismatch after two blocks");

    chacha20_destroy(&c);
    chacha20_destroy(&c2);
}

static void test_rfc_242(void) {
    printf("[RFC 2.4.2 encryption]\n");
    CHECK(sizeof(PT) - 1 == PT_LEN, "plaintext length is %zu", sizeof(PT) - 1);
    u8            out[PT_LEN];
    ChaCha20State c = {0};

    chacha20_init(&c, KEY, 1, NONCE);
    CHECK(enc(&c, (const u8 *)PT, PT_LEN, out) == 0, "encrypt returned error");
    CHECK(memcmp(out, CT, PT_LEN) == 0, "ciphertext mismatch");
    if (memcmp(out, CT, PT_LEN)) {
        size_t i = 0;
        while (i < PT_LEN && out[i] == CT[i]) i++;
        printf("    first difference at byte %zu\n", i);
        hexdump("got", out, PT_LEN);
        hexdump("expected", CT, PT_LEN);
    }

    chacha20_destroy(&c);
}

static void test_chunking(void) {
    printf("[chunking invariance]\n");
    u8 out[PT_LEN];

    // every two-way split
    for (size_t a = 0; a <= PT_LEN; a++) {
        ChaCha20State c = {0};
        chacha20_init(&c, KEY, 1, NONCE);
        memset(out, 0, sizeof out);
        enc(&c, (const u8 *)PT, a, out);
        enc(&c, (const u8 *)PT + a, PT_LEN - a, out + a);
        CHECK(memcmp(out, CT, PT_LEN) == 0, "split at %zu differs", a);
        chacha20_destroy(&c);
    }

    // byte at a time
    {
        ChaCha20State c = {0};
        chacha20_init(&c, KEY, 1, NONCE);
        for (size_t i = 0; i < PT_LEN; i++) enc(&c, (const u8 *)PT + i, 1, out + i);
        CHECK(memcmp(out, CT, PT_LEN) == 0, "byte-at-a-time differs");
        chacha20_destroy(&c);
    }

    // pseudo-random chunk sizes, many seeds
    for (unsigned seed = 1; seed <= 200; seed++) {
        ChaCha20State c = {0};
        chacha20_init(&c, KEY, 1, NONCE);
        srand(seed);
        size_t off = 0;
        while (off < PT_LEN) {
            size_t n = (size_t)(rand() % 70) + 1;
            if (n > PT_LEN - off) n = PT_LEN - off;
            enc(&c, (const u8 *)PT + off, n, out + off);
            off += n;
        }
        CHECK(memcmp(out, CT, PT_LEN) == 0, "random chunking seed %u differs", seed);
        chacha20_destroy(&c);
    }

    // zero-length calls must be harmless
    {
        ChaCha20State c = {0};
        chacha20_init(&c, KEY, 1, NONCE);
        enc(&c, (const u8 *)PT, 0, out);
        enc(&c, (const u8 *)PT, PT_LEN, out);
        enc(&c, (const u8 *)PT, 0, out);
        CHECK(memcmp(out, CT, PT_LEN) == 0, "zero-length calls changed output");
        chacha20_destroy(&c);
    }
}

static void test_roundtrip_and_inplace(void) {
    printf("[round trip / in place]\n");
    u8            ct[PT_LEN], back[PT_LEN];
    ChaCha20State c = {0}, d = {0};

    chacha20_init(&c, KEY, 1, NONCE);
    enc(&c, (const u8 *)PT, PT_LEN, ct);
    chacha20_init(&d, KEY, 1, NONCE);
    enc(&d, ct, PT_LEN, back);
    CHECK(memcmp(back, PT, PT_LEN) == 0, "decrypt(encrypt(x)) != x");

    u8 buf[PT_LEN];
    memcpy(buf, PT, PT_LEN);
    ChaCha20State e = {0};
    chacha20_init(&e, KEY, 1, NONCE);
    enc(&e, buf, PT_LEN, buf);
    CHECK(memcmp(buf, CT, PT_LEN) == 0, "in-place encryption differs");
    // note: in == out violates 'restrict' formally; remove this test if you want to keep that contract

    chacha20_destroy(&c);
    chacha20_destroy(&d);
    chacha20_destroy(&e);
}

static void test_wrap(void) {
    printf("[counter exhaustion]\n");
    u8            in[64] = {0}, out[64];
    ChaCha20State c      = {0};

    chacha20_init(&c, KEY, 0xFFFFFFFFu, NONCE);
    CHECK(enc(&c, in, 64, out) == 0, "last block (counter 0xFFFFFFFF) should be usable");
    CHECK(enc(&c, in, 1, out) != 0, "must fail once counter has wrapped");
    CHECK(enc(&c, in, 1, out) != 0, "error must be sticky");
    CHECK(enc(&c, in, 64, out) != 0, "error must be sticky for larger calls");

    chacha20_destroy(&c);
}

static void test_counter_start(void) {
    printf("[initial counter]\n");
    // Encrypting with counter=1 must equal skipping block 0 of a counter=0 stream
    u8 key[32];
    memcpy(key, KEY, 32);
    u8            zeros[128] = {0}, a[128], b[64];
    ChaCha20State c0 = {0}, c1 = {0};

    chacha20_init(&c0, key, 0, NONCE);
    chacha20_init(&c1, key, 1, NONCE);
    enc(&c0, zeros, 128, a);
    enc(&c1, zeros, 64, b);
    CHECK(memcmp(a + 64, b, 64) == 0, "counter=1 stream != second block of counter=0 stream");

    chacha20_destroy(&c0);
    chacha20_destroy(&c1);
}

int main(void) {
    make_key();
    test_init_and_block_232();
    test_zero_vector();
    test_rfc_242();
    test_chunking();
    test_roundtrip_and_inplace();
    test_wrap();
    test_counter_start();
    printf("\n%d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
