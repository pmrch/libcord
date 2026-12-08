// test_decrypt.c
#include "chacha20.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static i8 enc(ChaCha20State *c, const u8 *in, u64 len, u8 *out) {
    return chacha20_encrypt(c, (str_ref)in, len, out); // adapt if str_ref isn't a plain pointer
}

static void from_hex(const char *hex, u8 *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (u8)v;
    }
}

int main(void) {
    u8 key[32], iv[12];
    from_hex("4c1b282424a532a6c59e35d9c2c9c18e45d39adff0285b77cbe652d5ea8ab849", key, 32);
    from_hex("05f828494c77ab76430248a0", iv, 12);

    FILE *f = fopen("rec.bin", "rb");
    if (!f) {
        perror("rec.bin");
        return 1;
    }
    static u8 rec[20000];
    size_t    total = fread(rec, 1, sizeof rec, f);
    fclose(f);

    size_t plen = ((size_t)rec[3] << 8) | rec[4];
    printf("read %zu bytes, header says payload %zu\n", total, plen);
    if (total != 5 + plen) {
        puts("record incomplete or has trailing data");
        return 1;
    }

    size_t    clen = plen - 16; // strip the Poly1305 tag
    static u8 plain[20000];

    ChaCha20State c = {0};
    chacha20_init(&c, key, 1, iv); // counter 1, seq 0 so nonce == iv
    if (enc(&c, rec + 5, clen, plain) != 0) {
        puts("encrypt error");
        return 1;
    }

    printf("first bytes: ");
    for (int i = 0; i < 8; i++) printf("%02x ", plain[i]);
    printf("\n");

    size_t n = clen;
    while (n > 0 && plain[n - 1] == 0) n--;
    printf("inner content type: %02x\n", plain[n - 1]);

    const u8 expect[8] = {0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00};
    puts(memcmp(plain, expect, 8) == 0 ? "PASS: matches Python" : "FAIL: differs from Python");
    return 0;
}
