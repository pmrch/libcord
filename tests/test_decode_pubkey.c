// test_decode_server_pubkey.c
// Adjust the include path to match your repo layout.
#include "tls.h"
#include "types.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Declare your function if not already in a header.
i8 decode_server_pubkey(const u8 *restrict buf, u64 resp_len, u8 *restrict pubkey_out);

// Optional: link your X25519 / handshake helper if you want a live-wire smoke assertion.
// int x25519_scalar_mult(u8 *out_shared, const u8 *priv, const u8 *peer_pub);

static int is_all_zero(const uint8_t *p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

static void test_rejects_invalid_inputs(void) {
    uint8_t out[32 + 16];
    memset(out, 0xA5, sizeof(out));

    // NULL pointers
    assert(decode_server_pubkey(NULL, 90, out + 8) != TLS_OK);

    // Truncated / empty lengths
    uint8_t dummy[90] = {0};
    assert(decode_server_pubkey(dummy, 0, out + 8) != TLS_OK);
    assert(decode_server_pubkey(dummy, 1, out + 8) != TLS_OK);
    assert(decode_server_pubkey(dummy, 5, out + 8) != TLS_OK);
    assert(decode_server_pubkey(dummy, 42, out + 8) != TLS_OK);

    // Guard bytes around pubkey_out must remain untouched on failure.
    for (size_t i = 0; i < 8; i++) assert(out[i] == 0xA5);
    for (size_t i = 40; i < sizeof(out); i++) assert(out[i] == 0xA5);
}

static void test_golden_server_hello_fixture(void) {
    // Paste a real ServerHello handshake body (or full record if your parser expects
    // the 5-byte record header) from a passing run, and pin its 32-byte X25519 key.
    static const uint8_t server_hello_fixture[] = {// TODO: replace with your captured ServerHello bytes (e.g. 90 bytes)
                                                   0x02, 0x00, 0x00, 0x56, 0x03, 0x03};
    static const uint8_t expected_pubkey[32]    = {// TODO: replace with the known-good 32-byte X25519 key from that capture
                                                0};

    if (is_all_zero(expected_pubkey, sizeof(expected_pubkey))) {
        printf("[SKIP] populate server_hello_fixture and expected_pubkey from a passing run\n");
        return;
    }

    uint8_t guard_before[16];
    uint8_t out[32];
    uint8_t guard_after[16];
    memset(guard_before, 0x5A, sizeof(guard_before));
    memset(guard_after, 0x5A, sizeof(guard_after));
    memset(out, 0, sizeof(out));

    i8 rc = decode_server_pubkey(server_hello_fixture, sizeof(server_hello_fixture), out);
    assert(rc == 0);
    assert(memcmp(out, expected_pubkey, sizeof(expected_pubkey)) == TLS_OK);
    assert(!is_all_zero(out, sizeof(out)));

    // Catch accidental over-writes before/after pubkey_out.
    for (size_t i = 0; i < sizeof(guard_before); i++) assert(guard_before[i] == 0x5A);
    for (size_t i = 0; i < sizeof(guard_after); i++) assert(guard_after[i] == 0x5A);
}

static void test_truncated_prefixes_of_fixture(void) {
    static const uint8_t server_hello_fixture[] = {0x02, 0x00, 0x00, 0x56, 0x03, 0x03};
    if (sizeof(server_hello_fixture) <= 8) { return; }

    uint8_t out[32];
    // Every prefix shorter than the full fixture should fail cleanly (not read OOB).
    for (size_t len = 0; len < sizeof(server_hello_fixture); len++) {
        i8 rc = decode_server_pubkey(server_hello_fixture, len, out);
        assert(rc < 0);
    }
}

int main(void) {
    test_rejects_invalid_inputs();
    test_golden_server_hello_fixture();
    test_truncated_prefixes_of_fixture();
    printf("test_decode_server_pubkey: PASS\n");
    return 0;
}
