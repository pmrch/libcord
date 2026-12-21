#include "aead.h"
#include "log.h"
#include "types.h"

#include <string.h>

typedef struct ALIGN(AEAD_STATE_ALIGNMENT) {
    u8   key[KEY_LEN];
    u8   iv[NONCE_LEN];
    u64  send_counter;
    Algo algorithm;
} AEAD_StateInternal;

static inline i8 compute_tag(ro_bytes_r key, SealIn *restrict input, SealOut *restrict out, ro_bytes_r nonce, Algo alg, ro_bytes_r ctext) {
    switch (alg) {
        case CHACHA20_POLY1305_SHA256: return compute_chacha20_poly1305_tag(key, input, out, nonce, ctext);
        case AES_128_GCM_SHA256:
        case AES_256_GCM_SHA384:
        default: return 0;
    }
}

void aead_init(AEAD_State *restrict ctx, const u8 *restrict key, Algo algo, const u8 *server_iv) {
    AEAD_StateInternal *restrict state = (AEAD_StateInternal *restrict)ctx;

    memcpy(state->key, key, sizeof(state->key));
    memcpy(state->iv, server_iv, sizeof(state->iv));
    state->send_counter = 0;
    state->algorithm    = algo;
}

i8 aead_seal(AEAD_State *restrict ctx, SealIn *restrict input, SealOut *restrict out, rw_bytes_r ciphertext) {
    AEAD_StateInternal *restrict state = (AEAD_StateInternal *restrict)ctx;
    const u8 *restrict plaintext       = input->plaintext;

    // Self-explanatory
    derive_nonce(state->iv, state->send_counter, out->nonce);
    state->send_counter++;

    // Encrypt the plaintext
    i8  seal_result = 0;
    u32 counter     = (u32)state->send_counter;

    switch (state->algorithm) {
        case CHACHA20_POLY1305_SHA256:
            seal_result = chacha20_poly1305_seal(state->key, counter, out->nonce, ciphertext, plaintext, input->plaintext_len);
            break;
        case AES_128_GCM_SHA256:
        case AES_256_GCM_SHA384:
        default: break;
    }

    if (seal_result < 0) { return -1; }
    return compute_tag(state->key, input, out, out->nonce, state->algorithm, ciphertext);
}

i8 aead_open(AEAD_State *restrict ctx, SealIn *restrict input, OpenOut *restrict out, const u8 *restrict nonce) {
    AEAD_StateInternal *restrict state = (AEAD_StateInternal *restrict)ctx;
    LOG_DEBUG("record sequence: %lx", state->send_counter);

    switch (state->algorithm) {
        case CHACHA20_POLY1305_SHA256: return chacha20_poly1305_open(state->key, input, out, nonce);
        case AES_128_GCM_SHA256:
        case AES_256_GCM_SHA384:
        default: return 0;
    }
}

void aead_destroy(AEAD_State *restrict ctx) {
    if (ctx != NULL) { secure_wipe(ctx, sizeof(AEAD_StateInternal)); }
}
