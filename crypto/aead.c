#include "aead.h"
#include "chacha20.h"
#include "log.h"
#include "poly1305.h"
#include "types.h"
#include "utils.h"

#include <string.h>

struct ALIGN(AEAD_STATE_ALIGNMENT) AEAD_State {
    u8   key[KEY_LEN];
    u8   iv[NONCE_LEN];
    u64  send_counter;
    Algo algorithm;
};

static inline void derive_nonce(const u8 *restrict static_iv, u64 counter, u8 *restrict nonce_out) {
    u8 counter_bytes[NONCE_LEN] = {0};
    store_be64(counter, counter_bytes + 4);
    for (u8 i = 0; i < NONCE_LEN; i++) { nonce_out[i] = static_iv[i] ^ counter_bytes[i]; }
}

static i8 compute_tag(const u8 *restrict key, SealIn *restrict input, SealOut *restrict out, const u8 *restrict nonce) {
    Poly1305State poly1305_state;

    u64 scratch_len;
    u8  poly_key[POLY1305_KEY_SIZE];
    u8  scratch_buf[1 << 4];

    // Extract the buffers
    const u8 *restrict ctext = out->ciphertext;
    const u8 *restrict aad   = input->aad;
    u8 *restrict tag         = out->tag;

    // Generate the one-time Poly1305 key and init state
    poly1305_keygen(key, poly_key, nonce);

    // Compute the tag
    poly1305_init(&poly1305_state, poly_key);

    /* Append AAD and its pad */
    scratch_len = pad16(input->aad_len, scratch_buf);
    poly1305_update(&poly1305_state, aad, input->aad_len);
    poly1305_update(&poly1305_state, scratch_buf, scratch_len);

    /* Append plaintext and its pad */
    scratch_len = pad16(input->plaintext_len, scratch_buf);
    poly1305_update(&poly1305_state, ctext, input->plaintext_len);
    poly1305_update(&poly1305_state, scratch_buf, scratch_len);

    /* Append AAD length and plaintext length */
    store_le64(input->aad_len, scratch_buf);
    poly1305_update(&poly1305_state, scratch_buf, sizeof(u64));
    store_le64(input->plaintext_len, scratch_buf);
    poly1305_update(&poly1305_state, scratch_buf, sizeof(u64));

    // Finish and clean up
    poly1305_finish(&poly1305_state, tag);
    poly1305_destroy(&poly1305_state);

    // Clean up the nonce and key
    secure_wipe(poly_key, sizeof(poly_key));
    return 0;
}

void aead_init(AEAD_State *restrict ctx, const u8 *restrict key, Algo algo, const u8 *server_iv) {
    memcpy(ctx->key, key, sizeof(ctx->key));
    memcpy(ctx->iv, server_iv, sizeof(ctx->iv));
    ctx->send_counter = 0;
    ctx->algorithm    = algo;
}

i8 aead_seal(AEAD_State *restrict ctx, SealIn *restrict input, SealOut *restrict out) {
    i8 seal_result;

    // Extract the buffers
    const u8 *restrict plaintext = input->plaintext;
    u8 *restrict ciphertext      = out->ciphertext;

    // Self-explanatory
    derive_nonce(ctx->iv, ctx->send_counter, out->nonce);
    ctx->send_counter++;

    // Encrypt the plaintext
    switch (ctx->algorithm) {
        case CHACHA20_POLY1305_SHA256:
            seal_result = chacha20_poly1305_seal(ctx->key, (u32)ctx->send_counter, out->nonce, ciphertext, plaintext, input->plaintext_len);
            break;
        case AES_128_GCM_SHA256:
        case AES_256_GCM_SHA384:
        default: break;
    }

    return compute_tag(ctx->key, input, out, out->nonce);
}
