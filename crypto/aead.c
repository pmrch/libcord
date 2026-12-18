#include "aead.h"
#include "chacha20.h"
#include "log.h"
#include "poly1305.h"
#include "types.h"
#include "utils.h"

#include <string.h>

#define _16PAD 16U

struct ALIGN(AEAD_STATE_ALIGNMENT) AEAD_State {
    u8   key[KEY_LEN];
    u8   iv[NONCE_LEN];
    u64  send_counter;
    Algo algorithm;
};

static char HEXBUF[1 << EIGHT];

static inline u64 pad16(u64 len, u8 *restrict out) {
    if (len % _16PAD == 0) { return 0; }

    u64 pad_len = _16PAD - (len % _16PAD);
    memset(out, 0, pad_len);
    return pad_len;
}

static inline void derive_nonce(const u8 *restrict static_iv, u64 counter, u8 *restrict nonce_out) {
    u8 counter_bytes[NONCE_LEN] = {0};
    store_be64(counter, counter_bytes + 4);
    for (u8 i = 0; i < NONCE_LEN; i++) { nonce_out[i] = static_iv[i] ^ counter_bytes[i]; }
}

static inline i8 compute_tag(const AEAD_State *restrict ctx, SealIn *restrict input, SealOut *restrict out, const u8 *restrict nonce) {
    Poly1305State poly1305_state;

    u64 scratch_len;
    u8  poly_key[POLY1305_KEY_SIZE];
    u8  scratch_buf[1 << 4];

    // Extract the buffers
    const u8 *restrict ctext = out->ciphertext;
    const u8 *restrict aad   = input->aad;
    u8 *restrict tag         = out->tag;

    // Generate the one-time Poly1305 key and init state
    poly1305_keygen(ctx->key, poly_key, nonce);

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
    ChaCha20State chacha20_state;

    i8 encrypt_result;
    u8 nonce[NONCE_LEN];

    // Extract the buffers
    const u8 *restrict plaintext = input->plaintext;
    u8 *restrict ciphertext      = out->ciphertext;

    // Self-explanatory
    derive_nonce(ctx->iv, ctx->send_counter, nonce);
    ctx->send_counter++;

    // Encrypt the plaintext
    chacha20_init(&chacha20_state, ctx->key, (u32)ctx->send_counter, nonce);
    encrypt_result = chacha20_encrypt(&chacha20_state, plaintext, input->plaintext_len, ciphertext);
    chacha20_destroy(&chacha20_state);

    if (encrypt_result < 0) {
        LOG_ERROR("ChaCha20 encryption failed within AEAD sealing. Error code: %d", encrypt_result);
        secure_wipe(ciphertext, input->plaintext_len);
        return encrypt_result;
    }

    memcpy(out->nonce, nonce, sizeof(nonce));
    return compute_tag(ctx, input, out, nonce);
}

i8 aead_open(AEAD_State *restrict ctx, SealIn *restrict input, OpenOut *restrict out, const u8 *restrict nonce) {
    ChaCha20State chacha20_state;

    i8 encrypt_result;
    u8 computed_tag[1 << 4];

    SealOut sout = {.ciphertext = out->ciphertext, .tag = computed_tag};
    compute_tag(ctx, input, &sout, nonce);

    if (poly1305_tags_equal(out->tag, computed_tag, sizeof(computed_tag)) == 0) {
        LOG_ERROR("%s", "TAGS DIDN'T MATCH!");
        secure_wipe(out->ciphertext, input->plaintext_len);
        secure_wipe(computed_tag, sizeof(computed_tag));
        return -1;
    }

    // Encrypt the plaintext
    chacha20_init(&chacha20_state, ctx->key, 1, nonce);
    buf_to_hex(ctx->key, sizeof(ctx->key), HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Key: %s", HEXBUF);

    buf_to_hex(nonce, sizeof(nonce), HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Nonce: %s", HEXBUF);

    encrypt_result = chacha20_encrypt(&chacha20_state, out->ciphertext, input->plaintext_len, out->plaintext);
    chacha20_destroy(&chacha20_state);

    if (encrypt_result < 0) {
        LOG_ERROR("ChaCha20 encryption failed within AEAD sealing. Error code: %d", encrypt_result);
        secure_wipe(out->ciphertext, input->plaintext_len);
        secure_wipe(computed_tag, sizeof(computed_tag));
        return encrypt_result;
    }

    secure_wipe(out->ciphertext, input->plaintext_len);
    return 0;
}
