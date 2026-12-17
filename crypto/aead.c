#include "aead.h"
#include "chacha20.h"
#include "log.h"
#include "poly1305.h"
#include "types.h"
#include "utils.h"
#include "win32.h"

#include <string.h>

#define _16PAD 16U

static THREAD_LOCAL char HEXBUF[1 << TEN];

static const uint8_t NONCE[12] = {0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};

struct ALIGN(AEAD_STATE_ALIGNMENT) AEAD_State {
    u8   key[KEY_LEN];
    u8   iv[NONCE_LEN];
    u64  send_counter;
    Algo algorithm;
};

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

void aead_init(AEAD_State *restrict ctx, const u8 *restrict key, Algo algo, const u8 *server_iv) {
    memcpy(ctx->key, key, sizeof(ctx->key));
    memcpy(ctx->iv, server_iv, sizeof(ctx->iv));
    ctx->send_counter = 0;
    ctx->algorithm    = algo;
}

i8 aead_seal(AEAD_State *restrict ctx, SealIn *restrict input, SealOut *restrict out) {
    Poly1305State poly1305_state;
    ChaCha20State chacha20_state;

    u8  scratch_buf[1 << 4];
    u64 scratch_len;

    u8 key[POLY1305_KEY_SIZE];
    u8 nonce[NONCE_LEN];

    // Extract the buffers
    const u8 *restrict plaintext = input->plaintext;
    u8 *restrict ciphertext      = out->ciphertext;

    const u8 *restrict aad = input->add;
    u8 *restrict tag       = out->tag;

    // Self-explanatory
    derive_nonce(ctx->iv, ctx->send_counter, nonce);
    ctx->send_counter++;

    // Generate the one-time Poly1305 key and init state
    poly1305_keygen(ctx->key, key, NONCE);
    buf_to_hex(key, sizeof(key), HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("key: %s", HEXBUF);

    // Encrypt the plaintext
    buf_to_hex(nonce, sizeof(nonce), HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Nonce: %s", HEXBUF);

    chacha20_init(&chacha20_state, key, 1, nonce);
    chacha20_encrypt(&chacha20_state, plaintext, input->plaintext_len, ciphertext);
    chacha20_destroy(&chacha20_state);

    buf_to_hex(ciphertext, input->plaintext_len, HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Ciphertext: %s", HEXBUF);

    // Compute the tag
    poly1305_init(&poly1305_state, key);

    /* Append AAD and its pad */
    scratch_len = pad16(input->aad_len, scratch_buf);
    poly1305_update(&poly1305_state, aad, input->aad_len);
    poly1305_update(&poly1305_state, scratch_buf, scratch_len);

    /* Append plaintext and its pad */
    scratch_len = pad16(input->plaintext_len, scratch_buf);
    poly1305_update(&poly1305_state, plaintext, input->plaintext_len);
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
    secure_wipe(key, sizeof(key));
    secure_wipe(nonce, sizeof(nonce));

    return 0;
}
