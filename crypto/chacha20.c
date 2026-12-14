#include "chacha20.h"
#include "utils.h"

typedef struct ChaCha20State {
    u32 keystream[CHACHA_WORDS];
    u8  block[CHACHA_BLOCK_BYTES];
    u8  used, exhausted;
} ChaCha20State;

static inline void chacha20_inner_round(u32 *restrict words) {
    qround(words, 0, FOUR, EIGHT, TWELVE);
    qround(words, 1, FIVE, NINE, THIRTEEN);
    qround(words, 2, SIX, TEN, FOURTEEN);
    qround(words, 3, SEVEN, ELEVEN, FIFTEEN);

    qround(words, 0, FIVE, TEN, FIFTEEN);
    qround(words, 1, SIX, ELEVEN, TWELVE);
    qround(words, 2, SEVEN, EIGHT, THIRTEEN);
    qround(words, 3, FOUR, NINE, FOURTEEN);
}

void chacha20_init(ChaCha20State *restrict ctx, const u8 *restrict key, u32 initial_counter, const u8 *restrict nonce) {
    ctx->keystream[0] = CONST_WORD0;
    ctx->keystream[1] = CONST_WORD1;
    ctx->keystream[2] = CONST_WORD2;
    ctx->keystream[3] = CONST_WORD3;

    for (u8 i = 0; i < CHACHA_KEY_BYTES; i += 4) { ctx->keystream[FOUR + (i / 4)] = load_le32(key + i); }
    ctx->keystream[COUNTER_INDEX] = initial_counter;

    ctx->keystream[NONCE_WORD0] = load_le32(nonce);
    ctx->keystream[NONCE_WORD1] = load_le32(nonce + FOUR);
    ctx->keystream[NONCE_WORD2] = load_le32(nonce + EIGHT);

    ctx->used      = CHACHA_BLOCK_BYTES;
    ctx->exhausted = 0;
}

void chacha20_block(ChaCha20State *restrict ctx) {
    u32 state[CHACHA_WORDS] = {0};
    memcpy(state, ctx->keystream, sizeof(ctx->keystream));

    for (u8 i = 0; i < CHACHA_FULL_ROUNDS; i++) { chacha20_inner_round(state); }
    for (u8 i = 0; i < CHACHA_WORDS; i++) { state[i] += ctx->keystream[i]; }

    // Serialization step
    for (u8 i = 0; i < CHACHA_WORDS; i++) {
        // Store 32-bit unsigned integer as 4 bytes each
        store_le32(state[i], ctx->block + (u32)(i * 4));
    }
}

i8 chacha20_encrypt(ChaCha20State *restrict ctx, str_ref TEXT, u64 len, u8 *restrict out) {
    for (u64 i = 0; i < len; i++) {
        if (ctx->used == CHACHA_BLOCK_BYTES) {
            if (ctx->exhausted) { return -1; }
            chacha20_block(ctx);

            if (++ctx->keystream[COUNTER_INDEX] == 0) { ctx->exhausted = 1; } // counter wrapped: keystream would repeat
            ctx->used = 0;
        }

        out[i] = (u8)TEXT[i] ^ ctx->block[ctx->used++];
    }

    return 0;
}
