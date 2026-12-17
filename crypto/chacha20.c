#include "chacha20.h"
#include "utils.h"
#include <stdio.h>
#include <string.h>

typedef struct ALIGN(CHACHA20_STATE_ALIGNMENT) {
    u32 keystream[CHACHA_WORDS];
    u8  block[CHACHA_BLOCK_BYTES];
    u8  used, exhausted;
} ChaCha20StateInternal;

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

static inline void xor_block(const u8 *restrict input, u8 *restrict out, const u8 *restrict keystream, u64 rounds) {
    u64 in_word;
    u64 ks_word;
    u64 out_word;

    u64 idx = 0;

    // Process 8 bytes at a time using u64 XOR
    for (; idx + EIGHT <= rounds; idx += EIGHT) {
        memcpy(&in_word, input + idx, sizeof(u64));
        memcpy(&ks_word, keystream + idx, sizeof(u64));

        out_word = in_word ^ ks_word;
        memcpy(out + idx, &out_word, sizeof(u64));
    }

    // Tail: remaining bytes (less than 8)
    for (; idx < rounds; idx++) { out[idx] = input[idx] ^ keystream[idx]; }
}

void chacha20_destroy(ChaCha20State *restrict state) {
    if (state != NULL) {
        ChaCha20StateInternal *ctx = (ChaCha20StateInternal *)state;
        secure_wipe(ctx, sizeof(*ctx));
    }
}

void chacha20_init(ChaCha20State *restrict state, const u8 *restrict key, u32 initial_counter, const u8 *restrict nonce) {
    ChaCha20StateInternal *ctx = (ChaCha20StateInternal *)state;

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

void chacha20_block(ChaCha20State *restrict state) {
    ChaCha20StateInternal *ctx = (ChaCha20StateInternal *)state;

    u32 state_local[CHACHA_WORDS];
    memcpy(state_local, ctx->keystream, sizeof(ctx->keystream));

    for (u8 i = 0; i < CHACHA_FULL_ROUNDS; i++) { chacha20_inner_round(state_local); }
    for (u8 i = 0; i < CHACHA_WORDS; i++) { state_local[i] += ctx->keystream[i]; }

    // Serialization step
    for (u8 i = 0; i < CHACHA_WORDS; i++) {
        // Store 32-bit unsigned integer as 4 bytes each
        store_le32(state_local[i], ctx->block + (u32)(i * 4));
    }
}

void chacha20_get_serialized_n(const ChaCha20State *restrict state, u8 *restrict out_serialized, u64 n_bytes) {
    const ChaCha20StateInternal *ctx = (const ChaCha20StateInternal *)state;
    memcpy(out_serialized, ctx->block, n_bytes);
}

i8 chacha20_encrypt(ChaCha20State *restrict state, const u8 *restrict plaintext, u64 len, u8 *restrict out) {
    ChaCha20StateInternal *ctx = (ChaCha20StateInternal *)state; // clang-format off
    u64 idx = 0; // clang-format on

    // Phase 1: finish off partial block leftovers
    while (idx < len && ctx->used < CHACHA_BLOCK_BYTES) {
        out[idx] = plaintext[idx] ^ ctx->block[ctx->used++];
        idx++;
    }

    // Phase 2: Process all available full blocks of 64 bytes
    while (len - idx >= CHACHA_BLOCK_BYTES) {
        if (ctx->exhausted) { return -1; }
        chacha20_block((ChaCha20State *)ctx);

        if (++ctx->keystream[COUNTER_INDEX] == 0) { ctx->exhausted = 1; }
        xor_block(plaintext + idx, out + idx, ctx->block, CHACHA_BLOCK_BYTES);
        idx += CHACHA_BLOCK_BYTES;

        // block now fully consumed
        ctx->used = CHACHA_BLOCK_BYTES;
    }

    // Phase 3: leftover partial block (< 64 bytes), generate one more block and consume part of it
    if (idx < len) {
        if (ctx->exhausted) { return -1; }
        chacha20_block((ChaCha20State *)ctx);

        if (++ctx->keystream[COUNTER_INDEX] == 0) { ctx->exhausted = 1; }
        ctx->used = 0;

        while (idx < len) {
            out[idx] = plaintext[idx] ^ ctx->block[ctx->used++];
            idx++;
        }
    }

    return 0;
}

/*i8 chacha20_encrypt(ChaCha20State *restrict state, str_ref TEXT, u64 len, u8 *restrict out) {
    ChaCha20StateInternal *ctx = (ChaCha20StateInternal *)state;

    for (u64 i = 0; i < len; i++) {
        if (ctx->used == CHACHA_BLOCK_BYTES) {
            if (ctx->exhausted) { return -1; }
            chacha20_block((ChaCha20State *)ctx);

            if (++ctx->keystream[COUNTER_INDEX] == 0) { ctx->exhausted = 1; } // counter wrapped: keystream would repeat
            ctx->used = 0;
        }

        out[i] = (u8)TEXT[i] ^ ctx->block[ctx->used++];
    }

    return 0;
}*/
