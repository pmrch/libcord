#ifndef CDISCORD_POLY1305_H
#define CDISCORD_POLY1305_H

#include "constants.h"
#include "types.h"
#include <string.h>

#define Q1 16
#define Q2 12
#define Q3 8
#define Q4 7

#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define BLOCK_WORD_INDEX 12U
#define NONCE_WORD0 13U
#define NONCE_WORD1 14U
#define NONCE_WORD2 15U

#define CHACHA_WORDS 16U
#define CHACHA_FULL_ROUNDS 10U
#define CHACHA_STATE_BYTES 64U

#define CHACHA_FLOOR 64.0
#define CHACHA_KEY_BYTES 32U
#define CHACHA_NONCE_BYTES 12U

typedef struct {
    u32 keystream[CHACHA_WORDS];
    u8  block[CHACHA_STATE_BYTES];
} ChaCha20State;

// Perform quarter rounds on given word indexes
static inline void qround(u32 *restrict keystream, u32 idx1, u32 idx2, u32 idx3, u32 idx4) {
    u32 num1 = keystream[idx1];
    u32 num2 = keystream[idx2];
    u32 num3 = keystream[idx3];
    u32 num4 = keystream[idx4];

    num1 += num2;
    num4 ^= num1;
    num4 = ROTL(num4, Q1);

    num3 += num4;
    num2 ^= num3;
    num2 = ROTL(num2, Q2);

    num1 += num2;
    num4 ^= num1;
    num4 = ROTL(num4, Q3);

    num3 += num4;
    num2 ^= num3;
    num2 = ROTL(num2, Q4);

    keystream[idx1] = num1;
    keystream[idx2] = num2;
    keystream[idx3] = num3;
    keystream[idx4] = num4;
}

// Bytes here is 4 bytes, the size of a 32-bit unsigned integer
static inline u32 load_le32(const u8 *restrict bytes) {
    return (u32)bytes[0] | ((u32)bytes[1] << ONE_BYTE) | ((u32)bytes[2] << (ONE_BYTE * 2)) | ((u32)bytes[3] << (ONE_BYTE * 3));
}

static inline void store_le32(u32 input, u8 *restrict out) {
    out[0] = input & MASK_BYTE;
    out[1] = (input >> ONE_BYTE) & MASK_BYTE;
    out[2] = (input >> TWO_BYTE) & MASK_BYTE;
    out[3] = (input >> THREE_BYTE) & MASK_BYTE;
} // NOLINTBEGIN (bugprone-easily-swappable-parameters)

//  Context must not be NULL. Key is 256-bit (32 bytes). Nonce is 96-bit (12 bytes)
static inline void chacha20_init(ChaCha20State *restrict ctx, const u8 *restrict key, const u8 *restrict nonce) {
    ctx->keystream[0] = CONST_WORD0;
    ctx->keystream[1] = CONST_WORD1;
    ctx->keystream[2] = CONST_WORD2;
    ctx->keystream[3] = CONST_WORD3;

    for (u8 i = 0; i < CHACHA_KEY_BYTES; i += 4) { ctx->keystream[FOUR + (i / 4)] = load_le32(key + i); }
    ctx->keystream[BLOCK_WORD_INDEX] = 0; // Encryption step will set this

    ctx->keystream[NONCE_WORD0] = load_le32(nonce);
    ctx->keystream[NONCE_WORD1] = load_le32(nonce + FOUR);
    ctx->keystream[NONCE_WORD2] = load_le32(nonce + EIGHT);
} // NOLINTEND (bugprone-easily-swappable-parameters)

// Words is a 16-element array of 32-bit unsigned integers (64 bytes)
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

// Input is expected to be a 16-element array of 32-bit unsigned integers (64 bytes)
// Output must be a 64-byte array/pointer
static inline void chacha20_serialize(const u32 *restrict input, u8 *restrict output) {
    for (u8 i = 0; i < CHACHA_WORDS; i++) { store_le32(input[i], output + (u32)(i * 4)); }
}

// Performs the main block operation on the current ChaCha state
static inline void chacha20_block(ChaCha20State *restrict ctx) {
    u32 state[CHACHA_WORDS];
    memcpy(state, ctx->keystream, sizeof(ctx->keystream));

    for (u8 i = 0; i < CHACHA_FULL_ROUNDS; i++) { chacha20_inner_round(state); }
    for (u8 i = 0; i < CHACHA_WORDS; i++) { state[i] += ctx->keystream[i]; }

    chacha20_serialize(state, ctx->block);
}

static inline void chacha20_xor(ChaCha20State *restrict ctx) {
    for (u64 i = 0) {}
}

static inline void chacha20_encrypt(ChaCha20State *restrict ctx, ro_bytes_r key, u32 counter, ro_bytes_r nonce, str_ref TEXT) {
    u64 len = (u64)((double)(strlen(TEXT)) / CHACHA_FLOOR) - 1;
    for (u64 i = 0; i < len; i++) { chacha20_block(ctx); }
}

// NOLINTEND (readability-identifier-naming)
#endif
