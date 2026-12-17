#ifndef CDISCORD_CHACHA20_H
#define CDISCORD_CHACHA20_H

#include "platform.h"
#include "types.h"

#define QUARTER1 16
#define QUARTER2 12
#define QUARTER3 8
#define QUARTER4 7

#define COUNTER_INDEX 12U
#define NONCE_WORD0 13U
#define NONCE_WORD1 14U
#define NONCE_WORD2 15U

#define CHACHA_WORDS 16U
#define CHACHA_FULL_ROUNDS 10U
#define CHACHA_BLOCK_BYTES 64U

#define CHACHA_KEY_BYTES 32U
#define CHACHA_NONCE_BYTES 12U

#define WORD_BITS 32U
#define CHACHA20_STATE_SIZE 132U
#define CHACHA20_STATE_ALIGNMENT 16U

typedef struct ALIGN(CHACHA20_STATE_ALIGNMENT) {
    unsigned char bytes[CHACHA20_STATE_SIZE];
} ChaCha20State;

static inline u32 rotl32(u32 num, u32 diff) { return (num << diff) | (num >> (WORD_BITS - diff)); }

// Perform quarter rounds on given word indexes
static inline void qround(u32 *restrict keystream, u32 idx1, u32 idx2, u32 idx3, u32 idx4) {
    u32 num1 = keystream[idx1];
    u32 num2 = keystream[idx2];
    u32 num3 = keystream[idx3];
    u32 num4 = keystream[idx4];

    num1 += num2;
    num4 = rotl32(num4 ^ num1, QUARTER1);

    num3 += num4;
    num2 = rotl32(num2 ^ num3, QUARTER2);

    num1 += num2;
    num4 = rotl32(num4 ^ num1, QUARTER3);

    num3 += num4;
    num2 = rotl32(num2 ^ num3, QUARTER4);

    keystream[idx1] = num1;
    keystream[idx2] = num2;
    keystream[idx3] = num3;
    keystream[idx4] = num4;
}

//  Context must not be NULL. Key is 256-bit (32 bytes). Nonce is 96-bit (12 bytes)
void chacha20_init(ChaCha20State *restrict state, const u8 *restrict key, u32 initial_counter, const u8 *restrict nonce);

// Get a copy of the serialized final block into the destined buffer. Must be at least provided
// n_bytes bytes
void chacha20_get_serialized_n(const ChaCha20State *restrict state, u8 *restrict out_serialized, u64 n_bytes);

// Performs the main block operation on the current ChaCha state
void chacha20_block(ChaCha20State *restrict state);

// Wipes clean all present secrets and sensitive keys
void chacha20_destroy(ChaCha20State *restrict state);

i8 chacha20_encrypt(ChaCha20State *restrict state, const u8 *restrict plaintext, u64 len, u8 *restrict out);

#endif
