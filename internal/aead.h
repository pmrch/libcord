#ifndef CDISCORD_CHACHA20_POLY1305_H
#define CDISCORD_CHACHA20_POLY1305_H

#include "platform.h"
#include "types.h"

#define KEY_LEN 32U
#define NONCE_LEN 12U

#define AEAD_STATE_ALIGNMENT 16U
#define AEAD_SEND_STATE_SIZE 64U

typedef struct ALIGN(AEAD_STATE_ALIGNMENT) AEAD_State AEAD_State;

typedef struct {
    u8       *ciphertext;
    u8       *plaintext;
    const u8 *tag;
} OpenOut;

typedef struct {
    u64 plaintext_len;
    u64 aad_len;

    const u8 *plaintext;
    const u8 *server_iv;
    const u8 *aad;
} SealIn;

typedef struct {
    u8 *ciphertext;
    u8 *nonce;
    u8 *tag;
} SealOut;

typedef enum {
    AES_128_GCM_SHA256,
    AES_256_GCM_SHA384,
    CHACHA20_POLY1305_SHA256,
} Algo;

void aead_init(AEAD_State *restrict ctx, const u8 *restrict key, Algo algo, const u8 *server_iv);

i8 aead_open(AEAD_State *restrict ctx, SealIn *restrict input, OpenOut *restrict out, const u8 *restrict nonce);
i8 aead_seal(AEAD_State *restrict ctx, SealIn *restrict input, SealOut *restrict out);

#endif
