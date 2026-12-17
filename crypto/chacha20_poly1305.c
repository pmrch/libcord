#include "chacha20_poly1305.h"
#include "chacha20.h"
#include "poly1305.h"
#include "types.h"

/*#define MULTIPLEOF 16U
#define KEY_LEN 32U
#define TEXT_MAX (1ULL << 38)

#define N_MIN 12U
#define N_MAX 12U*/

/*static inline void pad_to16(u8 *restrict buf, u64 len) {
    if (len % MULTIPLEOF == 0) { return; }

}*/

void poly1305_keygen(const u8 *restrict key, u8 *restrict out, const u8 *restrict nonce) {
    ChaCha20State state;

    chacha20_init(&state, key, 0, nonce);
    chacha20_block(&state);

    chacha20_get_serialized_n(&state, out, POLY1305_KEY_SIZE);
    chacha20_destroy(&state);
}
