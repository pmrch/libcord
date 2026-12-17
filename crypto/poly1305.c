#include "poly1305.h"
#include "constants.h"
#include "fe44.h"
#include "log.h"
#include "types.h"
#include "utils.h"

#include <assert.h>
#include <string.h>

#define TCLEARED1 3U
#define TCLEARED2 7U
#define TCLEARED3 11U
#define TCLEARED4 15U

#define BCLEARED1 4U
#define BCLEARED2 8U
#define BCLEARED3 12U

#define _16BYTES 16U

#define SHIFT44 44U
#define SHIFT40 40U
#define SHIFT24 24U
#define SHIFT20 20U

typedef struct {
    u64 acc[3];
    u64 r_limbs[3];
    u64 s_limbs[3];

    // pending bytes, less than 16
    u8 buf[_16BYTES];
    u8 buf_len;

    // padding bytes
    u8 _alignment_pad_[];
} Poly1305StateInternal;

// Strictly 16 bytes input expected
static inline void load_limbs(const u8 *restrict bytes, u64 *restrict out, u64 hibit) {
    u64 low  = load_le64(bytes);
    u64 high = load_le64(bytes + EIGHT);

    out[0] = low & MASK44;
    out[1] = (low >> SHIFT44) | ((high & MASK24) << SHIFT20);
    out[2] = (high >> SHIFT24) | (hibit << SHIFT40);
}

// Buf is 16 bytes
static inline void poly1305_clamp(u8 *restrict buf) {
    // Clear top 4 bytes
    buf[TCLEARED1] &= MASK_TOP4;
    buf[TCLEARED2] &= MASK_TOP4;
    buf[TCLEARED3] &= MASK_TOP4;
    buf[TCLEARED4] &= MASK_TOP4;

    // Clear bottom 4 bytes
    buf[BCLEARED1] &= MASK_BOTTOM2;
    buf[BCLEARED2] &= MASK_BOTTOM2;
    buf[BCLEARED3] &= MASK_BOTTOM2;
}

static inline void poly1305_block(Poly1305StateInternal *restrict state, const u8 *restrict block, u64 hibit) {
    u64 n_tmp[3];
    load_limbs(block, n_tmp, hibit); // clang-format off
    fe44_add(state->acc, n_tmp); 
    fe44_mul(state->acc, state->r_limbs);
}

void poly1305_finish(Poly1305State *restrict state_pub, u8 *restrict tag) {
    Poly1305StateInternal *state = (Poly1305StateInternal *)state_pub;

    if (state->buf_len > 0) {
        u8 block[_16BYTES] = {0};
        memcpy(block, state->buf, state->buf_len);

        block[state->buf_len] = 1;
        poly1305_block(state, block, 0);
    }

    u64 accumulated[3] = {state->acc[0], state->acc[1], state->acc[2]};
    fe44_freeze(accumulated);

    accumulated[0] += state->s_limbs[0];
    accumulated[1] += state->s_limbs[1] + (accumulated[0] >> SHIFT44);
    accumulated[2] += state->s_limbs[2] + (accumulated[1] >> SHIFT44);
    accumulated[2] &= MASK40; // keep bits 88..127

    u64 low  = (accumulated[0] & MASK44) | ((accumulated[1] & MASK44) << SHIFT44);
    u64 high = ((accumulated[1] & MASK44) >> SHIFT20) | (accumulated[2] << SHIFT24);

    store_le64(low, tag);
    store_le64(high, tag + ONE_BYTE);
}

void poly1305_update(Poly1305State *restrict state_pub, const u8 *restrict msg, u64 msglen) {
    Poly1305StateInternal *state = (Poly1305StateInternal *)state_pub;

    char hexbuf[512] = {0};
    buf_to_hex(msg, msglen, hexbuf, sizeof(hexbuf), LOWERCASE);
    LOG_DEBUG("Update got msg (with len %" PRIu64 "): %s", msglen, hexbuf);

    if (state->buf_len > 0) {
        u64 need = _16BYTES - state->buf_len;
        u64 take = msglen < need ? msglen : need;
        memcpy(state->buf + state->buf_len, msg, take);

        msg += take;
        msglen -= take;
        state->buf_len += take;

        if (state->buf_len < _16BYTES) { return; }
        poly1305_block(state, state->buf, 1);
        state->buf_len = 0;
    }

    while (msglen >= _16BYTES) {
        poly1305_block(state, msg, 1);
        msglen -= _16BYTES;
        msg += _16BYTES;
    }

    if (msglen > 0) {
        memcpy(state->buf, msg, msglen);
        state->buf_len = (u8)msglen;
    }
}

void poly1305_init(Poly1305State *restrict state_pub, const u8 *restrict key) {
    Poly1305StateInternal *state = (Poly1305StateInternal *)state_pub;
    u8 rbuf[_16BYTES];

    state->buf_len = 0;
    memcpy(rbuf, key, sizeof(rbuf));
    memset(state->acc, 0, sizeof(state->acc));
    memset(state->buf, 0, sizeof(state->acc));

    poly1305_clamp(rbuf);
    load_limbs(rbuf, state->r_limbs, 0);
    load_limbs(key + _16BYTES, state->s_limbs, 0);
}

void poly1305_destroy(Poly1305State *restrict state_pub) {
    if (state_pub != NULL) {
        Poly1305StateInternal *state = (Poly1305StateInternal *)state_pub;
        secure_wipe(state, sizeof(*state));
    }
}
