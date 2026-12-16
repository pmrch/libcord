#ifndef CDISCORD_FE51_H
#define CDISCORD_FE51_H

#include "types.h"
#include "utils.h"

#if !defined(__SIZEOF_INT128__)
#include "fake_u128.h"
#endif

// NOLINTBEGIN(readability-identifier-length)
void fe51_mul(const u64 *restrict a, u64 *restrict result, const u64 *restrict b);
void fe51_invert(u64 *restrict out, const u64 *restrict input);
void fe51_sq(u64 *out, const u64 *a);

void fe51_frombytes(const u8 *restrict bytes, u64 *restrict output);

// Implementations
/*
#define CARRY_LAST(result, index, current, out) do { \
    (result)[(index)] = u128_low(current) & MASK51; \
    (out) = (u64)(u128_low(u128_shr51(current))); \
} while (0)
*/
static inline void reduce_fold51(u64 *restrict out, u64 carry) {
    out[0] += carry * PRIME;
    out[1] += out[0] >> LIMB_SIZE;
    out[0] &= MASK51;
}

static inline void carry_next51(u64 *restrict out, u64 idx, u128 current, u128 *restrict next) {
    out[idx] = u128_low(current) & MASK51;
    *next    = u128_add(*next, u128_shr51(current));
}

static inline void carry_last51(u64 *restrict result, u64 idx, u128 current, u64 *restrict out) {
    result[idx] = u128_low(current) & MASK51;
    *out        = u128_low(u128_shr51(current));
}

static inline void pack_values(const u64 *restrict vals, u64 *restrict field_elem) {
    u64 steps_right[] = {LIMB_SIZE, (LIMB_SIZE - LIMB_STEP), (LIMB_SIZE - (2 * LIMB_STEP))};
    u64 steps_left[]  = {LIMB_STEP, (LIMB_STEP * 2), (LIMB_STEP * 3)};

    // LOG_DEBUG("In pack_values vals: {%lu, %lu, %lu, %lu}", vals[0], vals[1], vals[2], vals[3]);
    field_elem[0] = vals[0] & MASK51;
    for (u8 i = 1; i < 4; i++) { field_elem[i] = ((vals[i - 1] >> steps_right[i - 1]) | (vals[i] << steps_left[i - 1])) & MASK51; }
    field_elem[4] = (vals[3] >> (LIMB_SIZE - (LIMB_STEP * 3))) & MASK51;
}

static inline void fe51_add(const u64 *restrict a, u64 *restrict result, const u64 *restrict b) {
    for (u8 i = 0; i < LIMBS; i++) { result[i] = a[i] + b[i]; }

    // Carry propagation for the top limbs
    result[0] += (result[4] >> LIMB_SIZE) * PRIME;
    result[4] &= MASK51;
}

static inline void fe51_sub(const u64 *restrict a, u64 *restrict result, const u64 *restrict b) {
    result[0] = a[0] + FE51_BIAS_L0 - b[0];
    for (u8 i = 1; i < LIMBS; i++) { result[i] = (a[i] + FE51_BIAS_HIGH) - b[i]; }

    u64 carry = result[4] >> LIMB_SIZE;
    result[0] += carry * PRIME;
    result[4] &= MASK51;
}

// NOLINTEND(readability-identifier-length)

#endif
