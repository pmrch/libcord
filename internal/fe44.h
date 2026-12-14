#ifndef CDISCORD_FE51_H
#define CDISCORD_FE51_H

#include "types.h"
#include "utils.h"

#define MOD_IDENTITY 20U
#define MASK44 ((UINT64_C(1) << 44) - UINT64_C(1))
#define MASK42 ((UINT64_C(1) << 42) - UINT64_C(1))
#define MASK40 ((UINT64_C(1) << 40) - UINT64_C(1))
#define MASK24 ((UINT64_C(1) << 24) - UINT64_C(1))

#define SHIFT44 44U
#define SHIFT42 42U
#define SHIFT24 24U

#define CARRY_NEXT(result, index, current, next) do { \
    (result)[(index)] = u128_low(current) & MASK44; \
    (next) = u128_add((next), u128_shrn(current, 44)); \
} while (0)

#define CARRY_LAST(result, index, current, out) do { \
    (result)[(index)] = u128_low(current) & MASK44; \
    (out) = (u64)(u128_low(u128_shrn(current, 44))); \
} while (0)

#define CARRY42(in, field, carry) do { \
    (in) = ((field) + FIVE); \
    (carry) = ((in) >> SHIFT44); \
    (in) &= MASK44; \
} while (0)

#define REDUCE_FOLD44(result, carry) do { \
    (result)[0] += MOD_IDENTITY * (carry); \
    (result)[1] += (result)[0] >> 44; \
    (result)[0] &= MASK44; \
    (result)[2] += (result)[1] >> 44; \
    (result)[1] &= MASK44; \
} while (0)

static inline void fe44_add(u64 *restrict base, const u64 *restrict to_add) {
    base[0] = base[0] + to_add[0];
    base[1] = base[1] + to_add[1];
    base[2] = base[2] + to_add[2];
}

static inline void fe44_mul(u64 *restrict base, const u64 *restrict to_mul) {
    u64 carry = 0; // Reserved for later

    u128 add0 = mul_u64(base[0], to_mul[0]);
    u128 add1 = u128_add(mul_u64(base[0], to_mul[1]), mul_u64(base[1], to_mul[0]));
    u128 add2 = u128_add(u128_add(mul_u64(base[0], to_mul[2]), mul_u64(base[1], to_mul[1])), mul_u64(base[2], to_mul[0]));

    // reduce t3-t4 by multiplying by 20
    add0 = u128_add(add0, mul_u64(base[1] * MOD_IDENTITY, to_mul[2]));
    add0 = u128_add(add0, mul_u64(base[2] * MOD_IDENTITY, to_mul[1]));
    add1 = u128_add(add1, mul_u64(base[2] * MOD_IDENTITY, to_mul[2]));

    // Map terms to radix-44 limbs
    CARRY_NEXT(base, 0, add0, add1);
    CARRY_NEXT(base, 1, add1, add2);
    CARRY_LAST(base, 2, add2, carry);

    REDUCE_FOLD44(base, carry);
}

static inline void fe44_carry_propagate(u64 *restrict field) {
    u64 curr = field[0] >> SHIFT44;
    field[0] &= MASK44;
    field[1] += curr;

    curr = field[1] >> SHIFT44;
    field[1] &= MASK44;
    field[2] += curr;

    curr = field[2] >> SHIFT42;
    field[2] &= MASK42;
    field[0] += curr * FIVE;
}

static inline void fe44_freeze(u64 *restrict field) {
    u64 curr;

    // Fold everything above 2^130 back down (2^130 == 5). Repeat so it settles.
    for (int i = 0; i < 3; i++) { fe44_carry_propagate(field); }

    curr = field[0] >> SHIFT44;
    field[0] &= MASK44;
    field[1] += curr;

    curr = field[1] >> SHIFT44;
    field[1] &= MASK44;
    field[2] += curr;

    // Now r < 2^130. Compute g = r + 5; if that reaches 2^130, then r >= p
    // and g - 2^130 is the reduced value.
    u64 g_0 = field[0] + FIVE;
    curr    = g_0 >> SHIFT44;
    g_0 &= MASK44;

    u64 g_1 = field[1] + curr;
    curr    = g_1 >> SHIFT44;
    g_1 &= MASK44;

    u64 g_2 = field[2] + curr;
    curr    = g_2 >> SHIFT42;
    g_2 &= MASK42;

    u64 mask = (u64)0 - curr; // all ones if r >= p
    field[0] = (g_0 & mask) | (field[0] & ~mask);
    field[1] = (g_1 & mask) | (field[1] & ~mask);
    field[2] = (g_2 & mask) | (field[2] & ~mask);
}

#endif
