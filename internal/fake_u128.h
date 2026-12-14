#if !defined(FE51_NO_U128_H)
#define FE51_NO_U128_H

#include "notempty.h"
static notempty_int not_empty(void) { return 0; }

#if !defined(__SIZEOF_INT128__)
#include "platform.h"
#include "types.h"

static inline u64 u128_high(u128 num) { return num.high_bits; }
static inline u64 u128_low(u128 num) { return num.low_bits; }

static inline u128 u128_add(u128 left, u128 right) {
    u128 result = {0};

    unsigned char carry = _addcarry_u64(0, left.low_bits, right.low_bits, &result.low_bits);
    _addcarry_u64(carry, left.high_bits, right.high_bits, &result.high_bits);
    return result;
}

static inline u128 u128_add_u64(u128 num_a, u64 num_b) {
    pseudo_u128 result = {0};

    result.low_bits  = num_a.low_bits + num_b;
    result.high_bits = num_a.high_bits + (result.low_bits < num_a.low_bits ? 1 : 0);

    return result;
}

static inline u128 u128_shr51(u128 num_a) {
    pseudo_u128 result = {0};

    result.low_bits  = (num_a.low_bits >> LIMB_SIZE) | (num_a.high_bits << LIMB_STEP);
    result.high_bits = num_a.high_bits >> LIMB_SIZE;
    return result;
}

static inline u128 u128_shrn(u128 num_a, u8 n) {
    pseudo_u128 result = {0};

    result.low_bits  = (num_a.low_bits >> n) | (num_a.high_bits << (BITS64 - n));
    result.high_bits = num_a.high_bits >> n;
    return result;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static inline u128 mul_u64(u64 left, u64 right) {
    u128 result;
    result.low_bits = _umul128(left, right, &result.high_bits);
    return result;
}

static inline u128 u64_to_u128(u64 num1, u64 num2) {
    u128 result;
    result.low_bits  = num1;
    result.high_bits = num2;
    return result;
}

#endif

#endif
