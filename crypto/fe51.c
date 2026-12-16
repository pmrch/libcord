#include "fe51.h"
#include "types.h"
#include "utils.h"

#include <string.h>

#define CROSS_P 2ULL
#define CROSS_P38 38ULL
#define CROSS_P19 19ULL

// NOLINTBEGIN(readability-identifier-length, readability-magic-numbers)
void fe51_frombytes(const u8 *restrict bytes, u64 *restrict output) {
    u64 terms[4] = {0};
    for (u8 i = 0; i < 4; i++) { terms[i] = load_le64(bytes + (u8)(i * ONE_BYTE)); }
    pack_values(terms, output);
}

void fe51_mul(const u64 *restrict left, u64 *restrict result, const u64 *restrict right) {
    u64 carry = 0; // Reserved for later

    u128 sub_res1 = u128_add(mul_u64(left[2], right[1]), mul_u64(left[3], right[0]));
    u128 sub_res2 = u128_add(mul_u64(left[3], right[1]), mul_u64(left[4], right[0]));

    u128 res1 = u128_add(mul_u64(left[0], right[2]), mul_u64(left[1], right[1]));
    u128 res2 = u128_add(mul_u64(left[0], right[3]), mul_u64(left[1], right[2]));
    u128 res3 = u128_add(mul_u64(left[0], right[4]), mul_u64(left[1], right[3]));
    u128 res4 = u128_add(mul_u64(left[2], right[2]), sub_res2);

    u128 add0 = mul_u64(left[0], right[0]);
    u128 add1 = u128_add(mul_u64(left[0], right[1]), mul_u64(left[1], right[0]));
    u128 add2 = u128_add(res1, mul_u64(left[2], right[0]));
    u128 add3 = u128_add(res2, sub_res1);
    u128 add4 = u128_add(res3, res4);

    // reduce t5-t8 by multiplying by 19
    add0 = u128_add(add0, mul_u64(left[1] * PRIME, right[4]));
    add0 = u128_add(add0, mul_u64(left[2] * PRIME, right[3]));
    add0 = u128_add(add0, mul_u64(left[3] * PRIME, right[2]));
    add0 = u128_add(add0, mul_u64(left[4] * PRIME, right[1]));

    add1 = u128_add(add1, mul_u64(left[2] * PRIME, right[4]));
    add1 = u128_add(add1, mul_u64(left[3] * PRIME, right[3]));
    add1 = u128_add(add1, mul_u64(left[4] * PRIME, right[2]));

    add2 = u128_add(add2, mul_u64(left[3] * PRIME, right[4]));
    add2 = u128_add(add2, mul_u64(left[4] * PRIME, right[3]));

    add3 = u128_add(add3, mul_u64(left[4] * PRIME, right[4]));

    // Map terms to radix-51 limbs
    carry_next51(result, 0, add0, &add1);
    carry_next51(result, 1, add1, &add2);
    carry_next51(result, 2, add2, &add3);
    carry_next51(result, 3, add3, &add4);

    carry_last51(result, 4, add4, &carry);

    // THE FIX: We must propagate the carry from result[0] before we return!
    // Otherwise, result[0] might be > 2^51 when we exit.
    reduce_fold51(result, carry);
}

void fe51_sq(u64 *out, const u64 *src) {
    u64      carry = 0; // Reserved for later
    LimbRepr limbs = {src[0], src[1], src[2], src[3], src[4]};

    u128 m0 = u128_add(mul_u64(limbs.t0, limbs.t0), mul_u64(limbs.t1, limbs.t4 * CROSS_P38));
    u128 m1 = u128_add(mul_u64(limbs.t0, limbs.t1 * CROSS_P), mul_u64(limbs.t2, limbs.t4 * CROSS_P38));
    u128 m2 = u128_add(mul_u64(limbs.t0, limbs.t2 * CROSS_P), mul_u64(limbs.t1, limbs.t1));
    u128 m3 = u128_add(mul_u64(limbs.t0, limbs.t3 * CROSS_P), mul_u64(limbs.t1, limbs.t2 * CROSS_P));
    u128 m4 = u128_add(mul_u64(limbs.t0, limbs.t4 * CROSS_P), mul_u64(limbs.t1, limbs.t3 * CROSS_P));

    m0 = u128_add(m0, mul_u64(limbs.t2, limbs.t3 * CROSS_P38));
    m1 = u128_add(m1, mul_u64(limbs.t3, limbs.t3 * CROSS_P19));
    m2 = u128_add(m2, mul_u64(limbs.t3, limbs.t4 * CROSS_P38));
    m3 = u128_add(m3, mul_u64(limbs.t4, limbs.t4 * CROSS_P19));
    m4 = u128_add(m4, mul_u64(limbs.t2, limbs.t2));

    // MAP
    carry_next51(out, 0, m0, &m1);
    carry_next51(out, 1, m1, &m2);
    carry_next51(out, 2, m2, &m3);
    carry_next51(out, 3, m3, &m4);

    carry_last51(out, 4, m4, &carry);

    // THE FIX: We must propagate the carry from result[0] before we return!
    // Otherwise, result[0] might be > 2^51 when we exit.
    reduce_fold51(out, carry);
}

static inline void fe51_pow2k(u64 *restrict out, const u64 *restrict input, u64 k) {
    out[0] = input[0];
    out[1] = input[1];
    out[2] = input[2];
    out[3] = input[3];
    out[4] = input[4];

    for (u64 i = 0; i < k; i++) { fe51_sq(out, out); }
}

static inline void fe51_pow22501(u64 *restrict t_19, const u64 *restrict z_2, u64 *restrict t_3) {
    fe51 terms[20] = {0};

    // let t0  = self.square();
    fe51_sq(terms[0], z_2);

    // let t1  = t0.square().square();
    fe51_sq(terms[1], terms[0]);
    fe51_sq(terms[1], terms[1]);

    fe51_mul(z_2, terms[2], terms[1]);      // let t2  = self * &t1;
    fe51_mul(terms[0], terms[3], terms[2]); // let t3  = &t0 * &t2;
    fe51_sq(terms[4], terms[3]);            // let t4  = t3.square();

    fe51_mul(terms[2], terms[5], terms[4]);    // let t5  = &t2 * &t4;
    fe51_pow2k(terms[6], terms[5], 5);         // let t6  = t5.pow2k(5);
    fe51_mul(terms[6], terms[7], terms[5]);    // let t7  = &t6 * &t5;
    fe51_pow2k(terms[8], terms[7], 10);        // let t8 = t7.pow2k(10);
    fe51_mul(terms[8], terms[9], terms[7]);    // let t9  = &t8 * &t7;
    fe51_pow2k(terms[10], terms[9], 20);       // let t10 = t9.pow2k(20);
    fe51_mul(terms[10], terms[11], terms[9]);  // let t11 = &t10 * &t9;
    fe51_pow2k(terms[12], terms[11], 10);      // let t12 = t11.pow2k(10);
    fe51_mul(terms[12], terms[13], terms[7]);  // let t13 = &t12 * &t7;
    fe51_pow2k(terms[14], terms[13], 50);      // let t14 = t13.pow2k(50);
    fe51_mul(terms[14], terms[15], terms[13]); // let t15 = &t14 * &t13;
    fe51_pow2k(terms[16], terms[15], 100);     // let t16 = t15.pow2k(100);
    fe51_mul(terms[16], terms[17], terms[15]); // let t17 = &t16 * &t15;
    fe51_pow2k(terms[18], terms[17], 50);      // let t18 = t17.pow2k(50);
    fe51_mul(terms[18], terms[19], terms[13]); // let t19 = &t18 * &t13;

    // (t19, t3)
    memcpy(t_19, terms[19], sizeof(terms[19]));
    memcpy(t_3, terms[3], sizeof(terms[3]));
}

void fe51_invert(u64 *restrict out, const u64 *restrict input) {
    fe51 mul;
    fe51 term1;
    fe51 term2;

    fe51_pow22501(term1, input, term2);
    fe51_pow2k(mul, term1, 5);
    fe51_mul(mul, out, term2);
}
// NOLINTEND(readability-identifier-length, readability-magic-numbers)
