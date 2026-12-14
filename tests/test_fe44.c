#include "fe44.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>

#define MASK42 ((UINT64_C(1) << 42) - 1)

static void check_mul(const char *name, const u64 a[3], const u64 b[3], const u64 expected[3]) {
    u64 result[3] = {0, 0, 0};
    u64 exp[3]    = {expected[0], expected[1], expected[2]};

    memcpy(result, a, sizeof(result));
    fe44_mul(result, b);
    fe44_freeze(result);
    fe44_freeze(exp);

    if (result[0] != expected[0] || result[1] != expected[1] || result[2] != expected[2]) {
        fprintf(stderr, "%s: got {%llu, %llu, %llu}, expected {%llu, %llu, %llu}\n", name, (unsigned long long)result[0],
                (unsigned long long)result[1], (unsigned long long)result[2], (unsigned long long)expected[0],
                (unsigned long long)expected[1], (unsigned long long)expected[2]);
        assert(0);
    }
}

static void test_fe44_mul(void) {
    const u64 zero[3] = {0, 0, 0};
    const u64 one[3]  = {1, 0, 0};

    // p - 1 = [2^44 - 6, 2^44 - 1, 2^42 - 1]
    const u64 p_minus_1[3] = {(UINT64_C(1) << 44) - 6, (UINT64_C(1) << 44) - 1, (UINT64_C(1) << 42) - 1};

    // B * B^2 = B^3 ≡ 20 (mod p), where B = 2^44.
    const u64 limb1[3]  = {0, 1, 0};
    const u64 limb2[3]  = {0, 0, 1};
    const u64 twenty[3] = {20, 0, 0};

    // B^2 * B^2 = B^4 ≡ 20B (mod p).
    const u64 twenty_B[3] = {0, 20, 0};

    check_mul("zero", zero, p_minus_1, zero);
    check_mul("p-1", p_minus_1, one, p_minus_1);
    check_mul("p-p", p_minus_1, p_minus_1, one);
    check_mul("limb1", limb1, limb2, twenty);
    check_mul("lib2", limb2, limb2, twenty_B);
}

int main(void) {
    test_fe44_mul();
    return 0;
}
