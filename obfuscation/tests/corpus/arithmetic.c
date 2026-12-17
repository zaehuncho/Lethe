/* Exception-free integer arithmetic: every add/sub/and/or/xor the MBA
 * substitution pass targets, plus a two-way branch and a small loop so
 * opaque predicates / bogus control flow / flattening all have something to
 * work on. No division, no signed-overflow UB -- every operator here is
 * well-defined for every possible uint32_t operand. */
#include <stdint.h>
#include <stdio.h>

static uint32_t mix(uint32_t a, uint32_t b) {
    uint32_t x = a + b;
    uint32_t y = a - b;
    uint32_t z = a ^ b;
    uint32_t w = a & b;
    uint32_t v = a | b;
    uint32_t r = x ^ y ^ z ^ w ^ v;

    if ((a & 1u) == 0u) {
        r += 1u;
    } else {
        r -= 1u;
    }

    for (int i = 0; i < 8; i++) {
        r = (r << 1) | (r >> 31);
        r ^= (uint32_t)i;
    }
    return r;
}

int main(void) {
    uint32_t acc = 0;
    for (uint32_t i = 0; i < 1000u; i++) {
        acc = mix(acc, i * 2654435761u);
    }
    printf("%u\n", acc);
    return 0;
}
