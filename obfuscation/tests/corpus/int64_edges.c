/* 64-bit (and mixed-width) arithmetic edge cases. Inputs come through a
 * volatile array so the optimizer cannot fold them; every operation is
 * well-defined C (unsigned wraparound, guarded signed division, shifts
 * masked below the width, overflow builtins). MBA must be exact in Z/2^64
 * as well as in Z/2^8 .. Z/2^32. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>

static volatile uint64_t vin[] = {
  0, 1, 2, 3, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff,
  0x7fffffffu, 0x80000000u, 0xffffffffu, 0x100000000ull,
  0x7fffffffffffffffull, 0x8000000000000000ull, 0xffffffffffffffffull,
  0x0123456789abcdefull, 0xfedcba9876543210ull, 0xdeadbeefcafebabeull,
  0x5555555555555555ull, 0xaaaaaaaaaaaaaaaaull, 31, 32, 63, 64, 65
};
#define N (sizeof(vin) / sizeof(vin[0]))

static uint64_t h = 1469598103934665603ull;
static void mixin(uint64_t v) { h = (h ^ v) * 1099511628211ull; }

static uint64_t rotl64(uint64_t x, unsigned r) { r &= 63; return r ? (x << r) | (x >> (64 - r)) : x; }

int main(void) {
  for (unsigned i = 0; i < N; i++) {
    for (unsigned j = 0; j < N; j++) {
      uint64_t a = vin[i], b = vin[j];
      mixin(a + b); mixin(a - b); mixin(a * b);
      mixin(a & b); mixin(a | b); mixin(a ^ b); mixin(~a + 1);
      mixin(a << (b & 63)); mixin(a >> (b & 63));
      mixin(rotl64(a, (unsigned)b));
      mixin(b ? a / b : 0xabcdefull); mixin(b ? a % b : 0x123ull);

      int64_t sa = (int64_t)a, sb = (int64_t)b; /* impl-defined, not UB */
      if (sb != 0 && !(sa == INT64_MIN && sb == -1)) { mixin((uint64_t)(sa / sb)); mixin((uint64_t)(sa % sb)); }
      mixin((uint64_t)(sa >> (b & 63)));           /* arithmetic shift */
      mixin((uint64_t)(sa < sb) | ((uint64_t)(a < b) << 1) | ((uint64_t)(sa == sb) << 2));

      int64_t r;
      mixin((uint64_t)__builtin_add_overflow(sa, sb, &r)); mixin((uint64_t)r);
      mixin((uint64_t)__builtin_sub_overflow(sa, sb, &r)); mixin((uint64_t)r);
      mixin((uint64_t)__builtin_mul_overflow(sa, sb, &r)); mixin((uint64_t)r);
      uint64_t ur;
      mixin((uint64_t)__builtin_add_overflow(a, b, &ur)); mixin(ur);

      /* narrow widths: truncation, sign/zero extension, i8/i16/i32 wrap */
      uint8_t a8 = (uint8_t)a, b8 = (uint8_t)b;
      uint16_t a16 = (uint16_t)a, b16 = (uint16_t)b;
      uint32_t a32 = (uint32_t)a, b32 = (uint32_t)b;
      mixin((uint8_t)(a8 + b8)); mixin((uint8_t)(a8 - b8)); mixin((uint8_t)(a8 ^ b8));
      mixin((uint16_t)(a16 + b16)); mixin((uint16_t)((uint32_t)a16 * b16)); /* no int promotion overflow */ mixin((uint16_t)(a16 | b16));
      mixin((uint32_t)(a32 + b32)); mixin((uint32_t)(a32 - b32)); mixin(a32 & b32);
      mixin((uint64_t)(int64_t)(int8_t)a8); mixin((uint64_t)(int64_t)(int16_t)a16);
      mixin((uint64_t)(int64_t)(int32_t)a32);
    }
    mixin((uint64_t)__builtin_popcountll(vin[i]));
    if (vin[i]) { mixin((uint64_t)__builtin_clzll(vin[i])); mixin((uint64_t)__builtin_ctzll(vin[i])); }
    mixin(__builtin_bswap64(vin[i]));
  }
  printf("h=%016llx\n", (unsigned long long)h);
  printf("lo=%u hi=%u\n", (unsigned)(h & 0xffffffffu), (unsigned)(h >> 32));
  return (int)(h & 0x7f);
}
